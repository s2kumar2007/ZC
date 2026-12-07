"""Decision engine: identity -> policy -> detection -> risk -> outcome -> explanation -> audit."""
import json
from dataclasses import dataclass, field
from . import dlp, injection
from .explain import explain
from .normalize import normalize
from .policy import PolicyStore, class_rank
from .taint import Provenance

ALLOW, MONITOR, STEP_UP, BLOCK = "ALLOW", "ALLOW_WITH_MONITORING", "STEP_UP", "BLOCK"

@dataclass
class Decision:
    outcome: str
    risk: float
    reasons: list = field(default_factory=list)
    rules: list = field(default_factory=list)
    explanation: str = ""

class Engine:
    def __init__(self, policy: PolicyStore, audit=None):
        self.policy, self.audit, self.prov = policy, audit, Provenance()
        self.trust: dict[str, float] = {}          # per-agent 0..1, adaptive

    # ---- inbound: inspect tool *outputs* before the agent sees them
    def inspect_output(self, run, agent, tool, text, untrusted=None):
        pol = self.policy.get()
        untrusted = pol.get("tools", {}).get(tool, {}).get("untrusted_output", False) if untrusted is None else untrusted
        sigs = injection.detect(normalize(text))
        self.prov.add_output(run, text, untrusted)
        risk = injection.score(sigs) if untrusted else injection.score(sigs) * 0.5
        if risk >= 0.5:
            self._penalise(agent, risk)
        self._log({"kind": "output", "run": run, "agent": agent, "tool": tool, "risk": round(risk, 3),
                   "signals": [s.name for s in sigs], "policy": self.policy.version})
        return risk, sigs

    # ---- outbound: decide on a tool call
    def decide(self, run, agent, tool, args, authed: bool = True) -> Decision:
        pol = self.policy.get()
        th = {"monitor": 0.25, "step_up": 0.5, "block": 0.8, **pol.get("thresholds", {})}
        a = pol["agents"].get(agent)
        tcfg = pol.get("tools", {}).get(tool, {})
        reasons, rules, risk = [], [], 0.0

        def hard(reason, rule):
            return self._finish(run, agent, tool, args, BLOCK, 1.0, [reason], [rule])

        if not authed or a is None:
            return hard("identity could not be verified", "identity.verify")
        if tool not in a.get("allow_tools", []):
            return hard(f"tool not permitted for {agent}", f"{agent}.tool.allow")

        text = normalize(json.dumps(args, ensure_ascii=False, default=str))
        cls = tcfg.get("resource_class", "Internal")
        if class_rank(cls) > class_rank(a.get("max_class", "Internal")):
            return hard(f"{cls} resource exceeds agent clearance", f"{agent}.max_class")

        for r in a.get("arg_rules", {}).get(tool, []):          # e.g. email recipient domains
            v = str(args.get(r["arg"], ""))
            if "allow_regex" in r:
                import re
                if v and not re.fullmatch(r["allow_regex"], v):
                    return hard(f"argument '{r['arg']}' violates policy", r["id"])
            if "max_value" in r:
                try:
                    if float(args.get(r["arg"], 0)) > r["max_value"]:
                        reasons.append(f"'{r['arg']}' above limit {r['max_value']}"); rules.append(r["id"]); risk = max(risk, 0.55)
                except (TypeError, ValueError):
                    pass

        sigs = injection.detect(text)
        if sigs:
            reasons.append("injection-like content in arguments: " + ", ".join(s.name for s in sigs))
            rules.append("detect.injection"); risk = max(risk, injection.score(sigs))
        leaks = dlp.scan(text)
        if leaks:
            kinds = sorted({f.kind for f in leaks})
            egress = tcfg.get("egress", False)
            reasons.append(f"sensitive data ({', '.join(kinds)}) in arguments")
            rules.append("detect.dlp"); risk = max(risk, max(f.severity for f in leaks) * (1.0 if egress else 0.5))
        if tcfg.get("egress") or tcfg.get("high_risk"):
            bad = self.prov.tainted(run, text)
            if bad:
                reasons.append(f"{len(bad)} argument value(s) originate from untrusted content")
                rules.append("detect.taint"); risk = max(risk, 0.9)

        trust = self.trust.get(agent, 1.0)
        risk = min(1.0, risk + (1 - trust) * 0.3)
        if tool in a.get("step_up_tools", []):
            reasons.append("tool requires human validation by policy"); rules.append(f"{agent}.step_up")
            risk = max(risk, th["step_up"])

        outcome = BLOCK if risk >= th["block"] else STEP_UP if risk >= th["step_up"] else MONITOR if risk >= th["monitor"] else ALLOW
        if outcome in (BLOCK, STEP_UP):
            self._penalise(agent, risk)
        return self._finish(run, agent, tool, args, outcome, risk, reasons, rules)

    def on_error(self, tool) -> str:
        """Fail-closed for risky tools, fail-open (monitored) for read-only public ones."""
        t = self.policy.get().get("tools", {}).get(tool, {})
        risky = t.get("egress") or t.get("high_risk") or t.get("resource_class", "Internal") in ("Confidential", "Restricted")
        return BLOCK if risky or t.get("fail", "closed") == "closed" else MONITOR

    def _penalise(self, agent, risk):
        self.trust[agent] = max(0.0, self.trust.get(agent, 1.0) - 0.15 * risk)

    def recover(self, agent):                       # call periodically; slow recovery
        self.trust[agent] = min(1.0, self.trust.get(agent, 1.0) + 0.02)

    def _finish(self, run, agent, tool, args, outcome, risk, reasons, rules):
        d = Decision(outcome, risk, reasons, rules, explain(outcome, agent, tool, reasons, rules, risk))
        self._log({"kind": "decision", "run": run, "agent": agent, "tool": tool, "outcome": outcome,
                   "risk": round(risk, 3), "reasons": reasons, "rules": rules, "explanation": d.explanation,
                   "policy": self.policy.version, "trust": round(self.trust.get(agent, 1.0), 3)})
        return d

    def _log(self, ev):
        if self.audit:
            self.audit.append(ev)
