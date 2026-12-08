"""Policy impact preview: which recorded decisions a candidate policy would change, before it goes live.

Every audit record keeps the engine input its decision was made from. The preview takes the last N records and
re-derives the policy-dependent part of each input under a policy file:

  re-derived   thresholds, trust weights, the lease weight, tool tiers and clearance (for every agent in a
               delegation chain), ownership and resource ACLs, argument rules (`policy.*` and rule ids)
  kept         what the detectors observed in that run (injection, provenance, data flow, sealing, tripwires,
               verifiers, chains, budgets, trust levels), which a policy file cannot change after the fact

It derives each record twice, under the current policy and under the candidate, and reports the records whose
outcome differs between the two. Comparing two re-derivations (rather than the candidate against the recorded
decision) keeps the approximation out of the diff: a change is caused by the policy edit alone. The fidelity line
says how many records the current policy's re-derivation reproduces exactly, so the reader knows how far to trust
the preview. It is the same deterministic engine that `dwarpal verify --replay` uses.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable

from . import engine
from .audit import iter_records
from .broker import Assessment, Broker, Call
from .catalog import Catalog
from .identity import Identity
from .policy import PolicyStore
from .provenance import RunState

# rule ids that are facts about the catalogue or the run, not about the policy file: never re-derived
KEEP = ("policy.unknown_tool", "policy.default_agent")


def _policy_derived(rule_id: str, rules: set[str]) -> bool:
    return rule_id not in KEEP and (rule_id.startswith("policy.") or rule_id in rules)


class Preview:
    def __init__(self, policy_path: str, catalog: Catalog) -> None:
        self.broker = Broker(catalog, PolicyStore(policy_path, check_interval=3600), None, None, None)
        self.version = self.broker.policy.version

    def derive(self, rec: dict, old_rules: set[str]) -> dict:
        """The record's engine input with its policy-dependent factors re-derived under this policy."""
        old = rec["engine"]
        pol = self.broker.pol()
        a = Assessment(engine.new_input(pol["thresholds"], pol["trust"]))
        rules = old_rules | {r["id"] for r in pol["rules"]}
        a.inp["hard"] = [h for h in old["hard"] if not _policy_derived(h, rules)]
        a.inp["floors"] = {k: v for k, v in old["floors"].items() if not _policy_derived(k, rules)}
        a.inp["signals"] = dict(old["signals"])
        for k in ("trust_run", "trust_agent", "post_flag"):
            a.inp[k] = old.get(k, a.inp[k])
        lease = old.get("lease", 0.0)
        a.inp["lease"] = pol["lease"]["outside"] if lease > 0 else pol["lease"]["inside"] if lease < 0 else 0.0
        if any(h in ("identity.verify", "delegation.unknown") for h in a.inp["hard"]):
            return a.inp  # never reached the policy checks
        agent = rec.get("agent") or "unverified"
        call = Call(
            identity=Identity(agent, agent, ""), run_id=rec.get("run_id", ""), tool=rec.get("tool", ""),
            args=rec.get("args") or {}, resource=rec.get("resource", "unknown"), action=rec.get("action", "unknown"),
            classification=rec.get("classification", "Internal"), agent=agent,
            delegators=tuple(rec.get("on_behalf_of") or ()),
        )
        st = RunState(run_id=call.run_id, agent=agent)
        # rules marked `exposed` need to know whether the run had read untrusted content by then
        st.exposed = lease != 0 or bool(old.get("post_flag")) or any(s.startswith("prov.") for s in old["signals"])
        self.broker._privilege(call, a)
        self.broker._rules(call, st, a)
        return a.inp


def _records(log: str, last: int | None) -> list[dict]:
    recs = [r for r in iter_records(log) if r.get("kind", "tool_call") == "tool_call" and isinstance(r.get("engine"), dict)]
    return recs[-last:] if last else recs


def preview(log: str, candidate: str, current: str, catalog: Catalog, last: int | None = 500) -> dict:
    cur, cand = Preview(current, catalog), Preview(candidate, catalog)
    old_rules = {r["id"] for r in cur.broker.pol()["rules"]}
    changes, transitions, reproduced = [], Counter(), 0
    records = _records(log, last)
    for rec in records:
        before_inp, after_inp = cur.derive(rec, old_rules), cand.derive(rec, old_rules)
        before, before_risk = engine.evaluate(before_inp)
        after, after_risk = engine.evaluate(after_inp)
        reproduced += before == rec.get("decision")
        if before == after:
            continue
        transitions[f"{before} -> {after}"] += 1
        fb, fa = set(engine.factors(before_inp)), set(engine.factors(after_inp))
        changes.append({
            "seq": rec.get("seq"), "run_id": rec.get("run_id"), "agent": rec.get("agent"), "tool": rec.get("tool"),
            "on_behalf_of": rec.get("on_behalf_of") or [], "recorded": rec.get("decision"),
            "before": before, "after": after, "risk_before": before_risk, "risk_after": after_risk,
            "added": sorted(fa - fb), "removed": sorted(fb - fa),
        })
    return {
        "candidate_version": cand.version, "current_version": cur.version, "records": len(records),
        "fidelity": {"reproduced": reproduced, "of": len(records)},
        "changed": len(changes), "transitions": dict(transitions), "changes": changes,
        "stricter": sum(1 for c in changes if engine.ORDER[c["after"]] > engine.ORDER[c["before"]]),
        "looser": sum(1 for c in changes if engine.ORDER[c["after"]] < engine.ORDER[c["before"]]),
    }


def render(report: dict, show: int = 40) -> Iterable[str]:
    f = report["fidelity"]
    yield (f"policy {report['current_version']} -> {report['candidate_version']}: {report['records']} recorded "
           f"decisions replayed, {report['changed']} would change ({report['stricter']} stricter, "
           f"{report['looser']} looser)")
    yield f"fidelity: the current policy's re-derivation reproduces {f['reproduced']}/{f['of']} recorded decisions"
    for t, n in sorted(report["transitions"].items(), key=lambda kv: -kv[1]):
        yield f"  {n:>5}  {t}"
    if report["changes"]:
        yield f"{'seq':>6} {'agent':10} {'tool':22} {'before':8} {'after':8} why"
    for c in report["changes"][:show]:
        why = "; ".join([f"+{x}" for x in c["added"]] + [f"-{x}" for x in c["removed"]]) or "risk weights"
        agent = c["agent"] + (f"<{','.join(c['on_behalf_of'])}" if c["on_behalf_of"] else "")
        yield f"{c['seq']:>6} {agent[:10]:10} {str(c['tool'])[:22]:22} {c['before']:8} {c['after']:8} {why}"
    if len(report["changes"]) > show:
        yield f"  ... {len(report['changes']) - show} more (use --json for all)"


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)
