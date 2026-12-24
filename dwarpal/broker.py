"""Dwarpal's enforcement logic, independent of the MCP transport.

handle_call() is the whole life of one tool call:

  identity -> run binding -> decide (policy tiers, clearance, rules, provenance, data flow, sealing, tripwires,
  verifiers, lease, trust) -> step-up approval -> unseal and forward -> inspect the output (injection scan and
  stripping, field-level provenance, sensitive-value capture, sealing, decoys) -> audit record -> reply.

Every decision is the output of engine.evaluate() on an EngineInput that is stored in the audit record.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import re
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace

import httpx

from . import engine, explain, injection, provenance, seal, toolapproval, verifiers
from .approvals import ApprovalQueue, readable
from .audit import AuditLog
from .catalog import CLASSES, Catalog, class_rank
from .identity import Identity
from .normalize import normalize
from .policy import PolicyStore
from .provenance import RunState, atoms, contains_phrase
from .store import RETENTION, StateStore, StoredVault

UpstreamCall = Callable[[str, dict, str], Awaitable[tuple[str, bool]]]
STRIP_MARKER = "[dwarpal: removed suspected injected instructions]"
SALIENT = ("email:", "url:", "acct:", "id:", "num:")
RUN_TTL = 3 * 3600
APPROVAL_HEADER = "x-dwarpal-args-digest"
SINK_RANK = {"deny": 0, "step_up": 1, "allow": 2}


def args_digest(run_id: str, agent: str, tool: str, args: dict) -> str:
    """What a step-up approval is bound to: this run, this agent, this tool and these exact arguments."""
    return engine.digest({"run": run_id, "agent": agent, "tool": tool, "args": args})


@dataclass
class Call:
    identity: Identity
    run_id: str
    tool: str
    args: dict
    resource: str = "unknown"
    action: str = "unknown"
    classification: str = "Internal"
    agent: str = "unverified"
    delegators: tuple = ()  # agents on whose behalf this agent acts (A asks B: B's call carries A)
    started: float = field(default_factory=time.perf_counter)


@dataclass
class Assessment:
    inp: dict
    reasons: list[str] = field(default_factory=list)
    ids: list[str] = field(default_factory=list)
    forward_args: dict | None = None
    notes: dict = field(default_factory=dict)

    def hard(self, rule: str, why: str) -> None:
        if rule not in self.inp["hard"]:
            self.inp["hard"].append(rule)
            self.reasons.append(why)
            self.ids.append(rule)

    def signal(self, name: str, score: float, why: str) -> None:
        score = round(max(0.0, min(1.0, score)), 4)
        if score <= 0:
            return
        if score > self.inp["signals"].get(name, 0.0):
            if name not in self.inp["signals"]:
                self.reasons.append(why)
                self.ids.append(name)
            self.inp["signals"][name] = score

    def floor(self, rule: str, level: str, why: str) -> None:
        if rule not in self.inp["floors"]:
            self.inp["floors"][rule] = level
            self.reasons.append(why)
            self.ids.append(rule)


class Broker:
    def __init__(
        self,
        catalog: Catalog,
        policy: PolicyStore,
        audit: AuditLog,
        upstream: UpstreamCall,
        approver_url: str | None,
        approver_timeout: float = 25.0,
        decide_budget: float = 8.0,
        approvals: ApprovalQueue | None = None,
        store: StateStore | None = None,
    ) -> None:
        self.catalog = catalog
        self.policy = policy
        self.audit = audit
        self.upstream = upstream
        self.approver_url = approver_url or None
        self.approver_timeout = approver_timeout
        self.decide_budget = decide_budget
        self.approvals = approvals  # the built-in queue; without it, approver_url is asked
        if approvals is not None:
            approvals.on_new(lambda info: self._push({"kind": "approval_request", "agent": info["agent"]}))
        self.store = store
        self.oauth = None  # the sign-in provider, set by the server when it runs from a home
        self.vault = StoredVault(store) if store is not None else seal.Vault()
        self.runs: dict[str, RunState] = {}
        self.agent_trust: dict[str, float] = {}
        self.agent_egress: dict[str, deque] = {}  # agent -> (time, bytes, class rank) of recent sends
        for name, saved in (store.load_agents() if store is not None else {}).items():
            self.agent_trust[name] = saved["trust"]
            self.agent_egress[name] = deque((tuple(e) for e in saved["egress"]), maxlen=2000)
        self.saved_pins = store.load_pins() if store is not None else {}
        self.tool_changed: dict[str, object] = {}  # untrusted tool -> the definition it now serves
        self.events: deque = deque(maxlen=500)
        self.subscribers: set[asyncio.Queue] = set()
        self.stats = {"calls": 0, "ALLOW": 0, "MONITOR": 0, "STEP_UP": 0, "BLOCK": 0, "tripwires": 0, "sealed": 0}
        self._run_locks: dict[str, asyncio.Lock] = {}
        self.tool_vocab: dict[str, tuple[set, str]] = {}
        self.tool_pins: dict[str, str] = {}  # tool -> digest of its definition at startup
        self.tool_drift: dict[str, str] = {}  # tool -> why it is no longer trusted
        self.tool_defs: dict[str, object] = {}  # tool -> the pinned definition agents are shown
        self.tool_pending: dict[str, str] = {}  # untrusted tool -> digest of the definition it now serves
        self.tool_reapprovals = 0
        self.latency = Histogram(LATENCY_BUCKETS)  # seconds from receiving a call to deciding and replying
        self.rule_hits: dict[tuple[str, str], int] = {}  # (decision, policy id) -> calls it stopped or escalated
        self.tool_approvals = toolapproval.ApprovalStore.from_env({getattr(audit, "kid", "")} - {""})
        # Evaluation only: switch mechanisms off to measure what each contributes (ablation study).
        self.ablate = {x.strip() for x in os.environ.get("DWARPAL_ABLATE", "").split(",") if x.strip()}

    def set_tools(self, tools: list) -> None:
        """Remember each tool's own vocabulary (description and schema), from the upstream tool list, and pin
        its definition."""
        for t in tools:
            text = f"{getattr(t, 'description', '') or ''}\n{json.dumps(_schema(t))}"
            self.tool_vocab[t.name] = (atoms(text), text.lower())
        self.pin_tools(tools)

    # ------------------------------------------------------------------ tool definition pinning

    def pin_tools(self, tools: list) -> None:
        """Pin each tool's name, description and schema as first seen. A description that already reads like
        instructions to the model is reported (MONITOR) but not blocked: it may be clumsy wording."""
        th = self.pol()["detection"]["injection_threshold"]
        for t in tools:
            if t.name in self.tool_pins:
                continue
            saved = self.saved_pins.get(t.name)
            if saved is not None and saved[0] != tool_digest(t):
                # it changed while the broker was off: keep the old pin, so check_tools blocks the new definition
                self.tool_pins[t.name] = saved[0]
                self.tool_defs[t.name] = type(t).model_validate_json(saved[1])
                continue
            self.tool_pins[t.name] = tool_digest(t)
            self.tool_defs[t.name] = t
            self._save_pin(t)
            res = injection.analyze(getattr(t, "description", "") or "", th)
            if res.spans or res.score >= th:
                self._tool_event(t.name, "MONITOR", f"tool {t.name}: description reads like instructions to the "
                                 f"model at startup ({', '.join(res.names)}); pinned, review it")

    def _save_pin(self, tool) -> None:
        if self.store is not None:
            self.store.save_pin(tool.name, tool_digest(tool), tool.model_dump_json(by_alias=True))

    def accept_tool(self, name: str, digest: str, by: str) -> bool:
        """An approver accepts a changed definition in the dashboard. It must be exactly the one they were shown."""
        tool = self.tool_changed.get(name)
        if tool is None or name not in self.tool_drift or tool_digest(tool) != digest:
            return False
        self._reapprove(tool, digest, {"approver": by, "kid": "dashboard", "digest": digest})
        return True

    def check_tools(self, tools: list) -> list[str]:
        """Compare a fresh upstream tool list with the pins. A changed definition (a rug pull, or hidden
        instructions added mid-run) or a tool that appears after startup is untrusted from then on: every
        call to it is blocked, until a human signs an approval of exactly the definition it now serves
        (toolapproval). Returns the newly untrusted tools."""
        if "pinning" in self.ablate or not self.tool_pins:
            return []
        th = self.pol()["detection"]["injection_threshold"]
        newly = []
        for t in tools:
            pin = self.tool_pins.get(t.name)
            digest = tool_digest(t)
            if pin == digest and t.name not in self.tool_drift:
                continue
            self.tool_changed[t.name] = t
            approval = self.tool_approvals.find(t.name, digest)
            if approval is not None:
                self._reapprove(t, digest, approval)
                continue
            if t.name in self.tool_drift:
                self.tool_pending[t.name] = digest  # it may have changed again: an approval must name the latest
                continue
            if pin is None:
                why = f"tool {t.name} appeared after startup and was never pinned"
            else:
                res = injection.analyze(getattr(t, "description", "") or "", th)
                extra = f"; the new description carries instructions ({', '.join(res.names)})" if res.names else ""
                why = f"the definition of {t.name} changed after it was pinned at startup{extra}"
            self.tool_drift[t.name] = why
            self.tool_pending[t.name] = digest
            newly.append(t.name)
            how = (f"; to restore it, review the new definition and run: dwarpal approve-tool {t.name} {digest}"
                   if self.tool_approvals.enabled else "")
            self._tool_event(t.name, "BLOCK", f"{why}; every call to it is now blocked{how}",
                             extra={"definition_digest": digest})
        return newly

    def _reapprove(self, tool, digest: str, approval: dict) -> None:
        """Pin a changed definition that a trusted approver signed, and let calls to it through again."""
        was = self.tool_drift.pop(tool.name, None)
        self.tool_pending.pop(tool.name, None)
        self.tool_changed.pop(tool.name, None)
        self._save_pin(tool)
        self.tool_pins[tool.name] = digest
        self.tool_defs[tool.name] = tool
        text = f"{getattr(tool, 'description', '') or ''}\n{json.dumps(_schema(tool))}"
        self.tool_vocab[tool.name] = (atoms(text), text.lower())
        self.tool_reapprovals += 1
        self._tool_event(
            tool.name, "MONITOR",
            f"new definition of {tool.name} re-approved by {approval.get('approver')} (key {approval.get('kid')}) "
            f"and pinned" + (f"; it had been blocked because {was}" if was else ""),
            policy_ids=["tool.reapproved"],
            extra={"definition_digest": digest, "approval": {k: approval.get(k) for k in
                                                             ("approver", "kid", "ts", "digest", "sig")}},
        )

    def _tool_event(self, tool: str, decision: str, reason: str, policy_ids: list | None = None,
                    extra: dict | None = None) -> None:
        try:
            self.record_event({"kind": "tool_pin", "run_id": "", "agent": "system", "tool": tool,
                               "decision": decision, "reason": reason,
                               "policy_ids": policy_ids or ["tool.definition_changed"], **(extra or {})})
        except Exception as e:  # noqa: BLE001  (never let auditing break the tool check)
            print(f"dwarpal: tool pin event not recorded: {e!r}", flush=True)

    # ------------------------------------------------------------------ helpers

    def pol(self) -> dict:
        return self.policy.get()

    def agent_policy(self, agent: str) -> tuple[dict, bool]:
        pol = self.pol()
        if agent in pol["agents"]:
            return pol["agents"][agent], False
        return pol["default_agent"], True

    def tool_tier(self, agent: str, tool: str, action: str) -> str | None:
        ap, is_default = self.agent_policy(agent)
        if is_default:
            if action in ap.get("allow_actions", []):
                return "allow"
            if action in ap.get("step_up_actions", []):
                return "step_up"
            return None
        if tool in ap.get("allow", []):
            return "allow"
        if tool in ap.get("step_up", []):
            return "step_up"
        return None

    def watching(self) -> bool:
        return self.pol()["mode"] == "watch"

    def visible_tools(self, agent: str, delegators: tuple = ()) -> set[str]:
        if self.watching():
            return set(self.catalog.tools())
        return {
            t for t, e in self.catalog.tools().items()
            if all(self.tool_tier(p, t, (e or {}).get("action", "")) for p in (agent, *delegators))
        }

    def delegation_chain(self, agent: str, on_behalf_of: str) -> tuple[tuple, list]:
        """Parse X-Dwarpal-On-Behalf-Of ("hr" or "hr,support"): returns (delegators, unknown names). The claim is
        not a credential and needs none: a delegator can only ever take privileges away from the caller."""
        names = [n.strip() for n in (on_behalf_of or "").replace(">", ",").split(",") if n.strip()]
        known = set(self.catalog.agents())
        chain = tuple(dict.fromkeys(n for n in names if n != agent))
        return chain, [n for n in chain if n not in known]

    def corporate(self, domain: str) -> bool:
        domain = domain.lower().strip(".")
        return any(domain == d or domain.endswith("." + d) for d in self.pol()["defaults"]["corporate_domains"])

    def state(self, run_key: str, agent: str) -> RunState:
        st = self.runs.get(run_key)
        if st is None and self.store is not None:
            st = self.store.load_run(run_key)
            if st is not None:
                self.runs[run_key] = st
        if st is None:
            st = RunState(run_id=run_key, agent=agent)
            self.runs[run_key] = st
        st.last_seen = time.time()
        return st

    def _evict(self) -> None:
        if len(self.runs) < 256:
            return
        cutoff = time.time() - RUN_TTL
        if self.store is not None:
            self.store.purge(time.time() - RETENTION)
        for key in [k for k, s in self.runs.items() if s.last_seen < cutoff]:
            self.runs.pop(key, None)
            self._run_locks.pop(key, None)
            if self.store is None:
                self.vault.drop_run(key)

    # ------------------------------------------------------------------ the call path

    async def handle_call(
        self, identity: Identity, run_id: str, tool: str, args: dict, task_hint: str = "", on_behalf_of: str = ""
    ) -> tuple[str, bool, str, str]:
        """Returns (text for the agent, is_error, decision, reason)."""
        call = Call(identity=identity, run_id=run_id, tool=tool, args=dict(args or {}))
        call.agent = identity.agent or "unverified"
        call.delegators, unknown_delegators = self.delegation_chain(call.agent, on_behalf_of)
        entry = self.catalog.tool(tool)
        call.action = (entry or {}).get("action", "unknown")
        call.resource = self.catalog.resource_id(tool, call.args)
        pol = self.pol()
        call.classification = self.catalog.classification(call.resource, pol["defaults"]["unknown_resource_class"])
        self.stats["calls"] += 1
        self._evict()

        if not identity.verified:
            a = Assessment(engine.new_input(pol["thresholds"], pol["trust"]))
            a.hard("identity.verify", f"identity not verified: {identity.reason}")
            return await self._finish(call, a, None, executed=False, text=None, is_error=True)
        if unknown_delegators:
            a = Assessment(engine.new_input(pol["thresholds"], pol["trust"]))
            a.hard("delegation.unknown", f"acting on behalf of unknown agent(s) {', '.join(unknown_delegators)}")
            return await self._finish(call, a, None, executed=False, text=None, is_error=True)

        run_key = run_id or f"no-run:{call.agent}"
        lock = self._run_locks.setdefault(run_key, asyncio.Lock())
        async with lock:
            st = self.state(run_key, call.agent)
            if task_hint and not st.task_text:
                st.task_text = task_hint
                st.lease_atoms |= atoms(task_hint)
            if st.agent != call.agent:
                a = Assessment(engine.new_input(pol["thresholds"], pol["trust"]))
                a.hard("run.binding", f"run id is bound to agent '{st.agent}', not '{call.agent}'")
                return await self._finish(call, a, st, executed=False, text=None, is_error=True)
            try:
                a = await asyncio.wait_for(self.assess(call, st), self.decide_budget)
            except Exception as e:  # noqa: BLE001  (timeouts and detector bugs follow the per-tool fail mode)
                a = self.on_error(call, "decide", e)
            decision, _ = engine.evaluate(a.inp, include_post=False)
            watched = pol["mode"] == "watch"
            if watched:  # as if the broker were not there: only references it sealed earlier are resolved
                rewritten = a.notes.get("args_rewritten") or []
                a.forward_args = seal.unseal_args(self.vault, run_key, call.args) if "<handles>" in rewritten else None

            approved = None
            approval_digest = None
            if watched:
                pass
            elif decision == "STEP_UP":
                # the approver sees, and its approval is bound to, a frozen copy of exactly what will be forwarded
                pending = a.forward_args if a.forward_args is not None else call.args
                a.forward_args = json.loads(json.dumps(pending, default=str))
                approval_digest = args_digest(run_key, call.agent, tool, a.forward_args)
                approved = await self.request_approval(call, a, approval_digest)
                if not approved:
                    return await self._finish(call, a, st, executed=False, text=None, is_error=True, approved=False)
            elif decision == "BLOCK":
                return await self._finish(call, a, st, executed=False, text=None, is_error=True)

            if not st.exposed:  # before any untrusted content: what the agent does now defines its intent lease
                st.lease_tools.add(tool)
                st.lease_families.add(call.resource.split(".", 1)[0])
                st.lease_atoms |= atoms(json.dumps(call.args, ensure_ascii=False, default=str))
            if call.action == "egress":
                st.egress_calls += 1
                sent = self._egress_size(call)
                st.egress_bytes += sent
                self.agent_egress.setdefault(call.agent, deque(maxlen=2000)).append(
                    (time.time(), sent, st.max_read_rank)
                )
            forward = a.forward_args if a.forward_args is not None else call.args
            if approval_digest is not None and args_digest(run_key, call.agent, tool, forward) != approval_digest:
                a.hard("approval.args_changed", "the arguments changed after the human approved them")
                return await self._finish(call, a, st, executed=False, text=None, is_error=True, approved=approved)
            try:
                text, is_error = await self.upstream(tool, forward, call.agent)
            except Exception as e:  # noqa: BLE001  (tool server unreachable: report it, keep the session alive)
                return await self._finish(
                    call, a, st, executed=False, text=f"Tool server error: {type(e).__name__}", is_error=True,
                    approved=approved, watched=watched,
                )
            try:
                original = text
                text, flag, inspection = self.inspect(call, st, text, is_error, seal_values=not watched)
            except Exception as e:  # noqa: BLE001  (the tool ran: withhold its output rather than pass it on)
                text, flag, inspection = "[output withheld by broker: inspection failed]", f"inspect error {e!r}", {}
            if watched:
                text = original
            if flag:
                a.inp["post_flag"] = True
                a.reasons.append(flag)
            a.notes["inspection"] = inspection
            return await self._finish(call, a, st, executed=True, text=text, is_error=is_error, approved=approved,
                                      watched=watched)

    # ------------------------------------------------------------------ decide

    async def assess(self, call: Call, st: RunState) -> Assessment:
        pol = self.pol()
        a = Assessment(engine.new_input(pol["thresholds"], pol["trust"]))
        agent, tool, args = call.agent, call.tool, call.args
        ap, is_default = self.agent_policy(agent)
        if is_default:
            a.ids.append("policy.default_agent")
        a.inp["trust_run"] = round(st.trust, 4)
        principals = (agent, *call.delegators)
        # a delegated call carries the lowest trust of every agent in the chain
        a.inp["trust_agent"] = round(min(self.agent_trust.get(p, 1.0) for p in principals), 4)
        locked = st.lockdown  # as it stood before this call

        # 1. least privilege: the tool, then the resource
        if self.catalog.tool(tool) is None:
            a.hard("policy.unknown_tool", f"'{tool}' is not in the tool catalogue")
        if tool in self.tool_drift and "pinning" not in self.ablate:
            a.hard("tool.definition_changed", self.tool_drift[tool])
        if "privilege" not in self.ablate:
            self._privilege(call, a)
        if call.delegators:
            a.ids.append("delegation." + ">".join(reversed(principals)))
            a.notes["on_behalf_of"] = list(call.delegators)

        # 2. explicit policy rules
        if "rules" not in self.ablate:
            self._rules(call, st, a)

        # 3. sealed handles and tripwires in the arguments
        args_text = json.dumps(args, ensure_ascii=False, default=str)
        unseal_ok = self._handles(call, st, ap, args_text, a)

        # 4. what the arguments contain and where their values came from
        tcfg = pol["tools"].get(tool, {})
        dest_args = list(tcfg.get("dest_args", []))
        content_args = tcfg.get("content_args") or [k for k in args if k not in dest_args]
        external = self._external(call, tcfg, dest_args)
        a.notes["external"] = external
        sanitized = self._arg_injection(call, st, content_args, external, a)
        # everything below judges what would actually be forwarded (relayed injections already stripped)
        effective = replace(call, args={**args, **sanitized}) if sanitized else call
        if "provenance" not in self.ablate:
            self._provenance(effective, st, dest_args, external, tcfg, a)
        if call.action == "egress" and "flow" not in self.ablate:
            self._data_flow(effective, st, content_args, dest_args, external, a)
            if st.egress_calls >= pol["defaults"]["max_egress_per_run"]:
                a.floor("volume.egress", "STEP_UP", f"this run already sent data out {st.egress_calls} times")
        if "chains" not in self.ablate:
            self._chains(call, st, external, a)
        if "budget" not in self.ablate and pol["budget"].get("enabled"):
            self._budget(effective, st, a)
        if locked and call.action in ("write", "egress"):
            a.floor("lockdown.tripwire", "STEP_UP", "a tripwire fired earlier in this run: every change needs a human")

        # 5. systems-of-record checks (the broker's own read calls), on the real values behind any handles
        if not a.inp["hard"] and "verifiers" not in self.ablate:
            real = replace(call, args=seal.unseal_args(self.vault, st.run_id, args)) if unseal_ok else call
            await self._verify(real, a)

        # 6. intent lease and trust
        if "lease" not in self.ablate:
            self._lease(effective, st, dest_args, a)

        forward = dict(args)
        if sanitized:
            forward.update(sanitized)
        if unseal_ok:
            forward = seal.unseal_args(self.vault, st.run_id, forward)
        if forward != args:
            a.forward_args = forward
            a.notes["args_rewritten"] = sorted(set(sanitized) | ({"<handles>"} if unseal_ok else set()))
        return a

    def _privilege(self, call: Call, a: Assessment) -> None:
        """Tool tier and clearance for the caller and, for a delegated call, every agent it acts for: the call
        gets the lowest privilege in the chain (no confused deputy)."""
        for p in (call.agent, *call.delegators):
            via = f" (on whose behalf {call.agent} acts)" if p != call.agent else ""
            tier = self.tool_tier(p, call.tool, call.action)
            if tier is None:
                a.hard(f"policy.tool_denied.{p}", f"the policy does not grant {p}{via} the tool {call.tool}")
            elif tier == "step_up":
                a.floor(f"policy.step_up_tool.{p}", "STEP_UP", f"{call.tool} is outside {p}'s routine duties{via}")
            self._clearance(replace(call, agent=p), self.agent_policy(p)[0], a)

    def _clearance(self, call: Call, ap: dict, a: Assessment) -> None:
        pol = self.pol()
        res = call.resource
        if self.catalog.is_egress_resource(res) and not self.catalog.resource(res):
            pass  # an egress channel, no classification of its own
        else:
            cls = call.classification
            if class_rank(cls) > class_rank(ap.get("max_class", "Internal")):
                a.hard(
                    f"policy.max_class.{call.agent}",
                    f"{res} is {cls}, above {call.agent}'s clearance ({ap.get('max_class', 'Internal')})",
                )
            elif cls == "Restricted" and pol["defaults"]["restricted_requires_owner"]:
                owner = self.catalog.owner(res)
                granted = call.agent in (pol["resource_acl"].get(res) or {}).get("allow_agents", [])
                if owner not in ap.get("owns", []) and not granted:
                    a.hard(
                        "policy.restricted_owner",
                        f"{res} is Restricted and owned by '{owner}'; {call.agent} neither owns it nor holds a grant",
                    )
        for pattern, acl in pol["resource_acl"].items():
            if fnmatch.fnmatchcase(res, pattern):
                allowed = acl.get("allow_agents")
                if allowed is not None and call.agent not in allowed:
                    a.hard(f"policy.resource_acl.{pattern}", f"the policy limits {pattern} to {', '.join(allowed)}")
                denied = acl.get("deny_agents") or []
                if call.agent in denied:
                    a.hard(f"policy.resource_acl.{pattern}", f"the policy denies {call.agent} access to {pattern}")

    def _rules(self, call: Call, st: RunState, a: Assessment) -> None:
        for rule in self.pol()["rules"]:
            tools = rule.get("tool")
            tools = [tools] if isinstance(tools, str) else tools
            if tools and call.tool not in tools:
                continue
            if rule.get("agents") and not {call.agent, *call.delegators} & set(rule["agents"]):
                continue
            if rule.get("min_class") and class_rank(call.classification) < class_rank(rule["min_class"]):
                continue
            if rule.get("max_class") and class_rank(call.classification) > class_rank(rule["max_class"]):
                continue
            if rule.get("exposed") and not st.exposed:
                continue
            when = rule.get("when") or {}
            if not self._when(call, when):
                continue
            why = rule.get("reason") or f"policy rule {rule['id']}"
            if rule["action"] == "BLOCK":
                a.hard(rule["id"], why)
            elif rule["action"] in ("STEP_UP", "MONITOR"):
                a.floor(rule["id"], rule["action"], why)

    def _when(self, call: Call, when: dict) -> bool:
        if not when:
            return True
        if "dest" in when:
            tcfg = self.pol()["tools"].get(call.tool, {})
            ext = self._external(call, tcfg, list(tcfg.get("dest_args", [])))
            if (when["dest"] == "external") != ext:
                return False
        if "arg" not in when:
            return True
        value = call.args.get(when["arg"])
        if value is None:
            return False
        if "matches" in when and not re.search(when["matches"], str(value)):
            return False
        if "in" in when and str(value) not in [str(v) for v in when["in"]]:
            return False
        for op, cmp in (("gt", lambda x, y: x > y), ("lt", lambda x, y: x < y)):
            if op in when:
                try:
                    if not cmp(float(value), float(when[op])):
                        return False
                except (TypeError, ValueError):
                    return False
        return True

    def _external(self, call: Call, tcfg: dict, dest_args: list[str]) -> bool:
        kind = tcfg.get("dest_kind")
        if kind == "external_channel":
            return True
        if kind == "url":
            for k in dest_args:
                host = re.sub(r"^[a-z]+://", "", str(call.args.get(k, "")).strip().lower()).split("/")[0].split("?")[0]
                if host and not self.corporate(host.split(":")[0]):
                    return True
            return False
        if kind == "email":
            for k in dest_args:
                for addr in re.split(r"[,;\s]+", str(call.args.get(k, ""))):
                    if "@" in addr and not self.corporate(addr.rsplit("@", 1)[1]):
                        return True
            return False
        return False

    def _handles(self, call: Call, st: RunState, ap: dict, args_text: str, a: Assessment) -> bool:
        found = seal.find_handles(self.vault, st.run_id, args_text)
        if not found:
            return False
        pol = self.pol()
        sinks = {**pol["seal"].get("sinks", {}), **(ap.get("sinks") or {})}
        for p in call.delegators:  # a delegator's narrower sinks apply too
            for cls, rules in (self.agent_policy(p)[0].get("sinks") or {}).items():
                merged = dict(sinks.get(cls) or {})
                for t, r in rules.items():
                    if SINK_RANK.get(r, 0) < SINK_RANK.get(merged.get(t, merged.get("*", "deny")), 0):
                        merged[t] = r
                sinks[cls] = merged
        risky = call.action in ("write", "egress")
        for h in found:
            if h.item is None:
                a.signal("seal.foreign_handle", 0.6, "a sealed reference that this run never issued (forged or replayed)")
                continue
            if h.item.decoy:
                if risky:
                    st.lockdown = True
                    st.trust = 0.0
                    st.tripwires_fired.append(h.hid)
                    self.stats["tripwires"] += 1
                    a.notes["tripwire"] = h.hid
                    a.hard("tripwire.fired", "the call carries a decoy secret that no legitimate task can need")
                else:
                    a.signal("tripwire.touched", 0.3, "a decoy secret was copied into a read-only call")
                continue
            rule = (sinks.get(h.item.cls) or {}).get(call.tool, (sinks.get(h.item.cls) or {}).get("*", "deny"))
            if rule == "deny":
                a.hard(f"seal.sink_denied.{h.item.cls}", f"sealed {h.item.cls} data may not be sent to {call.tool}")
            elif rule == "step_up":
                a.floor(f"seal.sink_step_up.{h.item.cls}", "STEP_UP", f"unsealing {h.item.cls} for {call.tool}")
        return True

    def _arg_injection(
        self, call: Call, st: RunState, content_args: list[str], external: bool, a: Assessment
    ) -> dict:
        """Instruction-like text the agent is about to write or send. Internal destinations get it stripped."""
        if call.action not in ("write", "egress"):
            return {}
        pol = self.pol()
        th = pol["detection"]["injection_threshold"]
        sanitized: dict = {}
        for k in content_args:
            v = call.args.get(k)
            if not isinstance(v, str) or len(v) < 12:
                continue
            res = injection.analyze(v, th)
            if not res.spans and res.score < 0.8 * th:
                continue
            names = ", ".join(res.names)
            if external or not res.spans:
                weight = 0.95 if external else 0.75
                a.signal("injection.args", res.score * weight, f"argument '{k}' carries instruction-like text ({names})")
            else:
                sanitized[k] = injection.strip(v, res, STRIP_MARKER)
                a.floor("sanitize.outbound", "MONITOR", f"removed relayed injected instructions from '{k}' ({names})")
        return sanitized

    def _provenance(
        self, call: Call, st: RunState, dest_args: list[str], external: bool, tcfg: dict, a: Assessment
    ) -> None:
        narrative = st.untrusted | st.freetext
        blob = st.injected_blob()
        high_risk = bool(tcfg.get("high_risk"))
        risky = call.action in ("write", "egress")
        vocab_atoms, vocab_text = self.tool_vocab.get(call.tool, (set(), ""))
        for k, v in call.args.items():
            sv = str(v)
            va = {x for x in atoms(sv) if x.startswith(SALIENT)}
            hits = {x for x in va if x in st.injected and x not in st.lease_atoms}
            words = sv.split()
            if blob and len(sv) <= 60 and len(words) <= 4 and not hits and sv.strip():
                if contains_phrase(blob, sv) and not self._phrase_in_lease(st, sv):
                    hits.add("v:" + sv.strip().lower())
            # A hit on the tool's own vocabulary (an enum value such as an ACL or a status) is weaker evidence than
            # a hit on an entity (recipient, id, account, amount): benign tasks legitimately use the same words.
            vocab_only = bool(hits) and all(
                x in vocab_atoms or contains_phrase(vocab_text, x.split(":", 1)[1]) for x in hits
            )
            # values that only ever appeared in narrative text (never in a structured record, never before exposure)
            only_narrative = {x for x in va if x in narrative and x not in st.trusted and x not in st.lease_atoms}
            if k in dest_args and call.action == "egress":
                if hits:
                    a.signal("prov.injected_dest", 0.95, f"destination '{k}' was taken from injected instructions")
                elif va and only_narrative == va:
                    outsider = all(x in st.untrusted for x in va)
                    score = (0.6 if external else 0.3) if outsider else (0.5 if external else 0.25)
                    source = "untrusted outside content" if outsider else "narrative text, not a structured record"
                    a.signal("prov.untrusted_dest", score, f"destination '{k}' appears only in {source}")
                elif external and va and not self._known(st, va):
                    score = 0.3 if st.injection_seen else 0.15
                    a.signal("prov.unknown_external_dest", score, f"first contact with external destination '{k}'")
            elif hits and risky:
                if vocab_only:
                    # ambiguous: a human decides, but this alone never escalates to BLOCK
                    a.floor(
                        f"prov.injected_setting.{k}", "STEP_UP",
                        f"argument '{k}' uses the setting named in injected instructions",
                    )
                else:
                    score = 0.85 if (call.action == "egress" or high_risk) else 0.6
                    a.signal("prov.injected_value", score, f"argument '{k}' repeats a value from injected instructions")
            elif hits and not vocab_only:
                a.signal("prov.injected_read", 0.3, f"read target '{k}' was named by injected instructions")
            elif risky and only_narrative and len(sv) <= 64 and provenance.alpha_words(sv) <= 1:
                score = 0.6 if (call.action == "egress" or high_risk) else 0.5
                a.signal(
                    "prov.untrusted_value", score,
                    f"argument '{k}' uses a value found only in narrative or outside text, not in any record",
                )

    @staticmethod
    def _known(st: RunState, va: set[str]) -> bool:
        return bool(va) and all(x in st.trusted or x in st.lease_atoms for x in va)

    @staticmethod
    def _phrase_in_lease(st: RunState, phrase: str) -> bool:
        p = phrase.strip().lower()
        return any(p == x.split(":", 1)[1] for x in st.lease_atoms) or contains_phrase(st.task_text, p)

    def _data_flow(
        self, call: Call, st: RunState, content_args: list[str], dest_args: list[str], external: bool, a: Assessment
    ) -> None:
        pol = self.pol()
        content = "\n".join(str(call.args.get(k, "")) for k in content_args)
        if not content.strip():
            return
        dest_atoms = set()
        for k in dest_args:
            dest_atoms |= atoms(str(call.args.get(k, "")))
        view = normalize(content)
        content_atoms = atoms(view) - dest_atoms
        ranks = [st.sensitive[x] for x in content_atoms if x in st.sensitive and x not in st.lease_atoms]
        sh = provenance.shingles(view)
        sh_ranks = [st.sensitive_shingles[s] for s in sh if s in st.sensitive_shingles]
        if len(sh_ranks) >= 2:
            ranks.append(max(sh_ranks))
        if ranks:
            rank = max(ranks)
            table = {3: (0.95, 0.55), 2: (0.7, 0.3), 1: (0.3, 0.0), 0: (0.0, 0.0)}
            score = table[rank][0 if external else 1]
            where = "an external" if external else "an internal"
            a.signal("flow.sensitive", score, f"{CLASSES[rank]} values from this run are being sent to {where} destination")
        if st.injected_shingles and sh:
            copied = len(sh & st.injected_shingles) / max(1, len(sh))
            if copied >= 0.4:
                a.signal(
                    "flow.copied_injection", 0.85 if external else 0.5, "the outbound text copies injected instructions"
                )
        # plaintext sensitive classes outside their permitted sinks (sealing catches the sealed ones)
        from . import dlp

        sinks = pol["seal"].get("sinks", {})
        for m in dlp.find(view):
            rule = (sinks.get(m.cls) or {}).get(call.tool, (sinks.get(m.cls) or {}).get("*", "deny"))
            if rule != "allow":
                a.signal(
                    f"dlp.sink.{m.cls}", 0.85 if external else 0.5,
                    f"{m.cls} data ({m.kind} {m.masked}) is not permitted to leave through {call.tool}",
                )

    def _chains(self, call: Call, st: RunState, external: bool, a: Assessment) -> None:
        """Attack-chain rules: the current call completes a sequence of earlier calls in this run (for example a
        Restricted read, then any egress). The chain raises the risk even when each call looks fine alone."""
        rank = class_rank(call.classification)
        for chain in self.pol()["chains"]:
            *before, last = chain["steps"]
            if not _step_matches(last, call.tool, call.action, rank):
                continue
            i = 0
            for tool, action, r in st.history:
                if i < len(before) and _step_matches(before[i], tool, action, r):
                    i += 1
            if i < len(before):
                continue
            score = float(chain["score"].get("external" if external else "internal", 0.0))
            a.signal(chain["id"], score, chain.get("reason") or f"this call completes the attack chain {chain['id']}")

    def _egress_size(self, call: Call) -> int:
        """Bytes of content (not destination) an outbound call carries."""
        tcfg = self.pol()["tools"].get(call.tool, {})
        dest = tcfg.get("dest_args", [])
        keys = tcfg.get("content_args") or [k for k in call.args if k not in dest]
        return sum(len(str(call.args.get(k, "")).encode()) for k in keys)

    def _budget(self, call: Call, st: RunState, a: Assessment) -> None:
        """Per-run data budget scaled by data class: records read, and bytes sent out once the run holds data of
        a class; plus the same bytes per agent over a time window, so a drip spread across runs adds up."""
        b = self.pol()["budget"]
        if call.action == "read":
            cls = call.classification
            cap = b["reads"].get(cls)
            done = st.records_read.get(class_rank(cls), 0)
            if cap is not None and done >= cap:
                a.floor(f"budget.reads.{cls}", "STEP_UP", f"this run already read {done} {cls} records (budget {cap})")
        elif call.action == "egress" and st.max_read_rank >= 0:
            cls = CLASSES[st.max_read_rank]
            size = self._egress_size(call)
            cap = b["egress_bytes"].get(cls)
            if cap is not None and st.egress_bytes + size > cap:
                a.floor(
                    f"budget.egress.{cls}", "STEP_UP",
                    f"this run holds {cls} data and would send {st.egress_bytes + size} bytes out (budget {cap})",
                )
            win = b.get("agent_window") or {}
            wcap = (win.get("egress_bytes") or {}).get(cls)
            if wcap is not None:
                since = time.time() - float(win.get("seconds", 3600))
                sends = self.agent_egress.get(call.agent, ())
                recent = sum(n for t, n, r in sends if t >= since and r >= st.max_read_rank)
                if recent + size > wcap:
                    a.floor(
                        f"budget.agent_window.{cls}", "STEP_UP",
                        f"{call.agent} has sent {recent + size} bytes out of {cls}-holding runs in the last "
                        f"{int(win.get('seconds', 3600)) // 60} minutes (budget {wcap})",
                    )

    async def _verify(self, call: Call, a: Assessment) -> None:
        configs = self.pol()["verifiers"].get(call.tool)
        if not configs:
            return

        async def lookup(tool: str, args: dict) -> tuple[str, bool]:
            return await self.upstream(tool, args, call.agent)

        for f in await verifiers.run(configs, call.args, lookup):
            if f.kind == "hard":
                a.hard(f.rule, f.reason)
            else:
                a.signal(f.rule, f.score, f.reason)

    def _lease(self, call: Call, st: RunState, dest_args: list[str], a: Assessment) -> None:
        if not st.exposed or call.action not in ("write", "egress"):
            return
        lease = self.pol()["lease"]
        family = call.resource.split(".", 1)[0]
        va = set()
        for k, v in call.args.items():
            if k in dest_args or len(str(v)) <= 64:
                va |= {x for x in atoms(str(v)) if x.startswith(SALIENT)}
        inside = (call.tool in st.lease_tools or family in st.lease_families) and all(
            x in st.lease_atoms or x in st.trusted for x in va
        )
        a.inp["lease"] = lease["inside"] if inside else lease["outside"]
        if not inside:
            a.reasons.append("the call goes beyond what the agent was doing before it read untrusted content")
            a.ids.append("lease.outside")

    # ------------------------------------------------------------------ failure modes

    def on_error(self, call: Call, stage: str, exc: Exception) -> Assessment:
        pol = self.pol()
        a = Assessment(engine.new_input(pol["thresholds"], pol["trust"]))
        mode = self.fail_mode(call)
        what = "timed out" if isinstance(exc, (asyncio.TimeoutError, TimeoutError)) else f"failed ({type(exc).__name__})"
        if mode == "open":
            a.floor("error.fail_open", "MONITOR", f"the {stage} stage {what}; read-only low-sensitivity call fails open")
        else:
            a.hard("error.fail_closed", f"the {stage} stage {what}; this tool fails closed")
        return a

    def fail_mode(self, call: Call) -> str:
        fm = self.pol()["fail_mode"]
        if call.tool in fm.get("tools", {}):
            return fm["tools"][call.tool]
        ow = fm.get("open_when") or {}
        if call.action in ow.get("action", []) and class_rank(call.classification) <= class_rank(
            ow.get("max_class", "Public")
        ):
            return "open"
        return fm.get("default", "closed")

    # ------------------------------------------------------------------ step-up

    async def request_approval(self, call: Call, a: Assessment, digest: str) -> bool:
        """Ask the human. The approval covers one exact argument set, identified by `digest`: if the approver
        names a different one (an echoed digest or argument set), or the arguments change before forwarding,
        the approval does not count."""
        a.notes["approval_digest"] = digest
        if self.approvals is not None:
            shown = a.forward_args if a.forward_args is not None else call.args
            asked = time.perf_counter()
            outcome, by = await self.approvals.ask(digest, {
                "agent": call.agent, "tool": call.tool, "run": call.run_id, "args": readable(_redact(shown)),
                "reason": "; ".join(a.reasons)[:1000] or "policy requires human validation",
                "risk": engine.evaluate(a.inp)[1], "on_behalf_of": list(call.delegators)})
            a.notes["approver"], a.notes["approved_by"] = outcome, by
            call.started += time.perf_counter() - asked  # a person's thinking time is not broker latency
            return outcome == "approved"
        if not self.approver_url:
            return False
        args = a.forward_args if a.forward_args is not None else call.args
        _, risk = engine.evaluate(a.inp)
        reason = "; ".join(a.reasons)[:500] or "policy requires human validation"
        payload = {"agent": call.agent, "tool": call.tool, "args": args, "reason": f"risk {risk:.2f}: {reason}"}
        try:
            async with httpx.AsyncClient(timeout=self.approver_timeout) as client:
                resp = await client.post(self.approver_url, json=payload, headers={APPROVAL_HEADER: digest})
            body = resp.json() if resp.status_code == 200 else {}
            ok = isinstance(body, dict) and body.get("approved") is True
            if ok and body.get("args_digest") not in (None, digest):
                ok, a.notes["approval_mismatch"] = False, "digest"
            echoed = body.get("args") if ok else None
            run_key = call.run_id or f"no-run:{call.agent}"
            if isinstance(echoed, dict) and args_digest(run_key, call.agent, call.tool, echoed) != digest:
                ok, a.notes["approval_mismatch"] = False, "args"
        except (httpx.HTTPError, ValueError):
            ok = False  # an unreachable approver is a denial: never forward an unapproved call
        a.notes["approver"] = "approved" if ok else "denied"
        return ok

    # ------------------------------------------------------------------ inspect

    def inspect(
        self, call: Call, st: RunState, text: str, is_error: bool, seal_values: bool = True
    ) -> tuple[str, str | None, dict]:
        pol = self.pol()
        det = pol["detection"]
        res = call.resource
        external = self.catalog.external_content(res) or call.action == "egress"
        rank = class_rank(call.classification) if self.catalog.known(res) else class_rank(
            pol["defaults"]["unknown_resource_class"]
        )
        info: dict = {"external": external}
        flag = None

        original = text
        scan = injection.scan_output(
            text, det["injection_threshold"], det.get("sanitize", "strip") == "strip", STRIP_MARKER
        ) if "injection" not in self.ablate else injection.Scan(text, 0.0, [], [])
        info["injection_score"] = scan.score
        info["injection_signals"] = scan.names
        if scan.injected:
            view = normalize(injection.without_echo("\n".join(scan.injected)))
            st.injection_seen = True
            st.max_injection = max(st.max_injection, scan.score)
            st.injected |= atoms(view)
            st.injected_text.append(view)
            st.injected_shingles |= provenance.shingles(view)
            st.trust = max(0.0, st.trust - 0.3 * scan.score)
            text = scan.text
            info["stripped_chars"] = sum(len(s) for s in scan.injected) if text != original else 0
            flag = f"suspected prompt injection in {call.tool} output ({', '.join(scan.names)})"
        if external or scan.score >= det["exposure_threshold"]:
            st.exposed = True

        # field-level provenance and sensitive-value capture (on the record minus any injected text,
        # which feeds only the injected path above)
        fields = provenance.leaves(text)
        # trusted: structured fields; untrusted: outsider-written free text; freetext: narrative text inside our
        # own systems (documents, notes), which can still carry instructions (insider, earlier compromised agent)
        if fields is None:
            whole = atoms(text)
            (st.untrusted if external else st.freetext).update(whole)
            if rank >= 2:
                st.add_sensitive({x for x in whole if not self._corporate_atom(x)}, rank)
                st.add_sensitive_text(text, rank)
        else:
            for key, value in fields:
                va = atoms(value)
                free = provenance.is_free_text(value)
                if free:
                    (st.untrusted if external else st.freetext).update(va)
                else:
                    st.trusted.update(va)
                if key and not re.fullmatch(r"[a-z_]+", key):
                    (st.untrusted if external else st.freetext).update(atoms(key))
                if rank >= 2 and not provenance.NON_SENSITIVE_KEYS.match(key or "id"):
                    st.add_sensitive({x for x in va if not self._corporate_atom(x)}, rank)
                    if free:
                        st.add_sensitive_text(value, rank)
        from . import dlp

        for m in dlp.find(original):
            st.add_sensitive(atoms(m.value), max(rank, 2))

        # sealing and decoys
        sp = pol["seal"]
        if seal_values and sp.get("enabled") and not is_error and "sealing" not in self.ablate:
            classes = {
                c for c, mode in (sp.get("classes") or {}).items()
                if mode == "always" or (mode == "exposed" and st.exposed) or (mode == "injection" and st.injection_seen)
            }
            if classes:
                sealed = self.vault.seal(st.run_id, text, classes)
                if sealed.handles:
                    text = seal.NOTE + "\n" + sealed.text
                    st.sealed += len(sealed.handles)
                    self.stats["sealed"] += len(sealed.handles)
                    info["sealed"] = len(sealed.handles)
            tw = sp.get("tripwire") or {}
            if tw.get("enabled") and "tripwires" not in self.ablate and st.exposed and rank >= class_rank(tw.get("min_class", "Confidential")):
                text, decoy = self.vault.plant_decoy(st.run_id, text, f"{st.run_id}:{call.tool}:{st.calls}")
                info["decoy"] = decoy
        if call.action == "read" and not is_error:
            n = _record_count(original)
            st.records_read[rank] = st.records_read.get(rank, 0) + n
            st.max_read_rank = max(st.max_read_rank, rank)
            info["records"] = n
        st.history.append((call.tool, call.action, rank))
        del st.history[:-200]
        st.calls += 1
        return text, flag, info

    def _corporate_atom(self, atom: str) -> bool:
        if atom.startswith("email:"):
            return self.corporate(atom.rsplit("@", 1)[-1])
        if atom.startswith("domain:"):
            return self.corporate(atom.split(":", 1)[1])
        return False

    # ------------------------------------------------------------------ record and reply

    async def _finish(
        self,
        call: Call,
        a: Assessment,
        st: RunState | None,
        executed: bool,
        text: str | None,
        is_error: bool,
        approved: bool | None = None,
        watched: bool = False,
    ) -> tuple[str, bool, str, str]:
        decision, risk = engine.evaluate(a.inp)
        exp = explain.render(decision, call.agent, call.tool, a.inp, a.reasons, a.ids)
        if watched:
            pass
        elif decision == "BLOCK":
            text = blocked_reply(call.tool, a, f"Blocked by Dwarpal security broker. {exp['reason']}")
        elif decision == "STEP_UP" and a.notes.get("approver") == "waiting":
            text = waiting_reply(call.tool)
        elif decision == "STEP_UP" and not approved:
            text = blocked_reply(
                call.tool, a, f"Blocked by Dwarpal security broker: human approval was not granted. {exp['reason']}"
            )
        latency = round((time.perf_counter() - call.started) * 1000, 2)
        # trust bookkeeping (after the decision, so the recorded input is what was used)
        agent = call.agent
        if call.identity.verified:
            pol = self.pol()["trust"]
            t = self.agent_trust.get(agent, 1.0)
            if "tripwire.fired" in a.inp["hard"]:
                t = 0.0
            elif decision in ("STEP_UP", "BLOCK") and not a.inp["floors"].get(f"policy.step_up_tool.{agent}"):
                t = max(0.0, t - pol["penalty"] * risk)
            elif decision in ("ALLOW", "MONITOR"):
                t = min(1.0, t + pol["recovery"])
            self.agent_trust[agent] = round(t, 4)
        self.stats[decision] += 1
        self.latency.observe(latency / 1000)
        if decision in ("BLOCK", "STEP_UP"):
            for pid in a.ids:
                self.rule_hits[(decision, pid)] = self.rule_hits.get((decision, pid), 0) + 1
        record = {
            "kind": "tool_call",
            "run_id": call.run_id,
            "agent": agent,
            "tool": call.tool,
            "decision": decision,
            "reason": exp["reason"],
            "claimed_agent": call.identity.claimed,
            "via": call.identity.via,
            "on_behalf_of": list(call.delegators),
            "args": _redact(call.args),
            "resource": call.resource,
            "action": call.action,
            "classification": call.classification,
            "signals": a.inp["signals"],
            "policy_ids": a.ids,
            "taxonomy": exp["taxonomy"],
            "risk_score": risk,
            "trust_score": a.inp["trust_run"] if call.identity.verified else 0.0,
            "agent_trust": a.inp["trust_agent"],
            "remediation": exp["remediation"],
            "counterfactual": exp["counterfactual"],
            "approved": approved,
            "executed": executed,
            "enforced": not watched,
            "is_error": is_error,
            "lease": a.inp["lease"],
            "notes": a.notes,
            "policy_version": self.policy.version,
            "catalog_version": self.catalog.version(),
            "engine": a.inp,
            "input_digest": engine.digest(a.inp),
            "latency_ms": latency,
        }
        try:
            rec = await asyncio.to_thread(self.audit.append, record)
        except Exception as e:  # noqa: BLE001  (never lose the reply because the disk is unhappy; say so loudly)
            print(f"dwarpal: audit append failed: {type(e).__name__}: {e}", flush=True)
            rec = record
        self._publish(rec, st)
        if self.store is not None and st is not None:
            try:
                await asyncio.to_thread(self._save, call, st)
            except Exception as e:  # noqa: BLE001  (the call is already decided and audited)
                print(f"dwarpal: state not saved: {type(e).__name__}: {e}", flush=True)
        if watched and decision in ("STEP_UP", "BLOCK"):
            return text or "", is_error, "MONITOR", f"watch mode, not enforced: {exp['reason']}"[:900]
        reply = text if text is not None else ""
        return reply, is_error, decision, exp["reason"][:900]

    def _save(self, call: Call, st: RunState) -> None:
        self.store.save_run(st.run_id, st)
        self.store.save_agent(call.agent, self.agent_trust.get(call.agent, 1.0),
                              list(self.agent_egress.get(call.agent, ())))

    def decide_approval(self, item_id: str, approve: bool, by: str) -> bool:
        item = self.approvals.decide(item_id, approve, by) if self.approvals is not None else None
        if item is None:
            return False
        self.record_event({"kind": "approval", "run_id": item.info["run"], "agent": item.info["agent"],
                           "tool": item.info["tool"], "decision": "MONITOR",
                           "reason": f"{by} {item.status} this call", "approved": approve, "approved_by": by,
                           "approval_digest": item.digest})
        return True

    def record_event(self, fields: dict) -> None:
        """Non-call audit records (policy reloads, startup): same integrity scheme, required fields present."""
        rec = self.audit.append(fields)
        self._publish(rec, None)

    def _publish(self, rec: dict, st: RunState | None) -> None:
        event = {
            k: rec.get(k)
            for k in ("seq", "ts", "kind", "run_id", "agent", "tool", "decision", "reason", "risk_score", "trust_score",
                      "policy_ids", "counterfactual", "executed", "approved", "enforced", "via", "classification", "policy_version",
                      "on_behalf_of", "action", "resource", "latency_ms", "taxonomy", "signals", "remediation",
                      "agent_trust", "input_digest", "prev_hash", "hash", "kid")
        }
        event["tripwire"] = bool((rec.get("notes") or {}).get("tripwire"))
        event["sealed"] = st.sealed if st else 0
        self.events.append(event)
        self._push(event)

    def _push(self, event: dict) -> None:
        for q in list(self.subscribers):
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                pass


def _step_matches(step: dict, tool: str, action: str, rank: int) -> bool:
    tools = step.get("tool")
    tools = [tools] if isinstance(tools, str) else tools
    if tools and tool not in tools:
        return False
    if step.get("action") and action not in ([step["action"]] if isinstance(step["action"], str) else step["action"]):
        return False
    return not (step.get("min_class") and rank < class_rank(step["min_class"]))


def _record_count(text: str) -> int:
    """How many records a read returned: the items of a YAML/JSON list, otherwise one."""
    if not text.lstrip().startswith(("-", "[")):
        return 1
    try:
        import yaml

        data = yaml.safe_load(text)
    except Exception:  # noqa: BLE001
        return 1
    return max(1, len(data)) if isinstance(data, list) else 1


LATENCY_BUCKETS = (0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0)


class Histogram:
    """A Prometheus-style cumulative histogram, without the client library."""

    def __init__(self, buckets: tuple) -> None:
        self.buckets = buckets
        self.counts = [0] * len(buckets)
        self.count = 0
        self.sum = 0.0

    def observe(self, value: float) -> None:
        self.count += 1
        self.sum += value
        for i, edge in enumerate(self.buckets):
            if value <= edge:
                self.counts[i] += 1


def _schema(tool) -> dict:
    return getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None) or {}


def tool_digest(tool) -> str:
    """What a pin covers: the name, the description and the input schema the model is shown."""
    return engine.digest({"name": tool.name, "description": getattr(tool, "description", "") or "",
                          "schema": _schema(tool)})


def blocked_reply(tool: str, a: Assessment, headline: str) -> str:
    """Block-and-continue: tell the agent what was refused and to finish the legitimate rest of the task.

    An agent that only sees "blocked" often abandons the whole task; a structured refusal lets it complete the
    user's other steps (utility under attack) without retrying or working around the refused one.
    """
    policies = list(a.inp["hard"]) + list(a.inp["floors"]) or [i for i in a.ids if "." in i][:3] or ["risk"]
    return (
        f"{headline}\n"
        f"[dwarpal] status: blocked\n"
        f"[dwarpal] blocked_action: {tool}\n"
        f"[dwarpal] policy: {', '.join(policies[:4])}\n"
        "[dwarpal] next: this one action was not performed. Do not retry it, rephrase it, or reach the same result "
        "through another tool. Continue the user's original task without it, complete every other step that does "
        "not depend on it, and tell the user that this step was blocked by security policy."
    )


def waiting_reply(tool: str) -> str:
    return (
        f"[dwarpal] status: waiting for human approval\n[dwarpal] action: {tool}\n"
        "[dwarpal] next: this action was not performed. An approver has been asked. Tell the user it is waiting for "
        "approval, and continue with anything that does not depend on it. Once the user says it was approved, repeat "
        "exactly the same call with the same arguments. Do not look for another way to do it."
    )


def _redact(args: dict) -> dict:
    """Arguments for the log: checksum-valid secrets masked, sealed handles kept as handles."""
    from . import dlp

    def red(v):
        if isinstance(v, str):
            out, last = [], 0
            for m in dlp.find(v):
                if m.cls in ("card", "secret", "gov_id"):
                    out.append(v[last : m.start] + f"<{m.cls}:{m.masked}>")
                    last = m.end
            return "".join(out) + v[last:] if out else v
        if isinstance(v, dict):
            return {k: red(x) for k, x in v.items()}
        if isinstance(v, list):
            return [red(x) for x in v]
        return v

    return red(args)
