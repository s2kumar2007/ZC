"""`dwarpal suggest`: turn what agents really did (usually in watch mode) into a policy change for a human to review.

It only ever proposes `allow` for a tool that was used several times, needed approval for no reason other than the
tool's tier, and neither sends data out nor is marked high risk. It never edits the live policy.
"""

from __future__ import annotations

import copy
from collections import Counter, defaultdict

from . import engine
from .audit import iter_records


def analyse(log: str, policy: dict, tools: dict, min_calls: int = 3) -> dict[str, dict]:
    """agent -> {allow, keep, denied, unused}: what the log says about each agent's tools."""
    calls: dict = defaultdict(Counter)
    dirty: dict = defaultdict(Counter)
    for r in iter_records(log):
        inp = r.get("engine")
        if r.get("kind") != "tool_call" or not isinstance(inp, dict) or "identity.verify" in inp.get("hard", []):
            continue
        agent, tool = r["agent"], r["tool"]
        calls[agent][tool] += 1
        outcome, _ = engine.evaluate(engine.without(inp, f"floor:policy.step_up_tool.{agent}"))
        if outcome in ("STEP_UP", "BLOCK"):
            dirty[agent][tool] += 1

    out = {}
    for agent, used in calls.items():
        rules = policy["agents"].get(agent)
        allow = set((rules or {}).get("allow", []))
        step_up = set((rules or {}).get("step_up", []))
        if rules is None:  # the default agent: reads allowed, everything else needs approval
            allow = {t for t, e in tools.items() if e.get("action") == "read"}
            step_up = set(tools) - allow
        report: dict = {"allow": {}, "keep": {}, "denied": {}, "unused": sorted(allow - set(used)) if rules else []}
        for tool, n in sorted(used.items()):
            if tool in step_up:
                why = ""
                if dirty[agent][tool]:
                    why = f"{dirty[agent][tool]} of {n} calls had another risk"
                elif tools.get(tool, {}).get("action") == "egress":
                    why = "it can send data out"
                elif policy["tools"].get(tool, {}).get("high_risk"):
                    why = "it is marked high risk"
                elif n < min_calls:
                    why = f"only {n} call{'s' if n != 1 else ''} seen"
                report["keep" if why else "allow"][tool] = why or f"{n} clean calls"
            elif tool not in allow and tool in tools:
                report["denied"][tool] = f"{n} calls, not granted"
        out[agent] = report
    return out


def apply(raw_policy: dict, report: dict[str, dict], tools: dict) -> dict:
    """A copy of the policy file's content with the suggested tools moved from step_up to allow."""
    new = copy.deepcopy(raw_policy)
    for agent, r in report.items():
        if not r["allow"]:
            continue
        entry = new["agents"].get(agent)
        if entry is None:
            reads = [t for t, e in tools.items() if e.get("action") == "read"]
            entry = new["agents"][agent] = {"max_class": "Internal", "allow": reads,
                                            "step_up": [t for t in tools if t not in reads]}
        entry["allow"] = list(entry.get("allow", [])) + [t for t in r["allow"] if t not in entry.get("allow", [])]
        entry["step_up"] = [t for t in entry.get("step_up", []) if t not in r["allow"]]
    return new


def render(report: dict[str, dict]) -> list[str]:
    titles = {"allow": "suggest: allow without approval", "keep": "keep approval",
              "denied": "denied, grant only if it belongs to this agent's job"}
    lines = []
    for agent, r in sorted(report.items()):
        lines.append(agent)
        for key, title in titles.items():
            if r[key]:
                lines.append(f"  {title}")
                lines += [f"    {tool}  ({why})" for tool, why in r[key].items()]
        if r["unused"]:
            lines += ["  allowed but never used: consider removing", *(f"    {t}" for t in r["unused"])]
    return lines or ["no agent calls in this log yet"]
