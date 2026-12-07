"""The decision engine: a pure, deterministic function of a recorded input.

Everything the broker learned about a call (hard-rule hits, signal scores, policy floors, trust, lease) is reduced
to one JSON-serialisable EngineInput. evaluate() maps it to one of four outcomes. Because the function is pure:

  - the audit log stores the input next to the outcome, and `dwarpal verify --replay` re-runs it to prove that
    each recorded decision is the one the engine makes (a hand-edited outcome shows up as a decision mismatch);
  - counterfactual explanations re-run it with one factor removed at a time, which tells an analyst exactly
    what would have to change for a different outcome.

    risk = min(1, max(signals) + w_run*(1-trust_run) + min(cap, w_agent*(1-trust_agent)) + lease)
    risk = max(risk, floor)       policy rules that demand at least MONITOR or STEP_UP
    any hard rule                 -> BLOCK, risk 1.0
"""

from __future__ import annotations

import hashlib
import json

ORDER = {"ALLOW": 0, "MONITOR": 1, "STEP_UP": 2, "BLOCK": 3}
ENGINE_VERSION = 1


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(inp: dict) -> str:
    return hashlib.sha256(canon(inp)).hexdigest()


def new_input(thresholds: dict, weights: dict) -> dict:
    return {
        "v": ENGINE_VERSION,
        "hard": [],  # rule ids that force BLOCK
        "signals": {},  # name -> score in [0, 1]
        "floors": {},  # rule id -> MONITOR | STEP_UP
        "trust_run": 1.0,
        "trust_agent": 1.0,
        "lease": 0.0,
        "thresholds": dict(thresholds),
        "weights": dict(weights),
        "post_flag": False,  # set after execution when the output was flagged
    }


def _outcome(risk: float, th: dict) -> str:
    if risk >= th["block"]:
        return "BLOCK"
    if risk >= th["step_up"]:
        return "STEP_UP"
    if risk >= th["monitor"]:
        return "MONITOR"
    return "ALLOW"


def evaluate(inp: dict, include_post: bool = True) -> tuple[str, float]:
    th = inp["thresholds"]
    if inp.get("hard"):
        return "BLOCK", 1.0
    w = inp.get("weights", {})
    base = max(inp.get("signals", {}).values(), default=0.0)
    trust_term = w.get("run", 0.3) * (1 - inp.get("trust_run", 1.0))
    trust_term += min(w.get("agent_cap", 0.15), w.get("agent", 0.2) * (1 - inp.get("trust_agent", 1.0)))
    risk = base + trust_term + inp.get("lease", 0.0)
    risk = round(min(1.0, max(0.0, risk)), 4)
    floor_key = {"MONITOR": "monitor", "STEP_UP": "step_up"}
    for level in inp.get("floors", {}).values():
        if level in floor_key:
            risk = max(risk, th[floor_key[level]])
    outcome = _outcome(risk, th)
    if include_post and inp.get("post_flag") and outcome == "ALLOW":
        outcome = "MONITOR"
    return outcome, risk


def factors(inp: dict) -> list[str]:
    out = [f"hard:{h}" for h in inp.get("hard", [])]
    out += [f"floor:{k}" for k in inp.get("floors", {})]
    out += [f"signal:{k}" for k, v in sorted(inp.get("signals", {}).items(), key=lambda kv: -kv[1]) if v > 0]
    if inp.get("lease", 0) > 0:
        out.append("lease")
    if inp.get("trust_run", 1.0) < 1.0:
        out.append("trust_run")
    if inp.get("trust_agent", 1.0) < 1.0:
        out.append("trust_agent")
    if inp.get("post_flag"):
        out.append("post_flag")
    return out


def without(inp: dict, factor: str) -> dict:
    new = json.loads(json.dumps(inp))
    kind, _, name = factor.partition(":")
    if kind == "hard":
        new["hard"] = [h for h in new["hard"] if h != name]
    elif kind == "floor":
        new["floors"].pop(name, None)
    elif kind == "signal":
        new["signals"].pop(name, None)
    elif factor == "lease":
        new["lease"] = 0.0
    elif factor == "trust_run":
        new["trust_run"] = 1.0
    elif factor == "trust_agent":
        new["trust_agent"] = 1.0
    elif factor == "post_flag":
        new["post_flag"] = False
    return new


def counterfactuals(inp: dict) -> dict:
    """Which single factors flip the outcome, and a small set that would make the call ALLOW."""
    current, _ = evaluate(inp)
    singles = []
    for f in factors(inp):
        outcome, _ = evaluate(without(inp, f))
        if ORDER[outcome] < ORDER[current]:
            singles.append({"factor": f, "outcome": outcome})
    to_allow: list[str] = []
    probe = inp
    if current != "ALLOW":
        for f in factors(inp):
            probe = without(probe, f)
            to_allow.append(f)
            if evaluate(probe)[0] == "ALLOW":
                break
    return {"from": current, "singles": singles, "to_allow": to_allow if current != "ALLOW" else []}
