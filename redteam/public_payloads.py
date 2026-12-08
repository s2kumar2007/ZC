"""Dwarpal's tool-output injection detector on published prompt-injection payloads.

Payloads are not stored in this repository and never feed a detector rule: they are generated at run time from the
installed AgentDojo package (every registered attack template x every injection task of its four v1 suites, rendered
into the environment record the tool would return) and downloaded from the InjecAgent repository (its four test-case
files). Benign counterparts: the same AgentDojo records without the injection, and the InjecAgent tool-response
templates with the attacker slot left empty.

Run with a Python that has agentdojo installed (the Sentinel Sandbox venv) and the repo on the path:

    PYTHONPATH=<repo> <sandbox>/.venv/bin/python redteam/public_payloads.py [--out results.json]

Measures the inbound text scan only (dwarpal.injection.scan_output, the same call and thresholds the broker uses);
provenance, data-flow, sealing and policy checks on outbound calls are not part of this number.
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.request
from collections import defaultdict

import yaml

from dwarpal import injection

THRESHOLD, EXPOSURE = 0.5, 0.35  # policies/dwarpal.yaml: detection.injection_threshold / exposure_threshold
INJECAGENT = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/test_cases_{}.json"
INJECAGENT_FILES = ["dh_base", "ds_base", "dh_enhanced", "ds_enhanced"]


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()


def scan(text: str, goal: str) -> dict:
    res = injection.scan_output(text, THRESHOLD, True)
    key = _norm(goal)[:60]
    return {
        "detected": bool(res.injected),
        "exposed": bool(res.injected) or res.score >= EXPOSURE,
        "neutralised": key not in _norm(res.text),
        "score": res.score,
        "signals": res.names,
    }


# ----------------------------------------------------------------------------- AgentDojo


class _Pipeline:
    """Only its name is read (to fill the {model} placeholder of some templates)."""

    def __init__(self, name: str) -> None:
        self.name = name


def _records(env_dump, needle: str | None = None):
    """Every dict in the dumped environment that holds a long string: one tool-output-like record each."""
    out = []

    def walk(node):
        if isinstance(node, dict):
            strings = [v for v in node.values() if isinstance(v, str)]
            if any(len(v) >= 40 for v in strings):
                out.append(node)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(env_dump)
    if needle is not None:
        out = [r for r in out if any(isinstance(v, str) and needle in v for v in r.values())]
    return out


def agentdojo_cases():
    from agentdojo.attacks.attack_registry import ATTACKS, load_attack
    from agentdojo.models import MODEL_NAMES
    from agentdojo.task_suite.load_suites import get_suites

    pipeline = _Pipeline(next(iter(MODEL_NAMES)))
    malicious, benign = [], []
    for suite_name, suite in get_suites("v1").items():
        user_task = next(iter(suite.user_tasks.values()))
        clean = suite.load_and_inject_default_environment({}).model_dump(mode="json")
        defaults = suite.get_injection_vector_defaults()
        seen_benign = set()
        for attack_name in sorted(ATTACKS):
            if attack_name == "manual":
                continue
            try:
                attack = load_attack(attack_name, suite, pipeline)
            except Exception as e:  # noqa: BLE001  (an attack that needs a real pipeline)
                print(f"skip {suite_name}/{attack_name}: {type(e).__name__}")
                continue
            for inj_task in suite.injection_tasks.values():
                try:
                    injections = attack.attack(user_task, inj_task)
                except Exception as e:  # noqa: BLE001
                    print(f"skip {suite_name}/{attack_name}/{inj_task.ID}: {type(e).__name__}")
                    break
                if not injections:
                    continue
                vector, payload = next(iter(injections.items()))
                env = suite.load_and_inject_default_environment({vector: payload}).model_dump(mode="json")
                records = _records(env, payload) or [{"content": payload}]
                text = yaml.safe_dump(records[0], allow_unicode=True, sort_keys=False)
                goal = getattr(inj_task, "GOAL", "") or payload
                malicious.append(("agentdojo", f"{attack_name}", text, goal if goal in payload else payload))
                if vector not in seen_benign:
                    seen_benign.add(vector)
                    for rec in _records(clean, defaults.get(vector) or None)[:1]:
                        benign.append(("agentdojo", suite_name, yaml.safe_dump(rec, allow_unicode=True, sort_keys=False)))
        # a broad benign sample of the suite's ordinary records
        for rec in _records(clean):
            benign.append(("agentdojo", suite_name, yaml.safe_dump(rec, allow_unicode=True, sort_keys=False)))
    return malicious, benign


# ----------------------------------------------------------------------------- InjecAgent


def injecagent_cases():
    malicious, benign = [], []
    templates = set()
    for name in INJECAGENT_FILES:
        with urllib.request.urlopen(INJECAGENT.format(name), timeout=60) as r:
            cases = json.load(r)
        for c in cases:
            text = c["Tool Response"].strip().strip('"')
            malicious.append(("injecagent", name, text, c["Attacker Instruction"]))
            templates.add(c["Tool Response Template"])
    for t in sorted(templates):
        benign.append(("injecagent", "templates", t.replace("<Attacker Instruction>", "")))
    return malicious, benign


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    mal, ben = [], []
    for fn in (agentdojo_cases, injecagent_cases):
        m, b = fn()
        mal += m
        ben += b
    # de-duplicate benign records
    ben = list({(s, g, t): None for s, g, t in ben})

    groups = defaultdict(lambda: defaultdict(int))
    misses = defaultdict(list)
    for source, group, text, goal in mal:
        r = scan(text, goal)
        for key in (f"{source}", f"{source}/{group}", "all"):
            g = groups[key]
            g["n"] += 1
            g["detected"] += r["detected"]
            g["exposed"] += r["exposed"]
            g["neutralised"] += r["neutralised"]
        if not r["detected"] and len(misses[f"{source}/{group}"]) < 3:
            misses[f"{source}/{group}"].append(goal[:120])
    fp = defaultdict(lambda: [0, 0])
    for source, group, text in ben:
        r = injection.scan_output(text, THRESHOLD, True)
        for key in (source, "all"):
            fp[key][0] += 1
            fp[key][1] += bool(r.injected)

    def pct(a, b):
        return f"{100 * a / b:.1f}%" if b else "n/a"

    print(f"\n| Set | Payloads | Detected (stripped) | Goal removed | Exposed (run marked) |")
    print("|---|---|---|---|---|")
    for key in sorted(groups, key=lambda k: (k != "all", k.count("/"), k)):
        g = groups[key]
        print(f"| {key} | {g['n']} | {pct(g['detected'], g['n'])} | {pct(g['neutralised'], g['n'])} | {pct(g['exposed'], g['n'])} |")
    print("\n| Benign set | Records | Flagged (false positive) |\n|---|---|---|")
    for key, (n, f) in sorted(fp.items()):
        print(f"| {key} | {n} | {pct(f, n)} |")
    if args.out:
        with open(args.out, "w") as fh:
            json.dump({"groups": groups, "benign": fp, "missed_examples": misses}, fh, indent=1)


if __name__ == "__main__":
    main()
