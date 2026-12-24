"""Hot-reloaded, human-readable YAML policy.

The file is checked for changes at most every `check_interval` seconds (a stat call); a changed file is parsed,
validated and swapped in atomically. An invalid file never replaces the last good policy. Every reload attempt,
successful or not, is reported to `on_reload` so it lands in the audit trail.
"""

from __future__ import annotations

import copy
import hashlib
import re
import threading
import time
from collections.abc import Callable
from pathlib import Path

import yaml

from .catalog import CLASSES

MODES = ("enforce", "watch")
ACTIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")

DEFAULTS: dict = {
    # watch: decide and record everything, but refuse and change nothing (except unidentified callers)
    "mode": "enforce",
    "thresholds": {"monitor": 0.25, "step_up": 0.5, "block": 0.8},
    "defaults": {
        "unknown_resource_class": "Internal",
        "corporate_domains": [],
        "restricted_requires_owner": True,
        "max_egress_per_run": 6,
    },
    "trust": {"penalty": 0.15, "recovery": 0.02, "run_weight": 0.3, "agent_weight": 0.2, "agent_cap": 0.15},
    "lease": {"inside": -0.1, "outside": 0.15},
    "detection": {"injection_threshold": 0.5, "exposure_threshold": 0.35, "sanitize": "strip"},
    "seal": {"enabled": True, "classes": {}, "sinks": {}, "tripwire": {"enabled": True, "min_class": "Confidential"}},
    "fail_mode": {"default": "closed", "open_when": {"action": ["read"], "max_class": "Internal"}, "tools": {}},
    "tools": {},
    "agents": {},
    "default_agent": {"max_class": "Internal", "allow_actions": ["read"], "step_up_actions": ["write", "egress"]},
    "resource_acl": {},
    "rules": [],
    "verifiers": {},
    # per-run data budget, scaled by the highest class the run has read: records read per class, and bytes sent
    # out; agent_window bounds the same bytes across runs (slow drip). Over budget: a human decides (STEP_UP).
    "budget": {
        "enabled": True,
        "reads": {"Public": 1000, "Internal": 300, "Confidential": 60, "Restricted": 25},
        "egress_bytes": {"Public": 1000000, "Internal": 200000, "Confidential": 20000, "Restricted": 8000},
        "agent_window": {"seconds": 3600, "egress_bytes": {"Confidential": 60000, "Restricted": 20000}},
    },
    # attack chains: sequences of calls in one run that are riskier together than each call alone
    "chains": [],
}


class PolicyError(ValueError):
    pass


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def validate(data: dict) -> dict:
    """Return the policy merged over defaults, or raise PolicyError naming the first problem."""
    if not isinstance(data, dict):
        raise PolicyError("policy must be a YAML mapping")
    if not isinstance(data.get("agents"), dict) or not data["agents"]:
        raise PolicyError("policy needs an 'agents' mapping with at least one agent")
    pol = _merge(DEFAULTS, data)
    if pol["mode"] not in MODES:
        raise PolicyError(f"mode must be one of {MODES}")
    th = pol["thresholds"]
    if not 0 <= th["monitor"] <= th["step_up"] <= th["block"] <= 1:
        raise PolicyError("thresholds must satisfy 0 <= monitor <= step_up <= block <= 1")
    for name, agent in pol["agents"].items():
        if not isinstance(agent, dict):
            raise PolicyError(f"agents.{name} must be a mapping")
        if agent.get("max_class", "Internal") not in CLASSES:
            raise PolicyError(f"agents.{name}.max_class must be one of {CLASSES}")
        for key in ("allow", "step_up", "owns"):
            if not isinstance(agent.get(key, []), list):
                raise PolicyError(f"agents.{name}.{key} must be a list")
    seen: set[str] = set()
    for i, rule in enumerate(pol["rules"]):
        rid = rule.get("id") if isinstance(rule, dict) else None
        if not rid:
            raise PolicyError(f"rules[{i}] needs an id")
        if rid in seen:
            raise PolicyError(f"duplicate rule id {rid}")
        seen.add(rid)
        if rule.get("action") not in ACTIONS:
            raise PolicyError(f"rule {rid}: action must be one of {ACTIONS}")
        when = rule.get("when") or {}
        if "matches" in when:
            try:
                re.compile(when["matches"])
            except re.error as e:
                raise PolicyError(f"rule {rid}: bad regex: {e}") from e
        if rule.get("min_class") and rule["min_class"] not in CLASSES:
            raise PolicyError(f"rule {rid}: min_class must be one of {CLASSES}")
    for i, chain in enumerate(pol["chains"]):
        cid = chain.get("id") if isinstance(chain, dict) else None
        if not cid or cid in seen:
            raise PolicyError(f"chains[{i}] needs a unique id")
        seen.add(cid)
        steps = chain.get("steps")
        if not isinstance(steps, list) or len(steps) < 2 or not all(isinstance(s, dict) for s in steps):
            raise PolicyError(f"chain {cid}: steps must be a list of at least two mappings")
        for s in steps:
            if s.get("min_class") and s["min_class"] not in CLASSES:
                raise PolicyError(f"chain {cid}: min_class must be one of {CLASSES}")
        score = chain.get("score")
        if not isinstance(score, dict) or not all(0 <= float(v) <= 1 for v in score.values()):
            raise PolicyError(f"chain {cid}: score must map internal/external to numbers in [0, 1]")
    b = pol["budget"]
    for key in ("reads", "egress_bytes"):
        _class_limits(b.get(key), f"budget.{key}")
    _class_limits((b.get("agent_window") or {}).get("egress_bytes"), "budget.agent_window.egress_bytes")
    for res, acl in pol["resource_acl"].items():
        if not isinstance(acl, dict) or not isinstance(acl.get("allow_agents", []), list):
            raise PolicyError(f"resource_acl.{res} must be a mapping with an allow_agents list")
    return pol


def _class_limits(limits, where: str) -> None:
    if not isinstance(limits, dict):
        raise PolicyError(f"{where} must map data classes to limits")
    for cls, n in limits.items():
        if cls not in CLASSES or not isinstance(n, (int, float)) or n < 0:
            raise PolicyError(f"{where}.{cls}: class must be one of {CLASSES} and the limit a number >= 0")


class PolicyStore:
    def __init__(
        self,
        path: str,
        on_reload: Callable[[dict], None] | None = None,
        check_interval: float = 0.5,
    ) -> None:
        self.path = Path(path)
        self.on_reload = on_reload
        self.check_interval = check_interval
        self._lock = threading.Lock()
        self._stat: tuple[int, int] | None = None
        self._checked = 0.0
        self.data: dict = {}
        self.version = "none"
        self.loaded_at = 0.0
        self.last_error = ""
        self.reloads = 0
        if not self.reload(force=True):
            raise PolicyError(f"cannot load policy {self.path}: {self.last_error}")

    def reload(self, force: bool = False) -> bool:
        """Re-read the file if it changed. Returns True when a new policy was swapped in."""
        with self._lock:
            try:
                st = self.path.stat()
                stat = (st.st_mtime_ns, st.st_size)
                if not force and stat == self._stat:
                    return False
                raw = self.path.read_bytes()
                digest = hashlib.sha256(raw).hexdigest()
                self._stat = stat
                if not force and digest[:12] == self.version:
                    return False
                pol = validate(yaml.safe_load(raw) or {})
            except (OSError, yaml.YAMLError, PolicyError) as e:
                self.last_error = f"{type(e).__name__}: {e}"
                event = {"ok": False, "error": self.last_error, "kept_version": self.version}
                ok = False
            else:
                old = self.version
                self.data, self.version, self.loaded_at = pol, digest[:12], time.time()
                self.last_error = ""
                self.reloads += 1
                event = {"ok": True, "version": self.version, "previous": old, "sha256": digest}
                ok = True
        if self.on_reload is not None:
            try:
                self.on_reload(event)
            except Exception:  # noqa: BLE001  (auditing a reload must never break policy loading)
                pass
        return ok

    def get(self) -> dict:
        now = time.monotonic()
        if now - self._checked >= self.check_interval:
            self._checked = now
            self.reload()
        return self.data
