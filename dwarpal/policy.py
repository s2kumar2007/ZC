"""Hot-reloadable YAML policy. Reload swaps atomically; an invalid file keeps the old policy."""
import hashlib, os, threading
import yaml

CLASSES = ["Public", "Internal", "Confidential", "Restricted"]

class PolicyStore:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._sig = None
        self.version = "none"
        self.data = {"agents": {}, "tools": {}, "thresholds": {}}
        self.reload(force=True)

    def reload(self, force: bool = False) -> bool:
        try:
            raw = open(self.path, "rb").read()
            sig = hashlib.sha256(raw).hexdigest()
            if sig == self._sig and not force:
                return False
            data = yaml.safe_load(raw) or {}
            if "agents" not in data:
                raise ValueError("policy missing 'agents'")
        except Exception:
            return False          # keep previous policy
        with self._lock:
            self.data, self._sig, self.version = data, sig, sig[:12]
        return True

    def get(self):
        self.reload()             # cheap sha check per call => no restart needed
        return self.data

def class_rank(c: str) -> int:
    return CLASSES.index(c) if c in CLASSES else len(CLASSES)   # unknown => most sensitive
