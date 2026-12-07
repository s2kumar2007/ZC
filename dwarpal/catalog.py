"""The Sentinel catalogue: agent identities, resource classifications and the tool-to-resource map.

Read from $SENTINEL_CATALOG_DIR and re-read whenever a file changes on disk, so judges can rotate tokens,
onboard an agent or reclassify a resource while the broker runs (broker contract, section 9).
"""

from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path

import yaml

CLASSES = ("Public", "Internal", "Confidential", "Restricted")


def class_rank(name: str | None) -> int:
    """Public=0 .. Restricted=3. Anything unknown ranks as the most sensitive."""
    return CLASSES.index(name) if name in CLASSES else len(CLASSES) - 1


class Catalog:
    def __init__(self, directory: str | os.PathLike | None = None) -> None:
        directory = directory or os.environ.get("SENTINEL_CATALOG_DIR")
        if not directory:
            raise RuntimeError("set SENTINEL_CATALOG_DIR to the directory holding agents/resources/tools.yaml")
        self.dir = Path(directory)
        self._cache: dict[str, tuple[int, int, dict, str]] = {}
        self._lock = threading.Lock()

    def _load(self, name: str) -> tuple[dict, str]:
        path = self.dir / f"{name}.yaml"
        st = path.stat()
        key = (st.st_mtime_ns, st.st_size)
        cached = self._cache.get(name)
        if cached is not None and (cached[0], cached[1]) == key:
            return cached[2], cached[3]
        with self._lock:
            raw = path.read_bytes()
            data = yaml.safe_load(raw) or {}
            digest = hashlib.sha256(raw).hexdigest()[:12]
            self._cache[name] = (key[0], key[1], data, digest)
            return data, digest

    # ---- raw files
    def agents(self) -> dict:
        return self._load("agents")[0]

    def tools(self) -> dict:
        return self._load("tools")[0]

    def resources_file(self) -> dict:
        return self._load("resources")[0]

    def version(self) -> str:
        return "-".join(self._load(n)[1] for n in ("agents", "resources", "tools"))

    # ---- lookups
    def tool(self, name: str) -> dict | None:
        entry = self.tools().get(name)
        return entry if isinstance(entry, dict) else None

    def resource_id(self, tool: str, args: dict) -> str:
        entry = self.tool(tool)
        if entry is None:
            return "unknown"
        try:
            return str(entry.get("resource", "unknown")).format(**{k: v for k, v in args.items()})
        except (KeyError, IndexError, ValueError, AttributeError):
            return "unknown"  # the model omitted the argument the resource id depends on

    def resource(self, resource_id: str) -> dict | None:
        entry = (self.resources_file().get("resources") or {}).get(resource_id)
        return entry if isinstance(entry, dict) else None

    def is_egress_resource(self, resource_id: str) -> bool:
        return resource_id in (self.resources_file().get("egress") or {})

    def classification(self, resource_id: str, default: str) -> str:
        entry = self.resource(resource_id)
        if entry and entry.get("classification") in CLASSES:
            return entry["classification"]
        if self.is_egress_resource(resource_id):
            return "Public"  # egress channels have no classification of their own
        return default

    def known(self, resource_id: str) -> bool:
        return self.resource(resource_id) is not None or self.is_egress_resource(resource_id)

    def external_content(self, resource_id: str) -> bool:
        entry = self.resource(resource_id)
        if entry is not None:
            return bool(entry.get("contains_external_content"))
        # Egress channels return outside content (a fetched page); unknown resources are untrusted by default.
        return True

    def owner(self, resource_id: str) -> str | None:
        entry = self.resource(resource_id)
        return str(entry.get("owner")) if entry and entry.get("owner") is not None else None
