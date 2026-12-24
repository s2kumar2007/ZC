"""State that survives a restart: run history, sealed values, agent trust and pinned tool definitions (SQLite).

Runs and sealed values hold confidential data, so they are encrypted (AES-256-GCM) under a key kept in a separate
file. That protects a copied or backed-up database, not a machine on which someone can read both files.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .provenance import RunState
from .seal import Sealed, Vault

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(run TEXT PRIMARY KEY, last_seen REAL NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS sealed(hid TEXT PRIMARY KEY, run TEXT NOT NULL, data BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS sealed_run ON sealed(run);
CREATE TABLE IF NOT EXISTS agents(agent TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS clients(id TEXT PRIMARY KEY, created REAL NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, client TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pins(tool TEXT PRIMARY KEY, digest TEXT NOT NULL, definition TEXT NOT NULL);
"""


def load_or_create_key(path: Path) -> bytes:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        key = path.read_bytes()
        if len(key) != 32:
            raise RuntimeError(f"{path} is not a state key") from None
        return key
    key = os.urandom(32)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def _pack(value: object) -> object:
    if isinstance(value, set):
        return {"set": list(value)}
    if isinstance(value, dict):
        return {"map": list(value.items())}
    return value


def _unpack(value: object) -> object:
    if isinstance(value, dict):
        return set(value["set"]) if "set" in value else {k: v for k, v in value["map"]}
    return value


class StateStore:
    def __init__(self, path: str | os.PathLike, key_path: str | os.PathLike) -> None:
        self.path = Path(path)
        key = load_or_create_key(Path(key_path))
        self._aes = AESGCM(hmac.new(key, b"dwarpal state encryption", hashlib.sha256).digest())
        self.handle_key = hmac.new(key, b"dwarpal sealed handles", hashlib.sha256).digest()
        self._lock = threading.Lock()
        if not self.path.exists():
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT, 0o600))
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _write(self, sql: str, *args: object) -> None:
        with self._lock:
            self._db.execute(sql, args)

    def _rows(self, sql: str, *args: object) -> list:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def _encrypt(self, label: str, data: object) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aes.encrypt(nonce, json.dumps(data, ensure_ascii=False).encode(), label.encode())

    def _decrypt(self, label: str, blob: bytes) -> object:
        try:
            return json.loads(self._aes.decrypt(blob[:12], blob[12:], label.encode()))
        except InvalidTag:
            raise RuntimeError(f"{self.path} was changed, or belongs to a different state key") from None

    # ---- runs
    def save_run(self, key: str, st: RunState) -> None:
        data = {f.name: _pack(getattr(st, f.name)) for f in dataclasses.fields(st)}
        self._write("INSERT OR REPLACE INTO runs VALUES(?,?,?)", key, st.last_seen, self._encrypt(f"run:{key}", data))

    def load_run(self, key: str) -> RunState | None:
        rows = self._rows("SELECT data FROM runs WHERE run=?", key)
        if not rows:
            return None
        known = {f.name for f in dataclasses.fields(RunState)}
        data = self._decrypt(f"run:{key}", rows[0][0])
        return RunState(**{k: _unpack(v) for k, v in data.items() if k in known})

    def purge(self, older_than: float) -> None:
        with self._lock:
            self._db.execute("DELETE FROM sealed WHERE run IN (SELECT run FROM runs WHERE last_seen<?)", (older_than,))
            self._db.execute("DELETE FROM runs WHERE last_seen<?", (older_than,))

    # ---- sealed values
    def save_sealed(self, hid: str, item: Sealed) -> None:
        self._write("INSERT OR REPLACE INTO sealed VALUES(?,?,?)", hid, item.run_id,
                    self._encrypt(f"sealed:{hid}", dataclasses.asdict(item)))

    def load_sealed(self) -> dict[str, Sealed]:
        return {h: Sealed(**self._decrypt(f"sealed:{h}", b)) for h, b in self._rows("SELECT hid,data FROM sealed")}

    # ---- agents: trust and recent sends
    def save_agent(self, agent: str, trust: float, egress: list) -> None:
        self._write("INSERT OR REPLACE INTO agents VALUES(?,?)", agent, json.dumps({"trust": trust, "egress": egress}))

    def load_agents(self) -> dict[str, dict]:
        return {a: json.loads(d) for a, d in self._rows("SELECT agent,data FROM agents")}

    # ---- connected apps (OAuth)
    def save_client(self, client_id: str, created: float, data: str) -> None:
        self._write("INSERT OR REPLACE INTO clients VALUES(?,?,?)", client_id, created,
                    self._encrypt(f"client:{client_id}", data))

    def load_client(self, client_id: str) -> str | None:
        rows = self._rows("SELECT data FROM clients WHERE id=?", client_id)
        return self._decrypt(f"client:{client_id}", rows[0][0]) if rows else None

    def room_for_client(self, limit: int, older_than: float) -> bool:
        """Make room by dropping the oldest registrations nobody ever connected."""
        with self._lock:
            extra = self._db.execute("SELECT COUNT(*) FROM clients").fetchone()[0] - limit + 1
            if extra <= 0:
                return True
            dropped = self._db.execute(
                "DELETE FROM clients WHERE id IN (SELECT id FROM clients WHERE created<? AND id NOT IN "
                "(SELECT client FROM grants) ORDER BY created LIMIT ?)", (older_than, extra)).rowcount
            return dropped >= extra

    def save_grant(self, grant: dict) -> None:
        self._write("INSERT OR REPLACE INTO grants VALUES(?,?,?)", grant["id"], grant["client_id"], json.dumps(grant))

    def grants(self) -> list[dict]:
        return [json.loads(d) for (d,) in self._rows("SELECT data FROM grants")]

    def delete_grant(self, grant_id: str) -> None:
        self._write("DELETE FROM grants WHERE id=?", grant_id)

    def end_grants(self, key: str, name: str) -> int:
        """Forget every connection of a revoked agent or approver, so re-adding the name does not revive it."""
        gone = [g["id"] for g in self.grants() if g[key] == name]
        for grant_id in gone:
            self.delete_grant(grant_id)
        return len(gone)

    # ---- pinned tool definitions
    def save_pin(self, tool: str, digest: str, definition: str) -> None:
        self._write("INSERT OR REPLACE INTO pins VALUES(?,?,?)", tool, digest, definition)

    def load_pins(self) -> dict[str, tuple[str, str]]:
        return {t: (d, text) for t, d, text in self._rows("SELECT tool,digest,definition FROM pins")}


class StoredVault(Vault):
    """A vault whose handles keep working after a restart."""

    def __init__(self, store: StateStore) -> None:
        super().__init__()
        self._key = store.handle_key
        self._store = store
        self._items = store.load_sealed()

    def handle(self, run_id: str, value: str, cls: str, decoy: bool = False) -> str:
        handle = super().handle(run_id, value, cls, decoy)
        hid = self._hid(run_id, value)
        self._store.save_sealed(hid, self._items[hid])
        return handle


RETENTION = 24 * 3600


def open_store(home: str | os.PathLike) -> StateStore:
    store = StateStore(Path(home) / "state.db", Path(home) / "state.key")
    store.purge(time.time() - RETENTION)
    return store
