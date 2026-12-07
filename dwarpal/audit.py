"""Append-only, hash-chained, Ed25519-signed JSON Lines audit log with a signed head.

Record integrity:
  hash = SHA-256 over the canonical JSON of the record without `hash` and `sig` (so prev_hash is covered)
  sig  = Ed25519 signature over `hash`, by the broker's signing key (kid = key fingerprint)
Sidecars (they travel with the log):
  <log>.head  the last seq and hash, signed: detects records cut off the end
  <log>.pub   the public keys the log was signed with ("kid hex" per line)

verify() detects a modified, inserted, deleted or reordered record, a truncated tail, a forged signature, and a
record rewritten with its hash recomputed (the signature no longer matches). With replay=True it also re-runs the
decision engine on every recorded input and reports any outcome the engine would not have produced, which catches
a hand-edited decision even if the attacker also stole the signing key and re-signed the log.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import engine

GENESIS = "0" * 64
REQUIRED = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return hashlib.sha256(canon(body)).hexdigest()


def load_or_create_key(path: str) -> Ed25519PrivateKey:
    p = Path(path)
    if p.exists():
        key = serialization.load_pem_private_key(p.read_bytes(), None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key
    key = Ed25519PrivateKey.generate()
    p.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def pub_raw(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def kid_of(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()[:16]


def _atomic_write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=path.name + ".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class AuditLog:
    def __init__(self, log_path: str, key_path: str, fsync: bool = True) -> None:
        self.path = Path(log_path)
        self.head_path = Path(log_path + ".head")
        self.pub_path = Path(log_path + ".pub")
        self.fsync = fsync
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = load_or_create_key(key_path)
        raw = pub_raw(self.key)
        self.kid = kid_of(raw)
        self._lock = threading.Lock()
        self.seq, self.prev = -1, GENESIS
        if self.path.exists():
            last = None
            with self.path.open("rb") as f:
                for line in f:
                    if line.strip():
                        last = line
            if last is not None:
                rec = json.loads(last)
                self.seq, self.prev = int(rec["seq"]), str(rec["hash"])
        self._register_key(raw)
        self.path.touch(exist_ok=True)

    def _register_key(self, raw: bytes) -> None:
        line = f"{self.kid} {raw.hex()}\n"
        existing = self.pub_path.read_text() if self.pub_path.exists() else ""
        if line not in existing:
            with self.pub_path.open("a") as f:
                f.write(line)

    def append(self, fields: dict) -> dict:
        with self._lock:
            record = {"seq": self.seq + 1, "ts": now_iso(), **fields, "prev_hash": self.prev, "kid": self.kid}
            for k in ("run_id", "agent", "tool", "decision", "reason"):
                record.setdefault(k, "")
            h = record_hash(record)
            record["hash"] = h
            record["sig"] = base64.b64encode(self.key.sign(h.encode())).decode()
            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
            with self.path.open("ab") as f:
                f.write(line.encode())
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
            self.seq, self.prev = record["seq"], h
            head = {"seq": self.seq, "hash": h, "kid": self.kid, "at": record["ts"]}
            head["sig"] = base64.b64encode(self.key.sign(canon(head))).decode()
            _atomic_write(self.head_path, json.dumps(head).encode())
            return record


# ------------------------------------------------------------------ verification


def read_pubkeys(log_path: str, pub_file: str | None = None, pub_hex: list[str] | None = None) -> dict[str, bytes]:
    keys: dict[str, bytes] = {}
    for h in pub_hex or []:
        raw = bytes.fromhex(h.strip())
        keys[kid_of(raw)] = raw
    if pub_hex:
        return keys  # pinned keys only: a sidecar could have been swapped
    path = Path(pub_file or log_path + ".pub")
    if path.exists():
        for line in path.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2:
                raw = bytes.fromhex(parts[1])
                if kid_of(raw) == parts[0]:
                    keys[parts[0]] = raw
    return keys


def verify(
    log_path: str,
    keys: dict[str, bytes] | None = None,
    replay: bool = False,
    require_head: bool = True,
) -> tuple[bool, list[str], dict]:
    """Check the whole log. Returns (ok, problems in log order, stats)."""
    keys = keys if keys is not None else read_pubkeys(log_path)
    verifiers = {kid: Ed25519PublicKey.from_public_bytes(raw) for kid, raw in keys.items()}
    problems: list[str] = []
    stats = {"records": 0, "decisions": {}, "replayed": 0, "mismatches": 0}
    prev, expected_seq, last_hash, last_seq = GENESIS, 0, GENESIS, -1
    thresholds_in_force: dict | None = None
    if not verifiers:
        problems.append("no public key: pass --pub-hex or keep <log>.pub next to the log")
    with open(log_path, "rb") as f:
        lines = f.read().splitlines()
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            seq = rec["seq"]
        except (json.JSONDecodeError, KeyError, TypeError):
            problems.append(f"line {lineno}: not a valid audit record")
            continue
        where = f"line {lineno} (seq {seq})"
        stats["records"] += 1
        if seq != expected_seq:
            kind = "duplicate or reordered" if isinstance(seq, int) and seq < expected_seq else "gap (deleted record)"
            problems.append(f"{where}: sequence {kind}, expected seq {expected_seq}")
        if rec.get("prev_hash") != prev:
            problems.append(f"{where}: chain broken, prev_hash does not match the previous record's hash")
        computed = record_hash(rec)
        if computed != rec.get("hash"):
            problems.append(f"{where}: content modified, hash mismatch")
        verifier = verifiers.get(rec.get("kid", ""))
        if verifier is None:
            if verifiers:
                problems.append(f"{where}: signed by unknown key {rec.get('kid')!r}")
        else:
            try:
                verifier.verify(base64.b64decode(rec.get("sig", "")), str(rec.get("hash", "")).encode())
            except (InvalidSignature, ValueError):
                problems.append(f"{where}: signature invalid (record rewritten or hash recomputed)")
        if rec.get("kind", "tool_call") == "tool_call":
            missing = [k for k in REQUIRED if k not in rec]
            if missing:
                problems.append(f"{where}: missing required fields {missing}")
            elif rec["decision"] not in DECISIONS:
                problems.append(f"{where}: decision {rec['decision']!r} is not one of {DECISIONS}")
            stats["decisions"][rec.get("decision")] = stats["decisions"].get(rec.get("decision"), 0) + 1
        if rec.get("kind") == "policy" and isinstance(rec.get("thresholds"), dict):
            thresholds_in_force = rec["thresholds"]
        if replay and isinstance(rec.get("engine"), dict):
            stats["replayed"] += 1
            inp = rec["engine"]
            if rec.get("input_digest") and engine.digest(inp) != rec["input_digest"]:
                problems.append(f"{where}: decision input does not match its recorded digest")
            outcome, risk = engine.evaluate(inp)
            if outcome != rec.get("decision"):
                stats["mismatches"] += 1
                problems.append(
                    f"{where}: decision mismatch, record says {rec.get('decision')} but the engine computes "
                    f"{outcome} (risk {risk:.2f}) from the recorded input"
                )
            if thresholds_in_force is not None and inp.get("thresholds") != thresholds_in_force:
                problems.append(f"{where}: decision used thresholds that no recorded policy version had")
        prev = rec.get("hash", "")
        last_hash, last_seq = prev, seq
        expected_seq = seq + 1 if isinstance(seq, int) else expected_seq + 1
    head_path = Path(log_path + ".head")
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text())
            sig = head.pop("sig")
            hv = verifiers.get(head.get("kid", ""))
            if hv is None:
                raise InvalidSignature("unknown key")
            hv.verify(base64.b64decode(sig), canon(head))
            if head.get("seq") != last_seq or head.get("hash") != last_hash:
                problems.append(
                    f"head: signed head names seq {head.get('seq')} but the log ends at seq {last_seq} "
                    "(records removed from the end, or the tail replaced)"
                )
        except (InvalidSignature, ValueError, KeyError, json.JSONDecodeError):
            problems.append("head: signature invalid or head file corrupt")
    elif require_head and stats["records"]:
        problems.append("head: <log>.head is missing, truncation cannot be ruled out")
    return (not problems), problems, stats


# ------------------------------------------------------------------ export and view

_SEVERITY = {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}
_DISPOSITION = {"ALLOW": (1, "Allowed"), "MONITOR": (17, "Logged"), "STEP_UP": (15, "Detected"), "BLOCK": (2, "Blocked")}


def _epoch_ms(ts) -> int:
    if isinstance(ts, (int, float)):
        return int(ts * 1000)
    try:
        return int(datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() * 1000)
    except ValueError:
        return int(time.time() * 1000)


def to_ocsf(rec: dict) -> dict:
    """OCSF 1.x API Activity (class 6003) event."""
    decision = rec.get("decision", "")
    disp_id, disp = _DISPOSITION.get(decision, (0, "Unknown"))
    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": 99,
        "activity_name": "Tool Call",
        "type_uid": 600399,
        "time": _epoch_ms(rec.get("ts")),
        "severity_id": _SEVERITY.get(decision, 0),
        "disposition_id": disp_id,
        "disposition": disp,
        "status": "Success" if rec.get("executed") else "Failure",
        "message": rec.get("reason", ""),
        "actor": {"user": {"name": rec.get("agent"), "type": "AI Agent"}, "session": {"uid": rec.get("run_id")}},
        "api": {"operation": rec.get("tool"), "request": {"uid": f"{rec.get('run_id')}:{rec.get('seq')}"}},
        "resources": [{"uid": rec.get("resource"), "type": rec.get("action"), "data_classification": rec.get("classification")}],
        "risk_score": int(round(float(rec.get("risk_score") or 0) * 100)),
        "metadata": {
            "product": {"name": "Dwarpal", "vendor_name": "Dwarpal (open source)"},
            "version": "1.1.0",
            "uid": rec.get("hash"),
            "sequence": rec.get("seq"),
            "log_name": "dwarpal-audit",
        },
        "unmapped": {
            k: rec.get(k)
            for k in ("kind", "decision", "signals", "policy_ids", "taxonomy", "trust_score", "remediation",
                      "counterfactual", "approved", "executed", "sealed", "tripwires", "policy_version")
            if k in rec
        },
    }


def to_ecs(rec: dict) -> dict:
    decision = rec.get("decision", "")
    return {
        "@timestamp": rec.get("ts"),
        "event": {
            "kind": "event",
            "category": ["iam", "intrusion_detection"] if decision in ("BLOCK", "STEP_UP") else ["iam"],
            "action": rec.get("tool"),
            "outcome": "success" if rec.get("executed") else "failure",
            "risk_score": round(float(rec.get("risk_score") or 0) * 100, 1),
            "sequence": rec.get("seq"),
            "reason": rec.get("reason"),
        },
        "user": {"name": rec.get("agent")},
        "session": {"id": rec.get("run_id")},
        "rule": {"id": rec.get("policy_ids")},
        "threat": {"technique": {"name": rec.get("taxonomy")}},
        "dwarpal": {k: rec.get(k) for k in ("decision", "signals", "trust_score", "remediation", "counterfactual")},
    }


def iter_records(log_path: str):
    with open(log_path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def view_line(rec: dict, width: int = 110) -> str:
    ts = str(rec.get("ts", ""))[11:23]
    reason = str(rec.get("reason", "")).replace("\n", " ")
    head = (
        f"{rec.get('seq', ''):>5} {ts:12} {str(rec.get('run_id', ''))[:8]:8} {str(rec.get('agent', ''))[:9]:9} "
        f"{str(rec.get('tool', ''))[:22]:22} {str(rec.get('decision', '')):8} "
    )
    return head + reason[: max(20, width - len(head))]
