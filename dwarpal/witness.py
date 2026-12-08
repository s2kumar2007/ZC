"""Witness co-signer for the audit log.

The broker signs every audit record and the head, so the log is tamper-evident to anyone without the broker's
key. Someone who steals that key could still rewrite history: re-sign every record from some point on and
replace the head. The witness closes that gap. It is a separate process with its own Ed25519 key, run where the
broker cannot write (another user, container or host with read access to the log):

  dwarpal witness LOG --key witness.key --out witness.jsonl [--interval 5]

On each pass it reads the records appended since its last checkpoint, checks the hash chain and the broker's
signature on each, and appends a checkpoint {seq, hash} signed with its own key. It only ever extends what it
has already signed: if the record it last co-signed is no longer in the log unchanged (history rewritten,
truncated or forked), it signs nothing more and appends a signed alarm instead.

  dwarpal verify LOG --witness witness.jsonl --witness-pub HEX

then checks that every checkpoint is signed by the witness key and that the log still holds exactly the record
each checkpoint names. Rewriting any record at or before the last checkpoint is detected even with the broker's
key, because the attacker cannot sign as the witness. Records after the last checkpoint are covered by the
broker's signatures only; verify reports how many there are.

The broker keys the witness accepts are pinned in its first checkpoint (from --pub-hex, or the log's .pub file
on first run), so replacing the .pub file later does not make the witness accept a forged key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .audit import GENESIS, canon, kid_of, now_iso, pub_raw, read_pubkeys, record_hash

CHECKPOINT = "dwarpal.witness.checkpoint.v1"
ALARM = "dwarpal.witness.alarm.v1"


def _sign(key: Ed25519PrivateKey, entry: dict) -> dict:
    entry["wsig"] = base64.b64encode(key.sign(canon(entry))).decode()
    return entry


def _check_sig(entry: dict, keys: dict[str, Ed25519PublicKey]) -> bool:
    body = {k: v for k, v in entry.items() if k != "wsig"}
    pub = keys.get(str(entry.get("wkid")))
    if pub is None:
        return False
    try:
        pub.verify(base64.b64decode(entry.get("wsig", "")), canon(body))
        return True
    except (InvalidSignature, ValueError):
        return False


def _entry_hash(entry: dict) -> str:
    return hashlib.sha256(canon(entry)).hexdigest()


def read_entries(out_path: str | Path) -> list[dict]:
    p = Path(out_path)
    if not p.exists():
        return []
    entries = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            entries.append(json.loads(line))
    return entries


class Witness:
    def __init__(self, log_path: str, out_path: str, key: Ed25519PrivateKey,
                 broker_pub_hex: list[str] | None = None) -> None:
        self.log_path = Path(log_path)
        self.out_path = Path(out_path)
        self.key = key
        self.wkid = kid_of(pub_raw(key))
        own = {self.wkid: key.public_key()}
        entries = read_entries(out_path)
        for n, e in enumerate(entries, 1):
            if e.get("wkid") != self.wkid or not _check_sig(e, own):
                raise RuntimeError(f"{out_path} line {n} is not signed by this witness key: refusing to continue it")
        self.last = entries[-1] if entries else None
        self.halted = bool(self.last and self.last.get("kind") == ALARM)
        if self.last is not None:
            pinned = self.last["log_keys"]
        else:
            pinned = {kid: raw.hex() for kid, raw in read_pubkeys(str(log_path), pub_hex=broker_pub_hex).items()}
            if not pinned:
                raise RuntimeError("no broker public key: pass --pub-hex or keep <log>.pub next to the log")
        self.log_keys: dict[str, str] = pinned
        self.verifiers = {kid: Ed25519PublicKey.from_public_bytes(bytes.fromhex(h)) for kid, h in pinned.items()}

    @property
    def public_hex(self) -> str:
        return pub_raw(self.key).hex()

    def _append(self, entry: dict) -> dict:
        entry["prev"] = _entry_hash(self.last) if self.last else GENESIS
        entry["log_keys"] = self.log_keys
        entry["wkid"] = self.wkid
        _sign(self.key, entry)
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        with self.out_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
        self.last = entry
        return entry

    def _alarm(self, problem: str) -> dict:
        self.halted = True
        last = self.last or {}
        return {"status": "alarm", "problem": problem, "entry": self._append({
            "kind": ALARM, "at": now_iso(), "problem": problem,
            "witnessed_seq": last.get("seq", -1), "witnessed_hash": last.get("hash", GENESIS)})}

    def step(self) -> dict:
        """Verify the records appended since the last checkpoint and co-sign them. Returns what happened."""
        if self.halted:
            return {"status": "halted", "problem": (self.last or {}).get("problem")}
        last = self.last or {"seq": -1, "hash": GENESIS, "start": 0, "end": 0}
        with self.log_path.open("rb") as f:
            data = f.read()
        if last["seq"] >= 0:
            if len(data) < last["end"]:
                return self._alarm(f"log is shorter than when seq {last['seq']} was co-signed (truncated)")
            try:
                rec = json.loads(data[last["start"]:last["end"]])
            except json.JSONDecodeError:
                rec = {}
            if rec.get("seq") != last["seq"] or rec.get("hash") != last["hash"] or record_hash(rec) != last["hash"]:
                return self._alarm(f"co-signed record seq {last['seq']} is no longer in the log unchanged "
                                   "(history rewritten)")
        pos, prev, seq = last["end"], last["hash"], last["seq"]
        start_of_last, end_of_last, count = last["start"], last["end"], 0
        while pos < len(data):
            nl = data.find(b"\n", pos)
            if nl < 0:
                break  # a record still being written: take it next pass
            line, start, pos = data[pos:nl], pos, nl + 1
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return self._alarm(f"byte {start}: not a valid audit record")
            where = f"seq {rec.get('seq')}"
            if rec.get("seq") != seq + 1:
                return self._alarm(f"{where}: expected seq {seq + 1} (gap, duplicate or reorder)")
            if rec.get("prev_hash") != prev:
                return self._alarm(f"{where}: chain broken")
            if record_hash(rec) != rec.get("hash"):
                return self._alarm(f"{where}: content does not match its hash")
            verifier = self.verifiers.get(str(rec.get("kid")))
            if verifier is None:
                return self._alarm(f"{where}: signed by broker key {rec.get('kid')!r}, not one the witness pinned")
            try:
                verifier.verify(base64.b64decode(rec.get("sig", "")), str(rec["hash"]).encode())
            except (InvalidSignature, ValueError):
                return self._alarm(f"{where}: broker signature invalid")
            seq, prev, start_of_last, end_of_last, count = rec["seq"], rec["hash"], start, pos, count + 1
        if count == 0:
            return {"status": "idle", "seq": seq}
        entry = self._append({"kind": CHECKPOINT, "at": now_iso(), "seq": seq, "hash": prev,
                              "start": start_of_last, "end": end_of_last, "records": count})
        return {"status": "checkpoint", "seq": seq, "records": count, "entry": entry}

    def run(self, interval: float = 5.0, once: bool = False, echo=print) -> int:
        while True:
            result = self.step()
            if result["status"] == "checkpoint":
                echo(f"witness: co-signed through seq {result['seq']} ({result['records']} new records)")
            elif result["status"] in ("alarm", "halted"):
                echo(f"WITNESS ALARM: {result['problem']}; no further co-signing")
                return 1
            if once:
                return 0
            time.sleep(interval)


def verify_witnessed(log_path: str, out_path: str, witness_pub_hex: list[str]) -> tuple[list[str], dict]:
    """Check the log against the witness checkpoints. Returns (problems, stats)."""
    keys = {}
    for h in witness_pub_hex:
        raw = bytes.fromhex(h.strip())
        keys[kid_of(raw)] = Ed25519PublicKey.from_public_bytes(raw)
    problems: list[str] = []
    stats = {"witness_checkpoints": 0, "witnessed_through_seq": -1, "unwitnessed_records": 0, "witness_alarms": 0}
    if not keys:
        return ["witness: no witness public key given (--witness-pub)"], stats
    by_seq: dict[int, str] = {}
    last_seq = -1
    with open(log_path, "rb") as f:
        for line in f:
            if line.strip():
                try:
                    rec = json.loads(line)
                    by_seq[int(rec["seq"])] = str(rec.get("hash"))
                    last_seq = max(last_seq, int(rec["seq"]))
                except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                    continue
    try:
        entries = read_entries(out_path)
    except (OSError, json.JSONDecodeError) as e:
        return [f"witness: cannot read {out_path}: {e}"], stats
    prev = GENESIS
    for n, e in enumerate(entries, 1):
        where = f"witness line {n}"
        if not _check_sig(e, keys):
            problems.append(f"{where}: not signed by a trusted witness key")
            continue
        if e.get("prev") != prev:
            problems.append(f"{where}: witness chain broken (a checkpoint was removed or reordered)")
        prev = _entry_hash(e)
        if e.get("kind") == ALARM:
            stats["witness_alarms"] += 1
            problems.append(f"{where}: the witness raised an alarm at {e.get('at')}: {e.get('problem')}")
            continue
        stats["witness_checkpoints"] += 1
        seq = e.get("seq")
        if by_seq.get(seq) != e.get("hash"):
            problems.append(f"{where}: the witness co-signed seq {seq} with hash {str(e.get('hash'))[:16]}..., "
                            "the log no longer holds that record (history rewritten after it was witnessed)")
        stats["witnessed_through_seq"] = max(stats["witnessed_through_seq"], seq)
    stats["unwitnessed_records"] = max(0, last_seq - stats["witnessed_through_seq"])
    return problems, stats
