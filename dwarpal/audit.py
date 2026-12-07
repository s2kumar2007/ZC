"""Append-only, hash-chained, Ed25519-signed JSONL audit log with a signed head.
Detects modification, insertion, deletion, reordering and tail truncation."""
import base64, hashlib, json, os, threading, time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64

def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def load_or_create_key(path: str) -> Ed25519PrivateKey:
    if os.path.exists(path):
        return serialization.load_pem_private_key(open(path, "rb").read(), None)
    k = Ed25519PrivateKey.generate()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()))
    os.chmod(path, 0o600)
    return k

def pub_bytes(k: Ed25519PrivateKey) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

class AuditLog:
    def __init__(self, log_path: str, key_path: str):
        self.log_path, self.head_path = log_path, log_path + ".head"
        self.key = load_or_create_key(key_path)
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        self.seq, self.prev = 0, GENESIS
        if os.path.exists(log_path):
            for line in open(log_path, "rb"):
                if line.strip():
                    r = json.loads(line)
                    self.seq, self.prev = r["seq"], r["hash"]
        open(self.log_path, "ab").close()

    def append(self, event: dict) -> dict:
        with self._lock:
            self.seq += 1
            body = {"seq": self.seq, "ts": time.time(), "prev_hash": self.prev, "event": event}
            h = hashlib.sha256(canon(body)).hexdigest()
            rec = {**body, "hash": h, "sig": base64.b64encode(self.key.sign(h.encode())).decode()}
            with open(self.log_path, "ab") as f:
                f.write(canon(rec) + b"\n"); f.flush(); os.fsync(f.fileno())
            self.prev = h
            head = {"seq": self.seq, "hash": h}
            head["sig"] = base64.b64encode(self.key.sign(canon(head))).decode()
            with open(self.head_path, "w") as f:
                json.dump(head, f)
            return rec

def verify(log_path: str, pubkey: bytes) -> tuple[bool, list[str]]:
    pk, errs, prev, n = Ed25519PublicKey.from_public_bytes(pubkey), [], GENESIS, 0
    for i, line in enumerate(open(log_path, "rb"), 1):
        if not line.strip():
            continue
        try:
            r = json.loads(line)
            body = {k: r[k] for k in ("seq", "ts", "prev_hash", "event")}
            h = hashlib.sha256(canon(body)).hexdigest()
        except Exception:
            errs.append(f"line {i}: malformed record"); continue
        n += 1
        if r["seq"] != n:
            errs.append(f"line {i}: sequence {r['seq']} expected {n} (deleted/inserted/reordered)")
        if r["prev_hash"] != prev:
            errs.append(f"seq {r['seq']}: chain broken (prev_hash mismatch)")
        if h != r["hash"]:
            errs.append(f"seq {r['seq']}: content modified (hash mismatch)")
        try:
            pk.verify(base64.b64decode(r["sig"]), r["hash"].encode())
        except Exception:
            errs.append(f"seq {r['seq']}: bad signature")
        prev = r["hash"]
    try:
        head = json.load(open(log_path + ".head"))
        sig = head.pop("sig")
        pk.verify(base64.b64decode(sig), canon(head))
        if head["seq"] != n or head["hash"] != prev:
            errs.append(f"head says seq {head['seq']} but log ends at {n} (tail truncated/replaced)")
    except FileNotFoundError:
        errs.append("head file missing")
    except Exception:
        errs.append("head signature invalid")
    return (not errs), errs
