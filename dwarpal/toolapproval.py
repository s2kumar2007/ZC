"""Signed re-approval of changed tool definitions.

A tool whose name, description or schema changes after it was pinned is blocked (see Broker.check_tools). It
comes back only when a human approves that exact new definition with an Ed25519 key the broker trusts:

  dwarpal approve-tool TOOL DIGEST --key approver.key --approver alice

appends a signed approval to $DWARPAL_TOOL_APPROVALS. The broker re-reads that file on every tool check and, when
an approval names the tool, the digest it now serves and a trusted key, pins the new definition and lets calls
through again. An approval covers one digest only: if the definition changes again, it is blocked again.

The approver keys are separate from the audit signing key and are given to the broker as public keys only
($DWARPAL_APPROVER_PUBKEYS, comma-separated hex, or $DWARPAL_APPROVER_PUBKEY_FILE, one hex key per line), so a
stolen broker host cannot approve a tool by itself. With no approver key configured, nothing can be re-approved
and a changed tool stays blocked until restart.
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .audit import canon, kid_of, now_iso, pub_raw

KIND = "dwarpal.tool_approval.v1"


def _body(approval: dict) -> bytes:
    return canon({k: approval.get(k) for k in ("kind", "tool", "digest", "approver", "ts", "kid")})


def sign_approval(key: Ed25519PrivateKey, tool: str, digest: str, approver: str) -> dict:
    approval = {"kind": KIND, "tool": tool, "digest": digest, "approver": approver, "ts": now_iso(),
                "kid": kid_of(pub_raw(key))}
    approval["sig"] = key.sign(_body(approval)).hex()
    return approval


def parse_pubkeys(text: str) -> dict[str, bytes]:
    """kid -> raw Ed25519 public key, from hex keys separated by commas, spaces or newlines."""
    keys = {}
    for item in text.replace(",", " ").split():
        raw = bytes.fromhex(item.strip())
        if len(raw) != 32:
            raise ValueError(f"approver public key {item[:12]}... is not 32 bytes of hex")
        keys[kid_of(raw)] = raw
    return keys


def check(approval: dict, trusted: dict[str, bytes]) -> str | None:
    """None if the approval is well formed and signed by a trusted key, otherwise why not."""
    if not isinstance(approval, dict) or approval.get("kind") != KIND:
        return "not a tool approval"
    raw = trusted.get(str(approval.get("kid")))
    if raw is None:
        return f"signed by untrusted key {approval.get('kid')}"
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(bytes.fromhex(str(approval.get("sig", ""))), _body(approval))
    except (InvalidSignature, ValueError):
        return "bad signature"
    return None


class ApprovalStore:
    """Approvals file (JSON lines), re-read whenever it changes on disk."""

    def __init__(self, path: str | None, trusted: dict[str, bytes], forbidden_kids: set[str] = frozenset()) -> None:
        self.path = Path(path) if path else None
        # the broker's own audit key may never approve: approvals must come from outside the broker
        self.trusted = {k: v for k, v in trusted.items() if k not in forbidden_kids}
        self._stamp: tuple[int, int] | None = None
        self._valid: dict[tuple[str, str], dict] = {}
        self.rejected: list[str] = []
        self._lock = threading.Lock()

    @classmethod
    def from_env(cls, forbidden_kids: set[str] = frozenset()) -> "ApprovalStore":
        text = os.environ.get("DWARPAL_APPROVER_PUBKEYS", "")
        key_file = os.environ.get("DWARPAL_APPROVER_PUBKEY_FILE", "")
        if key_file and Path(key_file).is_file():
            text += "\n" + Path(key_file).read_text()
        return cls(os.environ.get("DWARPAL_TOOL_APPROVALS") or None, parse_pubkeys(text), forbidden_kids)

    @property
    def enabled(self) -> bool:
        return self.path is not None and bool(self.trusted)

    def _refresh(self) -> None:
        if not self.enabled or not self.path.exists():
            return
        st = self.path.stat()
        stamp = (st.st_mtime_ns, st.st_size)
        if stamp == self._stamp:
            return
        with self._lock:
            valid, rejected = {}, []
            for n, line in enumerate(self.path.read_text(encoding="utf-8").splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    approval = json.loads(line)
                except json.JSONDecodeError:
                    rejected.append(f"line {n}: not JSON")
                    continue
                why = check(approval, self.trusted)
                if why:
                    rejected.append(f"line {n}: {why}")
                else:
                    valid[(approval["tool"], approval["digest"])] = approval
            self._valid, self.rejected, self._stamp = valid, rejected, stamp

    def find(self, tool: str, digest: str) -> dict | None:
        """A valid approval of exactly this definition of this tool, or None."""
        if not self.enabled:
            return None
        self._refresh()
        return self._valid.get((tool, digest))


def append(path: str, approval: dict) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8") as f:
        f.write(json.dumps(approval, sort_keys=True) + "\n")
