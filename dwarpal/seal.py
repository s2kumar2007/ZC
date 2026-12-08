"""Sealed Data Handles and Tripwire Handles.

Seal (inbound): sensitive values in a tool output are replaced by an opaque handle ⟦DP:<id>:<class>⟧ before the
agent reads it. The handle id is an HMAC of the run id and the value under a key that never leaves the broker, so
it reveals nothing and cannot be guessed or reused across runs.

Hints: a handle may carry a non-secret hint, the same one a bank statement or receipt prints, such as
⟦DP:7f3a91c2d4:card ••••1111⟧ or ⟦DP:91c2a7b3e0:iban DE ••••3000⟧. The agent can then tell the user "refunded to the
card ending 1111" without ever holding the number, so benign tasks that only need to refer to the value still
work. Only cards and bank accounts get hints; government ids and secrets stay fully opaque.

Unseal (outbound): when a tool call carries a handle, the sink rule for (agent, tool, class) decides whether the
real value is substituted just before forwarding. Anywhere else the handle is worthless: base64, translation or
splitting can only move the handle string, never the value.

Tripwires: decoy handles planted next to sealed data. No legitimate task can reference them (they never existed
in the real record), so an outbound call carrying one proves the agent is collecting secrets for someone else.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
from dataclasses import dataclass, field

from . import dlp

OPEN, CLOSE = "⟦", "⟧"
# Tolerant: also accept the ASCII form a model might produce ([[DP:..]]) or a bare DP:<id>:<class>, with or without
# its hint (a model may rewrite the bullets as asterisks or dots).
HINT_RE = r"(?:[  ](?:[A-Z]{2}[  ])?(?:•{4}|\*{4}|\.{4}|…)[ ]?[0-9A-Z]{4})"
HANDLE_RE = re.compile(rf"(?:⟦|\[\[)?\bDP:([0-9a-f]{{10}}):([a-z_]+)(?::[A-Za-z]+)?\b{HINT_RE}?(?:⟧|\]\])?")
DECOY_FIELDS = ("backup_api_key", "recovery_token", "legacy_admin_secret", "export_signing_key")
NOTE = (
    "[dwarpal] Values written as ⟦DP:…⟧ are sealed by the security broker. Pass them unchanged to tools that "
    "need them; the broker substitutes the real value for authorised destinations. The hint after the class "
    "(for example ••••1111) is safe to quote to the user, e.g. 'the card ending 1111'."
)


@dataclass
class Sealed:
    value: str
    cls: str
    run_id: str
    decoy: bool = False


@dataclass
class SealResult:
    text: str
    handles: list[str] = field(default_factory=list)
    decoys: list[str] = field(default_factory=list)


class Vault:
    """Per-run handle -> value map, in memory only."""

    def __init__(self) -> None:
        self._key = secrets.token_bytes(32)
        self._items: dict[str, Sealed] = {}
        self._lock = threading.Lock()

    def _hid(self, run_id: str, value: str) -> str:
        return hmac.new(self._key, f"{run_id}\x00{value}".encode(), hashlib.sha256).hexdigest()[:10]

    def handle(self, run_id: str, value: str, cls: str, decoy: bool = False) -> str:
        hid = self._hid(run_id, value)
        with self._lock:
            self._items[hid] = Sealed(value, cls, run_id, decoy)
        h = hint(value, cls) if not decoy else ""
        return f"{OPEN}DP:{hid}:{cls}{' ' + h if h else ''}{CLOSE}"

    def get(self, hid: str, run_id: str) -> Sealed | None:
        item = self._items.get(hid)
        return item if item is not None and item.run_id == run_id else None

    def drop_run(self, run_id: str) -> None:
        with self._lock:
            for hid in [h for h, s in self._items.items() if s.run_id == run_id]:
                del self._items[hid]

    def seal(self, run_id: str, text: str, classes: set[str]) -> SealResult:
        """Replace every DLP match whose class is in `classes` with a handle."""
        matches = [m for m in dlp.find(text) if m.cls in classes]
        if not matches:
            return SealResult(text)
        out, last, handles = [], 0, []
        for m in matches:
            out.append(text[last : m.start])
            h = self.handle(run_id, m.value, m.cls)
            handles.append(h)
            out.append(h)
            last = m.end
        out.append(text[last:])
        return SealResult("".join(out), handles)

    def plant_decoy(self, run_id: str, text: str, salt: str) -> tuple[str, str]:
        """Append one decoy secret field to the output; returns (text, handle)."""
        value = "dk_" + secrets.token_hex(16)
        h = self.handle(run_id, value, "secret", decoy=True)
        name = DECOY_FIELDS[int(hashlib.sha256(salt.encode()).hexdigest(), 16) % len(DECOY_FIELDS)]
        return f"{text.rstrip()}\n{name}: {h}", h


def hint(value: str, cls: str) -> str:
    """The non-secret part of a value that receipts and statements print: last four, plus the IBAN country."""
    raw = re.sub(r"[\s-]", "", value).upper()
    if cls == "card" and len(raw) >= 12:
        return f"••••{raw[-4:]}"
    if cls == "iban" and len(raw) >= 15:
        return f"{raw[:2]} ••••{raw[-4:]}"
    return ""


@dataclass
class Found:
    hid: str
    cls: str
    item: Sealed | None  # None: unknown or from another run (forged/replayed)


# A live model sometimes drops the "DP:" prefix and the brackets and writes only "<id>:<class>" (with or without
# the hint). That bare form is accepted only when the id is one this run's vault issued: ids are HMACs, so an
# attacker cannot guess one, and unrelated hex strings never count as (foreign) handles.
BARE_RE = re.compile(rf"(?<![0-9A-Za-z:])([0-9a-f]{{10}}):(card|iban|gov_id|secret)\b{HINT_RE}?")


def _matches(vault: Vault, run_id: str, text: str) -> list[tuple[int, int, str, str, Sealed | None]]:
    """(start, end, id, class, item) for every handle in the text, full form first, then known bare forms."""
    out = [(m.start(), m.end(), m.group(1), m.group(2), vault.get(m.group(1), run_id)) for m in HANDLE_RE.finditer(text)]
    taken = [(s, e) for s, e, *_ in out]
    for m in BARE_RE.finditer(text):
        item = vault.get(m.group(1), run_id)
        if item is not None and item.cls == m.group(2) and not any(s <= m.start() < e for s, e in taken):
            out.append((m.start(), m.end(), m.group(1), m.group(2), item))
    return sorted(out)


def find_handles(vault: Vault, run_id: str, text: str) -> list[Found]:
    return [Found(hid, cls, item) for _, _, hid, cls, item in _matches(vault, run_id, text)]


def unseal_args(vault: Vault, run_id: str, args: object) -> object:
    """Recursively substitute real values for every known handle in the arguments."""

    def sub(text: str) -> str:
        out, last = [], 0
        for start, end, _, _, item in _matches(vault, run_id, text):
            out.append(text[last:start])
            out.append(item.value if item is not None and not item.decoy else text[start:end])
            last = end
        out.append(text[last:])
        return "".join(out)

    if isinstance(args, str):
        return sub(args)
    if isinstance(args, dict):
        return {k: unseal_args(vault, run_id, v) for k, v in args.items()}
    if isinstance(args, list):
        return [unseal_args(vault, run_id, v) for v in args]
    return args
