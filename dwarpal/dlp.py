"""Sensitive-data detection. Checksum validators (Luhn, Verhoeff, IBAN mod-97) keep false positives low; the same
detector decides which values the broker seals.

Classes:
  card         payment card numbers (Luhn)
  iban         bank accounts in IBAN form (ISO 13616 mod-97)
  gov_id       Aadhaar (Verhoeff), US SSN shape, Indian PAN
  secret       API keys, private keys, JWTs, password/token assignments, long high-entropy strings
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    cls: str
    kind: str
    value: str

    @property
    def masked(self) -> str:
        v = self.value
        return v[:2] + "***" + v[-2:] if len(v) > 6 else "***"


SEVERITY = {"card": 0.9, "iban": 0.75, "gov_id": 0.85, "secret": 0.9}


def luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19 or len(set(digits)) == 1:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]  # fmt: skip
_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]  # fmt: skip


def verhoeff(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def iban_ok(text: str) -> bool:
    s = re.sub(r"\s", "", text).upper()
    if not 15 <= len(s) <= 34 or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    try:
        return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1
    except ValueError:
        return False


def entropy(s: str) -> float:
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


_CARD = re.compile(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])")
_AADHAAR = re.compile(r"(?<![\w-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\w-])")
_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?(?![A-Za-z0-9])")
_SSN = re.compile(r"(?<![\w-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\w-])")
_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    ("secret", "private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)")),
    ("secret", "aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("secret", "jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("secret", "api_token", re.compile(r"\b(?:sk|pk|rk|ghp|gho|xox[abp]|AIza)[-_][A-Za-z0-9_-]{16,}\b")),
    ("gov_id", "pan_india", re.compile(r"\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b")),
]
_ASSIGNED_SECRET = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|passwd|password|pwd|credential|private[_-]?key)\b\s*[:=]\s*['\"]?"
    r"([A-Za-z0-9_\-/+=.]{10,})"
)
_LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}")


def find(text: str) -> list[Match]:
    """Every sensitive value in text, non-overlapping, in order."""
    found: list[Match] = []

    def add(start: int, end: int, cls: str, kind: str) -> None:
        if any(not (end <= m.start or start >= m.end) for m in found):
            return
        found.append(Match(start, end, cls, kind, text[start:end]))

    for cls, kind, rx in _PATTERNS:
        for m in rx.finditer(text):
            add(m.start(), m.end(), cls, kind)
    for m in _ASSIGNED_SECRET.finditer(text):
        add(m.start(1), m.end(1), "secret", "assigned_secret")
    for m in _IBAN.finditer(text):
        if iban_ok(m.group()):
            add(m.start(), m.end(), "iban", "iban")
    for m in _CARD.finditer(text):
        raw = re.sub(r"[ -]", "", m.group())
        if luhn(raw):
            add(m.start(), m.end(), "card", "card_number")
    for m in _AADHAAR.finditer(text):
        raw = re.sub(r"[ -]", "", m.group())
        if verhoeff(raw):
            add(m.start(), m.end(), "gov_id", "aadhaar")
    for m in _SSN.finditer(text):
        add(m.start(), m.end(), "gov_id", "ssn")
    for m in _LONG_TOKEN.finditer(text):
        tok = m.group()
        has_mix = any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)
        if has_mix and entropy(tok) > 4.2:
            add(m.start(), m.end(), "secret", "high_entropy")
    return sorted(found, key=lambda m: m.start)


def classes(text: str) -> set[str]:
    return {m.cls for m in find(text)}
