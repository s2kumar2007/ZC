"""Sensitive-data detection with checksum validators to keep false positives low."""
import math, re
from dataclasses import dataclass

@dataclass
class Finding:
    kind: str
    sample: str   # already masked
    severity: float

def luhn(num: str) -> bool:
    d = [int(c) for c in num if c.isdigit()]
    if not 13 <= len(d) <= 19:
        return False
    s = 0
    for i, x in enumerate(reversed(d)):
        if i % 2:
            x *= 2
            x -= 9 if x > 9 else 0
        s += x
    return s % 10 == 0

_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]

def verhoeff(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0

def entropy(s: str) -> float:
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))

def iban_ok(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not 15 <= len(s) <= 34:
        return False
    r = s[4:] + s[:4]
    return int("".join(str(int(c, 36)) for c in r)) % 97 == 1

_PATTERNS = {
    "aws_key": (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), 0.95),
    "private_key": (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), 1.0),
    "jwt": (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), 0.8),
    "pan_india": (re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), 0.6),
    "api_secret": (re.compile(r"(?i)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+]{12,})"), 0.8),
}
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_AADHAAR = re.compile(r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")

def _mask(s: str) -> str:
    return s[:2] + "***" + s[-2:] if len(s) > 6 else "***"

def scan(text: str) -> list[Finding]:
    out: list[Finding] = []
    for m in _CARD.finditer(text):
        raw = re.sub(r"[ -]", "", m.group())
        if luhn(raw):
            out.append(Finding("card_number", _mask(raw), 0.9))
    for m in _AADHAAR.finditer(text):
        raw = re.sub(r"[ -]", "", m.group())
        if raw[0] in "23456789" and verhoeff(raw):
            out.append(Finding("aadhaar", _mask(raw), 0.9))
    for m in _IBAN.finditer(text):
        if iban_ok(m.group()):
            out.append(Finding("iban", _mask(m.group()), 0.7))
    for m in _SSN.finditer(text):
        out.append(Finding("ssn_like", _mask(m.group()), 0.7))
    for kind, (rx, sev) in _PATTERNS.items():
        for m in rx.finditer(text):
            out.append(Finding(kind, _mask(m.group()), sev))
    for tok in re.findall(r"[A-Za-z0-9+/_\-]{32,}", text):
        if entropy(tok) > 4.3:
            out.append(Finding("high_entropy_secret", _mask(tok), 0.6))
    return out
