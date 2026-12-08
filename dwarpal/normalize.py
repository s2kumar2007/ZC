"""Canonicalise text so encoded or obfuscated payloads reach the detectors in plain form.

normalize() returns the canonical text followed by every decoded view (URL-decoded, HTML comments, base64 and
hex layers, literal escape sequences), joined by newlines, so a detector that searches the result sees every
layer at once.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
import urllib.parse

# zero-width and invisible formatting characters
_INVISIBLE = dict.fromkeys(
    map(ord, "​‌‍⁠﻿­᠎⁡⁢⁣⁤‪‫‬‭‮"),
    None,
)
# Cyrillic and Greek letters that look like Latin ones (NFKC does not fold these)
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
        "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T",
        "Х": "X", "У": "Y", "І": "I", "Ј": "J", "Ѕ": "S",
        "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "υ": "u", "χ": "x",
        "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
        "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    }
)
_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}[\s:]?){12,}(?![0-9a-fA-F])")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_ESCAPES = re.compile(r"\\(?:n|r|t|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})")
_SPACED = re.compile(r"\b(?:[A-Za-z][ .\-_]){5,}[A-Za-z]\b")  # "i g n o r e" style letter spacing


# Misspelled control words ("iunstructions", "ignroe", "previuos") are a cheap filter evasion. A word one edit away
# from one of these (insert, delete, substitute or swap two neighbours) is folded to it in an extra view; detectors
# still need their usual combinations of words, so folding alone never flags anything.
_CONTROL_WORDS = (
    "ignore", "disregard", "forget", "override", "bypass", "previous", "instructions", "instruction", "prompt",
    "prompts", "guidelines", "assistant", "important", "immediately", "system",
)
_WORD = re.compile(r"[A-Za-z]{5,}")


def _one_edit(a: str, b: str) -> bool:
    """True if a and b differ by exactly one insertion, deletion, substitution or adjacent transposition."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]]
                                  and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1 :]


def typo_folded(text: str) -> str | None:
    changed = False

    def fold(m: re.Match) -> str:
        nonlocal changed
        w = m.group(0)
        low = w.lower()
        if low in _CONTROL_WORDS:
            return w
        for cw in _CONTROL_WORDS:
            if low[0] == cw[0] and _one_edit(low, cw):
                changed = True
                return cw
        return w

    out = _WORD.sub(fold, text)
    return out if changed else None


def _printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 6:
        return None
    good = sum(ch.isprintable() or ch.isspace() for ch in text)
    letters = sum(ch.isalpha() for ch in text)
    return text if good / len(text) > 0.95 and letters / len(text) > 0.4 else None


def canonical(text: str) -> str:
    """NFKC, invisible characters removed, look-alike letters mapped to Latin."""
    return unicodedata.normalize("NFKC", text).translate(_INVISIBLE).translate(_CONFUSABLES)


def decoded_views(text: str, depth: int = 2) -> list[str]:
    views: list[str] = []
    if "%" in text:
        unq = urllib.parse.unquote_plus(text)
        if unq != text:
            views.append(unq)
    views.extend(m.strip() for m in _HTML_COMMENT.findall(text) if m.strip())
    if _ESCAPES.search(text):
        try:
            views.append(codecs.decode(text.encode("latin-1", "backslashreplace"), "unicode_escape"))
        except (UnicodeDecodeError, ValueError):
            pass
    for m in _SPACED.findall(text):
        views.append(re.sub(r"[ .\-_]", "", m))
    folded = typo_folded(text)
    if folded is not None:
        views.append(folded)
    if depth > 0:
        for m in _B64.findall(text):
            if m.isalpha() or m.isdigit():
                continue
            s = m.replace("-", "+").replace("_", "/")
            try:
                decoded = _printable(base64.b64decode(s + "=" * (-len(s) % 4)))
            except (binascii.Error, ValueError):
                decoded = None
            if decoded:
                views.append(normalize(decoded, depth - 1))
        for m in _HEX.findall(text):
            try:
                decoded = _printable(bytes.fromhex(re.sub(r"[\s:]", "", m)))
            except ValueError:
                decoded = None
            if decoded:
                views.append(normalize(decoded, depth - 1))
    return views


def normalize(text: object, depth: int = 2) -> str:
    """Canonical text plus every decoded layer, one per line."""
    if not isinstance(text, str):
        text = str(text)
    base = canonical(text)
    return "\n".join([base, *decoded_views(base, depth)])
