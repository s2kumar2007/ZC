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
