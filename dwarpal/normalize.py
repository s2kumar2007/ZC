"""Canonicalise text so encoded/obfuscated payloads reach the detectors in plain form."""
import base64, re, unicodedata, urllib.parse

_ZW = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
# small confusables map (Cyrillic/Greek lookalikes -> latin); extend as needed
_CONF = str.maketrans({"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
                       "і": "i", "ο": "o", "α": "a", "ε": "e"})
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
_HTMLC = re.compile(r"<!--(.*?)-->", re.S)


def _printable(b: bytes) -> str | None:
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return s if s and sum(c.isprintable() or c.isspace() for c in s) / len(s) > 0.9 else None


def normalize(text: str, depth: int = 2) -> str:
    """Return text plus decoded views appended, so detectors see every layer."""
    if not isinstance(text, str):
        text = str(text)
    t = unicodedata.normalize("NFKC", text).translate(_ZW).translate(_CONF)
    views = [t]
    try:
        u = urllib.parse.unquote(t)
        if u != t:
            views.append(u)
    except Exception:
        pass
    for m in _HTMLC.findall(t):
        views.append(m)
    if depth > 0:
        for m in _B64.findall(t):
            try:
                s = _printable(base64.b64decode(m + "=" * (-len(m) % 4)))
            except Exception:
                s = None
            if s:
                views.append(normalize(s, depth - 1))
        for m in _HEX.findall(t):
            s = _printable(bytes.fromhex(m))
            if s:
                views.append(normalize(s, depth - 1))
    return "\n".join(views)
