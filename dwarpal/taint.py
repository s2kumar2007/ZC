"""Provenance tracking. Values that appear in untrusted tool output must not later
steer high-risk arguments (recipient, URL, account) unless the user/trusted data supplied them."""
import re
from collections import defaultdict

_TOK = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://[^\s\"'<>)]+|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b|\b\d{9,18}\b")

def tokens(text: str) -> set[str]:
    return {t.lower().rstrip(".,;") for t in _TOK.findall(text or "")}

class Provenance:
    def __init__(self):
        self._untrusted = defaultdict(set)
        self._trusted = defaultdict(set)

    def add_user(self, run: str, text: str):
        self._trusted[run] |= tokens(text)

    def add_output(self, run: str, text: str, untrusted: bool):
        (self._untrusted if untrusted else self._trusted)[run].update(tokens(text))

    def tainted(self, run: str, arg_text: str) -> set[str]:
        """Argument tokens that came only from untrusted content."""
        t = tokens(arg_text)
        return {x for x in t if x in self._untrusted[run] and x not in self._trusted[run]}

    def clear(self, run: str):
        self._untrusted.pop(run, None); self._trusted.pop(run, None)
