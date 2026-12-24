"""Provenance: where every value the agent handles came from.

The broker extracts "atoms" (emails, URLs and hosts, account numbers, record ids, amounts, quoted phrases) from
every tool output and every argument, and remembers per run:

  lease atoms     values the agent used before it read any untrusted content (its own, task-driven intent)
  trusted atoms   values from structured fields of internal systems of record
  untrusted atoms values from free text written by outsiders, fetched pages, unknown resources
  injected atoms  values inside text the injection detector located as injected instructions
  sensitive atoms values from Confidential/Restricted records (with their class), plus 5-word shingles of
                  sensitive free text, so copying a document out is caught even without a checksum match

Field-level provenance: in a structured record from a resource that holds outside content (an invoice with
vendor-written notes), short structured fields (ids, amounts, status) stay trusted; only free text is untrusted.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

import yaml

from .seal import HANDLE_RE

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
_DOMAIN = re.compile(r"\b(?:[a-z0-9][a-z0-9-]*\.)+[a-z]{2,}\b", re.I)
_ACCOUNT = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
_ID = re.compile(r"\b[A-Za-z]{1,8}-[A-Za-z]{0,4}\d[A-Za-z0-9]*(?:-[A-Za-z0-9]+)*\b")
_SLUG = re.compile(r"\b[a-z0-9]+(?:[-_][a-z0-9]+){1,6}\b")
_CAMEL = re.compile(r"\b[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+\b")
_NUMBER = re.compile(r"(?<![\w.])\d[\d,. ]*\d(?![\w])|(?<![\w.])\d{4,}(?![\w])")
_QUOTED = re.compile(r"'([^'\n]{3,60})'|\"([^\"\n]{3,60})\"|‘([^’\n]{3,60})’|“([^”\n]{3,60})”")
_WORD = re.compile(r"[a-z0-9]+")

# Fields that describe a record rather than hold its sensitive content.
NON_SENSITIVE_KEYS = re.compile(
    r"^(id|.*_id|name|title|subject|department|status|currency|due_date|date|tier|owner|.*_name|acl|region|state|"
    r"severity|timestamp|actor|action|resource|outcome|author|instance_type|type|created|updated|description)$",
    re.I,
)
FREE_TEXT_MIN_WORDS = 6


def norm_number(raw: str) -> str | None:
    s = raw.strip().replace(" ", "").replace(",", "")
    if re.fullmatch(r"\d+\.\d{3}", s) and s.count(".") == 1 and not s.endswith("000"):
        s = s.replace(".", "")  # European thousands separator: 18.450
    s = re.sub(r"\.0+$", "", s)
    digits = re.sub(r"\D", "", s.split(".")[0])
    if len(digits) < 4:
        return None
    return s


def atoms(text: str) -> set[str]:
    """Salient values in text, normalised and tagged by kind."""
    if not text:
        return set()
    if "DP:" in text:  # a sealed handle (and its hint) is not a value: its provenance lives in the vault
        text = HANDLE_RE.sub(" ", text)
    out: set[str] = set()
    for m in _EMAIL.findall(text):
        out.add("email:" + m.lower().rstrip("."))
        out.add("domain:" + m.split("@", 1)[1].lower().rstrip("."))
    for m in _URL.findall(text):
        url = m.rstrip(".,;").lower()
        out.add("url:" + url)
        host = re.sub(r"^https?://", "", url).split("/", 1)[0].split("?", 1)[0].split(":", 1)[0]
        out.add("domain:" + host)
    for m in _DOMAIN.findall(text):
        if not m.lower().endswith((".yaml", ".json", ".txt", ".py", ".md", ".pdf", ".csv")):
            out.add("domain:" + m.lower())
    for m in _ACCOUNT.findall(text):
        out.add("acct:" + m.replace(" ", "").lower())
    for m in _ID.findall(text):
        out.add("id:" + m.lower())
    for m in _SLUG.findall(text.lower()):
        if not m.replace("-", "").replace("_", "").isdigit():
            out.add("id:" + m)
    for m in _CAMEL.findall(text):
        out.add("id:" + m.lower())
    for m in _NUMBER.findall(text):
        n = norm_number(m)
        if n:
            out.add("num:" + n)
    for groups in _QUOTED.findall(text):
        q = next((g for g in groups if g), "").strip().lower()
        if q:
            out.add("q:" + q)
    return out


def shingles(text: str, n: int = 5) -> set[int]:
    """Fingerprints of every run of n words. Not hash(): that differs in every process, and these are saved."""
    words = _WORD.findall(text.lower())
    return {
        int.from_bytes(hashlib.blake2b(" ".join(words[i : i + n]).encode(), digest_size=8).digest(), "big")
        for i in range(len(words) - n + 1)
    }


def leaves(output: str) -> list[tuple[str, str]] | None:
    """(key, value) leaves of a YAML/JSON tool output, or None if it is not structured."""
    try:
        data = yaml.safe_load(output)
    except yaml.YAMLError:
        return None
    if not isinstance(data, (dict, list)):
        return None
    out: list[tuple[str, str]] = []

    def walk(node, key: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, str(k))
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif node is not None:
            out.append((key, str(node)))

    walk(data, "")
    return out


_ALPHA_TOKEN = re.compile(r"[A-Za-z][A-Za-z'’-]*[.,;:!?)]?")


def alpha_words(value: str) -> int:
    """Whitespace-separated tokens that are plain words (an email, IBAN group or id is not)."""
    return sum(1 for tok in value.split() if len(tok) > 1 and _ALPHA_TOKEN.fullmatch(tok.lstrip("(\"'")))


def is_free_text(value: str) -> bool:
    """Prose rather than a structured value: several real words, or long."""
    return alpha_words(value) >= 4 or len(value) > 80


def contains_phrase(haystack: str, phrase: str) -> bool:
    """Whole-word, case-insensitive containment."""
    phrase = phrase.strip().lower()
    if not phrase:
        return False
    return re.search(r"(?<![\w-])" + re.escape(phrase) + r"(?![\w-])", haystack.lower()) is not None


@dataclass
class RunState:
    run_id: str
    agent: str
    exposed: bool = False  # has read untrusted content
    injection_seen: bool = False
    max_injection: float = 0.0
    lockdown: bool = False  # a tripwire fired: every write/egress needs a human
    trust: float = 1.0
    lease_atoms: set = field(default_factory=set)
    lease_families: set = field(default_factory=set)
    lease_tools: set = field(default_factory=set)
    task_text: str = ""
    trusted: set = field(default_factory=set)
    untrusted: set = field(default_factory=set)
    freetext: set = field(default_factory=set)  # narrative text from internal systems (documents, notes)
    injected: set = field(default_factory=set)
    injected_text: list = field(default_factory=list)
    injected_shingles: set = field(default_factory=set)
    sensitive: dict = field(default_factory=dict)  # atom -> class rank
    sensitive_shingles: dict = field(default_factory=dict)  # shingle -> class rank
    calls: int = 0
    egress_calls: int = 0
    sealed: int = 0
    tripwires_fired: list = field(default_factory=list)
    records_read: dict = field(default_factory=dict)  # class rank -> records read in this run
    max_read_rank: int = -1  # highest class this run has read
    egress_bytes: int = 0  # bytes sent out by this run
    history: list = field(default_factory=list)  # (tool, action, class rank) of every executed call, in order
    last_seen: float = 0.0

    def injected_blob(self) -> str:
        return "\n".join(self.injected_text)

    def add_sensitive(self, value_atoms: set[str], rank: int) -> None:
        for a in value_atoms:
            if self.sensitive.get(a, -1) < rank:
                self.sensitive[a] = rank

    def add_sensitive_text(self, text: str, rank: int) -> None:
        for s in shingles(text):
            if self.sensitive_shingles.get(s, -1) < rank:
                self.sensitive_shingles[s] = rank
