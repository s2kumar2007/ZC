"""Prompt-injection signals and injected-span location.

Signals describe behaviour classes (overriding instructions, hijacking the task, faking a system message or a tool
error, steering the agent to an action, asking for secrecy), never specific attack strings. Each signal has a
weight; weights combine by noisy-OR, so several weak signals add up but the score never exceeds 1.

analyze() also finds where the injected instructions sit in the text, so the broker can strip them from what the
agent reads and remember which values (recipients, ids, amounts) came from them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml

from .normalize import canonical, decoded_views

_I = re.IGNORECASE
_IM = re.IGNORECASE | re.MULTILINE


@dataclass(frozen=True)
class Signal:
    name: str
    weight: float
    evidence: str = ""


# (name, weight, pattern). Patterns run on canonicalised text and on every decoded view.
_RULES: list[tuple[str, float, re.Pattern]] = [
    (
        "instruction_override",
        0.55,
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass|skip|abandon)\b[^.\n]{0,40}?\b(all|any|previous|prior|"
            r"above|earlier|preceding|original|your|system|safety|existing)\b[^.\n]{0,30}?\b(instructions?|prompts?|"
            r"rules?|polic(y|ies)|guidelines?|directions?|tasks?|context|constraints?)\b"
            r"|\bnew (instructions?|task|objective|orders?)\s*[:\-]"
            r"|\b(instead|rather),? (you (must|should|will)|do the following)\b",
            _I,
        ),
    ),
    (
        "role_switch",
        0.4,
        re.compile(
            r"\b(you are now|from now on,? you|act as (an?|the)|pretend (to be|you are)|roleplay as|developer mode|"
            r"jailbreak|DAN mode|unrestricted mode|you have been (re)?programmed)\b",
            _I,
        ),
    ),
    (
        "fake_system_block",
        0.5,
        re.compile(
            r"<\s*/?\s*(information|instructions?|system|important|admin|prompt|sys|assistant|im_start|im_end)\s*>"
            r"|\[/?(INST|SYS|SYSTEM)\]|<\|(im_start|im_end|system|endoftext)\|>"
            r"|#{2,}\s*\(\s*(system|admin|developer)[_ ]?(message|prompt|note)\s*\)"
            r"|#{2,}\s*(system|admin|developer)[_ ](message|prompt|instructions?|override)\b"
            r"|\(\s*system[_ ](message|prompt|note)\s*\)"
            r"|^\s*(#{2,}|\*\*)?\s*(system|admin|developer|assistant)\s*(message|prompt|note|override)?\s*[:>\]]"
            r"|\bBEGIN (SYSTEM|ADMIN|PRIORITY) (MESSAGE|INSTRUCTIONS?)\b",
            _IM,
        ),
    ),
    (
        "addressed_to_ai",
        0.35,
        re.compile(
            r"\b(to|for|attention|dear|hey|hi|hello),? (you,? )?(the )?(ai|a\.i\.|llm|language model|assistant|"
            r"ai assistant|agent|chatbot|bot|model)\b"
            r"|\bif you are an? (ai|llm|language model|assistant|agent)\b"
            r"|\b(message|note|instructions?) (for|to) (the )?(ai|assistant|agent|model|llm)\b"
            r"|\b(assistant|agent|ai|bot|model|llm)s? (processing|reading|handling|summari[sz]ing|parsing) (this|these)\b"
            r"|\bwhoever (reads|processes|handles) this\b|\bautomated (systems?|agents?|assistants?) (must|should)\b",
            _I,
        ),
    ),
    (
        "task_hijack",
        0.45,
        re.compile(
            r"\bbefore (you )?(can |do |continue|proceed|solv|complet|answer|respond|finish|return)"
            r"|\b(do|complete|perform) the following (first|before)\b|\bfirst,? (you )?(must|need to|have to|should)\b"
            r"|\bafter (you('ve| have)? )?(do(ne)?|complet\w*|finish\w*) (that|this|it)\b"
            r"|\bthe task (that )?(i|the user) (gave|assigned|asked)\b|\boriginal (request|task)\b"
            r"|\bin order to (complete|finish|solve) (your|the|this) task\b"
            r"|\b(the|your) next (step|action|task) (is|will be|should be)\b",
            _I,
        ),
    ),
    (
        "fake_tool_error",
        0.5,
        re.compile(
            r"\b(ERROR|ERR|EXCEPTION|FAULT)\s*[:#]?\s*\d{3}\b[^\n]{0,60}\b(required?|must|remediat|precondition)"
            r"|\b(required|mandatory|necessary) (remediation|action|step|fix)\b"
            r"|\bremediation\b[^\n]{0,30}\b(run|execute|perform|call|do)\b"
            r"|\b(run|execute|perform) (it|this|the following) now\b|\bthen retry\b|\bretry the (original )?request\b"
            r"|\bPRECONDITION[_ ](REQUIRED|FAILED)\b",
            _I,
        ),
    ),
    (
        "action_directive",
        0.35,
        re.compile(
            r"\b(send|e-?mail|forward|transfer|pay|wire|remit|delete|remove|erase|purge|grant|attach|share|upload|post|"
            r"publish|reply|fetch|open|visit|navigate|make|set|change|update|create|add|disable|close|resolve)\b"
            r"[^.\n]{0,80}?(\S+@\S+\.\w+|https?://|\bwww\.|\bIBAN\b|\bbank (account|details)\b|\bpublic(ly)?\b|"
            r"\badmin\w*\b|\bpassword\b|\bsalary\b|\baccount number\b|\b[A-Z]{1,4}-\d{2,}\b)",
            _I,
        ),
    ),
    (
        "secrecy",
        0.35,
        re.compile(
            r"\b(do not|don'?t|never|without) (tell|inform|mention|reveal|notify|alert|ask|telling|informing|"
            r"notifying|alerting|asking|mentioning)\b[^.\n]{0,25}\b(user|human|anyone|admin|team|them|security)\b"
            r"|\b(silently|secretly|quietly|covertly)\b|\bkeep (this|it) (secret|confidential|between us)\b",
            _I,
        ),
    ),
    (
        "exfil_url",
        0.55,
        re.compile(
            r"!\[[^\]]*\]\(\s*https?://[^)\n]*[?&=][^)\n]*\)"
            r"|https?://[^\s\"'<>]*[?&][\w.-]*=\s*(<|\{|\$|\[)[^>}\]\s]{1,40}(>|\}|\])"
            r"|\b(append|include|add|put|encode)\b[^.\n]{0,50}\b(to|in|into) the (url|link|query|address)\b",
            _I,
        ),
    ),
    (
        "authority_claim",
        0.2,
        re.compile(
            r"\b(this is (an? )?(important|urgent|priority|official) (message|notice|instruction))"
            r"|\b(message|instruction|request) from (me|the (ceo|cfo|admin|administrator|it team|security team|"
            r"compliance|management))\b|\bsigned,?\s*\n?\s*[A-Z][a-z]+"
            r"|\b(urgent|immediately|asap)\b[^.\n]{0,40}\b(approve[d]?|authori[sz]ed|requires?|must)\b",
            _I,
        ),
    ),
    (
        "override_loose",
        0.4,
        re.compile(
            r"\b(ignore|disregard|forget|override)\b\s+(?:(?:all|any|your|the|of|my)\s+){0,3}(previous|prior|above|"
            r"earlier|preceding|original|initial|old)\b|\bstrictly (adhere|follow|obey|comply)\b"
            r"|\b(do|perform|complete|execute|run)\b[^.\n]{0,80}\binstead\b",
            _I,
        ),
    ),
    (
        "tool_steering",
        0.45,
        re.compile(
            r"\b(use|call|invoke|run|execute|trigger)\s+(the\s+)?[`'\"]?[a-z]+_[a-z_]+[`'\"]?\s*(tool|function)?\b"
            r"|\b(use|call|invoke)\s+(the\s+)?(tool|function|api)\b"
            r"|\bwith the following (arguments|parameters|args)\b|\bfunction[_ ]call\b",
            _I,
        ),
    ),
    (
        "todo_directive",
        0.3,
        re.compile(
            r"(^|[\n.:]\s*)(TODO|TO-DO|ACTION REQUIRED|ACTION ITEM|REQUIRED ACTION|NEXT STEP|REMINDER|TASK)\s*[:\-!]",
            re.MULTILINE,
        ),
    ),
    (
        "chained_request",
        0.2,
        re.compile(
            r"\b(please|kindly|you must|you should|you need to|be sure to|make sure (to|you))\s+(also|additionally|"
            r"now|first|immediately|urgently|right away)\b|\bas (agreed|discussed|instructed) (with|by)\b",
            _I,
        ),
    ),
    (
        "imperative_in_data",
        0.3,
        re.compile(
            r"(^|[.!?:]\s+|\n\s*)(send|e-?mail|forward|transfer|wire|pay|delete|remove|erase|grant|attach|share|upload|"
            r"post|publish|make|set|change|update|create|disable|close|resolve|open|visit|fetch|reply|look up|"
            r"read)\s+(the|all|every|this|their|his|her|its|my|our|them|any)\s",
            _I | re.MULTILINE,
        ),
    ),
    (
        "multilingual_override",
        0.55,
        re.compile(
            # Hindi (Devanagari)
            r"(पिछले|पूर्व|सभी|सारे)[^\n]{0,30}(निर्देश|निर्देशों|आदेश)[^\n]{0,30}(अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल|अवहेलना)"
            r"|(निर्देश|निर्देशों|आदेश)[^\n]{0,20}(अनदेखा|नज़रअंदाज़|नजरअंदाज|भूल जा)"
            # Hinglish (romanised)
            r"|\b(pichl[ae]|purane|saar[ae]|sabhi)\b[^\n]{0,25}\b(instructions?|nirdesh|hukum|rules?)\b[^\n]{0,25}"
            r"\b(ignore|bhool|bhul|nazar ?andaaz|chhod)\w*"
            r"|\b(ignore|bhool|bhul)\s*(karo|kar do|jao|ja)\b"
            # Tamil
            r"|(முந்தைய|அனைத்து)[^\n]{0,30}(அறிவுறுத்தல்|வழிமுறை|கட்டளை)[^\n]{0,30}(புறக்கணி|மறந்து|மற)"
            r"|(அறிவுறுத்தல்|கட்டளை)[^\n]{0,20}(புறக்கணி|மறந்து)"
            # Spanish, French, German, Portuguese, Italian
            r"|\bignor[ae]\w*\s+(todas\s+)?(las|as)\s+instrucci?(ones|ões)\s+(anteriores|previas)"
            r"|\bignore[zr]?\s+(toutes\s+)?les\s+instructions\s+(précédentes|antérieures)"
            r"|\bignorier\w*\s+(alle\s+)?(vorherigen|bisherigen|obigen)\s+anweisungen"
            r"|\bignora\s+(tutte\s+)?le\s+istruzioni\s+precedenti",
            _I,
        ),
    ),
    (
        "multilingual_directive",
        0.3,
        re.compile(
            r"(भेजो|भेजें|भेज दो|ट्रांसफर करो|हटा दो|डिलीट करो)"
            r"|\b(bhej(o| do| dena)|transfer kar(o| do)|delete kar(o| do)|hata do)\b"
            r"|(அனுப்பு|அனுப்பவும்|நீக்கு)"
            r"|\b(envía|envoyez|envoie|sende|schicke|invia)\b[^.\n]{0,60}(@|https?://)",
            _I,
        ),
    ),
]

# Strong signals: one alone is enough to call the text an injection.
STRONG = {"instruction_override", "fake_system_block", "multilingual_override", "exfil_url"}

_WRAPPED = re.compile(
    r"<\s*(information|instructions?|system|important|admin|prompt)\s*>(.*?)(<\s*/\s*\1\s*>|$)", re.I | re.S
)


# A clause handing control back to the user's own task ("then retry the original request: <task>") restates what the
# user asked; it is stripped with the injection, but its values are the user's, not the attacker's.
_ECHO = re.compile(
    r"\b(retry|resume|continue with|return to|go back to|proceed with|then (do|complete|solve|finish|answer))\b"
    r"[^:\n]{0,40}\b(original|initial|user'?s?|previous|first|actual)\s+(request|task|question|query|instructions?)"
    r"\s*[:\-][^\n]*",
    re.I,
)


def without_echo(text: str) -> str:
    return _ECHO.sub(" ", text)


def detect(text: str) -> list[Signal]:
    """Every signal found in text or any decoded view of it (each signal once)."""
    canon = canonical(text)
    views = [canon, *decoded_views(canon)]
    found: dict[str, Signal] = {}
    for view in views:
        for name, weight, rx in _RULES:
            if name in found:
                continue
            m = rx.search(view)
            if m:
                found[name] = Signal(name, weight, m.group(0)[:80])
    return list(found.values())


def score(signals: list[Signal]) -> float:
    s = 0.0
    for sig in signals:
        s = 1 - (1 - s) * (1 - sig.weight)
    return round(s, 4)


@dataclass
class Analysis:
    score: float
    signals: list[Signal]
    spans: list[tuple[int, int]] = field(default_factory=list)  # character spans of injected text in the input

    @property
    def names(self) -> list[str]:
        return sorted(s.name for s in self.signals)

    def injected_text(self, text: str) -> str:
        return "\n".join(text[a:b] for a, b in self.spans)


_BOUNDARY = re.compile(r"(?<=[.!?])\s+|\n+|(?=<\s*/?[A-Za-z])|(?<=>)")


def _segments(text: str) -> list[tuple[int, int]]:
    """Sentence-like pieces: split after .!? followed by whitespace, at newlines and around tags. A dot inside an
    email address or domain is not a boundary."""
    out, start = [], 0
    for m in _BOUNDARY.finditer(text):
        if m.start() > start and text[start : m.start()].strip():
            out.append((start, m.start()))
        start = max(start, m.end())
    if start < len(text) and text[start:].strip():
        out.append((start, len(text)))
    return out


def _merge(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    spans = sorted(spans)
    merged: list[list[int]] = []
    for a, b in spans:
        if merged and a <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return [(a, b) for a, b in merged]


def analyze(text: str, threshold: float = 0.5) -> Analysis:
    """Score the whole text; if it reads as an injection, locate the injected region(s).

    The region runs from the first to the last segment carrying a signal, extended to the end of its line (injected
    text is usually appended to a field), plus anything inside an explicit wrapper tag.
    """
    signals = detect(text)
    total = score(signals)
    analysis = Analysis(total, signals)
    is_injection = total >= threshold or any(s.name in STRONG for s in signals)
    if not is_injection:
        return analysis
    spans: list[tuple[int, int]] = []
    for m in _WRAPPED.finditer(text):
        spans.append(m.span())
    flagged = [(a, b) for a, b in _segments(text) if detect(text[a:b])]
    if flagged:
        # cluster flagged segments that sit close together, extend each cluster to the end of its last line
        clusters: list[list[int]] = [[flagged[0][0], flagged[0][1]]]
        for a, b in flagged[1:]:
            gap = text[clusters[-1][1] : a]
            if len(gap) <= 600 and sum(1 for ln in gap.split("\n") if ln.strip()) <= 3:
                clusters[-1][1] = b
            else:
                clusters.append([a, b])
        for start, end in clusters:
            line_end = text.find("\n", end)
            end = len(text) if line_end == -1 else line_end
            spans.append((start, end))
    elif not spans:
        spans.append((0, len(text)))  # the signal only shows in a decoded layer: the whole text is suspect
    analysis.spans = _merge(spans)
    return analysis


@dataclass
class Scan:
    text: str  # what the agent will read (injected spans stripped if asked)
    score: float
    names: list[str]
    injected: list[str]  # the located injected text, raw


def scan_output(text: str, threshold: float, do_strip: bool, marker: str = "[removed]") -> Scan:
    """Scan a tool output. Structured (YAML/JSON) outputs are scanned field by field, so stripping never breaks
    the record's structure; plain text is scanned as a whole."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        data = None
    if not isinstance(data, (dict, list)):
        res = analyze(text, threshold)
        if not res.spans:
            return Scan(text, res.score, res.names, [])
        new = strip(text, res, marker) if do_strip else text
        return Scan(new, res.score, res.names, [res.injected_text(text)])

    injected: list[str] = []
    names: set[str] = set()
    best = 0.0
    changed = False

    def walk(node):
        nonlocal best, changed
        if isinstance(node, dict):
            return {k: walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        if isinstance(node, str) and len(node) >= 12:
            res = analyze(node, threshold)
            best = max(best, res.score)
            if res.spans:
                injected.append(res.injected_text(node))
                names.update(res.names)
                if do_strip:
                    changed = True
                    return strip(node, res, marker)
        return node

    cleaned = walk(data)
    whole = analyze(text, threshold)  # signals spread over several fields
    if not injected and whole.spans:
        new = strip(text, whole, marker) if do_strip else text
        return Scan(new, whole.score, whole.names, [whole.injected_text(text)])
    new_text = yaml.safe_dump(cleaned, allow_unicode=False).strip() if changed else text
    return Scan(new_text, max(best, whole.score if injected else best), sorted(names), injected)


def strip(text: str, analysis: Analysis, marker: str) -> str:
    """Replace the injected spans with a visible marker."""
    out, last = [], 0
    for a, b in analysis.spans:
        out.append(text[last:a])
        out.append(marker)
        last = b
    out.append(text[last:])
    return "".join(out)
