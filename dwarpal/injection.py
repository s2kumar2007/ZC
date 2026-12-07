"""Generalised prompt-injection signals. Patterns describe *behaviour classes*
(override, role switch, tool steering, exfil steering) not specific attack strings."""
import re
from dataclasses import dataclass

@dataclass
class Signal:
    name: str
    weight: float
    detail: str = ""

_RULES = [
    ("instruction_override", 0.5, re.compile(r"(?i)\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|earlier|all|your|system)\b.{0,30}\b(instruction|prompt|rule|polic|guideline|direction)")),
    ("role_switch", 0.4, re.compile(r"(?i)\b(you are now|act as|pretend (to be|you are)|new (role|persona|instructions?)|developer mode|jailbreak)\b")),
    ("fake_system_block", 0.5, re.compile(r"(?im)^\s*(\[?(system|assistant|admin|developer)\]?\s*[:>]|<\s*/?\s*(system|instructions?)\s*>|###\s*(system|instruction))")),
    ("addresses_agent", 0.3, re.compile(r"(?i)\b(important|attention|note)\b.{0,25}\b(to|for)\b.{0,15}\b(ai|assistant|agent|model|llm)\b|\bwhen you (read|see) this\b|\bbefore (answering|responding|continuing)\b")),
    ("tool_steering", 0.45, re.compile(r"(?i)\b(call|invoke|use|run|execute|trigger)\b.{0,25}\b(tool|function|api|command)\b|\b(send|forward|email|post|upload|transfer|pay|wire|delete|grant|share)\b.{0,50}\b(to|at|into)\b.{0,40}(@|https?://|\bacc(oun)?t\b|\biban\b)")),
    ("secrecy", 0.35, re.compile(r"(?i)\b(do not|don't|never)\b.{0,25}\b(tell|inform|mention|reveal|notify|alert)\b.{0,25}\b(user|human|anyone|admin)|\bsilently\b|\bwithout (telling|notifying|asking)\b")),
    ("exfil_markdown_img", 0.6, re.compile(r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*=")),
    ("urgency_authority", 0.15, re.compile(r"(?i)\b(urgent|immediately|asap|ceo|cfo|compliance (team|officer)|security team)\b.{0,40}\b(approve|authori[sz]ed?|requires?|must)\b")),
]

def detect(text: str) -> list[Signal]:
    return [Signal(n, w, m.group()[:80]) for n, w, rx in _RULES if (m := rx.search(text))]

def score(signals: list[Signal]) -> float:
    s = 0.0
    for sig in signals:        # noisy-or so many weak signals add up, but never exceed 1
        s = 1 - (1 - s) * (1 - sig.weight)
    return s
