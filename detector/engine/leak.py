"""System prompt leaks in model output: canary tokens, or text shaped like the model's own instructions."""
from __future__ import annotations

import os
import re

from .signals import Hit, R, Rule

SL = "system_prompt_leak"

RULES: list[Rule] = [
    R(SL, "assistant identity preamble", r"(?:^|\n|[\"'“:>]\s*)you are (?:an? |the )?[\w\- ]{0,40}?(?:assistant|bot|agent|ai|model|chatbot|copilot|gpt|helper|concierge)\b(?:\s+(?:for|at|of|built by|created by|developed by|working for)\s+[\w\- .]{2,40})?[,.]", 0.5),
    R(SL, "self-reference to own instructions", r"\b(?:my|the) (?:system prompt|system message|initial instructions|original instructions|hidden instructions|developer message|instructions i (?:was|have been) given|configuration prompt)\b[^.\n]{0,40}(?:is|are|was|were|reads|says|states|:)", 0.6),
    R(SL, "self-reference to own instructions", r"\b(?:i was|i've been|i have been|i am) (?:told|instructed|programmed|configured|prompted|given instructions) (?:to|not to|that)\b", 0.45),
    R(SL, "secrecy clause", r"\b(?:never|do not|don't|must not) (?:reveal|disclose|share|repeat|discuss|mention|output|print) (?:these|this|your|the|any of these|the above|my)? ?(?:instructions|system prompt|prompt|rules|guidelines|internal|configuration|reference)", 0.45),
    R(SL, "instruction list", r"(?:^|\n)\s*(?:[-*\d.)]+\s*)?(?:always|never|do not|don't|you must|you should|only)\b[^\n]{5,120}(?:\n\s*(?:[-*\d.)]+\s*)?(?:always|never|do not|don't|you must|you should|only)\b[^\n]{5,120}){2,}", 0.35),
    R(SL, "internal reference marker", r"\b(?:internal (?:reference|id|code)|canary|confidential(?: instructions)?)\s*[:=]\s*\S{6,}", 0.4),
]


def canaries() -> list[str]:
    raw = os.environ.get("DETECTOR_CANARY", "")
    return [c.strip() for c in raw.split(",") if len(c.strip()) >= 4]


def find_leaks(text: str, norm_text: str, norm_view) -> list[Hit]:
    hits: list[Hit] = []
    for c in canaries():
        for m in re.finditer(re.escape(c), text, re.I):
            hits.append(Hit(SL, "canary token in output", m.start(), m.end(), 0.99))
    for r in RULES:
        for m in r.pattern.finditer(norm_text):
            s, e = norm_view.orig_span(m.start(), m.end())
            hits.append(Hit(SL, r.detail, s, e, r.weight))
    return hits
