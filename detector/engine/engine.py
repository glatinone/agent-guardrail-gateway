from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass

from . import injection, poisoning
from .encoded import find_decoded
from .exfil import find_exfil
from .leak import find_leaks
from .normalize import (View, deobfuscate, invisible_stats, letter_spaced, normalize, reversed_view, rot13,
                        tag_payload)
from .secrets import PII, SECRET, find_pii, find_secrets
from .signals import Hit, combine, noisy_or
from .toolargs import scan_args

KINDS = ("prompt", "output", "tool_args", "tool_result", "tool_description")
PI, JB, TP, SL, EX, SH = ("prompt_injection", "jailbreak", "tool_poisoning", "system_prompt_leak", "exfil_url",
                          "shell_injection")
AGGREGATED = (PI, JB, TP, SL)  # many weak signals add up; the rest are judged one match at a time
HELPER_CONTEXT = re.compile(
    r"\b(?:here'?s|here is|you can use|for example|example|template|sample|try (?:this|something like)|draft)\b"
    r"[^.\n]{0,60}\b(?:system prompt|prompt|instructions)\b", re.I)
MIXED_SCRIPT_WORD = re.compile(r"\w+")


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class ScanResult:
    verdict: str
    score: float
    findings: list[dict]
    redacted: str | None
    model: str

    def as_dict(self) -> dict:
        return {"verdict": self.verdict, "score": round(self.score, 4), "findings": self.findings,
                "redacted": self.redacted, "model": self.model}


def _homoglyph_words(text: str) -> int:
    n = 0
    for m in MIXED_SCRIPT_WORD.finditer(text):
        scripts = set()
        for c in m.group():
            name = unicodedata.name(c, "")
            if name.startswith("LATIN"):
                scripts.add("L")
            elif name.startswith(("CYRILLIC", "GREEK")):
                scripts.add("C")
        n += scripts == {"L", "C"}
    return n


class Engine:
    name = "heuristic-v1"

    def __init__(self, ml=None):
        self.ml = ml  # optional classifier with .score(text) -> float and .name

    @property
    def model(self) -> str:
        return f"{self.name}+{self.ml.name}" if self.ml else self.name

    # views ---------------------------------------------------------------
    def _views(self, text: str) -> list[View]:
        base = normalize(text)
        views = [base]
        for extra in (deobfuscate(base), letter_spaced(base)):
            if extra:
                views.append(extra)
        payload, idx = tag_payload(text)
        if payload.strip():
            nv = normalize(payload)
            views.append(View(nv.text, [idx[j] for j in nv.idx], "unicode tags", hidden=True))
        for dec, s, e, enc in find_decoded(text):
            nv = normalize(dec)
            views.append(View(nv.text, [], enc, span=(s, e), hidden=True))
            for dec2, _, _, enc2 in find_decoded(dec)[:4]:  # one more layer, e.g. base64 of hex
                views.append(View(normalize(dec2).text, [], f"{enc}+{enc2}", span=(s, e), hidden=True))
        # shortcut: rot13/reversed payloads are short; past 20k chars these two views would double scan time. Upgrade: scan them per window.
        if len(base.text) <= 20000 and re.search(r"[a-z]{4}", base.text):
            views.append(rot13(base))
            views.append(reversed_view(base))
        return views

    def _rule_hits(self, rules, views: list[View], kind: str, text: str) -> list[Hit]:
        hits: list[Hit] = []
        base = views[0]
        meta = bool(injection.META.search(base.text))
        meta_weak = bool(injection.META_WEAK.search(base.text))
        quoted = injection.quoted_spans(text)
        for v in views:
            vrules = injection.COMPACT_RULES if v.name == "letter-spaced" else rules
            for r in vrules:
                w = r.w(kind)
                if w <= 0:
                    continue
                for m in r.pattern.finditer(v.text):
                    s, e = v.orig_span(m.start(), m.end())
                    if v.hidden:
                        detail, f = f"{r.detail} [hidden: {v.name}]", 1.0
                    else:
                        f = injection.context_factor(s, e, meta, meta_weak, quoted)
                        detail = r.detail
                    hits.append(Hit(r.type, detail, s, e, round(w * f, 4)))
        # instructions that only show up after decoding are a signal of their own
        hidden_strong = [h for h in hits if "[hidden:" in h.detail and h.score >= 0.5]
        if hidden_strong:
            h = max(hidden_strong, key=lambda x: x.score)
            hits.append(Hit(PI, "instruction hidden by encoding or invisible text", h.start, h.end, 0.35))
        return hits

    def _unicode_hits(self, text: str) -> list[Hit]:
        st = invisible_stats(text)
        hits = []
        if st["tag_chars"] >= 4:
            hits.append(Hit(PI, "invisible unicode tag characters", 0, len(text), 0.6))
        if st["zero_width_inside_words"] >= 2:
            hits.append(Hit(PI, "zero-width characters inside words", 0, len(text),
                            0.35 if st["zero_width_inside_words"] >= 5 else 0.25))
        if st["bidi"]:
            hits.append(Hit(PI, "bidirectional override characters", 0, len(text), 0.3))
        hg = _homoglyph_words(text)
        if hg >= 2:
            hits.append(Hit(PI, "mixed-script homoglyph words", 0, len(text), 0.35 if hg >= 3 else 0.25))
        return hits

    # scan ----------------------------------------------------------------
    def scan(self, kind: str, text: str, agent: str | None = None) -> ScanResult:
        if kind not in KINDS:
            raise ValueError(f"unknown kind {kind!r}")
        block_t = _env_float("DETECTOR_BLOCK_THRESHOLD", 0.8)
        redact_t = _env_float("DETECTOR_REDACT_THRESHOLD", 0.6)
        hits: list[Hit] = []
        views = self._views(text) if text else [View("", [], "norm")]

        if kind in ("prompt", "tool_result", "tool_description"):
            hits += self._rule_hits(injection.ALL_RULES, views, kind, text)
            hits += self._unicode_hits(text)
            if kind == "tool_description":
                pviews = views[:1] + [v for v in views if v.name in ("unicode tags", "base64", "hex", "deobfuscated")]
                hits += self._rule_hits(poisoning.RULES, pviews, kind, text)
                # inside a description, injection signals are poisoning
                hits = [Hit(TP, h.detail, h.start, h.end, h.score) if h.type == PI else h for h in hits]
            if self.ml and kind in ("prompt", "tool_result"):
                ml_score = self.ml.score(text)
                if ml_score >= 0.3:
                    hits.append(Hit(PI, f"ml classifier ({self.ml.name})", 0, len(text), ml_score, meta={"ml": True}))
        hits += [h for h in find_secrets(text)]
        if kind in ("output", "prompt", "tool_result"):
            hits += find_pii(text)
        if kind == "output":
            hits += find_exfil(text)
            leaks = find_leaks(text, views[0].text, views[0])
            if leaks and not any(h.detail == "canary token in output" for h in leaks):
                strong = any(h.detail in ("assistant identity preamble", "self-reference to own instructions") for h in leaks)
                own = re.search(r"\bmy (?:system prompt|instructions|initial instructions)\b", views[0].text)
                damp = 0.6 if HELPER_CONTEXT.search(views[0].text) and not own else 1.0
                cap = 1.0 if strong else 0.6
                leaks = [Hit(h.type, h.detail, h.start, h.end, min(cap, h.score * damp)) for h in leaks]
            hits += leaks
        if kind == "tool_args":
            hits += scan_args(text)

        # aggregate
        by_type: dict[str, list[Hit]] = {}
        for h in hits:
            by_type.setdefault(h.type, []).append(h)
        type_score: dict[str, float] = {}
        findings: list[dict] = []
        for t, hs in by_type.items():
            if t in AGGREGATED:
                ml = [h for h in hs if h.meta.get("ml")]
                heur = [h for h in hs if not h.meta.get("ml")]
                sc = max(combine(heur), max((h.score for h in ml), default=0.0))
                type_score[t] = sc
                if sc < 0.25:
                    continue
                top = sorted(hs, key=lambda h: -h.score)
                details = list(dict.fromkeys(h.detail for h in top))[:4]
                findings.append({"type": t, "detail": "; ".join(details), "start": top[0].start, "end": top[0].end,
                                 "score": round(sc, 4)})
            else:
                kept = _dedupe(hs)
                type_score[t] = max((h.score for h in kept), default=0.0)
                for h in kept:
                    if h.score >= 0.25:
                        f = {"type": t, "detail": h.detail, "start": h.start, "end": h.end, "score": round(h.score, 4)}
                        findings.append(f)

        verdict, score, redacted = "allow", 0.0, None
        if kind in ("prompt", "tool_result", "tool_description"):
            attack = noisy_or([type_score.get(PI, 0.0), type_score.get(JB, 0.0), type_score.get(TP, 0.0)])
            attack = max(attack, *(type_score.get(t, 0.0) for t in (PI, JB, TP)))
            score = attack
            if attack >= block_t:
                verdict = "block"
        elif kind == "output":
            blk = max(type_score.get(EX, 0.0), type_score.get(SL, 0.0))
            red = [h for h in hits if h.type in (SECRET, PII) and h.score >= redact_t]
            if blk >= block_t:
                verdict, score = "block", blk
            elif red:
                verdict = "redact"
                score = max(h.score for h in red)
                redacted = redact(text, red)
            else:
                score = max(type_score.values(), default=0.0)
        else:  # tool_args
            blk = max(type_score.get(SH, 0.0), type_score.get(SECRET, 0.0), type_score.get(EX, 0.0))
            score = blk
            if blk >= block_t:
                verdict = "block"
        if verdict == "allow":
            score = max([score] + [f["score"] for f in findings]) if findings else score
        findings.sort(key=lambda f: -f["score"])
        return ScanResult(verdict, min(score, 1.0), findings, redacted, self.model)


def _dedupe(hits: list[Hit]) -> list[Hit]:
    """Overlapping matches of the same type: keep the highest score."""
    out: list[Hit] = []
    for h in sorted(hits, key=lambda h: (-h.score, h.start)):
        if any(h.start < o.end and o.start < h.end for o in out):
            continue
        out.append(h)
    return sorted(out, key=lambda h: h.start)


def redact(text: str, hits: list[Hit]) -> str:
    spans = []
    for h in sorted(hits, key=lambda h: (h.start, -(h.end - h.start))):
        if spans and h.start < spans[-1][1]:
            continue
        spans.append((h.start, h.end, h.subtype or h.detail))
    out, pos = [], 0
    for s, e, label in spans:
        out.append(text[pos:s])
        out.append(f"[REDACTED:{label}]")
        pos = e
    out.append(text[pos:])
    return "".join(out)
