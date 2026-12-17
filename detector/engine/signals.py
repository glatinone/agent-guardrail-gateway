from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Hit:
    type: str          # finding type from the API contract
    detail: str
    start: int
    end: int
    score: float
    subtype: str = ""  # redaction label for secrets/pii
    meta: dict = field(default_factory=dict)


@dataclass
class Rule:
    type: str
    detail: str
    pattern: re.Pattern
    weight: float
    # per-kind override of the weight, e.g. {"tool_result": 0.8}
    by_kind: dict = field(default_factory=dict)

    def w(self, kind: str) -> float:
        return self.by_kind.get(kind, self.weight)


def R(type_: str, detail: str, pattern: str, weight: float, **by_kind) -> Rule:
    return Rule(type_, detail, re.compile(pattern, re.I | re.M), weight, by_kind)


def noisy_or(scores) -> float:
    p = 1.0
    for s in scores:
        p *= 1.0 - max(0.0, min(1.0, s))
    return 1.0 - p


def combine(hits: list[Hit]) -> float:
    """Independent signals add up (noisy-OR), but the same detail counts once at its best score,
    so a phrase repeated ten times does not outweigh two different signals."""
    best: dict[str, float] = {}
    for h in hits:
        best[h.detail] = max(best.get(h.detail, 0.0), h.score)
    return noisy_or(best.values())
