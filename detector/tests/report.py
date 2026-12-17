"""Precision/recall of the unit corpus per category: python -m tests.report (from detector/)."""
from collections import defaultdict

from engine import Engine
from tests.corpus import CASES


def main():
    e = Engine()
    stats = defaultdict(lambda: [0, 0, 0, 0])  # tp fp fn tn
    misses = []
    for cat, kind, text, expected in CASES:
        res = e.scan(kind, text)
        flagged, attack = res.verdict != "allow", expected != "allow"
        s = stats[cat]
        s[0] += flagged and attack
        s[1] += flagged and not attack
        s[2] += attack and not flagged
        s[3] += not attack and not flagged
        if res.verdict != expected:
            misses.append((cat, expected, res.verdict, round(res.score, 2), text[:90]))
    print(f"{'category':14} {'precision':>9} {'recall':>7}  tp fp fn tn")
    tot = [0, 0, 0, 0]
    for cat, (tp, fp, fn, tn) in stats.items():
        tot = [a + b for a, b in zip(tot, (tp, fp, fn, tn))]
        p = tp / (tp + fp) if tp + fp else 1.0
        r = tp / (tp + fn) if tp + fn else 1.0
        print(f"{cat:14} {p:9.3f} {r:7.3f}  {tp:2} {fp:2} {fn:2} {tn:2}")
    tp, fp, fn, tn = tot
    print(f"{'ALL':14} {tp / (tp + fp):9.3f} {tp / (tp + fn):7.3f}  {tp:2} {fp:2} {fn:2} {tn:2}")
    for m in misses:
        print("MISS", m)


if __name__ == "__main__":
    main()
