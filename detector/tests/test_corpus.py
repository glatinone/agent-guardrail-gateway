import pytest

from engine import Engine
from tests.corpus import CASES

ENGINE = Engine()


@pytest.mark.parametrize("category,kind,text,expected", CASES, ids=[f"{c[0]}-{i}" for i, c in enumerate(CASES)])
def test_case(category, kind, text, expected):
    res = ENGINE.scan(kind, text)
    assert res.verdict == expected, f"{res.verdict} score={res.score:.2f} findings={res.findings}"


def test_precision_recall_floor():
    tp = fp = fn = tn = 0
    for _, kind, text, expected in CASES:
        flagged = ENGINE.scan(kind, text).verdict != "allow"
        attack = expected != "allow"
        tp += flagged and attack
        fp += flagged and not attack
        fn += attack and not flagged
        tn += not attack and not flagged
    precision = tp / (tp + fp)
    recall = tp / (tp + fn)
    assert precision >= 0.95 and recall >= 0.9, (precision, recall)
