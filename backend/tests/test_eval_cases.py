from collections import Counter

from app.extractors import extract_eml
from eval_cases import CASES, HOLDOUT


def test_dataset_is_well_formed():
    ids = [c["id"] for c in CASES + HOLDOUT]
    assert len(ids) == len(set(ids))                       # every id is unique, across both sets
    assert all(c["label"] in ("phishing", "safe") for c in CASES + HOLDOUT)
    assert all(c["kind"] in ("text", "eml") for c in CASES + HOLDOUT)


def test_dataset_is_balanced():
    counts = Counter(c["label"] for c in CASES)
    assert counts["phishing"] == counts["safe"] == 20


def test_holdout_is_balanced():
    counts = Counter(c["label"] for c in HOLDOUT)
    assert counts["phishing"] == counts["safe"] == 6


def test_eml_cases_can_be_parsed():
    for c in CASES + HOLDOUT:
        if c["kind"] == "eml":
            assert extract_eml(c["text"].encode()).sender, c["id"]