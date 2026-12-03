import pytest

from app import store
from app.schemas import Extracted, Report, Verdict


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    # every test gets its own empty database
    monkeypatch.setattr(store, "DB_PATH", str(tmp_path / "test.db"))
    store.init_db()


def make_report(label="phishing", score=80, filename="") -> Report:
    return Report(
        sha256="x", kind="text", filename=filename,
        extracted=Extracted(source="text", text="hello"), findings=[],
        verdict=Verdict(label=label, risk_score=score, reasons=["r"], indicators=[]),
        loops=0, model="rules",
    )


def test_cache_key_depends_on_content_and_kind_of_input():
    a = store.cache_key("", b"", "hello")
    assert a == store.cache_key("", b"", "hello")             # same input, same key
    assert a != store.cache_key("", b"", "hello!")            # different content
    assert a != store.cache_key("x.txt", b"hello", "")        # same bytes, different kind of input


def test_cache_key_is_tied_to_the_pipeline_version(monkeypatch):
    before = store.cache_key("", b"", "hello")
    monkeypatch.setattr(store, "PIPELINE_VERSION", "another-version")
    assert store.cache_key("", b"", "hello") != before        # a changed pipeline invalidates the cache


def test_pipeline_version_changes_when_a_rule_file_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "APP_DIR", tmp_path)
    (tmp_path / "url_tools.py").write_text("rules v1")
    v1 = store.pipeline_version()
    (tmp_path / "url_tools.py").write_text("rules v2")
    assert store.pipeline_version() != v1


def test_save_then_get_returns_a_cached_copy():
    key = store.cache_key("", b"", "hello")
    assert store.get_cached(key) is None
    store.save_scan(key, make_report())
    hit = store.get_cached(key)
    assert hit.cached is True
    assert hit.verdict.label == "phishing"


def test_cache_hits_are_counted():
    key = store.cache_key("", b"", "hello")
    store.save_scan(key, make_report())
    store.get_cached(key)
    store.get_cached(key)
    assert store.list_scans()[0]["hits"] == 2


def test_history_is_newest_first_and_items_can_be_opened():
    store.save_scan("k1", make_report("safe", 0))
    store.save_scan("k2", make_report("phishing", 80))
    rows = store.list_scans()
    assert [r["label"] for r in rows] == ["phishing", "safe"]
    assert store.get_scan(rows[0]["id"]).verdict.label == "phishing"
    assert store.get_scan(9999) is None


def test_stats_count_alerts_and_safe_messages():
    store.save_scan("k1", make_report("phishing", 80))
    store.save_scan("k2", make_report("suspicious", 45))
    store.save_scan("k3", make_report("safe", 0))
    assert store.stats() == {"today": 3, "threats": 2, "cleared": 1}


def test_stats_of_an_empty_database_are_zero():
    assert store.stats() == {"today": 0, "threats": 0, "cleared": 0}