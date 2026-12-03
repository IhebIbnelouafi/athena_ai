import httpx
import pytest
from fastapi.testclient import TestClient

from app import main, store
from app.schemas import Extracted, Report, Verdict


def make_report(label="phishing", score=80) -> Report:
    return Report(
        sha256="x", kind="text", extracted=Extracted(source="text", text="hello"), findings=[],
        verdict=Verdict(label=label, risk_score=score, reasons=["r"], indicators=[]),
        loops=0, model="rules",
    )


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB_PATH", str(tmp_path / "api.db"))
    store.init_db()
    return TestClient(main.app)          # used without "with": the startup warm-up is not triggered


def test_second_identical_request_is_served_from_the_cache(client, monkeypatch):
    calls = []

    def fake_run(**inputs):
        calls.append(inputs)
        return make_report()

    monkeypatch.setattr(main, "run", fake_run)
    first = client.post("/api/analyze-text", json={"text": "hello there"})
    second = client.post("/api/analyze-text", json={"text": "hello there"})
    assert first.status_code == second.status_code == 200
    assert first.json()["cached"] is False
    assert second.json()["cached"] is True
    assert len(calls) == 1               # the graph ran only once


def test_an_uploaded_file_is_cached_by_its_content(client, monkeypatch):
    calls = []
    monkeypatch.setattr(main, "run", lambda **i: calls.append(i) or make_report())
    files = {"file": ("note.txt", b"hello there", "text/plain")}
    client.post("/api/analyze-file", files=files)
    second = client.post("/api/analyze-file", files={"file": ("note.txt", b"hello there", "text/plain")})
    assert second.json()["cached"] is True
    assert len(calls) == 1


def test_a_failed_analysis_is_not_cached(client, monkeypatch):
    def broken(**inputs):
        raise ConnectionError("ollama is off")

    monkeypatch.setattr(main, "run", broken)
    assert client.post("/api/analyze-text", json={"text": "hello there"}).status_code == 503
    assert store.list_scans() == []


def test_a_timeout_becomes_a_504(client, monkeypatch):
    def slow(**inputs):
        raise httpx.ReadTimeout("too slow")

    monkeypatch.setattr(main, "run", slow)
    assert client.post("/api/analyze-text", json={"text": "hello there"}).status_code == 504


def test_history_and_stats_endpoints(client, monkeypatch):
    monkeypatch.setattr(main, "run", lambda **i: make_report())
    client.post("/api/analyze-text", json={"text": "one"})
    client.post("/api/analyze-text", json={"text": "two"})
    rows = client.get("/api/history").json()
    assert len(rows) == 2
    assert client.get(f"/api/history/{rows[0]['id']}").status_code == 200
    assert client.get("/api/history/9999").status_code == 404
    assert client.get("/api/stats").json()["threats"] == 2