from app import graph as g
from app.schemas import Verdict


def setup(monkeypatch):
    monkeypatch.setattr(g, "ask_llm", lambda *a, **k: Verdict(label="safe", risk_score=0, reasons=["fake"], indicators=[]))
    monkeypatch.setattr(g, "retrieve", lambda q, k=3: [])
    monkeypatch.setattr(g, "BIG_MODEL", "")


def test_times_of_a_repeated_node_are_added():
    assert g.merge_times({"a": 1.0}, {"a": 2.0, "b": 1.0}) == {"a": 3.0, "b": 1.0}


def test_the_fast_path_is_timed_and_never_touches_the_model(monkeypatch):
    setup(monkeypatch)
    report = g.run(text="Enter your password at http://paypa1-secure-login.com/verify")
    assert {"input_guardrails", "security_analysis", "fast_verdict", "explain"} <= set(report.timings)
    assert "llm_reasoning" not in report.timings


def test_the_full_path_times_the_model_step(monkeypatch):
    setup(monkeypatch)
    report = g.run(text="Hi team, the meeting is moved to Thursday at 10:00.")
    assert "llm_reasoning" in report.timings
    assert all(seconds >= 0 for seconds in report.timings.values())