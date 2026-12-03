from app import graph as g
from app.schemas import Intel, Verdict


def fake_llm(label="safe", score=0, sources=None):
    # A stand-in for the real model: instant, free, and fully predictable.
    def ask(text, checks="none", knowledge="none", model=None):
        return Verdict(label=label, risk_score=score, reasons=["fake model"],
                       indicators=[], sources=sources or [])
    return ask


def no_knowledge(query, k=3):
    return []


def test_tools_override_a_wrong_model(monkeypatch):
    # The fake model wrongly says "safe". The URL tool finds a lookalike domain: the verdict must rise.
    monkeypatch.setattr(g, "ask_llm", fake_llm("safe", 0))
    monkeypatch.setattr(g, "retrieve", no_knowledge)
    report = g.run(text="URGENT: verify your password at http://paypa1-secure-login.com/verify")
    assert report.verdict.label == "phishing"
    assert report.verdict.risk_score >= 70
    assert any(f.tool == "url_lookalike" for f in report.findings)


def test_normal_message_stays_safe(monkeypatch):
    monkeypatch.setattr(g, "ask_llm", fake_llm("safe", 0))
    monkeypatch.setattr(g, "retrieve", no_knowledge)
    report = g.run(text="Hi team, the meeting is moved to Thursday at 10:00.")
    assert report.verdict.label == "safe"
    assert not any(f.severity == "high" for f in report.findings)


def test_a_pasted_url_takes_the_url_branch(monkeypatch):
    monkeypatch.setattr(g, "ask_llm", fake_llm("safe", 0))
    monkeypatch.setattr(g, "retrieve", no_knowledge)
    report = g.run(text="http://paypa1-secure-login.com/verify")
    assert report.kind == "url"
    assert any(f.tool == "url_lookalike" for f in report.findings)


def test_invented_citations_never_reach_the_report(monkeypatch):
    monkeypatch.setattr(g, "KB_IN_PROMPT", True)       # the mode in which the model can cite notes
    monkeypatch.setattr(g, "ask_llm", fake_llm("safe", 0, sources=["KB-05", "KB-99"]))
    monkeypatch.setattr(g, "retrieve",
                        lambda q: [Intel(id="KB-05", title="t", text="x", distance=0.4)])
    report = g.run(text="Hi team, the meeting is moved to Thursday at 10:00.")
    assert report.verdict.sources == ["KB-05"]