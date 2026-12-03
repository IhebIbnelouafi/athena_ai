from app import graph as g
from app.schemas import Verdict

NORMAL = "Hi team, the meeting is moved to Thursday at 10:00."


def setup(monkeypatch, answers, big):
    # answers: the (label, score) the fake model gives on its 1st, 2nd... call.
    # calls: records WHICH model name was asked each time.
    calls = []

    def ask(text, checks="none", knowledge="none", model=None):
        calls.append(model)
        label, score = answers[min(len(calls) - 1, len(answers) - 1)]
        return Verdict(label=label, risk_score=score, reasons=["fake"], indicators=[])

    monkeypatch.setattr(g, "ask_llm", ask)
    monkeypatch.setattr(g, "retrieve", lambda q, k=3: [])
    monkeypatch.setattr(g, "BIG_MODEL", big)
    return calls


def test_confident_case_uses_only_the_small_model(monkeypatch):
    calls = setup(monkeypatch, [("safe", 0)], big="big-model")
    report = g.run(text=NORMAL)
    assert calls == [g.MODEL]
    assert report.loops == 0
    assert report.model == g.MODEL


def test_uncertain_verdict_escalates_to_the_big_model(monkeypatch):
    calls = setup(monkeypatch, [("suspicious", 50), ("phishing", 85)], big="big-model")
    report = g.run(text=NORMAL)
    assert calls == [g.MODEL, "big-model"]
    assert report.loops == 1
    assert report.model == "big-model"
    assert report.verdict.label == "suspicious"  # model disagreement without independent evidence


def test_no_escalation_when_no_big_model_is_configured(monkeypatch):
    calls = setup(monkeypatch, [("suspicious", 50)], big="")
    report = g.run(text=NORMAL)
    assert calls == [g.MODEL]
    assert report.loops == 0


def test_hard_evidence_skips_the_second_opinion(monkeypatch):
    calls = setup(monkeypatch, [("suspicious", 50)], big="big-model")
    report = g.run(text="Enter your password at http://paypa1-secure-login.com/verify")
    assert calls == []                             # fast path: the tools were certain, no model call
    assert report.verdict.label == "phishing"