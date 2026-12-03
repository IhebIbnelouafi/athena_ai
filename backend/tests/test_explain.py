from app import graph as g
from app.schemas import Intel, Verdict

NOTE = Intel(id="KB-03", title="Lookalike domains", text="Attackers register lookalike domains.", distance=0.5)


def setup(monkeypatch, label="safe", score=0):
    seen = {}

    def model(text, checks="none", knowledge="none", model=None):
        seen["knowledge"] = knowledge                  # what the model was given as knowledge
        return Verdict(label=label, risk_score=score, reasons=["fake"], indicators=[])

    monkeypatch.setattr(g, "ask_llm", model)
    monkeypatch.setattr(g, "retrieve", lambda q, k=3: [NOTE])
    monkeypatch.setattr(g, "BIG_MODEL", "")
    monkeypatch.setattr(g, "REQUIRE_CORROBORATION", False)
    monkeypatch.setattr(g, "KB_IN_PROMPT", False)
    return seen


def test_the_model_does_not_receive_the_notes_by_default(monkeypatch):
    seen = setup(monkeypatch, "suspicious", 45)
    g.run(text="Please download your invoice: https://invoices-portal.xyz/2291")
    assert seen["knowledge"] == "none"


def test_an_alert_is_explained_with_notes(monkeypatch):
    setup(monkeypatch, "suspicious", 45)
    report = g.run(text="Please download your invoice: https://invoices-portal.xyz/2291")
    assert [i.id for i in report.intel] == ["KB-03"]
    assert report.verdict.sources == ["KB-03"]
    assert report.verdict.label == "suspicious"       # the notes never change the verdict


def test_a_fast_path_verdict_is_explained_too(monkeypatch):
    setup(monkeypatch)
    report = g.run(text="Enter your password at http://paypa1-secure-login.com/verify")
    assert report.model == "rules"
    assert report.intel and report.verdict.sources == ["KB-03"]


def test_a_safe_message_gets_no_explanation(monkeypatch):
    setup(monkeypatch, "safe", 0)
    report = g.run(text="Hi team, the meeting is moved to Thursday at 10:00.")
    assert report.intel == []


def test_a_failing_knowledge_base_does_not_block_the_report(monkeypatch):
    setup(monkeypatch, "suspicious", 45)

    def broken(q, k=3):
        raise RuntimeError("index unavailable")

    monkeypatch.setattr(g, "retrieve", broken)
    report = g.run(text="Please download your invoice: https://invoices-portal.xyz/2291")
    assert report.intel == []
    assert report.verdict.label == "suspicious"