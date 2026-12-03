from app import graph as g
from app.schemas import Verdict


def setup(monkeypatch, require):
    # A fake model that hesitates ("suspicious", 45), like the real small model often does.
    def hesitating_model(text, checks="none", knowledge="none", model=None):
        return Verdict(label="suspicious", risk_score=45, reasons=["unsure"], indicators=[])

    monkeypatch.setattr(g, "ask_llm", hesitating_model)
    monkeypatch.setattr(g, "retrieve", lambda q, k=3: [])
    monkeypatch.setattr(g, "BIG_MODEL", "")
    monkeypatch.setattr(g, "REQUIRE_CORROBORATION", require)


OFFICIAL = "Here is the document we discussed: https://docs.google.com/document/d/1AbC/edit"
WEAK_SIGNAL = "Please download your invoice: https://invoices-portal.xyz/2291"


def test_policy_off_keeps_the_models_suspicion(monkeypatch):
    setup(monkeypatch, require=False)
    assert g.run(text=OFFICIAL).verdict.label == "suspicious"


def test_policy_on_downgrades_hesitation_without_evidence(monkeypatch):
    setup(monkeypatch, require=True)
    report = g.run(text=OFFICIAL)
    assert report.verdict.label == "safe"
    assert report.verdict.risk_score <= 30
    assert any(f.tool == "ai_uncorroborated" for f in report.findings)


def test_policy_on_keeps_suspicion_when_a_tool_agrees(monkeypatch):
    setup(monkeypatch, require=True)
    report = g.run(text=WEAK_SIGNAL)                  # the .xyz suffix is a (weak) tool finding
    assert report.verdict.label == "suspicious"