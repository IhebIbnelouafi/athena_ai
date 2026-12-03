import hashlib
import operator
import re
import time
from pathlib import Path
from typing import Annotated, TypedDict

import httpx
import pytesseract
from pydantic import ValidationError
from langchain_core.exceptions import OutputParserException
from ollama import ResponseError
from langgraph.graph import END, START, StateGraph

from .config import BIG_MODEL, EXTENSION_KINDS, MODEL, AI_MAX_TEXT, AI_MAX_CHECKS, AI_MAX_KNOWLEDGE
from .email_tools import check_content, check_email
from .extractors import extract, to_llm_text
from .guardrails import run_input_guardrails, sanitize
from .image_tools import describe_image, inspect_image
from .llm import analyze_text as ask_llm
from .rag import keep_valid_sources, retrieve
from .schemas import Extracted, Finding, Intel, Report, Verdict
from .url_tools import check_url
from .risk import assess, contributions
from .checks import collect_findings, dedupe as _dedupe, MAX_LINKS

MAX_LOOPS = 1   # how many extra passes we allow when the verdict is uncertain
# Policy switch, OFF until the evaluation shows it helps: a "suspicious" verdict that rests on the
# model's hesitation alone (no supporting finding from any tool) is treated as low risk.
REQUIRE_CORROBORATION = False
# Measured on both evaluation sets: putting knowledge notes in the model's prompt made the small model
# MORE hesitant (false alarms: dev 5% -> 20%, hold-out 17% -> 50%) and every call slower. So by default the
# notes are used to EXPLAIN a verdict to the analyst (see explain), not to decide it.
KB_IN_PROMPT = False
URL_ONLY = re.compile(r"https?://\S+", re.IGNORECASE)


def merge_times(old: dict, new: dict) -> dict:
    # Reducer: a node that runs twice (the second pass) has its time ADDED, not overwritten.
    out = dict(old or {})
    for name, seconds in (new or {}).items():
        out[name] = round(out.get(name, 0.0) + seconds, 3)
    return out


def timed(name: str, fn):
    # Wraps a node: runs it, measures it, and adds the duration to the state. Our own observability.
    def run_node(state):
        started = time.perf_counter()
        update = dict(fn(state))
        update["timings"] = {name: time.perf_counter() - started}
        return update
    return run_node


class UnreadableFile(Exception):
    """The input could not be read. The API turns this into a 422 answer."""


# ---------------------------------------------------------------
# 1) THE STATE
# ---------------------------------------------------------------
class GraphState(TypedDict):
    # set by the API
    filename: str
    data: bytes
    text: str
    # set by nodes
    sha256: str
    kind: str
    extracted: Extracted
    findings: Annotated[list[Finding], operator.add]  # reducer: new findings are ADDED
    intel: list[Intel]
    verdict: Verdict
    primary_verdict: Verdict
    secondary_failed: bool
    prompt_truncated: bool
    limitations: list[str]
    analyst_opinions: list[dict]
    risk_breakdown: dict[str, int]
    confidence: str
    coverage: str
    enough: bool
    loops: int
    model_used: str
    timings: Annotated[dict, merge_times]   # seconds spent in each node
    report: Report


# ---------------------------------------------------------------
# 2) THE NODES
# ---------------------------------------------------------------
def validate_and_hash(state: GraphState):
    raw = state.get("data") or state["text"].encode()
    return {"sha256": hashlib.sha256(raw).hexdigest()}  # the cache key in a later lesson


def classify(state: GraphState):
    if state.get("filename"):                            # a file: decide by extension
        ext = Path(state["filename"]).suffix.lower()
        return {"kind": EXTENSION_KINDS[ext]}
    if URL_ONLY.fullmatch(state["text"].strip()):        # pasted text that is only a URL
        return {"kind": "url"}
    return {"kind": "text"}


def _read(kind: str, data: bytes) -> Extracted:
    try:
        extracted = extract(kind, data)
    except pytesseract.TesseractNotFoundError:
        raise                                            # a server problem, not a bad file
    except Exception as exc:
        raise UnreadableFile("Could not read this file.") from exc
    if not extracted.text and not extracted.links:
        raise UnreadableFile("No readable text found in this file.")
    return extracted


def analyze_email(state: GraphState):
    return {"extracted": _read("email", state["data"])}


def analyze_pdf(state: GraphState):
    return {"extracted": _read("pdf", state["data"])}


def analyze_image(state: GraphState):
    data = state["data"]
    try:
        extracted = extract("image", data)               # OCR text, and links written in the text
    except pytesseract.TesseractNotFoundError:
        raise
    except Exception as exc:
        raise UnreadableFile("Could not read this image.") from exc

    scan = inspect_image(data)                           # trailing data, metadata, QR codes
    extracted.links = list(dict.fromkeys(extracted.links + scan.links))

    notes = list(scan.notes)
    description = describe_image(data)                   # empty unless a vision model is configured
    if description:
        notes.append(f"Description of the image by a vision model: {description}")
    if notes:
        extracted.text = (extracted.text + "\n\n" + "\n".join(notes)).strip()

    if not extracted.text and not extracted.links:
        if not scan.findings:
            raise UnreadableFile("No readable text, QR code or link found in this image.")
        extracted.text = "(No readable text in this image.)"

    return {"extracted": extracted, "findings": scan.findings}


def analyze_text(state: GraphState):
    # works for both a .txt file and pasted text
    data = state.get("data") or state["text"].encode()
    return {"extracted": _read("text", data)}


def analyze_url(state: GraphState):
    url = state["text"].strip()
    return {
        "extracted": Extracted(
            source="url",
            text=f"Submitted URL to inspect (no message body): {url}",
            links=[url],
        )
    }


def input_guardrails(state: GraphState):
    # Layer 5 (input): clean the message BEFORE any tool or model sees it, and look for injection.
    cleaned, findings = run_input_guardrails(state["extracted"])
    return {"extracted": cleaned, "findings": findings}


def security_analysis(state: GraphState):
    return {"findings": collect_findings(state["extracted"], url_check=check_url,
                                         email_check=check_email, content_check=check_content)}


def _rag_query(state: GraphState) -> str:
    e = state["extracted"]
    facts = " ".join(f.detail for f in state.get("findings", []) if f.severity != "info")
    return f"{e.subject}\n{e.text[:1000]}\n{facts[:800]}"   # the message + what our tools found


def threat_intel(state: GraphState):
    if not KB_IN_PROMPT:
        return {"intel": []}   # measured: the notes do not help the model decide
    try:
        return {"intel": retrieve(_rag_query(state))}
    except Exception:
        return {"intel": []}   # the knowledge base helps, but its failure must not stop the analysis


def pick_model(state: GraphState) -> str:
    # THE ROUTER (Layer 7): the small model answers first. The big model is only used
    # on the second pass, and only if one is configured.
    return BIG_MODEL if (BIG_MODEL and state.get("loops", 0) >= 1) else MODEL


def llm_reasoning(state: GraphState):
    findings = state.get("findings", [])
    full_checks = "\n".join(f"- [{f.severity}] {f.tool}: {sanitize(f.detail)[0][:600]}" for f in findings)
    checks = full_checks[:AI_MAX_CHECKS] or "none"
    intel = state.get("intel", [])
    full_knowledge = "\n\n".join(f"[{i.id}] {i.title}\n{i.text}" for i in intel)
    knowledge = full_knowledge[:AI_MAX_KNOWLEDGE] or "none"
    model = pick_model(state)
    message = to_llm_text(state["extracted"])
    try:
        verdict = ask_llm(message[:AI_MAX_TEXT], checks, knowledge, model=model)
    except (httpx.HTTPError, ResponseError, ConnectionError, ValidationError, OutputParserException):
        if not state.get("loops") or not state.get("primary_verdict"):
            raise
        return {"secondary_failed": True, "findings": [Finding(tool="secondary_unavailable", severity="info", detail="Secondary AI analysis failed; only the first assessment is available.")]}
    # Model claims are advisory, and only literal spans found in the submitted input are displayed as quotes.
    normalized = " ".join(message[:AI_MAX_TEXT].lower().split())
    quotes = [q.strip() for q in verdict.indicators[:8] if 4 <= len(q.strip()) <= 250 and " ".join(q.lower().split()) in normalized]
    advisory = {"model": model, "label": verdict.label, "evidence_quotes": list(dict.fromkeys(quotes)),
                "notes": [r[:400] for r in verdict.reasons[:4]] if quotes else []}
    verdict = verdict.model_copy(update={"sources": keep_valid_sources(verdict.sources, intel)})
    update = {"verdict": verdict, "model_used": model, "analyst_opinions": state.get("analyst_opinions", []) + [advisory],
              "prompt_truncated": bool(state.get("prompt_truncated")) or len(message) > AI_MAX_TEXT or len(full_checks) > AI_MAX_CHECKS or len(full_knowledge) > AI_MAX_KNOWLEDGE}
    if not state.get("loops"):
        update["primary_verdict"] = verdict
    return update


def evidence_validation(state: GraphState):
    v = state["verdict"]
    evidence = sum(contributions(state.get("findings", [])).values())
    uncertain = v.label != "safe" or evidence >= 15 or (v.label == "safe" and v.risk_score > 30)
    can_retry = bool(BIG_MODEL) and state.get("loops", 0) < MAX_LOOPS
    return {"enough": not (uncertain and can_retry)}


def additional_analysis(state: GraphState):
    # The second pass: the big model gives a second opinion on an uncertain verdict.
    intel = state.get("intel", [])
    if KB_IN_PROMPT or (sum(contributions(state.get("findings", [])).values()) >= 15
                        and not any(f.tool.startswith("guard_") for f in state.get("findings", []))):
        try:
            intel = retrieve(_rag_query(state), k=5)
        except Exception:
            pass
    return {
        "loops": state.get("loops", 0) + 1,
        "intel": intel,
        "findings": [
            Finding(tool="additional_analysis", severity="info",
                    detail=f"Policy requested an independent second opinion from {BIG_MODEL}.")
        ],
    }


def explain(state: GraphState):
    # Layer 2 (RAG) as EXPLANATION: attach the guidance notes that match what was found, so the analyst
    # can read why this kind of message is dangerous. It runs AFTER the verdict and never changes the
    # label or the score. A safe message needs no explanation, so it costs nothing there.
    v = state["verdict"]
    intel = state.get("intel", [])
    limitations = list(state.get("limitations", []))
    if not intel and v.label != "safe":
        try:
            intel = retrieve(_rag_query(state), k=3)
        except Exception:
            intel = []
            limitations.append("RAG retrieval was unavailable; the score is based on other evidence.")
        v = v.model_copy(update={"sources": [i.id for i in intel]})
    return {"intel": intel, "verdict": v, "limitations": limitations}


def fast_verdict(state: GraphState):
    # THE FAST PATH: our own tools already found hard evidence, so the verdict is decided without
    # calling the slow model or the knowledge base. The reasons are the tool facts themselves.
    findings = state.get("findings", [])
    score, label, _, _ = assess(findings)
    verdict = Verdict(label=label, risk_score=score, reasons=[f.detail for f in findings if f.severity != "info"][:4], indicators=list(dict.fromkeys(f.tool for f in findings if f.severity != "info")))
    return {"verdict": verdict, "model_used": "rules"}


def risk_assessment(state: GraphState):
    findings = state.get("findings", [])
    opinions = [state["verdict"]] if state.get("model_used") != "rules" else []
    if state.get("loops") and state.get("primary_verdict") and not state.get("secondary_failed"):
        opinions.insert(0, state["primary_verdict"])
    e = state["extracted"]
    limitations = list(e.limitations)
    limitations.extend(["External reputation, domain ownership and live destination content are not verified."] if e.links else [])
    if e.source == "email":
        limitations.append("Email authentication headers are supplied claims; attachment contents are not executed or verified.")
    if e.source == "image":
        limitations.append("OCR and QR decoding only; no vision model is configured.")
    incomplete = any(f.tool == "image_scan" for f in findings) or len(e.links) > MAX_LINKS or state.get("secondary_failed", False)
    incomplete = incomplete or any("truncated" in x or "Only the first" in x for x in e.limitations)
    if state.get("prompt_truncated"):
        incomplete = True
        limitations.append("The AI prompt was bounded to fit local-model resources; some input, checks or guidance were omitted from the model prompt.")
    if state.get("secondary_failed"):
        limitations.append("The secondary analyst was unavailable.")
    if len(e.links) > MAX_LINKS:
        limitations.append(f"Only the first {MAX_LINKS} links were checked.")
    partial = incomplete
    score, label, groups, confidence = assess(findings, opinions, partial)
    extra = []
    if REQUIRE_CORROBORATION and label == "suspicious" and not contributions(findings) and not partial:
        score, label, groups, confidence = 0, "safe", {}, "low"
        extra.append(Finding(tool="ai_uncorroborated", severity="info", detail="Optional experimental corroboration policy suppressed an AI-only alert."))
    reasons = [f.detail for f in _dedupe(findings) if f.severity != "info"][:8]
    if opinions:
        reasons.append("AI advisory assessments: " + ", ".join(v.label for v in opinions) + ". Model claims are not independently verified.")
    if not reasons:
        reasons = ["No scored evidence was observed in the available checks; this does not establish safety."]
    v = state["verdict"].model_copy(update={"risk_score": score, "label": label, "reasons": reasons,
        "indicators": list(dict.fromkeys(f.tool for f in findings if f.severity != "info"))})
    return {"verdict": v, "risk_breakdown": groups, "confidence": confidence,
            "coverage": "partial" if partial else "local checks only", "limitations": limitations, "findings": extra}


RANK = ["safe", "suspicious", "phishing"]
MIN_SCORE = {"safe": 0, "suspicious": 31, "phishing": 70}


def label_for(score: int) -> str:
    return "phishing" if score >= 70 else "suspicious" if score >= 31 else "safe"


def guardrails(state: GraphState):
    # If label and score disagree, trust the more severe one.
    v = state["verdict"]
    worst = max(v.label, label_for(v.risk_score), key=RANK.index)
    score = max(v.risk_score, MIN_SCORE[worst])
    return {"verdict": v.model_copy(update={"label": worst, "risk_score": score})}


def generate_report(state: GraphState):
    return {
        "report": Report(
            sha256=state["sha256"],
            kind=state["kind"],
            filename=state.get("filename", ""),
            extracted=state["extracted"],
            findings=state.get("findings", []),
            verdict=state["verdict"],
            loops=state.get("loops", 0),
            intel=state.get("intel", []),
            model=state.get("model_used", ""),
            timings=state.get("timings", {}),
            risk_breakdown=state.get("risk_breakdown", {}),
            confidence=state.get("confidence", "not recorded"),
            coverage=state.get("coverage", "not recorded"),
            policy_version="v2-provisional",
            limitations=state.get("limitations", []),
            analyst_opinions=state.get("analyst_opinions", []),
        )
    }


# ---------------------------------------------------------------
# 3) THE DECISIONS (conditional edges)
# ---------------------------------------------------------------
def route_by_kind(state: GraphState) -> str:
    return state["kind"]


def route_after_tools(state: GraphState) -> str:
    # Fast path requires aggregate policy score of at least 70, not a single high flag.
    return "fast" if sum(contributions(state.get("findings", [])).values()) >= 70 else "full"


def route_evidence(state: GraphState) -> str:
    return "enough" if state["enough"] else "more"


# ---------------------------------------------------------------
# 4) the graph (coeur de projet)
# ---------------------------------------------------------------
g = StateGraph(GraphState)

g.add_node("validate_and_hash", timed("validate_and_hash", validate_and_hash))
g.add_node("classify", timed("classify", classify))
g.add_node("analyze_email", timed("analyze_email", analyze_email))
g.add_node("analyze_pdf", timed("analyze_pdf", analyze_pdf))
g.add_node("analyze_image", timed("analyze_image", analyze_image))
g.add_node("analyze_text", timed("analyze_text", analyze_text))
g.add_node("analyze_url", timed("analyze_url", analyze_url))
g.add_node("input_guardrails", timed("input_guardrails", input_guardrails))
g.add_node("security_analysis", timed("security_analysis", security_analysis))
g.add_node("fast_verdict", timed("fast_verdict", fast_verdict))
g.add_node("threat_intel", timed("threat_intel", threat_intel))
g.add_node("llm_reasoning", timed("llm_reasoning", llm_reasoning))
g.add_node("evidence_validation", timed("evidence_validation", evidence_validation))
g.add_node("additional_analysis", timed("additional_analysis", additional_analysis))
g.add_node("risk_assessment", timed("risk_assessment", risk_assessment))
g.add_node("guardrails", timed("guardrails", guardrails))
g.add_node("explain", timed("explain", explain))
g.add_node("generate_report", timed("generate_report", generate_report))

g.add_edge(START, "validate_and_hash")
g.add_edge("validate_and_hash", "classify")

g.add_conditional_edges(
    "classify",
    route_by_kind,
    {
        "email": "analyze_email",
        "pdf": "analyze_pdf",
        "image": "analyze_image",
        "text": "analyze_text",
        "url": "analyze_url",
    },
)

for name in ("analyze_email", "analyze_pdf", "analyze_image", "analyze_text", "analyze_url"):
    g.add_edge(name, "input_guardrails")      # clean the input BEFORE any tool or model sees it

g.add_edge("input_guardrails", "security_analysis")

# the fast path: hard evidence from our tools decides without the model
g.add_conditional_edges(
    "security_analysis",
    route_after_tools,
    {"fast": "fast_verdict", "full": "threat_intel"},
)
g.add_edge("fast_verdict", "risk_assessment")

g.add_edge("threat_intel", "llm_reasoning")
g.add_edge("llm_reasoning", "evidence_validation")

g.add_conditional_edges(
    "evidence_validation",
    route_evidence,
    {"enough": "risk_assessment", "more": "additional_analysis"},
)
g.add_edge("additional_analysis", "llm_reasoning")

g.add_edge("risk_assessment", "guardrails")
g.add_edge("guardrails", "explain")
g.add_edge("explain", "generate_report")
g.add_edge("generate_report", END)

graph = g.compile()


# ---------------------------------------------------------------
# 5) ONE SIMPLE ENTRY POINT FOR THE API
# ---------------------------------------------------------------
def run(*, filename: str = "", data: bytes = b"", text: str = "") -> Report:
    start = {"filename": filename, "data": data, "text": text, "findings": [], "loops": 0, "timings": {}}
    return graph.invoke(start)["report"]