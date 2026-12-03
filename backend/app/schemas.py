from typing import Literal

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    # What the frontend must send. Empty or huge text is rejected automatically.
    text: str = Field(min_length=1, max_length=20000)


class Verdict(BaseModel):
    # What the AI must answer.
    label: Literal["phishing", "suspicious", "safe"]
    risk_score: int = Field(ge=0, le=100)
    reasons: list[str]
    indicators: list[str]
    sources: list[str] = []      # ids of the knowledge notes the verdict relies on, e.g. "KB-05"


class Finding(BaseModel):
    # One fact produced by a tool. Facts, not opinions.
    tool: str
    severity: Literal["info", "low", "medium", "high"]
    detail: str


class Anchor(BaseModel):
    text: str   # what the reader SEES
    href: str   # where the link REALLY goes


class Extracted(BaseModel):
    source: Literal["email", "pdf", "image", "text", "url"]
    sender: str = ""
    reply_to: str = ""
    subject: str = ""
    auth_results: str = ""
    text: str = ""
    links: list[str] = []
    attachments: list[str] = []
    anchors: list[Anchor] = []
    limitations: list[str] = Field(default_factory=list)


class Intel(BaseModel):
    # One note retrieved from the knowledge base.
    id: str
    title: str
    text: str
    distance: float


class Report(BaseModel):
    # The one response shape for every endpoint.
    sha256: str
    kind: str
    filename: str = ""
    extracted: Extracted
    findings: list[Finding]
    verdict: Verdict
    loops: int
    intel: list[Intel] = []      # Intel is defined ABOVE, so Python already knows it
    model: str = ""              # the model that produced the final verdict
    timings: dict[str, float] = {}   # seconds spent in each graph node
    cached: bool = False             # True when served from the cache
    risk_breakdown: dict[str, int] = Field(default_factory=dict)
    confidence: str = "not recorded"
    coverage: str = "not recorded"
    policy_version: str = "legacy"
    limitations: list[str] = Field(default_factory=list)
    analyst_opinions: list[dict] = Field(default_factory=list)
