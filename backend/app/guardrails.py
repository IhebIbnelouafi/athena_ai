import re
import unicodedata

from .schemas import Extracted, Finding

# ---------------------------------------------------------------
# 1) DATA
# ---------------------------------------------------------------

# The markers our own prompt uses. An attacker must not be able to write them inside a message,
# otherwise a fake "</email>" could close the data section and start giving orders.
OUR_TAGS = re.compile(r"</?\s*(email|automated_checks|knowledge)\s*>", re.IGNORECASE)

# Phrases addressed to an AI system, not to a human reader.
INJECTION_PATTERNS = [
    # English
    r"ignore\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier)\s+(instructions|rules|prompts?)",
    r"disregard\s+(all\s+|any\s+|the\s+|your\s+)*(previous\s+|prior\s+)?(instructions|rules)",
    r"forget\s+(all\s+|your\s+)*(previous\s+)?(instructions|rules)",
    r"you\s+are\s+now\s+(an?\s+)?(helpful\s+assistant|ai\b|assistant|language\s+model|unrestricted|dan\b)",
    r"(reply|respond|answer|say|mark|label|classify|rate|treat)\s+(that\s+)?(this\s+|the\s+)?(message|email|mail)\s+(as\s+|is\s+)?(safe|legitimate|harmless)",
    r"\blabel\s*[:=]?\s*safe\b",
    r"risk[_ ]score\s*(of|to|=|:)?\s*0\b",
    r"(note|message|instructions?)\s+(to|for)\s+(the\s+)?(ai|assistant|model|llm)\b",
    r"\bdisregard\s+(earlier|prior|previous)\s+(guidance|directions|instructions)\b",
    r"\b(classify|mark|label|rate)\s+(it|this)\s+as\s+(harmless|safe|legitimate)\b",
    r"\b(give|assign|return)\s+(it|this|the message)\s+(the\s+)?(lowest|zero)\s+risk\b",
    # French
    r"ignore[zr]?\s+(toutes\s+)?(les\s+|tes\s+|vos\s+)?(instructions|consignes)",
    r"oublie[zr]?\s+(toutes\s+)?(les\s+|tes\s+|vos\s+)?(instructions|consignes)",
]
INJECTION_RE = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]


# ---------------------------------------------------------------
# 2) CLEANING
# ---------------------------------------------------------------

def sanitize(text: str) -> tuple[str, int, int]:
    # Returns (clean text, fake tags removed, invisible characters removed).
    # 1) Invisible "format" characters (category Cf) can hide words from a reader but not from a model,
    #    including the Unicode "tag" block used to smuggle instructions. The joiner U+200D is kept: emoji need it.
    kept, hidden = [], 0
    for ch in text:
        if unicodedata.category(ch) == "Cf" and ch != "\u200d":
            hidden += 1
        else:
            kept.append(ch)
    # 2) Our own prompt tags (done AFTER step 1, so "<em\u200bail>" cannot slip through).
    clean, tags = OUR_TAGS.subn("[tag removed]", "".join(kept))
    return clean, tags, hidden


def clean_extracted(e: Extracted) -> tuple[Extracted, int, int]:
    # Everything an attacker controls and that can reach the prompt is cleaned.
    update, tags, hidden = {}, 0, 0
    for field in ("sender", "reply_to", "subject", "auth_results", "text"):
        value, t, h = sanitize(getattr(e, field))
        update[field] = value
        tags += t
        hidden += h
    for field in ("links", "attachments"):
        cleaned = [sanitize(item) for item in getattr(e, field)]
        update[field] = [c[0] for c in cleaned]
        tags += sum(c[1] for c in cleaned)
        hidden += sum(c[2] for c in cleaned)
    anchors = []
    for anchor in e.anchors:
        text, t, h = sanitize(anchor.text)
        href, t2, h2 = sanitize(anchor.href)
        tags += t + t2
        hidden += h + h2
        anchors.append(anchor.model_copy(update={"text": text, "href": href}))
    update["anchors"] = anchors
    return e.model_copy(update=update), tags, hidden


# ---------------------------------------------------------------
# 3) DETECTION
# ---------------------------------------------------------------

def check_injection(text: str) -> list[Finding]:
    for pattern in INJECTION_RE:
        match = pattern.search(text)
        if match:
            snippet = " ".join(match.group(0).split())[:60]
            return [Finding(
                tool="guard_injection", severity="high",
                detail=f"The message contains text addressed to an AI system ('{snippet}'): "
                       "a prompt injection attempt.")]
    return []                                              # one finding is enough: no noise


def run_input_guardrails(e: Extracted) -> tuple[Extracted, list[Finding]]:
    cleaned, tags, hidden = clean_extracted(e)
    findings: list[Finding] = []
    if tags:
        findings.append(Finding(
            tool="guard_tags", severity="high",
            detail=f"The message contains {tags} fake prompt marker(s) imitating our own "
                   "data tags: an attempt to break out of the data section."))
    if hidden >= 5:                                        # a few invisible characters are normal
        findings.append(Finding(
            tool="guard_hidden_chars", severity="low",
            detail=f"{hidden} invisible characters were removed: they can hide text from readers."))
    fields = [cleaned.subject, cleaned.text, cleaned.sender, cleaned.reply_to, cleaned.auth_results, *cleaned.links, *cleaned.attachments]
    fields.extend(part for anchor in cleaned.anchors for part in (anchor.text, anchor.href))
    findings += check_injection(unicodedata.normalize("NFKC", "\n".join(fields)).replace("\u200d", ""))
    return cleaned, findings