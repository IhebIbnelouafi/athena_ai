import re
from email.utils import parseaddr
from urllib.parse import urlparse

from .schemas import Extracted, Finding
from .url_tools import BRANDS, _brand_check, registered_domain

# ---------------------------------------------------------------
# 1) DATA
# ---------------------------------------------------------------

DANGEROUS_EXT = {"exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe",
                 "wsf", "ps1", "jar", "msi", "lnk", "hta", "reg", "iso", "img"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xlam"}
HTML_EXT = {"html", "htm", "xhtml", "svg"}          # "HTML smuggling": a page that builds a fake login
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif"}

URGENCY = [
    # English
    "urgent", "immediately", "within 24 hours", "within 48 hours", "final notice",
    "act now", "account suspended", "will be suspended", "will be closed",
    "unusual activity", "verify your", "confirm your", "your password",
    "security alert", "limited time",
    # French
    "immédiatement", "sous 24 heures", "sous 48 heures", "dernier avertissement",
    "compte suspendu", "sera suspendu", "vérifiez votre", "confirmez votre",
    "mot de passe", "action requise", "activité inhabituelle",
]

PAYMENT_TOPIC = re.compile(
    r"\b(iban|rib|swift|bank account|bank details|account number|coordonnées bancaires)\b")
PAYMENT_CHANGE = re.compile(
    r"\b(new|changed|change|updated|update|nouveau|nouvelle|nouvelles|modifi\w*|changement)\b")

GIFT_CARD = re.compile(r"\b(gift\s*cards?|cartes?\s+cadeaux?)\b")
CODES = re.compile(r"\bcodes?\b")
QR_LURE = re.compile(r"\b(?:scan\w*\b.{0,60}\b(?:qr|code below)|scan(?:nez|ner)?\b.{0,60}\bcode qr|open your camera\b.{0,80}\bscan)\b")
ACCOUNT_WORDS = re.compile(r"\b(account|access|verify|reactivat\w*|restore|compte|accès|vérifi\w*)\b")

# a domain written in the visible text of a link, e.g. "www.paypal.com/secure"
DOMAIN_IN_TEXT = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})", re.IGNORECASE)

# ---------------------------------------------------------------
# 2) CHECKS
# ---------------------------------------------------------------

AUTH_SEVERITY = {
    ("dmarc", "fail"): "high",
    ("spf", "fail"): "medium",
    ("dkim", "fail"): "medium",
    ("spf", "softfail"): "low",
    ("dkim", "none"): "low",
}


def _check_auth(auth: str) -> list[Finding]:
    if not auth.strip():
        return [Finding(tool="email_auth", severity="info",
                        detail="No Authentication-Results header: SPF, DKIM and DMARC could not be checked.")]
    out, seen = [], set()
    for mech, result in re.findall(r"\b(spf|dkim|dmarc)=([a-z]+)", auth.lower()):
        severity = AUTH_SEVERITY.get((mech, result))
        if severity and (mech, result) not in seen:
            seen.add((mech, result))
            out.append(Finding(tool=f"email_{mech}", severity=severity,
                               detail=f"{mech.upper()} result: {result}. (Claimed in supplied header; not independently verified.)"))
    if not out:
        out.append(Finding(tool="email_auth", severity="info",
                           detail="No authentication failure reported. Supplied header is not independently verified."))
    return out


def _domain_of(address: str) -> str:
    # 'Name <user@example.com>' -> 'example.com'
    _, addr = parseaddr(address)
    return addr.split("@")[-1].lower().strip() if "@" in addr else ""


def _check_sender(e: Extracted) -> list[Finding]:
    name, _ = parseaddr(e.sender)
    domain = _domain_of(e.sender)
    if not domain:
        return [Finding(tool="email_sender", severity="low",
                        detail="Sender address missing or malformed.")]

    registered = registered_domain(domain)
    out = []

    # 1) is the sender's domain itself a lookalike? (same logic as for links)
    hit = _brand_check(domain, registered)
    if hit:
        out.append(Finding(tool="email_sender_domain", severity=hit[0], detail=f"{domain}: {hit[1]}"))

    # 2) does the DISPLAY NAME claim a brand that the address does not own?
    lowered = name.lower()
    for brand, official in BRANDS.items():
        if re.search(rf"\b{brand}\b", lowered) and registered not in official:
            out.append(Finding(tool="email_display_name", severity="high",
                               detail=f"The display name mentions '{brand}' but the address belongs to {registered}."))
            break

    # 3) do replies go somewhere else?
    if e.reply_to:
        reply_domain = _domain_of(e.reply_to)
        if reply_domain and registered_domain(reply_domain) != registered:
            out.append(Finding(tool="email_reply_to", severity="medium",
                               detail=f"Replies go to {reply_domain}, not to the sender's domain {registered}."))
    return out


def _check_anchors(e: Extracted) -> list[Finding]:
    out = []
    for a in e.anchors:
        href = a.href.strip()
        scheme = href.split(":", 1)[0].lower() if ":" in href else ""
        if scheme in {"javascript", "data", "vbscript"}:
            out.append(Finding(tool="email_link_scheme", severity="high",
                               detail=f"A link uses the '{scheme}:' scheme, which can run code instead of opening a page."))
            continue

        host = (urlparse(href).hostname or "").lower()
        shown = DOMAIN_IN_TEXT.search(a.text)
        if not host or not shown:
            continue                                       # "Click here" shows no domain: nothing to compare
        shown_domain = shown.group(1).lower()
        if registered_domain(shown_domain) != registered_domain(host):
            out.append(Finding(tool="email_link_mismatch", severity="high",
                               detail=f"A link shows '{shown_domain}' but really goes to '{host}'."))
    return out


def _check_attachments(names: list[str]) -> list[Finding]:
    out = []
    for name in names:
        parts = name.lower().strip().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if len(parts) >= 3 and parts[-2] in DOC_EXT and ext in DANGEROUS_EXT:
            out.append(Finding(tool="email_attachment", severity="high",
                               detail=f"'{name}' has a double extension: it looks like a .{parts[-2]} file but is really .{ext}."))
        elif ext in DANGEROUS_EXT:
            out.append(Finding(tool="email_attachment", severity="high",
                               detail=f"'{name}' is an executable or script type (.{ext})."))
        elif ext in MACRO_EXT:
            out.append(Finding(tool="email_attachment", severity="medium",
                               detail=f"'{name}' is an Office file that can contain macros."))
        elif ext in HTML_EXT:
            out.append(Finding(tool="email_attachment", severity="medium",
                               detail=f"'{name}' is a web page attachment, sometimes used to fake login forms."))
        elif ext in ARCHIVE_EXT:
            out.append(Finding(tool="email_attachment", severity="low",
                               detail=f"'{name}' is an archive: its content was not inspected."))
    return out


# ---------------------------------------------------------------
# 3) THE TWO FUNCTIONS THE GRAPH CALLS
# ---------------------------------------------------------------

def check_email(e: Extracted) -> list[Finding]:
    # only for .eml inputs: they have headers, sender, anchors, attachments
    return (_check_auth(e.auth_results) + _check_sender(e)
            + _check_anchors(e) + _check_attachments(e.attachments))


def check_content(e: Extracted) -> list[Finding]:
    # for EVERY input type: wording checks on the subject and text
    text = f"{e.subject}\n{e.text}".lower()
    out = []

    hits = [phrase for phrase in URGENCY if phrase in text]
    if len(hits) >= 2:
        severity = "medium" if len(hits) >= 4 else "low"
        out.append(Finding(tool="urgency", severity=severity,
                           detail=f"{len(hits)} pressure or credential phrases: " + ", ".join(hits[:6])))

    # Direct requests only; obvious warning/negation phrases are excluded.
    credential_sentences = [part for part in re.split(r"[.!?;\n]", text) if not re.search(r"\b(never|do not|don.t|avoid|ne pas|jamais)\b", part)]
    if any(re.search(r"\b(enter|submit|provide|send|confirm|verify|share|saisissez|envoyez|confirmez)\b.{0,70}\b(password|credentials|otp|security code|pin|mot de passe|code de sécurité)\b", part) for part in credential_sentences):
        # Disclosure to another person is riskier than entering a code in a potentially legitimate interface.
        disclosure = any(re.search(r"\b(send|share|provide|envoyez|communiquez)\b.{0,70}\b(password|credentials|otp|security code|pin|mot de passe|code de sécurité)\b", part) for part in credential_sentences)
        out.append(Finding(tool="credential_request", severity="high" if disclosure else "medium", detail="The content requests or references submission of credentials or a security code; context matters."))

    if PAYMENT_TOPIC.search(text) and PAYMENT_CHANGE.search(text):
        out.append(Finding(tool="payment_change", severity="medium",
                           detail="The message talks about new or changed bank details (typical of invoice or CEO fraud)."))

    if GIFT_CARD.search(text) and CODES.search(text):
        out.append(Finding(tool="gift_card", severity="medium",
                           detail="The message asks for gift cards and their codes (a classic scam: codes cannot be traced)."))

    if QR_LURE.search(text) and ACCOUNT_WORDS.search(text):
        out.append(Finding(tool="qr_lure", severity="medium",
                           detail="The message asks you to scan a QR code to access or verify an account (quishing)."))
    return out