import ipaddress
import re
from urllib.parse import urlparse

from .schemas import Finding

# ---------------------------------------------------------------
# 1) DATA: plain lists the checks rely on
# ---------------------------------------------------------------

# Brand -> its official domains. A small list for learning: it must be extended.
BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com",
                  "microsoftonline.com", "office365.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "googleapis.com",
               "gstatic.com", "google-analytics.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.fr", "amazon.de", "amazon.co.uk", "amazonaws.com"},
    "facebook": {"facebook.com", "fb.com", "fb.me"},
    "instagram": {"instagram.com"},
    "netflix": {"netflix.com"},
    "linkedin": {"linkedin.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
}

# Suffixes made of two parts, so we find the real "registered" domain.
TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.jp", "com.br", "co.in",
    "com.tn", "org.tn", "gov.tn", "edu.tn",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy",
}

RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "tk", "ml", "ga", "cf", "gq",
    "work", "stream", "icu", "cyou", "rest", "monster",
}

# Characters attackers swap to imitate letters: paypa1 -> paypal
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})


# ---------------------------------------------------------------
# 2) HELPERS: small functions used by the main check
# ---------------------------------------------------------------

def deleet(text: str) -> str:
    # undo the common substitutions: "paypa1" -> "paypal", "rnicrosoft" -> "microsoft"
    return text.translate(LEET).replace("rn", "m").replace("vv", "w")


def edit_distance(a: str, b: str) -> int:
    # Levenshtein: the minimum number of single-character edits (insert, delete, replace)
    # that turn a into b. "paypall" -> "paypal" is 1.
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registered_domain(host: str) -> str:
    # "mail.google.com" -> "google.com"; "shop.example.co.uk" -> "example.co.uk"
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _brand_check(shown: str, registered: str):
    # Returns (severity, detail) for the first brand imitation found, or None.
    label = registered.split(".")[0]                       # "paypa1-secure-login"
    parts = label.split("-")                               # ["paypa1", "secure", "login"]
    subdomains = [s for s in shown.removesuffix(registered).split(".") if s]

    for brand, official in BRANDS.items():
        if registered in official:
            continue                                       # the real site: nothing to report

        # 1) the brand used as a subdomain of someone else's site
        if any(deleet(s) == brand for s in subdomains):
            return "high", (f"'{brand}' appears as a subdomain of {registered}, "
                            f"which is not an official {brand} domain.")

        # 2) the brand inside the registered domain
        for part in parts:
            norm = deleet(part)
            if norm == brand:
                if part != brand:
                    return "high", f"'{part}' imitates '{brand}' using character substitution."
                if label == brand:
                    return "medium", f"'{brand}' used with an unofficial suffix ({registered})."
                return "high", f"'{brand}' is part of the unofficial domain {registered}."
            if len(brand) >= 5 and len(norm) >= 5 and edit_distance(norm, brand) == 1:
                return "medium", f"'{part}' is one character away from '{brand}'."
    return None


# ---------------------------------------------------------------
# 3) THE TOOL: the one function the graph calls
# ---------------------------------------------------------------

def check_url(raw: str) -> list[Finding]:
    url = raw.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url, re.IGNORECASE):
        url = "http://" + url                              # allow "example.com/login"

    try:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        parsed.port                                        # raises ValueError if the port is invalid
    except ValueError:
        return [Finding(tool="url_parse", severity="medium", detail=f"Malformed URL: {raw[:80]}")]
    if not host:
        return []

    out: list[Finding] = []

    def add(tool: str, severity: str, detail: str):
        out.append(Finding(tool=tool, severity=severity, detail=f"{host}: {detail}"))

    if parsed.scheme not in {"http", "https"}:
        add("unsafe_scheme", "high", "Non-HTTP(S) scheme; destination was not opened.")
        return out

    # --- text before '@' is not the destination ---
    if parsed.username:
        severity = "high" if "." in parsed.username else "medium"
        add("url_userinfo", severity,
            f"the text before '@' ({parsed.username}) is not the destination; the browser goes to {host}.")

    # --- raw IP address (also catches 3232235777 and 0xC0A80105) ---
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = bool(re.fullmatch(r"0x[0-9a-f]+|\d+", host))
    if is_ip:
        add("url_ip_host", "high", "the link points to a raw IP address instead of a domain name.")
        return out                                         # domain checks make no sense for an IP

    # --- punycode / non-ASCII lookalikes ---
    shown = host
    if any(label.startswith("xn--") for label in host.split(".")):
        try:
            shown = host.encode("ascii").decode("idna")    # what the browser may display
        except UnicodeError:
            pass
        add("url_punycode", "medium", f"internationalised domain; it can display as '{shown}'.")
    elif not host.isascii():
        add("url_punycode", "medium", "the domain contains non-ASCII characters that can imitate Latin letters.")

    import unicodedata
    scripts = {unicodedata.name(c, "").split(" ")[0] for c in shown if c.isalpha()}
    if {"LATIN", "CYRILLIC"} <= scripts or {"LATIN", "GREEK"} <= scripts:
        add("unicode_mixed", "medium", "Mixed Latin and Cyrillic/Greek characters; possible visual impersonation.")
    registered = registered_domain(shown)
    suffix = registered.rsplit(".", 1)[-1]
    subdomains = [s for s in shown.removesuffix(registered).split(".") if s]

    if registered in SHORTENERS:
        add("url_shortener", "low", "URL shortener: the real destination is hidden.")

    brand = _brand_check(shown, registered)
    if brand:
        add("url_lookalike", brand[0], brand[1])

    if suffix in RISKY_TLDS:
        add("url_tld", "low", f"the '.{suffix}' suffix is frequently abused (weak signal).")

    if len(subdomains) >= 3:
        add("url_subdomains", "low", f"unusually deep subdomain chain ({len(subdomains)} levels).")

    if raw.strip().lower().startswith("http://"):
        add("url_http", "low", "the link is not encrypted (http, not https).")

    return out