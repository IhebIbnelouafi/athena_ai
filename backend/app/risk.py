"""Deterministic, provisional risk policy. Scores are not probabilities."""
from .schemas import Finding, Verdict

# Shared categories prevent repeated or correlated checks inflating the score.
GROUPS = {
    'url_lookalike': ('identity', 60), 'email_sender_domain': ('identity', 45),
    'email_display_name': ('identity', 45), 'email_link_mismatch': ('identity', 55),
    'url_userinfo': ('identity', 35), 'url_punycode': ('identity', 15),
    'url_ip_host': ('url_structure', 15), 'url_shortener': ('url_structure', 5),
    'url_tld': ('url_structure', 5), 'url_http': ('url_structure', 5),
    'url_subdomains': ('url_structure', 5), 'url_parse': ('url_structure', 10),
    'email_link_scheme': ('url_structure', 35), 'email_sender': ('mail', 5),
    'email_reply_to': ('mail', 15), 'email_spf': ('mail', 8), 'email_dkim': ('mail', 8),
    'email_dmarc': ('mail', 8), 'guard_injection': ('injection', 35),
    'guard_tags': ('injection', 20), 'guard_hidden_chars': ('injection', 5),
    'credential_request': ('intent', 40), 'payment_change': ('intent', 44),
    'gift_card': ('intent', 44), 'qr_lure': ('intent', 44), 'urgency': ('pressure', 10),
    'email_attachment': ('attachment', 25), 'image_trailing_data': ('attachment', 25),
    'image_metadata': ('attachment', 20), 'image_qr': ('qr', 8),
    'unsafe_scheme': ('url_structure', 35), 'unicode_mixed': ('identity', 20),
}

def contributions(findings: list[Finding]) -> dict[str, int]:
    result = {}
    for f in findings:
        if f.severity == 'info' or f.tool not in GROUPS:
            continue
        group, maximum = GROUPS[f.tool]
        # Severity describes the rule, not proof of maliciousness.
        weight = round(maximum * {'low': .5, 'medium': .75, 'high': 1}[f.severity])
        result[group] = max(result.get(group, 0), weight)
    return result

def assess(findings: list[Finding], opinions: tuple[Verdict, ...] | list[Verdict] = (), partial: bool = False):
    groups = contributions(findings)
    labels = [v.label for v in opinions]
    conflict = len(set(labels)) > 1
    if labels and any(x != 'safe' for x in labels):
        # AI assessments are advisory, never an arbitrary score or confirmation.
        groups['ai_review'] = 31 if sum(groups.values()) < 31 else 20
    score = min(100, sum(groups.values()))
    if (conflict or partial) and score < 31:
        groups["review_required"] = 31 - score
        score = 31
    label = 'phishing' if score >= 70 else 'suspicious' if score >= 31 else 'safe'
    observed = [k for k in groups if k not in ('ai_review', 'review_required')]
    confidence = 'low' if partial or conflict or not observed else 'high' if len(observed) >= 3 and score >= 70 else 'moderate'
    return score, label, groups, confidence
