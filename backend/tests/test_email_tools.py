from app.email_tools import check_content, check_email
from app.extractors import extract_eml
from app.schemas import Anchor, Extracted


def make(**kw) -> Extracted:
    return Extracted(source="email", **kw)


def tools(findings) -> dict:
    # {"email_dmarc": "high", ...}: tool name -> severity
    return {f.tool: f.severity for f in findings}


# ---------- authentication ----------
def test_dmarc_fail_is_high():
    t = tools(check_email(make(auth_results="mx; spf=fail; dkim=none; dmarc=fail")))
    assert t["email_dmarc"] == "high"
    assert t["email_spf"] == "medium"


def test_auth_pass_is_clean():
    e = make(sender="sara@company.tn", auth_results="mx; spf=pass; dkim=pass; dmarc=pass")
    assert all(f.severity == "info" for f in check_email(e))


def test_missing_auth_is_only_info():
    assert tools(check_email(make()))["email_auth"] == "info"


# ---------- sender ----------
def test_display_name_impersonation():
    t = tools(check_email(make(sender='"PayPal Security" <help@random-mail.net>')))
    assert t["email_display_name"] == "high"


def test_official_sender_is_clean():
    e = make(sender='"PayPal" <service@paypal.com>', auth_results="spf=pass; dkim=pass; dmarc=pass")
    assert all(f.severity == "info" for f in check_email(e))


def test_reply_to_mismatch():
    e = make(sender="service@paypal.com", reply_to="helpdesk@gmail-verify.net")
    assert tools(check_email(e))["email_reply_to"] == "medium"

def test_missing_sender_is_noted():
    assert tools(check_email(make(auth_results="spf=pass")))["email_sender"] == "low"


# ---------- links ----------
def test_link_text_mismatch():
    e = make(anchors=[Anchor(text="https://www.paypal.com/secure",
                             href="http://paypa1-secure-login.com/verify")])
    assert tools(check_email(e))["email_link_mismatch"] == "high"


def test_link_same_domain_is_ok():
    e = make(anchors=[Anchor(text="www.paypal.com", href="https://www.paypal.com/signin")])
    assert "email_link_mismatch" not in tools(check_email(e))


def test_javascript_link():
    e = make(anchors=[Anchor(text="Open", href="javascript:alert(1)")])
    assert tools(check_email(e))["email_link_scheme"] == "high"


# ---------- attachments ----------
def test_double_extension():
    assert tools(check_email(make(attachments=["invoice.pdf.exe"])))["email_attachment"] == "high"


def test_macro_document():
    assert tools(check_email(make(attachments=["report.docm"])))["email_attachment"] == "medium"


def test_plain_pdf_is_ok():
    assert "email_attachment" not in tools(check_email(make(attachments=["invoice.pdf"])))


# ---------- wording ----------
def test_urgency_wording():
    e = make(text="URGENT: verify your password immediately, within 24 hours")
    assert tools(check_content(e))["urgency"] in ("low", "medium")


def test_payment_change():
    e = make(text="Our bank details have changed. Please use the new IBAN FR76 3000 1234.")
    assert tools(check_content(e))["payment_change"] == "medium"


def test_normal_text_is_clean():
    assert check_content(make(text="Hi team, the meeting is moved to Thursday at 10:00.")) == []


# ---------- the whole parser + tools together ----------
PHISHING_EML = """From: "PayPal Security" <security@paypa1-support.com>
Reply-To: helpdesk@gmail-verify.net
To: victim@example.com
Subject: URGENT: Your account will be suspended
Authentication-Results: mx.example.com; spf=fail; dkim=none; dmarc=fail
Content-Type: text/html; charset="utf-8"

<html><body>
<p>We detected unusual activity. Verify your password within 24 hours.</p>
<p><a href="http://paypa1-secure-login.com/verify">https://www.paypal.com/secure</a></p>
</body></html>
"""

LEGIT_EML = """From: Sara Ben Ali <sara@company.tn>
To: team@company.tn
Subject: Weekly meeting
Authentication-Results: mx.company.tn; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain; charset="utf-8"

Hi team, the meeting is moved to Thursday at 10:00.
"""


def test_full_phishing_eml():
    e = extract_eml(PHISHING_EML.encode())
    t = tools(check_email(e))
    assert e.anchors[0].href.startswith("http://paypa1")
    assert t["email_dmarc"] == "high"
    assert t["email_link_mismatch"] == "high"
    assert t["email_display_name"] == "high"
    assert t["email_reply_to"] == "medium"


def test_full_legit_eml_has_no_alarm():
    e = extract_eml(LEGIT_EML.encode())
    assert all(f.severity == "info" for f in check_email(e))
    assert check_content(e) == []