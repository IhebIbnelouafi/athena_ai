from app.url_tools import check_url


def checks(url: str) -> dict:
    # {"url_lookalike": "high", ...}: tool name -> severity
    return {f.tool: f.severity for f in check_url(url)}


def test_character_substitution():
    assert checks("http://paypa1-secure-login.com/verify")["url_lookalike"] == "high"


def test_brand_as_subdomain():
    assert checks("https://paypal.com.account-check.net/login")["url_lookalike"] == "high"


def test_typosquat():
    assert checks("https://paypall.com/")["url_lookalike"] == "medium"


def test_ip_host():
    assert checks("http://192.168.1.5/login")["url_ip_host"] == "high"


def test_at_trick():
    assert checks("http://paypal.com@evil-site.net/")["url_userinfo"] == "high"


def test_punycode():
    assert "url_punycode" in checks("https://xn--pple-43d.com/")


def test_shortener():
    assert checks("https://bit.ly/3abc")["url_shortener"] == "low"


def test_official_sites_are_clean():
    assert check_url("https://www.paypal.com/signin") == []
    assert check_url("https://mail.google.com/") == []


def test_malformed_url_does_not_crash():
    assert check_url("http://[::1")  # must return a finding, not raise