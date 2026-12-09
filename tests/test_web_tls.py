import ssl
from datetime import datetime, timedelta, timezone

import pytest
from requests.structures import CaseInsensitiveDict

from cyberprofile.core.severity import Severity
from cyberprofile.security import tls_checks as tc
from cyberprofile.security import web_checks as wc
from cyberprofile.services.web_service import run_web_assessment
from cyberprofile.utils.errors import AuthorizationError, NetworkError, ValidationError
from tests.conftest import FakeResponse, FakeSession

GOOD = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}


def titles(f):
    return [x.title for x in f]


def test_headers_all_good():
    assert wc.analyze_headers(CaseInsensitiveDict(GOOD), True, "a.com") == []


def test_headers_missing_everything():
    t = titles(wc.analyze_headers(CaseInsensitiveDict(), True, "a.com"))
    for expected in ("Missing Strict-Transport-Security (HSTS)", "Missing Content-Security-Policy",
                     "Missing clickjacking protection", "Missing X-Content-Type-Options: nosniff", "Missing Referrer-Policy"):
        assert expected in t


def test_headers_weak_values_and_disclosure():
    h = CaseInsensitiveDict({**GOOD, "Strict-Transport-Security": "max-age=100", "Content-Security-Policy": "script-src 'unsafe-inline'; frame-ancestors 'none'",
                             "Server": "Apache/2.4.49", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"})
    t = titles(wc.analyze_headers(h, True, "a.com"))
    assert "HSTS max-age is short" in t
    assert "Content-Security-Policy allows unsafe sources" in t
    assert "Server header discloses version information" in t
    assert "CORS allows any origin with credentials" in t


def test_hsts_not_required_on_http():
    assert "Missing Strict-Transport-Security (HSTS)" not in titles(wc.analyze_headers(CaseInsensitiveDict(), False, "a.com"))


def test_cookie_parsing_and_findings():
    c = wc.evaluate_cookie(wc.parse_set_cookie("sessionid=SECRETVALUE; Path=/"), True)
    assert not c.secure and not c.httponly
    assert "SECRETVALUE" not in str(c.to_dict())
    f = wc.cookie_findings([c], "a.com")
    assert f[0].severity == Severity.MEDIUM
    good = wc.evaluate_cookie(wc.parse_set_cookie("x=1; Secure; HttpOnly; SameSite=Lax; Path=/"), True)
    assert good.issues == []
    bad = wc.evaluate_cookie(wc.parse_set_cookie("x=1; SameSite=None"), True)
    assert "SameSite=None without Secure" in bad.issues


def test_set_cookie_header_fallback_split():
    class R:
        raw = None
        headers = CaseInsensitiveDict({"Set-Cookie": "a=1; Path=/, b=2; Secure"})

    assert len(wc.get_set_cookie_headers(R())) == 2


def test_redirects_not_followed_off_host():
    s = FakeSession({"https://a.com/": FakeResponse(301, {"Location": "https://evil.com/"})})
    chain, _ = wc.fetch_chain("https://a.com/", s)
    assert len(chain) == 1 and "external host" in chain[0]["note"]
    assert s.calls == [("GET", "https://a.com/")]


def test_redirect_same_host_followed_with_limit():
    s = FakeSession({"https://a.com/": FakeResponse(302, {"Location": "/x"}), "https://a.com/x": FakeResponse(200)})
    chain, resp = wc.fetch_chain("https://a.com/", s)
    assert [c["status"] for c in chain] == [302, 200] and resp.status_code == 200
    loop = FakeSession({"https://a.com/": FakeResponse(302, {"Location": "/"})})
    chain, _ = wc.fetch_chain("https://a.com/", loop)
    assert chain[-1]["note"] == "Redirect limit reached."


def test_http_to_https_check():
    ok = FakeSession({"http://a.com/": FakeResponse(301, {"Location": "https://a.com/"})})
    assert wc.check_http_to_https("a.com", ok)[0].severity == Severity.INFO
    none = FakeSession({"http://a.com/": FakeResponse(200)})
    assert wc.check_http_to_https("a.com", none)[0].severity == Severity.MEDIUM
    closed = FakeSession({})
    assert "not reachable" in wc.check_http_to_https("a.com", closed)[0].title


def test_options_flags_methods():
    s = FakeSession({"https://a.com/": FakeResponse(200, {"Allow": "GET, TRACE, PUT"})})
    assert "TRACE" in wc.check_options("https://a.com/", s)[0].title
    assert wc.check_options("https://a.com/", FakeSession({})) == []


def test_status_finding_levels():
    assert wc.status_finding("a", 503).severity == Severity.LOW
    assert wc.status_finding("a", 404).severity == Severity.INFO


# ---------------------------------------------------------------- TLS
def cert(days):
    end = datetime.now(timezone.utc) + timedelta(days=days)
    return {"notAfter": end.strftime("%b %d %H:%M:%S %Y GMT"), "subjectAltName": (("DNS", "a.com"),),
            "subject": ((("commonName", "a.com"),),), "issuer": ((("organizationName", "CA"),),)}


def info(**kw):
    base = {"verified": True, "verify_error": "", "protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "cipher_bits": 256, "cert": cert(90)}
    base.update(kw)
    return base


def test_tls_healthy():
    f = tc.analyze_tls(info(), "a.com", {"TLSv1.0": False, "TLSv1.1": False})
    assert titles(f) == ["TLS configuration looks sound"]


def test_tls_expiry_levels():
    assert tc.analyze_tls(info(cert=cert(-3)), "a.com")[0].title == "Certificate has expired"
    assert tc.analyze_tls(info(cert=cert(5)), "a.com")[0].severity == Severity.MEDIUM
    assert tc.analyze_tls(info(cert=cert(20)), "a.com")[0].severity == Severity.LOW


def test_tls_verification_failures():
    f = tc.analyze_tls(info(verified=False, cert=None, verify_error="self-signed certificate"), "a.com")
    assert f[0].title == "Self-signed certificate"
    f = tc.analyze_tls(info(verified=False, cert=None, verify_error="Hostname mismatch"), "a.com")
    assert "does not match" in f[0].title


def test_tls_legacy_and_weak():
    f = tc.analyze_tls(info(protocol="TLSv1.1", cipher_bits=64), "a.com", {"TLSv1.0": True, "TLSv1.1": None})
    t = titles(f)
    assert "Negotiated protocol is TLSv1.1" in t and "Server accepts deprecated TLSv1.0" in t and "Weak negotiated cipher" in t


def test_cert_time_parser_matches_ssl_module():
    assert ssl.cert_time_to_seconds(cert(1)["notAfter"]) > 0


# ------------------------------------------------------------ service
def routes(**extra):
    r = {"https://a.com/": FakeResponse(200, CaseInsensitiveDict(GOOD), set_cookies=["sid=1; Path=/"]),
         "http://a.com/": FakeResponse(301, {"Location": "https://a.com/"})}
    r.update(extra)
    return r


def test_web_service_mocked(settings):
    result = run_web_assessment("a.com", settings, confirmed=True, session=FakeSession(routes()),
                                tls_fetcher=lambda *a: info(), legacy_probe=lambda *a: {"TLSv1.0": False, "TLSv1.1": False})
    t = titles(result.findings)
    assert any(x.startswith("Cookie 'sid'") for x in t)
    assert "HTTP redirects to HTTPS" in t
    assert result.data["tls"]["certificate"]["subject"]["commonName"] == "a.com"
    assert "cert" not in result.data["tls"]


def test_web_service_authorization(settings):
    s = FakeSession(routes())
    with pytest.raises(AuthorizationError):
        run_web_assessment("a.com", settings, confirmed=False, session=s)
    with pytest.raises(AuthorizationError):
        run_web_assessment("a.com", settings, confirmed=True, scope=[("domain", "other.org")], session=s)
    assert s.calls == []
    with pytest.raises(ValidationError):
        run_web_assessment("ftp://a.com", settings, confirmed=True, session=s)


def test_web_service_network_error_is_reported_not_raised(settings):
    def broken(*a):
        raise NetworkError("TLS connection failed")

    result = run_web_assessment("https://a.com", settings, confirmed=True, session=FakeSession({}),
                                tls_fetcher=broken, legacy_probe=broken)
    assert result.errors and result.status in ("error", "partial")
