import base64

import pytest

from cyberprofile.core.severity import Severity
from cyberprofile.security import email_checks as ec
from cyberprofile.services.email_service import run_email_analysis
from cyberprofile.utils.errors import ValidationError
from tests.conftest import FakeResolver


def titles(findings):
    return [f.title for f in findings]


def test_spf_missing_multiple_and_modes():
    _, f = ec.evaluate_spf("a.com", [])
    assert f[0].severity == Severity.MEDIUM
    _, f = ec.evaluate_spf("a.com", ["v=spf1 -all", "v=spf1 ~all"])
    assert f[0].title == "Multiple SPF records" and f[0].severity == Severity.HIGH
    _, f = ec.evaluate_spf("a.com", ["v=spf1 +all"])
    assert f[0].severity == Severity.HIGH
    _, f = ec.evaluate_spf("a.com", ["v=spf1 mx ?all"])
    assert "neutral" in f[0].title
    _, f = ec.evaluate_spf("a.com", ["v=spf1 mx ~all"])
    assert f[0].severity == Severity.LOW
    _, f = ec.evaluate_spf("a.com", ["v=spf1 mx -all"])
    assert f[0].severity == Severity.INFO
    _, f = ec.evaluate_spf("a.com", ["v=spf1 mx"])
    assert "no 'all'" in f[0].title


def test_spf_lookup_limit_recursive():
    table = {f"i{n}.com": [f"v=spf1 include:i{n + 1}.com -all"] for n in range(12)}
    fetch = lambda name: table.get(name, [])  # noqa: E731
    info, f = ec.evaluate_spf("a.com", ["v=spf1 include:i0.com -all"], fetch)
    assert info["dns_lookups"] > 10
    assert any("10 DNS-lookup limit" in t for t in titles(f))


def test_dmarc_cases():
    _, f = ec.evaluate_dmarc("a.com", [])
    assert f[0].title == "No DMARC record"
    _, f = ec.evaluate_dmarc("a.com", ["v=DMARC1; p=none; rua=mailto:x@a.com"])
    assert f[0].severity == Severity.MEDIUM
    _, f = ec.evaluate_dmarc("a.com", ["v=DMARC1; p=reject; pct=50"])
    assert any("50%" in t for t in titles(f)) and any("no aggregate" in t for t in titles(f))
    _, f = ec.evaluate_dmarc("a.com", ["v=DMARC1; p=reject; rua=mailto:x@a.com"])
    assert f[0].severity == Severity.INFO
    _, f = ec.evaluate_dmarc("a.com", ["v=DMARC1; rua=mailto:x@a.com"])
    assert "missing or invalid" in f[0].title


def test_dkim_cases():
    _, f = ec.evaluate_dkim("a.com", "s1", [])
    assert "No DKIM record" in f[0].title
    _, f = ec.evaluate_dkim("a.com", "s1", ["v=DKIM1; k=rsa; p="])
    assert "revoked" in f[0].title
    key2048 = base64.b64encode(b"\x00" * 294).decode()
    key1024 = base64.b64encode(b"\x00" * 162).decode()
    info, f = ec.evaluate_dkim("a.com", "s1", [f"v=DKIM1; k=rsa; p={key2048}"])
    assert info["estimated_rsa_bits"] == 2048 and f[0].severity == Severity.INFO
    _, f = ec.evaluate_dkim("a.com", "s1", [f"v=DKIM1; k=rsa; p={key1024}"])
    assert f[0].severity == Severity.LOW
    _, f = ec.evaluate_dkim("a.com", "s1", [f"v=DKIM1; t=y; p={key2048}"])
    assert any("testing mode" in t for t in titles(f))


def test_mx_cases():
    assert ec.evaluate_mx("a.com", [(0, "")], [])[0].severity == Severity.INFO
    assert "implicit" in ec.evaluate_mx("a.com", [], ["1.2.3.4"])[0].title
    assert "cannot receive" in ec.evaluate_mx("a.com", [], [])[0].title
    assert "Single mail exchanger" in ec.evaluate_mx("a.com", [(10, "m.a.com")], [])[0].title
    assert ec.evaluate_mx("a.com", [(10, "m1.a.com"), (20, "m2.a.com")], []) == []


def test_grade_thresholds():
    assert ec.grade([])[0] == "A"
    from cyberprofile.core.models import Finding
    many = [Finding("email", "a", "x", Severity.HIGH)] * 3
    assert ec.grade(many)[0] in ("D", "F")


def test_run_email_analysis_mocked(settings):
    r = FakeResolver({("example.com", "MX"): ["10 mail.example.com."],
                      ("example.com", "TXT"): ['"v=spf1 mx -all"'],
                      ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:d@example.com"']})
    result = run_email_analysis("User@Example.com", settings, resolver=r)
    assert result.target == "example.com"
    assert result.data["assessment"]["grade"] in "AB"
    assert "not checked" in result.data["dkim"]["note"]
    assert not result.errors


def test_run_email_validation_and_dns_errors(settings):
    with pytest.raises(ValidationError):
        run_email_analysis("nope", settings, resolver=FakeResolver())
    with pytest.raises(ValidationError):
        run_email_analysis("a@b.com", settings, dkim_selector="bad sel!", resolver=FakeResolver())
    r = FakeResolver(fail={("example.com", "MX")})
    result = run_email_analysis("a@example.com", settings, resolver=r)
    assert result.errors and result.status in ("partial", "ok")
