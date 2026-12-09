import pytest

from cyberprofile.utils import validators as v
from cyberprofile.utils.errors import ValidationError


@pytest.mark.parametrize("value,expected", [("Example.COM", "example.com"), (" a.b.example.org. ", "a.b.example.org"),
                                            ("bücher.de", "xn--bcher-kva.de")])
def test_domain_ok(value, expected):
    assert v.validate_domain(value) == expected


@pytest.mark.parametrize("value", ["", "localhost", "-bad.com", "a..com", "exa mple.com", "1.2.3.4", "x" * 64 + ".com",
                                   "ex_ample.com", "a.com/path", "a.com;ls"])
def test_domain_rejected(value):
    with pytest.raises(ValidationError):
        v.validate_domain(value)


def test_domain_non_string():
    with pytest.raises(ValidationError):
        v.validate_domain(None)  # type: ignore[arg-type]


def test_host_variants():
    assert v.validate_host("192.168.1.1") == "192.168.1.1"
    assert v.validate_host("Router") == "router"
    assert v.validate_host("::1") == "::1"
    with pytest.raises(ValidationError):
        v.validate_host("bad host")


@pytest.mark.parametrize("value,kind", [("10.0.0.5", "host"), ("10.0.0.0/24", "network"), ("host.example.com", "host")])
def test_scan_target_ok(value, kind):
    assert v.validate_scan_target(value)[0] == kind


@pytest.mark.parametrize("value", ["", "-sS", "10.0.0.1 10.0.0.2", "10.0.0.1,10.0.0.2", "10.0.0.1;id", "$(id)",
                                   "10.0.0.1|cat", "10.0.0.0/33", "a b"])
def test_scan_target_rejected(value):
    with pytest.raises(ValidationError):
        v.validate_scan_target(value)


def test_ports():
    assert v.validate_port_spec("22, 80,443") == "22,80,443"
    assert v.validate_port_spec("1-1024") == "1-1024"
    for bad in ("", "0", "70000", "5-1", "22;ls", "a", "1-", "--script=x"):
        with pytest.raises(ValidationError):
            v.validate_port_spec(bad)


def test_url():
    assert v.validate_url("example.com") == "https://example.com/"
    assert v.validate_url("http://Example.com:8080/a?b=1") == "http://example.com:8080/a?b=1"
    for bad in ("ftp://example.com", "https://user:pw@example.com", "https://", "javascript:alert(1)",
                "https://exa mple.com", "https://example.com:99999"):
        with pytest.raises(ValidationError):
            v.validate_url(bad)


def test_email():
    assert v.validate_email("john.doe+tag@Example.com") == ("john.doe+tag", "example.com")
    for bad in ("", "no-at.com", "a@@b.com", ".a@b.com", "a..b@c.com", "a@b", "a b@c.com", "a" * 65 + "@b.com"):
        with pytest.raises(ValidationError):
            v.validate_email(bad)


def test_cve_and_selector_and_keyword():
    assert v.validate_cve_id(" cve-2021-44228 ") == "CVE-2021-44228"
    with pytest.raises(ValidationError):
        v.validate_cve_id("CVE-21-1")
    assert v.validate_dkim_selector("selector1") == "selector1"
    with pytest.raises(ValidationError):
        v.validate_dkim_selector("bad selector;")
    assert v.validate_keyword("open\x00ssl") == "openssl"
    with pytest.raises(ValidationError):
        v.validate_keyword("a")


def test_text_and_scope():
    assert v.validate_text("  hi\x07 ", "x") == "hi"
    with pytest.raises(ValidationError):
        v.validate_text("", "Name")
    with pytest.raises(ValidationError):
        v.validate_text("x" * 11, "Name", max_len=10)
    assert v.validate_scope_entry("Example.com") == ("domain", "example.com")
    assert v.validate_scope_entry("10.1.2.3") == ("ip", "10.1.2.3")
    assert v.validate_scope_entry("10.1.2.7/24") == ("network", "10.1.2.0/24")
    with pytest.raises(ValidationError):
        v.validate_scope_entry("not valid")
