import pytest

from cyberprofile.security import dns_tools, subdomains, whois_tools
from cyberprofile.services.osint_service import run_osint
from cyberprofile.utils.errors import NetworkError, ValidationError
from tests.conftest import FakeResolver, FakeResponse, FakeSession


def test_txt_chunks_joined():
    assert dns_tools.txt_to_str('"v=spf1 " "include:a.com -all"') == "v=spf1 include:a.com -all"


def test_query_handles_missing_and_errors():
    r = FakeResolver({("a.com", "A"): ["1.2.3.4"]}, fail={("a.com", "MX")})
    assert dns_tools.query(r, "a.com", "A") == ["1.2.3.4"]
    assert dns_tools.query(r, "a.com", "AAAA") == []
    with pytest.raises(NetworkError):
        dns_tools.query(r, "a.com", "MX")


def test_lookup_all_collects_errors():
    r = FakeResolver({("a.com", "A"): ["1.2.3.4"]}, fail={("a.com", "NS")})
    records, errors = dns_tools.lookup_all(r, "a.com")
    assert records["A"] == ["1.2.3.4"] and records["NS"] == []
    assert len(errors) == 1


def test_parse_mx_sorted():
    assert dns_tools.parse_mx(["20 b.example.com.", "10 A.example.com.", "junk"]) == [(10, "a.example.com"), (20, "b.example.com")]


def test_rdap_parse_and_privacy():
    payload = {"events": [{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"},
                          {"eventAction": "expiration", "eventDate": "2099-01-01T00:00:00Z"}],
               "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Private Person"]]]},
                            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Acme Registrar"]]]}],
               "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}], "status": ["active"],
               "secureDNS": {"delegationSigned": True}}
    data = whois_tools.parse_rdap(payload)
    assert data["registrar"] == "Acme Registrar"
    assert data["name_servers"] == ["ns1.example.com"]
    assert data["dnssec"] == "signed"
    assert "Private Person" not in str(data)


def test_rdap_lookup_statuses():
    s404 = FakeSession({"https://rdap.org/domain/a.com": FakeResponse(404)})
    assert whois_tools.rdap_lookup("a.com", s404) is None
    s500 = FakeSession({"https://rdap.org/domain/a.com": FakeResponse(500)})
    with pytest.raises(NetworkError):
        whois_tools.rdap_lookup("a.com", s500)
    with pytest.raises(NetworkError):
        whois_tools.rdap_lookup("a.com", FakeSession({}))
    with pytest.raises(ValidationError):
        whois_tools.rdap_lookup("bad domain", s404)


def test_whois_text_drops_registrant():
    text = ("Domain Name: A.COM\nRegistrar: Acme\nRegistrant Name: John Smith\nRegistrant Email: j@x.com\n"
            "Creation Date: 2001-01-01T00:00:00Z\nName Server: NS1.A.COM\nName Server: ns2.a.com\n")
    data = whois_tools.parse_whois_text(text)
    assert data["registrar"] == "Acme"
    assert data["name_servers"] == ["ns1.a.com", "ns2.a.com"]
    assert "John" not in str(data) and "j@x.com" not in str(data)


def test_extract_subdomains():
    entries = [{"name_value": "www.example.com\n*.api.example.com"}, {"name_value": "example.com"},
               {"name_value": "evil.com"}, {"name_value": "bad name.example.com"}, "junk"]
    assert subdomains.extract_subdomains("example.com", entries) == ["api.example.com", "www.example.com"]


def test_crtsh_errors_and_success():
    ok = FakeSession({subdomains.CRTSH_URL: FakeResponse(200, json_data=[{"name_value": "a.example.com"}])})
    assert subdomains.crtsh_subdomains("example.com", ok) == ["a.example.com"]
    bad = FakeSession({subdomains.CRTSH_URL: FakeResponse(502)})
    with pytest.raises(NetworkError):
        subdomains.crtsh_subdomains("example.com", bad)


def test_run_osint_end_to_end_with_mocks(settings):
    resolver = FakeResolver({("example.com", "A"): ["93.184.216.34"], ("example.com", "NS"): ["ns1.example.com."],
                             ("example.com", "TXT"): ['"google-site-verification=abc"']})
    session = FakeSession({"https://rdap.org/domain/example.com": FakeResponse(404),
                           subdomains.CRTSH_URL: FakeResponse(200, json_data=[{"name_value": "dev.example.com"}])})
    result = run_osint("Example.com", settings, resolver=resolver, session=session, include_registration=False)
    titles = [f.title for f in result.findings]
    assert result.module == "osint" and result.target == "example.com"
    assert "Only one authoritative name server" in titles
    assert "No CAA record" in titles
    assert any("potentially sensitive subdomain" in t for t in titles)
    assert result.data["subdomains"] == ["dev.example.com"]
    assert result.status in ("ok", "partial")


def test_run_osint_rejects_bad_domain(settings):
    with pytest.raises(ValidationError):
        run_osint("not a domain", settings, resolver=FakeResolver(), session=FakeSession())
