import pytest

from cyberprofile.core.severity import Severity
from cyberprofile.services import cve_service as cs
from cyberprofile.utils.errors import NetworkError, ValidationError
from tests.conftest import FakeResponse, FakeSession


def item(cve_id="CVE-2021-41773", score=7.5, severity="HIGH", cpe=None):
    return {"cve": {
        "id": cve_id, "published": "2021-10-05T09:15:00.000", "lastModified": "2022-01-01T00:00:00.000", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "Path traversal in Apache HTTP Server 2.4.49."}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": score, "baseSeverity": severity,
                                                                           "vectorString": "CVSS:3.1/AV:N"}}]},
        "weaknesses": [{"description": [{"value": "CWE-22"}, {"value": "NVD-CWE-Other"}]}],
        "references": [{"url": "https://httpd.apache.org/security"}],
        "configurations": [{"nodes": [{"cpeMatch": cpe if cpe is not None else [
            {"vulnerable": True, "criteria": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}]}]}]}}


def test_parse_item():
    r = cs.parse_cve_item(item())
    assert r.cve_id == "CVE-2021-41773" and r.cvss_score == 7.5 and r.severity == Severity.HIGH
    assert r.description.startswith("Path traversal") and r.weaknesses == ["CWE-22"]
    assert r.references == ["https://httpd.apache.org/security"]


def test_parse_item_without_metrics():
    r = cs.parse_cve_item({"cve": {"id": "CVE-2024-0001", "descriptions": []}})
    assert r.cvss_score is None and r.severity == Severity.INFO and r.description == ""


def test_parse_v2_only_derives_severity():
    raw = {"cve": {"id": "CVE-2010-0001", "descriptions": [], "metrics": {"cvssMetricV2": [{"cvssData": {"version": "2.0", "baseScore": 9.3}}]}}}
    assert cs.parse_cve_item(raw).severity == Severity.CRITICAL


def test_version_ordering():
    assert cs.version_key("2.4.10") > cs.version_key("2.4.9")
    assert cs.version_key("1.0.1f") != cs.version_key("1.0.1")


def test_match_exact_version():
    rec = cs.parse_cve_item(item())
    assert cs.assess_match(rec, "http_server", "2.4.49") == "cpe_version"
    assert cs.assess_match(rec, "http_server", "2.4.50") == "cpe_product"
    assert cs.assess_match(rec, "nginx", "1.0") == "keyword"
    assert cs.assess_match(rec, "http server", None) == "cpe_product"


def test_match_ranges():
    cpe = [{"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
            "versionStartIncluding": "1.0.1", "versionEndExcluding": "1.0.1g"}]
    rec = cs.parse_cve_item(item(cpe=cpe))
    assert cs.assess_match(rec, "openssl", "1.0.1f") == "cpe_version"
    assert cs.assess_match(rec, "openssl", "1.0.1g") == "cpe_product"
    assert cs.assess_match(rec, "openssl", "1.0.0") == "cpe_product"


def test_non_vulnerable_cpe_ignored():
    rec = cs.parse_cve_item(item(cpe=[{"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}]))
    assert cs.assess_match(rec, "linux_kernel", "5.0") == "keyword"


def test_labels_distinguish_keyword_from_confirmed():
    assert "NOT a confirmed vulnerability" in cs.MATCH_LABELS["keyword"]
    assert "verify" in cs.MATCH_LABELS["cpe_version"]


def session_for(payload=None, status=200):
    return FakeSession({cs.NVD_URL: FakeResponse(status, json_data=payload if payload is not None else {"vulnerabilities": [item()]})})


def test_id_lookup(settings):
    result = cs.run_cve_search("cve-2021-41773", settings, session=session_for())
    rec = result.data["records"][0]
    assert rec["match_type"] == "id_lookup" and result.findings == []
    assert "not confirmed" in result.data["disclaimer"]


def test_keyword_search_marks_keyword_only(settings):
    result = cs.run_cve_search("apache path traversal", settings, session=session_for())
    assert result.data["records"][0]["match_type"] == "keyword"
    assert "NOT a confirmed" in result.data["records"][0]["match_label"]


def test_keyword_search_with_product_version(settings):
    result = cs.run_cve_search("apache", settings, product="http_server", version="2.4.49", session=session_for())
    assert result.data["records"][0]["match_type"] == "cpe_version"


def test_cpe_search(settings):
    result = cs.run_cve_search("", settings, vendor="apache", product="http_server", version="2.4.49", session=session_for())
    assert result.profile.startswith("Product / version")
    assert result.data["records"][0]["match_type"] == "cpe_version"


def test_records_sorted_by_match_then_score(settings):
    payload = {"vulnerabilities": [item("CVE-2020-0001", 9.8, "CRITICAL", cpe=[]), item("CVE-2020-0002", 5.0, "MEDIUM")]}
    result = cs.run_cve_search("apache", settings, product="http_server", version="2.4.49", session=session_for(payload))
    assert [r["cve_id"] for r in result.data["records"]] == ["CVE-2020-0002", "CVE-2020-0001"]


def test_errors(settings):
    with pytest.raises(NetworkError, match="rate limit"):
        cs.run_cve_search("CVE-2021-41773", settings, session=session_for(status=403))
    with pytest.raises(NetworkError):
        cs.run_cve_search("CVE-2021-41773", settings, session=session_for(status=500))
    with pytest.raises(NetworkError):
        cs.run_cve_search("CVE-2021-41773", settings, session=FakeSession({}))
    with pytest.raises(ValidationError):
        cs.run_cve_search("", settings, session=session_for())
    with pytest.raises(ValidationError):
        cs.run_cve_search("", settings, vendor="a b;", product="p", version="1", session=session_for())


def test_api_key_sent_as_header():
    seen = {}

    class S:
        def get(self, url, **kw):
            seen.update(kw)
            return FakeResponse(200, json_data={"vulnerabilities": []})

    cs.NvdClient("KEY", S()).get_cve("CVE-2021-41773")
    assert seen["headers"] == {"apiKey": "KEY"}
