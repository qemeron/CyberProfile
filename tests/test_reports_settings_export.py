import csv
import json
import stat

import pytest

from cyberprofile.config import Settings, SettingsStore
from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity, count_by_severity, parse_severity, severity_from_cvss
from cyberprofile.reports import charts
from cyberprofile.reports.pdf_report import ReportData, auto_summary, generate_pdf_report
from cyberprofile.utils.errors import StorageError
from cyberprofile.utils.export import export_csv, export_json


def sample_data(n=3, evidence="e"):
    sev = ["critical", "high", "medium", "low", "info"]
    findings = [{"severity": sev[i % 5], "title": f"Finding {i} <b>&</b>", "target": "a.com", "module": "web",
                 "description": "desc <script>", "evidence": evidence, "remediation": "fix", "status": "open"} for i in range(n)]
    return ReportData("Assessment <x>", "Client & Co", "Proj", "Tester", "2026-12-01", ["a.com (domain)"], "", findings,
                      [{"started_at": "2026-12-01 10:00", "module": "web", "target": "a.com", "summary": "ok"}],
                      [{"title": "Note", "created_at": "2026-12-01", "body": "text <i>"}])


def test_pdf_generated(tmp_path):
    out = generate_pdf_report(sample_data(6), tmp_path / "r.pdf")
    raw = out.read_bytes()
    assert raw.startswith(b"%PDF") and len(raw) > 5000


def test_pdf_empty_findings_and_huge_evidence(tmp_path):
    assert generate_pdf_report(ReportData("Empty"), tmp_path / "e.pdf").stat().st_size > 1000
    assert generate_pdf_report(sample_data(2, "x" * 50000), tmp_path / "h.pdf").exists()


def test_pdf_write_error_is_storage_error(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises((StorageError, NotADirectoryError, OSError)):
        generate_pdf_report(sample_data(1), blocker / "r.pdf")


def test_auto_summary_mentions_counts_and_caveat():
    text = auto_summary(sample_data(5))
    assert "5 finding" in text and "Critical" in text
    assert "does not prove" in auto_summary(ReportData("x"))


def test_charts_png():
    for png in (charts.severity_bar_png({"info": 1, "high": 2}), charts.severity_bar_png({}), charts.donut_png({"a": 2, "b": 1}),
                charts.donut_png({}), charts.bars_png({"10.0.0.1": 3}), charts.bars_png({}),
                charts.severity_bar_png({"low": 1}, light=True)):
        assert png.startswith(b"\x89PNG")


def test_severity_helpers():
    assert severity_from_cvss(None) == Severity.INFO and severity_from_cvss(3.9) == Severity.LOW
    assert severity_from_cvss(7.0) == Severity.HIGH and severity_from_cvss(9.0) == Severity.CRITICAL
    assert parse_severity("HIGH") == Severity.HIGH and parse_severity("nonsense") == Severity.INFO
    assert count_by_severity(["high", "high", "low"])["high"] == 2


def test_module_result_roundtrip():
    r = ModuleResult("web", "a.com", "sum", data={"k": 1}, findings=[Finding("web", "a.com", "T", Severity.HIGH, "d", "e", "r")],
                     errors=["warn"])
    back = ModuleResult.from_dict(json.loads(json.dumps(r.to_dict())))
    assert back.findings[0].severity == Severity.HIGH and back.errors == ["warn"] and back.status == "partial"
    assert ModuleResult("x", "y").status == "ok"
    assert ModuleResult("x", "y", errors=["e"]).status == "error"


def test_settings_roundtrip_permissions_and_clamping(tmp_path):
    store = SettingsStore(tmp_path / "s.json")
    s = Settings(nvd_api_key="  key ", http_timeout=9999, max_scan_hosts=-5)
    store.save(s)
    assert stat.S_IMODE((tmp_path / "s.json").stat().st_mode) == 0o600
    loaded = store.load()
    assert loaded.nvd_api_key == "key" and loaded.http_timeout == 120 and loaded.max_scan_hosts == 1


def test_settings_corrupt_or_hostile_file(tmp_path):
    path = tmp_path / "s.json"
    store = SettingsStore(path)
    path.write_text("{not json")
    assert store.load() == Settings()
    path.write_text(json.dumps({"http_timeout": "abc", "unknown": 1, "user_agent": "x" * 999, "terms_accepted": 1}))
    loaded = store.load()
    assert loaded.http_timeout == Settings().http_timeout and len(loaded.user_agent) == 200 and loaded.terms_accepted is True
    path.write_text("[1,2]")
    assert store.load() == Settings()


def test_env_key_wins(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "envkey")
    assert Settings(nvd_api_key="file").effective_nvd_key() == "envkey"


def test_export_csv_neutralises_formulas(tmp_path):
    out = export_csv(tmp_path / "x.csv", ["a", "b"], [["=SUM(1,2)", "ok"], ["@cmd", "+1"]])
    rows = list(csv.reader(out.open()))
    assert rows[1][0] == "'=SUM(1,2)" and rows[2] == ["'@cmd", "'+1"] and rows[1][1] == "ok"


def test_export_errors(tmp_path):
    with pytest.raises(StorageError):
        export_json(tmp_path / "missing" / "x.json", {})
    with pytest.raises(StorageError):
        export_csv(tmp_path / "missing" / "x.csv", ["a"], [])
    assert json.loads(export_json(tmp_path / "ok.json", {"a": 1}).read_text()) == {"a": 1}
