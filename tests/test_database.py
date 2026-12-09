"""Database and project-service tests (in-memory SQLite). Skipped when SQLAlchemy is absent."""

import pytest

pytest.importorskip("sqlalchemy")

from cyberprofile.core.models import Finding, ModuleResult  # noqa: E402
from cyberprofile.core.severity import Severity  # noqa: E402
from cyberprofile.db.session import Database  # noqa: E402
from cyberprofile.services.project_service import ProjectService  # noqa: E402
from cyberprofile.services.report_service import create_project_report  # noqa: E402
from cyberprofile.utils.errors import ValidationError  # noqa: E402


@pytest.fixture
def svc():
    db = Database(":memory:")
    yield ProjectService(db)
    db.close()


def make_result(module="web", target="a.com", sev=Severity.HIGH):
    return ModuleResult(module, target, "summary", findings=[Finding(module, target, "Issue", sev, "d", "e", "r")])


def test_client_crud_and_duplicates(svc):
    c = svc.create_client("Acme", "IT team")
    assert c["name"] == "Acme"
    with pytest.raises(ValidationError):
        svc.create_client("acme")
    svc.delete_client(c["id"])
    assert svc.list_clients() == []


def test_project_lifecycle(svc):
    c = svc.create_client("Acme")
    p = svc.create_project("Q1", c["id"], "desc", "me", "2026-01-02")
    assert p["client"] == "Acme" and p["status"] == "planned"
    svc.update_project_status(p["id"], "active")
    assert svc.list_projects(status="active")[0]["name"] == "Q1"
    assert svc.list_projects(search="zzz") == []
    with pytest.raises(ValidationError):
        svc.update_project_status(p["id"], "bogus")
    with pytest.raises(ValidationError):
        svc.create_project("", None)
    with pytest.raises(ValidationError):
        svc.create_project("X", None, assessment_date="01/02/2026")
    with pytest.raises(ValidationError):
        svc.create_project("X", 999)
    svc.delete_project(p["id"])
    assert svc.get_project(p["id"]) is None


def test_scope_validation_and_entries(svc):
    p = svc.create_project("P")
    svc.add_scope_target(p["id"], "Example.com", "main")
    svc.add_scope_target(p["id"], "10.0.0.0/24")
    with pytest.raises(ValidationError):
        svc.add_scope_target(p["id"], "example.com")
    with pytest.raises(ValidationError):
        svc.add_scope_target(p["id"], "not valid!")
    with pytest.raises(ValidationError):
        svc.add_scope_target(999, "a.com")
    assert ("domain", "example.com") in svc.scope_entries(p["id"])
    assert svc.scope_entries(None) == []


def test_notes(svc):
    p = svc.create_project("P")
    n = svc.add_note(p["id"], "Title", "Body")
    assert svc.list_notes(p["id"])[0]["body"] == "Body"
    svc.delete_note(n["id"])
    assert svc.list_notes(p["id"]) == []
    with pytest.raises(ValidationError):
        svc.add_note(p["id"], "", "x")


def test_save_result_history_and_findings(svc):
    p = svc.create_project("P")
    scan_id = svc.save_result(make_result(), p["id"])
    assert svc.list_scans(project_id=p["id"])[0]["id"] == scan_id
    assert svc.get_scan(scan_id)["result"]["findings"][0]["title"] == "Issue"
    findings = svc.list_findings(project_id=p["id"])
    assert len(findings) == 1 and findings[0]["severity"] == "high"
    svc.update_finding_status(findings[0]["id"], "remediated")
    assert svc.stats()["findings"] == 0
    with pytest.raises(ValidationError):
        svc.update_finding_status(findings[0]["id"], "nope")


def test_result_without_project_and_unknown_project(svc):
    svc.save_result(make_result(), None)
    svc.save_result(make_result(), 424242)
    assert len(svc.list_scans()) == 2 and len(svc.list_findings()) == 2


def test_cascade_delete_project(svc):
    p = svc.create_project("P")
    svc.save_result(make_result(), p["id"])
    svc.add_scope_target(p["id"], "a.com")
    svc.delete_project(p["id"])
    assert svc.list_scans() == [] and svc.list_findings() == []


def test_filters_and_sorting(svc):
    svc.save_result(make_result(sev=Severity.LOW, target="low.com"))
    svc.save_result(make_result(sev=Severity.CRITICAL, target="crit.com"))
    rows = svc.list_findings()
    assert [r["severity"] for r in rows] == ["critical", "low"]
    assert len(svc.list_findings(severity="low")) == 1
    assert len(svc.list_findings(search="crit")) == 1
    assert len(svc.list_scans(module="web", search="low.com")) == 1


def test_stats(svc):
    svc.create_project("P", status="active")
    svc.save_result(make_result(sev=Severity.CRITICAL))
    stats = svc.stats()
    assert stats["projects"] == 1 and stats["active_projects"] == 1 and stats["critical_high"] == 1
    assert stats["scans_by_module"] == {"web": 1}


def test_inventory_merges_scans(svc):
    def scan(ports):
        r = ModuleResult("scanner", "192.168.1.0/24", data={"hosts": [
            {"address": "192.168.1.10", "status": "up", "hostnames": ["srv"], "ports": ports},
            {"address": "192.168.1.11", "status": "down", "hostnames": [], "ports": []}]})
        svc.save_result(r)

    scan([{"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"}])
    scan([{"port": 80, "protocol": "tcp", "state": "open", "service": "http"}])
    inv = svc.inventory()
    assert len(inv) == 1 and [p["port"] for p in inv[0]["ports"]] == [22, 80]


def test_add_findings_and_reports(svc, tmp_path):
    p = svc.create_project("Proj", assessor="me")
    svc.add_scope_target(p["id"], "a.com")
    svc.add_findings([Finding("cve", "x", "CVE candidate", Severity.MEDIUM)], p["id"])
    svc.add_note(p["id"], "n", "body")
    svc.save_result(make_result(), p["id"])
    out = create_project_report(svc, p["id"], tmp_path / "r.pdf", "My assessment", "Custom summary")
    assert out.read_bytes().startswith(b"%PDF")
    assert svc.list_reports(p["id"])[0]["title"] == "My assessment"
    with pytest.raises(ValidationError):
        create_project_report(svc, 999, tmp_path / "x.pdf")


def test_file_database_permissions(tmp_path):
    import stat

    path = tmp_path / "sub" / "t.db"
    db = Database(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    db.close()
