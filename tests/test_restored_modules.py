"""Tests for the OSINT platform registry, evidence/audit storage, security score and file helpers."""

import pytest

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.security.osint_platforms import registry as reg
from cyberprofile.utils.errors import ValidationError
from cyberprofile.utils.security import file_metadata, sha256_file


class Resp:
    def __init__(self, status, text="", url=""):
        self.status_code, self.text, self.url = status, text, url


def fake_get(table):
    def get(url, **kwargs):
        value = table.get(url)
        if isinstance(value, Exception):
            raise value
        return value or Resp(404)
    return get


def test_tabs_map_to_platforms():
    assert reg.platform_keys_for_tab("GitHub") == ["github"]
    assert "gitlab" in reg.platform_keys_for_tab("Other Platforms")
    assert set(reg.platform_keys_for_tab("All Platforms")) == set(reg.PLATFORM_BY_KEY)


def test_check_username_statuses():
    gh = reg.PLATFORM_BY_KEY["github"].profile_url("someone")
    fb = reg.PLATFORM_BY_KEY["facebook"].profile_url("someone")
    ig = reg.PLATFORM_BY_KEY["instagram"].profile_url("someone")
    rd = reg.PLATFORM_BY_KEY["reddit"].profile_url("someone")
    rows = reg.check_username("@someone", ["github", "facebook", "instagram", "reddit", "discord", "gitlab"], http_get=fake_get({
        gh: Resp(200, "profile"), fb: Resp(200, "x", "https://www.facebook.com/login/?next=x"),
        ig: Resp(429), rd: ConnectionError("down")}))
    by = {r["key"]: r for r in rows}
    assert by["github"]["status"] == "found" and by["github"]["username"] == "someone"
    assert by["facebook"]["status"] == "inconclusive"
    assert by["instagram"]["status"] == "inconclusive"
    assert by["reddit"]["status"] == "inconclusive"
    assert by["discord"]["status"] == "unsupported"
    assert by["gitlab"]["status"] == "not_found"


def test_username_validation():
    for bad in ("", "a b", "x/../y", "a" * 51, "name;rm"):
        with pytest.raises(ValidationError):
            reg.check_username(bad, ["github"], http_get=fake_get({}))


def test_cross_platform_name_gives_links_only():
    data = reg.cross_platform_search("Jane Example", http_get=fake_get({}))
    assert data["kind"] == "name" and data["results"]
    assert all(r["status"] == "search_link" for r in data["results"])
    assert all("Jane+Example" in r["url"] for r in data["results"])
    assert "does not prove" in data["disclaimer"]


@pytest.fixture
def svc():
    from cyberprofile.db.session import Database
    from cyberprofile.services.project_service import ProjectService

    db = Database(":memory:")
    yield ProjectService(db)
    db.close()


def test_evidence_and_snapshots(svc):
    p = svc.create_project("P")
    eid = svc.add_evidence(project_id=p["id"], kind="file", title="log", sha256="a" * 64, metadata={"k": 1})
    assert svc.list_evidence(p["id"])[0]["metadata"] == {"k": 1}
    svc.delete_evidence(eid)
    assert svc.list_evidence(p["id"]) == []
    svc.add_audit_snapshot(project_id=999, name="s", summary="x", score=50, snapshot={"a": 1})
    snap = svc.list_audit_snapshots()[0]
    assert snap["project_id"] is None and snap["snapshot"] == {"a": 1}


def test_security_score_ignores_its_own_results(svc):
    from cyberprofile.services.security_score_service import compute_security_score

    svc.save_result(ModuleResult("web", "a.com", findings=[Finding("web", "a.com", "x", Severity.HIGH)]))
    first = compute_security_score(svc)
    svc.save_result(first)
    second = compute_security_score(svc)
    assert first.data["overall"] == second.data["overall"] == 85


def test_file_helpers(tmp_path):
    f = tmp_path / "a.txt"
    f.write_bytes(b"abc")
    meta = file_metadata(f)
    assert meta["size"] == 3 and meta["name"] == "a.txt" and meta["mime"] == "text/plain"
    assert sha256_file(f) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    with pytest.raises(ValidationError):
        file_metadata(tmp_path)


def test_cli_version(capsys):
    from cyberprofile.__main__ import main

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0 and "2.0.0" in capsys.readouterr().out
