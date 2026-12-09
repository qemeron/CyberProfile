from pathlib import Path

from cyberprofile.services.password_service import assess_password
from cyberprofile.services.plugin_service import list_plugins
from cyberprofile.utils.security import hash_bytes


def test_password_assessment_local():
    r = assess_password("S3cure!Passphrase2026")
    assert r.module == "password"
    assert r.data["score"] >= 50
    assert "password" not in (r.summary.lower() + str(r.data).lower()) or "assessed" in r.summary.lower()
    # ensure raw password not in evidence
    assert "S3cure!Passphrase2026" not in str(r.to_dict())


def test_hash_bytes():
    assert len(hash_bytes(b"abc", "sha256")) == 64
    assert len(hash_bytes(b"abc", "md5")) == 32


def test_plugin_list_returns_rows():
    rows = list_plugins()
    assert isinstance(rows, list)
    assert rows
    assert "name" in rows[0]
