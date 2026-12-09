"""File analyzer: hashes, type, size, metadata, optional reputation lookup."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.services.common import ProgressCallback, Stopwatch, notify
from cyberprofile.utils.errors import ValidationError
from cyberprofile.utils.security import file_metadata, hash_bytes, sha256_file

MODULE = "file_analyzer"


def analyze_file(path_str: str, settings, *, check_reputation: bool = False, progress: ProgressCallback | None = None) -> ModuleResult:
    path = Path(path_str).expanduser()
    if not path.exists() or not path.is_file():
        raise ValidationError(f"File not found: {path}")
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target=str(path), profile="local")
    notify(progress, "Reading file metadata...")
    meta = file_metadata(path)
    # hashes (stream sha256; others from bytes for small/normal files? use stream per algo)
    notify(progress, "Calculating hashes...")
    data = path.read_bytes() if meta["size"] <= 50 * 1024 * 1024 else None
    if data is None:
        # large file: sha256 streaming only
        meta["sha256"] = sha256_file(path)
        meta["sha1"] = ""
        meta["md5"] = ""
        result.errors.append("SHA1/MD5 skipped for files over 50MB; SHA256 calculated by stream.")
    else:
        meta["sha256"] = hash_bytes(data, "sha256")
        meta["sha1"] = hash_bytes(data, "sha1")
        meta["md5"] = hash_bytes(data, "md5")
    # basic type detection by signature
    meta["signature"] = _detect_signature(path)
    result.data["file"] = meta

    if check_reputation:
        notify(progress, "Checking hash reputation (VirusTotal) if key configured...")
        key = settings.effective_vt_key()
        if not key:
            result.errors.append("VirusTotal API key not configured; reputation check skipped.")
        else:
            try:
                import requests
                resp = requests.get(f"https://www.virustotal.com/api/v3/files/{meta['sha256']}",
                                    headers={"x-apikey": key, "Accept": "application/json"}, timeout=settings.http_timeout)
                result.data["virustotal"] = {"status_code": resp.status_code,
                                             "data": resp.json() if "json" in resp.headers.get("content-type","" ) else {}}
                if resp.status_code == 200:
                    stats = (((resp.json().get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {})
                    mal = int(stats.get("malicious", 0) or 0)
                    sus = int(stats.get("suspicious", 0) or 0)
                    sev = Severity.HIGH if mal > 0 else Severity.MEDIUM if sus > 0 else Severity.INFO
                    result.findings.append(Finding(MODULE, meta["name"], f"VirusTotal hash reputation: malicious={mal}, suspicious={sus}", sev,
                        "Hash reputation from VirusTotal. This is not a full malware verdict.",
                        f"sha256={meta['sha256']} stats={stats}", "If malicious/suspicious, isolate file and perform deeper analysis in a sandbox."))
                elif resp.status_code == 404:
                    result.findings.append(Finding(MODULE, meta["name"], "Hash not found in VirusTotal", Severity.INFO,
                        "The SHA256 was not found in VirusTotal database.", meta["sha256"], "Unknown hash does not mean safe."))
                else:
                    result.errors.append(f"VirusTotal returned HTTP {resp.status_code}")
            except Exception as exc:
                result.errors.append(f"Reputation lookup failed: {exc.__class__.__name__}")
    result.findings.insert(0, Finding(MODULE, meta["name"], "File analyzed locally (no execution)", Severity.INFO,
        f"Type={meta.get('signature') or meta.get('mime')}, size={meta['size']} bytes.", f"SHA256: {meta.get('sha256')}", "No action."))
    result.summary = f"Analyzed {meta['name']} ({meta['size']} bytes), sha256={meta.get('sha256','')[:16]}..."
    result.duration = watch.elapsed
    return result


def _detect_signature(path: Path) -> str:
    try:
        with path.open('rb') as f:
            b = f.read(16)
    except Exception:
        return ""
    sigs = [
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"\xff\xd8\xff", "JPEG image"),
        (b"GIF87a", "GIF image"), (b"GIF89a", "GIF image"),
        (b"%PDF-", "PDF document"),
        (b"PK\x03\x04", "ZIP/container (docx/xlsx/apk/jar etc.)"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
        (b"\x1f\x8b", "GZIP"),
        (b"Rar!\x1a\x07", "RAR archive"),
        (b"MZ", "Windows PE executable"),
        (b"\x7fELF", "ELF executable"),
        (b"ID3", "MP3 audio"),
        (b"RIFF", "RIFF container (WAV/AVI/WebP)"),
    ]
    for sig, name in sigs:
        if b.startswith(sig):
            return name
    if b.startswith(b"#!"):
        return "Script/shebang"
    try:
        b.decode('utf-8')
        return "Text/UTF-8 (likely)"
    except Exception:
        return "Binary/unknown"
