"""Threat Intelligence lookups using public/legal APIs (with API keys where required)."""

from __future__ import annotations

import re
from typing import Any

import requests

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.services.common import ProgressCallback, Stopwatch, notify
from cyberprofile.utils.errors import ValidationError

MODULE = "threat_intel"


def _is_ip(value: str) -> bool:
    return bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", value)) or ":" in value


def _is_hash(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", value))


def _is_domain(value: str) -> bool:
    return bool(re.fullmatch(r"(?=.{4,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}", value))


def _vt_headers(key: str) -> dict[str, str]:
    return {"x-apikey": key, "Accept": "application/json"}


def _abuseipdb_check(ip: str, key: str, timeout: int) -> dict[str, Any]:
    resp = requests.get("https://api.abuseipdb.com/api/v2/check", headers={"Key": key, "Accept": "application/json"},
                        params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=timeout)
    return {"status_code": resp.status_code, "data": resp.json() if resp.headers.get("content-type","" ).startswith("application/json") else resp.text[:500]}


def _vt_lookup(kind: str, indicator: str, key: str, timeout: int) -> dict[str, Any]:
    # kind: ip_addresses, domains, files
    url = f"https://www.virustotal.com/api/v3/{kind}/{indicator}"
    resp = requests.get(url, headers=_vt_headers(key), timeout=timeout)
    payload = resp.json() if "json" in resp.headers.get("content-type", "") else {"raw": resp.text[:500]}
    return {"status_code": resp.status_code, "data": payload}


def _score_from_sources(vt: dict | None, abuse: dict | None) -> tuple[str, int]:
    # risk label, score 0-100 (higher = worse)
    score = 0
    if vt and vt.get("status_code") == 200:
        stats = (((vt.get("data") or {}).get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        score += min(70, malicious * 8 + suspicious * 3)
    if abuse and abuse.get("status_code") == 200:
        data = ((abuse.get("data") or {}).get("data") or {})
        confidence = int(data.get("abuseConfidenceScore", 0) or 0)
        score += min(70, confidence)
    score = min(100, score)
    if score >= 70: return "high", score
    if score >= 35: return "medium", score
    if score > 0: return "low", score
    return "unknown", score


def json_safe_evidence(data: dict[str, Any]) -> str:
    # keep evidence compact
    parts = []
    vt = data.get("virustotal")
    if isinstance(vt, dict) and vt.get("status_code") == 200:
        stats = (((vt.get("data") or {}).get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        parts.append(f"VT stats: {stats}")
    abuse = data.get("abuseipdb")
    if isinstance(abuse, dict) and abuse.get("status_code") == 200:
        d = ((abuse.get("data") or {}).get("data") or {})
        parts.append(f"AbuseIPDB confidence={d.get('abuseConfidenceScore')} reports={d.get('totalReports')}")
    return " | ".join(parts)[:1000]


def run_threat_intel(indicator: str, settings, *, progress: ProgressCallback | None = None) -> ModuleResult:
    indicator = (indicator or "").strip()
    if not indicator:
        raise ValidationError("Provide an IP, domain, URL, or file hash.")
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target=indicator, profile="indicator")
    vt_key = settings.effective_vt_key()
    abuse_key = settings.effective_abuseipdb_key()

    kind = "url"
    if _is_ip(indicator): kind = "ip"
    elif _is_hash(indicator): kind = "hash"
    elif _is_domain(indicator): kind = "domain"
    result.data["indicator_type"] = kind
    result.data["sources"] = []

    if not vt_key and not abuse_key:
        result.errors.append("No Threat Intelligence API keys configured. Add VirusTotal/AbuseIPDB keys in Settings.")
        result.summary = "No API keys configured; no external reputation lookup performed."
        result.duration = watch.elapsed
        return result

    vt = None
    abuse = None
    try:
        if vt_key:
            notify(progress, "Querying VirusTotal...")
            vt_kind = {"ip":"ip_addresses","domain":"domains","hash":"files","url":"urls"}.get(kind, "domains")
            if kind == "url":
                # VT URL lookup requires URL id; keep simple: submit no, just show guidance.
                vt = {"status_code": 0, "data": {"note": "URL direct lookup not implemented without submitting URL ID; use domain/hash/IP or add URL-id lookup."}}
            else:
                vt = _vt_lookup(vt_kind, indicator, vt_key, settings.http_timeout)
            result.data["virustotal"] = vt
            result.data["sources"].append({"name":"VirusTotal", "status": vt.get("status_code")})
        if abuse_key and kind == "ip":
            notify(progress, "Querying AbuseIPDB...")
            abuse = _abuseipdb_check(indicator, abuse_key, settings.http_timeout)
            result.data["abuseipdb"] = abuse
            result.data["sources"].append({"name":"AbuseIPDB", "status": abuse.get("status_code")})
        elif abuse_key:
            result.data["abuseipdb"] = {"skipped": "AbuseIPDB check is supported for IP indicators only."}
    except requests.RequestException as exc:
        result.errors.append(f"Threat intelligence request failed: {exc.__class__.__name__}")
    except Exception as exc:
        result.errors.append(f"Threat intelligence error: {exc}")

    risk, score = _score_from_sources(vt if isinstance(vt, dict) else None, abuse if isinstance(abuse, dict) else None)
    result.data["risk"] = {"label": risk, "score": score}
    sev = {"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}.get(risk, Severity.INFO)
    result.findings.append(Finding(
        MODULE, indicator, f"Threat intelligence reputation: {risk.upper()} (score {score}/100)", sev,
        "Reputation is based on configured sources and may contain false positives/negatives. Review source details.",
        json_safe_evidence(result.data),
        "Validate indicator in context, check logs/assets, and block/monitor only after confirmation.",
    ))
    result.summary = f"Threat intel for {indicator} ({kind}): risk={risk}, score={score}/100, sources={len(result.data.get('sources',[]))}."
    result.duration = watch.elapsed
    return result


