"""Log analyzer for TXT/LOG/CSV/JSON."""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.services.common import ProgressCallback, Stopwatch, notify
from cyberprofile.utils.errors import ValidationError

MODULE = "log_analyzer"


def _parse_time(value: str) -> str:
    if not value:
        return ""
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%d/%b/%Y:%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(value[:len(fmt)], fmt).isoformat(sep=" ")
        except Exception:
            pass
    return value


def analyze_logs(path_str: str, *, progress: ProgressCallback | None = None) -> ModuleResult:
    path = Path(path_str).expanduser()
    if not path.exists() or not path.is_file():
        raise ValidationError(f"Log file not found: {path}")
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target=str(path), profile=path.suffix.lower().lstrip('.'))
    notify(progress, "Loading log file...")
    text = path.read_text(errors="ignore")
    lines = text.splitlines()
    result.data["line_count"] = len(lines)
    errors = []
    auth_fail = []
    ips = Counter()
    events = Counter()
    timestamps = []
    for i, line in enumerate(lines, 1):
        lower = line.lower()
        if any(x in lower for x in ["error", "failed", "failure", "critical", "exception", "denied"]):
            errors.append({"line": i, "text": line[:500]})
            events["error/failure"] += 1
        if any(x in lower for x in ["invalid password", "authentication failure", "failed password", "login failed", "unauthorized", "401", "403"]):
            auth_fail.append({"line": i, "text": line[:500]})
            events["auth_failure"] += 1
        m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", line)
        if m:
            ips[m.group(0)] += 1
        ts = re.search(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", line)
        if ts:
            timestamps.append(_parse_time(ts.group(0)))
    result.data["error_count"] = len(errors)
    result.data["auth_failure_count"] = len(auth_fail)
    result.data["top_ips"] = ips.most_common(20)
    result.data["events"] = dict(events)
    result.data["sample_errors"] = errors[:50]
    result.data["sample_auth_failures"] = auth_fail[:50]
    result.data["time_range"] = {"start": min(timestamps) if timestamps else "", "end": max(timestamps) if timestamps else ""}

    # simple anomaly: many auth failures from same IP
    suspicious = [(ip,c) for ip,c in ips.most_common(10) if c >= 20 and any(ip in e["text"] for e in auth_fail[:200])]
    for ip,c in suspicious:
        result.findings.append(Finding(MODULE, path.name, f"Repeated failures involving IP {ip} ({c} lines)", Severity.MEDIUM,
            "High number of log lines from the same IP with failures may indicate brute force or scanning.",
            f"ip={ip} count={c}", "Review source IP, rate-limit, block if malicious, and verify account lockout/MFA."))
    if auth_fail:
        result.findings.append(Finding(MODULE, path.name, f"Authentication/login failures detected: {len(auth_fail)}", Severity.LOW,
            "Failed login/authentication events were found in logs.", "\n".join(e["text"] for e in auth_fail[:10]),
            "Investigate accounts/source IPs and enforce MFA/rate limits."))
    if errors:
        result.findings.append(Finding(MODULE, path.name, f"Errors/failures detected: {len(errors)}", Severity.INFO,
            "Error/failure patterns were found.", "\n".join(e["text"] for e in errors[:10]), "Review application/system errors."))
    if not result.findings:
        result.findings.append(Finding(MODULE, path.name, "No obvious error/auth-failure patterns detected", Severity.INFO,
            "Basic pattern scan found no matching error/auth-failure keywords.", "", "Consider deeper SIEM/rule-based analysis."))
    result.summary = f"Analyzed {len(lines)} lines: {len(errors)} error lines, {len(auth_fail)} auth-failure lines."
    result.duration = watch.elapsed
    return result
