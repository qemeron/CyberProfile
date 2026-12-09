"""Phishing analyzer for local .eml files."""

from __future__ import annotations

import email
import re
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Any

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.services.common import ProgressCallback, Stopwatch, notify
from cyberprofile.utils.errors import ValidationError

MODULE = "phishing"


def analyze_eml(path_str: str, *, progress: ProgressCallback | None = None) -> ModuleResult:
    path = Path(path_str).expanduser()
    if not path.exists() or not path.is_file():
        raise ValidationError(f"EML file not found: {path}")
    if path.suffix.lower() != ".eml":
        raise ValidationError("Please select a .eml file.")
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target=str(path), profile="eml")
    notify(progress, "Parsing EML...")
    msg = BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    headers = {k: str(v) for (k, v) in msg.items()}
    from_h = str(msg.get('From',''))
    reply_to = str(msg.get('Reply-To',''))
    subject = str(msg.get('Subject',''))
    auth_results = str(msg.get('Authentication-Results',''))
    received_spf = str(msg.get('Received-SPF',''))
    result.data["headers"] = {
        "from": from_h, "reply_to": reply_to, "subject": subject, "to": str(msg.get('To','')),
        "date": str(msg.get('Date','')), "message_id": str(msg.get('Message-ID','')),
        "authentication_results": auth_results, "received_spf": received_spf,
    }
    # body/links
    body = ""
    attachments = []
    if msg.is_multipart():
        for part in msg.walk():
            cdisp = (part.get_content_disposition() or '').lower()
            filename = part.get_filename()
            if filename:
                attachments.append({"filename": filename, "content_type": part.get_content_type()})
            if cdisp == 'attachment':
                continue
            if part.get_content_type() in ('text/plain','text/html') and not body:
                try:
                    body = part.get_content()
                except Exception:
                    payload = part.get_payload(decode=True) or b''
                    body = payload.decode(errors='ignore')
    else:
        try:
            body = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b''
            body = payload.decode(errors='ignore')
    urls = re.findall(r'https?://[^\s"\'<>)]+', body or '')
    result.data["urls"] = urls[:100]
    result.data["attachments"] = attachments
    result.data["body_preview"] = (body or '')[:2000]

    # checks
    issues = []
    def add(title, sev, desc, evidence="", fix=""):
        result.findings.append(Finding(MODULE, path.name, title, sev, desc, evidence, fix))
    from_domain = _extract_domain(from_h)
    reply_domain = _extract_domain(reply_to)
    if reply_domain and from_domain and reply_domain != from_domain:
        add("Reply-To domain differs from From domain", Severity.MEDIUM,
            "Mismatch can be used in phishing to redirect replies.", f"From={from_h}\nReply-To={reply_to}",
            "Verify sender through trusted channel; do not reply to unexpected addresses.")
    auth_lower = (auth_results + "\n" + received_spf).lower()
    if auth_lower:
        for mech in ("spf", "dkim", "dmarc"):
            if f"{mech}=fail" in auth_lower or f"{mech}=softfail" in auth_lower:
                add(f"{mech.upper()} indicates failure/softfail", Severity.HIGH,
                    "Authentication result suggests sender/domain verification issue.", (auth_results or received_spf)[:1000],
                    "Treat message as suspicious; verify sender and inspect headers.")
            elif f"{mech}=pass" in auth_lower:
                add(f"{mech.upper()} passed (per headers)", Severity.INFO, "Authentication header indicates pass.", (auth_results or received_spf)[:500], "Pass does not guarantee legitimacy.")
    else:
        add("No SPF/DKIM/DMARC authentication result headers found", Severity.LOW,
            "The .eml may not include Authentication-Results/Received-SPF headers (depends on mail system).",
            "Missing Authentication-Results/Received-SPF",
            "Check full headers from original gateway if available.")
    # suspicious links
    for url in urls[:30]:
        host = _extract_domain(url)
        if host and from_domain and host != from_domain and not host.endswith('.' + from_domain):
            # heuristic only
            add(f"Link domain differs from sender domain: {host}", Severity.LOW,
                "Link points to a different domain than sender. This can be normal (cloud services) or phishing.",
                url, "Hover/inspect destination and verify legitimacy before opening.")
        if re.match(r'^https?://\d+\.\d+\.\d+\.\d+', url):
            add("Link uses raw IP address", Severity.MEDIUM, "Phishing links often use raw IPs.", url, "Do not open; verify with sender.")
        if "@" in url.split('/')[2]:
            add("Link contains '@' in authority", Severity.HIGH, "URL may obscure real destination.", url, "Do not open.")
    # attachments
    bad_ext = ('.exe','.scr','.js','.vbs','.bat','.cmd','.ps1','.hta','.iso','.img','.lnk')
    for a in attachments:
        name = (a.get('filename') or '').lower()
        if name.endswith(bad_ext) or name.endswith('.zip') or name.endswith('.rar') or name.endswith('.7z'):
            add(f"Potentially risky attachment: {a.get('filename')}", Severity.MEDIUM,
                "Attachment type can be abused for malware delivery.", str(a),
                "Do not open. Scan hash/file in isolated environment.")
    if "urgent" in (subject + " " + body).lower() or "verify your account" in (subject+" "+body).lower():
        add("Urgent/credential language detected", Severity.LOW,
            "Message uses common social-engineering language.", subject[:200],
            "Be cautious; verify request via official channels.")
    if not result.findings:
        add("No obvious phishing indicators found by basic heuristics", Severity.INFO,
            "Heuristic analysis found no strong indicators, but this is not a guarantee.", "", "Use caution and verify sender.")
    result.summary = f"Analyzed EML: {len(urls)} links, {len(attachments)} attachments, {len(result.findings)} findings."
    result.duration = watch.elapsed
    return result


def _extract_domain(value: str) -> str:
    if not value: return ""
    m = re.search(r'@([A-Za-z0-9.-]+\.[A-Za-z]{2,})', value)
    if m: return m.group(1).lower()
    m = re.search(r'https?://([^/]+)', value)
    if m: return m.group(1).lower().split(':')[0]
    m = re.search(r'\b([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b', value)
    return m.group(1).lower() if m else ""
