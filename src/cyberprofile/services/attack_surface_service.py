"""Attack Surface Monitor (passive/public, scope-aware)."""

from __future__ import annotations

import json
from typing import Any

from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.security import dns_tools, subdomains, tls_checks
from cyberprofile.services.common import ProgressCallback, Stopwatch, build_session, notify
from cyberprofile.utils.errors import ValidationError
from cyberprofile.utils.validators import validate_domain

MODULE = "attack_surface"


def run_attack_surface(domain: str, settings, *, progress: ProgressCallback | None = None) -> ModuleResult:
    domain = validate_domain(domain)
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target=domain)
    session = build_session(settings)
    resolver = dns_tools.make_resolver(settings.dns_timeout)
    notify(progress, "Querying DNS...")
    records, errors = dns_tools.lookup_all(resolver, domain)
    result.errors.extend(errors)
    result.data["dns"] = records
    notify(progress, "Fetching subdomains from public CT logs...")
    subs = []
    try:
        subs = subdomains.crtsh_subdomains(domain, session, timeout=max(settings.http_timeout, 30))
    except Exception as exc:
        result.errors.append(str(exc))
    result.data["subdomains"] = subs[:500]
    notify(progress, "Inspecting TLS certificate for apex...")
    tls_info = {}
    try:
        tls_info = tls_checks.fetch_tls_info(domain, 443, float(settings.http_timeout))
        cert = tls_info.get("cert") or {}
        result.data["tls"] = {
            "protocol": tls_info.get("protocol"), "cipher": tls_info.get("cipher"), "verified": tls_info.get("verified"),
            "subject": tls_checks.flatten_name(cert.get("subject")),
            "issuer": tls_checks.flatten_name(cert.get("issuer")),
            "not_after": cert.get("not_after") or cert.get("notAfter"),
            "san": [v for k,v in cert.get("subjectAltName", ()) if k=="DNS"],
            "verify_error": tls_info.get("verify_error"),
        }
    except Exception as exc:
        result.errors.append(f"TLS inspection failed: {exc}")
    # simple exposed-services hints from DNS records (not active scan)
    services = []
    if records.get("A") or records.get("AAAA"): services.append("web (A/AAAA present)")
    if records.get("MX"): services.append("mail (MX present)")
    if records.get("NS"): services.append("dns (NS present)")
    result.data["public_services_hint"] = services
    result.data["inventory"] = {
        "domain": domain,
        "subdomain_count": len(subs),
        "mx": records.get("MX", []),
        "ns": records.get("NS", []),
        "txt": records.get("TXT", []),
    }
    # findings
    if subs:
        result.findings.append(Finding(MODULE, domain, f"{len(subs)} public subdomains observed (CT)", Severity.INFO,
            "Public certificate transparency logs expose subdomain names. This increases visible attack surface.",
            "\n".join(subs[:30]), "Review exposed hosts and remove unused services."))
    if not records.get("CAA"):
        result.findings.append(Finding(MODULE, domain, "No CAA record", Severity.LOW,
            "No CAA record found; CA issuance is less restricted.", "", "Add CAA records for authorized CAs."))
    result.findings.append(Finding(MODULE, domain, "Attack surface snapshot collected", Severity.INFO,
        "Passive snapshot only (DNS/CT/TLS metadata). No intrusive scanning performed.",
        f"services={services}; subdomains={len(subs)}", "Use scoped active scanning only with authorization."))
    result.summary = f"Attack surface snapshot for {domain}: {len(subs)} subdomains, {len(services)} service hints."
    result.duration = watch.elapsed
    return result
