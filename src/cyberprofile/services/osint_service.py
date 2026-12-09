"""OSINT module: public DNS/registration/CT plus username intelligence.

This module intentionally uses only public sources and official/public endpoints.
It does not bypass authentication, CAPTCHAs, or platform protections.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from cyberprofile.config import Settings
from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.security import dns_tools, subdomains, whois_tools
from cyberprofile.security.osint_platforms.registry import PLATFORM_BY_KEY, check_username, cross_platform_search, platform_keys_for_tab
from cyberprofile.services.common import ProgressCallback, Stopwatch, build_session, notify
from cyberprofile.utils.errors import NetworkError
from cyberprofile.utils.validators import validate_domain

MODULE = "osint"
INTERESTING_PREFIXES = ("dev", "test", "staging", "stage", "uat", "qa", "admin", "vpn", "internal",
                        "intranet", "jenkins", "gitlab", "jira", "backup", "old", "beta", "sandbox", "debug")


def _findings(domain: str, records: dict[str, list[str]], registration: dict | None, subs: list[str]) -> list[Finding]:
    out: list[Finding] = []

    def add(title: str, sev: Severity, desc: str, evidence: str = "", fix: str = "") -> None:
        out.append(Finding(MODULE, domain, title, sev, desc, evidence, fix))

    if not records.get("A") and not records.get("AAAA"):
        add("Domain has no address records", Severity.INFO, "The apex name does not resolve to an IP address.")
    if records.get("A") and not records.get("AAAA"):
        add("No IPv6 (AAAA) record", Severity.INFO, "The domain is reachable over IPv4 only.")
    if len(records.get("NS", [])) == 1:
        add("Only one authoritative name server", Severity.MEDIUM,
            "A single name server is a single point of failure for DNS (RFC 2182 recommends at least two).",
            records["NS"][0], "Add a second name server on a separate network.")
    if not records.get("CAA"):
        add("No CAA record", Severity.LOW,
            "CAA records restrict which certificate authorities may issue certificates for the domain.", "",
            "Publish CAA records naming your CA(s).")
    tokens = [t for t in records.get("TXT", []) if "site-verification" in t.lower() or "domain-verification" in t.lower()]
    if tokens:
        add("Third-party verification tokens in TXT records", Severity.INFO,
            "TXT records reveal which online services the organisation has registered with.", "\n".join(tokens[:10]))
    if registration and registration.get("expires"):
        expires = whois_tools.parse_iso_date(registration["expires"])
        if expires:
            days = (expires - datetime.now(timezone.utc)).days
            if days < 0:
                add("Domain registration has expired", Severity.HIGH, "The registration expiry date is in the past.",
                    registration["expires"], "Renew the domain immediately.")
            elif days < 30:
                add(f"Domain registration expires in {days} days", Severity.MEDIUM,
                    "Letting a domain lapse can lead to outages and takeover.", registration["expires"],
                    "Renew and enable auto-renewal.")
    interesting = [s for s in subs if s.split(".")[0].startswith(INTERESTING_PREFIXES)]
    if interesting:
        add(f"{len(interesting)} potentially sensitive subdomain names are publicly logged", Severity.LOW,
            "Names suggesting development, administration or internal systems appear in public certificate "
            "logs. Their presence is not a vulnerability, but they widen the visible attack surface.",
            "\n".join(interesting[:25]), "Review exposure of these hosts; consider wildcard or private CAs for internal names.")
    if subs:
        add(f"{len(subs)} subdomains found in certificate transparency logs", Severity.INFO,
            "Subdomains discovered from public CT logs (passive; no brute forcing).", "\n".join(subs[:50]))
    return out


def run_osint(
    domain: str,
    settings: Settings,
    *,
    resolver: Any = None,
    session: Any = None,
    include_registration: bool = True,
    include_subdomains: bool = True,
    resolve_subs: bool = False,
    progress: ProgressCallback | None = None,
) -> ModuleResult:
    """Collect public information about ``domain``."""
    domain = validate_domain(domain)
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target=domain)
    resolver = resolver or dns_tools.make_resolver(settings.dns_timeout)
    session = session or build_session(settings)

    notify(progress, "Querying DNS records...")
    records, dns_errors = dns_tools.lookup_all(resolver, domain)
    result.errors.extend(dns_errors)
    result.data["dns"] = records

    registration = None
    if include_registration:
        notify(progress, "Looking up registration data (RDAP/WHOIS)...")
        registration, reg_errors = whois_tools.lookup_registration(domain, session, settings.http_timeout)
        if registration is None:
            result.errors.extend(reg_errors)
        result.data["registration"] = registration

    subs: list[str] = []
    if include_subdomains:
        notify(progress, "Searching certificate transparency logs...")
        try:
            subs = subdomains.crtsh_subdomains(domain, session, timeout=max(settings.http_timeout, 30))
        except NetworkError as exc:
            result.errors.append(str(exc))
        result.data["subdomains"] = subs
        if resolve_subs and subs:
            notify(progress, "Resolving discovered subdomains...")
            result.data["subdomain_addresses"] = subdomains.resolve_subdomains(resolver, subs)

    result.data["metadata"] = {
        "domain": domain,
        "address_count": len(records.get("A", [])) + len(records.get("AAAA", [])),
        "mail_servers": dns_tools.parse_mx(records.get("MX", [])),
        "name_servers": records.get("NS", []),
        "registrar": (registration or {}).get("registrar", ""),
        "created": (registration or {}).get("created", ""),
        "expires": (registration or {}).get("expires", ""),
        "dnssec": (registration or {}).get("dnssec", ""),
    }
    result.findings = _findings(domain, records, registration, subs)
    total_records = sum(len(v) for v in records.values())
    result.summary = f"{total_records} DNS records, {len(subs)} subdomains, {len(result.findings)} observations."
    result.duration = watch.elapsed
    return result


def run_username_search(username: str, settings: Settings, *, platforms: list[str] | None = None,
                        progress: ProgressCallback | None = None) -> ModuleResult:
    """Check a username across selected public platforms."""
    watch = Stopwatch()
    target = username.strip().lstrip("@")
    result = ModuleResult(module="osint", target=target, profile="username")
    keys = platforms or [p.key for p in PLATFORM_BY_KEY.values() if p.enabled]
    notify(progress, f"Checking {len(keys)} public platform profile URLs...")
    rows = check_username(target, keys, timeout=settings.http_timeout, user_agent=settings.effective_user_agent())
    result.data["username"] = target
    result.data["rows"] = rows
    found = [r for r in rows if r["status"] == "found"]
    inconclusive = [r for r in rows if r["status"] == "inconclusive"]
    result.findings.append(Finding(
        "osint", target,
        f"Username presence check completed ({len(found)} found, {len(inconclusive)} inconclusive)",
        Severity.INFO,
        "Results are based on public profile URL checks. A matching username does not prove identity.",
        "\n".join(f"{r['platform']}: {r['status']} - {r['url']}" for r in rows[:60]),
        "Manually verify profile details before attributing accounts to the same person.",
    ))
    result.summary = f"Checked {len(rows)} platforms: {len(found)} found, {len(inconclusive)} inconclusive."
    result.duration = watch.elapsed
    return result


def run_cross_platform_search(query: str, settings: Settings, *, progress: ProgressCallback | None = None) -> ModuleResult:
    watch = Stopwatch()
    notify(progress, "Running cross-platform public search...")
    data = cross_platform_search(query, timeout=settings.http_timeout, user_agent=settings.effective_user_agent())
    result = ModuleResult(module="osint", target=data["query"], profile="cross-platform")
    result.data = data
    rows = data.get("results", [])
    found = [r for r in rows if r.get("status") == "found"]
    result.summary = f"Cross-platform search for '{data['query']}': {len(rows)} result rows, {len(found)} confirmed public profile URLs."
    result.duration = watch.elapsed
    result.findings.append(Finding(
        "osint", data["query"], "Cross-platform OSINT result set", Severity.INFO,
        data["disclaimer"], "\n".join(f"{r['platform']}: {r.get('status')} - {r.get('url','')}" for r in rows[:80]),
        "Review each source manually; do not treat name/handle similarity as proof of identity."))
    return result
