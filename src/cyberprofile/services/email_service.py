"""Email intelligence: syntax, MX, SPF, DMARC and (optional) DKIM assessment."""

from __future__ import annotations

from typing import Any

from cyberprofile.config import Settings
from cyberprofile.core.models import ModuleResult
from cyberprofile.security import dns_tools, email_checks
from cyberprofile.services.common import ProgressCallback, Stopwatch, notify
from cyberprofile.utils.errors import NetworkError
from cyberprofile.utils.validators import validate_dkim_selector, validate_email

MODULE = "email"


def run_email_analysis(
    address: str,
    settings: Settings,
    *,
    dkim_selector: str | None = None,
    resolver: Any = None,
    progress: ProgressCallback | None = None,
) -> ModuleResult:
    """Evaluate the email-authentication posture of an address's domain.

    No mailbox is contacted: only DNS records are read, so the local part is never tested.
    """
    local, domain = validate_email(address)
    selector = validate_dkim_selector(dkim_selector) if dkim_selector and dkim_selector.strip() else None
    watch = Stopwatch()
    resolver = resolver or dns_tools.make_resolver(settings.dns_timeout)
    result = ModuleResult(module=MODULE, target=domain)
    result.data["syntax"] = {"address": f"{local}@{domain}", "local_part_length": len(local), "domain": domain}

    def fetch_txt(name: str) -> list[str]:
        return dns_tools.query(resolver, name, "TXT")

    def safe(name: str, rtype: str) -> list[str]:
        try:
            return dns_tools.query(resolver, name, rtype)
        except NetworkError as exc:
            result.errors.append(str(exc))
            return []

    notify(progress, "Checking MX records...")
    mx = dns_tools.parse_mx(safe(domain, "MX"))
    fallback = safe(domain, "A") + safe(domain, "AAAA") if not mx else []
    result.data["mx"] = {"records": mx, "fallback_addresses": fallback}
    result.findings += email_checks.evaluate_mx(domain, mx, fallback)

    notify(progress, "Checking SPF...")
    spf_info, spf_findings = email_checks.evaluate_spf(domain, safe(domain, "TXT"), fetch_txt)
    result.data["spf"] = spf_info
    result.findings += spf_findings

    notify(progress, "Checking DMARC...")
    dmarc_info, dmarc_findings = email_checks.evaluate_dmarc(domain, safe(f"_dmarc.{domain}", "TXT"))
    result.data["dmarc"] = dmarc_info
    result.findings += dmarc_findings

    if selector:
        notify(progress, "Checking DKIM selector...")
        dkim_info, dkim_findings = email_checks.evaluate_dkim(domain, selector, safe(f"{selector}._domainkey.{domain}", "TXT"))
        result.data["dkim"] = dkim_info
        result.findings += dkim_findings
    else:
        result.data["dkim"] = {"note": "No selector supplied; DKIM was not checked."}

    letter, score = email_checks.grade(result.findings)
    result.data["assessment"] = {"grade": letter, "score": score}
    result.summary = f"Email security grade {letter} ({score}/100) for {domain}."
    result.duration = watch.elapsed
    return result
