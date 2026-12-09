"""Web security module: HTTP(S) headers, cookies, redirects and TLS configuration."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any
from urllib.parse import urlsplit

from cyberprofile.config import Settings
from cyberprofile.core.authorization import ScopeEntry, check_active_target
from cyberprofile.core.models import Finding, ModuleResult
from cyberprofile.core.severity import Severity
from cyberprofile.security import tls_checks, web_checks
from cyberprofile.services.common import ProgressCallback, Stopwatch, build_session, notify
from cyberprofile.utils.errors import NetworkError
from cyberprofile.utils.validators import validate_url

MODULE = "web"


def _is_ssl_failure(exc: BaseException) -> bool:
    cause: BaseException | None = exc
    while cause is not None:
        if "SSL" in type(cause).__name__:
            return True
        cause = cause.__cause__ or cause.__context__
    return False


def run_web_assessment(
    url: str,
    settings: Settings,
    *,
    confirmed: bool,
    scope: Iterable[ScopeEntry] = (),
    session: Any = None,
    tls_fetcher=tls_checks.fetch_tls_info,
    legacy_probe=tls_checks.probe_legacy_protocols,
    progress: ProgressCallback | None = None,
) -> ModuleResult:
    """Run non-destructive web checks against ``url`` (requires authorization confirmation)."""
    url = validate_url(url)
    parts = urlsplit(url)
    host = check_active_target(parts.hostname or "", scope, confirmed)
    session = session or build_session(settings)
    timeout = settings.http_timeout
    watch = Stopwatch()
    result = ModuleResult(module=MODULE, target=url)

    verify = True
    notify(progress, "Requesting URL...")
    try:
        assessed = web_checks.assess_response(url, session, timeout, verify=True)
    except NetworkError as exc:
        if parts.scheme == "https" and _is_ssl_failure(exc.__cause__ or exc):
            verify = False
            result.findings.append(Finding(MODULE, host, "HTTPS certificate could not be verified by the HTTP client",
                                           Severity.HIGH, "The request failed TLS verification. Header checks below were "
                                           "collected without certificate validation.", str(exc.__cause__ or exc),
                                           "Install a valid certificate chain."))
            try:
                assessed = web_checks.assess_response(url, session, timeout, verify=False)
            except NetworkError as inner:
                result.errors.append(str(inner))
                assessed = None
        else:
            result.errors.append(str(exc))
            assessed = None

    if assessed:
        result.data["http"] = {k: v for k, v in assessed.items() if k != "findings"}
        result.findings += assessed["findings"]
        notify(progress, "Checking methods...")
        result.findings += web_checks.check_options(url, session, timeout, verify)

    if parts.scheme == "https":
        port = parts.port or 443
        notify(progress, "Inspecting TLS...")
        try:
            tls_info = tls_fetcher(host, port, float(timeout))
            legacy = legacy_probe(host, port, float(timeout))
            safe_info = {k: v for k, v in tls_info.items() if k != "cert"}
            cert = tls_info.get("cert") or {}
            safe_info["certificate"] = {
                "subject": tls_checks.flatten_name(cert.get("subject")),
                "issuer": tls_checks.flatten_name(cert.get("issuer")),
                "not_before": cert.get("notBefore"),
                "not_after": cert.get("notAfter"),
                "san": [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"],
            }
            result.data["tls"] = safe_info
            result.data["tls_legacy_protocols"] = legacy
            result.findings += tls_checks.analyze_tls(tls_info, host, legacy)
        except NetworkError as exc:
            result.errors.append(str(exc))
        notify(progress, "Checking HTTP to HTTPS redirect...")
        if parts.port in (None, 443):
            result.findings += web_checks.check_http_to_https(host, session, timeout)
    else:
        result.findings.append(Finding(MODULE, host, "Site is tested over plain HTTP", Severity.MEDIUM,
                                       "The supplied URL uses http://, so traffic is unencrypted.", url,
                                       "Serve the site over HTTPS."))

    worst = max((f.severity for f in result.findings), key=lambda s: s.rank, default=Severity.INFO)
    result.data["worst_severity"] = worst.value
    result.summary = f"{len(result.findings)} observations for {url}; highest severity: {worst.label}."
    result.duration = watch.elapsed
    return result
