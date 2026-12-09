"""Passive HTTP checks: security headers, cookies, redirects and advertised methods."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from cyberprofile.core.models import Finding
from cyberprofile.core.severity import Severity
from cyberprofile.utils.errors import NetworkError

MODULE = "web"
REDIRECT_CODES = {301, 302, 303, 307, 308}
MIN_HSTS = 15_552_000  # 180 days
RISKY_METHODS = ("TRACE", "TRACK", "PUT", "DELETE", "CONNECT")
_COOKIE_SPLIT = re.compile(r",\s*(?=[^;,\s=]+=)")


def _f(host: str, title: str, sev: Severity, desc: str, evidence: str = "", fix: str = "") -> Finding:
    return Finding(MODULE, host, title, sev, desc, evidence, fix)


# ------------------------------------------------------------------ headers
def analyze_headers(headers: Any, is_https: bool, host: str) -> list[Finding]:
    out: list[Finding] = []
    get = lambda name: (headers.get(name) or "").strip()  # noqa: E731

    hsts = get("Strict-Transport-Security")
    if is_https:
        if not hsts:
            out.append(_f(host, "Missing Strict-Transport-Security (HSTS)", Severity.MEDIUM,
                          "Without HSTS browsers may be downgraded to plain HTTP.", "",
                          "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'."))
        else:
            match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
            if not match or int(match.group(1)) < MIN_HSTS:
                out.append(_f(host, "HSTS max-age is short", Severity.LOW,
                              "An HSTS max-age below 180 days gives limited protection.", hsts,
                              "Use max-age=31536000 (one year)."))

    csp = get("Content-Security-Policy")
    if not csp:
        out.append(_f(host, "Missing Content-Security-Policy", Severity.LOW,
                      "A CSP limits the impact of cross-site scripting.", "", "Define a restrictive Content-Security-Policy."))
    elif "'unsafe-inline'" in csp.lower() or "'unsafe-eval'" in csp.lower():
        out.append(_f(host, "Content-Security-Policy allows unsafe sources", Severity.LOW,
                      "'unsafe-inline' / 'unsafe-eval' largely negate CSP's XSS protection.", csp,
                      "Replace inline scripts with nonces or hashes."))

    if not get("X-Frame-Options") and "frame-ancestors" not in csp.lower():
        out.append(_f(host, "Missing clickjacking protection", Severity.LOW,
                      "Neither X-Frame-Options nor CSP frame-ancestors is set.", "",
                      "Add 'Content-Security-Policy: frame-ancestors 'self'' or 'X-Frame-Options: DENY'."))
    if get("X-Content-Type-Options").lower() != "nosniff":
        out.append(_f(host, "Missing X-Content-Type-Options: nosniff", Severity.LOW,
                      "Browsers may MIME-sniff responses into executable types.", get("X-Content-Type-Options"),
                      "Add 'X-Content-Type-Options: nosniff'."))
    if not get("Referrer-Policy"):
        out.append(_f(host, "Missing Referrer-Policy", Severity.INFO, "URLs may leak to third parties via the Referer header.",
                      "", "Add 'Referrer-Policy: strict-origin-when-cross-origin'."))
    if not get("Permissions-Policy"):
        out.append(_f(host, "Missing Permissions-Policy", Severity.INFO, "Browser features are not explicitly restricted.",
                      "", "Add a Permissions-Policy disabling unused features."))

    for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
        value = get(name)
        if value and re.search(r"\d", value):
            title = "Server header discloses version information" if name == "Server" else f"{name} header discloses version information"
            out.append(_f(host, title, Severity.LOW, "Version strings help attackers pick matching exploits.",
                          f"{name}: {value}", f"Remove or genericise the {name} header."))

    acao = get("Access-Control-Allow-Origin")
    if acao == "*":
        if get("Access-Control-Allow-Credentials").lower() == "true":
            out.append(_f(host, "CORS allows any origin with credentials", Severity.MEDIUM,
                          "A wildcard origin combined with credentials is a dangerous CORS configuration.",
                          "Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
                          "Restrict allowed origins to a known list."))
        else:
            out.append(_f(host, "CORS allows any origin", Severity.INFO, "Any website may read responses from this URL.",
                          "Access-Control-Allow-Origin: *", "Confirm that the resource is intended to be public."))
    return out


# ------------------------------------------------------------------ cookies
@dataclass
class CookieInfo:
    name: str
    secure: bool = False
    httponly: bool = False
    samesite: str = ""
    path: str = ""
    domain: str = ""
    expires: str = ""
    issues: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        # The cookie value is deliberately never stored.
        return {"name": self.name, "secure": self.secure, "httponly": self.httponly, "samesite": self.samesite,
                "path": self.path, "domain": self.domain, "expires": self.expires, "issues": list(self.issues)}


def parse_set_cookie(header: str) -> dict[str, Any]:
    parts = [p.strip() for p in str(header).split(";")]
    name, _, value = parts[0].partition("=")
    attrs: dict[str, str] = {}
    for part in parts[1:]:
        if not part:
            continue
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip()
    return {"name": name.strip(), "value": value.strip(), "attributes": attrs}


def evaluate_cookie(parsed: dict[str, Any], is_https: bool) -> CookieInfo:
    attrs = parsed.get("attributes", {})
    cookie = CookieInfo(name=parsed.get("name", ""), secure="secure" in attrs, httponly="httponly" in attrs,
                        samesite=attrs.get("samesite", ""), path=attrs.get("path", ""), domain=attrs.get("domain", ""),
                        expires=attrs.get("expires", "") or attrs.get("max-age", ""))
    if is_https and not cookie.secure:
        cookie.issues.append("Missing Secure flag")
    if not cookie.httponly:
        cookie.issues.append("Missing HttpOnly flag")
    if not cookie.samesite:
        cookie.issues.append("Missing SameSite attribute")
    elif cookie.samesite.lower() == "none" and not cookie.secure:
        cookie.issues.append("SameSite=None without Secure")
    return cookie


def cookie_findings(cookies: list[CookieInfo], host: str) -> list[Finding]:
    out = []
    for c in cookies:
        if not c.issues:
            continue
        serious = any(i in ("Missing Secure flag", "Missing HttpOnly flag", "SameSite=None without Secure") for i in c.issues)
        out.append(_f(host, f"Cookie '{c.name}' lacks security attributes", Severity.MEDIUM if serious else Severity.LOW,
                      "Cookie attributes protect against theft via XSS, plaintext transport and CSRF.",
                      "; ".join(c.issues), "Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies."))
    return out


def get_set_cookie_headers(response: Any) -> list[str]:
    raw = getattr(response, "raw", None)
    raw_headers = getattr(raw, "headers", None)
    if raw_headers is not None and hasattr(raw_headers, "getlist"):
        values = list(raw_headers.getlist("Set-Cookie"))
        if values:
            return values
    combined = (response.headers.get("Set-Cookie") or "").strip()
    return [v.strip() for v in _COOKIE_SPLIT.split(combined) if v.strip()] if combined else []


# ---------------------------------------------------------------- requests
def _request(session: Any, method: str, url: str, timeout: float, verify: bool) -> Any:
    try:
        return getattr(session, method)(url, timeout=timeout, verify=verify, allow_redirects=False)
    except Exception as exc:
        raise NetworkError(f"{method.upper()} {url} failed: {exc}") from exc


def fetch_chain(url: str, session: Any, timeout: float = 15, verify: bool = True, max_redirects: int = 5):
    """Follow redirects manually, only within the same host. Returns ``(chain, final_response)``."""
    chain: list[dict[str, Any]] = []
    current = url
    host = urlsplit(url).hostname
    response = None
    for hop in range(max_redirects + 1):
        response = _request(session, "get", current, timeout, verify)
        entry = {"url": current, "status": response.status_code, "note": ""}
        chain.append(entry)
        location = response.headers.get("Location")
        if response.status_code not in REDIRECT_CODES or not location:
            break
        target = urljoin(current, location)
        target_host = urlsplit(target).hostname
        if target_host != host:
            entry["note"] = f"Redirect to external host {target_host} was not followed."
            break
        if hop == max_redirects:
            entry["note"] = "Redirect limit reached."
            break
        close = getattr(response, "close", None)
        if close:
            close()
        current = target
    return chain, response


def status_finding(host: str, status: int) -> Finding:
    if status >= 500:
        return _f(host, f"Server returned HTTP {status}", Severity.LOW, "The server responded with an error.", str(status),
                  "Check server health; error pages should not reveal internals.")
    if status >= 400:
        return _f(host, f"Server returned HTTP {status}", Severity.INFO, "The URL returned a client error; headers "
                  "were assessed on the error response.", str(status))
    return _f(host, f"Server returned HTTP {status}", Severity.INFO, "Response status.", str(status))


def assess_response(url: str, session: Any, timeout: float = 15, verify: bool = True) -> dict[str, Any]:
    chain, response = fetch_chain(url, session, timeout, verify)
    final_url = chain[-1]["url"]
    host = urlsplit(final_url).hostname or ""
    is_https = final_url.startswith("https://")
    findings = analyze_headers(response.headers, is_https, host)
    cookies = [evaluate_cookie(parse_set_cookie(h), is_https) for h in get_set_cookie_headers(response)]
    findings += cookie_findings(cookies, host)
    if response.status_code >= 400:
        findings.append(status_finding(host, response.status_code))
    interesting = ("Server", "X-Powered-By", "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options",
                   "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy", "Access-Control-Allow-Origin")
    data = {"status": response.status_code, "final_url": final_url, "chain": chain,
            "headers": {k: response.headers.get(k) for k in interesting if response.headers.get(k)},
            "cookies": [c.to_dict() for c in cookies], "findings": findings}
    close = getattr(response, "close", None)
    if close:
        close()
    return data


def check_http_to_https(host: str, session: Any, timeout: float = 15) -> list[Finding]:
    url = f"http://{host}/"
    try:
        response = _request(session, "get", url, timeout, True)
    except NetworkError as exc:
        return [_f(host, "Plain HTTP (port 80) not reachable", Severity.INFO,
                   "The HTTP port did not answer, so there is nothing to redirect.", str(exc))]
    location = response.headers.get("Location") or ""
    if response.status_code in REDIRECT_CODES and urljoin(url, location).startswith("https://"):
        return [_f(host, "HTTP redirects to HTTPS", Severity.INFO, "Plain HTTP requests are redirected to HTTPS.",
                   f"{response.status_code} -> {location}")]
    return [_f(host, "HTTP does not redirect to HTTPS", Severity.MEDIUM,
               "Visitors using http:// stay on an unencrypted connection.", f"HTTP {response.status_code}",
               "Redirect all HTTP requests to HTTPS (301) and enable HSTS.")]


def check_options(url: str, session: Any, timeout: float = 15, verify: bool = True) -> list[Finding]:
    try:
        response = _request(session, "options", url, timeout, verify)
    except NetworkError:
        return []
    allow = response.headers.get("Allow") or response.headers.get("Access-Control-Allow-Methods") or ""
    methods = sorted({m.strip().upper() for m in allow.split(",") if m.strip()})
    risky = [m for m in RISKY_METHODS if m in methods]
    if not risky:
        return []
    sev = Severity.MEDIUM if {"TRACE", "TRACK"} & set(risky) else Severity.LOW
    return [_f(urlsplit(url).hostname or "", f"Risky HTTP methods advertised: {', '.join(risky)}", sev,
               "The server advertises methods that are rarely needed and may enable XST or unwanted modification.",
               f"Allow: {allow}", "Disable unused HTTP methods on the server.")]
