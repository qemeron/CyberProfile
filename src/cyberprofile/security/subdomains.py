"""Passive subdomain discovery from certificate transparency logs (crt.sh). No brute forcing."""

from __future__ import annotations

import re
from typing import Any

from cyberprofile.security import dns_tools
from cyberprofile.utils.errors import NetworkError
from cyberprofile.utils.validators import validate_domain

CRTSH_URL = "https://crt.sh/"
_NAME = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def extract_subdomains(domain: str, entries: Any) -> list[str]:
    domain = domain.lower()
    found: set[str] = set()
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if name != domain and name.endswith("." + domain) and _NAME.match(name):
                found.add(name)
    return sorted(found)


def crtsh_subdomains(domain: str, session: Any, timeout: float = 30) -> list[str]:
    domain = validate_domain(domain)
    try:
        response = session.get(CRTSH_URL, params={"q": f"%.{domain}", "output": "json"}, timeout=timeout)
    except Exception as exc:
        raise NetworkError(f"crt.sh request failed: {exc}") from exc
    if response.status_code != 200:
        raise NetworkError(f"crt.sh returned HTTP {response.status_code} (the service is often overloaded; retry later).")
    try:
        entries = response.json()
    except ValueError as exc:
        raise NetworkError("crt.sh returned invalid JSON.") from exc
    return extract_subdomains(domain, entries)


def resolve_subdomains(resolver: Any, names: list[str], limit: int = 100) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name in names[:limit]:
        try:
            out[name] = dns_tools.query(resolver, name, "A")
        except NetworkError:
            out[name] = []
    return out
