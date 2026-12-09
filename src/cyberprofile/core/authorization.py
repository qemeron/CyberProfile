"""Authorization gate for active checks.

Passive lookups only need the target to be inside the selected project's scope (an empty scope means no
project restriction). Active actions (web requests, scans) additionally require an explicit confirmation
from the user, and network scans have extra limits.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from cyberprofile.utils.errors import AuthorizationError, ValidationError
from cyberprofile.utils.validators import validate_host, validate_scan_target

ScopeEntry = tuple[str, str]  # (kind, value) with kind in {"domain", "ip", "network"}

_NOT_CONFIRMED = ("Confirm that you own the target or hold written permission to test it before running "
                  "active checks.")


def _parse_target(target: str):
    """Return an ip_address, ip_network or lower-case host name."""
    text = (target or "").strip().lower().rstrip(".")
    if "/" in text:
        try:
            return ipaddress.ip_network(text, strict=False)
        except ValueError:
            return text
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return text


def _entry_matches(parsed, kind: str, value: str) -> bool:
    value = (value or "").strip().lower().rstrip(".")
    if kind == "domain":
        return isinstance(parsed, str) and (parsed == value or parsed.endswith("." + value))
    if kind == "ip":
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        if isinstance(parsed, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return parsed == ip
        if isinstance(parsed, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            return parsed.num_addresses == 1 and parsed.network_address == ip
        return False
    if kind == "network":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        if isinstance(parsed, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
            return parsed.version == net.version and parsed in net
        if isinstance(parsed, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            return parsed.version == net.version and parsed.subnet_of(net)
    return False


def is_in_scope(target: str, scope: Iterable[ScopeEntry]) -> bool:
    parsed = _parse_target(target)
    return any(_entry_matches(parsed, kind, value) for kind, value in scope)


def check_in_scope(target: str, scope: Iterable[ScopeEntry]) -> None:
    """Raise unless ``target`` is covered by ``scope``. An empty scope places no restriction."""
    scope = list(scope or [])
    if scope and not is_in_scope(target, scope):
        raise AuthorizationError(f"{target} is outside the selected project's authorized scope.")


def check_active_target(target: str, scope: Iterable[ScopeEntry], confirmed: bool) -> str:
    """Gate for active (non-scan) checks; returns the normalised host."""
    if not confirmed:
        raise AuthorizationError(_NOT_CONFIRMED)
    try:
        host = validate_host(target)
    except ValidationError as exc:
        raise AuthorizationError(str(exc)) from exc
    check_in_scope(host, scope)
    return host


def check_scan_target(target: str, scope: Iterable[ScopeEntry], confirmed: bool, max_hosts: int = 256) -> tuple[str, str]:
    """Gate for Nmap scans; returns ``(kind, normalised)`` where kind is ``host`` or ``network``."""
    if not confirmed:
        raise AuthorizationError(_NOT_CONFIRMED)
    try:
        kind, normalised = validate_scan_target(target)
    except ValidationError as exc:
        raise AuthorizationError(f"Scan target rejected: {exc}") from exc
    scope = list(scope or [])
    if kind == "network":
        net = ipaddress.ip_network(normalised)
        if net.num_addresses > max(1, int(max_hosts)):
            raise AuthorizationError(f"{normalised} contains {net.num_addresses} addresses; the limit is {max_hosts} "
                                     "hosts per scan (Settings > Scanner).")
        if not net.is_private and not (scope and is_in_scope(normalised, scope)):
            raise AuthorizationError("Scanning a public network requires it to be listed in a project's scope.")
    check_in_scope(normalised, scope)
    return kind, normalised
