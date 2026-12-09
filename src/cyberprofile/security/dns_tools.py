"""DNS helpers built on dnspython (resolver is injectable for tests)."""

from __future__ import annotations

import re
from typing import Any

from cyberprofile.utils.errors import NetworkError

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA", "CNAME")
_EMPTY_ANSWERS = {"NXDOMAIN", "NoAnswer", "YXDOMAIN"}
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


def make_resolver(timeout: float = 5.0) -> Any:
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.timeout = float(timeout)
    resolver.lifetime = float(timeout) * 2
    return resolver


def txt_to_str(text: str) -> str:
    """Join the quoted character-strings of a TXT rdata into one string."""
    chunks = _QUOTED.findall(text)
    if not chunks:
        return text.strip()
    return "".join(chunk.replace('\\"', '"').replace("\\\\", "\\") for chunk in chunks)


def query(resolver: Any, name: str, rtype: str) -> list[str]:
    """Return record texts; an empty list when the name/type does not exist; NetworkError on failures."""
    try:
        answer = resolver.resolve(name, rtype)
    except Exception as exc:  # dnspython raises many exception types
        if type(exc).__name__ in _EMPTY_ANSWERS:
            return []
        raise NetworkError(f"DNS {rtype} lookup for {name} failed: {type(exc).__name__}: {exc}") from exc
    out: list[str] = []
    for rdata in answer:
        text = rdata.to_text()
        if rtype == "TXT":
            text = txt_to_str(text)
        elif rtype in ("NS", "CNAME", "PTR"):
            text = text.rstrip(".").lower()
        out.append(text)
    return out


def lookup_all(resolver: Any, domain: str, types: tuple[str, ...] = RECORD_TYPES) -> tuple[dict[str, list[str]], list[str]]:
    records: dict[str, list[str]] = {}
    errors: list[str] = []
    for rtype in types:
        try:
            records[rtype] = query(resolver, domain, rtype)
        except NetworkError as exc:
            records[rtype] = []
            errors.append(str(exc))
    return records, errors


def parse_mx(values: list[str]) -> list[tuple[int, str]]:
    """Parse ``"10 mail.example.com."`` strings into sorted ``(preference, host)`` tuples."""
    out: list[tuple[int, str]] = []
    for value in values:
        parts = str(value).split()
        if len(parts) != 2 or not parts[0].isdigit():
            continue
        out.append((int(parts[0]), parts[1].rstrip(".").lower()))
    return sorted(out)
