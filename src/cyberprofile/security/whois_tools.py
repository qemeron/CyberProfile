"""Domain registration data via RDAP (preferred) or WHOIS. Personal registrant data is never kept."""

from __future__ import annotations

import re
import socket
from datetime import datetime, timezone
from typing import Any

from cyberprofile.utils.errors import NetworkError
from cyberprofile.utils.validators import validate_domain

RDAP_URL = "https://rdap.org/domain/{domain}"
WHOIS_IANA = "whois.iana.org"


def parse_iso_date(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip().replace("Z", "+00:00")
    for candidate in (text, text.split("T")[0], text[:10]):
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            continue
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    return None


def _vcard_name(entity: dict) -> str:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                return str(item[3])
    return ""


def parse_rdap(payload: dict) -> dict[str, Any]:
    """Extract registrar, dates, name servers, status and DNSSEC. Registrant/contacts are dropped."""
    data: dict[str, Any] = {"source": "rdap", "registrar": "", "created": "", "updated": "", "expires": "",
                            "name_servers": [], "status": [], "dnssec": ""}
    for event in payload.get("events") or []:
        if not isinstance(event, dict):
            continue
        action, date = event.get("eventAction"), event.get("eventDate", "")
        if action == "registration":
            data["created"] = date
        elif action == "expiration":
            data["expires"] = date
        elif action in ("last changed", "last update of RDAP database") and not data["updated"]:
            data["updated"] = date
    for entity in payload.get("entities") or []:
        if isinstance(entity, dict) and "registrar" in (entity.get("roles") or []):
            data["registrar"] = _vcard_name(entity)
            break
    data["name_servers"] = [str(ns.get("ldhName", "")).lower().rstrip(".") for ns in payload.get("nameservers") or []
                            if isinstance(ns, dict) and ns.get("ldhName")]
    data["status"] = [str(s) for s in payload.get("status") or []]
    secure = payload.get("secureDNS")
    if isinstance(secure, dict) and "delegationSigned" in secure:
        data["dnssec"] = "signed" if secure.get("delegationSigned") else "unsigned"
    return data


def rdap_lookup(domain: str, session: Any, timeout: float = 15) -> dict[str, Any] | None:
    """Return parsed RDAP data, ``None`` when the registry has no record (404)."""
    domain = validate_domain(domain)
    url = RDAP_URL.format(domain=domain)
    try:
        response = session.get(url, timeout=timeout, headers={"Accept": "application/rdap+json"})
    except Exception as exc:
        raise NetworkError(f"RDAP request failed: {exc}") from exc
    if response.status_code == 404:
        return None
    if response.status_code != 200:
        raise NetworkError(f"RDAP server returned HTTP {response.status_code}.")
    try:
        payload = response.json()
    except ValueError as exc:
        raise NetworkError("RDAP server returned invalid JSON.") from exc
    if not isinstance(payload, dict):
        raise NetworkError("RDAP server returned an unexpected payload.")
    return parse_rdap(payload)


_WHOIS_FIELDS = {
    "registrar": ("registrar",),
    "created": ("creation date", "created", "registered on", "registered"),
    "updated": ("updated date", "last updated", "last-update", "changed"),
    "expires": ("registry expiry date", "registrar registration expiration date", "expiration date", "expiry date",
                "expires", "paid-till"),
}


def parse_whois_text(text: str) -> dict[str, Any]:
    data: dict[str, Any] = {"source": "whois", "registrar": "", "created": "", "updated": "", "expires": "",
                            "name_servers": [], "status": [], "dnssec": ""}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not value or key.startswith(("registrant", "admin", "tech", "billing")):
            continue
        if key in ("name server", "nserver"):
            ns = value.split()[0].lower().rstrip(".")
            if ns not in data["name_servers"]:
                data["name_servers"].append(ns)
        elif key in ("domain status", "status"):
            data["status"].append(value.split()[0])
        elif key == "dnssec":
            data["dnssec"] = value.lower()
        else:
            for field, names in _WHOIS_FIELDS.items():
                if key in names and not data[field]:
                    data[field] = value
    return data


def _whois_query(server: str, query: str, timeout: float) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall((query + "\r\n").encode("idna" if query.isascii() else "utf-8"))
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk or sum(map(len, chunks)) > 512 * 1024:
                break
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace")


def whois_lookup(domain: str, timeout: float = 15) -> dict[str, Any]:
    domain = validate_domain(domain)
    try:
        iana = _whois_query(WHOIS_IANA, domain.rsplit(".", 1)[-1], timeout)
        match = re.search(r"^whois:\s*(\S+)", iana, re.MULTILINE | re.IGNORECASE)
        if not match:
            raise NetworkError("No WHOIS server is known for this TLD.")
        return parse_whois_text(_whois_query(match.group(1), domain, timeout))
    except OSError as exc:
        raise NetworkError(f"WHOIS query failed: {exc}") from exc


def lookup_registration(domain: str, session: Any, timeout: float = 15) -> tuple[dict[str, Any] | None, list[str]]:
    """RDAP first, WHOIS as fallback. Returns ``(data or None, errors)``."""
    errors: list[str] = []
    try:
        data = rdap_lookup(domain, session, timeout)
        if data:
            return data, errors
        errors.append("RDAP has no record for this domain.")
    except NetworkError as exc:
        errors.append(str(exc))
    try:
        return whois_lookup(domain, timeout), errors
    except NetworkError as exc:
        errors.append(str(exc))
    return None, errors
