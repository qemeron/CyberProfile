"""Strict input validation. Every user-supplied value passes through here."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from cyberprofile.utils.errors import ValidationError

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_SINGLE_LABEL_HOST = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_EMAIL_LOCAL = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")
_PORT_SPEC = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,19}$")
_SELECTOR = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _require_str(value: object, name: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be text.")
    return value


def validate_domain(value: str) -> str:
    """Return a normalised (lower-case, IDNA/ASCII) domain name or raise."""
    text = _require_str(value, "Domain").strip().lower().rstrip(".")
    if not text:
        raise ValidationError("Domain must not be empty.")
    if len(text) > 253:
        raise ValidationError("Domain is longer than 253 characters.")
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError("Domain contains invalid characters.") from exc
    labels = text.split(".")
    if len(labels) < 2:
        raise ValidationError("Domain must contain at least one dot (e.g. example.com).")
    for label in labels:
        if not _LABEL.match(label):
            raise ValidationError(f"Invalid domain label: {label!r}.")
    if labels[-1].isdigit():
        raise ValidationError("Domain looks like an IP address.")
    return text


def validate_ip(value: str) -> str:
    text = _require_str(value, "IP address").strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValidationError(f"Invalid IP address: {text!r}.") from exc


def validate_network(value: str) -> str:
    """Validate CIDR notation (host bits are masked)."""
    text = _require_str(value, "Network").strip()
    if "/" not in text:
        raise ValidationError("Network must use CIDR notation (e.g. 192.168.1.0/24).")
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError as exc:
        raise ValidationError(f"Invalid network: {text!r}.") from exc


def validate_host(value: str) -> str:
    """Validate an IP address, FQDN, or single-label LAN hostname."""
    text = _require_str(value, "Host").strip().lower().rstrip(".")
    if not text:
        raise ValidationError("Host must not be empty.")
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if "." not in text:
        if _SINGLE_LABEL_HOST.match(text):
            return text
        raise ValidationError(f"Invalid hostname: {text!r}.")
    return validate_domain(text)


def validate_scan_target(value: str) -> tuple[str, str]:
    """Return ``(kind, normalised)`` where kind is ``host`` or ``network``."""
    text = _require_str(value, "Target").strip()
    if not text:
        raise ValidationError("Target must not be empty.")
    if text.startswith("-"):
        raise ValidationError("Target must not start with '-'.")
    if any(ch.isspace() for ch in text) or any(ch in text for ch in ",;|&$`'\"\\<>(){}*"):
        raise ValidationError("Target must be a single host or one CIDR network.")
    if "/" in text:
        return "network", validate_network(text)
    return "host", validate_host(text)


def validate_port_spec(value: str) -> str:
    """Validate a port list such as ``22,80,443`` or ``1-1024``."""
    text = _require_str(value, "Ports").strip().replace(" ", "")
    if not text or len(text) > 200 or not _PORT_SPEC.match(text):
        raise ValidationError("Ports must look like 22,80,443 or 1-1024.")
    for part in text.split(","):
        low, _, high = part.partition("-")
        start = int(low)
        end = int(high) if high else start
        if not (1 <= start <= 65535 and 1 <= end <= 65535) or start > end:
            raise ValidationError(f"Port range out of bounds: {part}.")
    return text


def validate_url(value: str) -> str:
    """Validate an http(s) URL without credentials; default scheme is https."""
    text = _require_str(value, "URL").strip()
    if not text:
        raise ValidationError("URL must not be empty.")
    if "://" not in text:
        text = "https://" + text
    if _CONTROL.search(text) or any(ch.isspace() for ch in text):
        raise ValidationError("URL contains whitespace or control characters.")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise ValidationError("URL is malformed.") from exc
    if parts.scheme not in ("http", "https"):
        raise ValidationError("Only http and https URLs are supported.")
    if parts.username or parts.password:
        raise ValidationError("URLs containing credentials are not accepted.")
    if not parts.hostname:
        raise ValidationError("URL has no host.")
    host = validate_host(parts.hostname)
    netloc = f"[{host}]" if ":" in host else host
    if port:
        netloc += f":{port}"
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


def validate_email(value: str) -> tuple[str, str]:
    """Return ``(local_part, domain)`` for a syntactically valid address."""
    text = _require_str(value, "Email").strip()
    if len(text) > 254:
        raise ValidationError("Email address is longer than 254 characters.")
    if text.count("@") != 1:
        raise ValidationError("Email must contain exactly one '@'.")
    local, domain = text.split("@")
    if not local or len(local) > 64:
        raise ValidationError("Email local part must be 1-64 characters.")
    if not _EMAIL_LOCAL.match(local):
        raise ValidationError("Email local part contains invalid characters.")
    return local, validate_domain(domain)


def validate_cve_id(value: str) -> str:
    text = _require_str(value, "CVE ID").strip().upper()
    if not _CVE_ID.match(text):
        raise ValidationError("CVE ID must look like CVE-2021-44228.")
    return text


def validate_dkim_selector(value: str) -> str:
    text = _require_str(value, "DKIM selector").strip()
    if not _SELECTOR.match(text):
        raise ValidationError("DKIM selector may only contain letters, digits, '.', '_' and '-'.")
    return text


def validate_keyword(value: str, *, min_len: int = 2, max_len: int = 100) -> str:
    text = _CONTROL.sub("", _require_str(value, "Keyword")).strip()
    if not (min_len <= len(text) <= max_len):
        raise ValidationError(f"Keyword must be {min_len}-{max_len} characters.")
    return text


def validate_text(value: str, name: str, *, max_len: int = 5000, allow_empty: bool = False) -> str:
    """Generic free-text validation (names, notes). Strips control characters."""
    text = _CONTROL.sub("", _require_str(value, name)).strip()
    if not text and not allow_empty:
        raise ValidationError(f"{name} must not be empty.")
    if len(text) > max_len:
        raise ValidationError(f"{name} is longer than {max_len} characters.")
    return text


def validate_scope_entry(value: str) -> tuple[str, str]:
    """Validate an authorized-scope entry; returns ``(kind, normalised)``.

    kind is one of ``domain``, ``ip``, ``network``.
    """
    text = _require_str(value, "Scope entry").strip().lower()
    if "/" in text:
        return "network", validate_network(text)
    try:
        return "ip", str(ipaddress.ip_address(text))
    except ValueError:
        return "domain", validate_domain(text)
