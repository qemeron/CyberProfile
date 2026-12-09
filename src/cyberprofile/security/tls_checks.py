"""TLS handshake inspection and analysis (single connection; no cipher enumeration)."""

from __future__ import annotations

import socket
import ssl
import time
from typing import Any

from cyberprofile.core.models import Finding
from cyberprofile.core.severity import Severity
from cyberprofile.utils.errors import NetworkError

MODULE = "web"
LEGACY_PROTOCOLS = {"TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1}


def flatten_name(name: Any) -> dict[str, str]:
    """Turn ``((('commonName', 'a.com'),), ...)`` into ``{'commonName': 'a.com'}``."""
    out: dict[str, str] = {}
    for rdn in name or ():
        for pair in rdn or ():
            if isinstance(pair, (tuple, list)) and len(pair) == 2:
                out[str(pair[0])] = str(pair[1])
    return out


def _handshake(host: str, port: int, timeout: float, context: ssl.SSLContext) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as raw:
        server_name = host if not host.replace(".", "").isdigit() and ":" not in host else None
        with context.wrap_socket(raw, server_hostname=server_name) as tls:
            cipher = tls.cipher() or ("", "", 0)
            return {"protocol": tls.version() or "", "cipher": cipher[0], "cipher_bits": cipher[2] or 0,
                    "cert": tls.getpeercert() or None}


def fetch_tls_info(host: str, port: int = 443, timeout: float = 10.0) -> dict[str, Any]:
    """Handshake with verification; if verification fails, repeat without it to still report the protocol."""
    try:
        info = _handshake(host, port, timeout, ssl.create_default_context())
        info.update(verified=True, verify_error="")
        return info
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
    except ssl.SSLError as exc:
        raise NetworkError(f"TLS handshake with {host}:{port} failed: {exc.reason or exc}") from exc
    except OSError as exc:
        raise NetworkError(f"TLS connection to {host}:{port} failed: {exc}") from exc
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        info = _handshake(host, port, timeout, context)
    except (ssl.SSLError, OSError) as exc:
        raise NetworkError(f"TLS connection to {host}:{port} failed: {exc}") from exc
    info.update(verified=False, verify_error=verify_error, cert=None)
    return info


def probe_legacy_protocols(host: str, port: int = 443, timeout: float = 10.0) -> dict[str, bool | None]:
    """True = server accepted, False = refused, None = cannot be tested with the local OpenSSL build."""
    results: dict[str, bool | None] = {}
    for name, version in LEGACY_PROTOCOLS.items():
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = version
            context.maximum_version = version
            context.set_ciphers("ALL:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            results[name] = None
            continue
        try:
            _handshake(host, port, timeout, context)
            results[name] = True
        except ssl.SSLError as exc:
            text = str(exc).upper()
            results[name] = None if ("NO_PROTOCOLS_AVAILABLE" in text or "NO_CIPHERS" in text) else False
        except OSError:
            results[name] = None
    return results


def analyze_tls(info: dict[str, Any], host: str, legacy: dict[str, bool | None] | None = None) -> list[Finding]:
    findings: list[Finding] = []

    def add(title: str, sev: Severity, desc: str, evidence: str = "", fix: str = "") -> None:
        findings.append(Finding(MODULE, host, title, sev, desc, evidence, fix))

    if not info.get("verified"):
        error = str(info.get("verify_error") or "")
        low = error.lower()
        if "self-signed" in low or "self signed" in low:
            add("Self-signed certificate", Severity.HIGH, "The certificate is not issued by a trusted CA, so clients "
                "cannot authenticate the server.", error, "Use a certificate from a trusted CA (e.g. Let's Encrypt).")
        elif "hostname" in low or "mismatch" in low:
            add("Certificate does not match the host name", Severity.HIGH, "The certificate is not valid for this "
                "host name.", error, "Issue a certificate whose SAN includes this host name.")
        elif "expired" in low:
            add("Certificate has expired", Severity.HIGH, "The certificate validity period has ended.", error,
                "Renew the certificate and enable automatic renewal.")
        else:
            add("Certificate could not be verified", Severity.HIGH, "The certificate chain did not validate against "
                "the system trust store.", error, "Serve the complete chain from a trusted CA.")

    cert = info.get("cert") or {}
    not_after = cert.get("notAfter")
    if not_after:
        try:
            days = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
        except ValueError:
            days = None
        if days is not None:
            if days < 0:
                add("Certificate has expired", Severity.HIGH, f"The certificate expired {-days} day(s) ago.",
                    not_after, "Renew the certificate and enable automatic renewal.")
            elif days < 14:
                add(f"Certificate expires in {days} days", Severity.MEDIUM, "The certificate is close to expiry.",
                    not_after, "Renew the certificate now.")
            elif days < 30:
                add(f"Certificate expires in {days} days", Severity.LOW, "The certificate expires within a month.",
                    not_after, "Plan renewal or verify that auto-renewal works.")

    protocol = str(info.get("protocol") or "")
    if protocol in ("SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"):
        add(f"Negotiated protocol is {protocol}", Severity.HIGH, "A deprecated protocol version was negotiated.",
            protocol, "Enable TLS 1.2 and TLS 1.3 only.")
    for name, accepted in (legacy or {}).items():
        if accepted:
            add(f"Server accepts deprecated {name}", Severity.MEDIUM, f"{name} is deprecated (RFC 8996).", name,
                "Disable TLS 1.0 and TLS 1.1 on the server.")
    bits = info.get("cipher_bits") or 0
    if bits and bits < 128:
        add("Weak negotiated cipher", Severity.HIGH, f"The negotiated cipher uses only {bits}-bit keys.",
            str(info.get("cipher", "")), "Allow only AEAD ciphers with at least 128-bit keys.")

    if not findings:
        add("TLS configuration looks sound", Severity.INFO, "The certificate is valid and a modern protocol and "
            "cipher were negotiated.", f"{protocol} {info.get('cipher', '')}".strip())
    return findings
