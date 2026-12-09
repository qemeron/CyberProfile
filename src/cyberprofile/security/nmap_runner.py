"""Safe Nmap wrapper: fixed non-intrusive profiles, argument lists only (never a shell), XML parsing."""

from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

from cyberprofile.core.models import Finding
from cyberprofile.core.severity import Severity
from cyberprofile.utils.errors import DependencyError, ScanError, ValidationError
from cyberprofile.utils.validators import validate_port_spec, validate_scan_target

MODULE = "scanner"


@dataclass(frozen=True)
class ScanProfile:
    label: str
    description: str
    args: tuple[str, ...]
    accepts_ports: bool = False


# Unprivileged TCP connect scans at normal timing. No NSE scripts, OS detection or aggressive modes.
PROFILES: dict[str, ScanProfile] = {
    "discovery": ScanProfile("Host discovery (ping only)", "Finds live hosts without scanning ports.", ("-sn", "-T3")),
    "quick": ScanProfile("Quick (top 100 ports)", "TCP connect scan of the 100 most common ports.", ("-sT", "-T3", "-F")),
    "standard": ScanProfile("Standard (top 1000 ports)", "TCP connect scan of the 1000 most common ports.",
                            ("-sT", "-T3", "--top-ports", "1000")),
    "service": ScanProfile("Service versions (top 100 ports)", "Quick scan plus light service/version detection.",
                           ("-sT", "-T3", "-F", "-sV", "--version-light")),
    "custom_ports": ScanProfile("Custom ports", "TCP connect scan of the ports you list.", ("-sT", "-T3"), accepts_ports=True),
}

RISKY_PORTS: dict[int, tuple[str, Severity, str]] = {
    21: ("FTP", Severity.MEDIUM, "FTP transfers credentials in clear text."),
    23: ("Telnet", Severity.HIGH, "Telnet transmits credentials and sessions unencrypted."),
    69: ("TFTP", Severity.MEDIUM, "TFTP has no authentication."),
    111: ("RPCbind", Severity.MEDIUM, "Exposes RPC service information."),
    135: ("MS-RPC", Severity.MEDIUM, "Windows RPC should not be exposed."),
    139: ("NetBIOS", Severity.MEDIUM, "NetBIOS/SMB is a frequent attack target."),
    161: ("SNMP", Severity.MEDIUM, "SNMP often uses default community strings."),
    445: ("SMB", Severity.HIGH, "SMB is a frequent ransomware entry point."),
    512: ("rexec", Severity.HIGH, "Legacy r-services lack proper authentication."),
    513: ("rlogin", Severity.HIGH, "Legacy r-services lack proper authentication."),
    514: ("rsh", Severity.HIGH, "Legacy r-services lack proper authentication."),
    1433: ("MSSQL", Severity.MEDIUM, "Database services should not be widely reachable."),
    2375: ("Docker API", Severity.CRITICAL, "An unauthenticated Docker API gives full host control."),
    3306: ("MySQL", Severity.MEDIUM, "Database services should not be widely reachable."),
    3389: ("RDP", Severity.MEDIUM, "RDP is a common brute-force and exploit target."),
    5432: ("PostgreSQL", Severity.MEDIUM, "Database services should not be widely reachable."),
    5900: ("VNC", Severity.HIGH, "VNC is often weakly authenticated."),
    6379: ("Redis", Severity.HIGH, "Redis frequently runs without authentication."),
    9200: ("Elasticsearch", Severity.HIGH, "Elasticsearch is often exposed without authentication."),
    11211: ("Memcached", Severity.HIGH, "Memcached has no authentication and can be abused for amplification."),
    27017: ("MongoDB", Severity.HIGH, "MongoDB is often exposed without authentication."),
}


@dataclass
class PortInfo:
    port: int
    protocol: str = "tcp"
    state: str = ""
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""

    def banner(self) -> str:
        return " ".join(x for x in (self.product, self.version, self.extrainfo) if x).strip()

    def to_dict(self) -> dict[str, Any]:
        return {"port": self.port, "protocol": self.protocol, "state": self.state, "service": self.service,
                "product": self.product, "version": self.version, "banner": self.banner()}


@dataclass
class HostInfo:
    address: str
    status: str = "unknown"
    hostnames: list[str] = field(default_factory=list)
    ports: list[PortInfo] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortInfo]:
        return [p for p in self.ports if p.state == "open"]

    def to_dict(self) -> dict[str, Any]:
        return {"address": self.address, "status": self.status, "hostnames": list(self.hostnames),
                "ports": [p.to_dict() for p in self.ports]}


def find_nmap(configured: str | None = "") -> str:
    configured = (configured or "").strip()
    if configured:
        path = os.path.expanduser(configured)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
        found = shutil.which(configured)
        if found:
            return found
        raise DependencyError(f"Configured Nmap executable not found: {configured}")
    found = shutil.which("nmap")
    if not found:
        raise DependencyError("Nmap is not installed. Install it with: sudo apt install nmap")
    return found


def build_command(nmap_path: str, kind: str, target: str, profile_key: str, ports: str | None = None) -> list[str]:
    profile = PROFILES.get(profile_key)
    if profile is None:
        raise ValidationError(f"Unknown scan profile: {profile_key}")
    actual_kind, normalised = validate_scan_target(target)
    if actual_kind != kind:
        raise ValidationError(f"Target {target!r} is a {actual_kind}, not a {kind}.")
    cmd = [nmap_path, *profile.args]
    if profile.accepts_ports:
        if not ports:
            raise ValidationError("This profile needs a port list (e.g. 22,80,443).")
        cmd += ["-p", validate_port_spec(ports)]
    elif ports:
        raise ValidationError("This profile does not accept a custom port list.")
    cmd += ["--max-retries", "2", "-oX", "-", "--", normalised]
    return cmd


def run_nmap(command: list[str], timeout: float, runner=subprocess.run) -> str:
    try:
        completed = runner(command, capture_output=True, text=True, timeout=timeout, shell=False, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ScanError(f"Nmap did not finish within {timeout} seconds.") from exc
    except FileNotFoundError as exc:
        raise DependencyError(f"Nmap executable not found: {command[0]}") from exc
    except OSError as exc:
        raise ScanError(f"Nmap could not be started: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or "").strip()[-600:] or f"exit code {completed.returncode}"
        raise ScanError(f"Nmap failed: {detail}")
    return completed.stdout or ""


def parse_nmap_xml(text: str) -> list[HostInfo]:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ScanError(f"Could not parse Nmap XML output: {exc}") from exc
    hosts: list[HostInfo] = []
    for node in root.findall("host"):
        address = ""
        for addr in node.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                address = addr.get("addr", "")
                break
        status = node.find("status")
        host = HostInfo(address=address, status=status.get("state", "unknown") if status is not None else "unknown",
                        hostnames=[h.get("name", "") for h in node.findall("hostnames/hostname") if h.get("name")])
        for port in node.findall("ports/port"):
            state = port.find("state")
            service = port.find("service")
            try:
                number = int(port.get("portid", "0"))
            except ValueError:
                continue
            host.ports.append(PortInfo(
                port=number, protocol=port.get("protocol", "tcp"),
                state=state.get("state", "") if state is not None else "",
                service=service.get("name", "") if service is not None else "",
                product=service.get("product", "") if service is not None else "",
                version=service.get("version", "") if service is not None else "",
                extrainfo=service.get("extrainfo", "") if service is not None else ""))
        hosts.append(host)
    return hosts


def findings_from_hosts(hosts: list[HostInfo], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for host in hosts:
        label = host.address + (f" ({host.hostnames[0]})" if host.hostnames else "")
        for p in host.open_ports:
            service = p.service or "unknown"
            evidence = f"{label} {p.port}/{p.protocol} {service} {p.banner()}".strip()
            if p.port in RISKY_PORTS:
                name, sev, why = RISKY_PORTS[p.port]
                findings.append(Finding(MODULE, host.address, f"Exposed service on port {p.port} ({service})", sev,
                                        f"{name} is reachable. {why}", evidence,
                                        "Disable the service or restrict access with a firewall/VPN."))
            else:
                findings.append(Finding(MODULE, host.address, f"Open port {p.port}/{p.protocol} ({service})", Severity.INFO,
                                        "Open port observed during the authorized scan.", evidence,
                                        "Confirm the service is required and patched."))
    return findings
