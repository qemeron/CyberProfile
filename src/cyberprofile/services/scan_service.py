"""Network scanner service: authorization gate, Nmap execution, result modelling."""

from __future__ import annotations

import subprocess
from collections import Counter
from collections.abc import Iterable

from cyberprofile.config import Settings
from cyberprofile.core.authorization import ScopeEntry, check_scan_target
from cyberprofile.core.models import ModuleResult
from cyberprofile.security import nmap_runner
from cyberprofile.services.common import ProgressCallback, Stopwatch, notify

MODULE = "scanner"


def run_scan(
    target: str,
    profile_key: str,
    settings: Settings,
    *,
    confirmed: bool,
    scope: Iterable[ScopeEntry] = (),
    ports: str | None = None,
    runner=subprocess.run,
    nmap_path: str | None = None,
    progress: ProgressCallback | None = None,
) -> ModuleResult:
    """Run an authorized, non-intrusive Nmap scan of one host or one network.

    ``nmap_path`` and ``runner`` can be injected (tests use them to avoid real scans).
    """
    kind, normalised = check_scan_target(target, scope, confirmed, settings.max_scan_hosts)
    nmap_path = nmap_path or nmap_runner.find_nmap(settings.nmap_path)
    command = nmap_runner.build_command(nmap_path, kind, normalised, profile_key, ports)

    watch = Stopwatch()
    notify(progress, f"Running Nmap profile '{profile_key}' against {normalised}...")
    xml_text = nmap_runner.run_nmap(command, timeout=settings.nmap_timeout, runner=runner)
    hosts = nmap_runner.parse_nmap_xml(xml_text)

    up = [h for h in hosts if h.status == "up"]
    open_ports = [p for h in up for p in h.open_ports]
    services = Counter((p.service or "unknown") for p in open_ports)
    result = ModuleResult(module=MODULE, target=normalised, profile=profile_key)
    result.data = {
        "command": " ".join(command[1:]),
        "hosts": [h.to_dict() for h in hosts],
        "hosts_up": len(up),
        "open_ports": len(open_ports),
        "services": dict(services),
    }
    result.findings = nmap_runner.findings_from_hosts(up, normalised)
    result.summary = f"{len(up)} host(s) up, {len(open_ports)} open port(s) on {normalised} ({profile_key})."
    result.duration = watch.elapsed
    return result
