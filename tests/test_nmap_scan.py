import subprocess

import pytest

from cyberprofile.core.severity import Severity
from cyberprofile.security import nmap_runner as nr
from cyberprofile.services.scan_service import run_scan
from cyberprofile.utils.errors import AuthorizationError, DependencyError, ScanError, ValidationError

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun><host><status state="up"/><address addr="192.168.1.10" addrtype="ipv4"/>
<hostnames><hostname name="srv.lan"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="8080"><state state="closed"/><service name="http-proxy"/></port>
</ports></host>
<host><status state="down"/><address addr="192.168.1.11" addrtype="ipv4"/></host></nmaprun>"""


def test_parse_xml():
    hosts = nr.parse_nmap_xml(SAMPLE_XML)
    assert [h.address for h in hosts] == ["192.168.1.10", "192.168.1.11"]
    assert hosts[0].hostnames == ["srv.lan"]
    assert [p.port for p in hosts[0].open_ports] == [22, 23]
    assert hosts[0].open_ports[0].banner() == "OpenSSH 9.6"


def test_parse_bad_xml():
    with pytest.raises(ScanError):
        nr.parse_nmap_xml("<nmaprun><oops")


def test_findings_flag_risky_ports():
    hosts = nr.parse_nmap_xml(SAMPLE_XML)
    findings = nr.findings_from_hosts([h for h in hosts if h.status == "up"], "192.168.1.10")
    by_title = {f.title: f.severity for f in findings}
    assert by_title["Exposed service on port 23 (telnet)"] == Severity.HIGH
    assert by_title["Open port 22/tcp (ssh)"] == Severity.INFO


def test_build_command_is_safe():
    cmd = nr.build_command("/usr/bin/nmap", "host", "192.168.1.10", "quick")
    assert cmd[0] == "/usr/bin/nmap" and cmd[-2:] == ["--", "192.168.1.10"]
    assert not any(a.startswith("--script") or a in ("-A", "-O", "-sS", "-T5", "-T4") for a in cmd)
    cmd = nr.build_command("nmap", "host", "10.0.0.1", "custom_ports", "22,80")
    assert "-p" in cmd and "22,80" in cmd


def test_build_command_rejects_abuse():
    with pytest.raises(ValidationError):
        nr.build_command("nmap", "host", "10.0.0.1", "nonexistent")
    with pytest.raises(ValidationError):
        nr.build_command("nmap", "host", "-sS", "quick")
    with pytest.raises(ValidationError):
        nr.build_command("nmap", "host", "10.0.0.1", "custom_ports", "22;ls")
    with pytest.raises(ValidationError):
        nr.build_command("nmap", "host", "10.0.0.1", "custom_ports")
    with pytest.raises(ValidationError):
        nr.build_command("nmap", "host", "10.0.0.1", "quick", "80")
    with pytest.raises(ValidationError):
        nr.build_command("nmap", "network", "10.0.0.1", "quick")


def test_profiles_have_no_scripts_or_exploits():
    for profile in nr.PROFILES.values():
        joined = " ".join(profile.args)
        assert "--script" not in joined and "-sC" not in joined and "-A" not in profile.args


def test_find_nmap_missing(monkeypatch):
    monkeypatch.setattr(nr.shutil, "which", lambda *_: None)
    with pytest.raises(DependencyError):
        nr.find_nmap()


def test_run_nmap_errors():
    def timeout(*a, **k):
        raise subprocess.TimeoutExpired("nmap", 1)

    with pytest.raises(ScanError):
        nr.run_nmap(["nmap"], 1, runner=timeout)

    def fail(*a, **k):
        return subprocess.CompletedProcess(a, 1, "", "boom\nQUITTING!")

    with pytest.raises(ScanError, match="QUITTING"):
        nr.run_nmap(["nmap"], 1, runner=fail)


def test_run_nmap_never_uses_shell():
    seen = {}

    def runner(cmd, **kwargs):
        seen.update(kwargs, cmd=cmd)
        return subprocess.CompletedProcess(cmd, 0, SAMPLE_XML, "")

    nr.run_nmap(["nmap", "-sn", "--", "10.0.0.1"], 5, runner=runner)
    assert seen["shell"] is False and isinstance(seen["cmd"], list)


def test_run_scan_mocked_end_to_end(settings):
    calls = []

    def runner(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, SAMPLE_XML, "")

    result = run_scan("192.168.1.10", "quick", settings, confirmed=True, runner=runner, nmap_path="nmap")
    assert result.data["hosts_up"] == 1 and result.data["open_ports"] == 2
    assert result.data["services"] == {"ssh": 1, "telnet": 1}
    assert len(calls) == 1


def test_run_scan_blocked_without_authorization(settings):
    def runner(*a, **k):
        raise AssertionError("scan must not start")

    with pytest.raises(AuthorizationError):
        run_scan("192.168.1.10", "quick", settings, confirmed=False, runner=runner, nmap_path="nmap")
    with pytest.raises(AuthorizationError):
        run_scan("8.8.8.0/24", "quick", settings, confirmed=True, runner=runner, nmap_path="nmap")
    with pytest.raises(AuthorizationError):
        run_scan("10.9.9.9", "quick", settings, confirmed=True, scope=[("network", "10.0.0.0/24")], runner=runner,
                 nmap_path="nmap")
