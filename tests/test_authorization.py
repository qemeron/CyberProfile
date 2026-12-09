import pytest

from cyberprofile.core import authorization as auth
from cyberprofile.utils.errors import AuthorizationError

SCOPE = [("domain", "example.com"), ("ip", "203.0.113.10"), ("network", "10.0.0.0/24")]


def test_in_scope_matching():
    assert auth.is_in_scope("example.com", SCOPE)
    assert auth.is_in_scope("www.example.com", SCOPE)
    assert not auth.is_in_scope("evil-example.com", SCOPE)
    assert auth.is_in_scope("203.0.113.10", SCOPE)
    assert not auth.is_in_scope("203.0.113.11", SCOPE)
    assert auth.is_in_scope("10.0.0.77", SCOPE)
    assert auth.is_in_scope("10.0.0.0/25", SCOPE)
    assert not auth.is_in_scope("10.0.0.0/23", SCOPE)


def test_empty_scope_is_unrestricted():
    auth.check_in_scope("anything.example", [])


def test_out_of_scope_raises():
    with pytest.raises(AuthorizationError):
        auth.check_in_scope("other.org", SCOPE)


def test_active_target_requires_confirmation():
    with pytest.raises(AuthorizationError):
        auth.check_active_target("example.com", SCOPE, confirmed=False)
    assert auth.check_active_target("Example.com", SCOPE, True) == "example.com"
    with pytest.raises(AuthorizationError):
        auth.check_active_target("other.org", SCOPE, True)


def test_scan_requires_confirmation():
    with pytest.raises(AuthorizationError):
        auth.check_scan_target("10.0.0.5", [], confirmed=False)


def test_scan_single_host_and_private_network_ok_without_scope():
    assert auth.check_scan_target("192.168.1.10", [], True) == ("host", "192.168.1.10")
    assert auth.check_scan_target("192.168.1.0/24", [], True) == ("network", "192.168.1.0/24")


def test_scan_public_network_needs_explicit_scope():
    with pytest.raises(AuthorizationError):
        auth.check_scan_target("8.8.8.0/24", [], True)
    scope = [("network", "8.8.8.0/24")]
    assert auth.check_scan_target("8.8.8.0/24", scope, True)[0] == "network"


def test_scan_network_size_limit():
    with pytest.raises(AuthorizationError):
        auth.check_scan_target("10.0.0.0/16", [], True, max_hosts=256)


def test_scan_rejects_lists_and_flags():
    for bad in ("10.0.0.1 10.0.0.2", "-sS", "10.0.0.1,10.0.0.2", "10.0.0.1;rm"):
        with pytest.raises(AuthorizationError):
            auth.check_scan_target(bad, [], True)


def test_scan_outside_project_scope_blocked():
    with pytest.raises(AuthorizationError):
        auth.check_scan_target("192.168.5.5", SCOPE, True)
