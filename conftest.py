"""Test-only guard that prevents pytest from reaching external networks."""

import ipaddress
import socket
from urllib.parse import urlparse

import pytest


class ExternalNetworkBlocked(RuntimeError):
    """Raised when a test attempts to contact a non-local network endpoint."""


_attempts = []


def _is_local_host(host):
    if host is None:
        return False
    host = str(host).strip().strip("[]").rstrip(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            return address.ipv4_mapped.is_loopback
        return address.is_loopback
    except ValueError:
        return False


def _block(description):
    _attempts.append(description)
    raise ExternalNetworkBlocked(
        f"pytest network guard blocked external access: {description}"
    )


def _guard_url(url):
    parsed = urlparse(str(url))
    if parsed.scheme in {"http", "https"} and not _is_local_host(parsed.hostname):
        _block(f"{parsed.scheme}://{parsed.netloc}")


def pytest_configure(config):
    """Install guards before pytest imports test modules."""
    import requests.sessions
    import urllib.request

    original_request = requests.sessions.Session.request

    def guarded_request(self, method, url, *args, **kwargs):
        _guard_url(url)
        return original_request(self, method, url, *args, **kwargs)

    requests.sessions.Session.request = guarded_request

    original_urlopen = urllib.request.urlopen

    def guarded_urlopen(url, *args, **kwargs):
        _guard_url(getattr(url, "full_url", url))
        return original_urlopen(url, *args, **kwargs)

    urllib.request.urlopen = guarded_urlopen

    original_getaddrinfo = socket.getaddrinfo
    original_gethostbyname = socket.gethostbyname
    original_gethostbyname_ex = socket.gethostbyname_ex
    original_gethostbyaddr = socket.gethostbyaddr
    original_getnameinfo = socket.getnameinfo

    def guarded_getaddrinfo(host, *args, **kwargs):
        if not _is_local_host(host):
            _block(f"DNS lookup for {host}")
        return original_getaddrinfo(host, *args, **kwargs)

    def guarded_gethostbyname(host, *args, **kwargs):
        if not _is_local_host(host):
            _block(f"DNS lookup for {host}")
        return original_gethostbyname(host, *args, **kwargs)

    def guarded_gethostbyname_ex(host, *args, **kwargs):
        if not _is_local_host(host):
            _block(f"DNS lookup for {host}")
        return original_gethostbyname_ex(host, *args, **kwargs)

    def guarded_gethostbyaddr(host, *args, **kwargs):
        if not _is_local_host(host):
            _block(f"reverse DNS lookup for {host}")
        return original_gethostbyaddr(host, *args, **kwargs)

    def guarded_getnameinfo(address, *args, **kwargs):
        host = address[0] if isinstance(address, tuple) else address
        if not _is_local_host(host):
            _block(f"reverse DNS lookup for {host}")
        return original_getnameinfo(address, *args, **kwargs)

    socket.getaddrinfo = guarded_getaddrinfo
    socket.gethostbyname = guarded_gethostbyname
    socket.gethostbyname_ex = guarded_gethostbyname_ex
    socket.gethostbyaddr = guarded_gethostbyaddr
    socket.getnameinfo = guarded_getnameinfo

    original_create_connection = socket.create_connection

    def guarded_create_connection(address, *args, **kwargs):
        host = address[0] if isinstance(address, tuple) else address
        if not _is_local_host(host):
            _block(f"socket connection to {host}")
        return original_create_connection(address, *args, **kwargs)

    socket.create_connection = guarded_create_connection

    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex
    original_sendto = socket.socket.sendto

    def guarded_connect(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if self.family != getattr(socket, "AF_UNIX", None) and not _is_local_host(host):
            _block(f"socket connection to {host}")
        return original_connect(self, address)

    def guarded_connect_ex(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if self.family != getattr(socket, "AF_UNIX", None) and not _is_local_host(host):
            _block(f"socket connection to {host}")
        return original_connect_ex(self, address)

    def guarded_sendto(self, data, *args):
        address = args[-1] if args else None
        host = address[0] if isinstance(address, tuple) else address
        if self.family != getattr(socket, "AF_UNIX", None) and not _is_local_host(host):
            _block(f"socket datagram to {host}")
        return original_sendto(self, data, *args)

    socket.socket.connect = guarded_connect
    socket.socket.connect_ex = guarded_connect_ex
    socket.socket.sendto = guarded_sendto


@pytest.fixture(autouse=True)
def _assert_test_made_no_external_network_attempts():
    attempt_start = len(_attempts)
    yield
    new_attempts = _attempts[attempt_start:]
    assert not new_attempts, "External network attempt(s) blocked: " + "; ".join(new_attempts)


@pytest.fixture(autouse=True)
def _mock_implicit_thesis_network_discovery(monkeypatch):
    """Keep evidence-orchestration tests focused when they do not test probes."""
    import thesis_orchestrator

    def no_discovery(target):
        return {
            "security_resources": [],
            "administrative_surfaces": [],
            "developer_interfaces": [],
            "framework_evidence": [],
            "identity_exposure": [],
            "configuration_exposure": [],
            "probe_results": [],
        }

    def no_verification(discovery_results, target):
        return {
            "verified_security_resources": [],
            "verified_admin_surfaces": [],
            "verified_developer_interfaces": [],
            "verified_framework_evidence": [],
            "verified_identity_exposure": [],
            "verification_summary": {"total_verified": 0},
        }

    monkeypatch.setattr(thesis_orchestrator, "run_adaptive_discovery", no_discovery)
    monkeypatch.setattr(thesis_orchestrator, "verify_discovered_surface", no_verification)


def pytest_sessionfinish(session, exitstatus):
    if _attempts:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
        print("\nExternal network attempt(s) blocked by pytest: " + "; ".join(_attempts))
