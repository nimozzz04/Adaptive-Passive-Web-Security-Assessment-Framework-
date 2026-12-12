import socket
import ssl

import pytest

import exposure_verification_engine


class DummyResponse:
    def __init__(self, body="", status=200, headers=None, url=None):
        self._body = body.encode("utf-8") if isinstance(body, str) else body or b""
        self.status = status
        self.headers = headers or {}
        self.url = getattr(url, "full_url", url)

    def read(self):
        return self._body


def make_discovery_result(category, subcategory, url):
    return {
        "url": url,
        "category": category,
        "subcategory": subcategory,
        "status_code": 200,
        "reachable": True,
        "redirect": None,
        "content_type": "text/html",
        "content_length": 10,
        "title": "",
        "evidence": [],
        "timestamp": "2026-07-27T00:00:00+00:00",
    }


def test_verified_admin_page(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda url, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><title>Admin Dashboard</title><form><input name='username'/><input type='password' name='password'/></form>",
            headers={"Content-Type": "text/html"},
            url=url,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"administrative_surfaces": [make_discovery_result("administrative_surfaces", "/admin", "https://example.com/admin")]},
        "https://example.com",
    )
    surface = result["verified_admin_surfaces"][0]
    assert surface["verification_status"] == "Verified"
    assert surface["verification_score"] >= 75


def test_fake_admin_page(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda url, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><title>Home</title><p>Welcome</p>",
            headers={"Content-Type": "text/html"},
            url=url,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"administrative_surfaces": [make_discovery_result("administrative_surfaces", "/dashboard", "https://example.com/dashboard")]},
        "https://example.com",
    )
    surface = result["verified_admin_surfaces"][0]
    assert surface["verification_status"] in {"Weak Evidence", "Not Verified"}


def test_redirected_login(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda url, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><title>Login</title></html>",
            status=302,
            headers={"Location": "https://example.com/login"},
            url=url,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"administrative_surfaces": [make_discovery_result("administrative_surfaces", "/signin", "https://example.com/signin")]},
        "https://example.com",
    )
    surface = result["verified_admin_surfaces"][0]
    assert surface["verification_status"] == "Redirected"
    assert surface["redirect"] == "https://example.com/login"
    assert surface["original_url"] == "https://example.com/signin"


def test_followed_redirect_verifies_final_destination_and_preserves_urls(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda request, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><title>Admin Login</title><form><input type='password'></form></html>",
            status=200,
            headers={"Content-Type": "text/html"},
            url="https://example.com/login",
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {
            "administrative_surfaces": [
                make_discovery_result("administrative_surfaces", "/admin", "https://example.com/admin")
            ]
        },
        "https://example.com",
    )

    surface = result["verified_admin_surfaces"][0]
    assert surface["verification_status"] == "Verified"
    assert surface["original_url"] == "https://example.com/admin"
    assert surface["final_url"] == "https://example.com/login"
    assert surface["resource_existence"] == "redirected"


def test_swagger_page(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda url, timeout=5.0, user_agent=None: DummyResponse(
            body='{"swagger":"2.0","info":{"title":"API"}}',
            headers={"Content-Type": "application/json"},
            url=url,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"developer_interfaces": [make_discovery_result("developer_interfaces", "/swagger", "https://example.com/swagger")]},
        "https://example.com",
    )
    surface = result["verified_developer_interfaces"][0]
    assert surface["verification_status"] == "Verified"


def test_fake_swagger_page(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda url, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><title>Documentation</title><p>General docs</p></html>",
            headers={"Content-Type": "text/html"},
            url=url,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"developer_interfaces": [make_discovery_result("developer_interfaces", "/docs", "https://example.com/docs")]},
        "https://example.com",
    )
    surface = result["verified_developer_interfaces"][0]
    assert surface["verification_status"] in {"Weak Evidence", "Likely"}


def test_malformed_security_txt(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda url, timeout=5.0, user_agent=None: DummyResponse(
            body="Contact: security@example.com",
            headers={"Content-Type": "text/plain"},
            url=url,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"security_resources": [make_discovery_result("security_resources", "security.txt", "https://example.com/security.txt")]},
        "https://example.com",
    )
    surface = result["verified_security_resources"][0]
    assert surface["verification_status"] == "Malformed"


def test_strong_framework_evidence(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda url, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><meta name='generator' content='WordPress'><script src='/wp-content.js'></script><title>WordPress Site</title></html>",
            headers={"X-Powered-By": "PHP/8.2", "Content-Type": "text/html"},
            url=url,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"framework_evidence": [make_discovery_result("framework_evidence", "framework", "https://example.com/")]},
        "https://example.com",
    )
    surface = result["verified_framework_evidence"][0]
    assert surface["verification_status"] == "Strong Evidence"


def test_weak_framework_evidence(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda url, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><title>Example</title></html>",
            headers={"Content-Type": "text/html"},
            url=url,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"framework_evidence": [make_discovery_result("framework_evidence", "framework", "https://example.com/")]},
        "https://example.com",
    )
    surface = result["verified_framework_evidence"][0]
    assert surface["verification_status"] == "Weak Evidence"


def test_timeout(monkeypatch):
    def raise_timeout(*args, **kwargs):
        raise TimeoutError("timeout")

    monkeypatch.setattr(exposure_verification_engine, "_perform_safe_request", raise_timeout)
    result = exposure_verification_engine.verify_discovered_surface(
        {"administrative_surfaces": [make_discovery_result("administrative_surfaces", "/login", "https://example.com/login")]},
        "https://example.com",
    )
    surface = result["verified_admin_surfaces"][0]
    assert surface["verification_status"] == "Not Verified"


def test_ssl_error(monkeypatch):
    def raise_ssl(*args, **kwargs):
        raise ssl.SSLError("ssl")

    monkeypatch.setattr(exposure_verification_engine, "_perform_safe_request", raise_ssl)
    result = exposure_verification_engine.verify_discovered_surface(
        {"developer_interfaces": [make_discovery_result("developer_interfaces", "/openapi.json", "https://example.com/openapi.json")]},
        "https://example.com",
    )
    surface = result["verified_developer_interfaces"][0]
    assert surface["verification_status"] == "Not Verified"
    assert surface["error_type"] == "SSLError"


@pytest.mark.parametrize(
    ("status_code", "expected_status"),
    [
        (200, None),
        (301, "Redirected"),
        (302, "Redirected"),
        (401, "Authentication Required"),
        (403, "Restricted"),
        (404, "Not Found"),
        (410, "Gone"),
        (429, "Inconclusive"),
        (500, "Inconclusive"),
    ],
)
def test_admin_verification_respects_http_status(monkeypatch, status_code, expected_status):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda request, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><title>Admin Login</title><form><input type='password'></form></html>",
            status=status_code,
            headers={"Location": "/login"} if status_code in {301, 302} else {"Content-Type": "text/html"},
            url="https://example.com/login" if status_code in {301, 302} else None,
        ),
    )
    result = exposure_verification_engine.verify_discovered_surface(
        {"administrative_surfaces": [make_discovery_result("administrative_surfaces", "/admin", "https://example.com/admin")]},
        "https://example.com",
    )

    surface = result["verified_admin_surfaces"][0]
    if expected_status:
        assert surface["verification_status"] == expected_status
        assert surface["verification_score"] == 0
    else:
        assert surface["verification_status"] == "Verified"
    assert surface["reachable"] is True
    assert surface["status_code"] == status_code
    assert "Admin Login" in surface["raw_evidence"]["body_excerpt"]


@pytest.mark.parametrize(
    ("error", "expected_type", "reason_fragment"),
    [
        (TimeoutError("verification timeout"), "TimeoutError", "verification timeout"),
        (
            exposure_verification_engine.URLError(socket.gaierror("DNS lookup failed")),
            "gaierror",
            "DNS lookup failed",
        ),
        (ssl.SSLError("TLS certificate failure"), "SSLError", "TLS certificate failure"),
    ],
)
def test_network_failures_remain_inconclusive_and_preserve_reason(
    monkeypatch, error, expected_type, reason_fragment
):
    def raise_error(*args, **kwargs):
        raise error

    monkeypatch.setattr(exposure_verification_engine, "_perform_safe_request", raise_error)
    result = exposure_verification_engine.verify_discovered_surface(
        {"administrative_surfaces": [make_discovery_result("administrative_surfaces", "/admin", "https://example.com/admin")]},
        "https://example.com",
    )

    surface = result["verified_admin_surfaces"][0]
    assert surface["verification_status"] == "Not Verified"
    assert surface["verification_score"] == 0
    assert surface["reachable"] is False
    assert surface["error_type"] == expected_type
    assert reason_fragment in surface["failure_reason"]


def test_404_is_not_counted_as_verified_or_correlated(monkeypatch):
    monkeypatch.setattr(
        exposure_verification_engine,
        "_perform_safe_request",
        lambda request, timeout=5.0, user_agent=None: DummyResponse(
            body="<html><title>Admin Dashboard</title></html>",
            status=404,
            headers={"Content-Type": "text/html"},
        ),
    )
    discovery = {
        "administrative_surfaces": [
            make_discovery_result("administrative_surfaces", "/admin", "https://example.com/admin")
        ]
    }

    result = exposure_verification_engine.verify_discovered_surface(discovery, "https://example.com")
    assert result["verification_summary"]["total_verified"] == 0
    assert result["verification_summary"]["category_counts"]["administrative_surfaces"] == 0
    assert result["verified_admin_surfaces"][0]["verification_status"] == "Not Found"
