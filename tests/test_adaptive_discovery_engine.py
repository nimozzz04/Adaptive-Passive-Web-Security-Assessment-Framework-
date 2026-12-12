import socket
import ssl
from urllib.error import URLError

import pytest

from adaptive_discovery_engine import AdaptiveDiscoveryEngine, run_adaptive_discovery
from http_response_classification import classify_http_response


class DummyResponse:
    def __init__(self, status=200, body=b"<html><title>Example</title></html>", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self):
        return self._body


class DummyHTTPError(Exception):
    def __init__(self, code=404, body=b"", headers=None):
        super().__init__(code)
        self.code = code
        self._body = body
        self.headers = headers or {}

    def read(self):
        return self._body


def test_run_adaptive_discovery_returns_empty_structure_for_malformed_url():
    result = run_adaptive_discovery("not-a-url")
    assert result["security_resources"] == []
    assert result["administrative_surfaces"] == []
    assert result["developer_interfaces"] == []


def test_reachable_endpoint_is_recorded(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)

    def fake_open(request, timeout, **_kwargs):
        return DummyResponse(status=200, body=b"<html><title>Home</title></html>", headers={"Content-Type": "text/html"})

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)
    result = engine.run("https://example.com")

    assert result["security_resources"][0]["status_code"] == 200
    assert result["security_resources"][0]["reachable"] is True
    assert result["security_resources"][0]["resource_existence"] == "unverified"
    assert result["security_resources"][0]["resource_exists"] is None
    assert result["security_resources"][0]["title"] == "Home"


def test_404_pages_are_handled(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)

    def fake_open(request, timeout, **_kwargs):
        raise DummyHTTPError(code=404, body=b"missing", headers={"Content-Type": "text/plain"})

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)
    result = engine.run("https://example.com")

    assert result["security_resources"] == []
    probe = next(item for item in result["probe_results"] if item["subcategory"] == "robots.txt")
    assert probe["status_code"] == 404
    assert probe["reachable"] is True
    assert probe["resource_exists"] is False
    assert probe["resource_existence"] == "not_found"
    assert probe["original_url"] == probe["url"]
    assert probe["final_url"] == probe["url"]
    assert probe["raw_evidence"]["body_excerpt"] == "missing"


def test_403_pages_are_handled(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)

    def fake_open(request, timeout, **_kwargs):
        raise DummyHTTPError(code=403, body=b"forbidden", headers={"Content-Type": "text/plain"})

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)
    result = engine.run("https://example.com")

    assert result["security_resources"][0]["status_code"] == 403
    assert result["security_resources"][0]["reachable"] is True


def test_redirects_are_recorded(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)

    def fake_open(request, timeout, **_kwargs):
        return DummyResponse(status=302, body=b"", headers={"Location": "https://example.com/login"})

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)
    result = engine.run("https://example.com")

    assert result["security_resources"][0]["status_code"] == 302
    assert result["security_resources"][0]["redirect"] == "https://example.com/login"


def test_followed_redirect_preserves_requested_and_final_urls(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)

    def fake_open(request, timeout, **_kwargs):
        response = DummyResponse(
            status=200,
            body=b"<html><title>Login</title></html>",
            headers={"Content-Type": "text/html"},
        )
        response.url = "https://example.com/login"
        return response

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)

    result = engine._probe(
        "https://example.com/admin",
        "administrative_surfaces",
        "/admin",
    )

    assert result["status_code"] == 200
    assert result["original_url"] == "https://example.com/admin"
    assert result["final_url"] == "https://example.com/login"
    assert result["redirect"] == "https://example.com/login"
    assert result["resource_existence"] == "redirected"
    assert result["resource_exists"] is None


def test_unreachable_host_is_handled(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)
    monkeypatch.setattr("adaptive_discovery_engine.time.sleep", lambda _: None)

    def fake_open(request, timeout, **_kwargs):
        raise OSError("boom")

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)
    result = engine.run("https://example.com")

    probe = result["probe_results"][0]
    assert probe["reachable"] is False
    assert probe["status_code"] == 0
    assert probe["failure_reason"] == "OSError: boom"


def test_timeout_is_handled(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)
    monkeypatch.setattr("adaptive_discovery_engine.time.sleep", lambda _: None)

    def fake_open(request, timeout, **_kwargs):
        raise TimeoutError("timeout")

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)
    result = engine.run("https://example.com")

    assert result["probe_results"][0]["reachable"] is False


def test_ssl_error_is_handled(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)
    monkeypatch.setattr("adaptive_discovery_engine.time.sleep", lambda _: None)

    def fake_open(request, timeout, **_kwargs):
        raise ssl.SSLError("ssl")

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)
    result = engine.run("https://example.com")

    assert result["probe_results"][0]["reachable"] is False


def test_empty_response_is_handled(monkeypatch):
    engine = AdaptiveDiscoveryEngine(timeout=1.0)

    def fake_open(request, timeout, **_kwargs):
        return DummyResponse(status=200, body=b"", headers={"Content-Type": "text/plain"})

    monkeypatch.setattr("adaptive_discovery_engine.urlopen", fake_open)
    result = engine.run("https://example.com")

    assert result["security_resources"][0]["content_length"] == 0


def test_successful_discovery_returns_expected_structure(monkeypatch):
    def fake_probe(self, url, category, subcategory):
        return {
            "url": url,
            "category": category,
            "subcategory": subcategory,
            "status_code": 200,
            "reachable": True,
            "resource_exists": True,
            "resource_existence": "exists",
        }

    monkeypatch.setattr(AdaptiveDiscoveryEngine, "_probe", fake_probe)
    result = run_adaptive_discovery("https://example.com")
    assert set(result.keys()) == {
        "security_resources",
        "administrative_surfaces",
        "developer_interfaces",
        "framework_evidence",
        "identity_exposure",
        "configuration_exposure",
        "probe_results",
    }


@pytest.mark.parametrize(
    ("status_code", "resource_existence", "resource_exists"),
    [
        (200, "unverified", None),
        (301, "redirected", None),
        (302, "redirected", None),
        (401, "authentication_protected", None),
        (403, "restricted", None),
        (404, "not_found", False),
        (410, "gone", False),
        (429, "inconclusive", None),
        (500, "inconclusive", None),
    ],
)
def test_http_response_classification(status_code, resource_existence, resource_exists):
    classification = classify_http_response(status_code)
    assert classification["resource_existence"] == resource_existence
    assert classification["resource_exists"] is resource_exists


@pytest.mark.parametrize(
    ("error", "expected_type", "reason_fragment"),
    [
        (TimeoutError("timeout"), "TimeoutError", "timeout"),
        (URLError(socket.gaierror("name resolution failed")), "gaierror", "name resolution failed"),
        (ssl.SSLError("certificate verify failed"), "SSLError", "certificate verify failed"),
    ],
)
def test_probe_preserves_request_failure_reason(monkeypatch, error, expected_type, reason_fragment):
    engine = AdaptiveDiscoveryEngine(timeout=0.1)
    monkeypatch.setattr(engine, "_open_with_retry", lambda request: (_ for _ in ()).throw(error))

    result = engine._probe("https://example.com/admin", "administrative_surfaces", "/admin")

    assert result["status_code"] == 0
    assert result["reachable"] is False
    assert result["resource_exists"] is None
    assert result["error_type"] == expected_type
    assert reason_fragment in result["failure_reason"]
