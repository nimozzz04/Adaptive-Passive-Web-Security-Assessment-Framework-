from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace
from urllib.request import Request

import adaptive_discovery_engine
import app
import cve_engine
import pila_engine


class _FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"fixture response"
        self.send_response(418)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "LocalFixture/1.0")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class _FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _FakeTlsSocket(_FakeSocket):
    def getpeercert(self, binary_form=False):
        if binary_form:
            return b"fixture-der-certificate"
        return {
            "subject": ((("commonName", "example.test"),),),
            "issuer": ((("commonName", "Fixture CA"),),),
            "serialNumber": "1234",
            "notBefore": "20250101000000Z",
            "notAfter": "20350101000000Z",
            "subjectAltName": (("DNS", "example.test"),),
        }

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_128_GCM_SHA256", "TLSv1.3", 128)


class _FakeRawSocket:
    def __init__(self):
        self.sent = b""
        self.receives = iter(
            [b"HTTP/1.1 200 OK\r\nServer: Fixture\r\n\r\n", b""]
        )
        self.closed = False

    def sendall(self, data):
        self.sent = data

    def recv(self, _size):
        return next(self.receives)

    def close(self):
        self.closed = True


class _FakeTlsContext:
    def __init__(self, fail=False):
        self.fail = fail
        self.check_hostname = True
        self.verify_mode = None

    def wrap_socket(self, _sock, server_hostname):
        if self.fail:
            raise cve_engine.ssl.SSLCertVerificationError("fixture verification failure")
        return _FakeTlsSocket()


def test_raw_socket_probe_uses_pinned_destination_and_explicit_port(monkeypatch):
    observed = {}
    fake_socket = _FakeRawSocket()

    def fake_create_pinned_socket(host, port, **kwargs):
        observed.update(host=host, port=port, **kwargs)
        return fake_socket

    monkeypatch.setattr(cve_engine, "create_pinned_socket", fake_create_pinned_socket)

    banner = cve_engine.socket_banner(
        "example.test",
        port=18443,
        path="/health?full=1",
        local_validation=True,
    )

    assert banner.startswith("HTTP/1.1 200 OK")
    assert observed == {
        "host": "example.test",
        "port": 18443,
        "timeout": cve_engine.SOCKET_TIMEOUT,
        "local_validation": True,
    }
    assert b"HEAD /health?full=1 HTTP/1.1" in fake_socket.sent
    assert b"Host: example.test:18443" in fake_socket.sent
    assert fake_socket.closed is True


def test_adaptive_discovery_threads_authorized_target_scope(monkeypatch):
    observed = {}

    def fake_scoped_request(method, url, **kwargs):
        observed.update(method=method, url=url, **kwargs)
        return object()

    monkeypatch.setattr(
        adaptive_discovery_engine,
        "scoped_request",
        fake_scoped_request,
    )
    engine = adaptive_discovery_engine.AdaptiveDiscoveryEngine()
    engine._scope_url = "https://authorized.example.test"
    engine._open_with_retry(
        Request("https://authorized.example.test/robots.txt"),
        retries=0,
    )

    assert observed["scope_url"] == "https://authorized.example.test"


def test_tls_metadata_fallback_is_not_reported_as_verified(monkeypatch):
    contexts = [_FakeTlsContext(fail=True), _FakeTlsContext()]
    connected = []
    monkeypatch.setattr(
        cve_engine,
        "resolve_pinned_address",
        lambda *_args, **_kwargs: "203.0.113.7",
    )
    monkeypatch.setattr(
        cve_engine.ssl,
        "create_default_context",
        lambda: contexts.pop(0),
    )
    monkeypatch.setattr(
        cve_engine,
        "create_pinned_socket",
        lambda host, port, **kwargs: connected.append(
            (host, port, kwargs["pinned_address"])
        ) or _FakeSocket(),
    )

    result = cve_engine._inspect_tls_certificate("example.test", 18443)

    assert result["present"] is True
    assert result["metadata_collected"] is True
    assert result["metadata_status"] == "available"
    assert result["verification_status"] == "unverified"
    assert result["chain_verified"] is False
    assert result["hostname_verified"] is False
    assert connected == [
        ("example.test", 18443, "203.0.113.7"),
        ("example.test", 18443, "203.0.113.7"),
    ]


def test_successful_tls_handshake_retains_verified_state(monkeypatch):
    monkeypatch.setattr(
        cve_engine,
        "resolve_pinned_address",
        lambda *_args, **_kwargs: "203.0.113.7",
    )
    monkeypatch.setattr(
        cve_engine.ssl,
        "create_default_context",
        lambda: _FakeTlsContext(),
    )
    monkeypatch.setattr(
        cve_engine,
        "create_pinned_socket",
        lambda *args, **kwargs: _FakeSocket(),
    )

    result = cve_engine._inspect_tls_certificate("example.test", 18443)

    assert result["metadata_status"] == "available"
    assert result["verification_status"] == "verified"
    assert result["chain_verified"] is True
    assert result["hostname_verified"] is True


def test_pila_tls_metadata_fallback_is_not_reported_as_verified(monkeypatch):
    connected = []
    monkeypatch.setattr(
        pila_engine,
        "resolve_pinned_address",
        lambda *_args, **_kwargs: "203.0.113.7",
    )
    monkeypatch.setattr(
        pila_engine.ssl,
        "create_default_context",
        lambda: _FakeTlsContext(fail=True),
    )
    monkeypatch.setattr(
        pila_engine.ssl,
        "_create_unverified_context",
        lambda: _FakeTlsContext(),
    )
    monkeypatch.setattr(
        pila_engine,
        "create_pinned_socket",
        lambda host, port, **kwargs: connected.append(
            (host, port, kwargs["pinned_address"])
        ) or _FakeSocket(),
    )

    result = pila_engine._collect_tls_certificate("example.test", 18443)

    assert result["metadata_status"] in {"Available", "Partial"}
    assert result["verification_status"] == "unverified"
    assert result["chain_verified"] is False
    assert result["hostname_verified"] is False
    assert connected == [
        ("example.test", 18443, "203.0.113.7"),
        ("example.test", 18443, "203.0.113.7"),
    ]


def test_pila_verified_tls_handshake_retains_verified_state(monkeypatch):
    monkeypatch.setattr(
        pila_engine,
        "resolve_pinned_address",
        lambda *_args, **_kwargs: "203.0.113.7",
    )
    monkeypatch.setattr(
        pila_engine.ssl,
        "create_default_context",
        lambda: _FakeTlsContext(),
    )
    monkeypatch.setattr(
        pila_engine,
        "create_pinned_socket",
        lambda *args, **kwargs: _FakeSocket(),
    )

    result = pila_engine._collect_tls_certificate("example.test", 18443)

    assert result["metadata_status"] in {"Available", "Partial"}
    assert result["verification_status"] == "verified"
    assert result["chain_verified"] is True
    assert result["hostname_verified"] is True


def test_custom_https_port_keeps_per_probe_http_evidence(monkeypatch):
    requested = []
    raw_socket_calls = []
    tls_ports = []
    target = "https://example.test:18443/login?mode=fixture"

    def fake_request(_session, method, url, **_kwargs):
        requested.append((method, url))
        final_url = url
        status = 207
        if method == "GET" and url.startswith("https://"):
            final_url = "https://example.test:18443/final"
            status = 202
        return SimpleNamespace(
            status_code=status,
            url=final_url,
            headers={"Server": "FixtureServer/1.0"},
            text="fixture body",
            history=[],
        ), 1.25

    def fake_socket_banner(host, port, use_tls, path, **_kwargs):
        raw_socket_calls.append((host, port, use_tls, path))
        return "HTTP/1.1 202 Accepted\r\nServer: FixtureServer/1.0\r\n\r\n"

    def fake_tls_inspection(host, port, **_kwargs):
        tls_ports.append((host, port))
        return {
            "present": True,
            "metadata_collected": True,
            "metadata_status": "available",
            "verification_status": "unverified",
            "chain_verified": False,
            "hostname_verified": False,
        }

    monkeypatch.setattr(cve_engine, "_request_layer", fake_request)
    monkeypatch.setattr(cve_engine, "socket_banner", fake_socket_banner)
    monkeypatch.setattr(cve_engine, "_inspect_tls_certificate", fake_tls_inspection)
    monkeypatch.setattr(cve_engine, "collect_multi_source_evidence", lambda **_kwargs: {})
    monkeypatch.setattr(cve_engine, "match_technology_signatures", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(cve_engine, "generate_confidence_report", lambda **_kwargs: {})

    result = cve_engine.multi_layer_banner_grab(target)
    layers = {item["layer"]: item for item in result["layer_results"]}

    assert len(requested) == 4
    assert requested[0] == ("GET", "https://example.test:18443/login?mode=fixture")
    assert raw_socket_calls == [("example.test", 18443, True, "/login?mode=fixture")]
    assert tls_ports == [("example.test", 18443)]
    assert layers["HTTPS GET"]["requested_url"] == target
    assert layers["HTTPS GET"]["final_url"] == "https://example.test:18443/final"
    assert layers["HTTPS GET"]["status_code"] == 202
    assert layers["HTTP GET"]["status_code"] == 207
    assert layers["Raw Socket"]["status_code"] == 202
    assert layers["Raw Socket"]["tls_verification"] == "unverified"


def test_profile_preserves_non_success_http_status_as_reachable_local_evidence():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{server.server_port}/requested?fixture=1"
    try:
        profile = app.profile_universal_website(target)
        assert profile["reachability"] == "reachable"
        assert profile["http_status"] == 418
        assert profile["requested_url"] == target
        assert profile["final_url"] == target
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
