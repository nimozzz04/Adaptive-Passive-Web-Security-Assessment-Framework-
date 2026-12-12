import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import scoped_http
from scoped_http import ScopeValidationError, scoped_request


class _Response:
    def __init__(self, status, location=None):
        self.status_code = status
        self.headers = {"Location": location} if location is not None else {}
        self.history = []


class _Session:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.requests = []
        self.adapters = {}
        self.trust_env = False

    def request(self, method, url, **kwargs):
        self.requests.append((method, url, kwargs))
        return next(self.responses)


def _start_server(handler_class):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_class)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _close_server(server, thread):
    server.shutdown()
    thread.join(timeout=2)
    server.server_close()


def test_same_origin_absolute_and_relative_redirects_are_followed():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            if self.path == "/relative":
                self.send_response(302)
                self.send_header("Location", "/absolute")
            elif self.path == "/absolute":
                self.send_response(307)
                self.send_header(
                    "Location",
                    f"http://127.0.0.1:{self.server.server_port}/final",
                )
            else:
                self.send_response(200)
            self.end_headers()
            if self.path == "/final":
                self.wfile.write(b"ok")

        def log_message(self, *_args):
            pass

    server, thread = _start_server(Handler)
    try:
        response = scoped_request(
            "GET",
            f"http://127.0.0.1:{server.server_port}/relative",
        )
        assert response.status_code == 200
        assert response.text == "ok"
        assert len(response.history) == 2
        assert seen == ["/relative", "/absolute", "/final"]
    finally:
        _close_server(server, thread)


def test_blocked_cross_origin_redirect_never_requests_destination():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/private")
            self.end_headers()

        def log_message(self, *_args):
            pass

    server, thread = _start_server(Handler)
    try:
        with pytest.raises(ScopeValidationError, match="changes scheme, hostname, or port"):
            scoped_request("GET", f"http://127.0.0.1:{server.server_port}/start")
        assert seen == ["/start"]
    finally:
        _close_server(server, thread)


@pytest.mark.parametrize(
    "location",
    [
        "https://127.0.0.1/secure",
        "http://127.0.0.2:8080/private",
        "http://192.168.1.10:8080/private",
        "http://169.254.10.1:8080/private",
    ],
)
def test_loopback_redirects_to_other_scheme_or_address_are_blocked(location):
    session = _Session([_Response(302, location)])
    with pytest.raises(ScopeValidationError):
        scoped_request("GET", "http://127.0.0.1:8080/start", session=session)
    assert len(session.requests) == 1


def test_redirect_from_non_loopback_origin_to_loopback_is_blocked():
    session = _Session([_Response(302, "http://127.0.0.1:8080/")])
    with pytest.raises(ScopeValidationError, match="changes scheme, hostname, or port"):
        scoped_request("GET", "http://example.invalid/start", session=session)
    assert len(session.requests) == 1


def test_initial_request_must_match_parent_authorized_scope():
    session = _Session([_Response(200)])
    with pytest.raises(ScopeValidationError, match="outside the authorized origin"):
        scoped_request(
            "GET",
            "http://candidate.example.test/resource",
            session=session,
            scope_url="http://authorized.example.test/",
        )
    assert session.requests == []


@pytest.mark.parametrize(
    ("hostname", "resolved_address"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("::1", "::1"),
    ],
)
def test_local_validation_accepts_ipv4_and_ipv6_loopback(monkeypatch, hostname, resolved_address):
    def fake_getaddrinfo(host, port, type):
        family = socket.AF_INET6 if ":" in resolved_address else socket.AF_INET
        sockaddr = (resolved_address, port, 0, 0) if family == socket.AF_INET6 else (resolved_address, port)
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]

    monkeypatch.setattr("scoped_http.socket.getaddrinfo", fake_getaddrinfo)
    session = _Session([_Response(200)])
    response = scoped_request(
        "GET",
        f"http://[{hostname}]:8080/" if ":" in hostname else f"http://{hostname}:8080/",
        session=session,
        local_validation=True,
    )
    assert response.status_code == 200
    assert len(session.requests) == 1


@pytest.mark.parametrize("address", ["203.0.113.8", "10.0.0.4", "169.254.1.2", "fc00::1"])
def test_local_validation_rejects_non_loopback_resolution_before_request(monkeypatch, address):
    def fake_getaddrinfo(host, port, type):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sockaddr = (address, port, 0, 0) if family == socket.AF_INET6 else (address, port)
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]

    monkeypatch.setattr("scoped_http.socket.getaddrinfo", fake_getaddrinfo)
    session = _Session([_Response(200)])
    with pytest.raises(ScopeValidationError, match="loopback-resolving"):
        scoped_request(
            "GET",
            "http://localhost:8080/",
            session=session,
            local_validation=True,
        )
    assert session.requests == []


def test_pinned_socket_rejects_a_peer_different_from_the_resolved_address(monkeypatch):
    observed = {}

    def fake_getaddrinfo(host, port, type):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.0.2.10", port),
            )
        ]

    class FakeSocket:
        closed = False

        def getpeername(self):
            return ("192.0.2.11", 443)

        def close(self):
            self.closed = True

    fake_socket = FakeSocket()
    monkeypatch.setattr(scoped_http.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(
        scoped_http.socket,
        "create_connection",
        lambda address, timeout: observed.update(
            address=address,
            timeout=timeout,
        ) or fake_socket,
    )

    with pytest.raises(ScopeValidationError, match="did not match"):
        scoped_http.create_pinned_socket("example.test", 443, timeout=2)

    assert observed == {"address": ("192.0.2.10", 443), "timeout": 2}
    assert fake_socket.closed is True


def test_pinned_socket_local_validation_rejects_non_loopback_before_connect(monkeypatch):
    def fake_getaddrinfo(host, port, type):
        return [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.0.2.10", port),
            )
        ]

    monkeypatch.setattr(scoped_http.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(
        scoped_http.socket,
        "create_connection",
        lambda *_args, **_kwargs: pytest.fail("connection must not be attempted"),
    )

    with pytest.raises(ScopeValidationError, match="loopback-resolving"):
        scoped_http.create_pinned_socket(
            "fixture.test",
            18080,
            local_validation=True,
        )


@pytest.mark.parametrize(
    ("location", "message"),
    [
        ("\r\n", "valid Location"),
        ("http://user:secret@127.0.0.1:8080/private", "Credentials"),
        ("http://127.0.0.1:bad-port/path", "malformed"),
    ],
)
def test_malformed_or_credential_bearing_redirect_is_not_requested(location, message):
    session = _Session([_Response(302, location)])
    with pytest.raises(ScopeValidationError, match=message):
        scoped_request("GET", "http://127.0.0.1:8080/start", session=session)
    assert len(session.requests) == 1


def test_redirect_loop_is_rejected_before_repeating_a_request():
    session = _Session([
        _Response(302, "/second"),
        _Response(302, "/start"),
    ])
    with pytest.raises(ScopeValidationError, match="loop"):
        scoped_request("GET", "http://127.0.0.1:8080/start", session=session)
    assert len(session.requests) == 2


def test_redirect_limit_is_enforced_before_requesting_the_next_hop():
    session = _Session([
        _Response(302, "/step?1"),
        _Response(302, "/step?2"),
        _Response(302, "/step?3"),
    ])
    with pytest.raises(ScopeValidationError, match="exceeded the limit of 2"):
        scoped_request(
            "GET",
            "http://127.0.0.1:8080/start",
            session=session,
            max_redirects=2,
        )
    assert len(session.requests) == 3


def test_scheme_downgrade_and_url_credentials_are_rejected_without_following():
    for location in (
        "http://127.0.0.1:8080/downgrade",
        "http://user:secret@127.0.0.1:8080/credentials",
    ):
        session = _Session([_Response(302, location)])
        with pytest.raises(ScopeValidationError):
            scoped_request("GET", "https://127.0.0.1:8443/start", session=session)
        assert len(session.requests) == 1


def test_dns_resolution_is_pinned_to_the_actual_local_connection(monkeypatch):
    seen_peers = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen_peers.append(self.client_address[0])
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server, thread = _start_server(Handler)
    original_getaddrinfo = socket.getaddrinfo

    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host == "localhost":
            return original_getaddrinfo("127.0.0.1", port, *args, **kwargs)
        return original_getaddrinfo(host, port, *args, **kwargs)

    monkeypatch.setattr("scoped_http.socket.getaddrinfo", fake_getaddrinfo)
    try:
        response = scoped_request("GET", f"http://localhost:{server.server_port}/")
        assert response.status_code == 200
        assert response.scoped_destination_ip == "127.0.0.1"
        assert seen_peers == ["127.0.0.1"]
    finally:
        _close_server(server, thread)


def test_host_case_variation_still_uses_the_pinned_adapter(monkeypatch):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"pinned")

        def log_message(self, *_args):
            pass

    server, thread = _start_server(Handler)
    original_create_connection = scoped_http.create_connection
    pinned_destinations = []

    def fake_resolve(_host, _port):
        return ["127.0.0.1"]

    def capture_pinned_connection(address, *args, **kwargs):
        pinned_destinations.append(address)
        return original_create_connection(address, *args, **kwargs)

    monkeypatch.setattr("scoped_http._resolve_addresses", fake_resolve)
    monkeypatch.setattr("scoped_http.create_connection", capture_pinned_connection)
    try:
        response = scoped_request(
            "GET",
            f"http://LOCALHOST:{server.server_port}/case",
        )
        assert response.status_code == 200
        assert response.text == "pinned"
        assert seen == ["/case"]
        assert pinned_destinations == [("127.0.0.1", server.server_port)]
    finally:
        _close_server(server, thread)
