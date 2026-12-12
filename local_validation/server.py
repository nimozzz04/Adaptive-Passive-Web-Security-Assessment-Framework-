import json
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
HTTP_PORT = 18080
HTTPS_PORT = 18443
TCP_PORT = 18081
CLOSED_TCP_PORT = 18082
TEST_HEADER = "Local-Validation-Server/1.0"

ROOT = Path(__file__).resolve().parent
STATE_FILE = ROOT / "server-state.json"
PID_FILE = ROOT / "server.pid"


def _find_openssl():
    candidates = [
        Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
        Path(r"C:\Program Files\Git\mingw64\bin\openssl.exe"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    import shutil
    found = shutil.which("openssl")
    return found


def ensure_certificate():
    cert = ROOT / "local-validation-cert.pem"
    key = ROOT / "local-validation-key.pem"
    if cert.is_file() and key.is_file():
        return cert, key
    openssl = _find_openssl()
    if not openssl:
        raise RuntimeError("OpenSSL was not found; cannot create the local self-signed certificate.")
    config = ROOT / "openssl.cnf"
    config.write_text(
        "[req]\n"
        "distinguished_name=req_dn\n"
        "x509_extensions=v3_req\n"
        "prompt=no\n"
        "[req_dn]\n"
        "CN=127.0.0.1\n"
        "[v3_req]\n"
        "subjectAltName=IP:127.0.0.1\n"
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n",
        encoding="ascii",
    )
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "30",
            "-config",
            str(config),
        ],
        check=True,
        capture_output=True,
        timeout=20,
    )
    return cert, key


class ValidationHandler(BaseHTTPRequestHandler):
    server_version = TEST_HEADER
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def version_string(self):
        return TEST_HEADER

    def _send(self, status, body=b"", content_type="text/plain", extra_headers=None):
        body = body[:65536]
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Local-Validation", "loopback-only")
        if extra_headers:
            for name, value in extra_headers:
                self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("", "/"):
            self._send(200, b"Local validation root\n")
        elif path == "/ok":
            self._send(200, b"Local validation OK\n")
        elif path == "/redirect":
            self._send(302, b"Redirecting\n", extra_headers=[("Location", "/ok")])
        elif path == "/redirect-chain":
            self._send(302, b"Redirecting\n", extra_headers=[("Location", "/redirect")])
        elif path == "/forbidden":
            self._send(403, b"Forbidden for local validation\n")
        elif path == "/missing":
            self._send(404, b"Not found\n")
        elif path == "/headers":
            self._send(
                200,
                b"Known deterministic headers\n",
                extra_headers=[
                    ("X-Validation-Header", "present"),
                    ("Cache-Control", "no-store"),
                ],
            )
        elif path == "/cookies":
            self._send(
                200,
                b"Cookie response\n",
                extra_headers=[("Set-Cookie", "local_validation=deterministic; Path=/; HttpOnly")],
            )
        elif path == "/login":
            body = (
                "<html><head><title>Local Test Login</title></head><body>"
                "<h1>Local Validation Login</h1>"
                "<form method='post'><label>Username</label><input name='username'>"
                "<label>Password</label><input type='password' name='password'>"
                "<button type='submit'>Test only</button></form>"
                "<p>Credentials are never stored or transmitted externally.</p>"
                "</body></html>"
            ).encode("utf-8")
            self._send(200, body, "text/html")
        elif path == "/robots.txt":
            self._send(
                200,
                b"User-agent: *\nDisallow: /admin\n",
                "text/plain",
            )
        elif path == "/sitemap.xml":
            body = b'<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>http://127.0.0.1:18080/ok</loc></url></urlset>'
            self._send(200, body, "application/xml")
        elif path == "/security.txt":
            self._send(
                200,
                b"Contact: mailto:security@example.invalid\nExpires: 2099-12-31T23:59:59Z\n",
                "text/plain",
            )
        elif path == "/slow":
            time.sleep(1.5)
            self._send(200, b"Delayed bounded response\n")
        elif path == "/server-info":
            self._send(200, (TEST_HEADER + "\n").encode("ascii"))
        else:
            self._send(404, b"Not found\n")

    def do_POST(self):
        length = min(int(self.headers.get("Content-Length", "0") or "0"), 65536)
        if length:
            self.rfile.read(length)
        self._send(200, b"Local login submitted; credentials not stored\n", "text/plain")

    def do_HEAD(self):
        self.do_GET()

    def log_message(self, *_args):
        pass


def run_plain_tcp_listener(stop_event):
    with __import__("socket").socket(__import__("socket").AF_INET, __import__("socket").SOCK_STREAM) as sock:
        sock.setsockopt(__import__("socket").SOL_SOCKET, __import__("socket").SO_REUSEADDR, 1)
        sock.bind((HOST, TCP_PORT))
        sock.listen(16)
        sock.settimeout(0.25)
        while not stop_event.is_set():
            try:
                conn, _ = sock.accept()
            except TimeoutError:
                continue
            except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
                break
            with conn:
                conn.settimeout(1)
                try:
                    conn.sendall(b"LOCAL_VALIDATION_TCP/1.0\n")
                except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
                    continue


def main():
    cert, key = ensure_certificate()

    http_server = ThreadingHTTPServer((HOST, HTTP_PORT), ValidationHandler)
    https_server = ThreadingHTTPServer((HOST, HTTPS_PORT), ValidationHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    https_server.socket = context.wrap_socket(https_server.socket, server_side=True)

    stop_event = threading.Event()
    plain_thread = threading.Thread(target=run_plain_tcp_listener, args=(stop_event,), daemon=True)
    plain_thread.start()

    STATE_FILE.write_text(
        json.dumps(
            {
                "bind_address": HOST,
                "http_port": HTTP_PORT,
                "https_port": HTTPS_PORT,
                "tcp_listener_port": TCP_PORT,
                "closed_tcp_port": CLOSED_TCP_PORT,
                "certificate": str(cert),
                "pid": str(PID_FILE),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    PID_FILE.write_text(str(__import__("os").getpid()), encoding="ascii")

    http_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    https_thread = threading.Thread(target=https_server.serve_forever, daemon=True)
    http_thread.start()
    https_thread.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        http_server.shutdown()
        http_server.server_close()
        https_server.shutdown()
        https_server.server_close()
        plain_thread.join(timeout=2)
        PID_FILE.unlink(missing_ok=True)
        STATE_FILE.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
