import ipaddress
import json
import socket
import ssl
import urllib.request
import subprocess
import time
import struct
from pathlib import Path

import pytest
import requests
import urllib3

import app
from modules import nmap_recon


HTTP_URL = "http://127.0.0.1:18080"
HTTPS_URL = "https://127.0.0.1:18443"
TCP_PORT = 18081
CLOSED_TCP_PORT = 18082


def _running_state():
    state_path = Path("local_validation/server-state.json")
    if state_path.is_file():
        return json.loads(state_path.read_text(encoding="utf-8"))
    return {}


@pytest.fixture(scope="module")
def validation_server():
    try:
        with socket.create_connection(("127.0.0.1", 18080), timeout=1):
            pass
    except OSError:
        pytest.fail("Local validation server is not running. Run local_validation/start_local_validation.bat.")
    yield


@pytest.mark.parametrize(
    ("endpoint", "status"),
    [
        ("", 200),
        ("/ok", 200),
        ("/redirect", 200),
        ("/redirect-chain", 200),
        ("/forbidden", 403),
        ("/missing", 404),
        ("/headers", 200),
        ("/cookies", 200),
        ("/login", 200),
        ("/robots.txt", 200),
        ("/sitemap.xml", 200),
        ("/security.txt", 200),
        ("/server-info", 200),
    ],
)
def test_real_http_endpoints(validation_server, endpoint, status):
    response = requests.get(
        HTTP_URL + endpoint,
        timeout=3,
        allow_redirects=True,
    )
    assert response.status_code == status
    assert response.headers["Server"] == "Local-Validation-Server/1.0"


def test_redirect_final_url_and_cookie_header(validation_server):
    redirect = requests.get(HTTP_URL + "/redirect", timeout=3)
    assert redirect.history[0].status_code == 302
    assert redirect.url == HTTP_URL + "/ok"

    chain = requests.get(HTTP_URL + "/redirect-chain", timeout=3)
    assert len(chain.history) == 2
    assert chain.history[0].headers["Location"] == "/redirect"
    assert chain.url == HTTP_URL + "/ok"

    cookies = requests.get(HTTP_URL + "/cookies", timeout=3)
    assert "local_validation=deterministic" in cookies.headers["Set-Cookie"]


def test_real_slow_timeout_and_tcp_socket(validation_server):
    with pytest.raises(requests.Timeout):
        requests.get(HTTP_URL + "/slow", timeout=0.25)

    with socket.create_connection(("127.0.0.1", TCP_PORT), timeout=1) as connection:
        connection.settimeout(1)
        banner = connection.recv(128)
        assert b"LOCAL_VALIDATION_TCP" in banner

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(0.5)
        assert connection.connect_ex(("127.0.0.1", CLOSED_TCP_PORT)) != 0


def test_tcp_reset_does_not_stop_listener(validation_server):
    reset_client = socket.create_connection(("127.0.0.1", TCP_PORT), timeout=1)
    reset_client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    reset_client.close()

    with socket.create_connection(("127.0.0.1", TCP_PORT), timeout=2) as subsequent:
        subsequent.settimeout(2)
        banner = subsequent.recv(128)
        assert banner == b"LOCAL_VALIDATION_TCP/1.0\n"


def test_self_signed_https_reports_tls_without_global_verification_disable(validation_server):
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    response = requests.get(HTTPS_URL + "/ok", timeout=3, verify=False)
    assert response.status_code == 200
    assert response.headers["Server"] == "Local-Validation-Server/1.0"


def test_loopback_only_binding_state_and_app_validation(validation_server):
    state = _running_state()
    assert state["bind_address"] == "127.0.0.1"

    valid = app._validate_scan_target("http://127.0.0.1:18080", local_validation=True)
    assert valid["status"] == "completed"

    for target in (
        "http://localhost:18080",
        "http://192.0.2.10:18080",
        "http://example.com:18080",
    ):
        rejected = app._validate_scan_target(target, local_validation=True)
        assert rejected["status"] == "failed"


def test_real_local_nmap_pipeline_and_identity(validation_server):
    config = dict(nmap_recon.DEFAULT_CONFIG)
    config.update({
        "enable_nmap": True,
        "local_validation_mode": True,
        "nmap_profile": "standard",
        "nmap_timing": "T4",
        "nmap_timeout": 30,
        "nmap_host_timeout": 30,
        "nmap_retry_count": 0,
        "nmap_version_detection": False,
        "local_validation_ports": [18080, 18443, 18081],
    })
    result = nmap_recon.run_nmap_recon(
        "http://127.0.0.1:18080",
        enabled=True,
        confirm_authorized=True,
        config=config,
    )

    assert result["selected_ip_address"] == "127.0.0.1"
    assert result["target_matches_selected_ip"] is True
    assert result["xml_complete"] is True
    assert result["process_return_code"] == 0
    assert "-p" in result["command_args"]
    assert "18080,18443,18081" in result["command_args"]
    open_ports = {item["port"] for item in result["ports"] if item["state"] == "open"}
    assert {18080, 18443, 18081}.issubset(open_ports)


def test_local_nmap_rejects_non_loopback_and_dns_names():
    for target in ("http://192.0.2.10:18080", "http://localhost:18080", "http://example.com"):
        result = nmap_recon.run_nmap_recon(
            target,
            enabled=True,
            confirm_authorized=True,
            config={
                **nmap_recon.DEFAULT_CONFIG,
                "local_validation_mode": True,
                "nmap_profile": "standard",
            },
        )
        assert result["status"] == "BLOCKED_BY_SCOPE"
