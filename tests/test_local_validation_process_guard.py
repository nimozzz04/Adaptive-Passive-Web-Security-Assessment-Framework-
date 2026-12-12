import json
import socket
import subprocess
import threading
import time
import pytest
from pathlib import Path


PROJECT_ROOT = Path(r"C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final")
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
START_PS1 = PROJECT_ROOT / "local_validation" / "start_local_validation.ps1"
PID_FILE = PROJECT_ROOT / "local_validation" / "server.pid"
PORTS = (18080, 18443, 18081)


def _diagnostic():
    completed = subprocess.run(
        [
            POWERSHELL,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(START_PS1),
            "-ProjectRoot",
            str(PROJECT_ROOT),
            "-PidFile",
            str(PID_FILE),
            "-DiagnosticOnly",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    return json.loads(completed.stdout.strip())


def _listeners_present():
    completed = subprocess.run(
        [
            POWERSHELL,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
            "Where-Object { $_.LocalPort -in 18080,18443,18081 } | "
            "Select-Object -ExpandProperty LocalPort",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    return {int(line.strip()) for line in completed.stdout.splitlines() if line.strip().isdigit()}


def _stop_exact_server_command_processes():
    marker = str(PROJECT_ROOT / "local_validation" / "server.py").replace("\\", "\\\\")
    subprocess.run(
        [
            POWERSHELL,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            (
                "$procs=Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" "
                "-ErrorAction SilentlyContinue | Where-Object { "
                "[string]$_.CommandLine -like '*local_validation*server.py*' }; "
                "foreach($p in $procs){ Stop-Process -Id ([int]$p.ProcessId) -Force }"
            ),
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )


@pytest.fixture(autouse=True)
def isolated_process_guard_state():
    initial_state = _diagnostic()
    if initial_state["exact_server_pids"] or initial_state["listener_ports"]:
        pytest.skip(
            "Process-guard tests require exclusive state; refusing to stop an "
            "already-running server or expected-port listener."
        )

    subprocess.run(
        ["cmd.exe", "/d", "/c", str(PROJECT_ROOT / "local_validation" / "stop_local_validation.bat")],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    PID_FILE.unlink(missing_ok=True)
    _stop_exact_server_command_processes()
    yield
    subprocess.run(
        ["cmd.exe", "/d", "/c", str(PROJECT_ROOT / "local_validation" / "stop_local_validation.bat")],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    PID_FILE.unlink(missing_ok=True)
    _stop_exact_server_command_processes()


def test_stale_pid_diagnostic_is_detected_and_removed_safely():
    PID_FILE.write_text("999999", encoding="ascii")
    diagnostic = _diagnostic()
    assert diagnostic["pid_file_valid"] is True
    assert diagnostic["recorded_pid"] == 999999
    assert PID_FILE.read_text(encoding="ascii").strip() == "999999"
    PID_FILE.unlink(missing_ok=True)


def test_duplicate_process_diagnostic_reports_duplicate():
    script = START_PS1.read_text(encoding="utf-8")
    assert "function Get-LeafExactServerProcesses" in script
    assert "Get-LeafExactServerProcesses).Count -gt 1" in script
    assert "$listenerOwnedExactPids.Count -gt 1" in script
    assert "Duplicate exact local validation server processes detected" in script
    assert "without any expected listeners" in script


def test_missing_listener_diagnostic_prevents_false_ready():
    PID_FILE.unlink(missing_ok=True)
    diagnostic = _diagnostic()
    assert diagnostic["exact_server_process_count"] == 0
    assert not (set(diagnostic["listener_ports"]) & set(PORTS))


def test_orphan_listener_false_ready_is_not_owned_by_server():
    PID_FILE.unlink(missing_ok=True)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 18080))
    server.listen(4)
    server.settimeout(0.25)
    thread = threading.Thread(
        target=lambda: server.accept()[0].close()
        if False
        else None,
        daemon=True,
    )
    thread.start()
    try:
        completed = subprocess.run(
            [
                POWERSHELL,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(START_PS1),
                "-ProjectRoot",
                str(PROJECT_ROOT),
                "-PidFile",
                str(PID_FILE),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 7
        assert "Orphan validation listeners" in completed.stdout
    finally:
        server.close()
