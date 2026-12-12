# Local Validation Guide

## Start

Double-click:

`local_validation\start_local_validation.bat`

The script verifies the project root and `.venv_c_validation\Scripts\python.exe`, starts the loopback-only server, waits for readiness, verifies its listeners, and prints the URLs.

## URLs

- HTTP: `http://127.0.0.1:18080`
- HTTPS: `https://127.0.0.1:18443`
- TCP listener: `127.0.0.1:18081`
- Closed-probe port: `127.0.0.1:18082`

The HTTPS certificate is intentionally self-signed and is accepted only for this loopback validation target. Certificate verification is not disabled globally.

## Stop

Double-click:

`local_validation\stop_local_validation.bat`

The stop script reads the owned PID, verifies that the process command line belongs to this project's `local_validation\server.py`, stops only that process, removes only `server.pid`, and verifies that the validation listeners are gone.

## Streamlit Local Validation Mode

1. Start the local validation server.
2. Run Streamlit with `.venv_c_validation\Scripts\python.exe`.
3. Select **Local validation**.
4. Confirm the authorization checkbox.
5. Enter `http://127.0.0.1:18080` or `https://127.0.0.1:18443`.
6. Optionally enable Nmap and use the normal authorized reconnaissance checkbox.

Local Validation Mode is explicit and loopback-only. Target validation accepts loopback IP literals (IPv4 loopback or `::1`) and rejects DNS names and all non-loopback addresses. The supplied validation server binds only to `127.0.0.1`, so use the HTTP/HTTPS URLs listed above; accepting another loopback literal does not mean this fixture listens on it.
