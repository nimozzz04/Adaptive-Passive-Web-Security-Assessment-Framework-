# Final Test Results

**Project:** `C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final`
**Interpreter:** `.venv_c_validation\Scripts\python.exe`
**Validation date:** 2026-12-10

## Final result

| Measure | Result |
|---|---:|
| Full-suite command | 532 passed, 4 skipped, 0 failed, 0 setup errors |
| Process-guard command, run separately | 4 passed |
| Unique full-suite test cases passed across both commands | 536 |
| Warning | 1 existing scikit-learn feature-name warning |
| Blocked external-network attempts | 0 |

The four full-suite skips are the process-guard tests. Their autouse fixture detects an already-running validation server/listener and skips rather than stopping it. Running those four tests separately with no fixture server present produced 4 passes. Thus every distinct test case in the suite was executed successfully across the two commands.

## Commands and outputs

All commands ran with the configured C: validation interpreter, a unique temporary pytest base directory, and pytest's cache provider disabled.

### Complete project suite

```powershell
.\.venv_c_validation\Scripts\python.exe -m pytest -q --basetemp <unique-safe-temp-directory> -p no:cacheprovider
```

```text
532 passed, 4 skipped, 1 warning in 29.16s
```

The warning is the existing scikit-learn feature-name warning in `tests/test_thesis_runtime_integration.py::test_risk_predictor_compatibility_unchanged_for_cwe_count`.

### Process-guard regressions

Run with no validation server active:

```powershell
.\.venv_c_validation\Scripts\python.exe -m pytest -q tests\test_local_validation_process_guard.py --basetemp <unique-safe-temp-directory> -p no:cacheprovider
```

```text
4 passed in 26.71s
```

Classification: stale-PID and missing-listener cases exercise the PowerShell diagnostic command; the duplicate-process test checks the script's duplicate-detection conditions; the orphan-listener case creates a real loopback socket and confirms startup refuses the unowned listener. These four tests are not four end-to-end duplicate-process simulations.

### Focused redirect, pinning, TLS, per-probe, and PILA regressions

```powershell
.\.venv_c_validation\Scripts\python.exe -m pytest -q tests\test_scoped_http.py tests\test_release_closure_regressions.py test_fixes.py --basetemp <unique-safe-temp-directory> -p no:cacheprovider
```

```text
38 passed in 7.10s
```

These include real local redirect fixtures and mocked TLS/raw-socket boundaries. The peer-mismatch test uses a fake socket and does not connect to a public address.

### Nmap regression module

```powershell
.\.venv_c_validation\Scripts\python.exe -m pytest -q tests\test_nmap_recon.py --basetemp <unique-safe-temp-directory> -p no:cacheprovider
```

```text
76 passed in 6.73s
```

Nmap subprocess behavior in this regression module is mocked. The local validation module below includes an actual loopback-only Nmap run.

### Local validation integration module

```powershell
.\.venv_c_validation\Scripts\python.exe -m pytest -q tests\test_local_validation_environment.py --basetemp <unique-safe-temp-directory> -p no:cacheprovider
```

```text
20 passed in 11.60s
```

The module uses actual loopback HTTP, HTTPS, and TCP sockets and runs Nmap only against `127.0.0.1`. It does not scan public targets.

### Python syntax/compilation

An in-memory `compile(source, filename, "exec")` check passed for 17 modified Python files. It created no bytecode or cache files.

### UI evidence

The complete suite includes `tests/test_live_scan_ui_regression.py`: a Streamlit `AppTest` clicks the actual scan button with a controlled loopback HTTP fixture and verifies canonical results and report/stage behavior. CISA/NVD/PILA and other external intelligence are mocked. No manual browser operation is claimed, and no UI run used a public website.

## Local server lifecycle

A clean lifecycle cycle passed:

1. Verified existing listeners `18080`, `18081`, `18443` were all bound to `127.0.0.1` and owned by the exact `server.py` process.
2. Stopped the exact server and confirmed the PID file, expected listeners, and exact process were absent.
3. Restarted and reverified all expected loopback listeners and exact ownership.
4. Stopped again and confirmed no expected listener, exact server process, or PID file remained.

The captured lifecycle PIDs and diagnostics are in [LOCAL_VALIDATION_REPORT.md](./LOCAL_VALIDATION_REPORT.md).

## Network guard and non-final attempts

The test-only external-network guard in `conftest.py` remained enabled. The successful final suite recorded no blocked attempts. No external website, API, or third-party target was contacted during validation.

An earlier full-suite attempt exposed one outdated test double that patched PILA's former direct socket call; it was updated to mock the new pinned-connection helper. A separate intermediate attempt reported local-server setup errors after the process-guard fixture stopped the shared fixture server. The process-guard fixture now skips when that server is already active; the full suite was rerun successfully, and the process-guard tests were independently run while the server was stopped. Neither intermediate result is included in the final counts above.

## Evidence boundaries

- The captured full Nmap XML is in [LOCAL_VALIDATION_REPORT.md](./LOCAL_VALIDATION_REPORT.md). It recorded ports `18080`, `18081`, and `18443` open, and ports `1` and `18082` filtered/no-response; no closed port was observed.
- No score or index formula was changed or experimentally calibrated by these tests.
- Passing local fixtures do not establish universal website compatibility, complete vulnerability coverage, or behavior behind every CDN/WAF/firewall.
