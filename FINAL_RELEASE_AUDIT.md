# Final Release Audit

**Project:** `C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final`
**Interpreter:** `.venv_c_validation\Scripts\python.exe`
**Audit date:** 2026-12-10
**Verdict:** **READY WITH DOCUMENTED LIMITATIONS**

## Scope and evidence

This closure covers the bounded redirect, destination-pinning, TLS-evidence, explicit-port, canonical-evidence, Nmap, and local-server lifecycle corrections. Validation used local fixtures, mocks, loopback-only sockets, and the project's existing external-network pytest guard. No public target, external API, or third-party website was contacted.

The final full suite passed 532 tests with 4 process-guard tests skipped while the local fixture was running. The 4 process-guard tests were then run separately without a fixture server and all passed. Details and exact commands are in [FINAL_TEST_RESULTS.md](./FINAL_TEST_RESULTS.md).

## Verified corrections

### Redirect authorization and destination identity

- `scoped_http.py:177-224` resolves direct socket destinations, optionally enforces loopback resolution, connects to the selected address, and checks the actual peer.
- `scoped_http.py:227-247,252-407` disables automatic redirect following, validates each redirect before the next request, rejects loops and chains over the configured limit, pins the origin's resolved destination, and rejects configured proxy routing when pinning cannot be guaranteed.
- Normal redirects are restricted to the same scheme, normalized hostname, and effective port. This is the explicitly selected exact-origin policy; it does not authorize or follow cross-host, cross-port, or scheme-changing redirects.
- Direct raw HTTP/TLS probes also use the pinned socket helper: `cve_engine.py:3068-3119,3199-3281` and `pila_engine.py:143-277`.
- A TLS verification fallback reuses the originally resolved address and remains labeled `unverified`; it cannot turn failed certificate verification into a verified finding.

### Normal mode, Local Validation Mode, and authorization

- `app.py:105-124` validates URL syntax without external resolution; Local Validation accepts only loopback IP literals and rejects DNS names.
- `app.py:2506-2545,2572-2580` keeps Local Validation as a distinct explicit mode and preserves the authorization checkbox for direct target interactions.
- Normal mode is not restricted to loopback. It retains the existing authorization/scope flow and sends normal HTTP requests with TLS verification enabled.
- The local and normal request paths share the canonical scan pipeline; mode-specific behavior is passed to the existing profile and banner collectors (`app.py:1253-1322,1423-1432,2634-2658`).
- HTTP evidence retains per-probe requested URL, final URL, and status; raw-socket reachability is not substituted for an HTTP status (`cve_engine.py:2948-3008,4083-4338`; `app.py:1253-1322`).

### TLS, custom ports, and Nmap

- Verified TLS handshakes and unverified metadata collection are separate states in `cve_engine.py:3199-3281` and `pila_engine.py:143-277`. Raw banner TLS is labeled unverified.
- Raw probes use the URL's explicit port rather than silently reverting to 80/443 (`cve_engine.py:4280-4340`, `pila_engine.py:670-720`).
- Pathful Nmap targets are normalized to the host, and an uncovered explicit URL TCP port is scanned in a bounded additional phase (`modules/nmap_recon.py:45-70,330-365,1280-1320,1540-1735`). Existing profile selection and authorization remain intact.
- `_describe_command_coverage()` recognizes explicit port lists while preserving profile descriptions (`modules/nmap_recon.py:953-1010`).

### Local server lifecycle and real loopback evidence

- The local server binds HTTP `127.0.0.1:18080`, HTTPS `127.0.0.1:18443`, and TCP `127.0.0.1:18081` (`local_validation/server.py:179-196` and server startup below).
- The TCP listener catches expected client disconnects and continues accepting clients. The reset-client regression proves a subsequent client receives the banner (`tests/test_local_validation_environment.py:98-107`).
- Startup validates all three expected listeners, loopback binding, exact server-process ownership, duplicate/orphan conditions, and readiness before reporting success (`local_validation/start_local_validation.ps1:9-22,63-126,140-208`). Stop verifies the PID command line before terminating that exact process (`local_validation/stop_local_validation.ps1:1-35`).
- A real local Nmap XML capture reported `18080`, `18081`, and `18443` open; ports `1` and `18082` were filtered/no-response. It reported **no closed ports**. The full XML and its interpretation are in [LOCAL_VALIDATION_REPORT.md](./LOCAL_VALIDATION_REPORT.md).
- One clean stop/restart/final-cleanup cycle verified listener ownership and absence of the PID file, expected listeners, and exact server processes after cleanup.

### Dashboard, reports, and scoring

- The Streamlit AppTest clicks the actual scan button against a loopback HTTP fixture and checks canonical scan state, stage outcomes, and report integration (`tests/test_live_scan_ui_regression.py:28-133`). External intelligence providers are mocked. No manual browser operation is claimed.
- TLS labels distinguish verification from metadata collection; each HTTP probe's status and URLs remain separately represented.
- No scoring formula, weight, threshold, or core UI workflow was changed in this closure. The TLS terminology and evidence provenance were clarified. No claim is made that any scoring/index is empirically calibrated or academically validated.
- Existing modules and their intended workflow boundaries were preserved; this closure did not add unrelated modules to the scan pipeline.

## Confirmed limitations and unresolved scope

1. **Redirect compatibility:** exact-origin enforcement intentionally blocks otherwise common redirects that change scheme, hostname, or port. The destination must be separately scanned as a new authorized target.
2. **Proxy compatibility:** requests through configured proxies fail closed because target-address pinning through those proxies is not established.
3. **Local UI provider calls:** the live UI calls PILA outside Strict Passive mode (`app.py:3147`); PILA can call `cloudflare-dns.com` and `crt.sh` (`pila_engine.py:284-300,346-372`). Those providers were mocked or guarded during validation and were not contacted. Consequently, the current Local Validation UI should not be described as wholly offline-only.
4. **Loopback wording:** the validation checks use `ipaddress.is_loopback`, while one rejection message names only `127.0.0.1` and `::1` (`app.py:116-117`, `modules/nmap_recon.py:1325-1340`). Other loopback IP literals are accepted by validation, but the supplied fixture server binds only to `127.0.0.1`. The guide now distinguishes validation from the fixture's bind address.
5. **External infrastructure:** public websites, third-party APIs, CDNs, WAFs, and remote network conditions were not tested. No universal website compatibility or complete vulnerability coverage is claimed.
6. **Nmap semantics:** filtered/no-response is not evidence that a port is closed. The captured XML contains no `closed` state.

## Modified-file inventory

This inventory covers the release-closure edits and the bounded local-validation corrections carried into this closure. The project directory has no Git metadata, so the inventory is reconstructed from the edit history and pre-edit backups.

| File | Why it changed |
|---|---|
| `adaptive_discovery_engine.py` | Propagates the originally authorized target scope into scoped discovery requests. |
| `app.py` | Applies scoped profile requests; preserves per-probe evidence and explicit mode/authorization behavior; clarifies TLS reporting. |
| `cve_engine.py` | Uses scoped HTTP requests; pins raw-socket destinations; separates verified TLS from unverified metadata; preserves explicit ports and per-layer evidence. |
| `exposure_verification_engine.py` | Keeps discovery candidates within the authorized origin and uses scoped requests. |
| `pila_engine.py` | Pins raw TLS connections and retains separate verification/metadata states and explicit ports. |
| `scoped_http.py` **(new)** | Provides exact-origin redirects, DNS destination pinning, peer checks, and loopback enforcement. |
| `modules/nmap_recon.py` | Normalizes pathful URLs, covers explicit URL ports, and describes explicit port coverage accurately. |
| `local_validation/server.py` | Keeps the TCP listener alive after expected client disconnects. |
| `local_validation/start_local_validation.ps1` | Verifies exact process/listener ownership, loopback binding, complete readiness, and safe stale/orphan handling. |
| `LOCAL_VALIDATION_GUIDE.md` | Clarifies that URL validation accepts loopback IP literals while the supplied fixture binds only to `127.0.0.1`. |
| `LOCAL_VALIDATION_REPORT.md` | Adds final test, Nmap XML, lifecycle, evidence, and limitation records. |
| `test_fixes.py` | Updates the PILA offline regression to mock the pinned-connection boundary. |
| `test_fingerprint_confidence_integrity.py` | Adds regressions for evidence confidence/provenance behavior. |
| `tests/test_adaptive_discovery_engine.py` | Verifies authorized-scope propagation. |
| `tests/test_exposure_verification_engine.py` | Verifies scoped exposure requests. |
| `tests/test_final_audit_corrections.py` | Covers bounded final-audit corrections. |
| `tests/test_local_validation_environment.py` | Covers the real loopback endpoints, TCP reset recovery, and local Nmap path. |
| `tests/test_local_validation_process_guard.py` | Covers lifecycle diagnostics; refuses to disturb an already-running server during the full suite. |
| `tests/test_nmap_recon.py` | Covers target normalization, explicit URL ports, and Nmap coverage descriptions. |
| `tests/test_release_closure_regressions.py` **(new)** | Covers TLS states, pinned raw probes, explicit ports, and per-probe evidence. |
| `tests/test_scoped_http.py` **(new)** | Covers redirect scoping, loopback checks, pinning, and peer mismatch rejection. |
| `FINAL_RELEASE_AUDIT.md` **(new)** | Records the final evidence-based audit and release verdict. |
| `FINAL_TEST_RESULTS.md` **(new)** | Records commands, exact counts, warnings, and test classifications. |
| `IMPLEMENTATION_FREEZE.md` **(new)** | Records the freeze boundary and accepted limitations. |

Scoring/index implementation modules and core Streamlit layout were not modified in this closure.
