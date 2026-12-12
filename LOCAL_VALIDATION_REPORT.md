# Local Validation Report

> **Evidence status:** The historical sections below retain results from earlier local-validation runs. The final release-closure section at the end supersedes their test totals and gives the latest verified Nmap and lifecycle evidence.

## 1. Environment

- **Project root:** `C:\Ransomware_Analyzer_final\Ransomware_Analyzer_final`
- **Python interpreter:** `.venv_c_validation\Scripts\python.exe`
- **Binding address:** `127.0.0.1` only
- **HTTP port:** `18080`
- **HTTPS port:** `18443`
- **TCP listener:** `18081`
- **Closed-probe port:** `18082`
- **Validation date:** 2026-12-09

## 2. Endpoint Results

| Check | Status |
|---|---|
| `/ok` HTTP 200 | PASS |
| `/redirect` redirect to `/ok` | PASS |
| `/redirect-chain` two-hop redirect chain to `/ok` | PASS |
| `/forbidden` HTTP 403 | PASS |
| `/missing` HTTP 404 | PASS |
| `/headers` deterministic headers | PASS |
| `/cookies` deterministic Set-Cookie | PASS |
| `/login` test form, no credential storage | PASS |
| `/robots.txt` | PASS |
| `/sitemap.xml` | PASS |
| `/security.txt` | PASS |
| `/slow` bounded delay and request timeout | PASS |
| `/server-info` identifiable test header | PASS |
| HTTPS self-signed handshake | PASS |

All HTTP/HTTPS responses used actual loopback sockets. A 404 was not converted into a confirmed resource, and login, robots, and sitemap responses were not classified as vulnerabilities.

## 3. Nmap Results

The real local Nmap process completed for selected IP `127.0.0.1` with explicit ports `18080,18443,18081`.

- `18080`: open
- `18081`: open
- `18443`: open
- `18082`: no listener; direct socket probe rejected the connection
- XML completion: complete
- Selected-IP match: confirmed
- Process return code: 0

A separate manual Nmap check saw port `18082` as `filtered`, not confirmed closed. It was therefore not reported as a confirmed Nmap closed port. The direct TCP socket result distinguishes the absence of a listener.

## 4. Scanner and UI Consistency

| Check | Status |
|---|---|
| Local Validation Mode is explicit and disabled by default | PASS |
| Loopback IP literals accepted; DNS and non-loopback addresses rejected | PASS |
| DNS names and non-loopback addresses rejected | PASS |
| Real HTTP/TLS evidence collected | PASS |
| Real local Nmap evidence collected | PASS |
| Canonical result stores Nmap/HTTP evidence | PASS |
| Streamlit dashboard and Nmap section integration remain present | PASS |
| No external target contacted | PASS |

The canonical and UI paths reuse the existing live-scan pipeline and dashboard. The HTTPS exception disables verification only for the explicit loopback HTTPS target; normal public HTTPS remains verification-enabled.

## 5. Test Results

| Suite | Result | Status |
|---|---:|---|
| Local validation focused tests | 19 passed | PASS |
| Existing Nmap focused tests | 73 passed | PASS |
| Full project suite | 496 passed, 0 failed | PASS |
| Python compilation | passed | PASS |
| Network guard | active; no external attempt recorded | PASS |
| Start/stop scripts | restart and stop verified | PASS |
| Streamlit AppTest/UI coverage | included in existing full-suite UI regression tests | PASS |

The focused suite exercises real loopback sockets. Nmap timeout and incomplete XML cases remain covered by focused mocked regressions; they are not real timeout events in this environment.

## 6. Safety Verification

- Server binding: loopback only
- No `0.0.0.0`, LAN, or public bind
- No remote shutdown endpoint
- No external scan target
- PID stop verification uses exact server script identity
- No broad process termination command
- Existing pytest outbound-network guard remains enabled

## 7. Bounded Audit Corrections

### TCP listener robustness

The plain TCP listener now catches `ConnectionResetError`, `BrokenPipeError`, `TimeoutError`, and `OSError` around client `sendall()` operations. A reset/disconnect cannot terminate the accept loop. The listener remains bound only to `127.0.0.1:18081`.

Actual regression evidence:

- A client reset with `SO_LINGER` was followed by a successful subsequent connection.
- The subsequent banner was exactly `LOCAL_VALIDATION_TCP/1.0`.
- The existing local suite increased from 19 to 20 local tests, including the reset/disconnect regression.

### Duplicate/orphan server protection

Startup now:

- Waits for HTTP `18080`, HTTPS `18443`, and TCP `18081`.
- Requires every listener to be owned by the exact server process identified through the server PID.
- Requires every listener to remain bound to `127.0.0.1`.
- Removes stale numeric PID files only when the referenced process no longer exists or is not the exact server.
- Rejects duplicate listener-owning server processes.
- Rejects orphan listeners and refuses to terminate an unrelated process.
- Reuses an existing verified single server instance rather than starting a duplicate.

Process guard regressions cover stale PID state, duplicate listener-owner logic, missing listener state, and orphan/false-ready listener rejection.

### Nmap coverage reporting

`_describe_command_coverage()` now recognizes an explicit `-p` TCP port list and reports `TCP ports 18080,18443,18081`. Existing top-port, full-range, and UDP descriptions remain unchanged:

- `TCP top 1000 ports`
- `TCP ports 1-65535`
- `UDP ports 53,123`

### Final correction test results

| Suite | Result |
|---|---:|
| Process guard regressions | 4 passed |
| Existing local validation tests | 20 passed |
| Nmap regressions | 75 passed |
| Full project suite | 503 passed, 0 failed |
| Start/stop/restart | PASS |

## 8. Known Limitations

- Local Validation Mode validates loopback syntax but does not replace authorization for public targets.
- The self-signed certificate proves a local TLS handshake only; it does not establish a trusted public certificate chain.
- Nmap timing, Windows loopback behavior, host firewalls, and local port filtering may affect individual observations.
- The local server proves the existing local pipeline; it does not prove universal public-site compatibility.
- It does not prove origin-server detection behind CDNs or WAFs.
- It does not establish detection of every vulnerability.

## 9. Final Release-Closure Evidence — 2026-12-10

This addendum records the final release-closure validation. It supersedes the older suite counts above.

### Complete-suite result and test classification

| Validation | Result |
|---|---:|
| Complete project suite with the loopback fixture running | 532 passed, 4 skipped, 0 failed, 0 setup errors |
| Process-guard tests run separately with no fixture server present | 4 passed |
| Distinct complete-suite cases passed across those two commands | 536 |
| Nmap regression module | 76 passed |
| Local validation integration module | 20 passed |
| Redirect, pinned-socket, TLS, per-probe, and PILA focused regressions | 38 passed |
| In-memory Python compilation check | 17 files compiled |
| Warnings | 1 existing scikit-learn feature-name warning |

The four process-guard tests intentionally skip when an exact validation server or a listener on an expected port is already present; the fixture refuses to stop a pre-existing server. They were run separately with the server stopped and all four passed. Their coverage is mixed: the stale-PID and missing-listener cases invoke the PowerShell diagnostic path; the duplicate-process test checks the duplicate-detection logic in the script; the orphan-listener test binds a real loopback socket and verifies startup refusal.

The local validation module uses real loopback HTTP/HTTPS/TCP sockets and one actual local Nmap run. The Nmap regression module mocks Nmap subprocesses for deterministic profile and parsing tests. The UI regression is a Streamlit `AppTest` that clicks the actual scan button against a loopback fixture; external intelligence providers are mocked. No manual browser operation or public website scan was performed.

The pytest external-network guard in `conftest.py` remained enabled. The final test runs recorded no blocked external-network attempts. The command for the final full-suite run was:

```powershell
.\.venv_c_validation\Scripts\python.exe -m pytest -q --basetemp <unique-safe-temp-directory> -p no:cacheprovider
```

### Captured Nmap XML and port interpretation

The following complete XML was captured from Nmap 7.80 against `127.0.0.1` only. It scanned TCP ports `1,18080,18443,18081,18082` using a connect scan (`-sT`) and `-T4`; elapsed time was 5.36 seconds and the host was up.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///C:/Program Files (x86)/Nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.80 scan initiated Thu Dec 10 01:26:43 2026 as: &quot;C:\\Program Files (x86)\\Nmap\\nmap.exe&quot; -sT -T4 -p 1,18080,18443,18081,18082 -&#45;reason -oX C:\\Users\\nazmu\\.copilot\\session-state\\de018b30-50f2-4e8d-ab0b-9b3f32b52f28\\files\\final-release-local-nmap.xml 127.0.0.1 -->
<nmaprun scanner="nmap" args="&quot;C:\\Program Files (x86)\\Nmap\\nmap.exe&quot; -sT -T4 -p 1,18080,18443,18081,18082 -&#45;reason -oX C:\\Users\\nazmu\\.copilot\\session-state\\de018b30-50f2-4e8d-ab0b-9b3f32b52f28\\files\\final-release-local-nmap.xml 127.0.0.1" start="1796844403" startstr="Thu Dec 10 01:26:43 2026" version="7.80" xmloutputversion="1.04">
<scaninfo type="connect" protocol="tcp" numservices="5" services="1,18080-18082,18443"/>
<verbose level="0"/>
<debugging level="0"/>
<host starttime="1796844404" endtime="1796844405"><status state="up" reason="localhost-response" reason_ttl="0"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames>
<hostname name="gen-webserver.internal" type="PTR"/>
</hostnames>
<ports><port protocol="tcp" portid="1"><state state="filtered" reason="no-response" reason_ttl="0"/><service name="tcpmux" method="table" conf="3"/></port>
<port protocol="tcp" portid="18080"><state state="open" reason="syn-ack" reason_ttl="0"/><service name="unknown" method="table" conf="3"/></port>
<port protocol="tcp" portid="18081"><state state="open" reason="syn-ack" reason_ttl="0"/></port>
<port protocol="tcp" portid="18082"><state state="filtered" reason="no-response" reason_ttl="0"/></port>
<port protocol="tcp" portid="18443"><state state="open" reason="syn-ack" reason_ttl="0"/></port>
</ports>
<times srtt="2640" rttvar="3468" to="100000"/>
</host>
<runstats><finished time="1796844405" timestr="Thu Dec 10 01:26:45 2026" elapsed="5.36" summary="Nmap done at Thu Dec 10 01:26:45 2026; 1 IP address (1 host up) scanned in 5.36 seconds" exit="success"/><hosts up="1" down="0" total="1"/>
</runstats>
</nmaprun>
```

Observed XML states: `18080`, `18081`, and `18443` were `open` with reason `syn-ack`; ports `1` and `18082` were `filtered` with reason `no-response`. **No port was reported `closed` in this XML.** The direct Windows socket probe of `18082` returned `10035` (would-block), which does not establish a confirmed closed state. The separate integration test runs Nmap with only the three configured validation ports and confirms all three open.

### Start/stop/restart and ownership

A clean cycle verified that each expected listener was owned by an exact `local_validation\server.py` process and bound to `127.0.0.1`:

- Before stop: PID `15404`; exact server process IDs `15116,15404`; listener owner `15404`; ports `18080,18081,18443`.
- After stop: no PID file, expected listener, or exact server process.
- After restart: PID `23844`; exact server process IDs `30532,23844`; listener owner `23844`; ports `18080,18081,18443`.
- Final cleanup: no PID file, expected listener, or exact server process.

The tested scripts did not terminate any unrelated process. This is a bounded local-process check, not a guarantee about every Windows service manager or host configuration.

### Destination pinning, canonical evidence, and limitations

Normal HTTP redirects are followed manually and only within the originally selected exact origin (scheme, normalized hostname, and effective port). The request resolves and pins a destination address, verifies the connected peer, rejects proxy routing when pinning cannot be guaranteed, and validates every redirect before another request. Local Validation additionally requires all resolved addresses to be loopback. Direct raw-socket HTTP/TLS probes now use the same validated-address and peer-check helper; verified and unverified TLS metadata remain explicitly distinguished.

Focused regressions preserve each HTTP layer's requested URL, final URL, and status; verify explicit URL ports; and ensure TLS metadata obtained through an unverified fallback is not labeled verified. Nmap pathful URLs are normalized to their host and explicit port without changing profile intensity or target authorization.

Limitations remain:

- Exact-origin redirect policy blocks otherwise common cross-host, scheme-changing, or port-changing redirects, even where an operator might separately authorize the destination.
- The Streamlit AppTest mocks external intelligence providers. The live `PILA` integration includes DNS-over-HTTPS and Certificate Transparency calls to `cloudflare-dns.com` and `crt.sh`; those providers were not contacted during validation. Consequently, this report does not claim that every Local Validation UI dependency is offline-only.
- Public infrastructure, CDNs, WAFs, filtered networks, and remote service behavior were not tested. No universal website compatibility or complete vulnerability coverage is claimed.
