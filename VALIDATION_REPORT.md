# Nmap Evidence Confidence Validation Report

## Update Summary
The Nmap evidence confidence assignment was updated so that confidence is derived from the evidence actually present in each parsed port entry.

## Scope
Only the Nmap evidence parser layer was modified.
The following areas were not changed:
- CTCI
- PTSI
- ETRE
- PILA
- CVE
- CWE
- Technology Attribution
- Adaptive Confidence Engine

## New Confidence Rules
The parser now assigns confidence as follows:
- High: product + version + service detected
- Medium: product + service detected, version missing
- Low: only service detected
- Very Low: only open port detected

Confidence is never fabricated; it is based strictly on the fields present in the parsed Nmap service evidence.

## Backward Compatibility
Existing parser output fields remain intact.
Optional fields added by the earlier parser enhancement remain available.

## Validation Results
### Syntax Validation
- Command: python -m py_compile modules/nmap_recon.py tests/test_nmap_recon.py
- Result: Passed

### Regression Tests
- Command: pytest tests/test_nmap_recon.py test_fixes.py test_regression.py -k "not backup_snapshot_2026_07_03"
- Result: 32 passed, 0 failed

## Notes
The parser now returns evidence-based confidence values for the Nmap evidence table while preserving the existing structure and behavior of the scan pipeline.

See `ENHANCEMENT_SUMMARY.md` for detailed feature documentation.

---

## 🎓 Research Contribution

The system now provides:
1. **Deterministic Threat Assessment** - CTCI (0-100)
2. **Attack Surface Quantification** - ASS (0-100)
3. **Explainable Attribution** - Technology identification with reasoning
4. **Multi-Layer Evidence Analysis** - Timeline of detection steps
5. **Conflict Detection** - Identifies architectural inconsistencies
6. **False Positive Prevention** - Evidence threshold enforcement
7. **Risk-Based Prioritization** - Patch priority classification
8. **Professional Dashboard** - Key metrics at a glance
9. **Methodology Documentation** - Complete explainability for thesis

---

## ✅ FINAL STATUS

```
╔══════════════════════════════════════════════════════╗
║  PROJECT STATUS: COMPLETE & VALIDATED               ║
║  ALL 9 FEATURES IMPLEMENTED                         ║
║  ZERO BREAKING CHANGES                              ║
║  100% BACKWARD COMPATIBLE                           ║
║  READY FOR PRODUCTION DEPLOYMENT                    ║
╚══════════════════════════════════════════════════════╝
```

---

**Validated By:** Automated Test Suite
**Date:** 2026-06-29
**Result:** ✅ ALL CHECKS PASSED

## Current revision validation update (2026-12-08)

The validation above is from an earlier source snapshot. It does not apply to the repository-wide corrections listed in the current working tree.

- Command: `py -m compileall -q app.py xcti_engine.py attack_surface_evidence_correlator.py explainable_attack_surface_assessment_engine.py pila_engine.py thesis_orchestrator.py tests/test_attack_surface_evidence_correlator.py tests/test_explainable_attack_surface_assessment_engine.py tests/test_nvd_ctci_integrity.py tests/test_final_integration_closure.py tests/test_repository_scan_integrity_additions.py`
  - Result: exit code 0; all listed files compiled; 0 syntax errors.
- Command: `py -m pytest tests/test_fingerprint_confidence_integrity.py tests/test_nvd_ctci_integrity.py tests/test_attack_surface_evidence_correlator.py tests/test_explainable_attack_surface_assessment_engine.py tests/test_final_integration_closure.py tests/test_repository_scan_integrity_additions.py -q`
  - Result: test runner did not start; the configured Python 3.13 environment reports `No module named pytest`. Tests collected: 0; pass/fail/error counts: unavailable.
- Command: `py -m pytest -q`
  - Result: test runner did not start for the same missing pytest module. Tests collected: 0; pass/fail/error counts: unavailable.
- Command: `py -c "import xcti_engine, attack_surface_evidence_correlator, explainable_attack_surface_assessment_engine, pila_engine, thesis_orchestrator, app"`
  - Result: core modules imported up to `app.py`; app import stopped with `ModuleNotFoundError: No module named 'pandas'`.
- Network activity: no external website scan or target-side request was made during validation.

Dependencies were not installed or upgraded because doing so would change the supplied project environment. The current source revision is therefore not test-suite-validated, despite the earlier snapshot's recorded pass.

## Final runtime validation addendum (2026-12-08)

The earlier blocked-run record above is historical and is superseded by this addendum. The repository was tested in isolated `.venv_runtime_audit` using Python 3.13.3. Only the existing `requirements.txt` was installed; its 10 direct dependencies are unpinned, and no other dependency manifest was found. No global packages were changed.

Declared direct packages and versions resolved in the isolated environment: `beautifulsoup4` 4.15.0, `Flask` 3.1.3, `numpy` 2.5.5, `pandas` 3.1.2, `pytest` 9.2.0, `requests` 2.34.2, `scikit-learn` 1.9.1, `streamlit` 1.68.0, `urllib3` 2.8.0, and `watchdog` 7.1.1. The manifest declares no version constraints, and it combines app and test dependencies rather than splitting a dev manifest.

- `python -m compileall -q .`: completed with exit code 0. The existing inaccessible `.pytest_cache` emitted a directory-listing notice; Python source compiled without syntax errors.
- Application/engine imports: 16 modules imported successfully, including `app.py` and all primary analysis modules.
- Focused regression tests: 104 passed; subsequent controlled fixture/UI check: 2 passed.
- Full suite: `.venv_runtime_audit\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=.pytest_runtime_tmp` — **387 passed, 1 warning** in 15.48 seconds.
- Network safety: `conftest.py` outbound guard was active for the full suite; it reported no non-local attempts. A local HTTP fixture used loopback only.
- Streamlit `AppTest` (30-second harness timeout): 0 exceptions; 2 tabs, 2 radios, 3 buttons.
- Actual server: `streamlit run app.py --server.headless true --server.address 127.0.0.1 --server.port 8765`; `http://127.0.0.1:8765/_stcore/health` returned `ok`. The process was stopped after the check.
- Authorized non-intrusive local fixture: profiling, path discovery, verification, correlation, assessment, and finalized canonical result succeeded.

The single test warning is `UserWarning: X does not have valid feature names` from the existing Random Forest compatibility test. No third-party target was contacted. These checks do not prove universal technology detection or score calibration.

## Final canonical-result and UI regression audit (2026-12-09)

This addendum supersedes prior validation totals and records the final audit changes. No CTCI, PTSI, PILA, ASEC, EASAE, or other scoring formula or weight was changed.

### Root cause -> correction -> regression

| Root cause | Correction | Regression |
|---|---|---|
| Canonical result finalization was nested after research reporting; a reporting exception could bypass it and be silently swallowed. | Reporting failures are retained as structured errors. The reporting `finally` path preserves collected evidence, resolves unclosed stages to `unavailable`, runs the thesis bridge if it has not run, and finalizes the immutable result. | `tests/test_live_scan_ui_regression.py::test_streamlit_scan_button_finalizes_partial_and_failed_scan_runs` injects a dashboard exception using the actual Streamlit button workflow and asserts finalization/evidence retention. |
| A truthy thesis failure dictionary was marked completed. | Thesis status is derived from the bridge payload and its stage-status map; failure details remain in the canonical result. | The same UI regression injects a thesis bridge exception and checks `thesis_pipeline == "failed"` and its original error message. |
| Several required stages were omitted or used noncanonical values, and URL validation was marked complete without parsing the URL. | Added explicit stage states and syntax-only HTTP(S) URL validation before target requests. Strict Passive keeps target stages unavailable and Nmap skipped. | UI regression checks stage states and the existing Strict Passive/authorization tests remain in the suite. |
| AppTest had not clicked the live scan button, and the module fixture finalized results manually. | Added an AppTest regression that clicks the real button twice, confirms authorization, uses loopback HTTP only, mocks external intelligence, disables Nmap, and checks prior-scan thesis isolation. | `tests/test_live_scan_ui_regression.py`; module-level behavior remains separately covered by `tests/test_authorized_local_scan_fixture.py`. |

### Validation commands and results

Runtime: Python 3.13.3, using the existing `.venv_runtime_audit` environment. Exit codes were 0 for each command below.

- Compileall (PowerShell from the project root): `$files = @(Get-ChildItem -LiteralPath . -File -Filter '*.py' | ForEach-Object { $_.FullName }); $files += @(Get-ChildItem -LiteralPath '.\tests','.\modules' -Recurse -File -Filter '*.py' -ErrorAction Stop | ForEach-Object { $_.FullName }); & '.\.venv_runtime_audit\Scripts\python.exe' -m compileall -q $files` — **exit 0, 0 compile errors, 0 warnings**.
- Focused UI regressions: `.venv_runtime_audit\Scripts\python.exe -m pytest tests\test_live_scan_ui_regression.py -q -p no:cacheprovider --basetemp=.pytest_ui_result_tmp` — **2 collected, 2 passed, 0 failed, 0 skipped** (13.28 s).
- Relevant existing tests: `.venv_runtime_audit\Scripts\python.exe -m pytest tests\test_app_scan_result_isolation.py tests\test_authorized_local_scan_fixture.py tests\test_repository_scan_integrity_additions.py tests\test_thesis_runtime_integration.py -q -p no:cacheprovider --basetemp=.pytest_relevant_result_tmp` — **27 collected, 27 passed, 0 failed, 0 skipped** (5.39 s; one existing scikit-learn warning).
- Full offline regression: `.venv_runtime_audit\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=.pytest_final_result_tmp` — **391 collected, 391 passed, 0 failed, 0 skipped** (15.79 s; one existing scikit-learn warning).
- AppTest smoke: `AppTest.from_file("app.py", default_timeout=45).run()` — **0 exceptions; 2 tabs, 2 radios, 3 buttons**. One non-failing bare-mode `ScriptRunContext` warning was emitted.
- Outbound guard probe: directly passed `https://example.invalid` to `conftest._guard_url`; **exit 0**, `ExternalNetworkBlocked` was raised before a request. The guard also remained active for the full pytest suite, which reported no external-network attempts.

### Validation categories and limits

- **Module-level local fixture validation:** `tests/test_authorized_local_scan_fixture.py` manually calls collection/analysis modules and finalizes a result. It is not a Streamlit UI scan.
- **Actual Streamlit UI scan validation:** the new AppTest regressions click the actual scan button and exercise the script callback path against a local loopback HTTP fixture with authorization checked; invalid URL validation is also verified to finalize without requests.
- **Full offline regression:** 391 pytest tests passed with the outbound-network guard active; NVD, CISA, CT/PILA and other nonlocal intelligence sources were mocked in the UI test, and Nmap was disabled.
- **External live-target testing:** not run. No third-party target was contacted. The offline result does not establish universal technology detection or empirical score calibration.

Final verdict for this audit: **READY WITH LIMITATIONS**. This is not an approval of implementation freeze; external live-target behavior and empirical calibration remain unvalidated.

## NVD / CISA KEV intelligence validation (2026-12-09)

This addendum covers the live intelligence sources and CVE attribution path. It supersedes earlier NVD/KEV test totals where they differ. No scoring formula, weight, threshold, or target-collection boundary was changed.

### Code findings and bounded corrections

- NVD was already using the official CVE API 2.0 endpoint and represented timeout, rate limit, HTTP, malformed, empty, and partial outcomes. It previously requested one page only and discarded several record fields needed to review record identity and source provenance.
- NVD retrieval now follows `startIndex` / `resultsPerPage` through all pages, preserves partial records on later-page failures, checks page metadata and duplicate IDs, sends `NVD_API_KEY` only in the documented header, and paces sequential pages below the published unauthenticated/keyed request limits. There is no bundled NVD fallback or response cache. `retrieval_mode=live` and a UTC retrieval timestamp make the source mode explicit.
- Each NVD record retains its own identifier, English description, published/modified timestamps, source-reported CVSS score/version/source/vector, CWE identifiers, reference URLs, raw source record, original nested configuration tree, and extracted CPE criteria/version bounds. CWE is not used as a score. The local evaluator produces an explicit per-record applicability state; source extraction alone never establishes target applicability.
- The CISA path now uses the official CISA JSON catalog, validates required catalog metadata, CVE IDs, catalog count and duplicates, retains catalog version/release/retrieval timestamps, and distinguishes fresh (≤30 days by project policy), stale, malformed, and unavailable data. KEV matching is exact CVE-ID correlation against the catalog. A stale or unavailable catalog cannot produce a reliable negative. No KEV membership is inferred from CVSS.
- NVD rows in the canonical scan result receive separate KEV membership states, without changing their applicability state or feeding KEV into existing CTCI inputs. UI and report projections reuse those same rows.
- No response cache exists; therefore this implementation does not return cached or offline NVD/KEV content. “Latest” means the records returned by an official endpoint during that request, timestamped in UTC; page retrieval is not an atomic database snapshot and does not synchronize the full NVD database.

### CPE, attribution and compatibility boundary

- The evaluator parses the preserved recursive NVD configuration tree and applies AND/OR/negate logic with unknown-preserving truth states. Dotted-numeric versions are compared safely, including all four inclusive/exclusive bounds. Prerelease/vendor-specific formats remain `unsupported_version_comparison`; missing trees, missing target evidence, conflicts, and hidden origins remain distinct from a negative match.
- The scanner has no independent target CPE generator or inventory source. It does not derive CPE product names from technology labels. A user-supplied CPE is retained as a single-source candidate, not independently verified evidence. `CONFIRMED_APPLICABLE` requires independent provenance for product, version, and target CPE; a positive vulnerable branch (not only a non-vulnerable environment match); and complete NVD retrieval. The current ordinary fingerprint pipeline cannot satisfy this architecture gate, so its CVEs remain unknown/potential/insufficient rather than confirmed.
- Exposed Apache, Nginx and IIS banners/versions can be recognized by the existing signatures when present. Cloudflare and other edge evidence is kept separate from origin attribution. Hidden origins, missing versions, conflicting signals, generic/static/custom applications, and framework-only hints remain unknown or insufficient for product/version CVE attribution.
- The deterministic fixtures cover exposed Apache/Nginx/IIS, Caddy, edge/CDN-only and reverse-proxy signals, hidden banners, conflict, incomplete responses, and missing versions. WordPress, Drupal, Joomla, Django, Laravel, Express/Node, Next.js and React deployments were not empirically validated as deployments; browser/content hints do not prove an affected backend product/version. Local fixtures are not universal real-world compatibility evidence.

### Validation evidence

- Focused offline CPE/NVD/CISA tests after implementation: **101 passed** (including the existing opt-in guard).
- Historical Nmap reliability-stage snapshot (superseded by the final Nmap audit below): **61 focused Nmap/canonical/UI tests** and **449 full-suite tests** passed, with one existing scikit-learn warning (`RandomForestClassifier` feature-name warning). The then-used command was `.venv_runtime_audit\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=.pytest_nmap_full_tmp`.
- NVD and CISA HTTPS calls explicitly retain certificate verification. TLS errors have a distinct sanitized status; no verification bypass or insecure retry is used.
- Final opt-in live validation on 2026-12-09 10:11 UTC: CISA returned HTTP 200, fresh catalog version `2026.12.08` with 1,815 entries. NVD returned HTTP 200 and a complete exact-ID result for the most recently added catalog CVE, `CVE-2026-145693`, with CVSS 3.1 score 9.3 and 39 extracted CPE criteria. Exact KEV membership was true. The live source validation status was **passed**.
- The same live record's CPE evaluator result was **UNKNOWN** because this target-free check intentionally supplied no target CPE/product/version evidence. No target interaction occurred and no target applicability was claimed. Earlier same-day TLS errors did not recur; those earlier records retained only the exception class, so their precise root cause cannot be established from available evidence. The successful final requests verified TLS without disabling certificate validation.
- No third-party website was contacted. Offline tests, synthetic responses, and API source review do not establish empirical detection accuracy or broad target compatibility.

### Nmap controlled-coverage validation

The original timeout root cause remains UNKNOWN because no original command, process diagnostics, XML, DNS observations, or return code were retained. The repository now distinguishes all required execution states and no longer converts timeout or parser failure into no-open ports.

The live UI profile is Standard TCP by default: `-sT -T3 --top-ports 1000 --reason -sV --version-light --host-timeout 150s -oX - <selected-IP>`, with a 150-second process timeout and one bounded retry. Optional Extended scans top 2,000 TCP ports; full 1-65535 coverage requires an explicit second authorization checkbox. Optional UDP scans only a configurable bounded common-port list. Output preserves each port state, reason, protocol, source IP, service, product, version, and confidence.

DNS A/AAAA observations and selected/unselected resolved addresses are retained. No origin discovery or CDN range expansion is implemented. Nmap observations are marked externally visible endpoint evidence. F5 attribution requires vendor-specific evidence; Railway/Cloudflare/generic proxy indicators remain possible or unknown edge evidence and do not confirm F5.

No live Nmap target was scanned during this validation.

### Verdict

**PASS WITH LIMITATIONS for offline code correctness and regressions; live NVD/CISA source validation passed.** The evaluator is implemented, but ordinary scans still lack an independently corroborated target CPE/version evidence feed, so confirmed applicability remains unavailable for normal fingerprint-only scans. The scanner does not claim a full NVD mirror, universal technology detection, confirmed target vulnerabilities from keyword matches, or empirical accuracy.

## Final Nmap evidence-integrity audit (2026-12-09)

### Changes and confirmed corrections

- The Nmap XML parser now requires an explicit up host and `<runstats><finished exit="success">` for a completed scan. Missing/invalid port states, missing port data, host-discovery failure, unsuccessful Nmap run status, and incomplete XML cannot become `COMPLETED_NO_OPEN_PORTS`.
- Target-attributed results require exactly one parsed host and an XML address matching the selected DNS-resolved IP. Missing/mismatched identity fails attribution and clears its port rows while retaining sanitized stdout/XML diagnostics.
- Parsed individual port states and Nmap `<extraports>` summaries are preserved. Open summary counts do not fabricate port numbers. Filtered, unfiltered, and ambiguous states cannot be reported as a definitive no-open result.
- Process nonzero exit, timeout, DNS, host-discovery, connection, permission, parser, and incomplete-output states are kept distinct. Each attempt retains its command, return code, stdout/stderr, duration, timeout reason, and XML parse state; common credential assignments are redacted.
- Standard profile remains TCP top 1,000 at T3 with light version detection; Extended is top 2,000; authorized full TCP is `-p-`; UDP is opt-in and uses the configured six common ports. Host and process timeouts are capped at 150 seconds per attempt with at most one retry. OS DNS resolution is not included in the process timeout cap.
- A process-local bounded semaphore permits one active Nmap scan. Concurrent requests are explicitly skipped with `SCAN_ALREADY_RUNNING`; this limit does not coordinate across separate application worker processes.
- The UI open-port count uses open states/summary counts, does not invent a no-open success message, and does not describe closed or filtered ports as exposed services. Profile, protocol, coverage, selected IP, A/AAAA observations, scope state, and edge/origin limitations are displayed from the canonical Nmap result.
- Nmap is passed to the thesis bridge as one evidence object; nested retry attempts do not increase independent evidence counts. Adaptive path discovery remains an independent HTTP workflow and does not consume Nmap data. Nmap never claims origin identity, including when no edge indicator is present.

### Verification evidence

- Backup preserved before edits: `.nmap_recovery\20261209_192106_final_audit`.
- Python compilation: `.venv_runtime_audit\Scripts\python.exe -m py_compile modules\nmap_recon.py tests\test_nmap_recon.py` — **PASS** after the concurrency change; the other touched Python files compiled successfully in the earlier audit.
- Focused Nmap suite: `.venv_runtime_audit\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=.pytest_nmap_concurrency_tmp tests\test_nmap_recon.py` — **73 passed, 0 failed**.
- Full offline suite: `.venv_runtime_audit\Scripts\python.exe -m pytest -q -p no:cacheprovider --basetemp=.pytest_nmap_full_concurrency_tmp` — **477 passed, 0 failed, 0 skipped**, one existing scikit-learn feature-name warning. The repository outbound-network guard remained enabled.
- Installed executable: Nmap **7.80**, verified with `nmap --version`; this was a local version query, not a target scan.
- Default command vector: `nmap -sT -T3 --top-ports 1000 --reason -sV --version-light --host-timeout 150s -oX - <selected-IP>`. Each process attempt is capped at 150 seconds; one retry maximum. No `-Pn`, UDP, or full-range scan is added to Standard.
- Live target validation: **NOT PERFORMED**. No authorized target and scope were established, so no university or third-party host was scanned. There is no live XML/return-code/UI comparison; only offline fixtures and mocked process outputs were tested.

### Files changed

`modules/nmap_recon.py`, `app.py`, `tests/test_nmap_recon.py`, `tests/test_thesis_runtime_integration.py`, `FINAL_CLOSURE_NOTES.md`, `REPOSITORY_FEATURE_INVENTORY.md`, `SCORING_METHODOLOGY_AUDIT.md`, and `VALIDATION_REPORT.md`.

### Remaining limitations

DNS resolution uses the operating-system resolver and has no separate application-level timeout. A completed scan covers one selected IP even when the hostname resolves to multiple addresses; the result records the unscanned answers and reduces reliability accordingly. The one-scan semaphore is process-local and does not coordinate scans across multiple application workers. Edge/CDN detection is heuristic, and absence of an edge signal does not identify an origin. Nmap 7.80 is installed, but this audit does not establish live detection accuracy or universal correctness.
