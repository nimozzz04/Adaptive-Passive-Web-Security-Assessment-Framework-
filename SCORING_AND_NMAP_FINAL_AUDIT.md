# Scoring and Nmap Final Audit

Audit date: 2026-12-10

Scope: the current workspace implementation; this report does not rely on prior audit or test results.

## Final verdict: PASS WITH LIMITATIONS

No confirmed implementation defect was reproduced for CTCI arithmetic, unknown-versus-zero handling, Nmap state/timeout/identity handling, or evidence serialization. The verdict is not PASS because several metrics are explicitly heuristic or not experimentally calibrated, and no scientific calibration evidence was found in the implementation.

No public network target was contacted. Tests were guarded against external networks, and the loopback server was used only for local integration tests.

## 1. Scoring inventory

| Metric | Exact source and function | Formula / inputs / weights | Missing/zero/conflict handling | Thresholds and labels | Heuristic/calibration status |
|---|---|---|---|---|---|
| CTCI | `xcti_engine.py::compute_ctci`; live assembly in `app.py::run_live_ctci_assessment` | Components and weights: technology 18%; target-attributable average CVSS 20%; critical CVE count 18%; exploit availability 16%; header exposure 10%; evidence reliability 10%; attribution confidence 8%. Weights sum 100%. Normalize: tc/100, CVSS/10, `1-exp(-critical/5)`, exploit/100, header/100, evidence/100, attribution/100. Raw = sum(normalized*weight). Final = clamp(raw*(0.5+0.5*evidence/100),0,1)*100, rounded 2 decimals. | Missing key gets a formula default: tech 50, CVSS 0, critical 0, exploit 0, header 0, evidence 50, attribution = tech. Explicit values are distinct from missing values. Invalid booleans/non-finite/out-of-range raise. `run_live_ctci_assessment` marks missing inputs as formula defaults and `status=provisional`; it does not substitute defaults in live evidence until `compute_ctci` receives them. | CTCI: `<20` Very Low, `<40` Low, `<60` Medium, `<80` High, else Critical. | Explicitly a provisional heuristic. Not empirically calibrated or a calibrated probability. Evidence reliability intentionally appears both as a weighted component and as a multiplier. |
| CTCI breakdown | `compute_ctci` breakdown | Adjusted contribution = normalized component*weight*(0.5+0.5*evidence/100)*100. Raw components rounded 2 decimals; multiplier and final rounded 2/4 decimals as implemented. | Component details show observed/effective value, default status, source, normalization, and missing status. | Displayed with CTCI level/status. | Serialized contribution sum reconciles to the final score; Python JSON float serialization is numeric and consistent. |
| Attack Surface Score | `xcti_engine.py::compute_attack_surface` | Required inputs: visible headers count, framework exposure, server exposure, version exposure, cookie leakage, security headers present %, allowed-methods risk. All exposure inputs 0-100. Header component `1-exp(-count/10)`; security-header component `1-(present_pct/100)`; weights 12%, 18%, 18%, 18%, 12%, 12%, 10% respectively. Sum = 100%. Final = clamp(sum(normalized*weight),0,1)*100, rounded 2 decimals. | Any missing/null required input returns `None` with `status=incomplete`; invalid values return `None` with `status=invalid_input`. No defaulting. | `<20` Minimal, `<40` Low, `<60` Moderate, `<80` High, else Critical. | Explicitly heuristic; no calibration evidence found. |
| Evidence Reliability Matrix | `xcti_engine.py::_build_evidence_matrix_rows` and `evaluate_evidence_reliability` | Per category status: Reliable=1 point, Partial=0.5, Weak=0. Formula: `(Reliable + 0.5*Partial)/available evidence categories*100`; coverage = available categories/7 categories*100. Weak is 0 for quality but remains available. | Missing/unusable/generic observations are not usable; no evidence category yields `reliability_pct=None`, level Unknown. | Reliability >=80 High, >=60 Medium, else Low. Coverage remains separately reported. | Visualization-only summary. It is explicitly not used to alter CTCI or Attack Surface. No empirical calibration evidence found. |
| Technology Confidence | `cve_engine.py::_calculate_confidence` and `_count_independent_matched_indicators`; signature ratio in `cve_engine.py::calculate_confidence` | Profile aggregation: banner 20, server version 15, technologies up to 25 (`min(25,len*8)`), frameworks up to 15 (`len*7`), WAF 10, CDN 8, reverse proxy 5, TLS present 7, advanced headers up to 10 (`len*2`), detection methods up to 10, clamp 0-100. Signature confidence: independent matched indicators/total applicable indicators*100, rounded integer. | Missing fields add zero. Hidden/Unknown banner and Unknown version do not add. Related fields from one response are not automatically independent. | Signature or report can expose Reduced, Low, Medium, High, or Unknown in attribution report. | Heuristic indicator coverage, explicitly not empirically calibrated. |
| PTSI | `xcti_engine.py::build_passive_threat_stability_index` | Eligible only from explicitly provenance-tagged `passive_evidence` entries with `collection_mode='passive'`. Agreement=mode token frequency/eligible observations*100, rounded integer. Completeness=min(number eligible,3)/3*100, rounded integer. Consistency=top token frequency/eligible observations*100. Stability=top token frequency/eligible observations*100 when at least two groups exist; otherwise unavailable. Final = round(0.40*agreement + 0.25*completeness + 0.20*consistency + 0.15*stability), clamp 0-100. Weights sum 100%. | If agreement, consistency, or stability is unavailable, PTSI is unavailable. Missing groups reduce completeness but are not disagreement. HTTP/TLS/Nmap are excluded. Duplicate `source_id` entries overwrite in token collection, preventing duplicate evidence being counted as independent. | >=90 Excellent Stability, >=75 High, >=60 Moderate, >=40 Low, else Very Low. Insufficient Evidence when unavailable. | Explicitly provisional stability heuristic; not empirically calibrated and does not measure threat/severity. |
| Scan Reliability | `modules/nmap_recon.py::AdaptiveScanOrchestrator::_derive_scan_reliability` | Categorical derivation, no numeric formula. High: complete XML and selected-IP match and no retry/multiple resolved addresses. Medium: complete XML/selected-IP match plus retry or multiple resolved addresses. Low: partial/failed/timeout/scope/authorization/not-installed. Unknown: skipped/running/other. | Partial/timeout/mismatch/host-discovery failure cannot receive High. | High, Medium, Low, Unknown. | Operational reliability label, not a scientific score or calibration. |
| Evidence/Scan service confidence | Nmap port parser and app evidence-quality label | Nmap service confidence: high if product+version+service; medium if product+service; low if service; very low otherwise. App evidence-quality label upgrades Very Low/Low/Medium/High/Very High from available service/product/version/extra_info. | Open alone is very low; `open|filtered`, closed, filtered, and no-response are not promoted to confirmed exposed service. | `very_low`, `low`, `medium`, `high`; UI labels include Very High. | Heuristic, not calibrated. |
| Verification Score | `exposure_verification_engine.py::_score_from_evidence` and category-specific overrides | General formula: `20 + 15*evidence_count - 15 if conflict`, clamp 0-100. Category-specific status rules also assign fixed scores (examples: developer surface 80/65/35/10, security resource 85/45/80/35/75/25/10, framework 90/65/35/10, identity 75/40/10). HTTP failure/404/gone/auth/restricted/redirect/rate-limit/inconclusive generally score 0 unless a category-specific override applies. | Unknown/missing response evidence is not counted. Conflict deducts 15. Duplicates are deduplicated through observation/object correlation before aggregate verification where applicable. | Verification status labels: Verified, Likely, Strong Evidence, Medium Evidence, Not Verified, Not Found, Gone, Authentication Required, Restricted, Redirected, Inconclusive. | Fixed heuristic; no experimental calibration evidence. |
| Correlated verification aggregate | `attack_surface_evidence_correlator.py::_calculate_verification_score` | Arithmetic mean of all numeric `verification_score` observations, clamp 0-100, integer result. | No numeric observations => unavailable/None. | Used as verification strength before assessment-derived confidence/priority. | Heuristic aggregation; no calibration evidence. |
| Assessment Confidence | `explainable_attack_surface_assessment_engine.py::_derive_confidence` | Base = verification score. HIGH agreement +5; MEDIUM agreement -5; LOW/other -10; conflicting evidence -10; no evidence =0; clamp 0-100. | Missing verification score => None. | >=80 High, >=50 Medium, else Low; priority >=80 High, >=50 Medium, else Low. | Heuristic; no empirical calibration evidence. |
| Exposure/Patch priority | `xcti_engine.py::patch_priority_summary` | Target-attributable only. CISA KEV or exploit or CVSS >=9 = Patch Immediately; CVSS unknown = Needs Review; CVSS >=7 = 7 Days; >=4 = 30 Days; otherwise Monitor. | Unknown CVSS is never 0. Reference CVEs excluded unless applicability is target-attributable. | Patch Immediately / 7 Days / 30 Days / Monitor / Needs Review. | Rule-based operational priority, not a calibrated probability. |
| PILA | `pila_engine.py::_build_findings` and `analyze_passive_infrastructure_leakage` | No numeric score. Status = Completed if all 3 metadata sources usable, Partial if some usable, Failed if none; errors force appropriate partial/failed states. Findings use categorical confidence High/Medium/Low and severity High/Medium/Low/Informational. | Empty/Unavailable/Malformed are distinct. Empty means completed lookup with no records; unavailable means data not returned. DNS NXDOMAIN/NOERROR distinctions are preserved; failed transports are unavailable. | Finding severity/confidence and Completed/Partial/Failed. | Rule-based metadata interpretation, not calibrated risk. |
| Academic security score | `risk_predictor.py::calculate_security_score` | `clamp(100 - 10*CWE count,0,100)`, integer arithmetic. | Invalid/missing CWE count is caller-dependent; no uncertainty term. | >=90 Excellent, >=75 Good, >=60 Average, else Poor. Risk class is a separately trained 100-tree RandomForest for CWE count only. | Academic demonstration formula and model; no external empirical validation evidence found. |
| RandomForest Risk | `risk_predictor.py::predict_project_risk` | Trained on the fixed 11-row demo dataset with `cwe_count` and labels SAFE/LOW/MEDIUM/HIGH/CRITICAL; 100 estimators, random state 42. | Errors return UNKNOWN. | SAFE/LOW/MEDIUM/HIGH/CRITICAL/UNKNOWN. | Demonstration classifier, not claimed or evidenced as externally calibrated. |
| AMVVE validation status | `amvve.py::AdaptiveMultiSourceValidationEngine::validate_object` | Threshold/category status, not numeric. Verified requires >=2 agreement, >=2 evidence, and >=2 source diversity. Partial if agreement or evidence >=1. Conflict wins after malformed/empty handling. | Missing observations and normalized_value None = Unknown; metadata but no support = Under Review; conflicts = Conflicting Evidence. | Unknown, Insufficient Evidence, Under Review, Partially Verified, Verified, Conflicting Evidence. | Validation policy; no numerical calibration. |
| ETRE | `xcti_engine.py::build_evidence_transition_reasoning_report`; rules in `etre_rules.json` / defaults | Rule engine; matching rules are ordered by priority and preserve confidence labels, interpretation, recommendation, and impact. No numeric aggregate. | Missing required fields are not matched. Unknown observations remain unknown rather than false. | Rule priority/categorical confidence (normally High/Medium/Low). | Rule-based evidence reasoning, not calibrated risk. |

## 2. CTCI worked calculation

For technology 50, CVSS 0, critical 0, exploit 0, header 100, evidence 50, attribution 50:

| Component | Normalized | Weight | Weighted subtotal | Evidence multiplier | Adjusted contribution |
|---|---:|---:|---:|---:|---:|
| Technology | 0.50 | 18% | 9.00 | 0.75 | 6.75 |
| Average CVSS | 0.00 | 20% | 0.00 | 0.75 | 0.00 |
| Critical CVE count | 0.00 | 18% | 0.00 | 0.75 | 0.00 |
| Exploit availability | 0.00 | 16% | 0.00 | 0.75 | 0.00 |
| Header exposure | 1.00 | 10% | 10.00 | 0.75 | 7.50 |
| Evidence reliability | 0.50 | 10% | 5.00 | 0.75 | 3.75 |
| Attribution confidence | 0.50 | 8% | 4.00 | 0.75 | 3.00 |
| Total | | 100% | 28.00 | 0.75 | 21.00 |

Actual implementation result:

- `score=21.0`
- `reliability_multiplier=0.75`
- adjusted contributions exactly: `6.75, 0, 0, 0, 7.5, 3.75, 3`
- sum: `21.0`

Evidence reliability is intentionally used twice: first as a 10% weighted component and again as a 0.5 to 1.0 multiplier. At 50, it reduces the 28-point pre-multiplier subtotal by 7 points to 21. At 100, multiplier is 1.0; at 0, multiplier is 0.5. The rationale in code is to reduce confidence when source reliability is low. It is not a duplicate application of the same component; the multiplier is computed and applied once to the raw weighted sum and once per breakdown contribution.

## 3. Unknown versus zero

Verified findings:

- Unknown CVSS becomes `None`, is excluded from attributable CVSS averages, and is classified as Needs Review rather than 0.
- Skipped/failed/partial NVD lookup produces incomplete status and does not populate attributable CVSS/critical counts. Its lack of data is not confirmed zero.
- Unknown exploit availability is omitted and its CTCI component receives a disclosed 0 formula default; live CTCI status remains provisional.
- Missing technology attribution may produce Hidden/Unknown/Not directly visible and no technology confidence; CTCI omits it and marks the score provisional.
- Missing CTCI keys are not observations. The app labels live formula defaults and sets `ctci_status=provisional`.
- Explicit numeric zero remains an observation and can produce 0 for that component.
- Attack Surface and NVD applicability withholding policies distinguish missing, unknown, failed, and reference-candidate states.
- PTSI missing observations are unavailable, not disagreement or zero stability.
- Nmap no-response, filtered, closed, and open|filtered remain distinct states.

Current policy: CTCI retains a numeric backward-compatible provisional heuristic by applying explicit formula defaults, but marks formula defaults and sets the score provisional; Attack Surface withholds the numeric score when required evidence is missing. PTSI withholds the numeric score without enough groups. This policy is consistently reflected in payload/status fields and UI.

No confirmed implementation defect was found.

## 4. Nmap pipeline findings

Verified behavior:

- Execution requires `enabled=true` and `confirm_authorized=true`.
- Scope checkbox mode can allow the target when authorization is confirmed; allowlist mode enforces exact target or network scope.
- Local-validation mode only permits loopback targets and loopback-selected IP addresses.
- Target URLs are normalized to hostname and explicit URL ports are parsed separately.
- DNS resolution is recorded; the first resolved IP is selected unless allowlist mode selects the first resolved IP in scope.
- Multiple resolved addresses are explicitly recorded, and `address_coverage` says only one selected resolved IP was scanned.
- TCP and UDP profiles construct separate `-sT` and `-sU` commands. Full TCP range requires explicit full-range authorization.
- URL explicit ports use a TCP `-p <port>` command and are merged with profile results if not already covered.
- Process timeout and host timeout are bounded. One bounded retry is permitted only for timeout/process-failure classes.
- Missing executable, timeout, non-zero exit, malformed XML, empty XML, host timeout, DNS failure, and scope/authorization blocks have structured codes.
- Port states are normalized to `open`, `closed`, `filtered`, `unfiltered`, `open|filtered`, or `closed|filtered`.
- Open|filtered and filtered states are included as observations but keep the scan partial and `open_port_count=0`.
- Closed ports, extraport closed summaries, and host-down states cannot be reported as open/no-open success except only under complete XML/host/port evidence.
- Incomplete XML, missing port data, mismatched/missing XML host address, and identity mismatch are withheld or failed rather than attributed.
- Partial scan state, retry state, selected IP, resolved IPs, XML completion, process code, process duration, and timeout state are serialized.
- Nmap is explicitly labeled as evidence for the externally visible selected endpoint, and edge/CDN/origin warnings prevent origin-server inference.

No confirmed implementation defect was found in the offline Nmap fixtures. The real-loopback test and 532/4 suite pass verify the local pipeline when nmap is available.

## 5. Evidence consistency

Verified properties:

- Raw NVD records retain source/CVSS/CPE/configuration/provenance fields and exact CVE identifiers.
- NVD candidates remain reference candidates until applicability evaluation confirms target attribution.
- User-supplied CPEs are explicit inputs; origin-derived product/version requires attribution evidence and matching version provenance.
- The evidence pipeline assigns source IDs and metadata rather than assuming all derived fields are independent.
- PTSI deduplicates by `source_id` and excludes active collection modes.
- Correlated evidence and repository validation preserve object references, observations, supporting/conflicting source sets, and history.
- Heuristic technology fingerprints are not promoted to origin confirmation where origin evidence is hidden or conflicting.
- Nmap service/version observations are separate from target-origin attribution.
- Recommendation strength follows evidence completeness: unavailable, unknown, partial, conflicted, or incomplete states are not promoted to confirmed findings.
- Dashboard, payload, and export paths retain CTCI status and formula-default fields; NVD/CVE tables distinguish target-attributable vs reference candidates.
- PILA findings contain source, evidence, confidence, severity, impact, and recommendation. It makes no numeric exposure claim.

Design limitation: evidence reliability and source diversity are heuristic summaries. The implementation does not mathematically prove true source independence beyond recorded provenance.

## 6. Confirmed defects and design limitations

### Confirmed defects

None.

### Design limitations

- CTCI, PTSI, Attack Surface, evidence reliability, technology confidence, verification, and academic security scores are heuristic or demonstration metrics; weights and thresholds are not empirically calibrated in the repository.
- CTCI defaulting policy produces a numeric provisional score; it is visibly provisional in status/breakdown fields and does not claim a calibrated probability.
- PTSI completeness uses three as an explicit fixed denominator, not a validated evidence optimum.
- Technology and evidence confidence do not prove independent corroboration unless provenance explicitly records source families.
- Nmap coverage is bounded to the selected IP and selected profiles/ports; it is not host-wide coverage unless the command explicitly says so.
- Nmap cannot prove hidden origin identity behind CDN, reverse proxy, WAF, or edge infrastructure.
- A real public-internet Nmap or HTTP validation was not performed.

## 7. Files changed

No application, UI, test, or scoring code was changed. The audit found no confirmed defect requiring a narrowly scoped correction.

This report was added:

- `SCORING_AND_NMAP_FINAL_AUDIT.md`

## 8. Regression results

Commands executed:

1. `.venv_runtime_audit\Scripts\python.exe -m pytest -q`
   - Initial run: 517 passed, 1 warning, 19 errors. All 19 errors were setup errors because loopback fixture server was not running.
2. Started `local_validation\start_local_validation.bat`.
3. `.venv_runtime_audit\Scripts\python.exe -m pytest -q tests/test_local_validation_environment.py`
   - 20 passed.
4. `.venv_runtime_audit\Scripts\python.exe -m pytest -q`
   - 532 passed, 4 skipped, 1 warning.
5. Direct CTCI Python calculation with the requested fixture:
   - `21.0`, multiplier `0.75`, contributions `6.75/0/0/0/7.5/3.75/3`, sum `21.0`.

Warnings:

- One sklearn warning: a RandomForest test passes a feature without DataFrame column names. It did not affect test outcomes.

Not run:

- No public-internet targets or public Nmap targets were contacted.
- No live external HTTP/NVD/CISA/PILA scans were performed.
- Local real-Nmap integration was run against loopback only and passed.

Public network contacted: NO.

## 9. Remaining thesis-defense explanations

- CTCI is an explainable deterministic weighting heuristic, not a probability or scientifically calibrated risk estimate.
- CTCI evidence reliability has two explicit roles: a 10% weighted component and a score-wide multiplier. This effect should be described in the thesis as intentional uncertainty weighting.
- Missing CVSS/exploit/attribution inputs are not interpreted as confirmed absence and do not become zero observations at the evidence-applicability layer.
- CTCI may remain numerically visible as provisional; Attack Surface and PTSI may be withheld when required inputs are unavailable.
- Nmap open means accessible on the selected externally visible endpoint at the observation time; it does not prove exploitability, origin-server technology, or origin identity.
- Filtered/open|filtered/no-response states are uncertainty states, not confirmed exposure.
- Nmap and passive/HTTP evidence are distinct collection methods and are not independent merely because they refer to the same target.
