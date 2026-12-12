# Scoring Completeness and Methodology Audit

Audit date: 2026-12-08

Scope: repository-wide search for numeric scores, confidence values, risk/priority classifications, verification strength, ranking, and labels that can be mistaken for calibrated scores. This inventory distinguishes computed formulas from fixed rules and categorical labels. It records what the code does; it does not assign scientific or operational validity to project-authored weights.

## Concise defense document

See [`SCORING_DEFENSE_REFERENCE.md`](SCORING_DEFENSE_REFERENCE.md) for the supervisor-facing condensed inventory and worked answers. This detailed audit remains the source-level reference.

See [`REPOSITORY_FEATURE_INVENTORY.md`](REPOSITORY_FEATURE_INVENTORY.md) for the feature/module, integration, data, and existing-test inventory.

## Final scope classification

The authorized default scan is **not strictly passive**. The UI now has a separate Strict Passive mode that makes no direct target requests, disables Nmap, skips direct TLS/DNS target collection, and passes no target into target-dependent orchestration. No third-party passive metadata providers are configured in this snapshot, so target technology, target findings, and PTSI are unavailable in that mode.

- The ordinary URL scan sends HTTPS and HTTP requests, performs HEAD and OPTIONS requests, may follow redirects, opens a raw TCP banner socket on port 80, and opens a TLS connection for certificate inspection.
- Adaptive discovery sends additional GET requests to target-derived paths such as `/admin`, `/login`, `/swagger`, `/.well-known/security.txt`, and configuration/resource names.
- Exposure verification sends read-only target HTTP requests and uses HEAD with a GET fallback.
- PILA opens a direct TLS connection to port 443, sends public DNS-over-HTTPS queries to Cloudflare, and requests Certificate Transparency data from `crt.sh`.
- Nmap is opt-in authorized active reconnaissance. Its default Nmap command performs host/port/service probing and version detection; it does not implement exploitation.
- NVD, CISA KEV, Cloudflare DNS-over-HTTPS, and `crt.sh` are external third-party/intelligence requests. They are not requests that change target state, but they are external network interactions.

The authorized mode is **authorized, non-destructive, non-intrusive web security assessment** with external metadata-intelligence enrichment. When Nmap is enabled it also performs active reconnaissance. Only the explicitly selected Strict Passive mode is passive, and it currently has no connected passive evidence source; therefore it produces no target score or finding.

## Repository-wide network interaction inventory

| Operation | Contacted endpoint/service | Initiates connection | Active probing | Target state change | Intrusive/non-intrusive | Thesis scope |
|---|---|---|---|---|---|---|
| Universal website profiler DNS lookup | System DNS resolver, then target host | Yes | Resolves target address; no protocol probe beyond normal resolution | No | Non-intrusive | Default assessment |
| Universal website profiler HTTP request | The user-supplied target | Yes | HTTP GET fingerprint request | Normally no; application should receive only read-only GET | Non-intrusive read-only | Default assessment |
| Banner and technology scan — HTTPS GET | Target | Yes | HTTP protocol request | Normally no | Non-intrusive read-only | Default assessment |
| Banner and technology scan — HTTP fallback GET | Target | Yes | HTTP protocol request | Normally no | Non-intrusive read-only | Default assessment |
| Banner and technology scan — HEAD | Target | Yes | HTTP method probe | Normally no | Non-intrusive read-only | Default assessment |
| Banner and technology scan — OPTIONS | Target | Yes | HTTP method probe to observe `Allow` and headers | Normally no; server/application may log request | Non-intrusive read-only, slightly more active than passive capture | Default assessment |
| Raw socket banner grab | Target TCP port 80 | Yes | Sends a raw HTTP HEAD-like request | No application mutation; server logs/metrics may change | Non-intrusive network probe | Default assessment |
| TLS certificate inspection | Target TCP port 443 | Yes | Performs TLS handshake and reads certificate | No application mutation | Non-intrusive network metadata collection | Default assessment |
| Adaptive discovery path enumeration | Target-derived `/admin`, `/login`, `/swagger`, `/.well-known/*`, and resource paths | Yes | Sends target-path GET requests | Normally no; dynamic applications may log or trigger benign application behavior | Non-intrusive, non-destructive web probing | Default assessment |
| Exposure verification | Target paths discovered from adaptive discovery | Yes | Read-only HTTP request/HEAD-then-GET verification | No intentional mutation | Non-intrusive read-only verification | Default assessment |
| PILA TLS certificate collection | Target hostname on port 443 | Yes | Direct TLS handshake | No intentional target-state change | Non-intrusive metadata collection | Infrastructure metadata assessment |
| PILA Certificate Transparency request | `https://crt.sh/...` | Yes | External HTTPS GET of third-party CT records | External/third-party service contacted; no target state change | Non-intrusive external lookup | Declared thesis scope if third-party enrichment is disclosed |
| PILA DNS-over-HTTPS queries | `https://cloudflare-dns.com/dns-query?...` | Yes | Seven external HTTPS DoH queries for A, AAAA, CNAME, MX, TXT, NS, CAA | External/third-party service contacted; no target state change | Non-intrusive external lookup | Declared thesis scope if DoH is disclosed |
| NVD CVE lookup | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Yes | External API keyword/CPE lookup | No target-state change | Non-intrusive third-party intelligence request | Declared threat-intelligence enrichment |
| CISA KEV catalog lookup | `https://api.cisa.gov/cybersecurity/v1/kev/v1.0` | Yes | External API catalog GET | No target-state change | Non-intrusive third-party intelligence request | Declared threat-intelligence enrichment |
| Local prototype CISA/NVD helpers | NVD or CISA endpoints, depending on module | Yes | External API GET where invoked | No target-state change | Non-intrusive third-party lookup | Reference/legacy helper; not a separately integrated active feature |
| Nmap scan | Target hostname/IP selected in UI | Yes | Active host/port/service and optional version probing | No exploitation or mutation in code; network and service activity is observable | Active reconnaissance; not strictly passive or intrusive exploitation | Opt-in only after authorization; outside strict passive scope |
| CWE source analysis | No target-network endpoint | No | Static source parsing only | No target-state change | Non-network, non-intrusive | Declared source-analysis scope |
| Risk predictor | No network endpoint | No | Local inference | No target-state change | Non-network, non-intrusive | Declared local modeling/demo scope |

## Readiness summary

The deterministic arithmetic for CTCI, Attack Surface Score, and PTSI is now explicit and its reported weighted contributions reconcile with final scores. CTCI and Attack Surface Score are still provisional heuristics: the repository does not document empirical calibration or validation for their weights, transformations, or class boundaries. PTSI accepts only explicitly tagged `passive_evidence`; the current live workflow does not collect that input, so its live result is unavailable rather than inferred from active probes.

The authorized assessment workflow sends HTTP requests and opens raw sockets; PILA performs a direct TLS handshake and makes third-party DNS-over-HTTPS and CT requests. Nmap is a separate opt-in active-reconnaissance path. Strict Passive mode suppresses direct target requests and has no configured metadata provider, so it returns no target metric. PTSI accepts only explicitly tagged passive groups. No calibrated end-to-end threat or risk claim is supported by this audit.

## Numeric composite scores

| Mechanism | Formula / behavior | Inputs, missingness, and thresholds | Interpretation and limitations |
|---|---|---|---|
| **CTCI — Cyber Threat Confidence Index** (`xcti_engine.compute_ctci`) | Normalize technology confidence, average CVSS, exploit percentage, header exposure, evidence reliability, attribution confidence to 0–1; normalize critical count as `1-exp(-count/5)`. Weighted raw sum uses `.18,.20,.18,.16,.10,.10,.08` in that order. `adjusted = raw * (0.5 + 0.5*evidence_reliability)`. Final is `round(clamp(adjusted,0,1)*100,2)`. Weights sum to 1. | Missing function inputs default to tech=50, CVSS=0, critical count=0, exploit=0, header exposure=0, evidence reliability=50, attribution=technology confidence. Values are range/type checked; explicit zero is preserved. Live app supplies attributable CVEs and actual collection evidence where available; omitted fields are surfaced as provisional/incomplete. Levels: `<20` Very Low, `<40` Low, `<60` Medium, `<80` High, otherwise Critical. | The code contains descriptive rationales for the components, but no evidence source, calibration study, or derivation supporting the relative weights/class boundaries. The exponential critical-count saturation and reliability multiplier are design choices. This is a heuristic index, not a probability. Unit tests pin empty input (13.5), all-zero, midrange (56.64), maximum, and invalid/missing inputs; scenario tests reconcile contributions and exercise input sensitivity. |
| **Attack Surface Score** (`compute_attack_surface`) | `100 * Σ(weight * normalized exposure)`, rounded to 2 decimals. Components: visible headers `1-exp(-count/10)`; framework/server/version/cookie/methods percentages divide by 100; security-header exposure is `1 - present_pct/100`. Weights: `.12,.18,.18,.18,.12,.12,.10`; sum 1. | Requires all 7 inputs. Missing or invalid input yields `None`, not a default score. Header count must be a non-negative integer; other values finite and 0–100. Levels: `<20` Minimal, `<40` Low, `<60` Moderate, `<80` High, else Critical. | Weight allocation, header saturation constant, and levels lack empirical justification in the repository. Tests cover missing/invalid values, boundary behavior, and contribution reconciliation. |
| **PTSI — Passive Threat Stability Index** (`build_passive_threat_stability_index`) | `round(.40*agreement + .25*completeness + .20*consistency + .15*stability)`, integer 0–100. Component scores are percentage agreement/consistency across observed groups; completeness is count of eligible groups capped at 3 divided by 3; stability is the largest same-token share. Requires at least two eligible passive groups for stability and a final score. | Only entries in `fingerprint.passive_evidence` with a non-empty `source_id`, `collection_mode="passive"`, and technology/value are eligible. Repeated entries with the same `source_id` collapse to one observation. Active HTTP, TLS handshakes, raw sockets, and Nmap are excluded. Fewer than two distinct eligible groups gives `None` / Insufficient Evidence. Bands: ≥90 Excellent, ≥75 High, ≥60 Moderate, ≥40 Low, otherwise Very Low. | The 3-group denominator, weights, rounding, and labels are design choices; no calibration is recorded. The live application currently does not populate `passive_evidence`, so current live PTSI is unavailable. Source IDs and passive tags are caller-supplied provenance, not independently verified provenance. Tests ensure active/Nmap observations alone and duplicate IDs cannot produce a score; eligible component contributions reconcile. |
| **Evidence Reliability Matrix** (`evaluate_evidence_reliability`) | `(Reliable + 0.5*Partial) / Available categories * 100`. Weak contributes zero; Missing and unavailable are excluded from reliability denominator. Separate `coverage_pct = available categories / 7 * 100`. | Seven categories: server header, TLS certificate, cookie, HTML, meta generator, redirect chain, raw socket/Nmap. Each classification is rule-based; an empty denominator produces `None` reliability. | Visualization/report metric, not an input to any other score except where the app deliberately passes the metric to CTCI. Category classification is heuristic. Coverage is needed to interpret a high reliability over few available categories. |
| **Exposure verification scores** (`exposure_verification_engine`) | General `_score_from_evidence(n, conflict) = clamp(20 + 15*n - (15 if conflict),0,100)`. Other branches use fixed values: OpenAPI/dev-interface evidence uses fixed or general-count values; security resources assign fixed values for recognized content / malformed content / absent content (e.g. security.txt 85/45, robots 80/35, other well-known 75, unrecognized content 25, no content 10); framework evidence uses 90/65/35/10 for 3/2/1/0 matches; identity evidence uses 75/40/10 for ≥2/1/0 indicators. Gated/network failures can be zero. Admin surfaces are gated to zero unless verified. | Branch-specific fixed thresholds, verification state, conflicts, and evidence counts determine output. These values are verification strength labels, not CVSS or calibrated risk. | Fixed values and branch rationale are code-authored and not empirically justified. Existing module tests cover representative branches; no common calibration exists across categories. |
| **Correlated attack-surface verification score** (`attack_surface_evidence_correlator`) | Integer floor of mean valid non-None observation `verification_score`; no scores or invalid score input -> unavailable (`None`); explicit zero remains zero. | Agreement is based on independent source-family count: HIGH at ≥3, MEDIUM at 2, else LOW; any conflict forces LOW. Discovery and verification stage modules default to one `direct_http` family. Raw, unique, duplicate, stage, and independent-family counts are separate. | It averages upstream heuristic verification scores; it is not an independent score or vulnerability severity. |
| **Explainable assessment confidence and priority** (`explainable_attack_surface_assessment_engine`) | If verification strength is present: confidence starts from that score; HIGH agreement +5, MEDIUM -5, other -10; conflicts -10; no evidence forces 0; clamp 0–100. Priority is High at ≥80, Medium at ≥50, else Low. Missing/invalid verification strength yields unavailable confidence and Unknown priority. | Verification strength and assessment confidence are separate fields; reports state that assessment confidence is heuristic and not calibrated. Public robots/sitemap resources are classified as informational and not confirmed vulnerabilities. | Arithmetic is transparent but offsets/priority cutoffs remain unvalidated project choices. |
| **CWE rule confidence and finding risk** (`cve_engine`) | Confidence = `clamp(int(confidence_base + min(40,8*evidence_match_count) + min(20,5*taint_match_count)),10,100)`. Finding risk = rounded `0.45*impact + 0.35*confidence + 0.20*likelihood`; impact map Critical 95, High 75, Medium 55, Low 35, Info 20, unknown 50; likelihood=`min(100,confidence+10)`. | Rule-specific confidence bases are 40–70. `build_finding` stores this composite risk in the field named `impact` as well as risk-related fields; that field name is misleading. | Bases, increments, severity mapping, and weights have no documented calibration rationale. This is source-code heuristic analysis, not validated exploitability or CVSS. |
| **Academic Security Score** (`risk_predictor.calculate_security_score`) | `clamp(100 - 10*cwe_count,0,100)`; grade ≥90 Excellent, ≥75 Good, ≥60 Average, else Poor. | CWE count is expected to be a non-negative integer; arithmetic clamps score to 0–100. | Fixed linear decrement and grade cutoffs are not justified or calibrated. |

## Confidence, classification, ranking, and score-like labels

| Mechanism | Exact behavior | Where shown / limitations |
|---|---|---|
| **Heuristic Scan Confidence** (`cve_engine._calculate_confidence`) | Adds exposed banner +20; known server version +15; technologies +8 each capped at 25; frameworks +7 each capped at 15; WAF +10; CDN +8; reverse proxy +5; TLS certificate +7; advanced headers +2 each capped at 10; detection methods +1 each capped at 10; capped at 100. | Fingerprint/UI/report. Multiple terms can originate in one response; it is not an empirical probability or independent-source count. |
| **Technology attribution confidence** (`cve_engine.calculate_confidence`) | Number of distinct matched evidence families divided by the signature's raw configured indicator count, times 100 and rounded to integer. The numerator is deduplicated, denominator is not. The report labels values ≤30 Very Low, ≤50 Low, ≤70 Medium, ≤90 High, above 90 Very High; no matched family or denominator produces None/Unknown. | Attribution report and technology match ranking; an explicit server-header match may qualify a candidate. Family numerator versus raw-indicator denominator is a design asymmetry; this is an uncalibrated signature heuristic. |
| **Provider / ETRE rule confidence labels** | Provider matches use a fixed High confidence label. ETRE copies static rule-defined High/Medium confidence labels; there is no numeric formula. | Explainability/report labels only. Evidence-specific calibration is not established. |
| **Source-language confidence** (`cve_engine.detect_source_language`) | File extension contributes 60 candidate points; each matching language pattern contributes 15 and one hit. The winning candidate uses points (with a SQL-vs-other tie adjustment); Python score floor is `80 + 10*(hits-1)`, other language floor is `20 + 16*hits`, any hit floors at 50, then cap at 100. No candidate returns Unknown/10. | Shown beside static code analysis. It is heuristic language identification, not vulnerability confidence or a calibrated probability. |
| **Nmap evidence quality / port confidence** (`modules/nmap_recon`) | Port confidence is categorical from service/product/version presence: all → High; product+service/no version → Medium; service only → Low; no service → Very Low. Evidence quality uses available service/product/version/extra-info fields, labels 0–4 filled fields Very Low/Low/Medium/High/Very High. | Nmap UI is explicitly labeled authorized active reconnaissance. `scan_reliability` is categorical: complete, target-matched, single-address, no-retry success → High; complete target-matched success after retry or with multiple DNS answers → Medium; partial/inconclusive, timeout, failure, identity mismatch, blocked or not-installed → Low; skipped → Unknown. It is not a numeric percentage. Nmap is excluded from PTSI. |
| **AI Project Risk class** (`risk_predictor.predict_project_risk`) | RandomForestClassifier with 100 trees and `random_state=42`, trained on 11 hand-authored `(cwe_count,risk)` rows: 0→SAFE; 1→LOW twice; 2→MEDIUM twice; 3→HIGH twice; 4→CRITICAL twice; 5/6→CRITICAL. Input is only total CWE finding count. Prediction exceptions return UNKNOWN. | UI calls this “AI Security Risk Prediction”. This synthetic dataset is the complete training set in the repository; no held-out evaluation or calibration is present. Treat as a demonstration class, not a validated risk estimate. |
| **Finding ordering / technology and language rankings** | CWE findings sort by severity order CRITICAL/HIGH/MEDIUM/LOW, then descending heuristic confidence, then CWE ID and finding text. Technology matches sort by matched indicators and confidence. Language candidates sort by candidate points. | Deterministic rankings, not separate calibrated scores. |
| **Patch priority** (`patch_priority_summary`) | For attributable CVEs: CISA-known-exploited or CVSS ≥9 → Immediate; ≥7 → Within 7 days; ≥4 → Within 30 days; lower → Monitor. Unknown CVSS without known exploit → Needs Review. | Rule-based triage, no weighted score. CVSS must be within 0–10; applicability filtering excludes reference-only CVEs. Threshold rationale is not calibrated here. |
| **False-positive gate** | Heuristic confidence below 40 in conjunction with a non-empty CVE list triggers the low-confidence handling path. | Policy threshold, not a score output. It is a single cut-off without documented calibration. |
| **ETRE interpretation confidence** | Fixed High/Medium labels from rules and evidence conditions; no numeric formula. | Report-only categorical confidence; not calibrated. |
| **Nmap scan reliability** | Categorical from scan result status, not a numeric reliability computation. | The Research Dashboard previously copied evidence reliability into numeric `scan_reliability`; that false equivalence was removed. No numeric scan-reliability result is currently supplied, so the field is unavailable. |
| **CVE aggregate CVSS / critical counts** | Mean CVSS only over target-attributable records with valid 0–10 score; critical count uses score ≥9. | These are summaries of source CVSS values, not project-created severity scores. Unknown/reference applicability is not included in attributable aggregates. |
| **Generic score normalization utility** (`xcti_engine.normalize_score`) | `(value-min)/(max-min)`, clamped to 0–1 and multiplied by 100, rounded to 2 decimals; degenerate `max <= min` returns 0. | Generic helper included for completeness; it is not itself a separate score path. |
| **Static CWE rule “Score”** | CWE-89, CWE-94, and CWE-22 are simple pattern matches with fixed severity labels. | Removed fabricated 9.8/7.5 score values. Score is now null and basis says “Rule match only; CVSS not calculated.” The pattern matcher still needs security-validation before treating findings as confirmed vulnerabilities. |
| **AMVVE validation status** | Categorical: conflicts take precedence; Verified requires agreement count ≥2, evidence count ≥2, and source diversity ≥2; partial/under-review states follow presence of agreement/evidence/metadata. No numeric composite score. | Status classification only; source diversity is a count rule, not calibrated confidence. |
| **PILA — Passive Infrastructure & Lightweight Assessment** (`pila_engine._build_findings`) | **No numeric aggregate score, weights, normalization, or score thresholds exist.** Categorical finding rules: certificate ≤0 days High severity/High confidence; 1–30 days Medium/Medium; SAN count >6 Informational/Medium; sensitive SAN Medium/Low; CT subdomain or sensitive-subdomain observations Low/Medium; SPF `+all` Medium/High, `~all` or `?all` Low/Medium; DMARC `p=none` Low/Medium and `p=quarantine` Informational/Medium; CAA absent when DNS available Low/Medium, CAA unverifiable when DNS unavailable Informational/Low; detected edge/CDN/WAF Informational/Medium and possible origin exposure Low/Low. Status is Completed/Partial/Failed from collection outcomes. | UI displays certificate/DNS/CT metadata and findings, no PILA score. These fixed labels are rules, not a risk model. PILA’s actual collection includes a direct TLS handshake, external DNS-over-HTTPS queries, and CT-log HTTP requests, so its “passive” name does not establish passive network behavior. |

## Additional complete mechanism inventory

The following mechanisms were also verified source-to-documentation and are not omitted from the repository inventory.

| Mechanism | Exact implementation | Missing/conflict behavior | Purpose, limitations, and tests |
|---|---|---|---|
| **AMVVE repository validation status** | `amvve.py` / `AdaptiveMultiSourceValidationEngine.validate_object`. Conflicts take precedence: `Conflicting Evidence`. Otherwise no observations: `Unknown` if normalized value is `None`, else `Insufficient Evidence`. `Verified` if agreement ≥2, evidence ≥2, and distinct supporting sources ≥2. `Partially Verified` if agreement ≥1 or evidence ≥1. `Under Review` if metadata exists. Otherwise `Insufficient Evidence`. Malformed relationships force `Under Review`. | Missing observations, metadata, history, and relationships are separately reported. Conflicts override otherwise qualifying agreement counts. | Purpose: categorical integrity/status reporting for normalized repository objects, not a probability or numeric risk score. Thresholds are project policy and uncalibrated. Tests: `tests/test_amvve.py`. |
| **ETRE rule interpretations** | `xcti_engine.py` / `DEFAULT_ETRE_RULES`, `_evaluate_etree_conditions`, `_evaluate_etree_rules`, `build_evidence_transition_reasoning_report`. Rules: CDN/proxy true => `cdn_proxy_detected`, High; CSP present/absent => Medium; HSTS present/absent => Medium; exact server version hidden => Medium; modern TLS observed => Medium. Missing HTTP evidence leaves HSTS/CSP conditions unknown rather than missing. Rule list is sorted by configured `priority` when an external JSON rule file supplies valid enabled rules; no such external rule file is present in the repository. | If no HTTP response evidence is observed, HSTS/CSP absent rules are not emitted. Rule file parse/type/required-field failures fall back to `DEFAULT_ETRE_RULES`. | Purpose: rule-based evidence-transition interpretation and cautious recommendations. It is not severity scoring or calibrated confidence. UI: app ETRE section. Tests cover ETRE payload/integration in thesis orchestrator tests and runtime integration tests. |
| **Nmap port/evidence confidence** | `modules/nmap_recon.py` / `_parse_nmap_xml` and app helper `get_evidence_quality_label`. High = service + product + version; Medium = service + product, no version; Low = service only; Very Low = open port without service metadata. Evidence quality counts four fields (service, product, version, extra_info): 4=`Very High`, 3=`High`, 2=`Medium`, 1=`Low`, 0=`Very Low`. | Missing fields remain missing; no evidence is fabricated. Closed ports and unparsed results do not receive positive evidence. | Purpose: describe evidence completeness, not vulnerability severity or probability. Tests: `tests/test_nmap_recon.py`, including parser confidence and evidence-quality boundaries. |
| **Nmap result scan reliability** | `modules/nmap_recon.py` / `_derive_scan_status`, `_derive_scan_reliability`. Categorical from XML completion, target-IP identity, DNS address coverage, retry use, and final status; no numeric formula. | No numeric percentage is calculated. It is operational scan status, not evidence reliability or target-risk reliability. Nmap does not establish origin identity. | UI: Nmap section/dashboard. Tests: `tests/test_nmap_recon.py` and `tests/test_universal_scan_scenarios.py`. |
| **Provider detection confidence** | `xcti_engine.py` / `_detect_provider_indicators`. Providers receive fixed confidence `High` when explicit provider tokens or matching DNS/CNAME/TLS evidence are found. | Provider evidence does not prove origin backend; edge/CDN/WAF and reverse-proxy interpretations remain cautious. | Purpose: edge/provider attribution, not a probability. Tests include provider-only explicit-match behavior. |
| **CVE/source finding ranking** | `cve_engine.py` / `_severity_sort_key`. Severity rank: CRITICAL 0, HIGH 1, MEDIUM 2, LOW 3, unknown 4; tie-breaks are descending confidence, then CWE ID, then finding text. Technology matches rank by matched-indicator count and confidence. | Missing severity/confidence uses unknown rank/zero confidence. Rankings are not impact estimates. | Purpose: deterministic display order. Tests: `tests/test_scoring_audit_formulas.py`, `tests/test_universal_scan_scenarios.py`, and relevant integration tests. |
| **Generic normalization utility** | `xcti_engine.py` / `normalize_score(value,min,max)`: `(value-min)/(max-min)*100`, clamp to 0–100, round to 2 decimals; `max<=min` returns 0. | Out-of-range values clamp; degenerate ranges have no scale and return zero. | Purpose: standalone generic helper, not an additional end-to-end score path. Tests: universal scenario tests exercise formula consumers. |

## Integration and overlap

- PTSI is standalone: no CTCI/Attack Surface/Nmap score is an input. Its live output is unavailable without caller-supplied, explicitly passive observations.
- CTCI uses technology confidence, attributable CVSS, critical count, exploit availability, security-header exposure, evidence reliability, and attribution confidence. These are intentionally overlapping representations of the same collected target; no statistical independence is claimed. Evidence reliability is also used as a multiplier, so the evidence-reliability influence appears both as a weighted raw component and as an adjustment factor.
- Attack Surface Score uses observed header/version/framework/cookie/security-header/method exposure, overlapping some fingerprint evidence used by confidence and CTCI. It does not feed CTCI unless explicitly included in another caller payload.
- Verification score, correlator score, and Explainable Assessment confidence are a dependent chain, not three independent validations. Upstream fixed values are averaged and adjusted again downstream.
- Nmap observations may appear in the evidence matrix and ordinary fingerprint reports, but they do not contribute to PTSI. Since CTCI receives the evidence-reliability matrix result, Nmap may indirectly affect CTCI's evidence-reliability input if included in that matrix. Nmap is an explicit authorized active path and is never represented as passive evidence by this PTSI implementation.
- PILA findings are not a numeric input to CTCI or PTSI. PILA data may be carried in thesis/integration payloads, but no shared PILA composite score exists.
- Nmap Scan Reliability is categorical and separate from Evidence Reliability and CTCI. Complete XML with one matching selected IP, one DNS answer, and no retry is High; a matching result after retry or with multiple DNS answers is Medium; incomplete/inconclusive results, timeout, failure, identity mismatch, block, and not-installed states are Low; skipped states are Unknown. Installation and authorization alone do not indicate success. Nmap describes only the selected external IP and cannot prove that IP is an origin server. This classification does not alter CTCI, PTSI, Attack Surface, or other project numeric weights.

## UI and regression coverage index

| Mechanism | UI / report consumer | Focused test coverage |
|---|---|---|
| CTCI | `app.py` metrics around lines 1991 and 2325; research dashboard in `xcti_engine.build_research_dashboard` | `tests/test_fingerprint_confidence_integrity.py`, `tests/test_nvd_ctci_integrity.py`, `tests/test_universal_scan_scenarios.py` (math, defaults, ranges, reliability adjustment, component sensitivity/reconciliation) |
| Attack Surface Score | `app.py` around line 1997; X-CTI payload and dashboard | `tests/test_final_integration_closure.py`, `tests/test_final_audit_corrections.py`, `tests/test_universal_scan_scenarios.py` |
| PTSI | `app.py` around line 2107; thesis orchestrator payload | `test_regression.py`, `tests/test_universal_scan_scenarios.py`, `tests/test_thesis_orchestrator.py` |
| Evidence Reliability / confidence explanation | `app.py` around lines 1443–1467 and 2225 | `tests/test_universal_scan_scenarios.py`, `tests/test_fingerprint_confidence_integrity.py` |
| PILA | `app.py` around lines 2243–2314; certificate/DNS/CT/finding reports | `tests/test_final_integration_closure.py` (expiry boundaries and rule finding with no aggregate score) |
| Nmap evidence quality / categorical scan reliability | `app.py` around lines 1039–1095; Nmap evidence table | `tests/test_nmap_recon.py` |
| Exposure verification, correlator, explainable assessment | verification UI and EASAE report in `app.py` around lines 545–624 | `tests/test_exposure_verification_engine.py`, `tests/test_attack_surface_evidence_correlator.py`, `tests/test_explainable_attack_surface_assessment_engine.py`, `tests/test_scoring_audit_formulas.py` |
| CWE confidence/risk and finding order | static analysis table in `app.py` around lines 2426–2509 | `tests/test_scoring_audit_formulas.py`, `tests/test_universal_scan_scenarios.py`, `tests/test_final_audit_corrections.py` |
| Patch Priority / CVE aggregates | `app.py` around lines 1572 and 2359; research dashboard | `tests/test_nvd_ctci_integrity.py`, `tests/test_fingerprint_confidence_integrity.py` |
| Risk Predictor / academic score | `app.py` around lines 2457–2481 | `tests/test_thesis_runtime_integration.py` |

The UI shows categorical results in tables and cards; none of the documented consumers adds an undisclosed second numeric formula. CTCI, Attack Surface, and PTSI component contributions are generated server-side and rendered in the app. PILA has no component score breakdown because the implementation has no aggregate score to reconcile.

## Validation performed / remaining limits

The relevant tests assert CTCI and Attack Surface Score component reconciliation, component-by-component CTCI sensitivity, PTSI component reconciliation and insufficient-evidence behavior, exclusion of active/Nmap evidence and duplicate `source_id`s from PTSI, and null CVSS for static CWE pattern findings. `tests/test_scoring_audit_formulas.py` pins exact CWE confidence/risk arithmetic, evidence points/conflict penalty, correlator averaging, and assessment confidence/priority boundaries. The full repository suite passed: **366 passed, 1 warning in 9.75 seconds**. The warning is scikit-learn's existing feature-name warning in `test_risk_predictor_compatibility_unchanged_for_cwe_count`. The suite's autouse network guard was preserved.

This audit verifies deterministic code paths and outputs. It does not establish that the source observations are true, that labels are calibrated against incidents or expert review, that heuristic scores predict real risk, or that all website collection is passive. Before external/research claims, the project needs a documented target population, reference labels, calibration/validation protocol, and a passive collection architecture or a narrower description of its active behavior.

## Defense Reference: worked examples and likely questions

### CTCI worked example

Take `tech_confidence=80`, `avg_cvss=8`, `critical_cve_count=1`, `exploit_availability=50`, `security_header_exposure=20`, `evidence_reliability=80`, and `attribution_confidence=70`.

- Normalized components: `0.80`, `0.80`, `1-exp(-1/5)=0.18127`, `0.50`, `0.20`, `0.80`, `0.70`.
- Raw weighted sum: `0.80*.18 + 0.80*.20 + 0.18127*.18 + 0.50*.16 + 0.20*.10 + 0.80*.10 + 0.70*.08 = 0.65063`.
- Reliability multiplier: `0.5 + 0.5*0.80 = 0.90`.
- Final: `round(0.65063*0.90*100,2) = 58.56`, class **Medium**.

This is an arithmetic example, not calibration evidence.

### Attack Surface Score worked example

Take 5 visible headers, 50 framework exposure, 60 server exposure, 40 version exposure, 30 cookie leakage, 50% security headers present, and 30 allowed-method risk.

- Visible-header component: `1-exp(-5/10)=0.39347`.
- Normalized other components: `0.50,0.60,0.40,0.30,0.50,0.30`.
- Weighted sum: `0.39347*.12 + 0.50*.18 + 0.60*.18 + 0.40*.18 + 0.30*.12 + 0.50*.12 + 0.30*.10 = 0.45722`.
- Final: `round(45.722,2)=45.72`, class **Moderate**.

Missing or invalid required input produces unavailable, not a lower or default score.

### PTSI worked example

Three eligible passive groups with agreement `90`, completeness `66.67`, consistency `80`, stability `85`:

- `round(90*.40 + 66.67*.25 + 80*.20 + 85*.15) = round(82.2675) = 82`.
- Class: **High** (`>=75`).

Only caller-supplied observations with `source_id`, `collection_mode="passive"`, and a technology/value are eligible. HTTP, TLS, socket, and Nmap observations cannot enter PTSI. Live PTSI remains unavailable until explicit passive evidence is supplied.

### PILA worked examples

- Certificate with 0 or fewer remaining days: severity **High**, confidence **High**.
- Certificate with 15 remaining days: severity **Medium**, confidence **Medium**.
- CAA unavailable because DNS collection failed: finding severity **Informational**, confidence **Low**.
- Visible CNAME to a known edge/CDN provider: edge finding severity **Informational**, confidence **Medium**, and possible-origin finding severity **Low**, confidence **Low**.

PILA has no numeric aggregate. It is a collection-status and rule-finding report, not a calibrated infrastructure-risk score.

### CWE/Academic/Risk examples

- CWE finding with rule base `60`, 3 evidence matches, and 2 taint matches: confidence `60 + min(40,24) + min(20,10)=94`; High-impact risk uses `75*.45 + 94*.35 + min(100,104)*.20 = 33.75+32.9+20=86.65`, rounded to **87**.
- Academic score for 3 findings: `100-(3*10)=70`, grade **Average**.
- Random Forest with `cwe_count=3` can demonstrate the HAND-AUTHORED training result for the HIGH/MEDIUM region, but it has not been empirically calibrated or independently validated.

### Patch priority example

A target-attributable CVE with CVSS 8.3, no CISA/known-exploit flag: **Patch Within 7 Days**. The same CVE in CISA KEV or marked exploited: **Patch Immediately**. Unknown CVSS: **Needs Review (CVSS Unknown)**.

## Likely supervisor questions and defensible answers

| Likely question | Defensible answer |
|---|---|
| Is the project strictly passive? | The default authorized assessment is not passive. A separate Strict Passive mode suppresses target interactions, but has no configured metadata sources and therefore produces no target metric. Describe each mode separately. |
| Are the weights scientifically derived? | No. The repository contains heuristic design rationales but no calibration experiment or empirical validation supporting CTCI, Attack Surface, or PTSI weights. |
| Can CTCI predict a real vulnerability probability? | No. It is a 0–100 deterministic heuristic index for threat-confidence communication, not a calibrated probability. |
| Why are NVD/CISA results not called confirmed vulnerabilities? | The code retains candidate/reference/applicability provenance. Target applicability and attribution must be established separately; external catalog membership does not prove the target runs or is affected by the item. |
| Why does CTCI have a reliability multiplier and also a reliability component? | Both are implemented deliberately; the evidence reliability appears in the weighted raw sum and again by scaling the entire raw index. This is part of the documented heuristic and must not be presented as independent corroboration. |
| What happens to missing data? | CTCI has legacy function defaults, while Attack Surface returns unavailable. PTSI returns insufficient evidence for fewer than two eligible passive groups. PILA reports unavailable/partial statuses and fixed findings only from available metadata. The app is required not to invent values. |
| What is empirically validated in this repository? | Deterministic formulas, boundary behavior, input/missingness handling, integration preservation, and 366 offline tests. It does not contain independent benchmark calibration or a held-out real-world risk dataset. |
| Is Nmap exploitation? | No. The implementation executes Nmap reconnaissance phases and parses XML; it contains no exploitation or payload execution. It may still be active probing and therefore is outside strict passive scope. |
| What is PILA? | Public Infrastructure and Lightweight Assessment: TLS/DNS/Certificate-Transparency metadata plus fixed categorical findings. It has no aggregate score and must not have one inferred. |
| Can static CWE findings establish exploitable vulnerabilities? | No. They are pattern/taint heuristics with fixed confidence/risk rules and need manual/security validation. |
| Is the Random Forest scientifically validated? | No. It is an 11-row synthetic demonstration model, retrained in-process with one feature. It is not a validated operational predictor. |

## Final decision record

### 1. Implementation correctness and regression readiness

- **Decision: READY for implementation/regression handoff.**
- Complete deterministic offline suite: **366 passed, 1 warning**.
- The warning is an existing scikit-learn feature-name warning in the Random Forest compatibility test, not a test failure.
- Repository outbound-network guard remained enabled and no external attempt escaped the suite.
- No live target scan was performed in this validation environment.
- Remaining implementation Critical issues: **none identified**.
- Remaining implementation High issues: **none identified**.
- One warning-level compatibility issue remains: pass feature names or otherwise eliminate the sklearn validation warning before claiming a warning-free suite.

### 2. Methodological and academic defense readiness

- **Decision: CONDITIONALLY READY, not fully ready for calibrated-risk or strictly-passive claims.**
- Mathematically deterministic formulas are documented and regression-pinned.
- The project may defensibly claim a non-destructive/non-intrusive web security assessment and heuristic explainability.
- It must not claim strictly passive operation, calibrated probability, universal accuracy, or empirically validated predictive performance without further data and studies.
- Remaining methodological High issues:
  1. CTCI/Attack Surface/PTSI weights, transformations, and thresholds are heuristic and empirically uncalibrated.
  2. Random Forest is trained on an 11-row hand-authored dataset with no held-out or real-world validation.
  3. PILA and thesis terminology use “passive” despite direct TLS, DoH, CT, HTTP, and raw-socket/network observations; scope language must use the corrected classification.
  4. Static CWE confidence/risk and provider/ETRE labels remain rule-driven, not empirical vulnerability-confidence estimates.
- Remaining implementation changes: none required by this closure; only live-authorized testing and future calibration studies can address the methodological issues.

## Current repository-wide correction addendum (2026-12-08)

The source has since received targeted integrity changes; the earlier test totals above describe an earlier snapshot and do not validate these later edits. CTCI retains its formula but now emits per-component observed/effective/default/source/status details and a provisional completeness policy. Attack Surface retains its full-evidence requirement and reports input-level completeness/source state. ASEC counts explicit source families for agreement, retains stage history, and exposes raw/unique/duplicate/stage counts. EASAE separates verification strength from assessment confidence, preserves missing verification strength as unavailable, and handles public robots/sitemap resources as informational. Attribution UI distinguishes not-evaluated states from a completed no-missing-indicators evaluation. PILA parses UTC certificate dates and distinguishes valid empty DNS/CT results from failed or unavailable queries. The UI separates Strict Passive from Authorized Non-Intrusive mode; Strict Passive has no connected third-party provider and therefore yields unavailable target metrics.

The historical environment result above was superseded by the final runtime closure addendum below. The prior test total does not describe the final tested source.

## Final runtime closure addendum (2026-12-08)

The final source was tested under an isolated Python 3.13.3 environment installed from the existing unpinned `requirements.txt`. Full offline regression result: **387 passed, 1 warning**. The warning is scikit-learn's existing feature-name compatibility warning in the Random Forest smoke test. The network guard blocked non-local traffic throughout pytest; the controlled fixture used loopback only.

Scoring corrections preserved the existing CTCI and Attack Surface formulas. Missing verification scores remain `None`; no evidence defaults to a numeric zero. ASEC's agreement counts explicit provenance families, not its discovery/verification stages. Duplicate observations retain stage-specific URL, timestamp, and response context while remaining one unique observation. EASAE verification strength and heuristic assessment confidence remain distinct, and public robots/sitemap resources remain informational.

No formula calibration, held-out validation, or empirical performance claim is established by these tests. The Random Forest remains a small synthetic demonstration model. Score outputs must continue to be described as deterministic heuristics, not calibrated probabilities. Strict Passive remains unavailable for target-specific findings until an actual passive provider is configured.

## Canonical result failure-path audit addendum (2026-12-09)

No scoring formula, component weight, threshold, or scoring-module behavior was changed in this audit. CTCI, PTSI, PILA, ASEC, EASAE, and the other score/evidence mechanisms remain as previously documented.

### Root cause -> correction -> regression

| Root cause | Correction | Regression evidence |
|---|---|---|
| A report/dashboard exception could bypass result finalization, and generic stage labels obscured whether evidence was collected. | Finalization now runs independently in a `finally` path, retains partial evidence and structured errors, and resolves open stages into the canonical state vocabulary. URL syntax is checked before target interaction; Strict Passive remains no-target-request. | The loopback AppTest scan regression raises a controlled dashboard/report exception and asserts a finalized canonical result with collected evidence and stage states. |
| The caller treated a truthy thesis failure wrapper as success. | Overall thesis status is derived from the returned status and orchestration stage map; failure details are retained. | The same regression injects a thesis bridge error and asserts `thesis_pipeline` is `failed`, never `completed`. |

### Validation boundaries

- **Module-level fixture:** `tests/test_authorized_local_scan_fixture.py` manually calls local modules and finalizes a result; it is not an actual UI scan.
- **Actual Streamlit UI scan:** `tests/test_live_scan_ui_regression.py` clicks the scan button against loopback with authorization confirmed, external intelligence mocked, Nmap disabled, and failure injection enabled.
- **Full offline regression:** **391 passed, 0 failed, 0 skipped**, with one existing scikit-learn feature-name warning; the pytest outbound-network guard remained active.
- **External live-target testing:** not run. No calibration, universal detection, or target applicability claim follows from these checks.

This addendum does not approve implementation freeze. The methodological limitations in this audit remain.

## NVD / KEV input provenance addendum (2026-12-09)

This intelligence audit made **no change** to any score formula, weight, threshold, or risk-predictor behavior. The CTCI input guard still aggregates CVSS and critical counts only from records explicitly marked target-attributable; the NVD integration currently leaves returned records at `applicability="unknown"`, so keyword/CPE reference rows do not alter those aggregates. CISA KEV exact-ID membership is retained as a separate evidence annotation and is not used to infer applicability or silently change CTCI.

NVD's source CVSS version and score, publication/modification dates, CWE IDs, references, raw record, and CPE range criteria are now retained for review. NVD CPE criteria are not a local range-matching result: no reliable observed target CPE/version evaluator is implemented. The UI must continue to distinguish reference candidates from target-attributable records. The CISA catalog's version/date and freshness state also remain provenance metadata, not a score.

Regression evidence: `tests/test_nvd_ctci_integrity.py`, `tests/test_final_audit_corrections.py`, and `tests/test_live_intelligence_validation_opt_in.py`; full offline run **400 passed** with one existing scikit-learn feature-name warning. Live API validation on 2026-12-09 was unavailable (`SSLError` from both official endpoints); it provides no live score/input evidence. See `VALIDATION_REPORT.md` for the separate result.
