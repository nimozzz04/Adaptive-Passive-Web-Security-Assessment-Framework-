# Scoring Defense Reference

Audit date: 2026-12-08

This document is a concise defense summary. Exact source behavior, missing-data behavior, and limitations take precedence over UI labels. No formula or weight below is scientifically calibrated unless the repository contains an empirical study; the repository contains no such study for project-authored weights.

## Verified inventory

**Top-level mechanism count: 25.** The repository audit documents all 25 in `SCORING_METHODOLOGY_AUDIT.md`. Rule families and fixed categorical rules are counted as mechanisms even where they produce no aggregate score.

| # | Mechanism | Exact rule/formula | Defense-safe interpretation |
|---|---|---|---|
| 1 | CTCI | `100*clamp(raw*(0.5+0.5*evidence_reliability/100),0,1)`, where `raw=sum(component/normalizer*weight)`, weights 18/20/18/16/10/10/8, critical count is `1-exp(-count/5)`. | Provisional heuristic 0–100, not probability. |
| 2 | Attack Surface | `100*sum(weight*normalized_exposure)`; weights 12/18/18/18/12/12/10. Visible headers use `1-exp(-count/10)`; security-header component is `1-present_pct/100`. | Higher means more exposure; heuristic, uncalibrated. |
| 3 | PTSI | `round(40% agreement +25% completeness+20% consistency+15% stability)`. Completeness=`min(distinct_groups,3)/3*100`; stability agreement requires two groups. | Technology stability only; unavailable below two eligible passive groups. |
| 4 | Evidence Reliability | `(Reliable+0.5*Partial)/available_categories*100`; coverage=`available/7*100`. Missing/unavailable excluded from denominator. | Quality and coverage are separate; not a scan-reliability percentage. |
| 5 | Exposure verification | General score=`clamp(20+15*n-(15 if conflict),0,100)` plus fixed branch rules. | Verification-strength label, not calibrated risk. |
| 6 | Correlated verification score | Mean of valid available integer scores, floored by integer division; no/invalid scores remain unavailable. Agreement uses independent source families, not stages; conflict forces LOW. | Aggregate of upstream verification heuristics. |
| 7 | EASAE confidence/priority | If verification strength exists: confidence starts from it, HIGH +5, MEDIUM -5, LOW/other -10, conflict -10, clamp 0–100, no evidence=0. Missing strength gives unavailable confidence and Unknown priority. | Explainable, uncalibrated heuristic; shown separately from verification strength. |
| 8 | CWE confidence/risk | Confidence=`clamp(rule_base+min(40,8*evidence_matches)+min(20,5*taint_matches),10,100)`. Risk=`round(.45*impact+.35*confidence+.20*min(100,confidence+10))`; impact 95/75/55/35/20/50. | Static/taint rule heuristic, not CVSS or exploitability. |
| 9 | Academic Security | `clamp(100-10*CWE_count,0,100)`; grades ≥90 Excellent, ≥75 Good, ≥60 Average, else Poor. | Formulaic educational metric, not empirical security grade. |
| 10 | Heuristic scan confidence | Banner 20; server version 15; technologies up to 25; frameworks up to 15; WAF 10; CDN 8; reverse proxy 5; TLS 7; advanced headers up to 10; detection methods up to 10; cap 100. | Fingerprint completeness heuristic, not independent probability. |
| 11 | Technology Attribution | Duplicated evidence families `/` raw configured indicators `*100`, rounded; no match/total=Unknown. | Signature coverage heuristic, not calibrated probability. |
| 12 | Provider confidence | Explicit provider evidence is labeled fixed `High`. | Edge/provider attribution only. |
| 13 | ETRE | Seven static conditions/rules: one CDN/proxy rule High; CSP/HSTS/missing version/modern TLS rules Medium. HSTS/CSP missing require observed HTTP evidence. | Categorical evidence transition interpretation, not severity/confidence calibration. |
| 14 | Source-language confidence | Language candidate points and fixed floors; final cap 100; no candidate Unknown/10. | Code-language identification heuristic. |
| 15 | Nmap port/evidence confidence | High/Medium/Low/Very Low from service/product/version fields; evidence quality 0–4 fields => Very Low to Very High. | Evidence completeness, not vulnerability confidence. |
| 16 | Nmap scan reliability | Success High, Partial Medium, Timeout/Failed Low, Skipped/Unknown Unknown. | Operational status, not numeric evidence reliability. |
| 17 | Random Forest risk | 100 trees, `random_state=42`, one feature `cwe_count`, 11 hand-authored rows; exception→UNKNOWN. | Demonstration model; no held-out/real-world validation or calibration. |
| 18 | Finding/technology ranking | CWE by severity then descending confidence/CWE/text; technology candidates by indicator count/confidence. | Deterministic ordering, not a separate risk score. |
| 19 | Patch priority | Target-attributable CVE: CISA/known exploit/CVSS≥9 Immediate; ≥7 7 days; ≥4 30 days; <4 Monitor; unknown CVSS review. | Rule-based operational triage, no empirical calibration. |
| 20 | False-positive gate | If evidence confidence <40 and target CVE list is non-empty, use guarded/mapping-restricted handling. | Policy cutoff, not a probability. |
| 21 | CVE aggregate summaries | Mean valid target-attributable CVSS 0–10; critical count is count of valid scores≥9. Unknown/reference records excluded. | Source-CVSS summary; no independent applicability inference. |
| 22 | Generic normalize_score | `(value-min)/(max-min)*100`, clamp, round 2; `max<=min`→0. | Helper, not separate live score. |
| 23 | Static CWE severity/rule ranking | CRITICAL/HIGH/MEDIUM/LOW fixed rule labels; pattern-only findings retain severity but no CVSS; sort CRITICAL→LOW. | Source-pattern triage, not confirmed exploitability. |
| 24 | AMVVE status | Conflict precedence; Verified when agreement≥2, evidence≥2, supporting-source diversity≥2; otherwise partial/metadata/insufficient/unknown rules. | Repository evidence-integrity status, not calibrated confidence. |
| 25 | PILA findings/status | No aggregate. Rule findings: certificate ≤0/1–30 days; SAN count/sensitivity; CT subdomains; SPF; DMARC; CAA; edge/provider. Status Completed if no source errors, Partial if errors and findings, Failed if errors and no findings. | Rule-based public-infrastructure observations, not an aggregate risk score. |

## Exact key implementation locations

- CTCI, Attack Surface, technology attribution, evidence reliability, patch priority, PTSI: `xcti_engine.py`
- PILA: `pila_engine.py`
- CWE/static source analysis: `cve_engine.py`
- Exposure verification: `exposure_verification_engine.py`
- Correlation: `attack_surface_evidence_correlator.py`
- AMVVE: `amvve.py`
- EASAE: `explainable_attack_surface_assessment_engine.py`
- Random Forest/academic score: `risk_predictor.py`
- Nmap: `modules/nmap_recon.py`
- UI integration: `app.py`

## CTCI worked check

Example: tech=80, CVSS=8, critical count=1, exploit=50, header exposure=20, evidence reliability=80, attribution=70.

Normalized critical=`1-exp(-1/5)=0.18127`.

`raw=0.80*.18+0.80*.20+0.18127*.18+0.50*.16+0.20*.10+0.80*.10+0.70*.08=0.65063`.

Multiplier=`0.5+0.5*.80=.90`.

Final=`round(.65063*.90*100,2)=58.56`, classified **Medium**.

## Attack Surface worked check

Example: visible headers 5; framework 50; server 60; version 40; cookie 30; security headers present 50; method risk 30.

Header component=`1-exp(-5/10)=.39347`.

`score=100*(.39347*.12+.50*.18+.60*.18+.40*.18+.30*.12+.50*.12+.30*.10)=45.72`, classified **Moderate**.

## PTSI worked check

With 3 distinct eligible passive groups and agreement=90, completeness=66.67, consistency=80, stability=85:

`round(.40*90+.25*66.67+.20*80+.15*85)=82`, classified **High Stability**.

Only explicitly tagged `passive_evidence` is eligible. Live PTSI is normally unavailable.

## Likely supervisor questions

**Are the weights empirical?** No. CTCI, Attack Surface, PTSI, CWE, Academic, and EASAE weights/thresholds are project-defined heuristics.

**Can CTCI be called a probability?** No. It is a deterministic 0–100 index.

**Why does CTCI penalize evidence reliability twice?** It has evidence reliability as a weighted component and as an entire-score multiplier: `raw*(0.5+0.5*evidence_reliability)`. The audit reports this as an overlapping design, not independent corroboration.

**Is PTSI passive?** PTSI itself accepts only explicitly tagged passive observations. HTTP/TLS/raw socket/Nmap evidence is excluded. The UI has an explicit Strict Passive mode, but no passive metadata provider is configured in this snapshot, so PTSI and other target metrics are unavailable in that mode. The default authorized assessment is not passive.

**Are NVD/CISA findings confirmed target vulnerabilities?** No. They remain candidates/reference intelligence until target applicability and attribution are established.

**Is PILA a score?** No. It emits categorical findings and a collection status only.

**Is the Random Forest validated?** No. The 11-row hand-authored dataset has no independent held-out evaluation.

**What happens with missing evidence?** CTCI uses legacy defaults; Attack Surface returns unavailable; PTSI requires two passive groups; PILA reports partial/failed collection; CWE and AMVVE report incomplete evidence explicitly. Synthetic default values must not be presented as observed facts.

**What is the verdict?** Scoring arithmetic is internally testable and several mechanisms are documented, but the project is not ready for calibrated-risk, universal-accuracy, or strictly-passive thesis claims.

## Current source correction note (2026-12-08)

Later edits add observed/effective/default CTCI component details without changing the formula, preserve missing Attack Surface components as unavailable, base ASEC agreement on independent source families rather than processing stages, split EASAE verification strength from heuristic assessment confidence, and classify public `robots.txt`/`sitemap.xml` as informational resources. Current tests are not verified: Python compileall passed for changed files, but pytest is unavailable in the configured interpreter and importing `app.py` is blocked by missing pandas. Do not use earlier test totals as validation of these changes.
