# Targeted Mathematical Second Pass

Audit date: 2026-12-10

Scope: targeted mathematical and methodological verification of the current workspace implementation. This pass did not modify application code, tests, UI, formulas, weights, thresholds, or configuration.

No public websites, public NVD/CISA endpoints, external DNS, or public Nmap targets were contacted.

## 1. Sources inspected

### Technology confidence

- `cve_engine.py::_calculate_confidence`
- `cve_engine.py::calculate_confidence`
- `cve_engine.py::_count_independent_matched_indicators`
- `cve_engine.py::match_technology_signatures`
- `cve_engine.py::_detect_technologies`
- `xcti_engine.py::build_technology_attribution_report`
- `app.py::render_adaptive_confidence_engine`

### PTSI

- `xcti_engine.py::_normalize_ptsi_token`
- `xcti_engine.py::_collect_ptsi_tokens`
- `xcti_engine.py::_calculate_ptsi_source_agreement`
- `xcti_engine.py::_calculate_ptsi_evidence_completeness`
- `xcti_engine.py::_calculate_ptsi_evidence_consistency`
- `xcti_engine.py::_calculate_ptsi_detection_stability`
- `xcti_engine.py::build_passive_threat_stability_index`

### Evidence reliability and CTCI

- `xcti_engine.py::_build_evidence_matrix_rows`
- `xcti_engine.py::evaluate_evidence_reliability`
- `xcti_engine.py::compute_ctci`
- `app.py::run_live_ctci_assessment`
- `app.py` Evidence Reliability UI and dashboard/export sections
- `xcti_engine.py::build_research_dashboard`

### Verification aggregation

- `attack_surface_evidence_correlator.py::correlate_attack_surface`
- `attack_surface_evidence_correlator.py::_merge_observation`
- `attack_surface_evidence_correlator.py::_is_duplicate_observation`
- `attack_surface_evidence_correlator.py::_observation_fingerprint`
- `attack_surface_evidence_correlator.py::_calculate_verification_score`
- `attack_surface_evidence_correlator.py::_finalize_object`
- `exposure_verification_engine.py::_score_from_evidence`

### Offline tests inspected or run

- `tests/test_scoring_audit_formulas.py`
- `tests/test_attack_surface_evidence_correlator.py`
- `tests/test_universal_scan_scenarios.py`
- `tests/test_fingerprint_confidence_integrity.py`
- `tests/test_final_integration_closure.py`

## 2. Technology confidence

### Exact profile-confidence formula

`cve_engine.py::_calculate_confidence` starts at zero and adds:

| Indicator | Nominal contribution |
|---|---:|
| Usable server banner | 20 |
| Server version | 15 |
| Technologies | `min(25, 8 * number_of_technology_entries)` |
| Frameworks | `min(15, 7 * number_of_framework_entries)` |
| WAF | 10 |
| CDN | 8 |
| Reverse proxy | 5 |
| TLS certificate present | 7 |
| Advanced headers | `min(10, 2 * number_of_present_advanced_headers)` |
| Detection methods | `min(10, number_of_detection_methods)` |
| Final | `min(score, 100)` |

The nominal maxima sum to:

`20 + 15 + 25 + 15 + 10 + 8 + 5 + 7 + 10 + 10 = 125`.

Therefore, 125 is the maximum sum before clamping. The maximum attainable reported score after clamping is 100.

There is no scientific source-level rationale for these exact nominal weights in the implementation. The code only documents practical indicator contributions. The UI describes this as heuristic scan confidence and technology attribution coverage. No empirical or academic calibration artifact is present in the source code.

### Representative combinations

Deterministic results from `_calculate_confidence`:

| Fixture | Calculation | Result |
|---|---|---:|
| Banner only | `20` | 20 |
| Banner + version + one technology + frameworks list + TLS + two headers + two detection methods | `20+15+8+7+7+4+2` | 63 |
| All listed indicator types with saturated lists | `20+15+24?` | 100 after clamp |

The all-indicators fixture used three technologies, three frameworks, WAF, CDN, reverse proxy, TLS, six advanced headers, and six detection methods:

`20 + 15 + min(25,24) + min(15,21) + 10 + 8 + 5 + 7 + min(10,12) + min(10,6)`

`=20+15+24+15+10+8+5+7+10+6=120`, clamped to `100`.

Other combinations reach 100 earlier:

- Excluding only the smallest categories can still reach 100.
- Once the pre-clamp sum reaches 100, every additional indicator contribution has no reported effect.
- The clamp therefore creates saturation from score 100 onward and prevents the nominal 125 total from being interpretable as a percentage scale.

For example, the pre-clamp range 100-125 maps entirely to the output value 100.

### Indicator correlation

The profile-confidence implementation does not prove source independence:

- Technologies are counted by list length.
- Frameworks are counted by list length.
- Advanced headers are counted by count.
- Detection methods are counted by count.
- Banner, technologies, frameworks, headers, TLS, CDN, WAF, and reverse-proxy fields can derive from the same HTTP response or one correlated processing stage.
- No provenance deduplication occurs inside `_calculate_confidence`.

The result is therefore a coverage score, not an empirically calibrated probability or necessarily a count of independent evidence sources.

A separate signature confidence function exists:

`round(independent matched indicators / total indicators * 100)`.

In `_count_independent_matched_indicators`, repeated HTTP fields such as `server_header` and `response_headers` are deduplicated. A representative test with two matched fields gave `20/100`, not `40/100`, confirming that this signature path avoids one known repeated-field inflation.

However, the `_calculate_confidence` profile aggregate above does not perform that provenance-level independence check for every category.

### Methodological conclusion

The 125%-sum and clamp are implementation behavior, not a calibration requirement. The score can be defended only as a deterministic heuristic with saturation clearly disclosed. It should not be described as an empirically calibrated confidence percentage.

## 3. PTSI independence

### Formula

For eligible passive observations:

`Agreement = round(100 * dominant frequency / number of unique source-ID tokens)`

`Completeness = round(100 * min(number of unique source-ID tokens, 3) / 3)`

`Consistency = round(100 * dominant frequency / number of unique source-ID tokens)`

`Stability = round(100 * dominant frequency / number of unique source-ID tokens)` when at least two unique eligible groups exist.

Final:

`PTSI = round(0.40*Agreement + 0.25*Completeness + 0.20*Consistency + 0.15*Stability)`

Weights sum to 100%.

### Token and source grouping

Eligibility requires:

- `item.collection_mode == "passive"`
- A non-empty `source_id`
- A technology token normalized from `technology` or `value`

Entries are stored in a dictionary keyed by `source_id`.

Consequences:

- Duplicate `source_id` entries do not add observations; the later eligible entry overwrites the earlier token.
- Missing observations are omitted.
- Active HTTP/TLS/raw socket/Nmap evidence is excluded.
- Agreement, consistency, and stability use the same dominant-frequency numerator and the same denominator.
- Agreement and consistency are mathematically identical for every valid input.
- Stability has the same numerator/denominator and is identical to agreement/consistency once the implementation passes its two-group minimum.

Only completeness uses a genuinely separate statistic. It depends on the number of unique source-ID tokens, capped at three.

### Deterministic examples

| Case | Eligible token map | Agreement | Completeness | Consistency | Stability | PTSI | Classification |
|---|---|---:|---:|---:|---:|---:|---|
| All three agree: A=Nginx, B=Nginx, C=Nginx | `{a:Nginx,b:Nginx,c:Nginx}` | 100 | 100 | 100 | 100 | 100 | Excellent Stability |
| Two agree, one differs: A=Nginx, B=Nginx, C=Apache | `{a:Nginx,b:Nginx,c:Apache}` | 67 | 100 | 67 | 67 | 75 | High Stability |
| Three distinct: A=Nginx, B=Apache, C=IIS | `{a:Nginx,b:Apache,c:Iis}` | 33 | 100 | 33 | 33 | 50 | Low Stability |
| Duplicate source ID: A=Nginx, A=Apache, B=Nginx | `{a:Apache,b:Nginx}` | 50 | 67 | 50 | 50 | 54 | Low Stability |
| Missing one observation: A=Nginx | `{a:Nginx}` | 100 | 33 | 100 | unavailable | None | Insufficient Evidence |
| No observations | `{}` | unavailable | 0 | unavailable | unavailable | None | Insufficient Evidence |

Intermediate two-versus-one calculation:

`0.40*67 + 0.25*100 + 0.20*67 + 0.15*67 = 75.0`.

Three-distinct calculation:

`0.40*33 + 0.25*100 + 0.20*33 + 0.15*33 = 49.75`, rounded to `50`.

Duplicate-ID calculation:

`0.40*50 + 0.25*67 + 0.20*50 + 0.15*50 = 54.25`, reported as `54` by integer round.

### Double/triple counting

Yes. The same dominant-frequency statistic is effectively used in agreement, consistency, and stability. It appears three times with weights totaling `40%+20%+15%=75%`.

For a 3-observation input, the formula is not mathematically independent across four components:

- agreement and consistency always equal;
- stability equals the same value when the score is complete;
- completeness is the only independent numerator/denominator pair.

The fixed completeness denominator of three is consistently applied and is explicitly a design choice, not an empirically derived baseline.

### Methodological conclusion

PTSI should be described as a compact heuristic stability summary, not as a scientifically independent combination of four evidence dimensions. It can be academically defended only if the thesis discloses that agreement, consistency, and stability are repeated formulations of dominant frequency and that completeness is an explicit design penalty.

## 4. Evidence reliability and CTCI

### Matrix formula

The Evidence Reliability Matrix classifies seven category rows:

- Reliable: 1 point
- Partial: 0.5 point
- Weak: 0 points but remains an available category
- Missing or unusable: excluded from available categories

Matrix formula:

`reliability_pct = 100 * (Reliable count + 0.5*Partial count) / available category count`

Coverage:

`100 * available category count / total category count`

No matrix value is converted to the CTCI `evidence_reliability` input.

### Live data flow

The live CTCI path is:

1. `cve_engine.profile_universal_website` produces a fingerprint containing `confidence_score`, technologies, headers, TLS, and detection layers.
2. The fingerprint returned by normal profile collection does not contain an `evidence_reliability` field.
3. `app.py::run_live_ctci_assessment` reads `fingerprint.get("evidence_reliability")`.
4. It adds `evidence_reliability` to CTCI evidence only if that key is non-`None`.
5. `xcti_engine.compute_ctci` receives the evidence mapping.
6. When absent, `compute_ctci` applies its default `50`.
7. Separately, `build_technology_attribution_report` calls `evaluate_evidence_reliability(fingerprint)` to create a matrix.
8. The matrix is exported/displayed as a separate visualization object.

No call in the normal fingerprint construction path assigns `evidence_reliability` from `matrix.reliability_pct`.

This is a confirmed data-flow inconsistency:

- Matrix reliability and CTCI reliability are independent calculations/values.
- The matrix can report a computed 0-100 value while CTCI receives 50 or an externally supplied key.
- CTCI's live evidence path does not derive its multiplier/component from the matrix percentage.
- UI Evidence Reliability can show `Unavailable/None` while the CTCI breakdown internally uses the effective default of 50.

### CTCI double use

If normalized reliability is `x = evidence_reliability / 100`, CTCI uses:

`raw += 0.10*x`

and:

`final = 100 * clamp(raw*(0.5+0.5*x),0,1)`

This is the same underlying value used twice:

- once as a 10% weighted component;
- once as a global multiplier in `[0.5,1.0]`.

For example, holding all other normalized components fixed:

| Reliability | Weighted component | Multiplier | Effect |
|---:|---:|---:|---|
| 0% | 0.00 | 0.50 | Strongest reduction |
| 50% | 0.05 | 0.75 | Moderate reduction |
| 100% | 0.10 | 1.00 | No multiplier reduction |

At reliability 50, the evidence component contributes 5 points pre-multiplier and every weighted point is then multiplied by 0.75.

The implementation explicitly documents this in `compute_ctci` and `explain_confidence_calculation`. The UI also says CTCI is a weighted sum adjusted by evidence reliability and the report exposes adjusted contributions. The matrix UI says it is visualization-only and does not affect CTCI.

No contradictory formula is present in the CTCI code, but the normal live data flow fails to synchronize matrix and CTCI reliability. This can mislead users who infer that the matrix percentage is the CTCI reliability input.

### Smallest correction if one were needed

No correction was implemented. The smallest consistent correction would be one explicit policy decision:

- derive CTCI `evidence_reliability` from the matrix percentage and mark it observed, or
- retain CTCI's separate input and label the matrix and CTCI reliability as distinct metrics.

It would also require an explicit UI/export label that they are not the same value. This is a data-flow/design correction, not a change to CTCI weights or formula.

## 5. Verification aggregation

### Exact aggregate

`_calculate_verification_score(observations)` scans observations, ignores `None`, rejects boolean/non-numeric/non-integer/out-of-range values, and returns:

`int(sum(numeric_integer_scores) / number_of_available_numeric_scores)`

It is an arithmetic mean of available scores. Missing scores do not contribute to the denominator.

### Deduplication path

The pipeline:

1. Normalizes discovery observations.
2. Normalizes verification observations.
3. Calls `_merge_observation` for each item.
4. Builds an observation fingerprint.
5. `_is_duplicate_observation` compares endpoint/final URL/status/title/redirect/content type/source family.
6. Exact matches merge stage history and update the existing verification fields instead of appending a second observation.
7. `_finalize_object` passes the resulting deduplicated `observations` list to `_calculate_verification_score`.

Therefore, exact duplicates are not normally averaged as separate observations in the correlator pipeline. The duplicate count is incremented and retained in verification summary.

### Deterministic fixtures

Direct helper result for three observations:

`[70,70,None] -> 35`? The test with `[70,0,None]` produces `35`.

For exact repeated 70 values without correlation:

`[70,70,70] -> 70`.

No inflation in that case because the mean of equal values is unchanged.

For independent scores:

`[70,90] -> 80`.

In the correlator duplicate fixture, two discovery entries plus one verification entry had raw count 3 and unique count 1, duplicate count 2, and independent source-family count 1. The resulting observations list contains one unique item, so the mean is not inflated by the two discovery duplicates.

### Independent versus duplicate observations

An independent observation is only distinguishable here through the fingerprint fields:

- requested/final resource;
- status code;
- title;
- redirect;
- content type;
- source family.

Processing stage and timestamp are deliberately excluded from the duplicate fingerprint. This is appropriate for discovery+verification merging.

Timestamp and verification evidence text are also excluded from the fingerprint. Two observations with the same identity, source family, and response fields are therefore treated as duplicates even if their verification evidence wording or collection timestamps differ.

The pipeline does not guarantee a globally accurate source-family identity if inputs omit `source_family`; both normalize to `direct_http`. In that case, genuinely separate HTTP observations with the same response fingerprint will merge rather than become independent corroboration. This is not proven to inflate the mean: merging may instead reduce or suppress independent count. It can, however, select/update verification fields and can conceal source diversity.

### Confirmed implementation defects

No confirmed exact-duplicate inflation defect was found in the correlator pipeline.

The direct `_calculate_verification_score` helper itself will average duplicates if it is called with a raw list; it has no deduplication responsibility. It is safe only under callers that provide correlated/deduplicated observations. The main pipeline guarantees exact-fingerprint merging before calling it.

### Methodological limitation

The arithmetic mean can still give an equal weight to:

- two separate response observations;
- discovery and verification stages;
- two source families;
- or observations with different but not duplicate fingerprints.

Source-family diversity is tracked separately, but it is not used to weight or cap `_calculate_verification_score`.

This may inflate confidence or produce a misleading mean if an identical underlying response is not captured by the fingerprint due to missing/incorrect source-family or changed fields. It remains a methodological limitation unless provenance evidence proves independent observations.

No formula change is requested or implemented.

## 6. Academic defensibility

The current design can be defended academically only as a transparent, deterministic, heuristic thesis framework:

- all formulas and thresholds are source-visible;
- missing evidence is generally distinct from false/zero;
- PTSI and technology confidence are explicitly described as heuristic;
- exact duplicate evidence is removed in the verification correlator;
- CTCI and attack-surface scores do not claim calibrated probability;
- UI/export code preserves several status and breakdown fields.

It cannot be defended as calibrated measurement or independent-source aggregation:

- Technology confidence nominal weights sum to 125 and saturate at 100;
- PTSI repeats the dominant-frequency statistic across three components;
- CTCI reliability is not synchronized with the evidence-matrix percentage in normal live collection;
- verification means do not prove source independence beyond recorded provenance;
- no empirical calibration data or validation dataset for the weights/thresholds was found.

The smallest necessary correction is not formula redesign but disclosure and data-flow consistency:

1. choose and document whether Evidence Reliability Matrix and CTCI reliability are same or distinct values;
2. if distinct, label both independently in UI and exports;
3. if intended to be same, explicitly derive CTCI reliability from the matrix using a documented, observed status;
4. maintain the existing CTCI weights, formula, PTSI formula, and verification formula if no redesign is requested.

No such correction was implemented.

## 7. Relevant test results

Command:

`.\.venv_runtime_audit\Scripts\python.exe -m pytest -q tests/test_scoring_audit_formulas.py tests/test_attack_surface_evidence_correlator.py tests/test_universal_scan_scenarios.py`

Result:

- 76 passed
- 0 failed
- 0 skipped
- 4.95 seconds

Additional deterministic Python fixture checks were run for:

- Technology confidence: banner-only, partial, all-indicator cases
- PTSI: all-agree, 2-versus-1, three-distinct, duplicate source ID, missing, and no observations
- Verification mean: duplicate 70 values and independent 70/90 values
- Evidence matrix: server banner/HTTP evidence case

No public or external network guards or endpoints were used in these checks.

## 8. Not inspected or tested

Not inspected as live services:

- public websites;
- public NVD or CISA endpoints;
- external DNS providers;
- public Nmap targets.

Not changed:

- application code;
- test code;
- UI;
- scoring formulas;
- weights;
- thresholds;
- configuration.
