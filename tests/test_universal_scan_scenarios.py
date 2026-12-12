"""Deterministic offline regressions for generic website scan scenarios."""

import pytest

import app
import cve_engine
import xcti_engine


@pytest.fixture(params=[
    {"name": "other CDN", "headers": {"Server": "AkamaiGHost", "Via": "1.1 edge"}},
    {"name": "reverse proxy", "headers": {"Server": "envoy", "Via": "1.1 proxy"}},
    {"name": "WAF layer", "headers": {"Server": "Apache/2.4.58", "X-WAF": "ModSecurity"}, "detected_waf": "ModSecurity"},
    {"name": "hidden banner", "headers": {"Content-Type": "text/html"}, "body_samples": ["<html><title>Site</title></html>"]},
    {"name": "conflicting signals", "headers": {"Server": "Apache/2.4.58"}, "body_samples": ["<meta name='generator' content='nginx'>"]},
    {"name": "incomplete response", "headers": {}, "layer_results": [{"status": "inconclusive"}]},
    {"name": "missing TLS", "headers": {"Server": "Caddy"}, "tls_certificate": {"present": False}},
    {"name": "no cookies or HTML metadata", "headers": {"Server": "Microsoft-IIS/10.0"}},
    {"name": "multiple redirects", "headers": {"Server": "nginx/1.26.1"}, "redirect_chain": [
        {"status_code": 301, "url": "https://www.example.invalid/"},
        {"status_code": 302, "url": "https://app.example.invalid/"},
        {"status_code": 200, "url": "https://app.example.invalid/home"},
    ]},
    {"name": "unknown technology and version", "headers": {"Server": "mystery/0.0"}},
    {"name": "insufficient evidence", "headers": {}, "layer_results": []},
    {"name": "multiple layers", "headers": {"Server": "Apache/2.4.58", "CF-Ray": "offline-fixture"}, "detected_cdn": "Cloudflare", "raw_socket_banner": "Server: Apache/2.4.58"},
])
def website_fixture(request):
    data = dict(request.param)
    data.pop("name")
    return data


def test_offline_scenario_fixtures_preserve_evidence_structure(website_fixture):
    evidence = cve_engine.collect_multi_source_evidence(fingerprint=website_fixture)
    matches = cve_engine.match_technology_signatures(evidence)
    report = cve_engine.generate_confidence_report(
        evidence=evidence, signature_matches=matches, fingerprint=website_fixture
    )

    assert isinstance(evidence["available_sources"], list)
    assert report["status"] in {"detected", "unknown", "origin_hidden"}
    for match in matches.values():
        assert match["matched_count"] == len(match["matched_indicators"])
        assert match["total_indicators"] == match["matched_count"] + len(match["missing_indicators"])


@pytest.mark.parametrize(
    ("server", "expected"),
    [
        ("Apache/2.4.58", "Apache"),
        ("nginx/1.26.1", "Nginx"),
        ("Caddy", "Caddy"),
        ("Microsoft-IIS/10.0", "IIS"),
    ],
)
def test_direct_origin_server_fixtures_are_detected_generically(server, expected):
    technologies, _, versions, _, version_evidence = cve_engine._detect_technologies(
        {"Server": server}, "", []
    )

    assert expected in technologies
    if "/" in server:
        assert versions[expected]
        assert version_evidence[expected]["source"] == "HTTP Headers"
    else:
        assert expected not in versions


def test_edge_only_fixture_does_not_become_origin_technology():
    fingerprint = {
        "server_banner": "cloudflare",
        "headers": {"Server": "cloudflare", "CF-Ray": "offline-fixture"},
        "technology": "Unknown",
        "detected_cdn": "Cloudflare",
    }

    report = xcti_engine.build_technology_attribution_report(fingerprint)

    assert report["visible_edge_layer"] != "Unknown"
    assert report["origin_technology"] == "Hidden / Not directly visible"
    assert report["technology_confidence"] is None
    assert report["attribution_confidence_label"] == "Unknown"


def test_explicit_origin_and_edge_remain_separate_layers():
    fingerprint = {
        "server_banner": "Apache/2.4.58",
        "server_version": "2.4.58",
        "technology": "Apache",
        "technologies": ["Apache"],
        "headers": {"Server": "Apache/2.4.58", "CF-Ray": "offline-fixture"},
        "detected_cdn": "Cloudflare",
    }

    report = xcti_engine.build_technology_attribution_report(fingerprint)

    assert report["visible_edge_layer"] != "Unknown"
    assert report["origin_technology"] == "Apache"
    assert report["origin_version"] == "2.4.58"


def test_origin_confidence_does_not_copy_generic_scan_confidence():
    report = xcti_engine.build_technology_attribution_report({
        "server_banner": "Apache/2.4.58",
        "technology": "Apache",
        "confidence_score": 97,
        "headers": {"Server": "Apache/2.4.58"},
    })

    assert report["technology_confidence"] != 97
    assert report["technology_confidence_basis"].startswith("matched indicator coverage")


def test_incomplete_http_response_does_not_claim_security_headers_missing():
    report = xcti_engine.build_evidence_transition_reasoning_report({
        "layer_results": [{"layer": "HTTPS GET", "status": "inconclusive"}],
    })

    assert not {"hsts_missing", "csp_missing", "missing_security_headers"}.intersection(
        item["rule_id"] for item in report["rule_interpretations"]
    )
    assert any("HSTS: Unknown" in fact for fact in report["observed_facts"])


def test_successful_empty_http_response_can_report_observed_missing_headers():
    report = xcti_engine.build_evidence_transition_reasoning_report({
        "headers": {},
        "layer_results": [{"layer": "HTTPS GET", "status": "success", "status_code": 200}],
    })

    rule_ids = {item["rule_id"] for item in report["rule_interpretations"]}
    assert "hsts_missing" in rule_ids
    assert "csp_missing" in rule_ids


def test_active_http_fields_are_not_admitted_to_passive_ptsi():
    fingerprint = {
        "server_banner": "nginx/1.26.1",
        "headers": {"Server": "nginx/1.26.1"},
        "adaptive_evidence": {
            "server_header": "nginx/1.26.1",
            "response_headers": "Server: nginx/1.26.1",
            "html_text": "Welcome to nginx",
        },
    }

    tokens = xcti_engine._collect_ptsi_tokens(fingerprint, fingerprint["adaptive_evidence"])
    assert tokens == {}
    assert xcti_engine._calculate_ptsi_source_agreement(
        fingerprint, fingerprint["adaptive_evidence"]
    ) is None


def test_repeated_http_indicators_count_as_one_confidence_source():
    signature_match = {
        "matched_count": 2,
        "total_indicators": 5,
        "matched_indicators": [
            {"Source": "server_header", "Observed Value": "Apache/2.4.58"},
            {"Source": "response_headers", "Observed Value": "Server: Apache/2.4.58"},
        ],
    }

    assert cve_engine.calculate_confidence(signature_match) == 20


def test_unknown_cvss_is_not_placed_in_monitor_priority():
    result = xcti_engine.patch_priority_summary([{
        "cve_id": "CVE-2025-12345",
        "applicability": "target-attributable",
        "score": None,
    }])

    assert result["summary"]["Needs Review (CVSS Unknown)"] == 1
    assert result["summary"]["Monitor"] == 0


def test_unknown_applicability_is_not_reported_as_reference_cve():
    dashboard = xcti_engine.build_research_dashboard({
        "cve_list": [{"cve_id": "CVE-2025-12345", "score": 8.0, "applicability": "unknown"}],
        "fingerprint": {},
    })

    assert dashboard["metrics"]["reference_cves"] == 0
    assert dashboard["metrics"]["unclassified_cves"] == 1


def test_unvalidated_static_cve_rows_are_not_shown_as_intelligence():
    assert app.LOCAL_CVE_INTELLIGENCE == {}


def test_missing_http_evidence_is_not_scored_as_absent_security_headers(monkeypatch):
    monkeypatch.setattr(cve_engine, "fetch_nvd_data_structured", lambda *args, **kwargs: {
        "status": "empty", "records": [], "complete": True,
    })

    _, evidence, _, breakdown = app.run_live_ctci_assessment(
        "apache", False, {"layer_results": [{"status": "inconclusive"}]}
    )

    assert "security_header_exposure" not in evidence
    assert "security_header_exposure" in breakdown["formula_defaults_applied"]
    assert breakdown["raw_components"]["header_exposure"] is None


def test_evidence_reliability_counts_cannot_exceed_available_categories():
    matrix = xcti_engine.evaluate_evidence_reliability({
        "server_banner": "nginx/1.26.1",
        "headers": {"Server": "nginx/1.26.1"},
    })

    assert matrix["matched_sources"] <= matrix["available_sources"]
    assert matrix["total_sources"] == len(matrix["rows"])
    assert 0 <= matrix["coverage_pct"] <= 100
    usable = [row for row in matrix["rows"] if row["Status"] in {"Reliable", "Partial", "Weak"}]
    points = sum(1 if row["Status"] == "Reliable" else 0.5 if row["Status"] == "Partial" else 0 for row in usable)
    assert matrix["reliability_pct"] == round(points / len(usable) * 100, 2)


def test_confidence_explanation_does_not_assign_fake_source_contributions():
    explanation = xcti_engine.build_confidence_explanation({
        "confidence_score": 45,
        "server_banner": "nginx/1.26.1",
        "headers": {"Server": "nginx/1.26.1"},
    })

    assert explanation["final_confidence"] == 45
    assert explanation["confidence_type"] == "heuristic, not empirically calibrated"
    assert all(row["Contribution"] == "Not included" for row in explanation["rows"])
    assert "not a calibrated probability" in explanation["note"]


def test_ptsi_breakdown_reconciles_to_rounded_score():
    report = xcti_engine.build_passive_threat_stability_index({
        "server_banner": "nginx/1.26.1",
        "headers": {"Server": "nginx/1.26.1"},
        "tls_certificate": {"present": True, "subject": "example.invalid"},
        "raw_socket_banner": "nginx/1.26.1",
        "layer_results": [{"status": "success", "status_code": 200}],
        "passive_evidence": {
            "certificate_transparency": {"source_id": "ct-log", "collection_mode": "passive", "technology": "nginx"},
            "public_dns_record": {"source_id": "passive-dns", "collection_mode": "passive", "technology": "nginx"},
        },
    })

    contributions = sum(row["Contribution"] for row in report["components"])
    assert round(contributions) == report["score"]
    assert "not scientifically calibrated" in report["calculation_notes"]


def test_ptsi_excludes_active_probe_and_nmap_evidence():
    report = xcti_engine.build_passive_threat_stability_index({
        "server_banner": "nginx/1.26.1",
        "headers": {"Server": "nginx/1.26.1"},
        "tls_certificate": {"present": True, "subject": "nginx"},
        "raw_socket_banner": "nginx/1.26.1",
        "nmap_evidence": {"status": "success", "banner": "nginx"},
        "passive_evidence": {
            "first_copy": {"source_id": "same-feed", "collection_mode": "passive", "technology": "nginx"},
            "duplicate_copy": {"source_id": "same-feed", "collection_mode": "passive", "technology": "nginx"},
        },
    })

    assert report["score"] is None
    assert "Nmap are excluded" in report["calculation_notes"]


def test_ptsi_is_unavailable_without_two_technology_evidence_groups():
    report = xcti_engine.build_passive_threat_stability_index({
        "headers": {"Content-Type": "text/html"},
        "layer_results": [{"status": "success", "status_code": 200}],
    })

    assert report["score"] is None
    assert report["status"] == "insufficient_evidence"
    assert report["classification"] == "Insufficient Evidence"


def test_static_cwe_rule_matches_do_not_claim_cvss_scores():
    findings = app.run_static_cwe_rules(
        "SELECT * FROM accounts WHERE name + input; eval(user); open('../secret')"
    )

    assert {finding["CWE ID"] for finding in findings} == {"CWE-89", "CWE-94", "CWE-22"}
    assert all(finding["Score"] is None for finding in findings)
    assert all("CVSS not calculated" in finding["Score Basis"] for finding in findings)


def test_score_contributions_reconcile_to_final_scores():
    ctci_score, ctci = xcti_engine.compute_ctci({
        "tech_confidence": 80,
        "avg_cvss": 7.5,
        "critical_cve_count": 2,
        "exploit_availability": 40,
        "security_header_exposure": 30,
        "evidence_reliability": 70,
        "attribution_confidence": 75,
    })
    attack_score, attack = xcti_engine.compute_attack_surface({
        "visible_headers_count": 3,
        "framework_exposure": 50,
        "server_exposure": 40,
        "version_exposure": 30,
        "cookie_leakage": 20,
        "security_headers_present_pct": 50,
        "allowed_methods_risk": 25,
    })

    assert round(sum(ctci["adjusted_contributions"].values()), 2) == ctci_score
    assert round(sum(attack["weighted_contributions"].values()), 2) == attack_score


@pytest.mark.parametrize("component", [
    "tech_confidence",
    "avg_cvss",
    "critical_cve_count",
    "exploit_availability",
    "security_header_exposure",
    "evidence_reliability",
    "attribution_confidence",
])
def test_ctci_each_component_increases_score_from_zero(component):
    zero = {
        "tech_confidence": 0,
        "avg_cvss": 0,
        "critical_cve_count": 0,
        "exploit_availability": 0,
        "security_header_exposure": 0,
        "evidence_reliability": 0,
        "attribution_confidence": 0,
    }
    raised = dict(zero)
    raised[component] = 10 if component != "critical_cve_count" else 1

    baseline, _ = xcti_engine.compute_ctci(zero)
    changed, _ = xcti_engine.compute_ctci(raised)
    assert changed > baseline
