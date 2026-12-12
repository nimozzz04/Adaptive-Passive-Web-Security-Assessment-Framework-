from app import build_xcti_evidence_payload
from thesis_orchestrator import ThesisAnalysisContext, orchestrate_analysis


def test_context_creation_handles_target_and_partial_evidence():
    context = ThesisAnalysisContext(target_url="https://example.com", passive_evidence=[{"source": "passive_http", "value": "X-Frame-Options"}])

    assert context.target_url == "https://example.com"
    assert context.target_host == "example.com"
    assert len(context.passive_evidence) == 1
    assert context.collection_methods == {}


def test_orchestrate_analysis_handles_dict_list_none_nested_and_malformed_evidence():
    result = orchestrate_analysis(
        target_url="https://example.com",
        passive_evidence={"source": "pila", "category": "headers", "value": "X-Frame-Options: DENY"},
        banner_evidence=[{"source": "cve_engine", "value": "Apache"}],
        technology_evidence=None,
        nmap_evidence=[None, object(), {"status": "FAILED", "error": "nmap not installed"}],
        cve_evidence=[{"source": "cve_engine", "value": "CVE-2023-25690"}],
        cwe_evidence=object(),
    )

    assert result.context.target_host == "example.com"
    assert len(result.normalized_evidence) >= 3
    assert result.context.passive_evidence[0]["metadata"]["source_module"] == "pila"
    assert result.stage_status["evidence_collection"] in {"COMPLETED", "PARTIAL"}


def test_provenance_and_raw_evidence_are_preserved():
    payload = {
        "source": "xcti_engine",
        "collection_method": "passive",
        "timestamp": "2026-08-01T00:00:00Z",
        "value": "CTCI",
        "confidence": 0.84,
    }

    result = orchestrate_analysis(target_url="https://example.com", xcti_evidence=payload)

    evidence_item = result.context.xcti_evidence[0]
    assert evidence_item["raw"] == payload
    assert evidence_item["metadata"]["source_module"] == "xcti_engine"
    assert evidence_item["metadata"]["collection_method"] == "passive"
    assert evidence_item["metadata"]["target"] == "https://example.com"
    assert evidence_item["metadata"]["confidence"] == 0.84


def test_error_isolation_keeps_passive_evidence_when_nmap_or_cve_fail():
    result = orchestrate_analysis(
        target_url="https://example.com",
        passive_evidence=[{"source": "passive_http", "value": "server: nginx"}],
        nmap_evidence={"status": "FAILED", "error": "nmap not available"},
        cve_evidence={"status": "FAILED", "error": "cve lookup failed"},
    )

    assert any(item["metadata"]["source_module"] == "passive_http" for item in result.context.passive_evidence)
    assert result.stage_status["correlation"] in {"COMPLETED", "PARTIAL"}
    assert any(entry["component"] in {"nmap", "cve"} for entry in result.errors)


def test_pipeline_contracts_run_attack_surface_pipeline_when_context_is_available():
    discovery_results = {
        "security_resources": [{"url": "https://example.com/robots.txt", "subcategory": "robots.txt", "status_code": 200, "title": "Robots"}],
        "administrative_surfaces": [{"url": "https://example.com/admin", "subcategory": "/admin", "status_code": 200, "title": "Admin"}],
    }
    verification_results = {
        "verified_security_resources": [{
            "url": "https://example.com/robots.txt",
            "subcategory": "robots.txt",
            "verification_status": "Verified",
            "verification_score": 80,
            "verification_evidence": ["robots.txt directives present"],
        }],
        "verified_admin_surfaces": [{
            "url": "https://example.com/admin",
            "subcategory": "/admin",
            "verification_status": "Verified",
            "verification_score": 85,
            "verification_evidence": [
                "login form detected",
                "admin keywords present",
                "credential fields detected",
                "authentication keywords present",
            ],
        }],
    }

    result = orchestrate_analysis(
        target_url="https://example.com",
        attack_surface_evidence={"discovery_results": discovery_results, "verification_results": verification_results},
    )

    assert result.attack_surface_correlation is not None
    assert result.explainable_assessment is not None
    assert result.stage_status["attack_surface_correlation"] == "COMPLETED"
    assert result.stage_status["assessment"] == "COMPLETED"
    assert result.attack_surface_correlation["correlation_summary"]["total_objects"] == 2
    assessments = {item["resource"].rsplit("/", 1)[-1]: item for item in result.explainable_assessment["assessments"]}
    assert assessments["robots.txt"]["assessment_status"] != "Confirmed"
    assert assessments["robots.txt"]["resource_classification"] == "public_informational_resource"
    assert assessments["admin"]["assessment_status"] == "Confirmed"


def test_missing_resource_probes_do_not_reach_attack_surface_assessment(monkeypatch):
    import thesis_orchestrator

    monkeypatch.setattr(
        thesis_orchestrator,
        "run_adaptive_discovery",
        lambda target: {
            "security_resources": [],
            "administrative_surfaces": [],
            "developer_interfaces": [],
            "framework_evidence": [],
            "identity_exposure": [],
            "configuration_exposure": [],
            "probe_results": [
                {
                    "url": f"{target}/robots.txt",
                    "original_url": f"{target}/robots.txt",
                    "status_code": 404,
                    "reachable": True,
                    "resource_exists": False,
                    "resource_existence": "not_found",
                }
            ],
        },
    )
    monkeypatch.setattr(
        thesis_orchestrator,
        "verify_discovered_surface",
        lambda discovery, target: {
            "verified_security_resources": [],
            "verified_admin_surfaces": [],
            "verified_developer_interfaces": [],
            "verified_framework_evidence": [],
            "verified_identity_exposure": [],
            "verification_summary": {"total_verified": 0},
        },
    )

    result = orchestrate_analysis(target_url="https://example.com")

    assert result.discovery_result["security_resources"] == []
    assert result.discovery_result["probe_results"][0]["resource_existence"] == "not_found"
    assert result.attack_surface_correlation["attack_surface_objects"] == []
    assert result.explainable_assessment["assessments"] == []


def test_missing_data_does_not_generate_fake_findings():
    result = orchestrate_analysis(target_url=None, passive_evidence=None, banner_evidence=None)

    assert result.normalized_evidence == []
    assert result.correlated_evidence == []
    assert result.repository_result is None
    assert result.stage_status["normalization"] == "SKIPPED"
    assert result.stage_status["correlation"] == "SKIPPED"


def test_stage_statuses_capture_skipped_and_failed_states():
    result = orchestrate_analysis(target_url="https://example.com", passive_evidence=[{"source": "passive_http", "value": "ok"}])

    assert result.stage_status["evidence_collection"] == "COMPLETED"
    assert result.stage_status["normalization"] == "COMPLETED"
    assert result.stage_status["correlation"] == "COMPLETED"
    assert result.stage_status["repository"] in {"COMPLETED", "SKIPPED"}


def test_build_xcti_evidence_payload_preserves_structured_thesis_contract():
    payload = build_xcti_evidence_payload(
        fingerprint={"target": "https://example.com", "technologies": ["nginx"], "technology": "nginx", "confidence_score": 80},
        ctci_score=72.3,
        attack_score=64.2,
        ctci_breakdown={"score": 72.3, "level": "High"},
        attack_breakdown={"score": 64.2, "level": "High"},
        tech_report={
            "detected_technology": "nginx",
            "origin_technology": "nginx",
            "origin_version": "1.25",
            "framework": "nginx",
            "technology_confidence": 80,
            "attribution_confidence_label": "High",
            "evidence_sources": ["banner", "headers"],
            "conflict_status": "No direct conflict detected",
            "reliability_summary": "Strong",
            "confidence": 80,
            "conflict_analysis": {"rows": [{"source": "banner"}]},
        },
        etree_report={"rule_interpretations": [{"rule_id": "version_hidden"}]},
        ptsi_report={"score": 61, "classification": "Moderate"},
        conflicts={"conflict_detected": False, "conflicts": []},
        timeline_events=[{"step": "banner observed"}],
    )

    assert payload["ctci_score"] == 72.3
    assert payload["attack_surface_score"] == 64.2
    assert payload["technology_attribution"]["detected_technology"] == "nginx"
    assert payload["technology_candidates"] == ["nginx"]
    assert payload["supporting_evidence"] == ["banner", "headers"]
    assert payload["ctci"]["score"] == 72.3
    assert payload["etre"]["rule_interpretations"][0]["rule_id"] == "version_hidden"
    assert payload["ptsi"]["score"] == 61
    assert payload["provenance"]["source_module"] == "xcti_engine"
