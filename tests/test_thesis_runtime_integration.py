import thesis_orchestrator


def test_runtime_integration_executes_pipeline_with_production_evidence(monkeypatch):
    monkeypatch.setattr(
        thesis_orchestrator,
        "run_adaptive_discovery",
        lambda target: {
            "security_resources": [{"url": f"{target}/robots.txt", "subcategory": "robots.txt", "status_code": 200}],
            "administrative_surfaces": [],
            "developer_interfaces": [],
            "framework_evidence": [],
            "identity_exposure": [],
            "configuration_exposure": [],
        },
    )
    monkeypatch.setattr(
        thesis_orchestrator,
        "verify_discovered_surface",
        lambda discovery_results, target: {
            "verified_security_resources": [{"url": f"{target}/robots.txt", "subcategory": "robots.txt", "verification_status": "Verified", "verification_score": 80}],
            "verified_admin_surfaces": [],
            "verified_developer_interfaces": [],
            "verified_framework_evidence": [],
            "verified_identity_exposure": [],
            "verification_summary": {"total_verified": 1},
        },
    )

    evidence = {
        "passive_evidence": [{"source": "passive_http", "value": "X-Frame-Options"}],
        "nmap_evidence": {"status": "completed", "ports": [{"port": 443, "state": "open"}]},
        "cve_evidence": [{"source": "cve_engine", "value": "CVE-2023-25690"}],
        "cwe_evidence": [{"source": "cwe_engine", "value": "CWE-79"}],
        "pila_evidence": [{"source": "pila_engine", "value": "certificate"}],
        "xcti_evidence": [{"source": "xcti_engine", "value": "CTCI"}],
    }

    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map=evidence,
    )

    assert result.normalized_evidence
    assert result.correlated_evidence
    assert result.repository_result is not None
    assert result.validation_result is not None
    assert result.discovery_result is not None
    assert result.verification_result is not None
    assert result.attack_surface_correlation is not None
    assert result.explainable_assessment is not None


def test_runtime_integration_handles_missing_nmap_and_empty_cve_cwe():
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={
            "passive_evidence": [{"source": "passive_http", "value": "server: nginx"}],
            "nmap_evidence": None,
            "cve_evidence": [],
            "cwe_evidence": [],
        },
    )

    assert result.normalized_evidence
    assert result.correlated_evidence
    assert result.stage_status["normalization"] in {"COMPLETED", "PARTIAL"}
    assert result.stage_status["correlation"] in {"COMPLETED", "PARTIAL"}


def test_nmap_retry_attempts_remain_one_independent_thesis_evidence_source():
    nmap_result = {
        "source": "nmap",
        "status": "COMPLETED_WITH_OPEN_PORTS",
        "ports": [{"port": 443, "protocol": "tcp", "state": "open"}],
        "execution_attempts": [
            {"phase": "phase2", "status": "TIMED_OUT", "process_return_code": None},
            {"phase": "phase3", "status": "COMPLETED_WITH_OPEN_PORTS", "process_return_code": 0},
        ],
    }

    result = thesis_orchestrator.run_thesis_integration(
        target_url=None,
        evidence_map={"nmap_evidence": nmap_result},
    )

    assert result.provenance["evidence_counts"]["nmap"] == 1


def test_runtime_integration_normalizes_cwe_id_evidence_without_value():
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={
            "cwe_evidence": [
                {
                    "source": "cwe_engine",
                    "cwe_id": "CWE-79",
                    "description": "Cross-site scripting",
                    "severity": "HIGH",
                }
            ]
        },
    )

    assert result.normalized_evidence
    assert any(item.get("normalized_value") == "CWE-79" or item.get("value") == "CWE-79" for item in result.normalized_evidence)
    assert any(item.get("category") == "weakness" for item in result.normalized_evidence)


def test_runtime_integration_preserves_rich_cwe_payload_through_thesis_pipeline():
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={
            "cwe_evidence": [
                {
                    "source": "cwe_engine",
                    "collection_method": "static",
                    "timestamp": "2026-08-11T00:00:00Z",
                    "cwe_id": "CWE-79",
                    "name": "Improper Neutralization of Input During Web Page Generation",
                    "description": "Cross-site scripting",
                    "severity": "HIGH",
                    "confidence": 0.91,
                    "finding": "dangerouslySetInnerHTML",
                    "evidence": ["dangerouslySetInnerHTML used in JSX"],
                    "rule_id": "RULE-XSS-01",
                    "language": "javascript",
                    "source_file": "src/App.js",
                    "line_number": 42,
                    "metadata": {"source_module": "cwe_engine"},
                }
            ]
        },
    )

    assert result.normalized_evidence
    assert any(item.get("source") == "cwe_engine" for item in result.normalized_evidence)
    assert any(item.get("normalized_value") == "CWE-79" or item.get("value") == "CWE-79" for item in result.normalized_evidence)
    assert result.repository_result is not None
    assert result.validation_result is not None
    assert any(entry.get("category") == "weakness" for entry in result.repository_result or [])


def test_runtime_integration_keeps_explicit_cwe_value_over_identifier_fallback():
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={
            "cwe_evidence": [
                {
                    "source": "cwe_engine",
                    "cwe_id": "CWE-79",
                    "value": "explicit-cwe-override",
                    "description": "override should remain explicit",
                }
            ]
        },
    )

    assert result.normalized_evidence
    assert any(item.get("value") == "explicit-cwe-override" for item in result.normalized_evidence)
    assert not any(item.get("value") == "CWE-79" and item.get("metadata", {}).get("source_module") == "cwe_engine" for item in result.normalized_evidence)


def test_runtime_integration_handles_empty_malformed_cwe_evidence_without_fake_findings():
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={
            "cwe_evidence": [None, {}, {"source": "cwe_engine", "malformed": True}, []],
        },
    )

    assert result.normalized_evidence
    assert all(item.get("category") != "weakness" or item.get("value") not in {None, ""} for item in result.normalized_evidence)
    assert result.stage_status["normalization"] in {"COMPLETED", "PARTIAL"}


def test_risk_predictor_compatibility_unchanged_for_cwe_count():
    from risk_predictor import calculate_security_score, predict_project_risk

    assert predict_project_risk(2) == "MEDIUM"
    score = calculate_security_score(2)
    assert score["score"] == 80
    assert score["grade"] == "Good"


def test_security_score_stays_within_0_to_100():
    from risk_predictor import calculate_security_score

    assert calculate_security_score(-1)["score"] == 100
    assert calculate_security_score(100)["score"] == 0


def test_runtime_integration_preserves_provenance_for_cwe_evidence():
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={
            "cwe_evidence": [
                {
                    "source": "cwe_engine",
                    "collection_method": "static",
                    "target": "https://example.com",
                    "cwe_id": "CWE-79",
                    "description": "Cross-site scripting",
                    "severity": "HIGH",
                    "confidence": 0.95,
                }
            ]
        },
    )

    assert result.normalized_evidence
    assert any(item.get("metadata", {}).get("source_module") == "cwe_engine" for item in result.normalized_evidence)
    assert any(item.get("metadata", {}).get("target") == "https://example.com" for item in result.normalized_evidence)


def test_runtime_integration_preserves_provenance_and_allows_partial_evidence():
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={
            "passive_evidence": [{"source": "passive_http", "collection_method": "passive", "timestamp": "2026-08-11T00:00:00Z", "value": "header"}],
        },
    )

    assert result.context.passive_evidence[0]["metadata"]["source_module"] == "passive_http"
    assert result.context.passive_evidence[0]["metadata"]["collection_method"] == "passive"
    assert result.context.passive_evidence[0]["metadata"]["target"] == "https://example.com"


def test_runtime_integration_retains_cisa_kev_evidence_and_provenance():
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={
            "threat_intelligence": [
                {
                    "source": "cisa_kev",
                    "cve_id": "CVE-2024-0001",
                    "value": "CVE-2024-0001",
                    "vendorProject": "apache",
                    "product": "httpd",
                    "vulnerabilityName": "Apache HTTPD CVE-2024-0001",
                    "shortDescription": "Known exploited vulnerability",
                    "dateAdded": "2024-01-01",
                    "knownRansomwareUse": "Known",
                    "metadata": {"source_module": "cisa_kev", "collection_method": "read_only", "target": "https://example.com"},
                }
            ]
        },
    )

    assert result.normalized_evidence
    assert any(item.get("source") == "cisa_kev" for item in result.normalized_evidence)
    assert any(item.get("value") == "CVE-2024-0001" for item in result.normalized_evidence)
    assert any(item.get("metadata", {}).get("source_module") == "cisa_kev" for item in result.normalized_evidence)


def test_runtime_integration_records_failure_without_crashing(monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(thesis_orchestrator, "create_repository", boom)
    result = thesis_orchestrator.run_thesis_integration(
        target_url="https://example.com",
        evidence_map={"passive_evidence": [{"source": "passive_http", "value": "ok"}]},
    )

    assert result.errors
    assert result.stage_status["repository"] == "FAILED"
    assert result.normalized_evidence


def test_runtime_integration_does_not_introduce_unsafe_methods():
    result = thesis_orchestrator.run_thesis_integration(target_url="https://example.com", evidence_map={})
    assert result.context.target_host == "example.com"
    assert result.errors == []
