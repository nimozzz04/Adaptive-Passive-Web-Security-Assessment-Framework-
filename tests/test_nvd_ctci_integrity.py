import requests

import cve_engine
import app
import thesis_orchestrator
import pytest
import time


@pytest.fixture(autouse=True)
def _disable_nvd_rate_limit_wait(monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda _seconds: None)


def _response(status_code=200, payload=None):
    response = type("Response", (), {})()
    response.status_code = status_code
    response.json = lambda: payload
    return response


def test_structured_nvd_success_normalizes_unique_valid_records(monkeypatch):
    payload = {
        "totalResults": 2,
        "vulnerabilities": [
            {"cve": {"id": "CVE-2024-12345", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]}}},
            {"cve": {"id": "CVE-2024-12345", "metrics": {}}},
        ],
    }
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload=payload))

    result = cve_engine.fetch_nvd_data_structured("apache")

    assert result["status"] == "partial"
    assert result["complete"] is False
    assert result["total_results"] == 2
    assert result["received_count"] == 2
    assert len(result["records"]) == 1
    assert result["records"][0]["cve_id"] == "CVE-2024-12345"
    assert result["records"][0]["score"] == 7.5
    assert "source_record" in result["records"][0]


def test_structured_nvd_success_empty_is_distinct(monkeypatch):
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload={"totalResults": 0, "vulnerabilities": []}))
    result = cve_engine.fetch_nvd_data_structured("unknown")
    assert result["status"] == "empty"
    assert result["complete"] is True
    assert result["records"] == []


def test_structured_nvd_classifies_transport_and_response_failures(monkeypatch):
    cases = [
        (lambda: requests.Timeout("private detail"), "timeout"),
        (lambda: _response(status_code=429, payload={}), "rate_limited"),
        (lambda: _response(status_code=500, payload={}), "http_error"),
        (lambda: requests.ConnectionError("private detail"), "network_error"),
        (lambda: requests.exceptions.SSLError("private detail"), "tls_error"),
    ]
    for outcome, expected in cases:
        def get(*args, _outcome=outcome, **kwargs):
            value = _outcome()
            if isinstance(value, BaseException):
                raise value
            return value
        monkeypatch.setattr(cve_engine.requests, "get", get)
        result = cve_engine.fetch_nvd_data_structured("apache")
        assert result["status"] == expected
        assert result["complete"] is False
        assert result["records"] == []
        assert "private detail" not in str(result)


def test_nvd_tls_failure_is_explicit_and_certificate_verification_stays_enabled(monkeypatch):
    captured = {}

    def failed_request(url, **kwargs):
        captured.update(url=url, kwargs=kwargs)
        raise requests.exceptions.SSLError("certificate verify failed")

    monkeypatch.setattr(cve_engine.requests, "get", failed_request)
    result = cve_engine.fetch_nvd_data_structured("apache")

    assert captured["kwargs"]["verify"] is True
    assert result["status"] == "tls_error"
    assert "verification failed" in result["error"]
    assert "certificate verify failed" not in result["error"]


def test_structured_nvd_classifies_malformed_and_partial_responses(monkeypatch):
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload={"unexpected": []}))
    assert cve_engine.fetch_nvd_data_structured("apache")["status"] == "malformed"
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload={"totalResults": 2, "vulnerabilities": []}))
    result = cve_engine.fetch_nvd_data_structured("apache")
    assert result["status"] == "partial"
    assert result["complete"] is False


def test_structured_nvd_uses_verified_tls_and_falls_back_from_invalid_cpe(monkeypatch):
    calls = []
    monkeypatch.setattr(cve_engine.requests, "get", lambda url, **kwargs: calls.append((url, kwargs)) or _response(payload={"totalResults": 0, "vulnerabilities": []}))

    cve_engine.fetch_nvd_data_structured("apache", is_cpe=True)

    assert calls[0][1]["params"] == {"keywordSearch": "apache", "startIndex": 0, "resultsPerPage": 2000}
    assert calls[0][1]["verify"] is True


def test_cve_id_and_cvss_normalization_edges(monkeypatch):
    payload = {"totalResults": 4, "vulnerabilities": [
        {"cve": {"id": "bad-id", "metrics": {}}},
        {"cve": {"id": "CVE-2024-4444", "metrics": {}}},
        {"cve": {"id": "CVE-2024-5555", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": "NaN"}}]}}},
        {"cve": {"id": "CVE-2024-6666", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10}}]}}},
    ]}
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload=payload))
    result = cve_engine.fetch_nvd_data_structured("apache")
    assert result["status"] == "partial"
    records = {item["cve_id"]: item for item in result["records"]}
    assert "BAD-ID" not in records
    assert records["CVE-2024-4444"]["score"] is None
    assert records["CVE-2024-5555"]["score"] is None
    assert records["CVE-2024-6666"]["score"] == 10.0


def test_cvss_numeric_boundaries_are_preserved(monkeypatch):
    payload = {"totalResults": 2, "vulnerabilities": [
        {"cve": {"id": "CVE-2024-1000", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 0}}]}}},
        {"cve": {"id": "CVE-2024-1001", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10}}]}}},
    ]}
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload=payload))
    result = cve_engine.fetch_nvd_data_structured("apache")
    assert [row["score"] for row in result["records"]] == [0.0, 10.0]


@pytest.mark.parametrize("invalid_score", [-0.01, 10.01])
def test_cvss_out_of_range_is_preserved_as_missing(monkeypatch, invalid_score):
    payload = {"totalResults": 1, "vulnerabilities": [
        {"cve": {"id": "CVE-2024-1111", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": invalid_score}}]}}}
    ]}
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload=payload))
    result = cve_engine.fetch_nvd_data_structured("apache")
    assert result["records"][0]["score"] is None


def test_malformed_json_is_explicit(monkeypatch):
    response = _response()
    response.json = lambda: (_ for _ in ()).throw(ValueError("bad json"))
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: response)
    assert cve_engine.fetch_nvd_data_structured("apache")["status"] == "malformed"


def test_valid_cpe_is_used_only_when_syntactically_valid(monkeypatch):
    calls = []
    monkeypatch.setattr(cve_engine.requests, "get", lambda url, **kwargs: calls.append(kwargs) or _response(payload={"totalResults": 0, "vulnerabilities": []}))
    cpe = "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
    cve_engine.fetch_nvd_data_structured(cpe, is_cpe=True)
    assert calls[0]["params"] == {"cpeName": cpe, "startIndex": 0, "resultsPerPage": 2000}


def test_escaped_cpe_components_are_valid(monkeypatch):
    calls = []
    monkeypatch.setattr(cve_engine.requests, "get", lambda url, **kwargs: calls.append(kwargs) or _response(payload={"totalResults": 0, "vulnerabilities": []}))
    cpe = r"cpe:2.3:a:foo\:bar:big\$money:1.0:*:*:en:*:*:*:*"
    cve_engine.fetch_nvd_data_structured(cpe, is_cpe=True)
    assert calls[0]["params"] == {"cpeName": cpe, "startIndex": 0, "resultsPerPage": 2000}


@pytest.mark.parametrize("query", [
    "apache",
    "nginx",
    "cpe:2.3:a:apache httpd:server:1.0:*:*:*:*:*:*:*",
    r"cpe:2.3:a:apache\q:server:1.0:*:*:*:*:*:*:*",
    "cpe:2.3:a:apache:server:1.0:*:*:*:*:*:*:*\\",
    "cpe:2.3:x:apache:server:1.0:*:*:*:*:*:*:*",
    "cpe:2.3:a:apache:server#1:1.0:*:*:*:*:*:*:*",
    "cpe:2.3:a:apache:server:1.0:*:*:english:*:*:*:*",
    "cpe:2.3:a:apache:server:1.0:*:*:*:*:*:*",
])
def test_invalid_cpe_components_fall_back_to_keyword_search(monkeypatch, query):
    calls = []
    monkeypatch.setattr(cve_engine.requests, "get", lambda url, **kwargs: calls.append(kwargs) or _response(payload={"totalResults": 0, "vulnerabilities": []}))
    cve_engine.fetch_nvd_data_structured(query, is_cpe=True)
    assert calls[0]["params"] == {"keywordSearch": query, "startIndex": 0, "resultsPerPage": 2000}


@pytest.mark.parametrize(("total", "records", "status", "complete"), [
    (2, 1, "partial", False),
    (1, 1, "success", True),
    (1, 2, "malformed", False),
])
def test_nvd_received_count_must_match_total_results(monkeypatch, total, records, status, complete):
    vulnerabilities = [
        {"cve": {"id": f"CVE-2024-{index:04d}", "metrics": {}}}
        for index in range(1, records + 1)
    ]
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload={"totalResults": total, "vulnerabilities": vulnerabilities}))
    result = cve_engine.fetch_nvd_data_structured("apache")
    assert result["status"] == status
    assert result["complete"] is complete
    assert result["received_count"] >= records
    assert len(result["records"]) == records


@pytest.mark.parametrize("payload", [
    {"vulnerabilities": [{"cve": {"id": "CVE-2024-12345", "metrics": {}}}]},
    {"totalResults": "1", "vulnerabilities": [{"cve": {"id": "CVE-2024-12345", "metrics": {}}}]},
    {"totalResults": True, "vulnerabilities": [{"cve": {"id": "CVE-2024-12345", "metrics": {}}}]},
])
def test_missing_or_invalid_total_results_is_malformed_and_preserves_received_count(monkeypatch, payload):
    monkeypatch.setattr(cve_engine.requests, "get", lambda *args, **kwargs: _response(payload=payload))
    result = cve_engine.fetch_nvd_data_structured("apache")
    assert result["status"] == "malformed"
    assert result["complete"] is False
    assert result["total_results"] is None
    assert result["received_count"] == 1
    assert len(result["records"]) == 1


def test_nvd_retrieves_every_page_and_keeps_record_fields_bound(monkeypatch):
    monkeypatch.setattr(cve_engine, "NVD_PAGE_SIZE", 2)
    calls = []

    def get(url, params, **kwargs):
        calls.append(dict(params))
        offset = params["startIndex"]
        items = [
            {"cve": {
                "id": f"CVE-2024-{index:04d}",
                "published": f"2024-01-0{index}T00:00:00.000",
                "lastModified": f"2024-02-0{index}T00:00:00.000",
                "descriptions": [{"lang": "en", "value": f"description {index}"}],
                "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "cvssData": {"version": "3.1", "baseScore": float(index), "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
                "weaknesses": [{"description": [{"lang": "en", "value": f"CWE-{index}"}]}],
                "configurations": [{"nodes": [{"cpeMatch": [{"criteria": f"cpe:2.3:a:vendor:product:{index}.*:*:*:*:*:*:*:*", "vulnerable": True, "versionEndExcluding": f"{index + 1}.0"}]}]}],
                "references": [{"url": f"https://example.invalid/{index}"}],
            }}
            for index in range(offset + 1, min(offset + 3, 5))
        ]
        return _response(payload={"totalResults": 4, "startIndex": offset, "resultsPerPage": 2, "vulnerabilities": items})

    monkeypatch.setattr(cve_engine.requests, "get", get)
    result = cve_engine.fetch_nvd_data_structured("CVE-2024-0001")
    assert [call["startIndex"] for call in calls] == [0, 2]
    assert calls[0]["cveId"] == "CVE-2024-0001"
    assert result["status"] == "success" and result["pagination_complete"] is True
    assert len(result["records"]) == 4
    first, second = result["records"][:2]
    assert first["description"] == "description 1" and first["score"] == 1.0
    assert first["published"].startswith("2024-01-01") and first["last_modified"].startswith("2024-02-01")
    assert first["cvss_version"] == "3.1" and first["cvss_source"] == "nvd@nist.gov"
    assert first["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert first["cvss_vectors"][0]["vector"] == first["cvss_vector"]
    assert first["cwe_ids"] == ["CWE-1"] and first["affected_cpe_matches"][0]["versionEndExcluding"] == "2.0"
    assert first["source_record"]["cve"]["configurations"] == first["configuration_tree"]
    assert first["references"] == ["https://example.invalid/1"]
    assert second["cve_id"] != first["cve_id"] and second["description"] == "description 2"


def test_nvd_api_key_is_sent_only_as_header_and_not_returned(monkeypatch):
    calls = []
    monkeypatch.setenv("NVD_API_KEY", "secret-test-value")
    monkeypatch.setattr(cve_engine.requests, "get", lambda url, **kwargs: calls.append(kwargs) or _response(payload={"totalResults": 0, "vulnerabilities": []}))
    result = cve_engine.fetch_nvd_data_structured("apache")
    assert calls[0]["headers"] == {"apiKey": "secret-test-value"}
    assert "secret-test-value" not in str(result)
    assert result["api_key_configured"] is True


def test_live_assessment_fetches_before_building_ctci_and_uses_current_records(monkeypatch):
    events = []
    evidence_seen = {}
    cpe = "cpe:2.3:a:vendor:product:2.5:*:*:*:*:*:*:*"
    record = {
        "cve_id": "CVE-2024-12345",
        "score": 9.5,
        "configuration_tree": [{
            "operator": "OR",
            "nodes": [{
                "operator": "OR",
                "cpeMatch": [{
                    "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                    "vulnerable": True,
                }],
            }],
        }],
    }
    attribution = {
        "candidate_product": "product",
        "candidate_version": "2.5",
        "product_confirmed": True,
        "version_confirmed": True,
        "product_evidence": [
            {"source": "inventory", "value": "product"},
            {"source": "package metadata", "value": "product"},
        ],
        "version_evidence": [
            {"source": "inventory", "value": "2.5"},
            {"source": "package metadata", "value": "2.5"},
        ],
        "target_cpes": [{
            "cpe": cpe,
            "evidence": [{"source": "inventory"}, {"source": "package metadata"}],
        }],
    }

    def fetch(query, is_cpe=False):
        events.append("fetch")
        return {"status": "success", "records": [record], "complete": True}

    def compute(evidence):
        events.append("compute")
        evidence_seen.update(evidence)
        return 42.0, {"score": 42.0, "level": "Medium"}

    monkeypatch.setattr(app.cve_engine, "fetch_nvd_data_structured", fetch)
    monkeypatch.setattr(app.xcti_engine, "compute_ctci", compute)
    result, evidence, score, breakdown = app.run_live_ctci_assessment(
        "apache", False, {
            "confidence_score": 80,
            "nvd_target_attribution": attribution,
        }
    )
    assert events == ["fetch", "compute"]
    assert evidence_seen["critical_cve_count"] == 1
    assert evidence_seen["avg_cvss"] == 9.5
    assert result["records"][0]["cve_id"] == record["cve_id"]
    assert result["records"][0]["applicability_status"] == "CONFIRMED_APPLICABLE"
    assert score == 42.0
    assert breakdown["status"] == "provisional"
    assert "exploit_availability" not in evidence


def test_unknown_applicability_is_not_aggregated(monkeypatch):
    record = {"cve_id": "CVE-2024-12345", "score": 10.0, "applicability": "unknown"}
    monkeypatch.setattr(app.cve_engine, "fetch_nvd_data_structured", lambda *args, **kwargs: {"status": "success", "records": [record], "complete": True})
    monkeypatch.setattr(app.xcti_engine, "compute_ctci", lambda evidence: (10.0, {"score": 10.0}))
    nvd, evidence, _, breakdown = app.run_live_ctci_assessment("generic", False, {})
    assert "avg_cvss" not in evidence
    assert "critical_cve_count" not in evidence
    assert breakdown["status"] == "provisional"
    assert "not confirmed" in breakdown["completeness_note"]
    assert nvd["status"] == "success"


def test_empty_search_does_not_claim_zero_vulnerabilities(monkeypatch):
    monkeypatch.setattr(app.cve_engine, "fetch_nvd_data_structured", lambda *args, **kwargs: {"status": "empty", "records": [], "complete": True})
    monkeypatch.setattr(app.xcti_engine, "compute_ctci", lambda evidence: (10.0, {"score": 10.0}))
    nvd, _, _, breakdown = app.run_live_ctci_assessment("generic", False, {})
    assert nvd["records"] == []
    assert nvd["status"] == "empty"
    assert breakdown["status"] == "provisional"
    assert "not confirmed" in breakdown["completeness_note"]


def test_new_scan_context_does_not_reuse_previous_records_or_score():
    previous = app.new_live_scan_result("https://old.example")
    previous["nvd"] = {"status": "success", "records": [{"cve_id": "CVE-2024-12345"}], "complete": True}
    previous["ctci"] = {"status": "complete", "score": 88.0}
    current = app.new_live_scan_result("https://new.example")
    assert current["target"] == "https://new.example"
    assert current["nvd"]["records"] == []
    assert current["ctci"] == {"status": "incomplete", "score": None}


def test_legacy_fetch_contract_remains_list_based(monkeypatch):
    monkeypatch.setattr(cve_engine, "fetch_nvd_data_structured", lambda *args, **kwargs: {"status": "network_error", "records": [], "complete": False})
    assert cve_engine.fetch_nvd_data("apache") == []


def test_missing_inputs_are_disclosed_as_formula_defaults_and_remain_provisional(monkeypatch):
    monkeypatch.setattr(app.cve_engine, "fetch_nvd_data_structured", lambda *args, **kwargs: {"status": "network_error", "records": [], "complete": False})
    nvd, evidence, score, breakdown = app.run_live_ctci_assessment("apache", False, {})
    assert "exploit_availability" not in evidence
    assert breakdown["status"] == "provisional"
    assert set(breakdown["formula_defaults_applied"]) == {
        "tech_confidence", "avg_cvss", "critical_cve_count", "exploit_availability",
        "security_header_exposure", "evidence_reliability", "attribution_confidence",
    }
    assert breakdown["raw_components"]["avg_cvss"] is None
    assert breakdown["raw_components"]["critical_count"] is None
    assert breakdown["raw_components"]["exploit_availability"] is None
    assert breakdown["component_details"]["tech_confidence"]["observed_value"] is None
    assert breakdown["component_details"]["tech_confidence"]["effective_value"] == 50.0
    assert breakdown["component_details"]["tech_confidence"]["default_applied"] is True
    assert breakdown["component_details"]["tech_confidence"]["contribution"] > 0
    assert breakdown["completeness_policy"]["status"] == "provisional"
    assert breakdown["completeness_policy"]["score_withheld"] is False
    assert round(sum(breakdown["adjusted_contributions"].values()), 2) == score
    assert "unverified" in breakdown["completeness_note"]
    assert nvd["status"] == "network_error"
    assert isinstance(score, float)


def test_ctci_status_and_defaults_survive_payload_and_thesis_bridge(monkeypatch):
    payload = app.build_xcti_evidence_payload(
        fingerprint={"target": "https://example.com"},
        ctci_score=37.5,
        ctci_breakdown={
            "score": 37.5,
            "level": "Low",
            "status": "provisional",
            "formula_defaults_applied": ["exploit_availability"],
            "nvd_status": "timeout",
        },
    )
    assert payload["ctci_score"] == 37.5
    assert payload["ctci_status"] == "provisional"
    assert payload["ctci_formula_defaults_applied"] == ["exploit_availability"]
    assert payload["ctci"]["status"] == "provisional"
    assert payload["ctci"]["level"] == "Provisional"
    assert payload["ctci"]["formula_defaults_applied"] == ["exploit_availability"]
    assert "not a calibrated risk probability" in payload["ctci"]["interpretation"]

    captured = {}
    monkeypatch.setattr(app.st, "session_state", {}, raising=False)
    monkeypatch.setattr(
        app,
        "run_thesis_integration",
        lambda target_url, evidence_map, **kwargs: captured.update(target=target_url, evidence=evidence_map, **kwargs) or {"ok": True},
    )
    app.run_thesis_runtime_bridge("https://example.com", xcti_payload=payload)
    stored = captured["evidence"]["xcti_evidence"][0]["value"]
    assert stored["ctci_status"] == "provisional"
    assert stored["ctci"]["status"] == "provisional"
    assert stored["ctci"]["breakdown"]["nvd_status"] == "timeout"


def test_payload_without_status_never_defaults_a_numeric_score_to_complete():
    payload = app.build_xcti_evidence_payload(ctci_score=12.0)
    assert payload["ctci_score"] == 12.0
    assert payload["ctci_status"] == "unknown"
    assert payload["ctci"]["status"] == "unknown"


def test_report_pipeline_retains_provisional_payload_status():
    payload = app.build_xcti_evidence_payload(
        target_url="https://example.com",
        ctci_score=12.0,
        ctci_breakdown={"score": 12.0, "status": "provisional", "level": "Very Low"},
    )
    report_result = thesis_orchestrator.orchestrate_analysis(
        target_url="https://example.com",
        xcti_evidence=payload,
    )
    retained = report_result.context.xcti_evidence[0]["raw"]
    assert retained["ctci_status"] == "provisional"
    assert retained["ctci"]["status"] == "provisional"
    assert retained["ctci"]["level"] == "Provisional"
