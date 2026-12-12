from contextlib import nullcontext
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest
import requests

import app
import cve_engine
import xcti_engine
from attack_surface_evidence_correlator import correlate_attack_surface
from explainable_attack_surface_assessment_engine import build_explainable_attack_surface_assessment


class _JsonResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def _kev_record(**overrides):
    record = {
        "cveID": "CVE-2024-12345",
        "vendorProject": "Apache",
        "product": "HTTP Server",
        "shortDescription": "Remote code execution and buffer overflow in Apache HTTP Server.",
        "dateAdded": "2024-01-01",
        "knownRansomwareUse": "Unknown",
    }
    record.update(overrides)
    return record


def _kev_catalog(*records):
    return {
        "catalogVersion": "test-fixture",
        "dateReleased": datetime.now(timezone.utc).isoformat(),
        "count": len(records),
        "vulnerabilities": list(records),
    }


def test_kev_membership_does_not_invent_cvss_or_severity(monkeypatch):
    monkeypatch.setattr(
        app.requests,
        "get",
        lambda *args, **kwargs: _JsonResponse(payload=_kev_catalog(_kev_record())),
    )

    result = app.fetch_live_cisa_threat_feeds("apache")
    record = result["records"][0]

    assert result["status"] == "fresh"
    assert result["matches_found"] is True
    assert result["catalog_count"] == 1
    assert result["date_released"]
    assert record["KEV Status"] == "Known exploited"
    assert record["Source"] == "CISA KEV Catalog"
    assert record["Severity"] == "Unknown"
    assert record["CVSS Score"] is None
    assert app._normalize_kev_evidence(result["records"])[0]["known_exploited"] is True


def test_kev_preserves_separately_sourced_cvss_with_version(monkeypatch):
    record = _kev_record(cvss={
        "baseScore": 8.1,
        "severity": "High",
        "source": "NVD",
        "version": "3.1",
    })
    monkeypatch.setattr(
        app.requests,
        "get",
        lambda *args, **kwargs: _JsonResponse(payload=_kev_catalog(record)),
    )

    result = app.fetch_live_cisa_threat_feeds("apache")
    record = result["records"][0]
    normalized = app._normalize_kev_evidence(result["records"])[0]

    assert record["Severity"] == "High"
    assert record["CVSS Score"] == 8.1
    assert record["CVSS Source"] == "NVD"
    assert record["CVSS Version"] == "3.1"
    assert normalized["cvss_source"] == "NVD"
    assert normalized["cvss_version"] == "3.1"


def test_kev_keyword_matches_do_not_assign_severity(monkeypatch):
    monkeypatch.setattr(
        app.requests,
        "get",
        lambda *args, **kwargs: _JsonResponse(payload={
            **_kev_catalog(_kev_record(cvss=None))
        }),
    )

    record = app.fetch_live_cisa_threat_feeds("apache")["records"][0]
    assert "remote code execution" in record["Summary Description"].lower()
    assert record["Severity"] == "Unknown"
    assert record["CVSS Score"] is None


def test_kev_empty_and_failed_responses_are_distinguishable(monkeypatch):
    monkeypatch.setattr(
        app.requests,
        "get",
        lambda *args, **kwargs: _JsonResponse(payload=_kev_catalog()),
    )
    empty = app.fetch_live_cisa_threat_feeds("apache")
    assert empty["status"] == "fresh"
    assert empty["matches_found"] is False
    assert empty["records"] == []

    monkeypatch.setattr(
        app.requests,
        "get",
        Mock(side_effect=requests.Timeout("mocked timeout")),
    )
    failed = app.fetch_live_cisa_threat_feeds("apache")
    assert failed["status"] == "unavailable"
    assert failed["records"] == []
    assert failed["error"] == "Timeout"


def test_kev_catalog_rejects_invalid_ids_and_duplicate_rows(monkeypatch):
    payload = _kev_catalog(_kev_record(), _kev_record(cveID="cve-2024-12345"))
    monkeypatch.setattr(app.requests, "get", lambda *args, **kwargs: _JsonResponse(payload=payload))
    result = app.fetch_cisa_kev_catalog()
    assert result["status"] == "malformed"
    assert result["records"] == []
    assert "did not validate" in result["error"]


def test_kev_tls_failure_is_explicit_and_certificate_verification_stays_enabled(monkeypatch):
    captured = {}

    def failed_request(url, **kwargs):
        captured.update(url=url, kwargs=kwargs)
        raise requests.exceptions.SSLError("certificate verify failed")

    monkeypatch.setattr(app.requests, "get", failed_request)
    result = app.fetch_cisa_kev_catalog()

    assert captured["kwargs"]["verify"] is True
    assert result["status"] == "unavailable"
    assert result["transport_error"] == "tls_error"
    assert "verification failed" in result["error"]
    assert "certificate verify failed" not in result["error"]


def test_stale_kev_catalog_is_not_a_confirmed_negative(monkeypatch):
    import datetime as datetime_module

    now = datetime_module.datetime.now(datetime_module.timezone.utc)
    old = (now - datetime_module.timedelta(days=60)).isoformat()
    monkeypatch.setattr(
        app.requests,
        "get",
        lambda *args, **kwargs: _JsonResponse(payload={
            "catalogVersion": "old-fixture", "dateReleased": old,
            "count": 0, "vulnerabilities": [],
        }),
    )
    result = app.fetch_live_cisa_threat_feeds("apache")
    assert result["status"] == "stale"
    assert result["matches_found"] is False
    assert result["freshness_policy_days"] == 30


@pytest.mark.parametrize(
    ("catalog_status", "ids", "expected"),
    [
        ("fresh", ["CVE-2024-12345"], "KEV-listed"),
        ("fresh", [], "not found in retrieved catalog"),
        ("stale", [], "not evaluated against a fresh catalog"),
        ("unavailable", [], "catalog unavailable; not evaluated"),
    ],
)
def test_nvd_to_kev_correlation_requires_exact_id_and_valid_catalog(catalog_status, ids, expected):
    nvd = {"status": "success", "records": [{"cve_id": "CVE-2024-12345", "applicability": "unknown"}]}
    result = app.correlate_nvd_kev_records(nvd, {"status": catalog_status, "catalog_cve_ids": ids})
    assert result["records"][0]["kev_membership"] == expected
    assert result["records"][0]["applicability"] == "unknown"


def test_banner_requests_use_verified_tls_and_propagate_certificate_failure(monkeypatch):
    captured = {}

    class FakeSession:
        def request(self, method, url, **kwargs):
            captured.update(method=method, url=url, kwargs=kwargs)
            return object()

    response, _ = cve_engine._request_layer(
        FakeSession(), "GET", "https://example.com/", allow_redirects=True
    )
    assert response is not None
    assert captured["kwargs"]["verify"] is True

    def certificate_failure(method, url, **kwargs):
        captured.update(kwargs)
        raise requests.exceptions.SSLError("certificate verify failed")

    with pytest.raises(requests.exceptions.SSLError):
        cve_engine._request_layer(
            SimpleNamespace(request=certificate_failure),
            "GET",
            "https://example.com/",
            allow_redirects=True,
        )
    assert captured["verify"] is True


@pytest.mark.parametrize("failure", [
    requests.exceptions.SSLError("certificate verify failed"),
    requests.ConnectionError("offline"),
])
def test_failed_banner_requests_are_inconclusive_and_do_not_infer_technology(monkeypatch, failure):
    class FailedSession:
        def request(self, method, url, **kwargs):
            assert kwargs["verify"] is True
            raise failure

    monkeypatch.setattr(cve_engine.requests, "Session", FailedSession)
    monkeypatch.setattr(cve_engine, "socket_banner", lambda *args, **kwargs: "")
    monkeypatch.setattr(cve_engine, "_inspect_tls_certificate", lambda *args, **kwargs: {"present": False})

    result = cve_engine.multi_layer_banner_grab("https://example.com")

    https_layer = next(item for item in result["layer_results"] if item["layer"] == "HTTPS GET")
    assert https_layer["status"] == "inconclusive"
    assert https_layer["error"] == type(failure).__name__
    assert result["technology"] == "Unknown"
    assert result["headers"] == {}


def _attack_surface_object(status):
    return {
        "surface_category": "administrative_surfaces",
        "surface_subcategory": "/admin",
        "resource_url": "https://example.com/admin",
        "normalized_resource": "https://example.com/admin",
        "supporting_evidence": ["verification:admin keywords present"],
        "conflicting_evidence": [],
        "verification_summary": {"status": status, "score": 70},
        "agreement_level": "MEDIUM",
        "verification_score": 70,
        "observations": [{
            "source_module": "exposure_verification_engine",
            "collection_method": "verification",
            "verification_status": status,
        }],
    }


@pytest.mark.parametrize(("verification_status", "assessment_status"), [
    ("Likely", "Likely"),
    ("Verified", "Confirmed"),
    ("unknown", "Unknown"),
    ("Candidate", "Candidate"),
])
def test_easae_preserves_verification_state_in_machine_report(verification_status, assessment_status):
    result = build_explainable_attack_surface_assessment([_attack_surface_object(verification_status)])
    assessment = result["assessments"][0]
    assert assessment["assessment_status"] == assessment_status
    assert assessment["machine_readable_report"]["assessment_status"] == assessment_status
    assert assessment["verification_summary"]["status"] == verification_status
    assert assessment["machine_readable_report"]["verification_status"] == verification_status


def test_asec_to_easae_keeps_likely_as_likely():
    discovery = {"administrative_surfaces": [{
        "url": "https://example.com/admin",
        "subcategory": "/admin",
        "status_code": 200,
        "reachable": True,
        "title": "Admin Panel",
    }]}
    verification = {"verified_admin_surfaces": [{
        "url": "https://example.com/admin",
        "original_url": "https://example.com/admin",
        "final_url": "https://example.com/admin",
        "subcategory": "/admin",
        "status_code": 200,
        "verification_status": "Likely",
        "verification_score": 60,
        "verification_evidence": ["login form detected", "admin keywords present"],
    }]}
    correlated = correlate_attack_surface(discovery, verification)
    result = build_explainable_attack_surface_assessment(correlated["attack_surface_objects"])
    assert result["assessments"][0]["assessment_status"] == "Likely"


def test_easae_ui_displays_actual_assessment_status(monkeypatch):
    result = SimpleNamespace(
        stage_status={}, normalized_evidence=[], correlated_evidence=[],
        repository_result=[], validation_result=[], discovery_result={},
        verification_result={}, attack_surface_correlation={},
        explainable_assessment={"assessments": [{
            "assessment_title": "Administrative Interface Exposure",
            "assessment_status": "Likely",
            "assessment_summary": "Administrative surface assessed as likely.",
            "verification_summary": {"status": "Likely"},
        }]},
    )
    fake_st = MagicMock()
    fake_st.session_state = {"thesis_result": result}
    fake_st.columns.return_value = [MagicMock() for _ in range(4)]
    fake_st.expander.side_effect = lambda *args, **kwargs: nullcontext()
    monkeypatch.setattr(app, "st", fake_st)

    app.render_thesis_intelligence_section(result)

    assert any(
        call.args and call.args[0] == "assessment status: Likely"
        for call in fake_st.caption.call_args_list
    )


@pytest.mark.parametrize("score", [None, "invalid", float("nan"), 101, True])
def test_missing_or_malformed_attack_surface_score_stays_unavailable(score):
    payload = app.build_xcti_evidence_payload(attack_score=score)
    dashboard = xcti_engine.build_research_dashboard({
        "attack_surface_score": score,
        "fingerprint": {"server_banner": "nginx"},
    })

    assert payload["attack_surface_score"] is None
    assert payload["attack_surface"]["score"] is None
    assert payload["attack_surface"]["status"] == "unavailable"
    assert dashboard["metrics"]["attack_surface"] is None
    assert dashboard["metrics"]["attack_surface_status"] == "unavailable"
    assert dashboard["threat_status"]["attack_surface_level"] == "Unknown"


@pytest.mark.parametrize("score", [0, 64.2])
def test_genuine_attack_surface_scores_survive_payload_and_dashboard(score):
    payload = app.build_xcti_evidence_payload(attack_score=score)
    dashboard = xcti_engine.build_research_dashboard({
        "attack_surface_score": score,
        "fingerprint": {"server_banner": "nginx"},
    })

    assert payload["attack_surface_score"] == float(score)
    assert payload["attack_surface"]["score"] == float(score)
    assert payload["attack_surface"]["status"] == "available"
    assert dashboard["metrics"]["attack_surface"] == float(score)
    assert dashboard["metrics"]["attack_surface_status"] == "available"


def test_attack_surface_dashboard_renders_unavailable_and_real_zero(monkeypatch):
    fake_st = MagicMock()
    fake_st.columns.side_effect = lambda n: [MagicMock() for _ in range(n)]
    monkeypatch.setattr(app, "st", fake_st)
    dashboard = xcti_engine.build_research_dashboard({
        "attack_surface_score": None,
        "fingerprint": {"server_banner": "nginx"},
    })

    app.render_research_dashboard(dashboard)

    assert any(
        call.args[:2] == ("Attack Surface", "Unavailable")
        for call in fake_st.metric.call_args_list
    )

    fake_st.reset_mock()
    fake_st.columns.side_effect = lambda n: [MagicMock() for _ in range(n)]
    dashboard = xcti_engine.build_research_dashboard({
        "attack_surface_score": 0,
        "fingerprint": {"server_banner": "nginx"},
    })
    app.render_research_dashboard(dashboard)
    assert any(
        call.args[:2] == ("Attack Surface", "0.0/100")
        for call in fake_st.metric.call_args_list
    )


def test_source_cwe_analysis_distinguishes_empty_unsupported_and_parse_failure():
    assert cve_engine.analyze_source_code("", "sample.py")["status"] == "empty_input"
    assert cve_engine.analyze_source_code("lorem ipsum", "sample.unknown")["status"] == "unsupported_language"
    partial = cve_engine.analyze_source_code("def broken(:\n    pass", "sample.py")
    assert partial["status"] == "partial"
    assert partial["parse_error"] == "SyntaxError"


def test_source_cwe_analysis_reports_completed_empty_and_populated_results():
    empty = cve_engine.analyze_source_code("value = 1\n", "sample.py")
    findings = cve_engine.analyze_source_code("eval(input())\n", "sample.py")

    assert empty["status"] == "complete"
    assert empty["findings"] == []
    assert findings["status"] == "complete"
    assert findings["findings"]


def test_source_cwe_analysis_failure_is_not_reported_as_empty_success(monkeypatch):
    monkeypatch.setattr(
        cve_engine,
        "find_matching_rules",
        Mock(side_effect=RuntimeError("mocked analyzer failure")),
    )

    result = cve_engine.analyze_source_code("value = 1\n", "sample.py")

    assert result["status"] == "failed"
    assert result["findings"] == []
    assert result["message"] == "CWE analysis could not be completed."
