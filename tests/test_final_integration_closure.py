from types import SimpleNamespace

import pytest

import app
import canary_monitor
import cve_engine
import pila_engine
import thesis_orchestrator
import xcti_engine


def test_origin_technology_lookup_uses_attribution_and_rejects_hidden_origin(monkeypatch):
    monkeypatch.setattr(
        app.xcti_engine,
        "build_technology_attribution_report",
        lambda fingerprint: {
            "origin_technology": "Nginx",
            "conflict_status": "No direct conflict detected",
        },
    )
    assert app.resolve_origin_technology_key({"technologies": ["Nginx"]}) == "nginx"

    monkeypatch.setattr(
        app.xcti_engine,
        "build_technology_attribution_report",
        lambda fingerprint: {
            "origin_technology": "Hidden / Not directly visible",
            "conflict_status": "Origin hidden / incomplete evidence",
        },
    )
    assert app.resolve_origin_technology_key({"waf_detected": True}) is None


def test_origin_technology_lookup_rejects_conflicted_attribution(monkeypatch):
    monkeypatch.setattr(
        app.xcti_engine,
        "build_technology_attribution_report",
        lambda fingerprint: {
            "origin_technology": "Apache",
            "conflict_status": "CONFLICT DETECTED",
        },
    )
    assert app.resolve_origin_technology_key({"technology": "Apache"}) is None


def test_invalid_cpe_mode_does_not_fall_back_to_keyword_search(monkeypatch):
    calls = []
    monkeypatch.setattr(
        cve_engine,
        "fetch_nvd_data_structured",
        lambda *args, **kwargs: calls.append((args, kwargs)) or {"status": "success", "records": []},
    )

    result, evidence, score, breakdown = app.run_live_ctci_assessment(
        "apache", True, {"confidence_score": 70, "headers": {}}
    )

    assert result["status"] == "invalid_query"
    assert result["records"] == []
    assert calls == []
    assert score is not None
    assert breakdown["status"] == "provisional"


def test_valid_cpe_mode_uses_the_exact_user_supplied_identifier(monkeypatch):
    captured = {}
    cpe = "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
    monkeypatch.setattr(
        cve_engine,
        "fetch_nvd_data_structured",
        lambda query, is_cpe=False: captured.update(query=query, is_cpe=is_cpe) or {
            "status": "empty", "records": [],
        },
    )

    app.run_live_ctci_assessment(cpe, True, {"confidence_score": 70, "headers": {}})
    assert captured == {"query": cpe, "is_cpe": True}


@pytest.mark.parametrize("days", [0, -1, -30])
def test_pila_expired_certificate_is_not_classified_as_approaching(days):
    findings = pila_engine._build_findings(
        "example.com",
        {"status": "Available", "days_until_expiry": days, "sans": []},
        {},
        {},
        {},
    )
    titles = [item["title"] for item in findings]
    assert "Certificate appears expired" in titles
    assert "Certificate expiry window is approaching" not in titles


def test_pila_certificate_within_next_30_days_is_approaching():
    findings = pila_engine._build_findings(
        "example.com",
        {"status": "Available", "days_until_expiry": 30, "sans": []},
        {},
        {},
        {},
    )
    assert any(item["title"] == "Certificate expiry window is approaching" for item in findings)


def test_pila_reports_rule_findings_without_inventing_a_composite_score():
    findings = pila_engine._build_findings(
        "example.invalid",
        {"status": "Unavailable", "sans": []},
        {"status": "Available", "spf_record": "v=spf1 +all", "dmarc_record": None, "caa_present": True},
        {"status": "Unavailable", "display_subdomains": [], "sensitive_subdomains": []},
        {"status": "Unknown"},
    )

    assert [item["title"] for item in findings] == ["SPF policy appears permissive"]
    assert findings[0]["confidence"] == "High"
    assert findings[0]["severity"] == "Medium"
    assert all("score" not in item for item in findings)
    assert not any(item["title"] == "Certificate appears expired" for item in findings)


def test_source_code_cwe_evidence_is_normalized_without_target_url(monkeypatch):
    monkeypatch.setattr(thesis_orchestrator, "run_adaptive_discovery", lambda target: pytest.fail("discovery must not run without target"))
    result = thesis_orchestrator.run_thesis_integration(
        target_url=None,
        evidence_map={
            "cwe_evidence": [{
                "source": "cwe_engine",
                "collection_method": "static",
                "cwe_id": "CWE-79",
                "value": "Cross-site scripting pattern",
                "severity": "HIGH",
            }]
        },
    )

    assert result.context.target_url is None
    assert result.context.cwe_evidence
    assert result.normalized_evidence
    assert any(item.get("value") for item in result.normalized_evidence)
    assert result.stage_status["discovery"] == "SKIPPED"


def test_attack_surface_score_is_unavailable_when_required_evidence_is_missing():
    score, breakdown = xcti_engine.compute_attack_surface({
        "visible_headers_count": 4,
        "security_headers_present_pct": 50,
    })
    assert score is None
    assert breakdown["status"] == "incomplete"
    assert "framework_exposure" in breakdown["missing_inputs"]
    assert breakdown["completeness_report"]["framework_exposure"]["status"] == "not_collected"
    assert breakdown["completeness_report"]["framework_exposure"]["value"] is None
    assert breakdown["level"] == "Unavailable"


def test_attack_surface_formula_is_unchanged_for_complete_valid_evidence():
    score, breakdown = xcti_engine.compute_attack_surface({
        "visible_headers_count": 4,
        "framework_exposure": 20,
        "server_exposure": 20,
        "version_exposure": 20,
        "cookie_leakage": 0,
        "security_headers_present_pct": 50,
        "allowed_methods_risk": 10,
    })
    assert isinstance(score, float)
    assert breakdown["status"] == "complete"
    assert sum(breakdown["weights"].values()) == pytest.approx(1.0)


def test_attack_surface_invalid_values_are_unavailable_not_silently_coerced():
    score, breakdown = xcti_engine.compute_attack_surface({
        "visible_headers_count": 4,
        "framework_exposure": float("nan"),
        "server_exposure": 20,
        "version_exposure": 20,
        "cookie_leakage": 0,
        "security_headers_present_pct": 50,
        "allowed_methods_risk": 10,
    })
    assert score is None
    assert breakdown["status"] == "invalid_input"


def test_canary_monitor_background_start_and_stop_are_non_blocking(monkeypatch, tmp_path):
    class FakeObserver:
        def __init__(self):
            self.alive = False
            self.stopped = False

        def schedule(self, handler, path, recursive=False):
            self.scheduled = (handler, path, recursive)

        def start(self):
            self.alive = True

        def is_alive(self):
            return self.alive

        def stop(self):
            self.stopped = True
            self.alive = False

        def join(self, timeout=None):
            return None

    monkeypatch.setattr(canary_monitor, "MONITOR_DIR", str(tmp_path / "protected"))
    monkeypatch.setattr(canary_monitor, "Observer", FakeObserver)
    monkeypatch.setattr(canary_monitor, "_observer", None)

    started = canary_monitor.start_canary_protection_background()
    assert started["status"] == "running"
    assert canary_monitor.is_canary_protection_running() is True
    assert (tmp_path / "protected" / canary_monitor.CANARY_FILES[0]).exists()

    stopped = canary_monitor.stop_canary_protection()
    assert stopped["status"] == "stopped"
    assert canary_monitor.is_canary_protection_running() is False


def test_research_dashboard_keeps_missing_reliability_unavailable():
    dashboard = xcti_engine.build_research_dashboard({
        "ctci_score": None,
        "attack_surface_score": None,
        "tech_confidence": None,
        "evidence_reliability": None,
        "scan_reliability": None,
        "fingerprint": {},
    })
    reliability = dashboard["reliability"]
    assert reliability["technology_confidence"] is None
    assert reliability["evidence_reliability"] is None
    assert reliability["scan_reliability"] is None


def test_research_dashboard_does_not_alias_evidence_and_scan_reliability():
    dashboard = xcti_engine.build_research_dashboard({
        "evidence_reliability": 90,
        "fingerprint": {},
    })

    assert dashboard["reliability"]["evidence_reliability"] == 90
    assert dashboard["reliability"]["scan_reliability"] is None
