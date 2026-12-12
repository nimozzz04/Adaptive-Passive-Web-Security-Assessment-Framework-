from types import SimpleNamespace

import app
import pila_engine
import thesis_orchestrator
import xcti_engine


def test_certificate_time_parsing_is_timezone_aware():
    parsed = pila_engine._parse_cert_time("Dec 08 12:00:00 2026 GMT")
    assert parsed is not None
    assert parsed.tzinfo is not None
    assert parsed.utcoffset().total_seconds() == 0


def test_pila_dns_empty_and_unavailable_responses_are_distinct(monkeypatch):
    monkeypatch.setattr(pila_engine, "_dns_query_result", lambda host, kind: {
        "status": "Empty", "records": [], "error": ""
    })
    empty = pila_engine._collect_dns_metadata("alpha.example")
    assert empty["status"] == "Empty"
    assert all(value == "Empty" for value in empty["query_statuses"].values())
    assert empty["caa_present"] is False
    assert empty["spf_record"].startswith("Not observed")

    monkeypatch.setattr(pila_engine, "_dns_query_result", lambda host, kind: {
        "status": "Unavailable", "records": [], "error": "offline"
    })
    unavailable = pila_engine._collect_dns_metadata("beta.example")
    assert unavailable["status"] == "Unavailable"
    assert "offline" in unavailable["error"]
    assert unavailable["caa_present"] is None
    assert unavailable["spf_record"] == "Unavailable"


def test_missing_pila_inputs_do_not_claim_edge_was_absent():
    edge = pila_engine._detect_edge_indicators(
        {"status": "Unavailable"}, {"status": "Unavailable", "sans": []}
    )
    assert edge["status"] == "Unknown"
    assert edge["input_status"] == {"dns": "Unavailable", "certificate": "Unavailable"}


def test_attribution_missing_indicators_report_not_evaluated_for_empty_evidence():
    report = xcti_engine.build_technology_attribution_report({})
    assert report["indicator_evaluation_status"] == "insufficient_evidence"
    assert report["missing_indicators"] == []


def test_live_scan_ids_are_unique_and_collection_mode_starts_explicit():
    first = app.new_live_scan_result("https://alpha.example")
    second = app.new_live_scan_result("https://beta.example")
    assert first["scan_id"] != second["scan_id"]
    assert first["ctci"]["status"] == "incomplete"


def test_strict_passive_thesis_bridge_never_passes_target_or_active_evidence(monkeypatch):
    captured = {}

    def fake_integration(target_url=None, evidence_map=None, source_metadata=None, authorization_context=None):
        captured["target_url"] = target_url
        captured["evidence_map"] = evidence_map
        captured["source_metadata"] = source_metadata
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(app, "run_thesis_integration", fake_integration)
    monkeypatch.setattr(app.st, "session_state", {}, raising=False)

    result = app.run_thesis_runtime_bridge(
        target_url="https://alpha.example",
        fingerprint={"headers": {"Server": "example"}},
        nmap_result={"status": "success"},
        collection_mode="strict_passive",
    )

    assert result is not None
    assert captured["target_url"] is None
    assert captured["evidence_map"]["passive_evidence"] == []
    assert captured["evidence_map"]["target_interaction_evidence"] == []
    assert captured["evidence_map"]["nmap_evidence"] is None
    assert captured["source_metadata"]["collection_mode"] == "strict_passive"
    assert "no third-party passive metadata providers are configured" in captured["evidence_map"]["limitations"][0].lower()


def test_authorized_thesis_evidence_is_not_mislabeled_passive(monkeypatch):
    captured = {}

    def fake_integration(target_url=None, evidence_map=None, source_metadata=None, authorization_context=None):
        captured["evidence_map"] = evidence_map
        captured["authorization_context"] = authorization_context
        return SimpleNamespace(ok=True)

    monkeypatch.setattr(app, "run_thesis_integration", fake_integration)
    monkeypatch.setattr(app.st, "session_state", {}, raising=False)
    app.run_thesis_runtime_bridge(
        target_url="https://beta.example",
        fingerprint={"headers": {"Server": "nginx"}, "server_banner": "nginx"},
        collection_mode="authorized_non_intrusive",
    )

    methods = [
        item["collection_method"]
        for name in ("target_interaction_evidence", "banner_evidence", "technology_evidence", "pila_evidence", "xcti_evidence")
        for item in captured["evidence_map"][name]
    ]
    assert methods
    assert set(methods) == {"authorized_non_intrusive"}
    assert captured["evidence_map"]["passive_evidence"] == []
    assert captured["authorization_context"]["confirmed"] is True


def test_orchestrator_preserves_explicit_target_interaction_collection_method():
    result = thesis_orchestrator.orchestrate_analysis(
        target_url=None,
        target_interaction_evidence=[{
            "source": "target_http",
            "collection_method": "authorized_non_intrusive",
            "value": {"status_code": 200},
            "metadata": {"collection_method": "authorized_non_intrusive", "target": "https://alpha.example"},
        }],
    )
    assert result.context.passive_evidence == []
    assert result.context.target_interaction_evidence[0]["source"] == "target_http"
    assert result.normalized_evidence[0]["metadata"]["collection_method"] == "authorized_non_intrusive"
