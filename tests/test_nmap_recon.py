import os
import subprocess
from unittest import mock
from types import SimpleNamespace

import app as app_module
from app import (
    get_evidence_quality_label,
    get_nmap_dashboard_metrics,
    get_nmap_service_interpretation,
    get_version_visibility_analysis,
    profile_universal_website,
)
from cve_engine import match_technology_signatures
from xcti_engine import analyze_conflicts
import xcti_engine

from modules import nmap_recon
import pytest


@pytest.fixture(autouse=True)
def _offline_nmap_dns(monkeypatch):
    monkeypatch.setattr(
        nmap_recon,
        "_resolve_target_addresses",
        lambda hostname: {
            "resolved": ["192.0.2.10"],
            "error": None,
            "observed_at_utc": "2026-12-09T00:00:00+00:00",
        },
    )


def test_nmap_not_installed(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: None)

    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True)

    assert result["status"] == "NOT_INSTALLED"
    assert result["error"] == "Nmap skipped because Nmap is not installed."
    assert result["ports"] == []


def test_invalid_target_input():
    result = nmap_recon.run_nmap_recon("", enabled=True, confirm_authorized=True)
    assert result["status"] == "SKIPPED"
    assert result["error"] == "Nmap skipped because the target input is invalid."

    assert nmap_recon._normalize_target("https://example.com/login") == "example.com"


def test_pathful_url_scans_selected_profile_and_explicit_tcp_port(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    commands = []

    def fake_run(args, **kwargs):
        commands.append(args)
        if "-p" in args:
            xml = _complete_xml(
                '<port protocol="tcp" portid="8088"><state state="closed" reason="conn-refused"/></port>'
            )
        else:
            xml = _complete_xml('<extraports state="closed" count="1000"/>')
        return mock.Mock(returncode=0, stdout=xml, stderr="")

    monkeypatch.setattr(nmap_recon.subprocess, "run", fake_run)

    result = nmap_recon.run_nmap_recon(
        "http://example.com:8088/login?mode=test",
        enabled=True,
        confirm_authorized=True,
    )

    assert len(commands) == 2
    assert "--top-ports" in commands[0]
    assert commands[1][commands[1].index("-p") + 1] == "8088"
    assert commands[1][-1] == "192.0.2.10"
    assert result["target"] == "example.com"
    assert result["target_url_port"] == 8088
    assert result["target_url_port_scan"]["status"] == "COMPLETED_NO_OPEN_PORTS"
    assert result["target_url_port_scan"]["state"] == "closed"
    assert result["target_url_port_scan"]["scan_coverage"] == "TCP port 8088"
    assert [item["phase"] for item in result["execution_attempts"]] == ["phase2", "url_port"]


def test_checkbox_only_mode_allows_scan_when_authorized(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")

    fake_completed = mock.Mock(
        returncode=0,
        stdout=_complete_xml(
            '<port protocol="tcp" portid="80"><state state="open"/>'
            '<service name="http" product="Apache httpd" version="2.4.54"/></port>'
        ),
        stderr="",
    )
    monkeypatch.setattr(nmap_recon.subprocess, "run", lambda *args, **kwargs: fake_completed)

    config = {
        "enable_nmap": True,
        "nmap_scope_mode": "checkbox_only",
        "enforce_authorized_scope": False,
        "allowed_scan_targets": ["my-owned-domain.com"],
    }
    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True, config=config)

    assert result["status"] in {"COMPLETED_WITH_OPEN_PORTS", "PARTIAL"}
    assert result["scope_mode"] == "checkbox_only"
    assert result["authorization_confirmed"] is True


def test_allowlist_mode_blocks_target_outside_allowed_scope(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")

    config = {
        "enable_nmap": True,
        "nmap_scope_mode": "allowlist",
        "enforce_authorized_scope": True,
        "allowed_scan_targets": ["my-owned-domain.com"],
    }
    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True, config=config)

    assert result["status"] == "BLOCKED_BY_SCOPE"
    assert result["error"] == "Nmap scan skipped because the target is outside the configured authorized scope."
    assert result["scope_mode"] == "allowlist"


def test_authorization_unchecked_always_skips(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")

    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=False)

    assert result["status"] == "BLOCKED_BY_AUTHORIZATION"
    assert result["error"] == "Nmap skipped because authorization was not confirmed."
    assert result["authorization_confirmed"] is False


def test_concurrent_scan_is_skipped_when_process_slot_is_busy(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    assert nmap_recon._NMAP_SCAN_SEMAPHORE.acquire(blocking=False)
    try:
        result = nmap_recon.run_nmap_recon(
            "example.com",
            enabled=True,
            confirm_authorized=True,
        )
    finally:
        nmap_recon._NMAP_SCAN_SEMAPHORE.release()

    assert result["status"] == "SKIPPED"
    assert result["reason_code"] == "SCAN_ALREADY_RUNNING"
    assert result["command_args"] == []
    assert result["execution_attempts"] == []
    assert result["scan_reliability"] == "Unknown"


def test_invalid_timeout_config_falls_back_to_safe_default(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")

    captured = {}

    def fake_run(*args, **kwargs):
        captured["timeout"] = kwargs["timeout"]
        return mock.Mock(returncode=0, stdout="<nmaprun></nmaprun>", stderr="")

    monkeypatch.setattr(nmap_recon.subprocess, "run", fake_run)

    result = nmap_recon.run_nmap_recon(
        "example.com",
        enabled=True,
        confirm_authorized=True,
        config={"nmap_timeout": "not-a-number", "nmap_retry_count": 0},
    )

    assert result["status"] == "FAILED"
    assert captured["timeout"] == 150


def test_url_to_hostname_extraction():
    target = nmap_recon._normalize_target("https://example.com/login")
    assert target == "example.com"


def test_mocked_nmap_xml_parsing():
    xml_text = _complete_xml(
        '<port protocol="tcp" portid="80"><state state="open"/>'
        '<service name="http" product="Apache httpd" version="2.4.54"/></port>'
        '<port protocol="tcp" portid="443"><state state="closed"/>'
        '<service name="https"/></port>',
        address="93.184.216.34",
    )

    result = nmap_recon._parse_nmap_xml(xml_text, "example.com")
    assert result["status"] == "COMPLETED_WITH_OPEN_PORTS"
    assert result["ports"][0]["port"] == 80
    assert result["ports"][0]["service"] == "http"
    assert result["ports"][0]["product"] == "Apache httpd"


def test_parser_extracts_optional_service_fields_and_visibility():
    xml_text = _complete_xml(
        '<port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="https" product="nginx" version="1.25.5" extrainfo="(Ubuntu)" '
        'tunnel="ssl" ostype="linux" servicefp="TLSv1.2"/></port>'
    )

    result = nmap_recon._parse_nmap_xml(xml_text, "example.com")

    assert result["status"] == "COMPLETED_WITH_OPEN_PORTS"
    port = result["ports"][0]
    assert port["product"] == "nginx"
    assert port["version"] == "1.25.5"
    assert port["extra_info"] == "(Ubuntu)"
    assert port["tunnel"] == "ssl"
    assert port["ostype"] == "linux"
    assert port["servicefp"] == "TLSv1.2"
    assert port["version_visibility"] == "Visible"
    assert port["version_visibility_reason"] is None
    assert port["confidence"] == "high"


def test_parser_marks_version_visibility_hidden_when_version_details_missing():
    xml_text = _complete_xml(
        '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
    )

    result = nmap_recon._parse_nmap_xml(xml_text, "example.com")

    assert result["status"] == "COMPLETED_WITH_OPEN_PORTS"
    port = result["ports"][0]
    assert port["product"] is None
    assert port["version"] is None
    assert port["extra_info"] is None
    assert port["tunnel"] is None
    assert port["ostype"] is None
    assert port["servicefp"] is None
    assert port["version_visibility"] == "Hidden"
    assert port["version_visibility_reason"] == "No version information exposed by target."
    assert port["confidence"] == "low"


def test_empty_scan_result():
    result = nmap_recon._parse_nmap_xml("<nmaprun></nmaprun>", "example.com")
    assert result["status"] == "FAILED"
    assert result["ports"] == []


def test_explicit_local_validation_port_coverage():
    coverage = nmap_recon.AdaptiveScanOrchestrator._describe_command_coverage(
        ["nmap", "-sT", "-T4", "-p", "18080,18443,18081", "--reason", "-oX", "-", "127.0.0.1"]
    )
    assert coverage == "TCP ports 18080,18443,18081"


def test_existing_nmap_coverage_descriptions_are_preserved():
    assert nmap_recon.AdaptiveScanOrchestrator._describe_command_coverage(
        ["nmap", "-sT", "--top-ports", "1000", "-oX", "-", "example.com"]
    ) == "TCP top 1000 ports"
    assert nmap_recon.AdaptiveScanOrchestrator._describe_command_coverage(
        ["nmap", "-p-", "-oX", "-", "example.com"]
    ) == "TCP ports 1-65535"
    assert nmap_recon.AdaptiveScanOrchestrator._describe_command_coverage(
        ["nmap", "-sU", "-p", "53,123", "-oX", "-", "example.com"]
    ) == "UDP ports 53,123"


def test_nmap_service_interpretation_is_service_specific():
    assert get_nmap_service_interpretation("ssh") == "Nmap confirmed an exposed SSH service. This confirms accessibility but does not indicate vulnerability."
    assert get_nmap_service_interpretation("http") == "Nmap confirmed an exposed HTTP service. Additional observations may help identify server technologies."
    assert get_nmap_service_interpretation("https") == "Nmap confirmed an exposed HTTPS endpoint. TLS analysis should be correlated before security conclusions."
    assert get_nmap_service_interpretation("smtp") == "Nmap confirmed an exposed mail service."
    assert get_nmap_service_interpretation("dns") == "Nmap confirmed an exposed DNS service."
    assert get_nmap_service_interpretation("unknown") == "Nmap confirmed an exposed network service."


def test_version_visibility_analysis_shows_visible_when_version_and_product_present():
    ports = [
        {"service": "http", "product": "Apache httpd", "version": "2.4.54"},
    ]
    analysis = get_version_visibility_analysis(ports, {})
    assert analysis["visibility"] == "Visible"
    assert analysis["reason"] == "Service banner exposes version information."


def test_version_visibility_analysis_shows_hidden_when_version_missing():
    ports = [
        {"service": "http", "product": "Apache httpd", "version": None},
    ]
    analysis = get_version_visibility_analysis(ports, {})
    assert analysis["visibility"] == "Hidden"
    assert analysis["reason"] == "Version information is not publicly exposed."


def test_version_visibility_analysis_shows_masked_when_edge_infrastructure_detected():
    ports = [
        {"service": "http", "product": "Apache httpd", "version": "2.4.54"},
    ]
    conflict_report = {"origin_server_evidence": False, "edge_infrastructure_detected": True}
    analysis = get_version_visibility_analysis(ports, conflict_report)
    assert analysis["visibility"] == "Masked"
    assert analysis["reason"] == "Edge infrastructure may be hiding origin server information."


def test_version_visibility_does_not_infer_edge_from_missing_origin_proof():
    analysis = get_version_visibility_analysis(
        [{"service": "https", "product": "nginx", "version": "1.25"}],
        {"origin_server_evidence": False, "edge_infrastructure_detected": False},
    )
    assert analysis["visibility"] == "Visible"


def test_version_visibility_analysis_shows_hidden_when_no_ports():
    analysis = get_version_visibility_analysis(None, {})
    assert analysis["visibility"] == "Hidden"
    assert analysis["reason"] == "No ports were detected."


def test_parser_assigns_very_low_confidence_for_open_port_only_evidence():
    xml_text = _complete_xml(
        '<port protocol="tcp" portid="80"><state state="open"/></port>'
    )

    result = nmap_recon._parse_nmap_xml(xml_text, "example.com")

    assert result["status"] == "COMPLETED_WITH_OPEN_PORTS"
    assert result["ports"][0]["confidence"] == "very_low"


def test_evidence_quality_is_scored_from_available_service_fields():
    assert get_evidence_quality_label({}) == "Very Low"
    assert get_evidence_quality_label({"service": "http"}) == "Low"
    assert get_evidence_quality_label({"service": "http", "product": "Apache httpd"}) == "Medium"
    assert get_evidence_quality_label({"service": "http", "product": "Apache httpd", "version": "2.4.54"}) == "High"
    assert get_evidence_quality_label({"service": "http", "product": "Apache httpd", "version": "2.4.54", "extra_info": "mod_ssl"}) == "Very High"
    assert get_evidence_quality_label({"service": "http", "product": "", "version": None, "extra_info": "mod_ssl"}) == "Low"


def test_malformed_port_attributes_are_handled_gracefully():
    xml_text = _complete_xml(
        '<port protocol="tcp" portid="abc"><state state="open"/>'
        '<service name="http" product="Apache httpd" version="2.4.54"/></port>'
    )

    result = nmap_recon._parse_nmap_xml(xml_text, "example.com")
    assert result["status"] == "FAILED"
    assert result["ports"] == []
    assert result["parse_status"] == "error"


def test_timeout_results_include_structured_reason_code(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(side_effect=subprocess.TimeoutExpired(cmd=["nmap"], timeout=60)),
    )

    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True)

    assert result["result_class"] == "TIMEOUT"
    assert result["reason_code"] == "TIMEOUT"
    assert result["status"] == "TIMED_OUT"


def test_parser_failure_results_include_structured_reason_code():
    result = nmap_recon._parse_nmap_xml("<nmaprun><host></nmaprun>", "example.com")

    assert result["result_class"] == "FAILED"
    assert result["reason_code"] == "PARSER_FAILURE"


def test_no_open_ports_results_include_partial_classification():
    xml_text = _complete_xml(
        '<port protocol="tcp" portid="80"><state state="closed"/></port>'
    )

    result = nmap_recon._parse_nmap_xml(xml_text, "example.com")

    assert result["status"] == "COMPLETED_NO_OPEN_PORTS"
    assert result["result_class"] == "SUCCESS"
    assert result["reason_code"] == "NO_OPEN_PORTS"


def test_completed_scan_with_unmatched_xml_ip_is_failed_and_unattributed(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    xml = _complete_xml(
        '<port protocol="tcp" portid="443"><state state="open"/></port>',
        address="192.0.2.11",
    )
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(return_value=mock.Mock(returncode=0, stdout=xml, stderr="")),
    )

    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True)

    assert result["status"] == "FAILED"
    assert result["reason_code"] == "TARGET_IDENTITY_MISMATCH"
    assert result["target_matches_selected_ip"] is False
    assert result["ports"] == []
    assert result["unattributed_port_observations"] == 1
    assert result["xml_output"] == xml


def test_completed_scan_without_xml_address_is_not_attributed_to_target(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    xml = (
        '<nmaprun><host><status state="up"/><ports>'
        '<port protocol="tcp" portid="80"><state state="closed"/></port></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    )
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(return_value=mock.Mock(returncode=0, stdout=xml, stderr="")),
    )

    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True)

    assert result["status"] == "FAILED"
    assert result["reason_code"] == "TARGET_IDENTITY_UNVERIFIED"
    assert result["target_identity_status"] == "unverified"


def test_incomplete_closed_port_xml_cannot_be_a_successful_no_open_scan():
    xml = (
        '<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="80"><state state="closed"/></port></ports></host></nmaprun>'
    )
    result = nmap_recon._parse_nmap_xml(xml, "example.com")
    assert result["status"] == "PARTIAL"
    assert result["reason_code"] == "INCOMPLETE_XML"
    assert result["xml_complete"] is False


def test_host_discovery_failure_is_not_reported_as_no_open_ports():
    xml = (
        '<nmaprun><host><status state="down" reason="no-response"/>'
        '<address addr="192.0.2.10" addrtype="ipv4"/></host>'
        '<runstats><finished exit="success"/><hosts up="0" down="1" total="1"/></runstats></nmaprun>'
    )
    result = nmap_recon._parse_nmap_xml(xml, "example.com")
    assert result["status"] == "FAILED"
    assert result["reason_code"] == "HOST_DISCOVERY_FAILED"


def test_unknown_host_status_cannot_produce_a_successful_no_open_result():
    xml = (
        '<nmaprun><host><address addr="192.0.2.10" addrtype="ipv4"/>'
        '<ports/></host><runstats><finished exit="success"/></runstats></nmaprun>'
    )
    result = nmap_recon._parse_nmap_xml(xml, "example.com")
    assert result["status"] == "FAILED"
    assert result["reason_code"] == "HOST_STATUS_UNVERIFIED"


def test_nmap_finish_error_cannot_become_success():
    xml = (
        '<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        '<ports/></host><runstats><finished exit="error" errormsg="Network is unreachable"/></runstats></nmaprun>'
    )
    result = nmap_recon._parse_nmap_xml(xml, "example.com")
    assert result["status"] == "FAILED"
    assert result["reason_code"] == "CONNECTION_FAILURE"
    assert result["xml_complete"] is False


def test_adaptive_orchestrator_retries_once_on_timeout(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")

    phase_results = [
        subprocess.TimeoutExpired(cmd=["nmap"], timeout=1),
        mock.Mock(
            returncode=0,
            stdout=_complete_xml(
                '<port protocol="tcp" portid="80"><state state="open"/>'
                '<service name="http" product="Apache" version="2.4"/></port>'
            ),
            stderr="",
        ),
    ]
    execution = {"timeouts": [], "commands": []}

    def fake_run(*args, **kwargs):
        execution["timeouts"].append(kwargs["timeout"])
        execution["commands"].append(args[0])
        result = phase_results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(nmap_recon.subprocess, "run", fake_run)

    result = nmap_recon.run_nmap_recon("scanme.nmap.org", enabled=True, confirm_authorized=True)

    assert result["result_class"] == "SUCCESS"
    assert result["retry_performed"] is True
    assert result["scan_reliability"] == "Medium"
    assert result["scan_phase"] == "phase3"
    assert len(result["execution_attempts"]) == 2
    assert result["process_retries"] == 1
    assert result["execution_attempts"][0]["process_timed_out"] is True
    assert result["execution_attempts"][1]["process_return_code"] == 0
    assert execution["timeouts"] == [150, 150]
    assert result["execution_attempts"][0]["stderr"] == ""


def test_host_discovery_failure_does_not_trigger_a_redundant_retry(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")

    phase_results = [mock.Mock(returncode=0, stdout="<nmaprun></nmaprun>", stderr="")]

    def fake_run(*args, **kwargs):
        return phase_results.pop(0)

    monkeypatch.setattr(nmap_recon.subprocess, "run", fake_run)

    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True)

    assert result["status"] == "FAILED"
    assert result["reason_code"] == "HOST_DISCOVERY_FAILED"
    assert result["scan_reliability"] == "Low"
    assert result["scan_phase"] == "phase2"


def test_dashboard_status_data_includes_scope_mode_and_authorization_confirmed(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: None)
    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True, config={
        "enable_nmap": True,
        "nmap_scope_mode": "checkbox_only",
        "enforce_authorized_scope": False,
        "allowed_scan_targets": [],
    })

    assert result["scope_mode"] == "checkbox_only"
    assert result["authorization_confirmed"] is True


def test_nmap_dashboard_metrics_show_na_when_scan_never_completed():
    result = {
        "status": "TIMED_OUT",
        "ports": [],
        "error": "Nmap scan timed out.",
        "nmap_installed": True,
        "scope_mode": "checkbox_only",
        "authorization_confirmed": True,
        "target": "example.com",
    }

    metrics = get_nmap_dashboard_metrics(result)

    assert metrics["status"] == "Timed Out"
    assert metrics["open_ports"] == "N/A"
    assert metrics["error"] == "Nmap scan timed out."


def test_nmap_dashboard_metrics_show_zero_when_completed_with_no_open_ports():
    result = {
        "status": "COMPLETED_NO_OPEN_PORTS",
        "ports": [],
        "raw_summary": "Nmap completed, but no open ports were found.",
        "error": None,
        "nmap_installed": True,
        "scope_mode": "checkbox_only",
        "authorization_confirmed": True,
        "target": "example.com",
    }

    metrics = get_nmap_dashboard_metrics(result)

    assert metrics["open_ports"] == 0


def test_nmap_dashboard_counts_only_open_port_states():
    result = {
        "status": "COMPLETED_WITH_OPEN_PORTS",
        "ports": [
            {"port": 80, "state": "open"},
            {"port": 443, "state": "closed"},
            {"port": 8080, "state": "filtered"},
        ],
    }
    assert get_nmap_dashboard_metrics(result)["open_ports"] == 1


def test_dashboard_uses_open_port_count_from_extraport_summary():
    result = {
        "status": "COMPLETED_WITH_OPEN_PORTS",
        "ports": [],
        "open_port_count": 3,
    }
    assert get_nmap_dashboard_metrics(result)["open_ports"] == 3


def test_process_timeout_configuration_is_hard_bounded():
    assert nmap_recon._get_nmap_timeout({"nmap_timeout": 10_000}) == 150
    assert nmap_recon._get_host_timeout({"nmap_host_timeout": 10_000}) == 150
    assert nmap_recon._get_phase_timeout("phase3", {"nmap_timeout": 150}) == 150


def test_no_open_ui_uses_canonical_summary_without_a_success_fallback(monkeypatch):
    events = {"success": [], "info": []}

    class _Metric:
        def metric(self, *_args, **_kwargs):
            return None

    fake_st = SimpleNamespace(
        markdown=lambda *_args, **_kwargs: None,
        caption=lambda *_args, **_kwargs: None,
        columns=lambda count: [_Metric() for _ in range(count)],
        info=lambda message: events["info"].append(message),
        warning=lambda *_args, **_kwargs: None,
        success=lambda message: events["success"].append(message),
        error=lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(app_module, "st", fake_st)

    app_module.render_nmap_recon_section({"status": "COMPLETED_NO_OPEN_PORTS", "ports": []})

    assert events["success"] == []
    assert events["info"] == ["Nmap completed without a result summary."]


def test_ui_does_not_describe_closed_ports_as_exposed_services(monkeypatch):
    captured = {"tables": []}

    class _Metric:
        def metric(self, *_args, **_kwargs):
            return None

    fake_st = SimpleNamespace(
        markdown=lambda *_args, **_kwargs: None,
        caption=lambda *_args, **_kwargs: None,
        columns=lambda count: [_Metric() for _ in range(count)],
        info=lambda *_args, **_kwargs: None,
        warning=lambda *_args, **_kwargs: None,
        success=lambda *_args, **_kwargs: None,
        error=lambda *_args, **_kwargs: None,
        dataframe=lambda data, **_kwargs: captured["tables"].append(data),
        column_config=SimpleNamespace(TextColumn=lambda *_args, **_kwargs: None),
    )
    monkeypatch.setattr(app_module, "st", fake_st)

    app_module.render_nmap_recon_section({
        "status": "PARTIAL",
        "raw_summary": "Nmap returned partial observations.",
        "ports": [{"port": 80, "protocol": "tcp", "state": "closed", "source_ip": "192.0.2.10"}],
    })

    row = captured["tables"][0].to_dict("records")[0]
    assert row["source_ip"] == "192.0.2.10"
    assert row["evidence_interpretation"] == "Nmap reported state 'closed'; it is not classified as an exposed service."


def test_conflict_between_passive_and_nmap_technology():
    passive = {"server_header": "nginx/1.18", "technologies": ["nginx"]}
    nmap = {"source": "nmap", "evidence_type": "authorized_active_recon", "ports": [{"service": "apache", "product": "Apache httpd", "version": "2.4.54"}]}

    report = nmap_recon.evaluate_nmap_conflicts(passive, nmap)
    assert report["conflict_detected"] is True
    assert report["status"] == "manual_review_recommended"


def test_existing_passive_scan_still_works_when_nmap_disabled(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: None)
    result = nmap_recon.run_nmap_recon("example.com", enabled=False, confirm_authorized=True)
    assert result["status"] == "SKIPPED"
    assert result["source"] == "nmap"

    class FakeResponse:
        headers = {"Server": "nginx/1.25.4"}
        status_code = 200
        url = "https://example.com"
        history = []
        text = ""

        class elapsed:
            @staticmethod
            def total_seconds():
                return 0.01

    class FakeSession:
        def __init__(self):
            self.requested = []

        def get(self, url, **kwargs):
            self.requested.append((url, kwargs))
            return FakeResponse()

        def request(self, method, url, **kwargs):
            self.requested.append((url, kwargs))
            response = FakeResponse()
            response.url = url
            return response

    fake_session = FakeSession()
    monkeypatch.setattr("app.socket.gethostbyname", lambda hostname: "192.0.2.10")
    monkeypatch.setattr("app.requests.Session", lambda: fake_session)
    profile = profile_universal_website("https://example.com")
    assert profile["tech_key"] in {"apache", "generic", "nginx", "litespeed", "cloudflare"}
    assert fake_session.requested[0][0] == "https://example.com"


def _complete_xml(ports_xml="", address="192.0.2.10"):
    return (
        f'<?xml version="1.0"?><nmaprun><host><status state="up" reason="syn-ack"/>'
        f'<address addr="{address}" addrtype="ipv4"/><ports>{ports_xml}</ports></host>'
        '<runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>'
    )


def test_standard_profile_builds_tcp_connect_top_1000_command():
    command = nmap_recon._build_command("192.0.2.10", {"nmap_profile": "standard"})
    assert command[:7] == ["nmap", "-sT", "-T3", "--top-ports", "1000", "--reason", "-sV"]
    assert "--host-timeout" in command
    assert "-oX" in command
    assert "-Pn" not in command
    assert nmap_recon.AdaptiveScanOrchestrator._describe_command_coverage(command) == "TCP top 1000 ports"


def test_extended_profile_defaults_to_top_2000():
    command = nmap_recon._build_command("192.0.2.10", {"nmap_profile": "extended"})
    assert "--top-ports" in command
    assert "2000" in command


def test_full_tcp_requires_explicit_authorization():
    command = nmap_recon._build_command("192.0.2.10", {
        "nmap_profile": "extended",
        "nmap_full_range_authorized": False,
        "nmap_extended_top_ports": 65535,
    })
    assert "-p-" not in command

    authorized = nmap_recon._build_command("192.0.2.10", {
        "nmap_profile": "extended",
        "nmap_full_range_authorized": True,
        "nmap_extended_top_ports": 65535,
    })
    assert "-p-" in authorized
    assert "--top-ports" not in authorized
    assert nmap_recon.AdaptiveScanOrchestrator._describe_command_coverage(authorized) == "TCP ports 1-65535"


def test_udp_profile_is_separate_and_bounded():
    command = nmap_recon._build_command("192.0.2.10", {"nmap_profile": "udp"})
    assert "-sU" in command
    assert "-sT" not in command
    assert "-p" in command
    assert "--top-ports" not in command
    phase2_command = nmap_recon._build_phase_command(
        "phase2", "192.0.2.10", {"nmap_profile": "udp"}
    )
    assert "-sU" in phase2_command
    assert nmap_recon.AdaptiveScanOrchestrator._describe_command_coverage(phase2_command).startswith("UDP ports ")


def test_application_timeout_with_partial_xml_is_partial(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    partial = (
        '<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>'
        '<service name="https"/></port></ports></host></nmaprun>'
    )
    expired = subprocess.TimeoutExpired(cmd=["nmap"], timeout=150, output=partial, stderr="host timeout")

    monkeypatch.setattr(nmap_recon.subprocess, "run", mock.Mock(side_effect=expired))
    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True)

    assert result["status"] == "PARTIAL"
    assert result["reason_code"] == "PARTIAL_TIMEOUT_OUTPUT"
    assert len(result["ports"]) == 1
    assert result["xml_complete"] is False


def test_application_timeout_without_output_is_timed_out(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(side_effect=subprocess.TimeoutExpired(cmd=["nmap"], timeout=150)),
    )

    result = nmap_recon.run_nmap_recon(
        "example.com",
        enabled=True,
        confirm_authorized=True,
        config={"nmap_retry_count": 0},
    )

    assert result["status"] == "TIMED_OUT"
    assert result["reason_code"] == "TIMEOUT"
    assert result["ports"] == []


def test_nmap_internal_host_timeout_is_distinct(monkeypatch):
    xml = """<nmaprun><host timedout="true"><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/><ports/></host><runstats><finished exit="success"/></runstats></nmaprun>"""
    result = nmap_recon._parse_nmap_xml(xml, "example.com")
    assert result["status"] == "TIMED_OUT"
    assert result["internal_host_timeout"] is True


def test_nonzero_exit_without_observations_is_failed(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(return_value=mock.Mock(returncode=2, stdout="", stderr="scan failed")),
    )
    result = nmap_recon.run_nmap_recon(
        "example.com",
        enabled=True,
        confirm_authorized=True,
        config={"nmap_retry_count": 0},
    )
    assert result["status"] == "FAILED"
    assert result["process_return_code"] == 2
    assert result["reason_code"] == "NMAP_PROCESS_FAILURE"


@pytest.mark.parametrize(
    ("stderr", "expected_reason"),
    [
        ("Permission denied while starting scan", "PERMISSION_FAILURE"),
        ("Failed to connect to target", "CONNECTION_FAILURE"),
    ],
)
def test_nonzero_exit_failure_class_is_preserved(monkeypatch, stderr, expected_reason):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(return_value=mock.Mock(returncode=2, stdout="", stderr=stderr)),
    )

    result = nmap_recon.run_nmap_recon(
        "example.com",
        enabled=True,
        confirm_authorized=True,
        config={"nmap_retry_count": 0},
    )

    assert result["status"] == "FAILED"
    assert result["reason_code"] == expected_reason


def test_nmap_diagnostics_and_parsed_service_fields_redact_secret_assignments(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    xml = _complete_xml(
        '<port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="https" product="token=sample-secret"/></port>'
    )
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(return_value=mock.Mock(returncode=0, stdout=xml, stderr="Authorization: Bearer sample-secret")),
    )

    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True)

    assert "sample-secret" not in result["stdout"]
    assert "sample-secret" not in result["stderr"]
    assert "sample-secret" not in result["ports"][0]["product"]


def test_xml_with_multiple_host_addresses_is_not_attributed_as_one_target(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    xml = (
        '<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host>'
        '<host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host>'
        '<runstats><finished exit="success"/><hosts up="2" down="0" total="2"/></runstats></nmaprun>'
    )
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(return_value=mock.Mock(returncode=0, stdout=xml, stderr="")),
    )

    result = nmap_recon.run_nmap_recon("example.com", enabled=True, confirm_authorized=True)

    assert result["status"] == "FAILED"
    assert result["reason_code"] == "TARGET_IDENTITY_MISMATCH"
    assert result["ports"] == []


def test_dns_resolution_failure_is_explicit_and_never_starts_nmap(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    observation = {
        "resolved": [],
        "a_addresses": [],
        "aaaa_addresses": [],
        "error": "gaierror",
        "error_detail": "name resolution failed",
        "observed_at_utc": "2026-12-09T00:00:00+00:00",
    }
    monkeypatch.setattr(nmap_recon, "_resolve_target_addresses", lambda _host: observation)
    monkeypatch.setattr(
        nmap_recon.subprocess,
        "run",
        mock.Mock(side_effect=AssertionError("Nmap must not run after DNS failure")),
    )

    result = nmap_recon.run_nmap_recon("unresolvable.invalid", enabled=True, confirm_authorized=True)

    assert result["status"] == "FAILED"
    assert result["reason_code"] == "DNS_FAILURE"
    assert result["dns_observation"] == observation
    assert result["execution_attempts"] == []


def test_thesis_bridge_forwards_the_canonical_nmap_object_unchanged(monkeypatch):
    nmap_result = {
        "status": "COMPLETED_WITH_OPEN_PORTS",
        "ports": [{"port": 443, "protocol": "tcp", "state": "open", "source_ip": "192.0.2.10"}],
        "execution_attempts": [{"phase": "phase2", "process_return_code": 0}],
    }
    captured = {}
    fake_st = SimpleNamespace(session_state={})

    def fake_integration(**kwargs):
        captured.update(kwargs)
        return {"status": "completed"}

    monkeypatch.setattr(app_module, "run_thesis_integration", fake_integration)
    monkeypatch.setattr(app_module, "st", fake_st)

    app_module.run_thesis_runtime_bridge(
        target_url="https://example.com",
        fingerprint={},
        nmap_result=nmap_result,
        scan_id="audit-scan",
    )

    assert captured["evidence_map"]["nmap_evidence"] is nmap_result



def test_multiple_dns_addresses_scan_only_selected_in_scope(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(
        nmap_recon,
        "_resolve_target_addresses",
        lambda hostname: {
            "resolved": ["198.51.100.20", "203.0.113.30"],
            "a_addresses": ["198.51.100.20", "203.0.113.30"],
            "aaaa_addresses": ["2001:db8::20"],
            "error": None,
            "observed_at_utc": "2026-12-09T00:00:00+00:00",
        },
    )
    captured = {}

    def fake_run(args, **kwargs):
        captured["args"] = args
        return mock.Mock(returncode=0, stdout=_complete_xml(
            '<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/></port>',
            address="198.51.100.20",
        ), stderr="")

    monkeypatch.setattr(nmap_recon.subprocess, "run", fake_run)
    result = nmap_recon.run_nmap_recon(
        "example.com",
        enabled=True,
        confirm_authorized=True,
        config={"nmap_scope_mode": "allowlist", "enforce_authorized_scope": True,
                "allowed_scan_targets": ["198.51.100.20"]},
    )
    assert result["selected_ip_address"] == "198.51.100.20"
    assert result["resolved_ip_addresses"] == ["198.51.100.20", "203.0.113.30"]
    assert result["a_addresses"] == ["198.51.100.20", "203.0.113.30"]
    assert result["aaaa_addresses"] == ["2001:db8::20"]
    assert result["multiple_resolved_addresses"] is True
    assert result["address_coverage"] == "one selected resolved IP"
    assert result["protocol_coverage"] == "tcp"
    assert result["scan_reliability"] == "Medium"
    assert "203.0.113.30" not in captured["args"]


def test_out_of_scope_resolved_address_is_blocked(monkeypatch):
    monkeypatch.setattr(nmap_recon, "shutil", mock.Mock())
    monkeypatch.setattr(nmap_recon.shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(
        nmap_recon,
        "_resolve_target_addresses",
        lambda hostname: {"resolved": ["203.0.113.30"], "error": None,
                         "observed_at_utc": "2026-12-09T00:00:00+00:00"},
    )
    result = nmap_recon.run_nmap_recon(
        "example.com",
        enabled=True,
        confirm_authorized=True,
        config={"nmap_scope_mode": "allowlist", "enforce_authorized_scope": True,
                "allowed_scan_targets": ["198.51.100.20"]},
    )
    assert result["status"] == "BLOCKED_BY_SCOPE"
    assert result["selected_ip_address"] is None


def test_cdn_edge_warning_does_not_claim_origin(monkeypatch):
    result = nmap_recon.run_nmap_recon(
        "example.com",
        enabled=False,
        confirm_authorized=True,
    )
    assert "SKIPPED" == result["status"]

    cdn_conflict = nmap_recon.evaluate_nmap_conflicts(
        {"server_header": "railway-hikari", "detected_cdn": "Cloudflare"},
        {"ports": [{"port": 443, "state": "open", "service": "https"}]},
    )
    assert cdn_conflict["origin_server_evidence"] is False
    assert cdn_conflict["edge_infrastructure_detected"] is True


def test_no_edge_signal_still_does_not_claim_nmap_scanned_the_origin():
    report = nmap_recon.evaluate_nmap_conflicts(
        {},
        {"ports": [{"port": 443, "state": "open", "service": "https"}]},
    )
    assert report["edge_infrastructure_detected"] is False
    assert report["origin_server_evidence"] is False


def test_browser_edge_name_does_not_trigger_edge_infrastructure_classification():
    assert nmap_recon._detect_edge_infrastructure({"technologies": ["Microsoft Edge"]}) is False


def test_filtered_and_open_filtered_ports_remain_distinct():
    xml = _complete_xml(
        '<port protocol="tcp" portid="80"><state state="filtered" reason="no-response"/></port>'
        '<port protocol="udp" portid="161"><state state="open|filtered" reason="no-response"/></port>'
    )
    result = nmap_recon._parse_nmap_xml(xml, "example.com")
    states = {port["protocol"]: port["state"] for port in result["ports"]}
    assert states["tcp"] == "filtered"
    assert states["udp"] == "open|filtered"
    assert result["status"] == "PARTIAL"
    assert result["reason_code"] == "INCONCLUSIVE_PORT_STATES"
    assert result["open_port_count"] == 0


def test_completed_closed_extraport_summary_supports_no_open_result():
    result = nmap_recon._parse_nmap_xml(
        _complete_xml('<extraports state="closed" count="1000"/>'),
        "example.com",
    )
    assert result["status"] == "COMPLETED_NO_OPEN_PORTS"
    assert result["extraport_summaries"] == [{
        "state": "closed",
        "count": 1000,
        "source_ip": "192.0.2.10",
    }]


def test_open_extraport_summary_is_counted_without_inventing_port_numbers():
    result = nmap_recon._parse_nmap_xml(
        _complete_xml('<extraports state="open" count="2"/>'),
        "example.com",
    )
    assert result["status"] == "COMPLETED_WITH_OPEN_PORTS"
    assert result["open_port_count"] == 2
    assert result["ports"] == []


def test_filtered_extraport_summary_cannot_be_called_no_open():
    result = nmap_recon._parse_nmap_xml(
        _complete_xml('<extraports state="filtered" count="1000"/>'),
        "example.com",
    )
    assert result["status"] == "PARTIAL"
    assert result["reason_code"] == "INCONCLUSIVE_PORT_STATES"


def test_completed_host_without_port_data_is_not_a_no_open_result():
    result = nmap_recon._parse_nmap_xml(
        '<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>'
        '<ports/></host><runstats><finished exit="success"/></runstats></nmaprun>',
        "example.com",
    )
    assert result["status"] == "FAILED"
    assert result["reason_code"] == "PORT_DATA_MISSING"


def test_port_entry_without_a_valid_state_is_a_parser_failure():
    result = nmap_recon._parse_nmap_xml(
        _complete_xml('<port protocol="tcp" portid="80"/>'),
        "example.com",
    )
    assert result["status"] == "FAILED"
    assert result["reason_code"] == "PARSER_FAILURE"


def test_parser_selects_the_xml_ip_that_matches_the_scanned_address():
    xml = (
        '<nmaprun><host><status state="up"/>'
        '<address addr="2001:db8::10" addrtype="ipv6"/>'
        '<address addr="192.0.2.10" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host>'
        '<runstats><finished exit="success"/></runstats></nmaprun>'
    )
    result = nmap_recon._parse_nmap_xml(xml, "example.com", expected_ip="192.0.2.10")
    assert result["source_ips"] == ["192.0.2.10"]
    assert result["ports"][0]["source_ip"] == "192.0.2.10"


def test_duplicate_ports_are_deduplicated_and_unknown_service_is_preserved():
    xml = _complete_xml(
        '<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/></port>'
        '<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/></port>'
    )
    result = nmap_recon._parse_nmap_xml(xml, "example.com")
    assert len(result["ports"]) == 1
    assert result["ports"][0]["service"] is None
    assert result["ports"][0]["confidence"] == "very_low"
    assert result["status"] == "COMPLETED_WITH_OPEN_PORTS"


def test_truncated_xml_is_failed_or_partial_never_noopen():
    result = nmap_recon._parse_nmap_xml(
        "<nmaprun><host><ports><port protocol=\"tcp\" portid=\"80\"><state state=\"open\"",
        "example.com",
    )
    assert result["status"] == "FAILED"
    assert result["reason_code"] == "PARSER_FAILURE"
    assert result["ports"] == []


def test_f5_vendor_specific_edge_evidence_is_confirmed():
    report = xcti_engine.build_technology_attribution_report({
        "server_banner": "BIG-IP",
        "headers": {"Set-Cookie": "BIGipServerpool=abc"},
        "technology_evidence_timestamps": ["2026-12-09T00:00:00+00:00"],
    })
    assert report["edge_attribution"]["status"] == "confirmed_vendor_specific_edge_signal"
    assert report["edge_attribution"]["vendor"] == "F5 BIG-IP"


def test_generic_railway_proxy_does_not_confirm_f5():
    report = xcti_engine.build_technology_attribution_report({
        "server_banner": "railway-hikari",
        "headers": {"x-railway-edge": "edge"},
        "technology_evidence_timestamps": ["2026-12-09T00:00:00+00:00"],
    })
    assert report["edge_attribution"]["status"] in {"generic_reverse_proxy", "unknown_edge_technology"}
    assert report["edge_attribution"]["vendor"] is None


def test_conflicting_edge_evidence_preserves_separate_timestamps():
    report = xcti_engine.build_technology_attribution_report({
        "server_banner": "railway-hikari",
        "headers": {"Server": "railway-hikari", "x-railway-edge": "edge"},
        "technology_evidence_timestamps": [
            "2026-12-09T00:00:00+00:00",
            "2026-12-08T00:00:00+00:00",
        ],
    })
    assert len(report["edge_attribution"]["source_timestamps"]) == 2
