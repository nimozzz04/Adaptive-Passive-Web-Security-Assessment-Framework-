import math
import ipaddress
import re
import socket
import uuid
from copy import deepcopy
from dataclasses import fields, is_dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse
import requests
import pandas as pd
import streamlit as st
import cve_engine
import risk_predictor
import xcti_engine
import canary_monitor
import pila_engine
from modules import nmap_recon
from thesis_orchestrator import run_thesis_integration
from thesis_ui_helpers import build_thesis_evidence_summary, build_thesis_pipeline_status, build_thesis_trace_items
from attack_surface_evidence_correlator import has_category_relevant_verification_evidence
from http_response_classification import classify_http_response
from scoped_http import scoped_request


def get_etree_recommendation(rule_id: str) -> str:
    return xcti_engine.get_etree_recommendation(rule_id)


def get_etree_impact(rule_id: str) -> str:
    return xcti_engine.get_etree_impact(rule_id)


def new_live_scan_result(target_url):
    """Create an isolated result container for one button-triggered scan."""
    scan_id = uuid.uuid4().hex
    created_at = datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": 1,
        "scan_id": scan_id,
        "target": target_url,
        "scan_timestamp": created_at,
        "created_at": created_at,
        "collection_mode": None,
        "result_status": "collecting",
        "scan_status": "running",
        "errors": [],
        "stages": {
            "target_validation": "pending",
            "target_collection": "pending",
            "profile_collection": "pending",
            "banner_intelligence": "pending",
            "technology_attribution": "pending",
            "nmap": "pending",
            "nvd": "pending",
            "cisa_kev": "pending",
            "ctci": "pending",
            "attack_surface": "pending",
            "pila": "pending",
            "thesis_pipeline": "pending",
            "research_reporting": "pending",
        },
        "nvd": {"status": "pending", "records": [], "complete": False},
        "ctci": {"status": "incomplete", "score": None},
        "evidence_bundle": {},
        "final_assessment": {},
    }


_TERMINAL_STAGE_STATUSES = {
    "pending", "running", "completed", "partial", "failed", "skipped", "unavailable"
}


def _normalize_stage_status(value, default="unavailable"):
    """Map module-specific result labels to the canonical scan-stage vocabulary."""
    status = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if status in _TERMINAL_STAGE_STATUSES:
        return status
    if status in {"success", "successful", "complete", "completed", "active", "available", "empty", "fresh", "ok"}:
        return "completed"
    if status in {"incomplete", "provisional", "inconclusive", "stale"}:
        return "partial"
    if status in {"completed_with_open_ports", "completed_no_open_ports"}:
        return "completed"
    if status in {"timed_out", "partial"}:
        return "partial"
    if status in {"blocked_by_scope", "blocked_by_authorization", "not_installed"}:
        return "unavailable"
    if status in {"insufficient_evidence", "malformed", "unknown"}:
        return "unavailable"
    if status in {"error", "exception", "failure", "invalid_query"}:
        return "failed"
    return default


def _stage_status_from_result(result, default="unavailable"):
    if not isinstance(result, dict):
        return default
    if result.get("error") and not result.get("status"):
        return "failed"
    return _normalize_stage_status(result.get("status"), default=default)


def _validate_scan_target(target_url, local_validation=False):
    """Validate URL syntax without external resolution or contact."""
    try:
        parsed = urlparse(str(target_url))
        _ = parsed.port
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
            raise ValueError("Target must be an absolute HTTP or HTTPS URL with a hostname.")
        hostname = str(parsed.hostname).strip().lower()
        if local_validation:
            try:
                address = ipaddress.ip_address(hostname)
                if not address.is_loopback:
                    raise ValueError("Local Validation Mode accepts only 127.0.0.1 or ::1.")
            except ValueError as exc:
                if isinstance(exc, ipaddress.AddressValueError):
                    raise ValueError("Local Validation Mode rejects DNS names; use 127.0.0.1 or ::1.") from exc
                raise
    except ValueError as exc:
        return {"status": "failed", "error": type(exc).__name__, "message": str(exc)}
    return {"status": "completed"}


def _record_scan_error(scan_result, stage, error):
    """Append structured stage failure information without changing other evidence."""
    scan_result.setdefault("errors", []).append({
        "stage": stage,
        "error": type(error).__name__,
        "message": str(error),
    })
    if stage in scan_result.setdefault("stages", {}):
        scan_result["stages"][stage] = "failed"


def _derive_thesis_pipeline_status(thesis_result):
    """Derive the overall thesis state from the bridge result and its stage map."""
    if not thesis_result:
        return "unavailable"
    if isinstance(thesis_result, dict) and str(thesis_result.get("status", "")).lower() == "failed":
        return "failed"

    payload = thesis_result.get("payload") if isinstance(thesis_result, dict) else thesis_result
    if isinstance(payload, dict):
        if str(payload.get("status", "")).lower() == "failed":
            return "failed"
        stage_status = payload.get("stage_status") or {}
    else:
        stage_status = getattr(payload, "stage_status", None) or {}
    if not isinstance(stage_status, dict) or not stage_status:
        return _normalize_stage_status(
            thesis_result.get("status") if isinstance(thesis_result, dict) else None,
            default="unavailable",
        )

    statuses = [_normalize_stage_status(value) for value in stage_status.values()]
    completed = sum(status == "completed" for status in statuses)
    failures = sum(status == "failed" for status in statuses)
    useful = sum(status in {"completed", "partial"} for status in statuses)
    if failures and not useful:
        return "failed"
    if failures or any(status in {"partial", "unavailable"} for status in statuses):
        return "partial" if useful else "failed"
    if statuses and all(status == "skipped" for status in statuses):
        return "skipped"
    if completed:
        return "completed"
    return "unavailable"


class FrozenDict(dict):
    """A dict-compatible result mapping that rejects mutation after finalization."""

    def __init__(self, values=()):
        dict.__init__(self, ((key, _freeze_result_value(value)) for key, value in dict(values).items()))

    def _immutable(self, *_args, **_kwargs):
        raise TypeError("Finalized scan results are immutable")

    def __reduce__(self):
        return (FrozenDict, (dict(self),))

    __setitem__ = _immutable
    __delitem__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable
    __ior__ = _immutable


class FrozenList(list):
    """A list-compatible result sequence that rejects mutation after finalization."""

    def __init__(self, values=()):
        list.__init__(self, (_freeze_result_value(value) for value in values))

    def _immutable(self, *_args, **_kwargs):
        raise TypeError("Finalized scan results are immutable")

    def __reduce__(self):
        return (FrozenList, (list(self),))

    __setitem__ = _immutable
    __delitem__ = _immutable
    __iadd__ = _immutable
    __imul__ = _immutable
    append = _immutable
    clear = _immutable
    extend = _immutable
    insert = _immutable
    pop = _immutable
    remove = _immutable
    reverse = _immutable
    sort = _immutable


class FrozenNamespace:
    """Attribute-compatible immutable view of dataclass result fields."""

    def __init__(self, values):
        object.__setattr__(self, "_values", FrozenDict(values))

    def __getattr__(self, name):
        try:
            return self._values[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def __setattr__(self, _name, _value):
        raise TypeError("Finalized scan results are immutable")

    def __reduce__(self):
        return (FrozenNamespace, (dict(self._values),))


def _freeze_result_value(value):
    if isinstance(value, FrozenDict) or isinstance(value, FrozenList):
        return value
    if isinstance(value, dict):
        return FrozenDict(value)
    if isinstance(value, list):
        return FrozenList(value)
    if isinstance(value, tuple):
        return tuple(_freeze_result_value(item) for item in value)
    if isinstance(value, set):
        return frozenset(_freeze_result_value(item) for item in value)
    if is_dataclass(value) and not isinstance(value, type):
        return FrozenNamespace({field.name: getattr(value, field.name) for field in fields(value)})
    return value


def finalize_live_scan_result(scan_result):
    """Create a terminal, deeply immutable, dict/list-compatible scan snapshot."""
    result = deepcopy(scan_result)
    stages = result.setdefault("stages", {})
    for stage, status in list(stages.items()):
        normalized = _normalize_stage_status(status)
        stages[stage] = "unavailable" if normalized in {"pending", "running"} else normalized
    errors = result.setdefault("errors", [])
    failures = sum(status == "failed" for status in stages.values())
    successful = sum(status in {"completed", "partial"} for status in stages.values())
    if failures and not successful:
        result["scan_status"] = "failed"
    elif failures or any(status in {"partial", "unavailable"} for status in stages.values()):
        result["scan_status"] = "partial" if successful else "failed"
    elif stages and all(status == "skipped" for status in stages.values()):
        result["scan_status"] = "skipped"
    elif successful:
        result["scan_status"] = "completed"
    else:
        result["scan_status"] = "unavailable"
    result["errors"] = errors
    result["result_status"] = "finalized"
    result["finalized_at"] = datetime.now(timezone.utc).isoformat()
    return _freeze_result_value(result)


def thesis_result_matches_scan(thesis_result, scan_result):
    """Prevent a thesis projection from a different target scan being rendered."""
    if not isinstance(thesis_result, dict) or not isinstance(scan_result, dict):
        return False
    metadata = thesis_result.get("source_metadata") or {}
    return (
        metadata.get("scan_id") == scan_result.get("scan_id")
        and thesis_result.get("target_url") == scan_result.get("target")
    )


def _bind_thesis_result(result, target_url, collection_mode, scan_id):
    return {
        "target_url": target_url,
        "source_metadata": {"collection_mode": collection_mode, "scan_id": scan_id},
        "payload": result,
    }


def _normalize_optional_score(value, minimum=0.0, maximum=100.0):
    """Return a finite in-range score, preserving missing or malformed as None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(score) or score < minimum or score > maximum:
        return None
    return score


def _nvd_target_attribution(target_key, is_cpe, fingerprint):
    """Use explicit CPE input or fingerprint evidence; never infer a CPE mapping."""
    fingerprint = fingerprint if isinstance(fingerprint, dict) else {}
    supplied = fingerprint.get("nvd_target_attribution")
    if isinstance(supplied, dict):
        return dict(supplied)

    attribution = {
        "candidate_product": None,
        "candidate_version": None,
        "product_evidence": [],
        "version_evidence": [],
        "target_cpes": [],
        "product_confirmed": False,
        "version_confirmed": False,
        "origin_hidden": False,
        "conflict": False,
    }

    if is_cpe and cve_engine._is_valid_cpe_23(str(target_key or "")):
        parsed = cve_engine._parse_cpe_23(str(target_key))
        if parsed is not None:
            attributes = parsed["attributes"]
            states = parsed["attribute_states"]
            source = "user-supplied CPE search input"
            product = attributes["product"] if states["product"] == "VALUE" else None
            version = attributes["version"] if states["version"] == "VALUE" else None
            if product and not cve_engine._has_unescaped_cpe_wildcard(parsed["raw_attributes"]["product"]):
                attribution["candidate_product"] = product
                attribution["product_evidence"] = [{"source": source, "value": product}]
            if version and not cve_engine._has_unescaped_cpe_wildcard(parsed["raw_attributes"]["version"]):
                attribution["candidate_version"] = version
                attribution["version_evidence"] = [{"source": source, "value": version}]
            attribution["target_cpes"] = [{
                "cpe": str(target_key),
                "evidence": [{"source": source}],
            }]
        return attribution

    tech_report = xcti_engine.build_technology_attribution_report(fingerprint) if fingerprint else {}
    origin = str(tech_report.get("origin_technology") or "").strip()
    normalized_origin = re.sub(r"[^a-z0-9]+", "", origin.casefold())
    attribution["origin_hidden"] = normalized_origin in {
        "", "unknown", "technologyunknown", "hiddennotdirectlyvisible",
        "originserverhidden", "none", "notavailable",
    }
    attribution["conflict"] = str(tech_report.get("conflict_status") or "").strip().upper().startswith(
        "CONFLICT DETECTED"
    )
    if not attribution["origin_hidden"]:
        attribution["candidate_product"] = origin
        attribution["product_evidence"] = [{
            "source": "technology attribution report",
            "value": origin,
        }]

    version_evidence = fingerprint.get("server_version_evidence")
    if isinstance(version_evidence, dict):
        version_product = str(version_evidence.get("product") or "").strip()
        version = version_evidence.get("version")
        observed_source = version_evidence.get("source")
        if (
            version_product
            and version_product.casefold() == origin.casefold()
            and isinstance(version, str)
            and version.strip()
            and isinstance(observed_source, str)
            and observed_source.strip()
        ):
            attribution["candidate_version"] = version.strip()
            attribution["version_evidence"] = [{
                "source": observed_source.strip(),
                "value": version.strip(),
                "observed_value": version_evidence.get("observed_value"),
            }]
    return attribution


def run_live_ctci_assessment(target_key, is_cpe, fingerprint):
    """Fetch NVD first, then construct current-scan-only CTCI inputs."""
    if is_cpe and not cve_engine._is_valid_cpe_23(str(target_key or "")):
        nvd_result = cve_engine._nvd_result(
            "invalid_query", error="CPE mode requires a valid CPE 2.3 identifier. No keyword fallback was attempted."
        )
    elif not str(target_key or "").strip():
        nvd_result = cve_engine._nvd_result(
            "skipped", error="No sufficiently attributable origin technology or valid CPE was available for NVD lookup."
        )
    else:
        nvd_result = cve_engine.fetch_nvd_data_structured(target_key, is_cpe=is_cpe)
    target_attribution = _nvd_target_attribution(target_key, is_cpe, fingerprint)
    nvd_records = []
    for record in nvd_result.get("records", []):
        if not isinstance(record, dict):
            continue
        normalized_record = dict(record)
        normalized_record.setdefault("retrieved_at_utc", nvd_result.get("retrieved_at_utc"))
        normalized_record.setdefault("retrieval_mode", nvd_result.get("retrieval_mode", "unknown"))
        assessment = cve_engine.evaluate_cve_applicability(normalized_record, target_attribution)
        assessment["nvd_retrieval_status"] = nvd_result.get("status", "unknown")
        assessment["nvd_retrieval_complete"] = nvd_result.get("complete") is True
        if not assessment["nvd_retrieval_complete"] and assessment["status"] == "CONFIRMED_APPLICABLE":
            assessment["status"] = "NVD_RETRIEVAL_INCOMPLETE"
            assessment["reason"] = "The NVD query was partial; applicability was not promoted to confirmed."
        normalized_record["applicability_assessment"] = assessment
        normalized_record["applicability_status"] = assessment["status"]
        normalized_record["applicability"] = (
            "target-attributable"
            if assessment["status"] == "CONFIRMED_APPLICABLE"
            else "unknown"
        )
        nvd_records.append(normalized_record)
    nvd_result = {
        **nvd_result,
        "records": nvd_records,
        "applicability_summary": {
            status: sum(record["applicability_status"] == status for record in nvd_records)
            for status in sorted({record["applicability_status"] for record in nvd_records})
        },
    }

    evidence = {}
    evidence_sources = {}
    tech_confidence = fingerprint.get("technology_confidence")
    if tech_confidence is not None:
        evidence["tech_confidence"] = tech_confidence
        evidence_sources["tech_confidence"] = fingerprint.get("technology_confidence_source") or "technology attribution report"

    # NVD keyword matches are reference candidates until target applicability is verified.
    attributable = [
        item for item in nvd_records
        if isinstance(item, dict)
        and str(item.get("applicability", "")).strip().lower()
        in {"target-attributable", "target attributable", "target"}
    ]
    cvss_values = [
        item["score"] for item in attributable
        if isinstance(item.get("score"), (int, float))
        and not isinstance(item.get("score"), bool)
        and 0.0 <= item["score"] <= 10.0
    ]
    if cvss_values:
        evidence["avg_cvss"] = sum(cvss_values) / len(cvss_values)
        evidence["critical_cve_count"] = sum(score >= 9.0 for score in cvss_values)
        evidence_sources["avg_cvss"] = "NVD records marked target-attributable"
        evidence_sources["critical_cve_count"] = "NVD records marked target-attributable"

    headers = fingerprint.get("inspected_headers") or fingerprint.get("headers") or {}
    if not isinstance(headers, dict):
        headers = {}
    checks = [
        "strict-transport-security", "content-security-policy", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy",
    ]
    successful_http_response = bool(headers) or any(
        isinstance(layer, dict)
        and str(layer.get("status") or "").strip().lower() in {"success", "ok", "complete"}
        and layer.get("status_code") is not None
        for layer in fingerprint.get("layer_results") or []
    )
    if successful_http_response:
        missing = sum(not any(name in str(key).lower() for key in headers) for name in checks)
        evidence["security_header_exposure"] = (missing / len(checks)) * 100
        evidence_sources["security_header_exposure"] = "current scan HTTP response headers"
    for key, value in (
        ("evidence_reliability", fingerprint.get("evidence_reliability")),
        ("attribution_confidence", fingerprint.get("technology_confidence")),
    ):
        if value is not None:
            evidence[key] = value
            evidence_sources[key] = "current scan evidence assessment" if key == "evidence_reliability" else "technology attribution report"

    evidence["sources"] = evidence_sources

    score, breakdown = xcti_engine.compute_ctci(evidence)
    breakdown.update({
        "status": "provisional",
        "completeness_note": (
            "NVD candidates are not confirmed target vulnerabilities; exploit availability "
            "and target applicability are unverified."
        ),
        "nvd_status": nvd_result.get("status", "unknown"),
        "unverified_inputs": ["target_attributable_cvss", "exploit_availability"],
        "formula_defaults_applied": [
            key for key in (
                "tech_confidence", "avg_cvss", "critical_cve_count",
                "exploit_availability", "security_header_exposure",
                "evidence_reliability", "attribution_confidence",
            ) if key not in evidence
        ],
    })
    component_names = {
        "avg_cvss": "avg_cvss",
        "critical_cve_count": "critical_count",
        "exploit_availability": "exploit_availability",
    }
    for evidence_key, component_key in component_names.items():
        if evidence_key not in evidence:
            breakdown.get("raw_components", {})[component_key] = None
    for evidence_key, component_key in (
        ("tech_confidence", "tech_confidence"),
        ("security_header_exposure", "header_exposure"),
        ("evidence_reliability", "evidence_reliability"),
        ("attribution_confidence", "attribution_confidence"),
    ):
        if evidence_key not in evidence:
            breakdown.get("raw_components", {})[component_key] = None
    breakdown["status"] = "provisional" if breakdown.get("formula_defaults_applied") else "complete"
    breakdown["completeness_policy"] = {
        "status": breakdown["status"],
        "required_components": [
            "tech_confidence", "avg_cvss", "critical_cve_count", "exploit_availability",
            "security_header_exposure", "evidence_reliability", "attribution_confidence",
        ],
        "minimum_complete_policy": (
            "A numeric heuristic may be calculated with formula defaults for backward compatibility; "
            "it is complete only when every required component is observed. Otherwise it is provisional."
        ),
        "score_withheld": False,
    }
    return nvd_result, evidence, score, breakdown


def resolve_origin_technology_key(fingerprint):
    """Return a supported backend technology only when attribution is explicit."""
    if not isinstance(fingerprint, dict) or not fingerprint:
        return None
    report = xcti_engine.build_technology_attribution_report(fingerprint)

    origin = str(report.get("origin_technology") or "").strip()
    normalized = re.sub(r"[^a-z0-9]+", "", origin.lower())
    if not normalized or normalized in {
        "unknown", "technologyunknown", "hiddennotdirectlyvisible",
        "originserverhidden", "none", "notavailable",
    }:
        return None
    if str(report.get("conflict_status") or "").strip().upper().startswith("CONFLICT DETECTED"):
        return None

    aliases = {
        "apache": "apache", "apachehttpd": "apache",
        "nginx": "nginx", "litespeed": "litespeed", "lsws": "litespeed",
        "openresty": "openresty", "caddy": "caddy", "tomcat": "tomcat",
        "jetty": "jetty", "gunicorn": "gunicorn", "uwsgi": "uwsgi",
        "express": "express", "nodejs": "nodejs", "node": "nodejs",
        "php": "php", "laravel": "laravel", "aspnet": "asp.net",
        "iis": "iis", "microsoftiis": "iis",
    }
    return aliases.get(normalized)


def build_xcti_evidence_payload(
    fingerprint=None,
    ctci_score=None,
    attack_score=None,
    ctci_breakdown=None,
    attack_breakdown=None,
    tech_report=None,
    etree_report=None,
    ptsi_report=None,
    conflicts=None,
    timeline_events=None,
    target_url=None,
):
    fingerprint = fingerprint or {}
    tech_report = tech_report or xcti_engine.build_technology_attribution_report(fingerprint) if fingerprint else {}
    etree_report = etree_report or xcti_engine.build_evidence_transition_reasoning_report(fingerprint) if fingerprint else {}
    ptsi_report = ptsi_report or xcti_engine.build_passive_threat_stability_index(fingerprint) if fingerprint else {}
    ctci_breakdown = ctci_breakdown or {}
    attack_breakdown = attack_breakdown or {}

    if ctci_score is None:
        ctci_score = ctci_breakdown.get("score") if isinstance(ctci_breakdown, dict) else None
    if attack_score is None:
        attack_score = attack_breakdown.get("score") if isinstance(attack_breakdown, dict) else None
    attack_score = _normalize_optional_score(attack_score)

    declared_ctci_status = ctci_breakdown.get("status") if isinstance(ctci_breakdown, dict) else None
    if declared_ctci_status not in {"complete", "provisional", "incomplete", "unknown"}:
        ctci_status = "unknown" if ctci_score is not None else "incomplete"
    elif ctci_score is None and declared_ctci_status == "complete":
        ctci_status = "incomplete"
    else:
        ctci_status = declared_ctci_status
    ctci_formula_defaults = (
        ctci_breakdown.get("formula_defaults_applied", [])
        if isinstance(ctci_breakdown, dict)
        else []
    )
    ctci_reported_level = (
        ctci_breakdown.get("level", "Unknown")
        if ctci_status == "complete" and isinstance(ctci_breakdown, dict)
        else "Provisional" if ctci_status == "provisional"
        else "Incomplete" if ctci_status == "incomplete"
        else "Unknown"
    )

    technology_candidates = fingerprint.get("technologies") or fingerprint.get("detected_stack") or fingerprint.get("technology") or []
    if isinstance(technology_candidates, str):
        technology_candidates = [technology_candidates]
    elif not isinstance(technology_candidates, list):
        technology_candidates = []

    if not technology_candidates:
        candidate = tech_report.get("detected_technology") or tech_report.get("primary_technology") or fingerprint.get("technology") or fingerprint.get("technology_guess")
        if isinstance(candidate, list):
            technology_candidates = candidate
        elif candidate:
            technology_candidates = [candidate]

    supporting_evidence = []
    if isinstance(tech_report, dict):
        for source in tech_report.get("evidence_sources") or []:
            if source and source not in supporting_evidence:
                supporting_evidence.append(str(source))

    if isinstance(fingerprint, dict):
        banner = fingerprint.get("server_banner") or fingerprint.get("banner")
        if banner and "banner" not in supporting_evidence:
            supporting_evidence.append("banner")
        headers = fingerprint.get("inspected_headers") or fingerprint.get("headers") or {}
        if isinstance(headers, dict):
            for key in headers.keys():
                key_name = str(key)
                if key_name and key_name not in supporting_evidence:
                    supporting_evidence.append(key_name)

    if not supporting_evidence and isinstance(etree_report, dict):
        for item in etree_report.get("observed_facts") or []:
            if item and item not in supporting_evidence:
                supporting_evidence.append(str(item))

    payload = {
        "source": "xcti_engine",
        "collection_method": "passive",
        "target": target_url or fingerprint.get("target") or fingerprint.get("hostname") or None,
        "ctci_score": float(ctci_score) if ctci_score is not None else None,
        "ctci_status": ctci_status,
        "ctci_formula_defaults_applied": list(ctci_formula_defaults),
        "attack_surface_score": attack_score,
        "technology_attribution": tech_report or {},
        "technology_candidates": technology_candidates,
        "supporting_evidence": supporting_evidence,
        "ctci": {
            "score": float(ctci_score) if ctci_score is not None else (ctci_breakdown or {}).get("score"),
            "level": ctci_reported_level,
            "status": ctci_status,
            "formula_defaults_applied": list(ctci_formula_defaults),
            "interpretation": "Provisional heuristic score; not a calibrated risk probability." if ctci_status == "provisional" else None,
            "breakdown": ctci_breakdown or {},
            "source": "xcti_engine",
        },
        "attack_surface": {
            "score": attack_score,
            "status": "available" if attack_score is not None else "unavailable",
            "level": (attack_breakdown or {}).get("level", "Unknown"),
            "breakdown": attack_breakdown or {},
            "source": "xcti_engine",
        },
        "etre": etree_report or {},
        "ptsi": ptsi_report or {},
        "conflicts": conflicts or {},
        "timeline_events": timeline_events or [],
        "provenance": {
            "source_module": "xcti_engine",
            "collection_method": "passive",
            "target": target_url or fingerprint.get("target") or fingerprint.get("hostname") or None,
            "confidence": fingerprint.get("confidence_score") or fingerprint.get("technology_confidence") or fingerprint.get("confidence") or 0,
        },
    }
    if isinstance(payload["technology_attribution"], dict):
        payload["technology_attribution"].setdefault("confidence", fingerprint.get("confidence_score") or fingerprint.get("technology_confidence") or fingerprint.get("confidence") or 0)
    return payload


def _normalize_kev_evidence(kev_results, target_url=None):
    if not isinstance(kev_results, list):
        return []

    normalized = []
    for item in kev_results:
        if not isinstance(item, dict):
            continue
        cve_id = item.get("cveID") or item.get("cve_id") or item.get("CVE ID") or item.get("value")
        if not cve_id:
            continue
        cvss_score = _normalize_optional_score(item.get("CVSS Score", item.get("cvss_score")), 0.0, 10.0)
        cvss_source = item.get("CVSS Source") or item.get("cvss_source")
        cvss_version = item.get("CVSS Version") or item.get("cvss_version")
        cvss_available = cvss_score is not None and bool(cvss_source) and bool(cvss_version)
        vendor = item.get("vendorProject") or item.get("Vendor") or item.get("vendor") or item.get("vendor_project")
        product = item.get("product") or item.get("Product")
        description = item.get("shortDescription") or item.get("Summary Description") or item.get("description")
        ransomware_use = item.get("knownRansomwareUse") or item.get("Known Ransomware Use") or item.get("known_ransomware_use")
        normalized.append({
            "source": "cisa_kev",
            "collection_method": "read_only",
            "target": target_url or item.get("target") or "",
            "value": str(cve_id),
            "cve_id": str(cve_id),
            "vendorProject": vendor,
            "product": product,
            "vulnerabilityName": item.get("vulnerabilityName") or item.get("name"),
            "shortDescription": description,
            "dateAdded": item.get("dateAdded") or item.get("date_added"),
            "knownRansomwareUse": ransomware_use,
            "known_exploited": True,
            "severity": item.get("Severity") if cvss_available else "Unknown",
            "cvss_score": cvss_score if cvss_available else None,
            "cvss_source": cvss_source if cvss_available else None,
            "cvss_version": cvss_version if cvss_available else None,
            "metadata": {
                "source_module": "cisa_kev",
                "collection_method": "read_only",
                "target": target_url or item.get("target") or "",
                "vendorProject": vendor,
                "product": product,
                "vulnerabilityName": item.get("vulnerabilityName") or item.get("name"),
                "shortDescription": description,
                "dateAdded": item.get("dateAdded") or item.get("date_added"),
                "knownRansomwareUse": ransomware_use,
                "known_exploited": True,
                "severity": item.get("Severity") if cvss_available else "Unknown",
                "cvss_score": cvss_score if cvss_available else None,
                "cvss_source": cvss_source if cvss_available else None,
                "cvss_version": cvss_version if cvss_available else None,
            },
        })
    return normalized


def run_thesis_runtime_bridge(target_url, fingerprint=None, nmap_result=None, nvd_response=None, pila_report=None, xcti_payload=None, cwe_results=None, kev_results=None, collection_mode="authorized_non_intrusive", scan_id=None):
    try:
        if collection_mode == "strict_passive":
            evidence_map = {
                "passive_evidence": [], "banner_evidence": [], "technology_evidence": [],
                "target_interaction_evidence": [],
                "nmap_evidence": None, "cve_evidence": [], "pila_evidence": [],
                "xcti_evidence": [], "cwe_evidence": [], "threat_intelligence": [],
                "collection_mode": "strict_passive",
                "limitations": ["No third-party passive metadata providers are configured; target attribution and PTSI are unavailable."],
            }
            result = run_thesis_integration(
                target_url=None,
                evidence_map=evidence_map,
                source_metadata={"collection_mode": "strict_passive", "scan_id": scan_id},
            )
            bound_result = _bind_thesis_result(result, target_url, "strict_passive", scan_id)
            st.session_state["thesis_result"] = bound_result
            return bound_result

        collection_method = "authorized_non_intrusive"
        evidence_map = {
            "target_interaction_evidence": [
                {
                    "source": "target_http",
                    "collection_method": collection_method,
                    "target": target_url,
                    "value": fingerprint.get("server_banner") or fingerprint.get("banner") if isinstance(fingerprint, dict) else None,
                    "metadata": {
                        "source_module": "app.py",
                        "collection_method": collection_method,
                        "target": target_url,
                        "confidence": fingerprint.get("confidence_score") or fingerprint.get("confidence") if isinstance(fingerprint, dict) else None,
                    },
                },
                {
                    "source": "target_http",
                    "collection_method": collection_method,
                    "target": target_url,
                    "value": fingerprint.get("inspected_headers") or fingerprint.get("headers") if isinstance(fingerprint, dict) else None,
                    "metadata": {
                        "source_module": "app.py",
                        "collection_method": collection_method,
                        "target": target_url,
                    },
                },
            ],
            "passive_evidence": [],
            "banner_evidence": [
                {
                    "source": "target_http_banner",
                    "collection_method": collection_method,
                    "target": target_url,
                    "value": fingerprint.get("server_banner") or fingerprint.get("banner") if isinstance(fingerprint, dict) else None,
                    "metadata": {
                        "source_module": "cve_engine",
                        "collection_method": collection_method,
                        "target": target_url,
                    },
                }
            ],
            "technology_evidence": [
                {
                    "source": "xcti_engine",
                    "collection_method": collection_method,
                    "target": target_url,
                    "value": fingerprint.get("technologies") or fingerprint.get("detected_stack") if isinstance(fingerprint, dict) else None,
                    "metadata": {
                        "source_module": "xcti_engine",
                        "collection_method": collection_method,
                        "target": target_url,
                        "confidence": fingerprint.get("technology_confidence") or fingerprint.get("confidence_score") if isinstance(fingerprint, dict) else None,
                    },
                }
            ],
            "nmap_evidence": nmap_result if isinstance(nmap_result, (dict, list)) else None,
            "cve_evidence": nvd_response if isinstance(nvd_response, list) else [],
            "pila_evidence": [
                {
                    "source": "pila_engine",
                    "collection_method": collection_method,
                    "target": target_url,
                    "value": pila_report if isinstance(pila_report, dict) else None,
                    "metadata": {
                        "source_module": "pila_engine",
                        "collection_method": collection_method,
                        "target": target_url,
                    },
                }
            ],
            "xcti_evidence": [
                {
                    "source": "xcti_engine",
                    "collection_method": collection_method,
                    "target": target_url,
                    "value": xcti_payload if isinstance(xcti_payload, dict) else None,
                    "metadata": {
                        "source_module": "xcti_engine",
                        "collection_method": collection_method,
                        "target": target_url,
                    },
                }
            ],
            "cwe_evidence": cwe_results if isinstance(cwe_results, list) else [],
            "threat_intelligence": _normalize_kev_evidence(kev_results, target_url=target_url),
        }
        evidence_map["collection_mode"] = collection_mode
        result = run_thesis_integration(
            target_url=target_url,
            evidence_map=evidence_map,
            source_metadata={"collection_mode": collection_mode, "scan_id": scan_id},
            authorization_context={"confirmed": True, "method": "user_confirmation"},
        )
        bound_result = _bind_thesis_result(result, target_url, collection_mode, scan_id)
        st.session_state["thesis_result"] = bound_result
        return bound_result
    except Exception as exc:
        failure = {
            "status": "failed",
            "errors": [{"stage": "thesis_runtime_bridge", "error": type(exc).__name__, "message": str(exc)}],
        }
        bound_failure = _bind_thesis_result(failure, target_url, collection_mode, scan_id)
        st.session_state["thesis_result"] = bound_failure
        return bound_failure


# =====================================================================
# LIVE CISA KEV CATALOG INTEGRATION ENGINE
# =====================================================================
def render_thesis_intelligence_section(thesis_result=None):
    if not thesis_result:
        st.info("Thesis analysis not available for this scan.")
        return
    if isinstance(thesis_result, dict) and thesis_result.get("status") == "failed":
        for error in thesis_result.get("errors", []):
            st.error(f"Thesis analysis failed at {error.get('stage', 'unknown stage')}: {error.get('error', 'UnknownError')} — {error.get('message', '')}")
        return

    try:
        st.markdown("### Thesis Intelligence & Explainable Attack Surface Assessment")
        st.caption("This section surfaces the real outputs of the thesis orchestration pipeline for the current scan.")

        pipeline_status = build_thesis_pipeline_status(thesis_result)
        if pipeline_status:
            st.subheader("Pipeline Status")
            status_df = pd.DataFrame(pipeline_status)
            st.dataframe(status_df, use_container_width=True, hide_index=True)

        summary = build_thesis_evidence_summary(thesis_result)
        st.subheader("Evidence Summary")
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Normalized Evidence", summary.get("total_normalized", 0))
        col2.metric("Correlated Evidence", summary.get("total_correlated", 0))
        col3.metric("Repository Records", summary.get("total_repository_records", 0))
        col4.metric("Validation Reports", summary.get("total_validation_reports", 0))

        if summary.get("sources"):
            st.write("**Evidence Sources:** " + ", ".join(summary["sources"]))

        st.subheader("Evidence Traceability")
        trace_items = build_thesis_trace_items(thesis_result)
        for item in trace_items:
            st.write(f"- **{item['label']}:** {item['value']}")
            if item.get("detail"):
                st.caption(item["detail"])

        st.subheader("Adaptive Discovery & Verification")
        discovery_result = getattr(thesis_result, "discovery_result", None) or {}
        verification_result = getattr(thesis_result, "verification_result", None) or {}
        attack_surface_correlation = getattr(thesis_result, "attack_surface_correlation", None) or {}
        explainable_assessment = getattr(thesis_result, "explainable_assessment", None) or {}

        if isinstance(discovery_result, dict):
            discovery_sections = []
            for category in ["security_resources", "administrative_surfaces", "developer_interfaces", "framework_evidence", "identity_exposure", "configuration_exposure"]:
                items = discovery_result.get(category, []) or []
                if items:
                    discovery_sections.append((category, items))
            if discovery_sections:
                for category, items in discovery_sections:
                    with st.expander(f"Discovered {category}", expanded=False):
                        for item in items:
                            st.write(f"- {item.get('url') or item.get('subcategory') or item.get('category') or 'item'}")
                            if item.get("status_code") is not None:
                                st.caption(f"status: {item.get('status_code')}")
                            if item.get("resource_existence"):
                                st.caption(f"resource existence: {item.get('resource_existence')}")
                            if item.get("evidence"):
                                st.caption(f"evidence: {item.get('evidence')}")
            else:
                st.info("No adaptive discovery findings were captured for this scan.")

            probe_results = discovery_result.get("probe_results", []) or []
            if probe_results:
                with st.expander("Endpoint probe observations (not confirmed resources)", expanded=False):
                    for item in probe_results:
                        st.write(f"- {item.get('original_url') or item.get('url') or 'endpoint'}")
                        details = [
                            f"status: {item.get('status_code')}",
                            f"reachability: {'reachable' if item.get('reachable') else 'unreachable'}",
                            f"resource: {item.get('resource_existence') or 'inconclusive'}",
                        ]
                        if item.get("failure_reason"):
                            details.append(f"failure: {item.get('failure_reason')}")
                        if item.get("final_url") and item.get("final_url") != item.get("original_url"):
                            details.append(f"final URL: {item.get('final_url')}")
                        st.caption(" | ".join(details))

        if isinstance(verification_result, dict):
            verified_sections = []
            for category in ["verified_security_resources", "verified_admin_surfaces", "verified_developer_interfaces", "verified_framework_evidence", "verified_identity_exposure"]:
                items = verification_result.get(category, []) or []
                if items:
                    verified_sections.append((category, items))
            if verified_sections:
                for category, items in verified_sections:
                    with st.expander(f"Verification outcomes: {category}", expanded=False):
                        for item in items:
                            requested_url = item.get("original_url") or item.get("url") or ""
                            final_url = item.get("final_url") or item.get("url") or ""
                            display_url = final_url if final_url != requested_url else requested_url
                            st.write(f"- {display_url or item.get('subcategory') or item.get('category') or 'item'}")
                            if display_url and display_url != requested_url:
                                st.caption(f"requested URL: {requested_url}")
                            status = item.get("verification_status")
                            score = item.get("verification_score")
                            evidence_was_rejected = False
                            positive_statuses = {
                                "Verified",
                                "Likely",
                                "Strong Evidence",
                                "Medium Evidence",
                            }
                            category_for_evidence = {
                                "verified_security_resources": "security_resources",
                                "verified_admin_surfaces": "administrative_surfaces",
                                "verified_developer_interfaces": "developer_interfaces",
                                "verified_framework_evidence": "framework_evidence",
                                "verified_identity_exposure": "identity_exposure",
                            }.get(category, category)
                            if status in positive_statuses:
                                classification = classify_http_response(item.get("status_code"))
                                if classification["response_class"] != "successful" and item.get("status_code") is not None:
                                    status = classification["verification_status"]
                                    score = 0
                                elif (
                                    item.get("resource_existence") == "redirected"
                                    and final_url == requested_url
                                ):
                                    status = "Not Verified"
                                    score = 0
                                    evidence_was_rejected = True
                                elif not has_category_relevant_verification_evidence(
                                    category_for_evidence,
                                    item.get("verification_evidence"),
                                    status,
                                ):
                                    status = "Not Verified"
                                    score = 0
                                    evidence_was_rejected = True
                            if status:
                                st.caption(f"verification status: {status}")
                            if score is not None:
                                st.caption(f"verification strength: {score}")
                            if item.get("verification_evidence"):
                                evidence_label = (
                                    "unaccepted raw verification evidence"
                                    if evidence_was_rejected
                                    else "verification evidence"
                                )
                                st.caption(f"{evidence_label}: {item.get('verification_evidence')}")
            else:
                st.info("No exposure verification findings were captured for this scan.")

        st.subheader("ASEC & EASAE")

        if isinstance(attack_surface_correlation, dict) and attack_surface_correlation.get("attack_surface_objects"):
            with st.expander("Attack Surface Correlation (ASEC)", expanded=False):
                for item in attack_surface_correlation.get("attack_surface_objects", []) or []:
                    st.write(f"- {item.get('resource_url') or item.get('normalized_resource') or item.get('object_id') or 'surface'}")
                    if item.get("resource_classification"):
                        st.caption(f"resource classification: {item.get('resource_classification')}")
                    st.caption(f"evidence counts: {item.get('raw_observation_count', 0)} raw, {item.get('unique_observation_count', 0)} unique, {item.get('independent_source_family_count', 0)} independent source family/families, {item.get('processing_stage_count', 0)} processing stages, {item.get('duplicate_count', 0)} duplicates")
                    if item.get("supporting_evidence"):
                        st.caption("supporting evidence: " + ", ".join(item.get("supporting_evidence", [])))
                    if item.get("conflicting_evidence"):
                        st.caption("conflicting evidence: " + ", ".join(item.get("conflicting_evidence", [])))
                    if item.get("verification_summary"):
                        st.caption(f"verification summary: {item.get('verification_summary')}")
        else:
            st.info("ASEC produced no correlated attack-surface objects for this scan.")

        if isinstance(explainable_assessment, dict) and explainable_assessment.get("assessments"):
            with st.expander("Explainable Attack Surface Assessment (EASAE)", expanded=False):
                for item in explainable_assessment.get("assessments", []) or []:
                    st.write(f"- **{item.get('assessment_title') or item.get('surface_category') or item.get('assessment_id') or 'assessment'}**")
                    if item.get("assessment_summary"):
                        st.write(item.get("assessment_summary"))
                    if item.get("assessment_status"):
                        st.caption(f"assessment status: {item.get('assessment_status')}")
                    if item.get("supporting_evidence"):
                        st.write("Evidence: " + "; ".join(item.get("supporting_evidence", [])))
                    if item.get("reasoning"):
                        st.write("Interpretation: " + str(item.get("reasoning")))
                    if item.get("recommendation"):
                        st.write("Recommendation: " + str(item.get("recommendation")))
                    if item.get("assessment_confidence") is not None:
                        st.caption(f"assessment confidence (heuristic): {item.get('assessment_confidence')}%")
                    if item.get("verification_strength") is not None:
                        st.caption(f"verification strength: {item.get('verification_strength')}/100")
                    if item.get("verification_summary"):
                        st.caption(f"verification summary: {item.get('verification_summary')}")
        else:
            st.info("EASAE produced no assessments for this scan.")
    except Exception as exc:
        st.warning(f"Thesis reporting was unavailable: {exc}")


# =====================================================================
# LIVE CISA KEV CATALOG INTEGRATION ENGINE
# =====================================================================
def fetch_cisa_kev_catalog():
    """Retrieve and validate CISA's published KEV JSON catalog."""
    cisa_api_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    retrieved_at = datetime.now(timezone.utc).isoformat()
    try:
        response = requests.get(
            cisa_api_url,
            timeout=20,
            verify=True,
            allow_redirects=False,
        )
        if response.status_code != 200:
            return {"status": "unavailable", "records": [], "source": "CISA KEV Catalog", "endpoint": cisa_api_url, "http_status": response.status_code, "retrieved_at_utc": retrieved_at, "error": f"CISA returned HTTP {response.status_code}."}
        data = response.json()
    except requests.exceptions.SSLError:
        return {
            "status": "unavailable",
            "records": [],
            "source": "CISA KEV Catalog",
            "endpoint": cisa_api_url,
            "http_status": None,
            "retrieved_at_utc": retrieved_at,
            "transport_error": "tls_error",
            "error": "CISA TLS certificate verification failed; verified HTTPS remains enabled.",
        }
    except requests.RequestException as exc:
        return {
            "status": "unavailable",
            "records": [],
            "source": "CISA KEV Catalog",
            "endpoint": cisa_api_url,
            "http_status": None,
            "retrieved_at_utc": retrieved_at,
            "transport_error": "network_error",
            "error": type(exc).__name__,
        }
    except (ValueError, TypeError) as exc:
        return {"status": "malformed", "records": [], "source": "CISA KEV Catalog", "endpoint": cisa_api_url, "http_status": 200, "retrieved_at_utc": retrieved_at, "error": type(exc).__name__}
    except Exception as exc:
        return {"status": "unavailable", "records": [], "source": "CISA KEV Catalog", "endpoint": cisa_api_url, "http_status": None, "retrieved_at_utc": retrieved_at, "error": type(exc).__name__}

    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        return {"status": "malformed", "records": [], "source": "CISA KEV Catalog", "endpoint": cisa_api_url, "http_status": 200, "retrieved_at_utc": retrieved_at, "error": "CISA response did not contain a vulnerabilities list."}

    vulnerabilities = []
    seen_ids = set()
    malformed = 0
    for item in data["vulnerabilities"]:
        cve_id = item.get("cveID") if isinstance(item, dict) else None
        if not isinstance(cve_id, str) or not re.fullmatch(r"CVE-\d{4}-\d{4,19}", cve_id.strip(), re.IGNORECASE):
            malformed += 1
            continue
        cve_id = cve_id.strip().upper()
        if cve_id in seen_ids:
            continue
        seen_ids.add(cve_id)
        normalized = dict(item)
        normalized["cveID"] = cve_id
        vulnerabilities.append(normalized)

    catalog_version = data.get("catalogVersion")
    date_released = data.get("dateReleased")
    catalog_count = data.get("count")
    if not isinstance(catalog_version, str) or not isinstance(date_released, str) or isinstance(catalog_count, bool) or not isinstance(catalog_count, int):
        return {"status": "malformed", "records": vulnerabilities, "source": "CISA KEV Catalog", "endpoint": cisa_api_url, "http_status": 200, "retrieved_at_utc": retrieved_at, "catalog_version": catalog_version, "date_released": date_released, "catalog_count": catalog_count, "error": "CISA catalog metadata was incomplete or invalid."}
    if malformed or catalog_count != len(data["vulnerabilities"]) or len(vulnerabilities) != len(data["vulnerabilities"]):
        return {"status": "malformed", "records": [], "source": "CISA KEV Catalog", "endpoint": cisa_api_url, "http_status": 200, "retrieved_at_utc": retrieved_at, "catalog_version": catalog_version, "date_released": date_released, "catalog_count": catalog_count, "error": "CISA catalog count or CVE entries did not validate."}
    try:
        released = datetime.fromisoformat(date_released.replace("Z", "+00:00"))
        if released.tzinfo is None:
            released = released.replace(tzinfo=timezone.utc)
        age_seconds = max(0.0, (datetime.now(timezone.utc) - released.astimezone(timezone.utc)).total_seconds())
    except ValueError:
        return {"status": "malformed", "records": vulnerabilities, "source": "CISA KEV Catalog", "endpoint": cisa_api_url, "http_status": 200, "retrieved_at_utc": retrieved_at, "catalog_version": catalog_version, "date_released": date_released, "catalog_count": catalog_count, "error": "CISA dateReleased was invalid."}
    freshness_status = "stale" if age_seconds > 30 * 86400 else "fresh"
    return {
        "status": freshness_status,
        "records": vulnerabilities,
        "source": "CISA KEV Catalog",
        "endpoint": cisa_api_url,
        "http_status": 200,
        "retrieved_at_utc": retrieved_at,
        "catalog_version": catalog_version,
        "date_released": date_released,
        "catalog_count": catalog_count,
        "catalog_age_seconds": age_seconds,
        "freshness_policy_days": 30,
        "error": None,
    }


def fetch_live_cisa_threat_feeds(tech_keyword):
    """Return matching CISA KEV references while retaining catalog freshness state."""
    catalog = fetch_cisa_kev_catalog()
    if catalog.get("status") not in {"fresh", "stale"}:
        return {**catalog, "records": []}

    keyword = str(tech_keyword or "").strip().lower()
    results = []
    for vuln in catalog["records"]:
        vendor = str(vuln.get("vendorProject") or "").lower()
        product = str(vuln.get("product") or "").lower()
        desc = str(vuln.get("shortDescription") or "")
        if not keyword or not any(keyword in value for value in (vendor, product, desc.lower())):
            continue

        cvss = vuln.get("cvss") or vuln.get("cvssData")
        cvss_score = None
        cvss_source = None
        cvss_version = None
        severity = "Unknown"
        if isinstance(cvss, dict):
            raw_score = cvss.get("baseScore", cvss.get("score"))
            cvss_source = cvss.get("source")
            cvss_version = cvss.get("version")
            parsed_score = _normalize_optional_score(raw_score, 0.0, 10.0)
            if parsed_score is not None and cvss_source and cvss_version in {"2.0", "3.0", "3.1", "4.0"}:
                cvss_score = parsed_score
                severity = str(cvss.get("severity") or "Unknown")
            else:
                cvss_source = None
                cvss_version = None

        results.append({
            "CVE ID": vuln["cveID"],
            "KEV Status": "Known exploited",
            "Severity": severity,
            "CVSS Score": cvss_score,
            "CVSS Version": cvss_version,
            "CVSS Source": cvss_source,
            "Source": catalog["source"],
            "Vendor": vuln.get("vendorProject"),
            "Product": vuln.get("product"),
            "Known Ransomware Use": vuln.get("knownRansomwareUse"),
            "Summary Description": desc or "No description provided by CISA.",
        })
    return {
        "status": catalog["status"],
        "records": results,
        "error": None,
        "source": catalog["source"],
        "endpoint": catalog["endpoint"],
        "http_status": catalog["http_status"],
        "retrieved_at_utc": catalog["retrieved_at_utc"],
        "catalog_version": catalog["catalog_version"],
        "date_released": catalog["date_released"],
        "catalog_count": catalog["catalog_count"],
        "catalog_age_seconds": catalog["catalog_age_seconds"],
        "freshness_policy_days": catalog["freshness_policy_days"],
        "matches_found": bool(results),
        "catalog_cve_ids": [item["cveID"] for item in catalog["records"]],
    }


def correlate_nvd_kev_records(nvd_result, kev_catalog):
    """Attach exact CVE-ID catalog correlation without inferring target applicability."""
    if not isinstance(nvd_result, dict):
        return nvd_result
    status = kev_catalog.get("status") if isinstance(kev_catalog, dict) else "unavailable"
    catalog_ids = set(kev_catalog.get("catalog_cve_ids", [])) if isinstance(kev_catalog, dict) else set()
    records = []
    for record in nvd_result.get("records", []):
        if not isinstance(record, dict):
            continue
        updated = dict(record)
        cve_id = str(updated.get("cve_id") or "").upper()
        if status == "fresh":
            updated["kev_membership"] = "KEV-listed" if cve_id in catalog_ids else "not found in retrieved catalog"
        elif status == "stale":
            updated["kev_membership"] = "KEV-listed in stale catalog" if cve_id in catalog_ids else "not evaluated against a fresh catalog"
        elif status == "skipped":
            updated["kev_membership"] = "not evaluated"
        else:
            updated["kev_membership"] = "catalog unavailable; not evaluated"
        records.append(updated)
    return {**nvd_result, "records": records}


# Local fallback CVE rows were not tied to a validated source and included
# unverified descriptions and CVSS values. Keep the fallback empty until
# records can carry source and applicability provenance.
LOCAL_CVE_INTELLIGENCE = {}


# =====================================================================
# UNIVERSAL LIVE ADVANCED TECH AND VERSION PROFILER
# =====================================================================
def profile_universal_website(url, local_validation_mode=False):
    parsed_url = urlparse(url if "://" in str(url) else f"https://{url}")
    clean_url = parsed_url.hostname or ""

    result = {
        "status": "Active",
        "ip": "0.0.0.0",
        "response_time": "0ms",
        "detected_stack": "Generic Web Server",
        "tech_key": "generic",
        "requested_url": parsed_url.geturl(),
        "final_url": parsed_url.geturl(),
        "http_status": None,
        "reachability": "unknown",
        "tls_verification": "not_applicable",
        "redirect_chain": [],
    }

    try:
        target_http = parsed_url.geturl()
        session = requests.Session()
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
        local_https_validation = (
            parsed_url.scheme.lower() == "https"
            and bool(local_validation_mode)
        )
        response = scoped_request(
            "GET",
            target_http,
            session=session,
            timeout=5,
            headers=headers,
            verify=False if local_https_validation else True,
            local_validation=bool(local_validation_mode),
        )

        elapsed = getattr(response, "elapsed", None)
        if elapsed is not None:
            result["response_time"] = f"{int(elapsed.total_seconds() * 1000)}ms"
        result["http_status"] = getattr(
            response, "status_code", getattr(response, "status", None)
        )
        result["final_url"] = str(getattr(response, "url", target_http) or target_http)
        result["reachability"] = "reachable"
        result["tls_verification"] = (
            "unverified_local_test_certificate"
            if local_https_validation
            else "verified"
            if parsed_url.scheme.lower() == "https"
            else "not_applicable"
        )
        result["ip"] = getattr(response, "scoped_destination_ip", None) or "Unavailable"
        result["redirect_chain"] = [
            {
                "requested_url": hop.url,
                "http_status": hop.status_code,
                "location": hop.headers.get("Location"),
            }
            for hop in getattr(response, "history", [])
        ]

        server_header = response.headers.get("Server", "").strip()
        raw_tech_string = server_header if server_header else ""
        version_match = re.search(r"(\d+\.\d+\.\d+|\d+\.\d+)", raw_tech_string)

        if "apache" in raw_tech_string.lower():
            result["tech_key"] = "apache"
            result["detected_stack"] = (
                f"Apache/{version_match.group(1)}"
                if version_match
                else "Apache Server"
            )
        elif "nginx" in raw_tech_string.lower():
            result["tech_key"] = "nginx"
            result["detected_stack"] = (
                f"Nginx/{version_match.group(1)}"
                if version_match
                else "Nginx Server"
            )
        elif "litespeed" in raw_tech_string.lower():
            result["tech_key"] = "litespeed"
            result["detected_stack"] = (
                f"LiteSpeed/{version_match.group(1)}"
                if version_match
                else "LiteSpeed Server"
            )
        elif "cloudflare" in raw_tech_string.lower():
            result["tech_key"] = "cloudflare"
            result["detected_stack"] = "Cloudflare Shield Infrastructure"
        else:
            result["detected_stack"] = (
                server_header
                if server_header
                else "Generic Web Server"
            )
            result["tech_key"] = "generic"

    except Exception as error:
        result["status"] = "Inconclusive"
        result["response_time"] = "Unavailable"
        result["detected_stack"] = "Unknown / Unavailable"
        result["tech_key"] = "generic"
        result["reachability"] = "unavailable"
        result["http_status"] = None
        result["error"] = f"{type(error).__name__}: {error}"

    return result


# =====================================================================
# STATIC APPLICATION SECURITY TESTING
# =====================================================================
def run_static_cwe_rules(source_code):
    vulnerabilities = []

    if re.search(
        r"SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*[\+\%].*",
        source_code,
        re.IGNORECASE
    ):
        vulnerabilities.append({
            "CWE ID": "CWE-89",
            "Vulnerability Type": "SQL Injection",
            "Severity": "CRITICAL",
            "Score": None,
            "Score Basis": "Rule match only; CVSS not calculated",
            "Impact Evaluation": "Unauthorized database access/exfiltration."
        })

    if "eval(" in source_code or "exec(" in source_code:
        vulnerabilities.append({
            "CWE ID": "CWE-94",
            "Vulnerability Type": "Code Injection",
            "Severity": "CRITICAL",
            "Score": None,
            "Score Basis": "Rule match only; CVSS not calculated",
            "Impact Evaluation": "Full server compromise via RCE."
        })

    if "../" in source_code or "os.path.join" in source_code:
        vulnerabilities.append({
            "CWE ID": "CWE-22",
            "Vulnerability Type": "Path Traversal",
            "Severity": "HIGH",
            "Score": None,
            "Score Basis": "Rule match only; CVSS not calculated",
            "Impact Evaluation": "Exposure of sensitive filesystem files."
        })

    return vulnerabilities


# =====================================================================
# MULTI-LAYER BANNER INTELLIGENCE UI HELPERS
# =====================================================================
def format_banner_value(value, fallback="Unknown"):
    if value is None:
        return fallback

    if isinstance(value, list):
        cleaned = [str(item).strip() for item in value if str(item).strip()]
        return ", ".join(cleaned) if cleaned else fallback

    if isinstance(value, dict):
        return fallback if not value else str(value)

    cleaned = str(value).strip()
    return cleaned if cleaned else fallback


def run_banner_intelligence(target_url, local_validation_mode=False):
    if hasattr(cve_engine, "multi_layer_banner_grab"):
        return cve_engine.multi_layer_banner_grab(
            target_url,
            local_validation_mode=local_validation_mode,
        )
    return cve_engine.get_server_fingerprint(target_url)


def mapping_to_dataframe(mapping, key_label="Field", value_label="Value"):
    if not isinstance(mapping, dict) or not mapping:
        return pd.DataFrame(columns=[key_label, value_label])

    return pd.DataFrame(
        [
            {
                key_label: key,
                value_label: value
            }
            for key, value in mapping.items()
        ]
    )


def methods_to_dataframe(methods):
    if isinstance(methods, str):
        methods = [
            item.strip()
            for item in methods.split(",")
            if item.strip()
        ]

    if not isinstance(methods, list):
        methods = []

    rows = []
    for method in methods:
        if isinstance(method, dict):
            name = method.get("name") or method.get("method") or method.get("label") or ""
            status = method.get("status") or method.get("state") or ""
            detail = method.get("detail") or method.get("message") or ""
            if status:
                rows.append({"Detection Method": name, "Status": status, "Detail": detail})
            else:
                rows.append({"Detection Method": name, "Status": "Success", "Detail": detail})
        else:
            method_name = str(method)
            lowered = method_name.lower()
            if lowered.startswith("layer"):
                status = "Success"
            elif any(token in lowered for token in ["technology detection", "waf", "cdn", "reverse proxy", "banner hidden"]):
                status = "Matched"
            else:
                status = "Success"
            rows.append({"Detection Method": method_name, "Status": status, "Detail": ""})

    return pd.DataFrame(rows)


def get_nmap_dashboard_metrics(nmap_result):
    ports = nmap_result.get("ports") or [] if nmap_result else []
    status = str(nmap_result.get("status", "SKIPPED")).replace("_", " ").title() if nmap_result else "Skipped"
    raw_summary = str(nmap_result.get("raw_summary") or "") if nmap_result else ""
    error = nmap_result.get("error") if nmap_result else None

    nmap_status = str(nmap_result.get("status") or "").upper()
    if nmap_result and nmap_status == "COMPLETED_WITH_OPEN_PORTS":
        open_ports_value = nmap_result.get("open_port_count")
        if open_ports_value is None:
            open_ports_value = sum(
                1 for port in ports if str(port.get("state") or "").lower() == "open"
            )
    elif nmap_result and nmap_status == "COMPLETED_NO_OPEN_PORTS":
        open_ports_value = 0
    else:
        open_ports_value = "N/A"

    return {
        "status": status,
        "installed": "Yes" if nmap_result and nmap_result.get("nmap_installed", False) else "No",
        "scope_mode": nmap_result.get("scope_mode") or "checkbox_only" if nmap_result else "checkbox_only",
        "authorization_confirmed": "Yes" if nmap_result and nmap_result.get("authorization_confirmed", False) else "No",
        "target": nmap_result.get("target") or "Unknown" if nmap_result else "Unknown",
        "open_ports": open_ports_value,
        "error": error or "None",
    }


def get_nmap_service_interpretation(service_name: str | None) -> str:
    normalized = str(service_name or "").strip().lower()
    if normalized in {"ssh", "ssh2", "ssh-2"}:
        return "Nmap confirmed an exposed SSH service. This confirms accessibility but does not indicate vulnerability."
    if normalized in {"http", "www", "www-http", "http-alt"}:
        return "Nmap confirmed an exposed HTTP service. Additional observations may help identify server technologies."
    if normalized in {"https", "ssl", "tls"}:
        return "Nmap confirmed an exposed HTTPS endpoint. TLS analysis should be correlated before security conclusions."
    if normalized in {"smtp", "submission", "smtps"}:
        return "Nmap confirmed an exposed mail service."
    if normalized in {"domain", "dns", "domain-sd"}:
        return "Nmap confirmed an exposed DNS service."
    return "Nmap confirmed an exposed network service."


def get_version_visibility_analysis(ports: list | None, conflict_report: dict | None) -> dict:
    """
    Analyze version visibility across extracted ports.

    Returns dict with:
    - visibility: "Visible", "Hidden", or "Masked"
    - reason: Explanation of the visibility status
    """
    ports = ports or []
    conflict_report = conflict_report or {}

    if not ports:
        return {"visibility": "Hidden", "reason": "No ports were detected."}

    has_edge_infrastructure = bool(conflict_report.get("edge_infrastructure_detected"))
    if has_edge_infrastructure:
        return {
            "visibility": "Masked",
            "reason": "Edge infrastructure may be hiding origin server information."
        }

    has_version = any(port.get("version") for port in ports)
    has_product = any(port.get("product") for port in ports)

    if has_version and has_product:
        return {
            "visibility": "Visible",
            "reason": "Service banner exposes version information."
        }

    return {
        "visibility": "Hidden",
        "reason": "Version information is not publicly exposed."
    }


def get_evidence_quality_label(port_data: dict | None) -> str:
    """Score the completeness of available Nmap service evidence."""
    if not port_data:
        return "Very Low"

    available_fields = []
    for field_name in ("service", "product", "version"):
        value = port_data.get(field_name)
        if isinstance(value, str):
            normalized = value.strip()
        else:
            normalized = value

        if normalized not in (None, "", False):
            available_fields.append(field_name)

    extra_info_value = port_data.get("extra_info")
    if isinstance(extra_info_value, str):
        normalized_extra_info = extra_info_value.strip()
    else:
        normalized_extra_info = extra_info_value

    if normalized_extra_info not in (None, "", False) and "product" in available_fields and "version" in available_fields:
        available_fields.append("extra_info")

    if len(available_fields) == 0:
        return "Very Low"
    if len(available_fields) == 1:
        return "Low"
    if len(available_fields) == 2:
        return "Medium"
    if len(available_fields) == 3:
        return "High"
    return "Very High"


def render_nmap_recon_section(nmap_result, passive_fingerprint=None):
    st.markdown("### Authorized Active Reconnaissance Evidence")
    st.caption("Nmap is used only for authorized reconnaissance. It does not perform exploitation in this system.")

    if not nmap_result:
        st.info("Nmap was not run.")
        return

    conflict_report = nmap_recon.evaluate_nmap_conflicts(passive_fingerprint or {}, nmap_result)
    metrics = get_nmap_dashboard_metrics(nmap_result)
    ports = nmap_result.get("ports") or []
    status_metric_cols = st.columns(9)
    status_metric_cols[0].metric("Nmap Status", metrics["status"])
    status_metric_cols[1].metric("Nmap Installed", metrics["installed"])
    status_metric_cols[2].metric("Scope Mode", metrics["scope_mode"])
    status_metric_cols[3].metric("Authorization Confirmed", metrics["authorization_confirmed"])
    status_metric_cols[4].metric("Scanned Target", metrics["target"])
    status_metric_cols[5].metric("Open Ports", metrics["open_ports"])
    status_metric_cols[6].metric("Scan Reliability", nmap_result.get("scan_reliability") or "Unknown")
    phase_label = nmap_result.get("scan_phase") or "phase0"
    phase_display = {
        "phase1": "Phase 1 — Standard Scan",
        "phase2": "Initial Scan",
        "phase3": "Bounded Retry",
    }.get(phase_label, phase_label)
    status_metric_cols[7].metric("Scan Phase", phase_display)
    status_metric_cols[8].metric("Error", metrics["error"])
    profile_labels = {
        "standard": "Standard TCP",
        "extended": "Extended TCP",
        "full_tcp": "Full TCP",
        "udp": "UDP common ports",
    }
    profile = str(nmap_result.get("scan_profile") or nmap_result.get("nmap_profile") or "standard").lower()
    st.caption(
        f"Profile: {profile_labels.get(profile, profile)} · "
        f"Protocol: {str(nmap_result.get('protocol_coverage') or 'unknown').upper()} · "
        f"Coverage: {nmap_result.get('scan_coverage') or 'Not executed'} · "
        f"Selected IP: {nmap_result.get('selected_ip_address') or 'Not selected'} · "
        f"Address coverage: {nmap_result.get('address_coverage') or 'Unknown'}"
    )
    st.caption(
        f"DNS A: {', '.join(nmap_result.get('a_addresses') or []) or 'None observed'} · "
        f"DNS AAAA: {', '.join(nmap_result.get('aaaa_addresses') or []) or 'None observed'} · "
        f"Resolved addresses: {nmap_result.get('resolved_ip_count', len(nmap_result.get('resolved_ip_addresses') or []))}"
    )
    dns_observation = nmap_result.get("dns_observation") or {}
    scope_validation = nmap_result.get("scope_validation") or {}
    st.caption(
        f"DNS observation: {dns_observation.get('observed_at_utc') or 'Unavailable'} · "
        f"Scope validation: {scope_validation.get('status') or 'Unknown'}"
    )
    if conflict_report.get("edge_infrastructure_detected"):
        st.warning(
            "Available fingerprint signals indicate possible edge infrastructure. Nmap describes the selected IP, not a hidden origin."
        )
    else:
        st.caption(
            "No explicit edge indicator was detected in the available fingerprint signals; this does not prove the selected IP is the origin."
        )

    if str(nmap_result.get("status") or "").upper() in {
        "SKIPPED", "NOT_INSTALLED", "BLOCKED_BY_SCOPE", "BLOCKED_BY_AUTHORIZATION"
    }:
        st.info(nmap_result.get("raw_summary") or "Nmap scan was skipped.")
        if nmap_result.get("error"):
            st.warning(nmap_result.get("error"))
        return

    nmap_status = str(nmap_result.get("status") or "").upper()
    if nmap_status == "COMPLETED_NO_OPEN_PORTS":
        if nmap_result.get("raw_summary"):
            st.success(nmap_result["raw_summary"])
        else:
            st.info("Nmap completed without a result summary.")
        return
    if nmap_status == "TIMED_OUT":
        st.warning(nmap_result.get("raw_summary") or "Nmap timed out before a complete result was produced.")
        if nmap_result.get("error"):
            st.caption(nmap_result["error"])
        return
    if nmap_status in {"FAILED", "PARTIAL"}:
        if nmap_status == "PARTIAL":
            st.warning(nmap_result.get("raw_summary") or nmap_result.get("error") or "Nmap returned partial observations.")
        else:
            st.error(nmap_result.get("raw_summary") or nmap_result.get("error") or "Nmap failed.")
        if not ports:
            return

    if not ports:
        if nmap_status == "COMPLETED_WITH_OPEN_PORTS" and metrics["open_ports"]:
            st.info(
                f"Nmap reported {metrics['open_ports']} open port(s) in aggregate; "
                "individual port details were not available in the XML."
            )
            return
        st.info("No validated port observations are available for this Nmap result.")
        return

    rows = []
    for port in ports:
        service_name = port.get("service") or ""
        port_state = str(port.get("state") or "unknown").lower()
        service_interpretation = (
            get_nmap_service_interpretation(service_name)
            if port_state == "open"
            else f"Nmap reported state '{port_state}'; it is not classified as an exposed service."
        )
        rows.append({
            "port": port.get("port"),
            "protocol": port.get("protocol", "tcp"),
            "state": port_state,
            "source_ip": port.get("source_ip"),
            "service": service_name,
            "product": port.get("product", ""),
            "version": port.get("version", ""),
            "extra_info": port.get("extra_info", ""),
            "evidence_quality": get_evidence_quality_label(port),
            "confidence": port.get("confidence", "medium"),
            "evidence_interpretation": service_interpretation,
        })

    interpretation = rows[0]["evidence_interpretation"]
    st.dataframe(
        pd.DataFrame(rows),
        use_container_width=True,
        column_config={
            "evidence_quality": st.column_config.TextColumn(
                "Evidence Quality",
                help="Evidence Quality reflects the completeness of collected service information. It does not indicate exploitability or security risk.",
            )
        },
    )
    st.caption("Evidence Quality measures the completeness of collected network service metadata. Higher quality indicates richer observable evidence for analysis, not greater vulnerability.")
    st.info(interpretation)
    st.caption("Nmap results may represent CDN/WAF edge infrastructure if the target is behind a proxy or cloud protection service.")

    st.markdown("### Version Visibility Analysis")
    visibility_analysis = get_version_visibility_analysis(ports, conflict_report)
    visibility_cols = st.columns(2)
    visibility_cols[0].metric("Version Visibility", visibility_analysis["visibility"])
    visibility_cols[1].metric("Reason", visibility_analysis["reason"])


def render_banner_intelligence(fingerprint):
    server_banner = format_banner_value(
        fingerprint.get("server_banner")
        or fingerprint.get("banner"),
        "Hidden/Unknown"
    )

    server_version = format_banner_value(
        fingerprint.get("server_version")
        or fingerprint.get("version"),
        "Unknown"
    )

    technology = format_banner_value(
        fingerprint.get("technologies")
        or fingerprint.get("technology")
        or fingerprint.get("technology_guess"),
        "Unknown"
    )

    framework = format_banner_value(
        fingerprint.get("frameworks")
        or fingerprint.get("framework"),
        "Unknown"
    )

    detected_waf = format_banner_value(
        fingerprint.get("detected_waf"),
        "None"
    )

    detected_cdn = format_banner_value(
        fingerprint.get("detected_cdn"),
        "None"
    )

    reverse_proxy = format_banner_value(
        fingerprint.get("reverse_proxy"),
        "Not Detected"
    )

    confidence_score = fingerprint.get(
        "confidence_score",
        fingerprint.get("confidence", 0)
    )

    st.markdown("### Banner Intelligence")

    banner_col1, banner_col2, banner_col3, banner_col4 = st.columns(4)

    banner_col1.metric("Server Banner", server_banner)
    banner_col2.metric("Server Version", server_version)
    banner_col3.metric(
        "Response Time",
        format_banner_value(fingerprint.get("response_time"), "Unknown")
    )
    banner_col4.metric("Heuristic Scan Confidence", f"{confidence_score}%")

    intel_col1, intel_col2, intel_col3 = st.columns(3)

    intel_col1.metric("Technology", technology)
    intel_col2.metric("Framework", framework)
    intel_col3.metric("Reverse Proxy", reverse_proxy)

    security_col1, security_col2 = st.columns(2)

    provider_summary = xcti_engine._detect_provider_indicators(fingerprint)
    provider_names = xcti_engine.get_provider_display_names(fingerprint, provider_summary)
    detected_waf_value = ", ".join(provider_names) if provider_names else "Not Detected"
    detected_cdn_value = ", ".join(provider_names) if provider_names else "Not Detected"

    security_col1.metric("Detected WAF", detected_waf_value)
    security_col2.metric("Detected CDN", detected_cdn_value)

    headers = (
        fingerprint.get("inspected_headers")
        or fingerprint.get("advanced_headers")
        or fingerprint.get("headers")
        or {}
    )

    methods = (
        fingerprint.get("detection_methods")
        or fingerprint.get("methods")
        or []
    )

    header_col, method_col = st.columns(2)

    with header_col:
        st.markdown("#### Headers")
        header_df = mapping_to_dataframe(
            headers,
            key_label="Header",
            value_label="Observed Value"
        )

        if not header_df.empty:
            st.dataframe(header_df, use_container_width=True)
        else:
            st.info("No inspected headers were returned.")

    with method_col:
        st.markdown("#### Detection Methods")
        method_df = methods_to_dataframe(methods)

        if not method_df.empty:
            st.dataframe(method_df, use_container_width=True)
        else:
            st.info("No detection methods were returned.")

    redirect_chain = fingerprint.get("redirect_chain") or []
    tls_certificate = fingerprint.get("tls_certificate") or {}

    if redirect_chain or tls_certificate:
        with st.expander("Advanced Layer Evidence"):
            if redirect_chain:
                st.markdown("#### Redirect Chain")
                formatted_chain = []
                for hop in redirect_chain:
                    if isinstance(hop, dict):
                        url = hop.get("url") or hop.get("location") or ""
                        status = hop.get("status_code") or hop.get("status") or ""
                        formatted_chain.append(f"{url} → {status}".strip(" → "))
                    else:
                        formatted_chain.append(str(hop))
                st.write("\n↓\n".join(formatted_chain))

            if tls_certificate:
                st.markdown("#### TLS Certificate Metadata and Verification")
                st.caption(
                    "Metadata collection and certificate verification are reported separately; "
                    "metadata from an unverified fallback is not a verified certificate."
                )
                normalized_tls = {}
                for key, value in tls_certificate.items():
                    if value in [None, "", []]:
                        normalized_tls[key] = "Unavailable"
                    else:
                        normalized_tls[key] = value
                tls_df = mapping_to_dataframe(
                    normalized_tls,
                    key_label="Certificate Field",
                    value_label="Value"
                )
                st.dataframe(tls_df, use_container_width=True)


def render_adaptive_confidence_engine(fingerprint):
    report = fingerprint.get("adaptive_confidence_report")

    if not report:
        evidence = cve_engine.collect_multi_source_evidence(
            fingerprint=fingerprint
        )
        matches = cve_engine.match_technology_signatures(evidence)
        report = cve_engine.generate_confidence_report(
            evidence=evidence,
            signature_matches=matches,
            fingerprint=fingerprint
        )

    st.markdown("### Adaptive Multi-Source Confidence Engine")

    status = report.get("status")

    if status == "origin_hidden":
        col1, col2, col3 = st.columns(3)
        col1.metric(
            "Visible Edge Layer",
            report.get("visible_edge_layer", report.get("protection_layer", "Unknown"))
        )
        col2.metric(
            "Origin Technology",
            report.get("origin_technology", "Hidden / Not directly visible")
        )
        col3.metric(
            "Technology Confidence",
            report.get("technology_confidence", "Reduced")
        )
        st.info(report.get(
            "reason",
            "Origin server is masked by a reverse proxy."
        ))

    elif status == "unknown":
        st.metric(
            "Detected Technology",
            report.get("detected_technology", "Technology Unknown")
        )
        st.info(report.get(
            "reason",
            "Insufficient evidence collected."
        ))

    else:
        col1, col2, col3, col4 = st.columns(4)
        col1.metric(
            "Detected Technology",
            report.get("detected_technology", "Technology Unknown")
        )
        col2.metric(
            "Confidence Level",
            report.get("confidence_level", "Unknown")
        )
        col3.metric(
            "Matched Indicators",
            f"{report.get('matched_count', 0)} / "
            f"{report.get('total_indicators', 0)}"
        )
        col4.metric(
            "Indicator Coverage (Heuristic)",
            f"{report.get('confidence_score')}%"
        )

        matched = report.get("matched_indicators") or []
        missing = report.get("missing_indicators") or []

        summary_col, missing_col = st.columns(2)

        with summary_col:
            st.markdown("#### Evidence Summary")

            if matched:
                st.dataframe(
                    pd.DataFrame(matched)[
                        ["Indicator", "Source", "Observed Value"]
                    ],
                    use_container_width=True
                )
            else:
                st.info("No matched indicators were found.")

        with missing_col:
            st.markdown("#### Missing")

            if missing:
                st.dataframe(
                    pd.DataFrame(missing),
                    use_container_width=True
                )
            elif report.get("indicator_evaluation_status") == "evaluated_no_missing":
                st.info("Indicators were evaluated for the applicable signature; none are missing.")
            elif report.get("indicator_evaluation_status") == "no_applicable_signature":
                st.info("Not evaluated: no applicable technology signature matched the collected evidence.")
            else:
                st.info("Not evaluated: evidence was insufficient to assess missing indicators.")

    evidence_details = [
        item
        for item in report.get("evidence_details", [])
        if item.get("Observed Value")
    ]

    with st.expander("Evidence Details"):
        if evidence_details:
            st.dataframe(
                pd.DataFrame(evidence_details),
                use_container_width=True
            )
        else:
            st.info("Insufficient evidence collected.")


# =====================================================================
# FEATURE 8: RESEARCH DASHBOARD UI RENDERING
# =====================================================================
def render_research_dashboard(dashboard_data):
    """
    Render the professional research dashboard with all key metrics.
    """
    st.markdown("## 📊 Research Dashboard")

    st.markdown(
        """
        Comprehensive threat intelligence metrics aggregated from all detection layers.
        Every metric is deterministically calculated from evidence collected during scanning.
        """
    )

    # Top-level threat metrics
    metrics = dashboard_data.get("metrics", {})
    threat_status = dashboard_data.get("threat_status", {})

    col1, col2, col3, col4, col5, col6, col7 = st.columns(7)

    with col1:
        ctci_value = metrics.get("ctci")
        ctci_label = "CTCI" if metrics.get("ctci_status") == "complete" else "CTCI (Provisional)"
        st.metric(
            ctci_label,
            f"{ctci_value}/100" if ctci_value is not None else "Incomplete",
            threat_status.get("ctci_level", "Unknown")
        )

    with col2:
        attack_surface_value = metrics.get("attack_surface")
        st.metric(
            "Attack Surface",
            f"{attack_surface_value}/100" if attack_surface_value is not None else "Unavailable",
            threat_status.get("attack_surface_level", "Unknown")
        )

    with col3:
        avg_cvss_value = metrics.get("avg_cvss")
        st.metric(
            "Avg CVSS",
            f"{avg_cvss_value:.1f}/10.0" if avg_cvss_value is not None else "Unknown"
        )

    with col4:
        st.metric(
            "Critical CVEs",
            metrics.get("critical_cves") if metrics.get("critical_cves") is not None else "Unknown"
        )

    with col5:
        st.metric(
            "Reference CVEs",
            metrics.get("reference_cves", metrics.get("total_cves", 0))
        )

    with col6:
        st.metric(
            "Target-attributable CVEs",
            metrics.get("target_attributable_cves", 0)
        )

    with col7:
        st.metric("Unknown Applicability", metrics.get("unclassified_cves", 0))

    # Reliability metrics
    st.markdown("### Confidence & Reliability")
    reliability = dashboard_data.get("reliability", {})

    rel_col1, rel_col2, rel_col3 = st.columns(3)

    with rel_col1:
        st.metric(
            "Technology Confidence",
            f"{reliability['technology_confidence']}%" if reliability.get("technology_confidence") is not None else "Unavailable"
        )

    with rel_col2:
        st.metric(
            "Evidence Reliability",
            f"{reliability['evidence_reliability']}%" if reliability.get("evidence_reliability") is not None else "Unavailable"
        )

    with rel_col3:
        st.metric(
            "Scan Reliability",
            f"{reliability['scan_reliability']}%" if reliability.get("scan_reliability") is not None else "Unavailable"
        )

    matrix = reliability.get("evidence_reliability_matrix") or {}
    matrix_rows = matrix.get("rows") or []

    if matrix_rows:
        st.markdown("### Evidence Reliability Matrix")
        st.markdown(
            "Evidence Reliability is a visualization-only summary of collected evidence sources. "
            "It does not affect detection, confidence, CTCI, or attack surface calculations."
        )
        st.dataframe(
            pd.DataFrame(matrix_rows),
            use_container_width=True
        )

        st.markdown("#### Evidence Reliability Breakdown")
        support_count = len(matrix.get("supporting_sources", []))
        medium_count = len(matrix.get("medium_sources", []))
        weak_count = len(matrix.get("weak_sources", []))
        missing_count = len(matrix.get("missing_sources", []))

        summary_col1, summary_col2, summary_col3, summary_col4 = st.columns(4)

        summary_col1.metric("✓ Reliable Sources", len(matrix.get("reliable_sources", [])))
        summary_col2.metric("△ Medium Sources", medium_count)
        summary_col3.metric("⚠ Weak Sources", weak_count)
        summary_col4.metric("✗ Missing Sources", missing_count)

        explanation_text = matrix.get("explanation")
        if explanation_text:
            st.info(explanation_text)

        with st.expander("Supporting Evidence"):
            supporting = matrix.get("supporting_sources", [])
            if supporting:
                for source in supporting:
                    st.write(f"- {source}")
            else:
                st.write("No supporting sources detected.")

        with st.expander("Conflicting Evidence"):
            conflicting = matrix.get("conflicting_sources", [])
            if conflicting:
                for source in conflicting:
                    st.write(f"- {source}")
            else:
                st.write("No conflicting sources detected.")

        with st.expander("Missing Evidence"):
            missing = matrix.get("missing_sources", [])
            if missing:
                for source in missing:
                    st.write(f"- {source}")
            else:
                st.write("No missing evidence sources.")

        reliability_col1, reliability_col2, reliability_col3 = st.columns(3)

        with reliability_col1:
            st.metric(
                "Reliable Evidence Categories",
                matrix.get("matched_sources", 0)
            )

        with reliability_col2:
            st.metric(
                "Evidence Coverage",
                f"{matrix.get('available_sources', 0)}/{matrix.get('total_sources', 0)}",
                f"{matrix.get('coverage_pct', 0)}%"
            )

        with reliability_col3:
            st.metric(
                "Evidence Reliability",
                f"{matrix['reliability_pct']}%" if matrix.get("reliability_pct") is not None else "Unavailable",
                matrix.get("reliability_level", "Unknown")
            )

        st.markdown(
            f"**Formula:** {matrix.get('formula', '')}"
        )

    conflict_report = reliability.get("evidence_conflict_report") or {}
    conflict_rows = conflict_report.get("rows") or []
    conflict_status = conflict_report.get("status") or "Unknown"

    if conflict_rows:
        st.markdown("### Evidence Conflict Detection")
        st.metric("Evidence Status", conflict_status)
        st.dataframe(
            pd.DataFrame(conflict_rows),
            use_container_width=True
        )

    confidence_explanation = reliability.get("confidence_explanation") or {}
    confidence_reasons = confidence_explanation.get("reasons") or []
    confidence_value = confidence_explanation.get("current_confidence")

    if confidence_value is not None:
        st.markdown("### Confidence Explanation Panel")
        st.metric("Current Confidence", f"{confidence_value}%")
        for reason in confidence_reasons:
            st.write(f"- {reason}")

    validation = reliability.get("evidence_validation") or {}
    recommendation = validation.get("recommendation")
    reason_text = validation.get("reason")
    detected_by = validation.get("detected_by") or []

    if recommendation:
        st.markdown("### Validation Recommendation")
        st.metric("Recommendation", recommendation)
        if reason_text:
            st.write(f"**Reason:** {reason_text}")
        if detected_by:
            st.write("**Detected by:**")
            for source in detected_by:
                st.write(f"- {source}")

    # Patch priority summary
    st.markdown("### Patch Priority Summary")
    patch_priorities = dashboard_data.get("patch_priorities", {})

    patch_col1, patch_col2, patch_col3, patch_col4, patch_col5 = st.columns(5)

    with patch_col1:
        st.metric(
            "Patch Immediately",
            patch_priorities.get("Patch Immediately", 0),
            "🔴"
        )

    with patch_col2:
        st.metric(
            "Patch Within 7 Days",
            patch_priorities.get("Patch Within 7 Days", 0),
            "🟠"
        )

    with patch_col3:
        st.metric(
            "Patch Within 30 Days",
            patch_priorities.get("Patch Within 30 Days", 0),
            "🟡"
        )

    with patch_col4:
        st.metric(
            "Monitor",
            patch_priorities.get("Monitor", 0),
            "🟢"
        )

    with patch_col5:
        st.metric(
            "Needs Review (CVSS Unknown)",
            patch_priorities.get("Needs Review (CVSS Unknown)", 0),
            "Unscored"
        )

    st.markdown("---")


# =====================================================================
# FEATURE 9: RESEARCH CONTRIBUTION PANEL UI RENDERING
# =====================================================================
def render_research_contribution_panel():
    """
    Render the collapsible research contribution panel explaining methodology.
    """
    with st.expander("🔬 Research Contribution (Methodology & Explainability)", expanded=False):
        st.markdown(
            """
            This section documents the scientific methodology, calculation algorithms,
            and decision logic used throughout this analysis. All findings are deterministic
            and reproducible based on evidence collected during scanning.
            """
        )

        contrib_tabs = st.tabs([
            "Evidence Collection",
            "Cross-Validation",
            "Confidence Calculation",
            "Threat Scoring",
            "Decision Logic",
            "False Positive Reduction",
            "Technology Attribution",
        ])

        # Tab 1: Evidence Collection
        with contrib_tabs[0]:
            st.markdown("#### Evidence Collection Methodology")
            st.markdown(
                """
                Evidence is collected across several analysis layers. Related fields may come from
                one underlying response, so processing layers are not automatically independent
                sources and not every observation receives independent corroboration.
                """
            )
            layers_data = [
                ("HTTP Layer", "Detection via HTTP headers, response codes, server banners"),
                ("TLS/SSL Layer", "Certificate inspection, cipher analysis, protocol version detection"),
                ("HTML/Content Layer", "HTML signature analysis, technology stack fingerprinting"),
                ("Cookie Analysis", "Session cookie examination for technology leakage"),
                ("Response Headers", "Security header presence/absence evaluation"),
                ("HTTP Methods", "Allowed HTTP methods detection (OPTIONS, HEAD, etc.)"),
            ]
            for layer_name, description in layers_data:
                st.write(f"**{layer_name}:** {description}")

        # Tab 2: Cross-Validation
        with contrib_tabs[1]:
            st.markdown("#### Cross-Validation Process")
            st.markdown(
                """
                Available indicators are compared for conflicts. Source independence is counted
                only when provenance identifies distinct source families; repeated processing of
                one target response does not create independent corroboration.
                """
            )
            st.write("**Sources Evaluated:**")
            st.write("- Server headers")
            st.write("- HTTP response behavior")
            st.write("- TLS certificate data")
            st.write("- HTML content patterns")
            st.write("- Cookie technology signals")
            st.markdown(
                """
                **Validation Method:** Compare available evidence and retain conflicts. Distinct
                source families count separately only when provenance explicitly supports that
                distinction; multiple fields or processing stages from one HTTP response count as
                one source family.
                """
            )

        # Tab 3: Confidence Calculation
        with contrib_tabs[2]:
            st.markdown("#### Confidence Score Calculation")
            st.markdown(
                """
                **Formula:** Weighted sum of normalized components, adjusted by evidence reliability.
                """
            )
            conf_components = pd.DataFrame([
                {"Component": "Technology Confidence", "Weight": "18%", "Rationale": "How well server identity is established"},
                {"Component": "Average CVSS Score", "Weight": "20%", "Rationale": "Vulnerability severity baseline"},
                {"Component": "Critical CVE Count", "Weight": "18%", "Rationale": "High-severity vulnerability presence"},
                {"Component": "Exploit Availability", "Weight": "16%", "Rationale": "Public exploit availability"},
                {"Component": "Security Header Exposure", "Weight": "10%", "Rationale": "Defensive security posture"},
                {"Component": "Evidence Reliability", "Weight": "10%", "Rationale": "Quality of evidence sources"},
                {"Component": "Attribution Confidence", "Weight": "8%", "Rationale": "Technology identification certainty"},
            ])
            st.dataframe(conf_components, use_container_width=True)
            st.markdown(
                """
                **Output Range:** 0-100

                **Calculation Notes:** Score is penalized by evidence reliability;
                higher evidence quality raises confidence.
                """
            )

        # Tab 4: Threat Scoring
        with contrib_tabs[3]:
            st.markdown("#### Threat Scoring Methodology")
            threat_mapping = pd.DataFrame([
                {"Threat Level": "Very Low", "Score Range": "0-20", "Definition": "Minimal detected vulnerabilities and strong security posture"},
                {"Threat Level": "Low", "Score Range": "20-40", "Definition": "Minor vulnerabilities present, good overall security"},
                {"Threat Level": "Medium", "Score Range": "40-60", "Definition": "Moderate vulnerabilities and exposure detected"},
                {"Threat Level": "High", "Score Range": "60-80", "Definition": "Significant vulnerabilities and notable attack surface"},
                {"Threat Level": "Critical", "Score Range": "80-100", "Definition": "Severe vulnerabilities and extensive exploitation potential"},
            ])
            st.dataframe(threat_mapping, use_container_width=True)
            st.markdown(
                """
                **Deterministic Factors:**
                - CVSS scores of detected CVEs
                - Availability of public exploits
                - CISA Known Exploited Vulnerabilities list inclusion
                - Technology exposure level
                - Security control effectiveness
                """
            )

        # Tab 5: Decision Logic
        with contrib_tabs[4]:
            st.markdown("#### Decision-Making Logic")
            st.markdown(
                """
                **CVE Mapping Policy:** NVD keyword/CPE matches are reference candidates until target
                applicability is established. Unknown or conflicted origin attribution skips a
                technology-keyword lookup; no edge product is substituted for the origin.
                """
            )
            st.markdown(
                """
                **Technology Attribution Requirements:**
                - Technology and version remain Unknown when no applicable evidence supports attribution
                - Edge/CDN observations are reported separately from origin technology
                - Confidence is a heuristic coverage label, not a calibrated probability
                - Missing evidence is reported as not evaluated or unavailable
                """
            )

        # Tab 6: False Positive Reduction
        with contrib_tabs[5]:
            st.markdown("#### False Positive Reduction Engine")
            fp_mechanisms = pd.DataFrame([
                {
                    "Mechanism": "Origin Attribution Gate",
                    "Description": "Technology-keyword lookup requires a supported origin label; a valid user-supplied CPE is handled separately",
                    "Rationale": "Unknown, hidden, or conflicted origin attribution is not replaced with an edge product"
                },
                {
                    "Mechanism": "Multi-Source Corroboration",
                    "Description": "Matched indicators contribute heuristic coverage; distinct evidence families depend on explicit provenance",
                    "Rationale": "One target response can contain multiple correlated fields"
                },
                {
                    "Mechanism": "Conflict Detection",
                    "Description": "Inconsistencies between detection layers trigger warnings",
                    "Rationale": "Signals reverse proxies, CDNs, or multi-tier architectures"
                },
                {
                    "Mechanism": "Insufficient Evidence Display",
                    "Description": "When evidence is weak, display 'Technology Unknown'",
                    "Rationale": "Honest admission of limitations prevents false conclusions"
                },
            ])
            st.dataframe(fp_mechanisms, use_container_width=True)

        # Tab 7: Technology Attribution
        with contrib_tabs[6]:
            st.markdown("#### Technology Attribution Methodology")
            st.markdown(
                """
                **Detection Layers:**
                - HTTP response headers (especially 'Server' header)
                - TLS certificate issuer and subject patterns
                - HTML source code signatures (framework-specific patterns)
                - Cookie naming conventions and structure
                - HTTP method support patterns
                - Response timing and behavior patterns
                """
            )
            st.markdown(
                """
                **Attribution Confidence Calculation:**
                Based on signature-matched indicator coverage and available provenance. It is a
                heuristic, and related evidence fields are not assumed to be independent.
                """
            )
            st.markdown(
                """
                **Insufficient Evidence Policy:**
                If no applicable evidence supports an origin technology, report Unknown or Hidden
                with explicit reasoning. A generic server header or visible edge product alone
                does not establish origin technology.
                """
            )


# =====================================================================
# STREAMLIT UI
# =====================================================================
st.set_page_config(page_title="AI Cyber Threat Analyzer", layout="wide")
st.title("Universal Live Technology & Vulnerability Mapping Engine")

if "profile" not in st.session_state:
    st.session_state["profile"] = {
        "tech_key": "generic",
        "detected_stack": "Generic Web Server",
        "ip": "0.0.0.0"
    }

st.sidebar.header("Active Security Modules")

if st.sidebar.button("Start Canary Monitoring"):
    try:
        canary_status = canary_monitor.start_canary_protection_background()
        if canary_status.get("status") in {"running", "already_running"}:
            st.sidebar.success(f"Canary monitoring: {canary_status['status']}")
        else:
            st.sidebar.warning("Canary monitoring did not start.")
    except Exception as canary_error:
        st.sidebar.error(f"Canary monitoring unavailable: {type(canary_error).__name__}")

if st.sidebar.button("Stop Canary Monitoring"):
    try:
        canary_monitor.stop_canary_protection()
        st.sidebar.info("Canary monitoring stopped.")
    except Exception as canary_error:
        st.sidebar.error(f"Could not stop canary monitoring: {type(canary_error).__name__}")

if canary_monitor.is_canary_protection_running():
    st.sidebar.caption("Canary monitoring is active. It detects canary-file changes and raises alerts only; it does not block processes or deploy a honeypot.")

tab1, tab2 = st.tabs([
    "Universal Live CISA API Scan",
    "Source Code CWE Check"
])

with tab1:
    st.subheader("Real-Time Threat Intelligence Feed")

    target_url = st.text_input(
        "Enter ANY Target Website URL:",
        placeholder="https://example.com"
    )

    collection_mode_label = st.radio(
        "Collection mode",
        ["Authorized non-intrusive assessment", "Local validation", "Strict passive"],
        horizontal=True,
        help=(
            "Authorized mode makes direct HTTP/TLS requests to the target and may run endpoint verification. "
            "Strict passive mode makes no direct target requests; no third-party passive metadata providers are currently configured."
        ),
    )
    collection_mode = (
        "strict_passive"
        if collection_mode_label == "Strict passive"
        else "local_validation"
        if collection_mode_label == "Local validation"
        else "authorized_non_intrusive"
    )
    st.caption(
        "Strict passive mode will report target technology and PTSI as unavailable because this build has no configured passive metadata providers. "
        "Authorized non-intrusive mode performs direct target interactions. Optional Nmap remains separate active reconnaissance."
    )

    enable_nmap = st.checkbox(
        "Authorized Active Reconnaissance using Nmap",
        value=False,
        disabled=collection_mode == "strict_passive",
        help="Optional, safe, authorized reconnaissance only."
    )
    confirm_authorized = st.checkbox(
        "I confirm ownership or explicit authorization for direct target HTTP/TLS/path interactions and optional Nmap.",
        value=False,
        disabled=collection_mode == "strict_passive",
        help="Authorized non-intrusive target collection and Nmap will not run unless this is checked. Strict Passive mode requires no direct-target authorization because it makes no target requests."
    )
    nmap_profile = st.selectbox(
        "Nmap TCP/UDP profile",
        options=["Standard TCP", "Extended TCP", "UDP common ports"],
        index=0,
        disabled=collection_mode == "strict_passive" or not enable_nmap,
        help="Standard scans the top 1,000 TCP ports. Extended and UDP profiles are opt-in and bounded.",
    )
    nmap_full_range_authorized = False
    if nmap_profile == "Extended TCP":
        nmap_full_range_authorized = st.checkbox(
            "I explicitly authorize full 1-65535 TCP port coverage",
            value=False,
            disabled=not confirm_authorized,
            help="The default extended profile scans the top 2,000 TCP ports. Full-range coverage only runs with this explicit checkbox.",
        )
    st.caption("Nmap results may represent CDN/WAF edge infrastructure if the target is behind a proxy or cloud protection service.")
    st.caption("Scope mode: checkbox_only (default) allows execution once authorization is confirmed. Allowlist mode additionally requires the target to be in the configured list.")

    search_mode = st.checkbox(
        "Use CPE 2.3 Matching Mode",
        value=False,
        key="nvd_cpe_matching_mode",
        help="When enabled, provide a complete valid CPE 2.3 identifier. Technology names are not valid CPE identifiers.",
    )
    cpe_identifier = st.text_input(
        "CPE 2.3 identifier",
        value="",
        disabled=not search_mode,
        placeholder="cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*",
        help="Use an exact CPE 2.3 identifier from a trusted source. No automatic CPE guessing is performed.",
    )

    run_scan_clicked = st.button("Run Live CVE Scan")
    if run_scan_clicked and collection_mode == "authorized_non_intrusive" and not confirm_authorized:
        st.warning("Confirm ownership or authorization before making direct target HTTP/TLS/path requests.")
    scan_authorized = collection_mode == "strict_passive" or confirm_authorized
    target_validation = (
        _validate_scan_target(target_url, local_validation=collection_mode == "local_validation")
        if run_scan_clicked and target_url and scan_authorized
        else None
    )
    if target_validation and target_validation["status"] == "failed":
        scan_result = new_live_scan_result(target_url)
        scan_result["collection_mode"] = collection_mode
        scan_result["stages"]["target_validation"] = "failed"
        scan_result["errors"].append({
            "stage": "target_validation",
            "error": target_validation["error"],
            "message": target_validation["message"],
        })
        st.session_state.pop("thesis_result", None)
        st.session_state["profile"] = {"tech_key": "generic", "detected_stack": "Unknown", "ip": "Unavailable"}
        finalized_scan_result = finalize_live_scan_result(scan_result)
        st.session_state["live_scan_result"] = finalized_scan_result
        st.error(f"Target URL validation failed: {target_validation['message']}")
    if target_validation and target_validation["status"] == "completed":
        if target_url:

            # Replace prior scan state immediately so reruns cannot reuse old results.
            scan_result = new_live_scan_result(target_url)
            scan_result["collection_mode"] = collection_mode
            scan_result["stages"]["target_validation"] = target_validation["status"]
            scan_result["stages"]["target_collection"] = "running"
            # Discard all target-bound session values before collection starts.
            st.session_state.pop("thesis_result", None)
            st.session_state["profile"] = {"tech_key": "generic", "detected_stack": "Unknown", "ip": "Unavailable"}
            st.session_state["live_scan_result"] = scan_result
            st.caption(f"Scan ID: {scan_result['scan_id']} · Mode: {collection_mode}")
            pila_report = None
            cwe_results = []

            with st.spinner("Profiling and syncing intelligence..."):

                if collection_mode == "strict_passive":
                    profile = {"ip": "Unavailable in strict passive mode", "detected_stack": "Unknown", "tech_key": "generic"}
                    fingerprint = {
                        "target": target_url,
                        "collection_mode": collection_mode,
                        "technology": "Unknown",
                        "technology_confidence": None,
                        "headers": {},
                        "inspected_headers": {},
                        "layer_results": [],
                        "collection_note": "No direct target collection was performed in strict passive mode.",
                    }
                    scan_result["stages"]["profile_collection"] = "unavailable"
                    scan_result["stages"]["banner_intelligence"] = "unavailable"
                    scan_result["stages"]["target_collection"] = "unavailable"
                    st.info("No third-party passive metadata providers are configured. Target findings, technology attribution, and PTSI are unavailable.")
                else:
                    scan_result["stages"]["profile_collection"] = "running"
                    try:
                        profile = (
                            profile_universal_website(
                                target_url,
                                local_validation_mode=True,
                            )
                            if collection_mode == "local_validation"
                            else profile_universal_website(target_url)
                        )
                        scan_result["stages"]["profile_collection"] = _stage_status_from_result(
                            profile, default="completed"
                        )
                    except Exception as error:
                        _record_scan_error(scan_result, "profile_collection", error)
                        profile = {
                            "status": "Unavailable",
                            "error": type(error).__name__,
                            "ip": "Unavailable",
                            "detected_stack": "Unknown",
                            "tech_key": "generic",
                        }
                    scan_result["stages"]["banner_intelligence"] = "running"
                    try:
                        fingerprint = (
                            run_banner_intelligence(
                                target_url,
                                local_validation_mode=True,
                            )
                            if collection_mode == "local_validation"
                            else run_banner_intelligence(target_url)
                        )
                        scan_result["stages"]["banner_intelligence"] = _stage_status_from_result(
                            fingerprint, default="completed"
                        )
                    except Exception as error:
                        _record_scan_error(scan_result, "banner_intelligence", error)
                        fingerprint = {
                            "target": target_url,
                            "error": type(error).__name__,
                            "technology": "Unknown",
                            "headers": {},
                            "inspected_headers": {},
                            "layer_results": [],
                        }
                    fingerprint["collection_mode"] = collection_mode
                    profile_status = scan_result["stages"]["profile_collection"]
                    banner_status = scan_result["stages"]["banner_intelligence"]
                    scan_result["stages"]["target_collection"] = (
                        "completed" if profile_status == banner_status == "completed"
                        else "partial" if profile_status in {"completed", "partial"} or banner_status in {"completed", "partial"}
                        else "failed" if profile_status == banner_status == "failed"
                        else "unavailable"
                    )
                fingerprint["scan_id"] = scan_result["scan_id"]
                st.session_state["profile"] = profile
                scan_result["profile"] = profile
                scan_result["fingerprint"] = fingerprint

                st.info(
                    f"IP: {profile['ip']} | Tech: {profile['detected_stack']}"
                )

                scan_result["stages"]["technology_attribution"] = "running"
                try:
                    origin_technology_key = resolve_origin_technology_key(fingerprint)
                    scan_result["stages"]["technology_attribution"] = (
                        "completed" if origin_technology_key else "unavailable"
                    )
                except Exception as error:
                    _record_scan_error(scan_result, "technology_attribution", error)
                    origin_technology_key = None
                config = dict(nmap_recon.DEFAULT_CONFIG)
                config["enable_nmap"] = enable_nmap and collection_mode != "strict_passive"
                config["nmap_scope_mode"] = "checkbox_only"
                config["enforce_authorized_scope"] = False
                config["allowed_scan_targets"] = []
                config["discover_nmap_version"] = True
                config["local_validation_mode"] = collection_mode == "local_validation"
                if collection_mode == "local_validation":
                    config["nmap_profile"] = "standard"
                    config["nmap_top_ports"] = 3
                    config["nmap_timing"] = "T4"
                    config["nmap_timeout"] = 30
                    config["nmap_host_timeout"] = 30
                    config["nmap_retry_count"] = 0
                if nmap_profile == "Extended TCP":
                    config["nmap_profile"] = "extended"
                    config["nmap_extended_top_ports"] = 2000
                    config["nmap_full_range_authorized"] = bool(nmap_full_range_authorized)
                elif nmap_profile == "UDP common ports":
                    config["nmap_profile"] = "udp"
                else:
                    config["nmap_profile"] = "standard"
                if collection_mode == "strict_passive" or not enable_nmap:
                    scan_result["stages"]["nmap"] = "skipped"
                else:
                    scan_result["stages"]["nmap"] = "running"
                try:
                    nmap_result = nmap_recon.run_nmap_recon(
                        target_url,
                        enabled=enable_nmap and collection_mode != "strict_passive",
                        confirm_authorized=confirm_authorized,
                        config=config,
                    )
                    if scan_result["stages"]["nmap"] == "running":
                        scan_result["stages"]["nmap"] = _stage_status_from_result(
                            nmap_result, default="completed"
                        )
                except Exception as error:
                    _record_scan_error(scan_result, "nmap", error)
                    nmap_result = {"status": "failed", "error": type(error).__name__}
                fingerprint["nmap_evidence"] = nmap_result
                scan_result["nmap"] = nmap_result
                scan_result["fingerprint"] = fingerprint
                fingerprint["nmap_conflict_report"] = nmap_recon.evaluate_nmap_conflicts(fingerprint, nmap_result)

                nvd_query = cpe_identifier.strip() if search_mode else origin_technology_key
                scan_result["stages"]["nvd"] = "running"
                scan_result["stages"]["ctci"] = "running"
                try:
                    nvd_result, evidence, ctci_score, ctci_breakdown = run_live_ctci_assessment(
                        nvd_query, search_mode, fingerprint
                    )
                except Exception as error:
                    _record_scan_error(scan_result, "nvd", error)
                    scan_result["stages"]["ctci"] = "failed"
                    nvd_result = {
                        "status": "unavailable",
                        "records": [],
                        "complete": False,
                        "error": type(error).__name__,
                    }
                    evidence = {}
                    ctci_score = None
                    ctci_breakdown = {
                        "score": None,
                        "status": "unavailable",
                        "error": type(error).__name__,
                        "completeness_note": "CTCI could not be calculated because NVD assessment failed.",
                    }
                if collection_mode == "strict_passive":
                    ctci_score = None
                    ctci_breakdown = {
                        "score": None,
                        "level": "Unavailable",
                        "status": "insufficient_evidence",
                        "formula_defaults_applied": [],
                        "completeness_note": "Strict passive mode has no configured third-party metadata sources; CTCI was not calculated.",
                    }
                if not search_mode and not origin_technology_key:
                    st.info("NVD lookup was skipped because no backend technology could be attributed with sufficient evidence. No edge/CDN product was substituted as the origin.")
                elif search_mode and nvd_result.get("status") == "invalid_query":
                    st.warning(nvd_result.get("error") or "A valid CPE 2.3 identifier is required.")
                nvd_response = nvd_result.get("records", [])
                scan_result["nvd"] = nvd_result
                scan_result["collection_mode"] = collection_mode
                if scan_result["stages"]["nvd"] == "running":
                    scan_result["stages"]["nvd"] = _stage_status_from_result(nvd_result)
                if scan_result["stages"]["ctci"] == "running":
                    scan_result["stages"]["ctci"] = _stage_status_from_result(ctci_breakdown)
                scan_result["ctci"] = {
                    "status": "unavailable" if collection_mode == "strict_passive" else ctci_breakdown.get("status", "provisional"),
                    "score": ctci_score,
                    "breakdown": ctci_breakdown,
                }
                st.session_state["live_scan_result"] = scan_result

                if "error" not in fingerprint:
                    col1, col2, col3 = st.columns(3)

                    col1.metric(
                        "Server Banner",
                        format_banner_value(
                            fingerprint.get("server_banner")
                            or fingerprint.get("banner"),
                            "Hidden/Unknown"
                        )
                    )

                    col2.metric(
                        "Response Time",
                        format_banner_value(
                            fingerprint.get("response_time"),
                            "Unknown"
                        )
                    )

                    col3.metric(
                        "Security Layer",
                        "WAF Detected"
                        if fingerprint.get("waf_detected")
                        else "Standard"
                    )

                    render_banner_intelligence(fingerprint)
                    render_nmap_recon_section(nmap_result, fingerprint)
                    render_adaptive_confidence_engine(fingerprint)

                    # -----------------------------
                    # xCTI: Compute explainable scores
                    # -----------------------------
                    try:
                        headers = fingerprint.get("inspected_headers") or fingerprint.get("headers") or {}
                        if not isinstance(headers, dict):
                            headers = {}
                        attack_evidence = {"visible_headers_count": len(headers.keys())}
                        for input_key in (
                            "framework_exposure",
                            "server_exposure",
                            "version_exposure",
                            "cookie_leakage_pct",
                            "allowed_methods_risk",
                        ):
                            if input_key in fingerprint and fingerprint.get(input_key) is not None:
                                output_key = "cookie_leakage" if input_key == "cookie_leakage_pct" else input_key
                                attack_evidence[output_key] = fingerprint[input_key]
                        if "security_header_exposure" in evidence:
                            attack_evidence["security_headers_present_pct"] = 100 - evidence["security_header_exposure"]
                        attack_score, attack_breakdown = xcti_engine.compute_attack_surface(attack_evidence)

                        st.markdown("### Explainable CTI Scores")
                        col_a, col_b = st.columns(2)

                        with col_a:
                            ctci_display = f"{ctci_score}/100" if ctci_score is not None else "Unavailable"
                            st.metric("Cyber Threat Confidence Index (CTCI)", ctci_display, ctci_breakdown.get("status", "unknown"))
                            st.caption(ctci_breakdown.get("completeness_note") or "Provisional heuristic only, not a calibrated risk probability. Formula defaults below are not observed zero vulnerability or exploit evidence.")
                            st.write(ctci_breakdown)
                        scan_result["ctci_breakdown"] = ctci_breakdown

                        with col_b:
                            attack_display = f"{attack_score}/100" if attack_score is not None else "Unavailable"
                            st.metric("Attack Surface Score", attack_display, attack_breakdown.get("level"))
                            if attack_score is None:
                                st.caption(attack_breakdown.get("calculation_notes", "Required evidence inputs were unavailable."))
                            st.write(attack_breakdown)
                        scan_result["attack_surface"] = attack_breakdown
                        scan_result["attack_surface_score"] = attack_score
                        scan_result["stages"]["attack_surface"] = _stage_status_from_result(attack_breakdown)
                    except Exception as error:
                        _record_scan_error(scan_result, "attack_surface", error)
                        st.error(f"Explainable score calculation failed: {error}")
                else:
                    scan_result["stages"]["attack_surface"] = "unavailable"
                    st.warning(
                        "Banner Intelligence unavailable: "
                        f"{fingerprint.get('error')}"
                    )

                scan_result["stages"]["cisa_kev"] = "running"
                try:
                    kev_feed = (
                        fetch_live_cisa_threat_feeds(origin_technology_key)
                        if origin_technology_key
                        else {"status": "skipped", "records": [], "error": "Origin technology was not sufficiently attributable."}
                    )
                    scan_result["stages"]["cisa_kev"] = _stage_status_from_result(kev_feed)
                except Exception as error:
                    _record_scan_error(scan_result, "cisa_kev", error)
                    kev_feed = {
                        "status": "unavailable",
                        "records": [],
                        "error": type(error).__name__,
                    }
                live_feeds = kev_feed.get("records", [])
                scan_result["kev"] = kev_feed
                nvd_result = correlate_nvd_kev_records(nvd_result, kev_feed)
                nvd_response = nvd_result.get("records", [])
                scan_result["nvd"] = nvd_result

                if live_feeds:
                    st.markdown("### CISA Known Exploited Vulnerabilities Matches")
                    st.caption("KEV membership is reported separately from CVSS severity and does not establish target applicability or a working public exploit.")
                    st.dataframe(pd.DataFrame(live_feeds), use_container_width=True)
                elif kev_feed["status"] in {"fresh", "stale"} and kev_feed.get("matches_found") is False:
                    freshness_note = f" Catalog released {kev_feed.get('date_released')} (version {kev_feed.get('catalog_version')})."
                    if kev_feed["status"] == "stale":
                        st.warning("No matching records in the retrieved stale CISA KEV catalog; this is not a reliable negative result." + freshness_note)
                    else:
                        st.info("No matching CISA KEV records were returned. This does not establish that the target has no vulnerabilities." + freshness_note)
                elif kev_feed["status"] == "stale":
                    st.warning(f"CISA KEV matches are from a stale catalog released {kev_feed.get('date_released')} (version {kev_feed.get('catalog_version')}).")
                elif kev_feed["status"] == "fresh":
                    st.caption(f"CISA KEV catalog version {kev_feed.get('catalog_version')}, released {kev_feed.get('date_released')}.")
                elif kev_feed["status"] == "unavailable":
                    st.warning(
                        "CISA KEV data is unavailable for this scan. "
                        + str(kev_feed.get("error") or "No catalog result is available.")
                    )
                elif kev_feed["status"] == "skipped":
                    st.info("CISA KEV technology matching was skipped because the origin technology could not be attributed. No edge/CDN product was substituted.")
                else:
                    st.warning("CISA KEV returned a malformed response; no KEV conclusion can be made.")

                if not live_feeds:
                    st.markdown("### Bundled CVE References")
                    selected_feed = LOCAL_CVE_INTELLIGENCE.get(origin_technology_key or "", [])
                    if selected_feed:
                        st.caption("Bundled records are references, not target-confirmed findings.")
                        st.dataframe(pd.DataFrame(selected_feed), use_container_width=True)
                    else:
                        st.info("No source-validated bundled CVE records are available. NVD candidates and target applicability are reported separately.")

            st.markdown("---")

            st.markdown(f"**NVD status:** `{nvd_result.get('status', 'unknown')}`")
            if nvd_result.get("status") == "empty":
                st.info("NVD returned no keyword candidates. This does not establish that the target has zero vulnerabilities.")
            elif nvd_result.get("status") == "tls_error":
                st.warning(nvd_result.get("error") or "NVD TLS certificate verification failed; verified HTTPS remains enabled.")
            elif nvd_result.get("status") not in {"success", "partial"}:
                st.info("NVD intelligence is unavailable or incomplete for this scan; no vulnerability conclusion can be made.")

            if (
                isinstance(nvd_response, list)
                and len(nvd_response) > 0
            ):
                st.markdown(
                    f"### NVD Reference Results ({'CPE 2.3' if search_mode else origin_technology_key or 'Unknown origin technology'})"
                )

                df_nvd = pd.DataFrame(nvd_response)

                if (
                    "cve_id" in df_nvd.columns
                    and "score" in df_nvd.columns
                ):
                    df_nvd["score"] = pd.to_numeric(
                        df_nvd["score"],
                        errors="coerce"
                    )

                    st.bar_chart(
                        df_nvd.set_index("cve_id")["score"]
                    )

                st.info("NVD keyword/CPE results are references unless corroborated target product, version, CPE provenance, and a positive vulnerable configuration branch support applicability. Partial NVD retrieval cannot confirm applicability.")
                st.dataframe(df_nvd, use_container_width=True)

            else:
                st.info("No records found.")

            # ============================================================
            # FEATURE 8: RENDER RESEARCH DASHBOARD
            # ============================================================
            st.markdown("---")

            scan_result["stages"]["research_reporting"] = "running"
            try:
                # Build dashboard data from current analysis state
                dashboard_state = {
                    "ctci_score": ctci_score if 'ctci_score' in locals() else None,
                    "ctci_status": ctci_breakdown.get("status", "incomplete") if 'ctci_breakdown' in locals() else "incomplete",
                    "attack_surface_score": attack_score if 'attack_score' in locals() else None,
                    "avg_cvss": evidence.get("avg_cvss") if 'evidence' in locals() else None,
                    "critical_cve_count": evidence.get("critical_cve_count") if 'evidence' in locals() else None,
                    "exploit_availability_pct": evidence.get("exploit_availability") if 'evidence' in locals() else None,
                    "tech_confidence": evidence.get("tech_confidence") if 'evidence' in locals() else None,
                    "evidence_reliability": evidence.get("evidence_reliability") if 'evidence' in locals() else None,
                    # Evidence reliability and scan reliability are different
                    # concepts. No numeric scan reliability is currently computed.
                    "scan_reliability": None,
                    "cve_list": nvd_response if isinstance(nvd_response, list) else [],
                    "fingerprint": fingerprint if 'fingerprint' in locals() else {},
                    "nmap_evidence": nmap_result if 'nmap_result' in locals() else None,
                }

                dashboard_data = xcti_engine.build_research_dashboard(dashboard_state)
                render_research_dashboard(dashboard_data)

                try:
                    ptsi_report = xcti_engine.build_passive_threat_stability_index(fingerprint)
                    st.markdown("---")
                    st.markdown("### Passive Threat Stability Index (PTSI)")
                    ptsi_score = ptsi_report.get("score")
                    st.metric("PTSI Score", f"{ptsi_score}" if ptsi_score is not None else "Unavailable")
                    st.write(f"**Classification:** {ptsi_report.get('classification', 'Unknown')}")
                    if ptsi_score is not None:
                        st.progress(ptsi_score)
                    else:
                        st.info(ptsi_report.get("explanation", "Insufficient evidence to calculate PTSI."))
                    st.write(ptsi_report.get('explanation', 'PTSI explanation unavailable.'))
                    st.markdown("**Component Breakdown**")
                    if ptsi_report.get("components"):
                        st.dataframe(pd.DataFrame(ptsi_report.get("components")), use_container_width=True)
                    else:
                        st.write("Component breakdown unavailable.")
                    st.markdown("**Research Notes**")
                    notes = ptsi_report.get("research_notes", {})
                    st.write(f"**Reason:** {notes.get('ptsi_reason', '')}")
                    st.write(f"**Interpretation:** {notes.get('ptsi_interpretation', '')}")
                    st.write(f"**Strength:** {notes.get('ptsi_strength', '')}")
                    st.write(f"**Weakness:** {notes.get('ptsi_weakness', '')}")

                    etree_report = xcti_engine.build_evidence_transition_reasoning_report(fingerprint)
                    st.markdown("---")
                    st.markdown("### Evidence Transition & Reasoning Engine (ETRE)")

                    with st.expander("Observed Facts", expanded=False):
                        observed_facts = etree_report.get("observed_facts", [])
                        if observed_facts:
                            for fact in observed_facts:
                                st.write(f"- {fact}")
                        else:
                            st.write("No observed facts available.")

                    with st.expander("Rule Interpretation", expanded=False):
                        interpretations = etree_report.get("rule_interpretations", [])
                        if interpretations:
                            for item in interpretations:
                                st.markdown(f"**{item.get('rule_id', '')}: {item.get('interpretation', '')}**")
                                st.write(f"- Reason: {item.get('reason', '')}")
                                evidence_used = item.get('evidence_used', [])
                                if evidence_used:
                                    st.write(f"- Evidence Used: {', '.join(evidence_used)}")
                                recommendation = get_etree_recommendation(item.get('rule_id', ''))
                                if recommendation:
                                    st.write(f"**Recommendation:** {recommendation}")
                                impact = get_etree_impact(item.get('rule_id', ''))
                                if impact:
                                    st.write(f"**Security Impact:** {impact}")
                                st.markdown("---")
                        else:
                            st.write("No rule interpretations generated.")

                    with st.expander("Interpretation Confidence", expanded=False):
                        confidence_entries = etree_report.get("interpretation_confidence", [])
                        if confidence_entries:
                            df_confidence = pd.DataFrame(confidence_entries)
                            st.dataframe(df_confidence, use_container_width=True)
                        else:
                            st.write("No confidence data available.")

                    with st.expander("Reason Trace", expanded=False):
                        reason_trace = etree_report.get("reason_trace", [])
                        if reason_trace:
                            for trace in reason_trace:
                                st.markdown(f"**{trace.get('rule_id', '')}**")
                                st.write(f"- Evidence Used: {', '.join(trace.get('evidence_used', []))}")
                                st.write(f"- Reason: {trace.get('reason', '')}")
                                st.write(f"- Interpretation: {trace.get('interpretation', '')}")
                                st.markdown("---")
                        else:
                            st.write("No reason trace available.")

                    tech_report = xcti_engine.build_technology_attribution_report(fingerprint)
                    st.markdown("---")
                    st.markdown("### Technology Attribution Report")
                    st.metric("Visible Edge Layer", tech_report.get("visible_edge_layer") or "Unknown")
                    st.metric("Origin Technology", tech_report.get("origin_technology") or "Hidden / Not directly visible")
                    st.metric("Origin Version", tech_report.get("origin_version") or "Unknown")
                    collection_confidence = tech_report.get("evidence_collection_confidence")
                    st.metric("Evidence Collection Confidence", f"{collection_confidence}%" if collection_confidence is not None else "Unavailable")
                    st.metric("Technology Attribution Confidence", tech_report.get("attribution_confidence_label") or "Reduced")

                    st.markdown("**Evidence Sources**")
                    if tech_report.get("evidence_sources"):
                        for source in tech_report["evidence_sources"]:
                            st.write(f"✓ {source}")
                    else:
                        st.write("Unavailable")

                    st.markdown("**Matched Indicators**")
                    if tech_report.get("matched_indicators"):
                        st.dataframe(
                            pd.DataFrame(tech_report.get("matched_indicators"))[ ["Indicator", "Source", "Observed Value"] ],
                            use_container_width=True,
                        )
                    else:
                        st.info("No matched indicators were found.")

                    st.markdown("**Missing Indicators**")
                    if tech_report.get("missing_indicators"):
                        st.dataframe(
                            pd.DataFrame(tech_report.get("missing_indicators")),
                            use_container_width=True,
                        )
                    elif tech_report.get("indicator_evaluation_status") == "evaluated_no_missing":
                        st.info("Indicators were evaluated for the applicable signature; none are missing.")
                    elif tech_report.get("indicator_evaluation_status") == "no_applicable_signature":
                        st.info("Not evaluated: no applicable signature matched the collected evidence.")
                    else:
                        st.info("Not evaluated: evidence is insufficient to assess missing indicators.")

                    st.markdown("**Conflict Status**")
                    st.write(tech_report.get("conflict_status", "No direct conflict detected"))
                    if tech_report.get("conflict_analysis", {}).get("rows"):
                        st.dataframe(
                            pd.DataFrame(tech_report.get("conflict_analysis", {}).get("rows", [])),
                            use_container_width=True,
                        )

                    st.markdown("**Reliability Summary**")
                    st.write(tech_report.get("reliability_summary", "Reliability summary unavailable."))

                    st.markdown("**Explanation**")
                    st.write(tech_report.get("reasoning") or "No reasoning available.")

                    st.markdown("### Evidence Reliability Matrix")
                    er_matrix = tech_report.get("evidence_reliability_matrix", {}).get("rows", [])
                    if er_matrix:
                        st.dataframe(pd.DataFrame(er_matrix), use_container_width=True)
                    else:
                        st.write("Evidence reliability details unavailable.")

                    st.markdown("### Confidence Explanation")
                    ce_rows = tech_report.get("confidence_explanation", {}).get("rows", [])
                    if ce_rows:
                        st.dataframe(pd.DataFrame(ce_rows), use_container_width=True)
                        st.write(tech_report.get("confidence_explanation", {}).get("note", ""))
                    else:
                        st.write("Confidence explanation unavailable.")

                    try:
                        pila_report = (
                            {"status": "Unavailable", "collection_mode": "strict_passive", "summary": "PILA uses direct target TLS/DNS interactions and is skipped in strict passive mode."}
                            if collection_mode == "strict_passive"
                            else pila_engine.analyze_passive_infrastructure_leakage(target_url)
                        )
                        pila_report["scan_id"] = scan_result["scan_id"]
                        scan_result["pila"] = pila_report
                        scan_result["stages"]["pila"] = _stage_status_from_result(pila_report)
                        st.markdown("---")
                        st.markdown("### PILA — Infrastructure Metadata Analyzer")
                        st.caption("PILA performs a direct target TLS handshake and third-party DNS/CT metadata queries in Authorized Non-Intrusive mode.")
                        st.write(pila_report.get("summary", "PILA summary unavailable."))
                        st.metric("PILA Status", pila_report.get("status", "Failed"))

                        st.markdown("**Certificate Summary**")
                        cert = pila_report.get("certificate", {})
                        cert_df = pd.DataFrame([{
                            "Scan ID": pila_report.get("scan_id", scan_result.get("scan_id")),
                            "Target": pila_report.get("target", target_url),
                            "Status": cert.get("status", "Unavailable"),
                            "Subject CN": cert.get("subject_cn", "Unknown"),
                            "Issuer": cert.get("issuer", "Unknown"),
                            "Not Before": cert.get("not_before", "Unavailable"),
                            "Not After": cert.get("not_after", "Unavailable"),
                            "Days Until Expiry": cert.get("days_until_expiry", "Unknown"),
                        }])
                        st.dataframe(cert_df, use_container_width=True)

                        st.markdown("**DNS Security Posture**")
                        dns = pila_report.get("dns", {})
                        dns_df = pd.DataFrame([{
                            "Status": dns.get("status", "Unavailable"),
                            "A Records": ", ".join(dns.get("a_records", [])[:5]),
                            "AAAA Records": ", ".join(dns.get("aaaa_records", [])[:5]),
                            "CNAME Records": ", ".join(dns.get("cname_records", [])[:5]),
                            "MX Records": ", ".join([f"{item.get('priority', '')}:{item.get('exchange', '')}" for item in dns.get("mx_records", [])[:5]]),
                            "SPF": dns.get("spf_record", "Unavailable"),
                            "DMARC": dns.get("dmarc_record", "Unavailable"),
                            "CAA Present": dns.get("caa_present", False),
                        }])
                        st.dataframe(dns_df, use_container_width=True)

                        with st.expander("CT Log Exposure", expanded=False):
                            ct = pila_report.get("ct_logs", {})
                            st.write(f"Status: {ct.get('status', 'Unavailable')}")
                            subdomains = ct.get("display_subdomains", [])
                            if ct.get("status") == "Unavailable":
                                st.write("Certificate Transparency data unavailable; no conclusion can be made.")
                            elif subdomains:
                                st.write("Observed subdomains: " + ", ".join(subdomains[:8]))
                            else:
                                st.write("No CT subdomains observed.")
                            sensitive = ct.get("sensitive_subdomains", [])
                            if sensitive:
                                st.write("Potentially sensitive names: " + ", ".join(sensitive[:8]))

                        with st.expander("Infrastructure Leakage Findings", expanded=False):
                            findings = pila_report.get("findings", [])
                            if findings:
                                st.dataframe(
                                    pd.DataFrame(findings)[["title", "category", "source", "severity", "confidence"]],
                                    use_container_width=True,
                                )
                            else:
                                st.write("No findings were produced from the available infrastructure metadata.")

                        with st.expander("Recommendations", expanded=False):
                            recommendations = pila_report.get("recommendations", [])
                            if recommendations:
                                for item in recommendations:
                                    st.write(f"- {item}")
                            else:
                                st.write("No recommendations generated.")

                        with st.expander("Errors / Unavailable Sources", expanded=False):
                            errors = pila_report.get("errors", [])
                            if errors:
                                for item in errors:
                                    st.write(f"- {item}")
                            else:
                                st.write("No source errors were encountered.")
                    except Exception as error:
                        _record_scan_error(scan_result, "pila", error)
                        if scan_result.get("pila") is not None:
                            pila_report = scan_result["pila"]
                            scan_result["stages"]["pila"] = "partial"
                        else:
                            pila_report = {
                                "status": "Unavailable",
                                "error": type(error).__name__,
                                "summary": "PILA could not be completed.",
                            }
                        st.info("PILA analysis was unavailable for this target.")

                    conflicts = xcti_engine.analyze_conflicts({
                        "server": fingerprint.get("server_banner") or fingerprint.get("banner") or "",
                        "cookie_technology": fingerprint.get("cookie_technology") or "",
                        "html_technology": fingerprint.get("technologies") or "",
                    })
                    timeline_events = fingerprint.get("detection_timeline") or fingerprint.get("evidence_timeline") or []

                    rich_xcti_payload = build_xcti_evidence_payload(
                        fingerprint=fingerprint,
                        ctci_score=ctci_score if 'ctci_score' in locals() else None,
                        attack_score=attack_score if 'attack_score' in locals() else None,
                        ctci_breakdown=ctci_breakdown if 'ctci_breakdown' in locals() else {},
                        attack_breakdown=attack_breakdown if 'attack_breakdown' in locals() else {},
                        tech_report=tech_report if 'tech_report' in locals() else None,
                        etree_report=etree_report if 'etree_report' in locals() else None,
                        ptsi_report=ptsi_report if 'ptsi_report' in locals() else None,
                        conflicts=conflicts if 'conflicts' in locals() else {},
                        timeline_events=timeline_events if 'timeline_events' in locals() else [],
                        target_url=target_url,
                    )

                    run_thesis_runtime_bridge(
                        target_url=target_url,
                        fingerprint=fingerprint,
                        nmap_result=nmap_result,
                        nvd_response=nvd_response,
                        pila_report=pila_report,
                        xcti_payload=rich_xcti_payload,
                        kev_results=live_feeds,
                        collection_mode=collection_mode,
                        scan_id=scan_result["scan_id"],
                    )
                    scan_result["thesis_result"] = st.session_state.get("thesis_result")
                    scan_result["stages"]["thesis_pipeline"] = _derive_thesis_pipeline_status(
                        scan_result["thesis_result"]
                    )
                    thesis_payload = (
                        scan_result["thesis_result"].get("payload")
                        if isinstance(scan_result["thesis_result"], dict)
                        else None
                    )
                    thesis_errors = (
                        thesis_payload.get("errors", [])
                        if isinstance(thesis_payload, dict)
                        else getattr(thesis_payload, "errors", [])
                    )
                    for thesis_error in thesis_errors or []:
                        if isinstance(thesis_error, dict):
                            scan_result.setdefault("errors", []).append(dict(thesis_error))
                    evidence_bundle = scan_result.setdefault("evidence_bundle", {})
                    for key, value in (
                        ("fingerprint", fingerprint),
                        ("nmap", nmap_result),
                        ("nvd", nvd_result),
                        ("pila", pila_report),
                        ("kev", live_feeds),
                    ):
                        if value is not None:
                            evidence_bundle[key] = value
                    final_assessment = scan_result.setdefault("final_assessment", {})
                    for key, value in (
                        ("ctci", scan_result.get("ctci")),
                        ("attack_surface", scan_result.get("attack_surface")),
                        ("attack_surface_score", scan_result.get("attack_surface_score")),
                        ("thesis_pipeline", scan_result.get("thesis_result")),
                    ):
                        if value is not None:
                            final_assessment[key] = value

                    if conflicts.get("conflict_detected"):
                        st.warning("Evidence Conflict Detected")
                        st.write(conflicts)

                    timeline = xcti_engine.build_evidence_timeline(timeline_events)
                    if timeline:
                        st.markdown("#### Evidence Timeline")
                        for step in timeline:
                            st.write("- " + step)

                    try:
                        pps = xcti_engine.patch_priority_summary(nvd_response if isinstance(nvd_response, list) else [])
                        st.markdown("### Patch Priority Summary")
                        st.write(pps.get("note") or "Patch priority uses only target-attributable CVEs.")
                        st.write(pps.get("summary"))
                    except Exception as error:
                        _record_scan_error(scan_result, "research_reporting", error)
                        st.warning(f"Patch priority summary was unavailable: {type(error).__name__}")

                except Exception as error:
                    _record_scan_error(scan_result, "research_reporting", error)
                    st.error(f"Research reporting failed: {type(error).__name__}: {error}")

            except Exception as e:
                _record_scan_error(scan_result, "research_reporting", e)
                st.warning(f"Could not render research dashboard: {str(e)[:100]}")
            finally:
                if not scan_result.get("thesis_result"):
                    try:
                        scan_result["thesis_result"] = run_thesis_runtime_bridge(
                            target_url=target_url,
                            fingerprint=scan_result.get("fingerprint", {}),
                            nmap_result=scan_result.get("nmap"),
                            nvd_response=scan_result.get("nvd", {}).get("records", []),
                            pila_report=scan_result.get("pila"),
                            kev_results=scan_result.get("kev", {}).get("records", []),
                            collection_mode=collection_mode,
                            scan_id=scan_result["scan_id"],
                        )
                    except Exception as error:
                        _record_scan_error(scan_result, "thesis_pipeline", error)
                        scan_result["thesis_result"] = _bind_thesis_result(
                            {
                                "status": "failed",
                                "errors": [{
                                    "stage": "thesis_runtime_bridge",
                                    "error": type(error).__name__,
                                    "message": str(error),
                                }],
                            },
                            target_url,
                            collection_mode,
                            scan_result["scan_id"],
                        )

                scan_result["stages"]["thesis_pipeline"] = _derive_thesis_pipeline_status(
                    scan_result.get("thesis_result")
                )
                thesis_result = scan_result.get("thesis_result")
                thesis_payload = thesis_result.get("payload") if isinstance(thesis_result, dict) else None
                thesis_errors = (
                    thesis_payload.get("errors", [])
                    if isinstance(thesis_payload, dict)
                    else getattr(thesis_payload, "errors", [])
                )
                for thesis_error in thesis_errors or []:
                    if isinstance(thesis_error, dict) and thesis_error not in scan_result["errors"]:
                        scan_result["errors"].append(dict(thesis_error))

                evidence_bundle = scan_result.setdefault("evidence_bundle", {})
                for key, value in (
                    ("profile", scan_result.get("profile")),
                    ("fingerprint", scan_result.get("fingerprint")),
                    ("nmap", scan_result.get("nmap")),
                    ("nvd", scan_result.get("nvd")),
                    ("pila", scan_result.get("pila")),
                    ("kev", scan_result.get("kev")),
                ):
                    if value is not None:
                        evidence_bundle.setdefault(key, value)
                final_assessment = scan_result.setdefault("final_assessment", {})
                final_assessment.setdefault("ctci", scan_result.get("ctci"))
                final_assessment.setdefault("attack_surface", scan_result.get("attack_surface"))
                final_assessment.setdefault("attack_surface_score", scan_result.get("attack_surface_score"))
                final_assessment.setdefault("thesis_pipeline", scan_result.get("thesis_result"))
                if scan_result["stages"].get("research_reporting") == "pending":
                    scan_result["stages"]["research_reporting"] = "completed"
                finalized_scan_result = finalize_live_scan_result(scan_result)
                st.session_state["live_scan_result"] = finalized_scan_result
                st.session_state["thesis_result"] = finalized_scan_result.get("thesis_result")

            # ============================================================
            # FEATURE 9: THESIS INTELLIGENCE REPORTING
            # ============================================================
            st.markdown("---")
            current_result = st.session_state.get("live_scan_result")
            current_thesis = current_result.get("thesis_result") if isinstance(current_result, dict) else None
            if current_thesis and not thesis_result_matches_scan(current_thesis, current_result):
                current_thesis = None
            render_thesis_intelligence_section(current_thesis.get("payload") if current_thesis else None)
            st.markdown("---")
            render_research_contribution_panel()


with tab2:
    st.subheader("Upload OR Paste Source Code for CWE Analysis")

    analysis_mode = st.radio(
        "Choose Input Method",
        ["Upload File", "Paste Code"]
    )

    source_code = None

    if analysis_mode == "Upload File":
        uploaded_file = st.file_uploader(
            "Upload your source code file",
            type=["py", "js", "php", "java", "c", "cpp"]
        )

        if uploaded_file is not None:
            st.write(f"**Analyzing:** {uploaded_file.name}")

            source_code = uploaded_file.read().decode(
                "utf-8",
                errors="ignore"
            )

    else:
        source_code = st.text_area(
            "Paste Your Source Code Here",
            height=350,
            placeholder="""
def login():
    username = input()
    query = "SELECT * FROM users WHERE name='" + username + "'"
"""
        )

    if source_code:
        if st.button("Start CWE Analysis"):

            with st.spinner("Scanning for Common Weakness Enumerations..."):

                source_analysis = cve_engine.analyze_source_code(
                    source_code,
                    uploaded_file.name if 'uploaded_file' in locals() and uploaded_file else None
                )
                detected_language = source_analysis.get("language", "Unknown")
                language_score = source_analysis.get("language_confidence", 0)
                cwe_status = source_analysis.get("status", "failed")
                cwe_results = source_analysis.get("findings", [])
                st.markdown(f"**Detected Language:** {detected_language} ({language_score}%)")

                if cwe_status == "unsupported_language":
                    st.warning(source_analysis.get("message", "Unsupported source language."))
                elif cwe_status == "empty_input":
                    st.info("No source code was provided for analysis.")
                elif cwe_status == "failed":
                    st.error(source_analysis.get("message", "CWE analysis could not be completed."))
                elif cwe_status == "partial":
                    st.warning(source_analysis.get("message", "CWE analysis was only partially completed."))

                run_thesis_runtime_bridge(
                    target_url=None,
                    fingerprint={},
                    nmap_result=None,
                    nvd_response=None,
                    pila_report=None,
                    xcti_payload=None,
                    cwe_results=cwe_results,
                )

                if cwe_results:
                    st.success(f"Found {len(cwe_results)} CWE issue(s)")

                    df_cwe = pd.DataFrame(cwe_results)
                    st.dataframe(df_cwe, use_container_width=True)

                    total_cwe = len(df_cwe)
                    ai_risk = risk_predictor.predict_project_risk(total_cwe)

                    st.markdown("---")
                    st.subheader("AI Security Risk Prediction")

                    col1, col2 = st.columns(2)

                    with col1:
                        st.metric("Detected CWE Count", total_cwe)

                    with col2:
                        st.metric("Predicted Risk Level", ai_risk)

                    academic_result = (
                        risk_predictor.calculate_security_score(total_cwe)
                    )

                    st.markdown("---")
                    st.subheader("Academic Security Evaluation")

                    col3, col4 = st.columns(2)

                    with col3:
                        st.metric(
                            "Security Score",
                            f"{academic_result['score']}/100"
                        )

                    with col4:
                        st.metric(
                            "Project Grade",
                            academic_result["grade"]
                        )

                    if ai_risk == "SAFE":
                        st.info("Count-based model class: SAFE. This is not a security verdict.")

                    elif ai_risk == "LOW":
                        st.info(
                            "AI Assessment: Minor security concerns detected."
                        )

                    elif ai_risk == "MEDIUM":
                        st.warning(
                            "AI Assessment: Moderate security risk detected."
                        )

                    elif ai_risk == "HIGH":
                        st.error("AI Assessment: High security risk detected.")

                    else:
                        st.error(
                            "AI Assessment: Critical security risk detected."
                        )

                elif cwe_status == "complete":
                    st.info("No CWE findings were identified by this analysis.")
                elif cwe_status == "partial":
                    st.warning("No CWE findings were identified in the partial analysis; this does not establish that the source is secure.")

    else:
        st.info("Upload a file or paste source code to begin.")
