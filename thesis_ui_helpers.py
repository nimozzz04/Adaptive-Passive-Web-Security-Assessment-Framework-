from __future__ import annotations

from typing import Any, Dict, List, Optional


def build_thesis_pipeline_status(result: Any) -> List[Dict[str, Any]]:
    stage_status = getattr(result, "stage_status", None) or {}
    if not isinstance(stage_status, dict):
        stage_status = {}

    rows = [
        {"stage": "ENL", "status": _stage_status(stage_status, "normalization")},
        {"stage": "ECL", "status": _stage_status(stage_status, "correlation")},
        {"stage": "VIR", "status": _stage_status(stage_status, "repository")},
        {"stage": "AMVVE", "status": _stage_status(stage_status, "validation")},
        {"stage": "Adaptive Discovery", "status": _stage_status(stage_status, "discovery")},
        {"stage": "Exposure Verification", "status": _stage_status(stage_status, "verification")},
        {"stage": "ASEC", "status": _stage_status(stage_status, "attack_surface_correlation")},
        {"stage": "EASAE", "status": _stage_status(stage_status, "assessment")},
    ]
    return rows


def build_thesis_evidence_summary(result: Any) -> Dict[str, Any]:
    normalized = getattr(result, "normalized_evidence", None) or []
    correlated = getattr(result, "correlated_evidence", None) or []
    repository_result = getattr(result, "repository_result", None) or []
    validation_result = getattr(result, "validation_result", None) or []
    discovery_result = getattr(result, "discovery_result", None) or {}
    verification_result = getattr(result, "verification_result", None) or {}
    attack_surface_correlation = getattr(result, "attack_surface_correlation", None) or {}
    explainable_assessment = getattr(result, "explainable_assessment", None) or {}

    return {
        "total_normalized": len(normalized) if isinstance(normalized, list) else 0,
        "total_correlated": len(correlated) if isinstance(correlated, list) else 0,
        "total_repository_records": len(repository_result) if isinstance(repository_result, list) else 0,
        "total_validation_reports": len(validation_result) if isinstance(validation_result, list) else 0,
        "discovery_items": _count_items(discovery_result),
        "verification_items": _count_items(verification_result),
        "asec_objects": len((attack_surface_correlation or {}).get("attack_surface_objects", [])) if isinstance(attack_surface_correlation, dict) else 0,
        "easae_assessments": len((explainable_assessment or {}).get("assessments", [])) if isinstance(explainable_assessment, dict) else 0,
        "sources": _collect_sources(normalized),
    }


def build_thesis_trace_items(result: Any) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    summary = build_thesis_evidence_summary(result)
    threat_matches = []
    normalized = getattr(result, "normalized_evidence", None) or []
    for item in normalized or []:
        if isinstance(item, dict) and item.get("source") == "cisa_kev":
            threat_matches.append(item)

    items.append({"label": "Raw Evidence", "value": "Collected from the existing production scan workflow", "detail": "Captured by the app bridge and forwarded into the thesis orchestrator"})
    items.append({"label": "Normalized Evidence", "value": f"{summary['total_normalized']} item(s)", "detail": "Evidence normalization was executed by ENL"})
    items.append({"label": "Correlated Evidence", "value": f"{summary['total_correlated']} group(s)", "detail": "Evidence correlation was executed by ECL"})
    items.append({"label": "Validated Evidence", "value": f"{summary['total_validation_reports']} validation report(s)", "detail": "AMVVE consumed repository records"})
    items.append({"label": "Threat Intelligence", "value": f"{len(threat_matches)} KEV match(es)", "detail": "CISA KEV evidence retained in the thesis runtime result"})
    items.append({"label": "Discovered Surface", "value": f"{summary['discovery_items']} discovery item(s)", "detail": "Adaptive Discovery produced surface observations"})
    items.append({"label": "Verified Surface", "value": f"{summary['verification_items']} verification item(s)", "detail": "Exposure Verification evaluated discovered surfaces"})
    items.append({"label": "ASEC Correlation", "value": f"{summary['asec_objects']} correlated object(s)", "detail": "ASEC consolidated discovery and verification evidence"})
    items.append({"label": "EASAE Assessment", "value": f"{summary['easae_assessments']} assessment(s)", "detail": "EASAE produced explainable attack-surface assessments"})
    return items


def _stage_status(stage_status: Dict[str, Any], key: str) -> str:
    return str(stage_status.get(key) or "UNAVAILABLE")


def _count_items(payload: Any) -> int:
    if not isinstance(payload, dict):
        return 0
    total = 0
    for value in payload.values():
        if isinstance(value, list):
            total += len(value)
        elif isinstance(value, dict):
            total += 1
    return total


def _collect_sources(normalized: List[Dict[str, Any]]) -> List[str]:
    sources: List[str] = []
    for item in normalized or []:
        if not isinstance(item, dict):
            continue
        source = item.get("source")
        if isinstance(source, str) and source not in sources:
            sources.append(source)
    return sources
