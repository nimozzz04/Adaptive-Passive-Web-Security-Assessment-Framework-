from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from adaptive_discovery_engine import run_adaptive_discovery
from amvve import create_amvve_engine
from attack_surface_evidence_correlator import correlate_attack_surface
from evidence_correlation_layer import EvidenceCorrelationLayer
from evidence_normalization_layer import EvidenceNormalizationLayer, normalize_evidence
from explainable_attack_surface_assessment_engine import build_explainable_attack_surface_assessment
from exposure_verification_engine import verify_discovered_surface
from verified_intelligence_repository import create_repository


@dataclass
class ThesisAnalysisContext:
    target_url: Optional[str] = None
    target_host: Optional[str] = None
    scan_timestamp: Optional[str] = None
    passive_evidence: List[Dict[str, Any]] = field(default_factory=list)
    target_interaction_evidence: List[Dict[str, Any]] = field(default_factory=list)
    banner_evidence: List[Dict[str, Any]] = field(default_factory=list)
    technology_evidence: List[Dict[str, Any]] = field(default_factory=list)
    nmap_evidence: List[Dict[str, Any]] = field(default_factory=list)
    cve_evidence: List[Dict[str, Any]] = field(default_factory=list)
    cwe_evidence: List[Dict[str, Any]] = field(default_factory=list)
    pila_evidence: List[Dict[str, Any]] = field(default_factory=list)
    xcti_evidence: List[Dict[str, Any]] = field(default_factory=list)
    risk_evidence: List[Dict[str, Any]] = field(default_factory=list)
    threat_intelligence: List[Dict[str, Any]] = field(default_factory=list)
    attack_surface_evidence: Dict[str, Any] = field(default_factory=dict)
    source_metadata: Dict[str, Any] = field(default_factory=dict)
    collection_methods: Dict[str, str] = field(default_factory=dict)
    authorization_context: Dict[str, Any] = field(default_factory=dict)
    existing_scores: Dict[str, Any] = field(default_factory=dict)
    existing_reports: Dict[str, Any] = field(default_factory=dict)
    errors: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[Dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.target_host and self.target_url:
            self.target_host = _normalize_target_host(self.target_url)


@dataclass
class ThesisOrchestrationResult:
    context: ThesisAnalysisContext
    stage_status: Dict[str, str]
    normalized_evidence: List[Dict[str, Any]]
    correlated_evidence: List[Dict[str, Any]]
    repository_result: Optional[List[Dict[str, Any]]]
    validation_result: Optional[List[Dict[str, Any]]]
    discovery_result: Optional[Dict[str, Any]]
    verification_result: Optional[Dict[str, Any]]
    attack_surface_correlation: Optional[Dict[str, Any]]
    explainable_assessment: Optional[Dict[str, Any]]
    errors: List[Dict[str, Any]]
    warnings: List[Dict[str, Any]]
    provenance: Dict[str, Any]
    execution_metadata: Dict[str, Any]


def run_thesis_integration(
    target_url: Optional[str] = None,
    evidence_map: Optional[Dict[str, Any]] = None,
    source_metadata: Optional[Dict[str, Any]] = None,
    authorization_context: Optional[Dict[str, Any]] = None,
    existing_scores: Optional[Dict[str, Any]] = None,
    existing_reports: Optional[Dict[str, Any]] = None,
) -> ThesisOrchestrationResult:
    evidence_map = dict(evidence_map or {})
    return orchestrate_analysis(
        target_url=target_url,
        passive_evidence=evidence_map.get("passive_evidence"),
        target_interaction_evidence=evidence_map.get("target_interaction_evidence"),
        banner_evidence=evidence_map.get("banner_evidence"),
        technology_evidence=evidence_map.get("technology_evidence"),
        nmap_evidence=evidence_map.get("nmap_evidence"),
        cve_evidence=evidence_map.get("cve_evidence"),
        cwe_evidence=evidence_map.get("cwe_evidence"),
        pila_evidence=evidence_map.get("pila_evidence"),
        xcti_evidence=evidence_map.get("xcti_evidence"),
        risk_evidence=evidence_map.get("risk_evidence"),
        threat_intelligence=evidence_map.get("threat_intelligence"),
        attack_surface_evidence=evidence_map.get("attack_surface_evidence"),
        source_metadata=source_metadata,
        authorization_context=authorization_context,
        existing_scores=existing_scores,
        existing_reports=existing_reports,
    )


def orchestrate_analysis(
    target_url: Optional[str] = None,
    passive_evidence: Any = None,
    target_interaction_evidence: Any = None,
    banner_evidence: Any = None,
    technology_evidence: Any = None,
    nmap_evidence: Any = None,
    cve_evidence: Any = None,
    cwe_evidence: Any = None,
    pila_evidence: Any = None,
    xcti_evidence: Any = None,
    risk_evidence: Any = None,
    threat_intelligence: Any = None,
    attack_surface_evidence: Any = None,
    source_metadata: Optional[Dict[str, Any]] = None,
    authorization_context: Optional[Dict[str, Any]] = None,
    existing_scores: Optional[Dict[str, Any]] = None,
    existing_reports: Optional[Dict[str, Any]] = None,
) -> ThesisOrchestrationResult:
    context = ThesisAnalysisContext(
        target_url=target_url,
        target_host=_normalize_target_host(target_url),
        scan_timestamp=_utc_now(),
    )
    context.source_metadata = dict(source_metadata or {})
    context.authorization_context = dict(authorization_context or {})
    context.existing_scores = dict(existing_scores or {})
    context.existing_reports = dict(existing_reports or {})

    stage_status = {
        "evidence_collection": "COMPLETED",
        "normalization": "SKIPPED",
        "correlation": "SKIPPED",
        "repository": "SKIPPED",
        "validation": "SKIPPED",
        "discovery": "SKIPPED",
        "verification": "SKIPPED",
        "attack_surface_correlation": "SKIPPED",
        "assessment": "SKIPPED",
    }

    context.passive_evidence = _coerce_evidence_list(passive_evidence, default_source="passive_http", target_url=target_url)
    context.target_interaction_evidence = _coerce_evidence_list(target_interaction_evidence, default_source="target_http", target_url=target_url)
    context.banner_evidence = _coerce_evidence_list(banner_evidence, default_source="cve_engine", target_url=target_url)
    context.technology_evidence = _coerce_evidence_list(technology_evidence, default_source="technology", target_url=target_url)
    context.nmap_evidence = _coerce_evidence_list(nmap_evidence, default_source="nmap_recon", target_url=target_url)
    context.cve_evidence = _coerce_evidence_list(cve_evidence, default_source="cve_engine", target_url=target_url)
    context.cwe_evidence = _coerce_evidence_list(cwe_evidence, default_source="cwe_engine", target_url=target_url)
    context.pila_evidence = _coerce_evidence_list(pila_evidence, default_source="pila_engine", target_url=target_url)
    context.xcti_evidence = _coerce_evidence_list(xcti_evidence, default_source="xcti_engine", target_url=target_url)
    context.risk_evidence = _coerce_evidence_list(risk_evidence, default_source="risk_predictor", target_url=target_url)
    context.threat_intelligence = _coerce_evidence_list(threat_intelligence, default_source="cisa_feed", target_url=target_url)

    _capture_evidence_errors(context)

    context.collection_methods = _derive_collection_methods(context)
    context.source_metadata = _merge_source_metadata(context.source_metadata, context)

    if not any([
        context.passive_evidence,
        context.target_interaction_evidence,
        context.banner_evidence,
        context.technology_evidence,
        context.nmap_evidence,
        context.cve_evidence,
        context.cwe_evidence,
        context.pila_evidence,
        context.xcti_evidence,
        context.risk_evidence,
        context.threat_intelligence,
    ]):
        stage_status["evidence_collection"] = "PARTIAL"

    try:
        normalized_evidence = _run_evidence_pipeline(context)
        stage_status["normalization"] = "COMPLETED" if normalized_evidence else "PARTIAL"
    except Exception as exc:
        context.errors.append(_build_error("normalization", exc))
        stage_status["normalization"] = "FAILED"
        normalized_evidence = []

    try:
        correlated_evidence = _run_correlation_pipeline(normalized_evidence)
        stage_status["correlation"] = "COMPLETED" if correlated_evidence else "PARTIAL"
    except Exception as exc:
        context.errors.append(_build_error("correlation", exc))
        stage_status["correlation"] = "FAILED"
        correlated_evidence = []

    repository_result = None
    validation_result = None
    discovery_result = None
    verification_result = None
    attack_surface_correlation = None
    explainable_assessment = None

    if correlated_evidence:
        try:
            repository = create_repository()
            repository_result = repository.ingest(correlated_evidence)
            stage_status["repository"] = "COMPLETED"
        except Exception as exc:
            context.errors.append(_build_error("repository", exc))
            stage_status["repository"] = "FAILED"
            repository_result = None

        try:
            validation_engine = create_amvve_engine()
            validation_result = validation_engine.validate_repository(repository_result or [])
            stage_status["validation"] = "COMPLETED"
        except Exception as exc:
            context.errors.append(_build_error("validation", exc))
            stage_status["validation"] = "FAILED"
            validation_result = None

    if target_url:
        try:
            discovery_result = run_adaptive_discovery(target_url)
            stage_status["discovery"] = "COMPLETED"
        except Exception as exc:
            context.errors.append(_build_error("discovery", exc))
            stage_status["discovery"] = "FAILED"
            discovery_result = None

    if isinstance(discovery_result, dict) and target_url:
        try:
            verification_result = verify_discovered_surface(discovery_result, target_url)
            stage_status["verification"] = "COMPLETED"
        except Exception as exc:
            context.errors.append(_build_error("verification", exc))
            stage_status["verification"] = "FAILED"
            verification_result = None

    if isinstance(attack_surface_evidence, dict) and attack_surface_evidence.get("discovery_results") and attack_surface_evidence.get("verification_results"):
        try:
            attack_surface_correlation = correlate_attack_surface(
                attack_surface_evidence.get("discovery_results"),
                attack_surface_evidence.get("verification_results"),
            )
            stage_status["attack_surface_correlation"] = "COMPLETED" if attack_surface_correlation.get("attack_surface_objects") else "PARTIAL"
            explainable_assessment = build_explainable_attack_surface_assessment(
                attack_surface_correlation.get("attack_surface_objects") or []
            )
            quality = explainable_assessment.get("status")
            stage_status["assessment"] = "FAILED" if quality == "failed" else "PARTIAL" if quality in {"partial", "empty"} else "COMPLETED"
        except Exception as exc:
            context.errors.append(_build_error("attack_surface", exc))
            stage_status["attack_surface_correlation"] = "FAILED"
            stage_status["assessment"] = "FAILED"
            attack_surface_correlation = None
            explainable_assessment = None
    elif isinstance(discovery_result, dict) and isinstance(verification_result, dict):
        try:
            attack_surface_correlation = correlate_attack_surface(discovery_result, verification_result)
            stage_status["attack_surface_correlation"] = "COMPLETED" if attack_surface_correlation.get("attack_surface_objects") else "PARTIAL"
            explainable_assessment = build_explainable_attack_surface_assessment(
                attack_surface_correlation.get("attack_surface_objects") or []
            )
            quality = explainable_assessment.get("status")
            stage_status["assessment"] = "FAILED" if quality == "failed" else "PARTIAL" if quality in {"partial", "empty"} else "COMPLETED"
        except Exception as exc:
            context.errors.append(_build_error("attack_surface", exc))
            stage_status["attack_surface_correlation"] = "FAILED"
            stage_status["assessment"] = "FAILED"
            attack_surface_correlation = None
            explainable_assessment = None

    if not normalized_evidence:
        stage_status["normalization"] = "SKIPPED"
        stage_status["correlation"] = "SKIPPED"
        stage_status["repository"] = "SKIPPED"
        stage_status["validation"] = "SKIPPED"

    if discovery_result is None and target_url:
        stage_status["discovery"] = "PARTIAL"

    provenance = _build_provenance(context)
    execution_metadata = {
        "module": "thesis_orchestrator",
        "created_at": _utc_now(),
        "target_host": context.target_host,
        "stages": stage_status,
    }

    return ThesisOrchestrationResult(
        context=context,
        stage_status=stage_status,
        normalized_evidence=normalized_evidence,
        correlated_evidence=correlated_evidence,
        repository_result=repository_result,
        validation_result=validation_result,
        discovery_result=discovery_result,
        verification_result=verification_result,
        attack_surface_correlation=attack_surface_correlation,
        explainable_assessment=explainable_assessment,
        errors=context.errors,
        warnings=context.warnings,
        provenance=provenance,
        execution_metadata=execution_metadata,
    )


def _coerce_evidence_list(payload: Any, default_source: str, target_url: Optional[str] = None) -> List[Dict[str, Any]]:
    if payload is None:
        return []
    if isinstance(payload, dict):
        return [_decorate_evidence(payload, default_source, target_url=target_url)]
    if isinstance(payload, list):
        result: List[Dict[str, Any]] = []
        for item in payload:
            if isinstance(item, dict):
                result.append(_decorate_evidence(item, default_source, target_url=target_url))
            elif item is None:
                continue
            else:
                result.append(_decorate_evidence({"value": item}, default_source, target_url=target_url))
        return result
    return [_decorate_evidence({"value": payload}, default_source, target_url=target_url)]


def _decorate_evidence(payload: Dict[str, Any], default_source: str, target_url: Optional[str] = None) -> Dict[str, Any]:
    source = payload.get("source") or default_source
    collection_method = payload.get("collection_method") or payload.get("method") or "unknown"
    timestamp = payload.get("timestamp") or _utc_now()
    metadata = dict(payload.get("metadata") or {})
    metadata.setdefault("source_module", source)
    metadata.setdefault("collection_method", collection_method)
    metadata.setdefault("timestamp", timestamp)
    metadata.setdefault("target", target_url or payload.get("target") or "")
    if "confidence" in payload:
        metadata.setdefault("confidence", payload.get("confidence"))
    raw_value = payload.get("raw") if "raw" in payload else payload
    value = payload.get("value")
    if value is None:
        for key in ("normalized_value", "cwe_id", "cve_id", "id", "name", "rule_id", "title"):
            candidate = payload.get(key)
            if candidate is not None:
                value = candidate
                break
    entry = {
        "raw": raw_value,
        "value": value,
        "metadata": metadata,
    }
    if "source" in payload:
        entry["source"] = payload["source"]
    return entry


def _run_evidence_pipeline(context: ThesisAnalysisContext) -> List[Dict[str, Any]]:
    # Source-code analysis can legitimately run without a website target.
    # Normalize its CWE evidence independently; target-dependent discovery
    # and verification remain guarded by `if target_url` in orchestrate_analysis.
    combined = []
    for attribute in [
        "passive_evidence",
        "target_interaction_evidence",
        "banner_evidence",
        "technology_evidence",
        "nmap_evidence",
        "cve_evidence",
        "cwe_evidence",
        "pila_evidence",
        "xcti_evidence",
        "risk_evidence",
        "threat_intelligence",
    ]:
        items = getattr(context, attribute, []) or []
        for item in items:
            if isinstance(item, dict):
                normalized = normalize_evidence(_to_normalization_input(item, attribute))
                combined.append(normalized)

    return combined


def _to_normalization_input(item: Dict[str, Any], attribute: str) -> Dict[str, Any]:
    payload = dict(item)
    if "source" not in payload:
        payload["source"] = attribute
    if "category" not in payload:
        payload["category"] = _category_for_attribute(attribute)
    if "subcategory" not in payload:
        payload["subcategory"] = attribute
    if "value" not in payload:
        for key in ("normalized_value", "cwe_id", "cve_id", "id", "name", "rule_id", "title"):
            if key in payload and payload.get(key) is not None:
                payload["value"] = payload[key]
                break
        if "value" not in payload:
            payload["value"] = item.get("raw")

    if not _has_meaningful_value(payload):
        payload["category"] = "generic"
        payload["subcategory"] = "generic"
        payload["type"] = "observation"
        payload["value"] = None
        payload["normalized_value"] = None

    payload.setdefault("metadata", {})
    metadata = dict(payload.get("metadata") or {})
    metadata.setdefault("source_module", payload.get("source"))
    metadata.setdefault("collection_method", item.get("metadata", {}).get("collection_method") if isinstance(item.get("metadata"), dict) else None)
    metadata.setdefault("target", item.get("metadata", {}).get("target") if isinstance(item.get("metadata"), dict) else None)
    metadata.setdefault("confidence", item.get("metadata", {}).get("confidence") if isinstance(item.get("metadata"), dict) else None)
    payload["metadata"] = metadata
    payload.setdefault("raw_reference", item.get("raw"))
    return payload


def _run_correlation_pipeline(normalized_evidence: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not normalized_evidence:
        return []
    layer = EvidenceCorrelationLayer()
    return layer.correlate(normalized_evidence)


def _derive_collection_methods(context: ThesisAnalysisContext) -> Dict[str, str]:
    methods = {}
    for attribute in ["passive_evidence", "target_interaction_evidence", "banner_evidence", "technology_evidence", "nmap_evidence", "cve_evidence", "cwe_evidence", "pila_evidence", "xcti_evidence", "risk_evidence", "threat_intelligence"]:
        items = getattr(context, attribute, []) or []
        for item in items:
            if isinstance(item, dict):
                metadata = item.get("metadata") or {}
                if isinstance(metadata, dict) and metadata.get("collection_method"):
                    methods[attribute] = str(metadata["collection_method"])
                    break
    return methods


def _merge_source_metadata(base: Dict[str, Any], context: ThesisAnalysisContext) -> Dict[str, Any]:
    merged = dict(base or {})
    merged.setdefault("target_url", context.target_url)
    merged.setdefault("target_host", context.target_host)
    merged.setdefault("scan_timestamp", context.scan_timestamp)
    return merged


def _build_provenance(context: ThesisAnalysisContext) -> Dict[str, Any]:
    return {
        "target_url": context.target_url,
        "target_host": context.target_host,
        "scan_timestamp": context.scan_timestamp,
        "collection_methods": context.collection_methods,
        "evidence_counts": {
            "passive": len(context.passive_evidence),
            "target_interaction": len(context.target_interaction_evidence),
            "banner": len(context.banner_evidence),
            "technology": len(context.technology_evidence),
            "nmap": len(context.nmap_evidence),
            "cve": len(context.cve_evidence),
            "cwe": len(context.cwe_evidence),
            "pila": len(context.pila_evidence),
            "xcti": len(context.xcti_evidence),
            "risk": len(context.risk_evidence),
            "threat_intelligence": len(context.threat_intelligence),
        },
    }


def _normalize_target_host(target_url: Optional[str]) -> Optional[str]:
    if not target_url:
        return None
    parsed = urlparse(str(target_url))
    host = parsed.hostname
    if not host:
        candidate = str(target_url).strip()
        if candidate.startswith(("http://", "https://")):
            candidate = candidate.split("//", 1)[1]
        host = candidate.split("/", 1)[0]
    return host.lower() if host else None


def _capture_evidence_errors(context: ThesisAnalysisContext) -> None:
    for attribute in [
        "passive_evidence",
        "target_interaction_evidence",
        "banner_evidence",
        "technology_evidence",
        "nmap_evidence",
        "cve_evidence",
        "cwe_evidence",
        "pila_evidence",
        "xcti_evidence",
        "risk_evidence",
        "threat_intelligence",
    ]:
        for item in getattr(context, attribute, []) or []:
            if not isinstance(item, dict):
                continue
            payload = item.get("raw") if isinstance(item.get("raw"), dict) else item
            if not isinstance(payload, dict):
                continue
            status = str(payload.get("status") or "").upper()
            error = payload.get("error")
            if not error and status in {"FAILED", "ERROR", "UNAVAILABLE"}:
                error = payload.get("status")
            if not error and status in {"PARTIAL"}:
                continue
            if error or status in {"FAILED", "ERROR", "UNAVAILABLE"}:
                source = str(payload.get("source") or item.get("metadata", {}).get("source_module") or "")
                component = "nmap" if "nmap" in source.lower() else "cve" if "cve" in source.lower() else attribute.split("_", 1)[0]
                context.errors.append({
                    "component": component,
                    "stage": attribute,
                    "error_type": "EvidenceError",
                    "message": str(error or status),
                    "timestamp": _utc_now(),
                })


def _has_meaningful_value(payload: Dict[str, Any]) -> bool:
    for key in ("value", "normalized_value", "cwe_id", "cve_id", "id", "name", "rule_id", "title"):
        candidate = payload.get(key)
        if candidate is None:
            continue
        if isinstance(candidate, str):
            if candidate.strip():
                return True
            continue
        if isinstance(candidate, (int, float)):
            return True
        if isinstance(candidate, (list, tuple, set, dict)):
            if len(candidate) > 0:
                return True
    return False


def _build_error(stage: str, exc: Exception) -> Dict[str, Any]:
    return {
        "component": stage,
        "stage": stage,
        "error_type": type(exc).__name__,
        "message": str(exc),
        "timestamp": _utc_now(),
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _category_for_attribute(attribute: str) -> str:
    mapping = {
        "passive_evidence": "passive",
        "target_interaction_evidence": "target_interaction",
        "banner_evidence": "banner",
        "technology_evidence": "technology",
        "nmap_evidence": "network",
        "cve_evidence": "vulnerability",
        "cwe_evidence": "weakness",
        "pila_evidence": "infrastructure",
        "xcti_evidence": "threat_intel",
        "risk_evidence": "risk",
        "threat_intelligence": "threat_intelligence",
    }
    return mapping.get(attribute, "generic")
