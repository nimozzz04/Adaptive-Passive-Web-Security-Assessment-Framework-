from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


ENGINE_VERSION = "1.0"
ASSESSMENT_VERSION = "1.0"


def build_explainable_attack_surface_assessment(attack_surface_objects: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Convert correlated attack-surface objects into explainable assessment objects."""
    start_time = datetime.now(timezone.utc)
    assessments: List[Dict[str, Any]] = []
    assessment_errors: List[Dict[str, Any]] = []

    if not isinstance(attack_surface_objects, list):
        assessment_errors.append({"stage": "assessment", "error": "input_not_a_list"})
        attack_surface_objects = []

    for index, obj in enumerate(attack_surface_objects):
        if not isinstance(obj, dict):
            assessment_errors.append({"index": index, "error": "malformed_object"})
            continue
        if not obj.get("surface_category") and not obj.get("surface_subcategory") and not obj.get("resource_url") and not obj.get("normalized_resource"):
            assessment_errors.append({"index": index, "error": "missing_object_identity"})
            continue
        try:
            assessments.append(_build_assessment_from_object(obj, index))
        except Exception as exc:
            assessment_errors.append({"index": index, "error": type(exc).__name__})

    end_time = datetime.now(timezone.utc)
    return {
        "assessments": assessments,
        "status": "failed" if assessment_errors and not assessments else "partial" if assessment_errors else "complete" if assessments else "empty",
        "errors": assessment_errors,
        "assessment_summary": {
            "total_assessments": len(assessments),
            "categories": _summarize_categories(assessments),
            "statuses": _summarize_statuses(assessments),
            "priorities": _summarize_priorities(assessments),
        },
        "assessment_metadata": {
            "creation_time": end_time.isoformat(),
            "engine_version": ENGINE_VERSION,
            "assessment_version": ASSESSMENT_VERSION,
            "input_object_count": len(attack_surface_objects) if isinstance(attack_surface_objects, list) else 0,
            "assessment_duration": _duration_ms(start_time, end_time),
        },
    }


def _build_assessment_from_object(obj: Dict[str, Any], index: int) -> Dict[str, Any]:
    category = _normalize_category(obj.get("surface_category") or "unknown")
    subcategory = str(obj.get("surface_subcategory") or "unknown")
    resource = str(obj.get("resource_url") or obj.get("normalized_resource") or "unknown")
    evidence = list(obj.get("supporting_evidence") or [])
    conflicting = list(obj.get("conflicting_evidence") or [])
    verification = obj.get("verification_summary") or {}
    agreement = str(obj.get("agreement_level") or "LOW")
    raw_score = obj.get("verification_score")
    try:
        score = int(raw_score) if raw_score is not None and not isinstance(raw_score, bool) and 0 <= float(raw_score) <= 100 and float(raw_score).is_integer() else None
    except (TypeError, ValueError, OverflowError):
        score = None
    observations = list(obj.get("observations") or [])
    independent_source_count = obj.get("independent_source_family_count")
    if independent_source_count is None:
        independent_source_count = 1 if observations else 0
    try:
        independent_source_count = max(0, int(independent_source_count))
    except (TypeError, ValueError, OverflowError):
        independent_source_count = 0
    informational_resource = (
        obj.get("resource_classification") == "public_informational_resource"
        or _is_public_informational_resource(resource)
    )

    status = _derive_status(category, verification, conflicting, evidence)
    title = "Public Informational Resource" if informational_resource else _derive_title(category)
    if informational_resource and status == "Confirmed":
        status = "Observed"
    reasoning = _derive_reasoning(category, evidence, conflicting, verification, agreement, len(observations), independent_source_count)
    impact = "Informational Content" if informational_resource else _derive_impact(category, evidence)
    recommendation = (
        "Review published directives or listed paths for information intended to remain private; "
        "the resource's public presence alone does not establish a vulnerability."
        if informational_resource else _derive_recommendation(category, evidence, conflicting)
    )
    priority = _derive_priority(category, impact, score)
    confidence = _derive_confidence(score, agreement, conflicting, evidence)
    summary = _derive_summary(category, status, agreement, score, confidence)
    trace = _build_trace(resource, observations)
    relationships = _summarize_relationships(obj.get("relationships") or [])
    human_report = _build_human_report(title, status, agreement, score, confidence, evidence, reasoning, impact, recommendation)
    machine_report = _build_machine_report(obj, status, title, summary, reasoning, impact, recommendation, confidence, priority)
    metadata = {
        "creation_time": datetime.now(timezone.utc).isoformat(),
        "engine_version": ENGINE_VERSION,
        "assessment_version": ASSESSMENT_VERSION,
        "input_object_count": 1,
        "assessment_duration": 0,
    }

    return {
        "assessment_id": f"assessment-{index + 1}",
        "surface_category": category,
        "surface_subcategory": subcategory,
        "resource": resource,
        "resource_existence": obj.get("resource_existence"),
        "requested_url": obj.get("requested_url") or resource,
        "final_url": obj.get("final_url") or resource,
        "redirect": obj.get("redirect") or "",
        "redirect_chain": list(obj.get("redirect_chain") or []),
        "confidence": obj.get("confidence"),
        "assessment_status": status,
        "assessment_title": title,
        "assessment_summary": summary,
        "reasoning": reasoning,
        "supporting_evidence": evidence,
        "conflicting_evidence": conflicting,
        "agreement_level": agreement,
        "verification_summary": verification,
        "verification_strength": score,
        "confidence_summary": _confidence_summary(confidence, agreement, conflicting, evidence),
        "assessment_confidence": confidence,
        "assessment_confidence_basis": "heuristic derived from verification strength, agreement category, conflicts, and evidence presence; not a calibrated probability",
        "resource_classification": "public_informational_resource" if informational_resource else obj.get("resource_classification") or "surface_observation",
        "impact": impact,
        "recommendation": recommendation,
        "recommended_priority": priority,
        "evidence_trace": trace,
        "relationship_summary": relationships,
        "human_readable_report": human_report,
        "machine_readable_report": machine_report,
        "assessment_metadata": metadata,
    }


def _normalize_category(category: str) -> str:
    normalized = (category or "unknown").strip().lower()
    mapping = {
        "administrative_surfaces": "Administrative Surface",
        "administrative surface": "Administrative Surface",
        "authentication_surface": "Authentication Surface",
        "authentication surface": "Authentication Surface",
        "developer_interfaces": "Developer Surface",
        "developer surface": "Developer Surface",
        "developer_interfaces": "Developer Surface",
        "security_resources": "Configuration Surface",
        "configuration_exposure": "Configuration Surface",
        "configuration surface": "Configuration Surface",
        "framework_evidence": "Framework Surface",
        "framework surface": "Framework Surface",
        "identity_exposure": "Identity Surface",
        "identity surface": "Identity Surface",
        "security_resources": "Configuration Surface",
        "unknown": "Unknown Surface",
    }
    if normalized in mapping:
        return mapping[normalized]
    if "admin" in normalized:
        return "Administrative Surface"
    if "developer" in normalized or "api" in normalized:
        return "Developer Surface"
    if "framework" in normalized:
        return "Framework Surface"
    if "identity" in normalized:
        return "Identity Surface"
    if "config" in normalized:
        return "Configuration Surface"
    return "Unknown Surface"


def _derive_status(category: str, verification: Dict[str, Any], conflicting: List[str], evidence: List[str]) -> str:
    verification_status = verification.get("status")
    if verification_status in {"Authentication Required", "Restricted"}:
        return "Access Controlled"
    if verification_status in {"Inconclusive", "Redirected"}:
        return "Inconclusive"
    if verification_status == "Not Verified":
        return "Unverified"
    if verification_status in {"Not Found", "Gone"}:
        return "Unknown"
    if conflicting:
        return "Needs Review"
    if isinstance(verification_status, str) and verification_status.strip().lower() == "unknown":
        return "Unknown"
    if isinstance(verification_status, str) and verification_status.strip().lower() == "candidate":
        return "Candidate"
    if verification_status == "Likely":
        return "Likely"
    if verification_status == "Verified":
        return "Confirmed"
    if evidence:
        return "Observed"
    return "Unknown"


def _derive_title(category: str) -> str:
    mapping = {
        "Administrative Surface": "Administrative Interface Exposure",
        "Authentication Surface": "Authentication Surface Exposure",
        "Developer Surface": "Developer Surface Exposure",
        "API Surface": "API Exposure",
        "Configuration Surface": "Configuration Exposure",
        "Framework Surface": "Framework Disclosure",
        "Identity Surface": "Identity Disclosure",
        "Monitoring Surface": "Monitoring Endpoint Exposure",
        "Storage Surface": "Storage Exposure",
        "Documentation Surface": "Documentation Exposure",
    }
    return mapping.get(category, "Surface Assessment")


def _is_public_informational_resource(resource: str) -> bool:
    from urllib.parse import urlparse
    path = urlparse(resource).path.lower().rstrip("/")
    return path.endswith(("/robots.txt", "/sitemap.xml"))


def _derive_summary(category: str, status: str, agreement: str, score: Optional[int], confidence: Optional[int] = None) -> str:
    verification_text = "unavailable" if score is None else f"{score}/100"
    confidence_text = "unavailable" if confidence is None else f"{confidence}% (heuristic)"
    return (
        f"{category} assessed as {status.lower()} with {agreement.lower()} independent-source agreement; "
        f"verification strength is {verification_text} and assessment confidence is {confidence_text}."
    )


def _derive_reasoning(category: str, evidence: List[str], conflicting: List[str], verification: Dict[str, Any], agreement: str, observation_count: int = 0, independent_source_count: int = 0) -> str:
    parts = []
    if evidence:
        parts.append(f"The correlator retained {observation_count} unique observation(s) from {independent_source_count} independent source family/families.")
    if verification.get("status"):
        parts.append(f"Verification status was {verification['status']}.")
    if conflicting:
        parts.append("Conflicting evidence was retained for traceability.")
    if agreement == "HIGH":
        parts.append("At least three independent source families agreed.")
    elif agreement == "MEDIUM":
        parts.append("Two independent source families agreed.")
    else:
        parts.append("The evidence base was limited and agreement was low.")
    return " ".join(parts) + f" Therefore the {category.lower()} was assessed as an explainable surface exposure."


def _derive_impact(category: str, evidence: List[str]) -> str:
    mapping = {
        "Administrative Surface": "Administrative Exposure",
        "Authentication Surface": "Authentication Surface",
        "Developer Surface": "Developer Information Exposure",
        "API Surface": "API Exposure",
        "Configuration Surface": "Configuration Exposure",
        "Framework Surface": "Framework Disclosure",
        "Identity Surface": "Identity Disclosure",
        "Monitoring Surface": "Monitoring Endpoint",
        "Storage Surface": "Storage Exposure",
        "Documentation Surface": "Documentation Exposure",
    }
    return mapping.get(category, "Unknown Impact")


def _derive_recommendation(category: str, evidence: List[str], conflicting: List[str]) -> str:
    if category == "Administrative Surface":
        return "Restrict access using VPN or IP allowlisting and review administrative exposure."
    if category == "Authentication Surface":
        return "Enable MFA and restrict authentication endpoints by policy."
    if category == "Developer Surface":
        return "Review exposed developer documentation and limit access to internal interfaces."
    if category == "Configuration Surface":
        return "Review exposed configuration content and remove unnecessary artifacts."
    if category == "Framework Surface":
        return "Reduce framework disclosure and review response headers and metadata."
    if category == "Identity Surface":
        return "Review exposed identity markers and remove unnecessary public identifiers."
    if category == "Monitoring Surface":
        return "Restrict monitoring endpoints and review access controls."
    if category == "Storage Surface":
        return "Review storage exposure and restrict public access."
    if category == "Documentation Surface":
        return "Review exposed documentation and limit access to authorized users."
    return "Review the exposed surface and restrict public access where appropriate."


def _derive_priority(category: str, impact: str, score: Optional[int]) -> str:
    if score is None:
        return "Unknown"
    if score >= 80:
        return "High"
    if score >= 50:
        return "Medium"
    return "Low"


def _derive_confidence(score: Optional[int], agreement: str, conflicting: List[str], evidence: List[str]) -> Optional[int]:
    if score is None:
        return None
    confidence = score
    if agreement == "HIGH":
        confidence = min(100, confidence + 5)
    elif agreement == "MEDIUM":
        confidence = max(0, confidence - 5)
    else:
        confidence = max(0, confidence - 10)
    if conflicting:
        confidence = max(0, confidence - 10)
    if not evidence:
        confidence = 0
    return int(max(0, min(100, confidence)))


def _confidence_summary(confidence: Optional[int], agreement: str, conflicting: List[str], evidence: List[str]) -> str:
    if confidence is None:
        return "Assessment confidence is unavailable because verification strength was missing or invalid."
    if confidence >= 80:
        return f"High confidence because strong evidence agreement and no conflicts were observed."
    if confidence >= 50:
        return f"Medium confidence because evidence was present but agreement was {agreement.lower()}."
    return f"Low confidence because the evidence base was limited or conflicts were observed."


def _build_trace(resource: str, observations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    steps = []
    for idx, observation in enumerate(observations):
        steps.append(
            {
                "step": idx + 1,
                "resource": resource,
                "source": observation.get("source_module") or "unknown",
                "collection_method": observation.get("collection_method") or "unknown",
                "status": observation.get("verification_status") or observation.get("status_code") or "unknown",
            }
        )
    if not steps:
        steps.append({"step": 1, "resource": resource, "source": "correlator", "collection_method": "correlation", "status": "assembled"})
    return steps


def _summarize_relationships(relationships: List[str]) -> str:
    if not relationships:
        return "No additional relationships identified."
    return "Related to: " + ", ".join(relationships)


def _build_human_report(title: str, status: str, agreement: str, verification_strength: Optional[int], confidence: Optional[int], evidence: List[str], reasoning: str, impact: str, recommendation: str) -> str:
    evidence_text = ", ".join(evidence) if evidence else "No specific evidence captured"
    return (
        f"{title}\n"
        f"Status: {status}\n"
        f"Agreement: {agreement}\n"
        f"Verification strength: {verification_strength if verification_strength is not None else 'Unavailable'}{('/100' if verification_strength is not None else '')}\n"
        f"Assessment confidence (heuristic): {confidence if confidence is not None else 'Unavailable'}{('%' if confidence is not None else '')}\n"
        f"Evidence: {evidence_text}\n"
        f"Reason: {reasoning}\n"
        f"Impact: {impact}\n"
        f"Recommendation: {recommendation}"
    )


def _build_machine_report(obj: Dict[str, Any], status: str, title: str, summary: str, reasoning: str, impact: str, recommendation: str, confidence: int, priority: str) -> Dict[str, Any]:
    return {
        "surface_category": obj.get("surface_category") or "unknown",
        "surface_subcategory": obj.get("surface_subcategory") or "unknown",
        "resource": obj.get("resource_url") or obj.get("normalized_resource") or "",
        "resource_existence": obj.get("resource_existence"),
        "requested_url": obj.get("requested_url") or obj.get("resource_url") or "",
        "final_url": obj.get("final_url") or obj.get("resource_url") or "",
        "redirect": obj.get("redirect") or "",
        "redirect_chain": list(obj.get("redirect_chain") or []),
        "confidence": obj.get("confidence"),
        "assessment_status": status,
        "verification_status": (obj.get("verification_summary") or {}).get("status", "Unknown"),
        "verification_strength": obj.get("verification_score"),
        "assessment_title": title,
        "assessment_summary": summary,
        "reasoning": reasoning,
        "impact": impact,
        "recommendation": recommendation,
        "assessment_confidence": confidence,
        "assessment_confidence_basis": "heuristic; not a calibrated probability",
        "resource_classification": "public_informational_resource" if _is_public_informational_resource(str(obj.get("resource_url") or obj.get("normalized_resource") or "")) else obj.get("resource_classification") or "surface_observation",
        "recommended_priority": priority,
    }


def _summarize_categories(assessments: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for assessment in assessments:
        category = assessment.get("surface_category") or "Unknown Surface"
        counts[category] = counts.get(category, 0) + 1
    return counts


def _summarize_statuses(assessments: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for assessment in assessments:
        status = assessment.get("assessment_status") or "Unknown"
        counts[status] = counts.get(status, 0) + 1
    return counts


def _summarize_priorities(assessments: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for assessment in assessments:
        priority = assessment.get("recommended_priority") or "Low"
        counts[priority] = counts.get(priority, 0) + 1
    return counts


def _duration_ms(start_time: datetime, end_time: datetime) -> int:
    delta = end_time - start_time
    return int(delta.total_seconds() * 1000)
