from __future__ import annotations

import hashlib
import json
import math
import posixpath
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse, urlunparse


def correlate_attack_surface(discovery_results: Dict[str, Any], verification_results: Dict[str, Any]) -> Dict[str, Any]:
    """Correlate discovery and verification evidence into unified attack-surface objects."""
    discovery_items = _normalize_discovery_inputs(discovery_results)
    verification_items = _normalize_verification_inputs(verification_results)

    objects_by_key: Dict[str, Dict[str, Any]] = {}

    for item in discovery_items:
        _merge_observation(objects_by_key, item, source_module="adaptive_discovery_engine")

    for item in verification_items:
        _merge_observation(objects_by_key, item, source_module="exposure_verification_engine")

    attack_surface_objects = []
    for object_key in sorted(objects_by_key):
        attack_surface_objects.append(_finalize_object(objects_by_key[object_key]))

    summary = _build_correlation_summary(attack_surface_objects)
    return {
        "attack_surface_objects": attack_surface_objects,
        "correlation_summary": summary,
    }


def _normalize_discovery_inputs(discovery_results: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not isinstance(discovery_results, dict):
        raise TypeError("discovery_results must be a mapping")

    normalized: List[Dict[str, Any]] = []
    for category in [
        "security_resources",
        "administrative_surfaces",
        "developer_interfaces",
        "framework_evidence",
        "identity_exposure",
        "configuration_exposure",
    ]:
        items = discovery_results.get(category, []) or []
        if not isinstance(items, list):
            raise TypeError(f"discovery_results[{category!r}] must be a list")
        for item in items:
            if not isinstance(item, dict):
                raise TypeError(f"discovery_results[{category!r}] contains a non-mapping observation")
            if _is_missing_resource(item):
                continue
            if not _is_correlated_discovery(item):
                continue
            normalized.append(
                {
                    "surface_category": category,
                    "surface_subcategory": item.get("subcategory") or item.get("category") or category,
                    "resource_url": item.get("url") or "",
                    "normalized_resource": _normalize_resource(item.get("url") or ""),
                    "status_code": item.get("status_code"),
                    "original_url": item.get("original_url") or item.get("url") or "",
                    "final_url": item.get("final_url") or item.get("url") or "",
                    "redirect_chain": item.get("redirect_chain") or [],
                    "reachable": item.get("reachable"),
                    "resource_exists": item.get("resource_exists"),
                    "resource_existence": item.get("resource_existence"),
                    "response_class": item.get("response_class"),
                    "confidence": item.get("confidence"),
                    "verification_status": item.get("verification_status"),
                    "discovery_evidence": item.get("evidence") or [],
                    "raw_evidence": item.get("raw_evidence"),
                    "title": _normalize_title(item.get("title") or ""),
                    "redirect": _normalize_redirect(item.get("redirect") or ""),
                    "content_type": _normalize_content_type(item.get("content_type") or ""),
                    "timestamp": item.get("timestamp") or _utc_now(),
                    "collection_method": "discovery",
                    "source_module": "adaptive_discovery_engine",
                    "source_family": item.get("source_family"),
                    "observation_type": "discovery_observation",
                }
            )
    return normalized


def _normalize_verification_inputs(verification_results: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not isinstance(verification_results, dict):
        raise TypeError("verification_results must be a mapping")

    normalized: List[Dict[str, Any]] = []
    for category in [
        "verified_security_resources",
        "verified_admin_surfaces",
        "verified_developer_interfaces",
        "verified_framework_evidence",
        "verified_identity_exposure",
    ]:
        items = verification_results.get(category, []) or []
        if not isinstance(items, list):
            raise TypeError(f"verification_results[{category!r}] must be a list")
        for item in items:
            if not isinstance(item, dict):
                raise TypeError(f"verification_results[{category!r}] contains a non-mapping observation")
            if _is_missing_resource(item):
                continue
            surface_category = _map_verification_category(category)
            verification_status = item.get("verification_status")
            positive_statuses = {
                "Verified",
                "Likely",
                "Strong Evidence",
                "Medium Evidence",
            }
            requested_url = item.get("original_url") or item.get("url") or ""
            final_url = item.get("final_url") or item.get("url") or ""
            redirected = _has_redirected_to_final_url(item)
            evidence_valid = has_category_relevant_verification_evidence(
                surface_category,
                item.get("verification_evidence"),
                verification_status,
            )
            evidence_rejected = verification_status in positive_statuses and (
                not evidence_valid
                or (redirected and final_url == requested_url)
            )
            normalized_item = dict(item)

            if evidence_rejected:
                try:
                    status_code = int(item.get("status_code") or 0)
                except (TypeError, ValueError):
                    status_code = 0
                if (
                    status_code == 401
                    or status_code == 403
                    or status_code == 429
                    or 300 <= status_code <= 399
                    or 500 <= status_code <= 599
                    or item.get("response_class") == "network_error"
                ):
                    continue
                normalized_item.update(
                    {
                        "verification_status": "Not Verified",
                        "verification_score": 0,
                        "resource_exists": None,
                        "resource_existence": (
                            "redirected"
                            if _has_redirected_to_final_url(item)
                            else "unverified"
                        ),
                        "raw_verification_evidence": item.get("verification_evidence"),
                        "verification_evidence": [],
                    }
                )
                evidence_rejected = True
            elif not _is_correlated_verification(
                {**item, "surface_category": surface_category}
            ):
                continue

            resource_url = final_url if redirected and final_url else item.get("url") or ""
            if redirected and not evidence_rejected and verification_status in positive_statuses:
                normalized_item["resource_exists"] = True
                normalized_item["resource_existence"] = "exists"

            normalized.append(
                {
                    "surface_category": surface_category,
                    "surface_subcategory": normalized_item.get("subcategory") or normalized_item.get("category") or category,
                    "resource_url": resource_url,
                    "normalized_resource": _normalize_resource(resource_url),
                    "status_code": normalized_item.get("status_code"),
                    "original_url": requested_url,
                    "final_url": final_url,
                    "redirect_chain": normalized_item.get("redirect_chain") or [],
                    "reachable": normalized_item.get("reachable"),
                    "resource_exists": normalized_item.get("resource_exists"),
                    "resource_existence": normalized_item.get("resource_existence"),
                    "response_class": normalized_item.get("response_class"),
                    "confidence": normalized_item.get("confidence"),
                    "raw_evidence": normalized_item.get("raw_evidence"),
                    "raw_verification_evidence": normalized_item.get("raw_verification_evidence"),
                    "title": _normalize_title(normalized_item.get("title") or ""),
                    "redirect": _normalize_redirect(normalized_item.get("redirect") or ""),
                    "content_type": _normalize_content_type(normalized_item.get("content_type") or ""),
                    "timestamp": item.get("verification_timestamp") or item.get("timestamp") or _utc_now(),
                    "collection_method": "verification",
                    "source_module": "exposure_verification_engine",
                    "source_family": normalized_item.get("source_family"),
                    "observation_type": "verification_observation",
                    "verification_status": normalized_item.get("verification_status"),
                    "verification_score": normalized_item.get("verification_score"),
                    "verification_reason": normalized_item.get("verification_reason"),
                    "verification_evidence": normalized_item.get("verification_evidence") or [],
                }
            )
    return normalized


def _merge_observation(objects_by_key: Dict[str, Dict[str, Any]], item: Dict[str, Any], source_module: str) -> None:
    identity_url = item.get("final_url") or item.get("resource_url") or item.get("original_url") or ""
    resource_key = _resource_key(_normalize_resource(identity_url))
    if not resource_key:
        return

    object_entry = objects_by_key.get(resource_key)
    if object_entry is None:
        object_entry = {
            "object_id": _make_object_id(resource_key),
            "surface_category": item.get("surface_category") or "unknown",
            "surface_subcategory": item.get("surface_subcategory") or "unknown",
            "resource_url": item.get("resource_url") or "",
            "normalized_resource": _normalize_resource(item.get("resource_url") or ""),
            "resource_existence": item.get("resource_existence"),
            "resource_classification": _classify_resource(item),
            "confidence": item.get("confidence"),
            "requested_url": item.get("original_url") or item.get("resource_url") or "",
            "final_url": item.get("final_url") or item.get("resource_url") or "",
            "requested_urls": [],
            "final_urls": [],
            "redirect": item.get("redirect") or "",
            "redirect_chain": item.get("redirect_chain") or [],
            "observations": [],
            "supporting_evidence": [],
            "verification_summary": {},
            "verification_score": 0,
            "agreement_level": "LOW",
            "evidence_count": 0,
            "raw_observation_count": 0,
            "unique_observation_count": 0,
            "independent_source_family_count": 0,
            "processing_stage_count": 0,
            "duplicate_count": 0,
            "source_families": set(),
            "processing_stages": set(),
            "supporting_source_count": 0,
            "conflicting_evidence": [],
            "conflict_count": 0,
            "collection_methods": [],
            "timestamps": [],
            "correlation_status": "merged",
            "relationships": set(),
        }
        objects_by_key[resource_key] = object_entry

    if object_entry["resource_existence"] is None:
        object_entry["resource_existence"] = item.get("resource_existence")
    if object_entry["resource_classification"] == "candidate_endpoint":
        object_entry["resource_classification"] = _classify_resource(item)
    if object_entry["confidence"] is None:
        object_entry["confidence"] = item.get("confidence")
    if source_module == "exposure_verification_engine":
        # Keep the first requested/final URL as the stable primary value. Each
        # stage's exact URL remains available in its trace below.
        if not object_entry["requested_url"]:
            object_entry["requested_url"] = item.get("original_url") or item.get("resource_url") or ""
        if not object_entry["final_url"]:
            object_entry["final_url"] = item.get("final_url") or item.get("resource_url") or ""
        object_entry["redirect"] = item.get("redirect") or ""
        object_entry["redirect_chain"] = item.get("redirect_chain") or []

    requested_url = item.get("original_url") or item.get("resource_url") or ""
    final_url = item.get("final_url") or item.get("resource_url") or ""
    for field, value in (("requested_urls", requested_url), ("final_urls", final_url)):
        if value and value not in object_entry[field]:
            object_entry[field].append(value)

    observation = {
        "source_module": source_module,
        "discovery_timestamp": item.get("timestamp") or _utc_now(),
        "verification_timestamp": item.get("timestamp") or _utc_now(),
        "collection_method": item.get("collection_method") or "unknown",
        "original_url": item.get("resource_url") or "",
        "requested_url": item.get("original_url") or item.get("resource_url") or "",
        "final_url": item.get("final_url") or item.get("resource_url") or "",
        "status_code": item.get("status_code"),
        "redirect_chain": item.get("redirect_chain") or [],
        "reachable": item.get("reachable"),
        "resource_exists": item.get("resource_exists"),
        "resource_existence": item.get("resource_existence"),
        "resource_classification": _classify_resource(item),
        "response_class": item.get("response_class"),
        "confidence": item.get("confidence"),
        "discovery_evidence": item.get("discovery_evidence") or [],
        "raw_evidence": item.get("raw_evidence"),
        "title": item.get("title") or "",
        "redirect": item.get("redirect") or "",
        "content_type": item.get("content_type") or "",
        "verification_status": item.get("verification_status"),
        "verification_score": item.get("verification_score"),
        "verification_reason": item.get("verification_reason"),
        "verification_evidence": item.get("verification_evidence") or [],
        "raw_verification_evidence": item.get("raw_verification_evidence"),
        "observation_type": item.get("observation_type") or "observation",
        "source_family": item.get("source_family") or "direct_http",
        "stage_history": [source_module],
    }
    stage_observation = {
        "source_module": source_module,
        "collection_method": observation["collection_method"],
        "timestamp": observation["discovery_timestamp"],
        "requested_url": observation["requested_url"],
        "final_url": observation["final_url"],
        "status_code": observation["status_code"],
        "source_family": observation["source_family"],
    }
    observation["stage_observations"] = [stage_observation]

    object_entry["raw_observation_count"] += 1
    object_entry["source_families"].add(observation["source_family"])
    object_entry["processing_stages"].add(source_module)
    if _is_duplicate_observation(object_entry, observation):
        object_entry["duplicate_count"] += 1
        fingerprint = _observation_fingerprint(observation)
        for existing in object_entry["observations"]:
            if existing.get("fingerprint") == fingerprint:
                existing.setdefault("stage_history", []).extend(
                    stage for stage in observation["stage_history"] if stage not in existing.get("stage_history", [])
                )
                existing.setdefault("stage_observations", []).extend(observation["stage_observations"])
                for key in ("verification_status", "verification_score", "verification_reason", "verification_evidence"):
                    if observation.get(key) not in (None, [], ""):
                        existing[key] = observation[key]
                for evidence_value in _extract_supporting_evidence(observation):
                    if evidence_value not in object_entry["supporting_evidence"]:
                        object_entry["supporting_evidence"].append(evidence_value)
                if observation["collection_method"] not in object_entry["collection_methods"]:
                    object_entry["collection_methods"].append(observation["collection_method"])
                if observation["discovery_timestamp"] not in object_entry["timestamps"]:
                    object_entry["timestamps"].append(observation["discovery_timestamp"])
                break
        object_entry["unique_observation_count"] = len(object_entry["observations"])
        object_entry["processing_stage_count"] = len(object_entry["processing_stages"])
        object_entry["independent_source_family_count"] = len(object_entry["source_families"])
        object_entry["evidence_count"] = object_entry["unique_observation_count"]
        object_entry["supporting_source_count"] = object_entry["independent_source_family_count"]
        return

    observation["fingerprint"] = _observation_fingerprint(observation)
    object_entry["observations"].append(observation)
    object_entry["supporting_evidence"].extend(_extract_supporting_evidence(observation))
    object_entry["collection_methods"].append(observation["collection_method"])
    object_entry["timestamps"].append(observation["discovery_timestamp"])

    object_entry["unique_observation_count"] = len(object_entry["observations"])
    object_entry["processing_stage_count"] = len(object_entry["processing_stages"])
    object_entry["independent_source_family_count"] = len(object_entry["source_families"])
    object_entry["evidence_count"] = object_entry["unique_observation_count"]
    object_entry["supporting_source_count"] = object_entry["independent_source_family_count"]
    _record_conflicts(object_entry, observation)
    _update_relationships(object_entry, item)


def _is_duplicate_observation(object_entry: Dict[str, Any], observation: Dict[str, Any]) -> bool:
    fingerprint = _observation_fingerprint(observation)
    return any(existing.get("fingerprint") == fingerprint for existing in object_entry["observations"])


def _observation_fingerprint(observation: Dict[str, Any]) -> str:
    """Fingerprint response identity without treating processing stage as a source."""
    identity = {
        "endpoint": _normalize_resource(observation.get("requested_url") or observation.get("original_url") or ""),
        "final_url": _normalize_resource(observation.get("final_url") or ""),
        "status_code": observation.get("status_code"),
        "title": _normalize_title(observation.get("title") or ""),
        "redirect": _normalize_redirect(observation.get("redirect") or ""),
        "content_type": _normalize_content_type(observation.get("content_type") or ""),
        "source_family": observation.get("source_family") or "direct_http",
    }
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _extract_supporting_evidence(observation: Dict[str, Any]) -> List[str]:
    evidence: List[str] = []
    if observation.get("status_code") is not None:
        evidence.append(f"status:{observation['status_code']}")
    if observation.get("title"):
        evidence.append(f"title:{observation['title']}")
    if observation.get("redirect"):
        evidence.append(f"redirect:{observation['redirect']}")
    if observation.get("content_type"):
        evidence.append(f"content_type:{observation['content_type']}")
    if observation.get("verification_status"):
        evidence.append(f"verification:{observation['verification_status']}")
    if observation.get("verification_evidence"):
        evidence.extend([str(item) for item in observation["verification_evidence"]])
    return evidence


def _record_conflicts(object_entry: Dict[str, Any], observation: Dict[str, Any]) -> None:
    existing = object_entry["observations"]
    for prior in existing[:-1]:
        if prior.get("status_code") is not None and observation.get("status_code") is not None and prior.get("status_code") != observation.get("status_code"):
            object_entry["conflicting_evidence"].append("conflicting_http_status")
        if prior.get("title") and observation.get("title") and _normalize_title(prior.get("title") or "") != _normalize_title(observation.get("title") or ""):
            object_entry["conflicting_evidence"].append("conflicting_title")
        if prior.get("redirect") and observation.get("redirect") and _normalize_redirect(prior.get("redirect") or "") != _normalize_redirect(observation.get("redirect") or ""):
            object_entry["conflicting_evidence"].append("conflicting_redirect")
        if prior.get("verification_status") and observation.get("verification_status") and prior.get("verification_status") != observation.get("verification_status"):
            object_entry["conflicting_evidence"].append("conflicting_verification_status")
        if prior.get("verification_evidence") and observation.get("verification_evidence") and set(prior.get("verification_evidence") or []) != set(observation.get("verification_evidence") or []):
            object_entry["conflicting_evidence"].append("conflicting_framework_indicators")

    object_entry["conflict_count"] = len(set(object_entry["conflicting_evidence"]))


def _update_relationships(object_entry: Dict[str, Any], item: Dict[str, Any]) -> None:
    resource = _normalize_resource(item.get("resource_url") or "")
    if not resource:
        return

    for keyword in ["admin", "login", "dashboard", "auth", "api", "graphql", "swagger", "security", "robots", "openid", "identity"]:
        if keyword in resource.lower():
            object_entry["relationships"].add(keyword)


def _finalize_object(object_entry: Dict[str, Any]) -> Dict[str, Any]:
    evidence_count = len(object_entry["observations"])
    independent_source_count = len(object_entry["source_families"])
    agreement_level = _calculate_agreement_level(independent_source_count, object_entry["conflict_count"])
    verification_score = _calculate_verification_score(object_entry["observations"])
    object_entry["agreement_level"] = agreement_level
    object_entry["verification_score"] = verification_score
    object_entry["correlation_status"] = "correlated"
    object_entry["verification_summary"] = {
        "status": _summarize_verification_status(object_entry["observations"]),
        "score": verification_score,
        "evidence_count": evidence_count,
        "raw_observation_count": object_entry["raw_observation_count"],
        "unique_observation_count": evidence_count,
        "independent_source_family_count": independent_source_count,
        "processing_stage_count": len(object_entry["processing_stages"]),
        "duplicate_count": object_entry["duplicate_count"],
    }
    object_entry["relationships"] = sorted(object_entry["relationships"])
    return {
        "object_id": object_entry["object_id"],
        "surface_category": object_entry["surface_category"],
        "surface_subcategory": object_entry["surface_subcategory"],
        "resource_url": object_entry["resource_url"],
        "normalized_resource": object_entry["normalized_resource"],
        "resource_existence": object_entry["resource_existence"],
        "resource_classification": object_entry["resource_classification"],
        "confidence": object_entry["confidence"],
        "requested_url": object_entry["requested_url"],
        "final_url": object_entry["final_url"],
        "requested_urls": object_entry["requested_urls"],
        "final_urls": object_entry["final_urls"],
        "redirect": object_entry["redirect"],
        "redirect_chain": object_entry["redirect_chain"],
        "observations": object_entry["observations"],
        "supporting_evidence": object_entry["supporting_evidence"],
        "verification_summary": object_entry["verification_summary"],
        "verification_score": object_entry["verification_score"],
        "agreement_level": object_entry["agreement_level"],
        "evidence_count": object_entry["evidence_count"],
        "raw_observation_count": object_entry["raw_observation_count"],
        "unique_observation_count": evidence_count,
        "independent_source_family_count": independent_source_count,
        "processing_stage_count": len(object_entry["processing_stages"]),
        "duplicate_count": object_entry["duplicate_count"],
        "supporting_source_count": object_entry["supporting_source_count"],
        "conflicting_evidence": object_entry["conflicting_evidence"],
        "conflict_count": object_entry["conflict_count"],
        "collection_methods": sorted(set(object_entry["collection_methods"])),
        "timestamps": object_entry["timestamps"],
        "correlation_status": object_entry["correlation_status"],
        "relationships": object_entry["relationships"],
    }


def _calculate_agreement_level(evidence_count: int, conflict_count: int) -> str:
    if conflict_count:
        return "LOW"
    if evidence_count >= 3:
        return "HIGH"
    if evidence_count >= 2:
        return "MEDIUM"
    return "LOW"


def _calculate_verification_score(observations: List[Dict[str, Any]]) -> Optional[int]:
    scores = []
    for obs in observations:
        value = obs.get("verification_score")
        if value is None:
            continue
        if isinstance(value, bool):
            return None
        try:
            numeric = float(value)
        except (TypeError, ValueError, OverflowError):
            return None
        if not math.isfinite(numeric) or not 0 <= numeric <= 100 or not numeric.is_integer():
            return None
        scores.append(int(numeric))
    if not scores:
        return None
    return int(sum(scores) / max(1, len(scores)))


def _summarize_verification_status(observations: List[Dict[str, Any]]) -> str:
    statuses = [obs.get("verification_status") for obs in observations if obs.get("verification_status")]
    if not statuses:
        return "unknown"
    if len(set(statuses)) == 1:
        return statuses[0]
    return "mixed"


def _build_correlation_summary(objects: List[Dict[str, Any]]) -> Dict[str, Any]:
    categories: Dict[str, int] = {}
    agreement_distribution: Dict[str, int] = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    conflicts = 0
    merged_objects = 0

    for obj in objects:
        categories[obj.get("surface_category") or "unknown"] = categories.get(obj.get("surface_category") or "unknown", 0) + 1
        agreement_distribution[obj.get("agreement_level") or "LOW"] += 1
        conflicts += int(obj.get("conflict_count") or 0)
        if obj.get("raw_observation_count", 0) > obj.get("unique_observation_count", 0):
            merged_objects += 1

    return {
        "total_objects": len(objects),
        "merged_objects": merged_objects,
        "raw_observation_count": sum(int(obj.get("raw_observation_count") or 0) for obj in objects),
        "unique_observation_count": sum(int(obj.get("unique_observation_count") or 0) for obj in objects),
        "duplicate_count": sum(int(obj.get("duplicate_count") or 0) for obj in objects),
        "conflicts": conflicts,
        "agreement_distribution": agreement_distribution,
        "categories": categories,
    }


def _map_verification_category(category: str) -> str:
    mapping = {
        "verified_security_resources": "security_resources",
        "verified_admin_surfaces": "administrative_surfaces",
        "verified_developer_interfaces": "developer_interfaces",
        "verified_framework_evidence": "framework_evidence",
        "verified_identity_exposure": "identity_exposure",
    }
    return mapping.get(category, category)


def _is_missing_resource(item: Dict[str, Any]) -> bool:
    if item.get("resource_exists") is False:
        return True
    if item.get("resource_existence") in {"not_found", "gone"}:
        return True
    try:
        return int(item.get("status_code") or 0) in {404, 410}
    except (TypeError, ValueError):
        return False


def _is_correlated_verification(item: Dict[str, Any]) -> bool:
    verification_status = item.get("verification_status")
    try:
        status_code = int(item.get("status_code") or 0)
    except (TypeError, ValueError):
        status_code = 0

    if status_code == 401:
        return verification_status == "Authentication Required"
    if status_code == 403:
        return verification_status == "Restricted"
    if status_code == 429 or 300 <= status_code <= 399 or 500 <= status_code <= 599:
        return False
    if item.get("response_class") == "network_error":
        return False

    resource_existence = item.get("resource_existence")
    if resource_existence in {"unverified", "inconclusive", "authentication_protected", "restricted"}:
        return False
    return verification_status in {
        "Verified",
        "Likely",
        "Strong Evidence",
        "Medium Evidence",
    } and has_category_relevant_verification_evidence(
        item.get("category") or item.get("surface_category") or "",
        item.get("verification_evidence"),
        verification_status,
    )


def has_category_relevant_verification_evidence(
    category: str, evidence: Any, verification_status: Any = None
) -> bool:
    if not isinstance(evidence, (list, tuple)) or not evidence:
        return False

    evidence_by_category = {
        "administrative_surfaces": {
            "login form detected",
            "admin keywords present",
            "credential fields detected",
            "authentication keywords present",
            "www-authenticate present",
        },
        "security_resources": {
            "required security.txt fields present",
            "robots.txt directives present",
            "well-known resource structure detected",
        },
        "developer_interfaces": {
            "openapi/swagger markers detected",
            "openapi version detected",
            "swagger ui assets detected",
            "graphql playground markers detected",
            "developer keywords detected",
        },
        "framework_evidence": {
            "generator marker detected",
            "framework header detected",
            "framework path marker detected",
        },
        "identity_exposure": {
            "email pattern detected",
            "github profile detected",
            "linkedin profile detected",
            "author metadata detected",
            "generator metadata detected",
        },
    }
    category_key = category.strip().lower()
    accepted_evidence = evidence_by_category.get(category_key)
    if not accepted_evidence:
        return False

    relevant = {
        item.strip().lower()
        for item in evidence
        if isinstance(item, str) and item.strip().lower() in accepted_evidence
    }
    if not relevant:
        return False

    if category_key == "administrative_surfaces":
        has_auth_indicator = bool(
            relevant
            & {
                "login form detected",
                "credential fields detected",
                "www-authenticate present",
            }
        )
        if verification_status == "Verified":
            return has_auth_indicator and "admin keywords present" in relevant
        return has_auth_indicator
    if category_key == "developer_interfaces" and verification_status == "Verified":
        strong_markers = {
            "openapi/swagger markers detected",
            "openapi version detected",
            "swagger ui assets detected",
        }
        return bool(relevant & strong_markers) or len(relevant) >= 3
    if category_key == "framework_evidence":
        required_count = {
            "Strong Evidence": 3,
            "Medium Evidence": 2,
        }.get(verification_status, 1)
        return len(relevant) >= required_count
    if category_key == "identity_exposure" and verification_status == "Verified":
        return len(relevant) >= 2
    return bool(relevant)


def _has_redirected_to_final_url(item: Dict[str, Any]) -> bool:
    requested_url = item.get("original_url") or item.get("url") or ""
    final_url = item.get("final_url") or item.get("url") or ""
    return item.get("resource_existence") == "redirected" or (
        bool(requested_url) and bool(final_url) and final_url != requested_url
    )


def _is_correlated_discovery(item: Dict[str, Any]) -> bool:
    classification_fields = {"resource_exists", "resource_existence", "response_class"}
    if not classification_fields.intersection(item):
        return True

    verification_status = item.get("verification_status")
    try:
        status_code = int(item.get("status_code") or 0)
    except (TypeError, ValueError):
        status_code = 0

    if status_code == 401:
        return verification_status == "Authentication Required"
    if status_code == 403:
        return verification_status == "Restricted"
    if status_code in {404, 410}:
        return False
    if status_code == 429 or 300 <= status_code <= 399 or 500 <= status_code <= 599:
        return False
    if item.get("response_class") == "network_error":
        return False
    return (
        item.get("resource_exists") is True
        and verification_status in {"Verified", "Likely", "Strong Evidence", "Medium Evidence"}
    )


def _normalize_resource(resource: str) -> str:
    if not isinstance(resource, str):
        return ""
    parsed = urlparse(resource.strip())
    if not parsed.scheme or not parsed.netloc:
        return re.sub(r"/+", "/", resource.strip()).rstrip("/") or "/"
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").encode("idna").decode("ascii").lower()
    try:
        port = parsed.port
    except ValueError:
        return resource.strip()
    netloc = hostname
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{hostname}:{port}"
    path = posixpath.normpath(re.sub(r"/+", "/", parsed.path or "/"))
    if not path.startswith("/"):
        path = "/" + path
    if path != "/":
        path = path.rstrip("/")
    normalized = parsed._replace(scheme=scheme, netloc=netloc, path=path, query="", fragment="")
    return urlunparse(normalized)


def _classify_resource(item: Dict[str, Any]) -> str:
    from urllib.parse import urlparse
    resource = str(item.get("resource_url") or item.get("original_url") or item.get("url") or "")
    path = urlparse(resource).path.lower().rstrip("/")
    if path.endswith(("/robots.txt", "/sitemap.xml")):
        return "public_informational_resource"
    existence = item.get("resource_existence")
    if existence in {"authentication_protected", "restricted"} or item.get("verification_status") in {"Authentication Required", "Restricted"}:
        return "access_controlled_resource"
    category = str(item.get("surface_category") or item.get("category") or "").lower()
    evidence = {str(value).strip().lower() for value in item.get("verification_evidence") or [] if isinstance(value, str)}
    if "admin" in category and "login form detected" in evidence:
        return "authentication_interface"
    if "admin" in category and item.get("verification_status") == "Verified":
        return "administrative_interface"
    return "candidate_endpoint"


def _normalize_title(title: str) -> str:
    if not isinstance(title, str):
        return ""
    return re.sub(r"\s+", " ", title.strip()).lower()


def _normalize_redirect(redirect: str) -> str:
    if not isinstance(redirect, str):
        return ""
    return _normalize_resource(redirect)


def _normalize_content_type(content_type: str) -> str:
    if not isinstance(content_type, str):
        return ""
    return content_type.split(";")[0].strip().lower()


def _resource_key(resource: str) -> str:
    if not resource:
        return ""
    return hashlib.sha256(resource.encode("utf-8")).hexdigest()


def _make_object_id(resource_key: str) -> str:
    return f"surface-{resource_key[:12]}"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()
