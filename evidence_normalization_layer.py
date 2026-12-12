from __future__ import annotations

from typing import Any, Dict, List, Optional


class EvidenceNormalizationLayer:
    """Normalize heterogeneous evidence observations into a shared schema."""

    def __init__(self) -> None:
        self._items: List[Dict[str, Any]] = []

    def publish(self, observation: Any) -> Dict[str, Any]:
        normalized = normalize_evidence(observation)
        self._items.append(normalized)
        return normalized

    def snapshot(self) -> List[Dict[str, Any]]:
        return list(self._items)


def normalize_evidence(observation: Any) -> Dict[str, Any]:
    """Convert an observation into a safe, extensible normalized schema."""
    if observation is None:
        return _build_generic_observation("unknown")

    if isinstance(observation, dict):
        payload = dict(observation)
        source = payload.get("source") or "unknown"
        category = payload.get("category") or "generic"
        subcategory = payload.get("subcategory") or "generic"
        evidence_type = payload.get("type") or payload.get("observation_type") or "observation"

        value = payload.get("value")
        if value is None:
            for key in ("normalized_value", "cwe_id", "cve_id", "id", "name", "rule_id", "title"):
                candidate = payload.get(key)
                if candidate is not None:
                    value = candidate
                    break

        normalized_value = payload.get("normalized_value")
        if normalized_value is None:
            normalized_value = value

        confidence = payload.get("confidence")
        status = payload.get("status") or "observed"
        metadata = payload.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {"raw": metadata}
        http_response_fields = (
            "original_url",
            "final_url",
            "status_code",
            "redirect",
            "redirect_chain",
            "reachable",
            "resource_exists",
            "resource_existence",
            "response_class",
            "verification_status",
            "verification_score",
            "verification_evidence",
            "raw_evidence",
            "error_type",
            "failure_reason",
        )
        http_response = {key: payload[key] for key in http_response_fields if key in payload}
        if http_response:
            metadata = dict(metadata)
            metadata.setdefault("http_response", http_response)
        raw_reference = payload.get("raw_reference") or payload.get("raw")
        if raw_reference is None and http_response:
            raw_reference = payload
        timestamp = payload.get("timestamp")
        collection_method = payload.get("collection_method") or payload.get("method") or "unknown"
        return {
            "source": str(source),
            "category": str(category),
            "subcategory": str(subcategory),
            "type": str(evidence_type),
            "value": value,
            "normalized_value": normalized_value,
            "observation_type": str(evidence_type),
            "collection_method": str(collection_method),
            "timestamp": timestamp,
            "confidence": confidence,
            "status": str(status),
            "metadata": dict(metadata),
            "raw_reference": raw_reference,
        }

    if hasattr(observation, "__dict__"):
        payload = dict(getattr(observation, "__dict__"))
        return normalize_evidence(payload)

    return {
        "source": "unknown",
        "category": "generic",
        "subcategory": "generic",
        "type": "observation",
        "value": observation,
        "normalized_value": observation,
        "observation_type": "observation",
        "collection_method": "unknown",
        "timestamp": None,
        "confidence": None,
        "status": "observed",
        "metadata": {},
        "raw_reference": None,
    }


def _build_generic_observation(source: str) -> Dict[str, Any]:
    return {
        "source": source,
        "category": "generic",
        "subcategory": "generic",
        "type": "observation",
        "value": None,
        "normalized_value": None,
        "observation_type": "observation",
        "collection_method": "unknown",
        "timestamp": None,
        "confidence": None,
        "status": "observed",
        "metadata": {},
        "raw_reference": None,
    }
