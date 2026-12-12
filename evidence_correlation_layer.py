from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional, Set


class EvidenceCorrelationLayer:
    """Correlate normalized evidence observations without altering detection behavior."""

    def __init__(self) -> None:
        self._groups: Dict[str, Dict[str, Any]] = {}

    def correlate(self, observations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        self._groups.clear()
        for observation in observations or []:
            if not isinstance(observation, dict):
                continue
            normalized = self._normalize_observation(observation)
            if not normalized:
                continue
            key = self._group_key(normalized)
            if not key:
                continue
            self._merge_into_group(key, normalized)
        return list(self._groups.values())

    def _normalize_observation(self, observation: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(observation, dict):
            return None
        if not observation:
            return None
        normalized_value = observation.get("normalized_value") if observation.get("normalized_value") is not None else observation.get("value")
        if normalized_value is None:
            return None
        normalized = {
            "category": str(observation.get("category") or "generic"),
            "subcategory": str(observation.get("subcategory") or "generic"),
            "normalized_value": normalized_value,
            "source": str(observation.get("source") or "unknown"),
            "type": str(observation.get("type") or observation.get("observation_type") or "observation"),
            "confidence": observation.get("confidence"),
            "status": str(observation.get("status") or "observed"),
            "metadata": dict(observation.get("metadata") or {}),
            "collection_method": str(observation.get("collection_method") or "unknown"),
            "timestamp": observation.get("timestamp"),
            "raw_reference": observation.get("raw_reference"),
        }
        return normalized

    def _group_key(self, observation: Dict[str, Any]) -> Optional[str]:
        category = observation.get("category") or "generic"
        subcategory = observation.get("subcategory") or "generic"
        value = observation.get("normalized_value")
        if value is None:
            value = ""
        return f"{category}::{subcategory}::{value}".lower()

    def _merge_into_group(self, key: str, observation: Dict[str, Any]) -> None:
        group = self._groups.get(key)
        if group is None:
            group = {
                "category": observation["category"],
                "subcategory": observation["subcategory"],
                "normalized_value": observation["normalized_value"],
                "related_observations": [],
                "supporting_sources": [],
                "conflicting_sources": [],
                "agreement_count": 0,
                "evidence_count": 0,
                "collection_methods": [],
                "timestamps": [],
                "metadata": {},
                "status": observation["status"],
            }
            self._groups[key] = group

        group["related_observations"].append(observation)
        group["evidence_count"] = len(group["related_observations"])
        group["agreement_count"] = max(group["agreement_count"], len(group["related_observations"]))

        source = observation.get("source")
        if source is not None and source not in group["supporting_sources"]:
            group["supporting_sources"].append(source)

        method = observation.get("collection_method")
        if method is not None and method not in group["collection_methods"]:
            group["collection_methods"].append(method)

        timestamp = observation.get("timestamp")
        if timestamp is not None and timestamp not in group["timestamps"]:
            group["timestamps"].append(timestamp)

        metadata = observation.get("metadata") or {}
        if isinstance(metadata, dict):
            for item_key, item_value in metadata.items():
                if item_key not in group["metadata"]:
                    group["metadata"][item_key] = item_value

    def build_graph(self, observations: List[Dict[str, Any]]) -> Dict[str, Any]:
        correlated = self.correlate(observations)
        graph = {
            "nodes": correlated,
            "edges": [],
        }
        return graph


def correlate_observations(observations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    layer = EvidenceCorrelationLayer()
    return layer.correlate(observations)
