from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, List, Optional, Set


class VerifiedIntelligenceRepository:
    """Central repository for structured intelligence produced by ENL and ECL."""

    def __init__(self) -> None:
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._history: List[Dict[str, Any]] = []

    def ingest(self, correlated_observations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        stored: List[Dict[str, Any]] = []
        for observation in correlated_observations or []:
            entry = self._normalize_entry(observation)
            if entry is None:
                continue
            entry_id = entry.get("object_id") or self._make_object_id(entry)
            entry["object_id"] = entry_id
            self._entries[entry_id] = entry
            self._history.append(deepcopy(entry))
            stored.append(entry)
        return stored

    def get_all(self) -> List[Dict[str, Any]]:
        return list(self._entries.values())

    def get_by_id(self, object_id: str) -> Optional[Dict[str, Any]]:
        return self._entries.get(object_id)

    def get_by_category(self, category: str) -> List[Dict[str, Any]]:
        return [entry for entry in self._entries.values() if entry.get("category") == category]

    def get_by_source(self, source: str) -> List[Dict[str, Any]]:
        return [entry for entry in self._entries.values() if source in entry.get("supporting_sources", [])]

    def get_by_relationship(self, relationship: str) -> List[Dict[str, Any]]:
        return [entry for entry in self._entries.values() if relationship in entry.get("relationships", {})]

    def get_by_observation(self, value: Any) -> List[Dict[str, Any]]:
        return [entry for entry in self._entries.values() if entry.get("normalized_value") == value]

    def get_history(self) -> List[Dict[str, Any]]:
        return list(self._history)

    def snapshot(self) -> Dict[str, Any]:
        return {
            "entries": list(self._entries.values()),
            "history": list(self._history),
        }

    def _normalize_entry(self, observation: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(observation, dict):
            return None
        category = observation.get("category") or "generic"
        subcategory = observation.get("subcategory") or "generic"
        normalized_value = observation.get("normalized_value")
        if normalized_value is None:
            return None

        relationships = observation.get("relationships") or {}
        if not isinstance(relationships, dict):
            relationships = {}

        metadata = observation.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {}

        entry = {
            "object_id": None,
            "category": str(category),
            "subcategory": str(subcategory),
            "normalized_value": normalized_value,
            "observations": list(observation.get("related_observations") or []),
            "supporting_sources": list(observation.get("supporting_sources") or []),
            "conflicting_sources": list(observation.get("conflicting_sources") or []),
            "evidence_count": observation.get("evidence_count"),
            "agreement_count": observation.get("agreement_count"),
            "metadata": dict(metadata),
            "collection_methods": list(observation.get("collection_methods") or []),
            "timestamps": list(observation.get("timestamps") or []),
            "repository_status": str(observation.get("status") or "stored"),
            "relationships": dict(relationships),
            "history": [],
            "origin_modules": list(observation.get("supporting_sources") or []),
        }
        return entry

    def _make_object_id(self, entry: Dict[str, Any]) -> str:
        category = entry.get("category") or "generic"
        subcategory = entry.get("subcategory") or "generic"
        value = entry.get("normalized_value") or ""
        return f"{category}:{subcategory}:{str(value)}"


def create_repository() -> VerifiedIntelligenceRepository:
    return VerifiedIntelligenceRepository()
