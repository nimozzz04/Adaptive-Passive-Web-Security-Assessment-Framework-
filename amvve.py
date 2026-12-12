from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class AdaptiveMultiSourceValidationEngine:
    """Phase-1 validation layer over VIR objects without changing existing detection behavior."""

    def __init__(self) -> None:
        self._last_report: Optional[Dict[str, Any]] = None

    def validate_repository(self, repository_objects: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        reports: List[Dict[str, Any]] = []
        for repository_object in repository_objects or []:
            report = self.validate_object(repository_object)
            reports.append(report)
        self._last_report = {"reports": reports, "generated_at": self._timestamp()}
        return reports

    def validate_object(self, repository_object: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not isinstance(repository_object, dict):
            return self._build_report(
                validation_status="Unknown",
                validation_summary="Malformed repository object",
                validated_object_reference=None,
                supporting_observation_count=0,
                conflicting_observation_count=0,
                source_diversity=0,
                relationship_consistency="Unknown",
                validation_notes=["Object was not a valid repository entry"],
            )

        object_id = repository_object.get("object_id")
        category = repository_object.get("category") or "unknown"
        subcategory = repository_object.get("subcategory") or "unknown"
        normalized_value = repository_object.get("normalized_value")
        supporting_sources = repository_object.get("supporting_sources") or []
        conflicting_sources = repository_object.get("conflicting_sources") or []
        observations = repository_object.get("observations") or []
        relationships = repository_object.get("relationships") or {}
        metadata = repository_object.get("metadata") or {}
        history = repository_object.get("history") or []
        agreement_count = repository_object.get("agreement_count") or 0
        evidence_count = repository_object.get("evidence_count") or 0

        if not isinstance(supporting_sources, list):
            supporting_sources = []
        if not isinstance(conflicting_sources, list):
            conflicting_sources = []
        if not isinstance(observations, list):
            observations = []
        if not isinstance(relationships, dict):
            relationships = {}
        if not isinstance(metadata, dict):
            metadata = {}
        if not isinstance(history, list):
            history = []

        supporting_observation_count = len(supporting_sources)
        conflicting_observation_count = len(conflicting_sources)
        source_diversity = len(set(supporting_sources))

        if not normalized_value and normalized_value is not None:
            normalized_value = ""

        if not observations and not supporting_sources and not conflicting_sources:
            if normalized_value is None:
                validation_status = "Unknown"
                validation_summary = "Repository object lacked observation evidence"
                relationship_consistency = "Unknown"
                validation_notes = ["No supporting or conflicting observations were available"]
            else:
                validation_status = "Insufficient Evidence"
                validation_summary = "Insufficient evidence was available"
                relationship_consistency = "Unknown"
                validation_notes = ["No supporting or conflicting observations were available"]
        elif conflicting_sources:
            validation_status = "Conflicting Evidence"
            validation_summary = "Conflicting observations were present"
            relationship_consistency = "Mixed" if relationships else "Unknown"
            validation_notes = ["Conflicting sources were reported for the object"]
        elif agreement_count >= 2 and evidence_count >= 2 and source_diversity >= 2:
            validation_status = "Verified"
            validation_summary = "Multiple independent sources agreed"
            relationship_consistency = "Consistent" if relationships else "Unknown"
            validation_notes = ["Observation completeness and source diversity met the validation threshold"]
        elif agreement_count >= 1 or evidence_count >= 1:
            validation_status = "Partially Verified"
            validation_summary = "Some supporting evidence was present"
            relationship_consistency = "Consistent" if relationships else "Unknown"
            validation_notes = ["The object had limited supporting evidence"]
        elif metadata:
            validation_status = "Under Review"
            validation_summary = "Metadata present but support was insufficient"
            relationship_consistency = "Unknown"
            validation_notes = ["Metadata existed without enough supporting evidence"]
        else:
            validation_status = "Insufficient Evidence"
            validation_summary = "Insufficient evidence was available"
            relationship_consistency = "Unknown"
            validation_notes = ["The repository object had no usable supporting evidence"]

        if not metadata and not history:
            validation_notes.append("Metadata and history were missing")

        if not isinstance(relationships, dict):
            validation_status = "Under Review"
            validation_summary = "Relationship data was malformed"
            relationship_consistency = "Unknown"
            validation_notes.append("Relationships were not a valid mapping")

        return self._build_report(
            validation_status=validation_status,
            validation_summary=validation_summary,
            validated_object_reference={
                "object_id": object_id,
                "category": category,
                "subcategory": subcategory,
                "normalized_value": normalized_value,
            },
            supporting_observation_count=supporting_observation_count,
            conflicting_observation_count=conflicting_observation_count,
            source_diversity=source_diversity,
            relationship_consistency=relationship_consistency,
            validation_notes=validation_notes,
            metadata=metadata,
            history=history,
            agreement_count=agreement_count,
            evidence_count=evidence_count,
        )

    def get_last_report(self) -> Optional[Dict[str, Any]]:
        return self._last_report

    def _build_report(
        self,
        validation_status: str,
        validation_summary: str,
        validated_object_reference: Optional[Dict[str, Any]],
        supporting_observation_count: int,
        conflicting_observation_count: int,
        source_diversity: int,
        relationship_consistency: str,
        validation_notes: List[str],
        metadata: Optional[Dict[str, Any]] = None,
        history: Optional[List[Any]] = None,
        agreement_count: Optional[int] = None,
        evidence_count: Optional[int] = None,
    ) -> Dict[str, Any]:
        return {
            "validation_status": validation_status,
            "validation_summary": validation_summary,
            "supporting_observation_count": supporting_observation_count,
            "conflicting_observation_count": conflicting_observation_count,
            "source_diversity": source_diversity,
            "relationship_consistency": relationship_consistency,
            "validation_notes": validation_notes,
            "validation_timestamp": self._timestamp(),
            "validated_object_reference": validated_object_reference,
            "metadata": metadata or {},
            "history": history or [],
            "agreement_count": agreement_count if agreement_count is not None else 0,
            "evidence_count": evidence_count if evidence_count is not None else 0,
        }

    def _timestamp(self) -> str:
        return datetime.now(timezone.utc).isoformat()


def create_amvve_engine() -> AdaptiveMultiSourceValidationEngine:
    return AdaptiveMultiSourceValidationEngine()
