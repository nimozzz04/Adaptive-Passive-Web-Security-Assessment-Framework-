from amvve import AdaptiveMultiSourceValidationEngine, create_amvve_engine


def test_amvve_marks_verified_when_multiple_sources_agree():
    engine = AdaptiveMultiSourceValidationEngine()
    repository_object = {
        "object_id": "tech:server:apache",
        "category": "technology",
        "subcategory": "server",
        "normalized_value": "apache",
        "observations": [{"source": "pila"}, {"source": "nmap"}],
        "supporting_sources": ["pila", "nmap"],
        "conflicting_sources": [],
        "agreement_count": 2,
        "evidence_count": 2,
        "metadata": {"source_count": 2},
        "history": [{"status": "stored"}],
        "relationships": {"related_service": "http"},
    }

    report = engine.validate_object(repository_object)

    assert report["validation_status"] == "Verified"
    assert report["supporting_observation_count"] == 2
    assert report["source_diversity"] == 2
    assert report["validation_summary"] == "Multiple independent sources agreed"


def test_amvve_marks_conflicting_evidence_and_skips_malformed_objects():
    engine = create_amvve_engine()
    conflicting = {
        "object_id": "tech:server:nginx",
        "category": "technology",
        "subcategory": "server",
        "normalized_value": "nginx",
        "supporting_sources": ["pila"],
        "conflicting_sources": ["tls"],
        "agreement_count": 1,
        "evidence_count": 1,
        "metadata": {},
        "history": [],
        "relationships": {},
    }

    malformed = object()
    reports = engine.validate_repository([conflicting, malformed])

    assert reports[0]["validation_status"] == "Conflicting Evidence"
    assert reports[1]["validation_status"] == "Unknown"
    assert reports[1]["validation_summary"] == "Malformed repository object"


def test_amvve_handles_empty_repository_and_missing_metadata():
    engine = AdaptiveMultiSourceValidationEngine()
    empty_report = engine.validate_object({"object_id": "empty", "category": "generic", "subcategory": "generic", "normalized_value": None})
    missing_metadata = engine.validate_object({
        "object_id": "meta",
        "category": "technology",
        "subcategory": "server",
        "normalized_value": "unknown",
        "supporting_sources": [],
        "conflicting_sources": [],
        "agreement_count": 0,
        "evidence_count": 0,
        "metadata": {},
        "history": [],
        "relationships": {},
    })

    assert empty_report["validation_status"] == "Unknown"
    assert missing_metadata["validation_status"] == "Insufficient Evidence"
    assert missing_metadata["validation_notes"]
