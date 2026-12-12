from verified_intelligence_repository import VerifiedIntelligenceRepository, create_repository


def test_repository_ingests_correlated_observations_and_exposes_generic_queries():
    repository = VerifiedIntelligenceRepository()
    correlated = [{
        "category": "technology",
        "subcategory": "server",
        "normalized_value": "apache",
        "related_observations": [{"source": "pila"}],
        "supporting_sources": ["pila", "nmap"],
        "conflicting_sources": ["tls"],
        "evidence_count": 2,
        "agreement_count": 2,
        "metadata": {"tag": "server"},
        "collection_methods": ["passive"],
        "timestamps": ["2026-01-01"],
        "status": "stored",
        "relationships": {"related_service": "http"},
    }]

    stored = repository.ingest(correlated)
    assert len(stored) == 1
    assert stored[0]["object_id"].startswith("technology:server:")
    assert repository.get_by_category("technology")[0]["normalized_value"] == "apache"
    assert repository.get_by_source("pila")[0]["normalized_value"] == "apache"
    assert repository.get_by_relationship("related_service")[0]["normalized_value"] == "apache"
    assert repository.get_by_observation("apache")[0]["object_id"] == stored[0]["object_id"]
    assert repository.get_all()[0]["repository_status"] == "stored"


def test_repository_skips_invalid_objects_without_crashing():
    repository = create_repository()
    stored = repository.ingest([None, object(), {"category": "generic"}])
    assert stored == []
    assert repository.get_all() == []
    assert repository.snapshot()["entries"] == []
