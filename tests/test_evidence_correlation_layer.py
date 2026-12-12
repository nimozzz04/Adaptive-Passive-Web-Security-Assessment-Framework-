from evidence_correlation_layer import EvidenceCorrelationLayer, correlate_observations


def test_correlate_groups_and_merges_normalized_observations():
    layer = EvidenceCorrelationLayer()
    observations = [
        {"source": "pila", "category": "headers", "subcategory": "response_headers", "normalized_value": "x-frame-options", "collection_method": "passive", "status": "observed"},
        {"source": "pila", "category": "headers", "subcategory": "response_headers", "normalized_value": "x-frame-options", "collection_method": "passive", "status": "observed"},
        {"source": "nmap", "category": "headers", "subcategory": "response_headers", "normalized_value": "x-frame-options", "collection_method": "active", "status": "observed"},
    ]

    correlated = layer.correlate(observations)

    assert len(correlated) == 1
    item = correlated[0]
    assert item["category"] == "headers"
    assert item["subcategory"] == "response_headers"
    assert item["normalized_value"] == "x-frame-options"
    assert item["evidence_count"] == 3
    assert item["agreement_count"] == 3
    assert len(item["supporting_sources"]) == 2
    assert len(item["collection_methods"]) == 2


def test_correlate_safely_skips_invalid_observations():
    observations = [None, object(), {"category": "generic", "normalized_value": None}]
    correlated = correlate_observations(observations)

    assert correlated == []


def test_http_classification_metadata_survives_evidence_correlation():
    observations = [
        {
            "source": "adaptive_discovery_engine",
            "category": "security_resources",
            "subcategory": "robots.txt",
            "normalized_value": "https://example.com/robots.txt",
            "metadata": {
                "http_response": {
                    "status_code": 404,
                    "resource_exists": False,
                    "resource_existence": "not_found",
                }
            },
        }
    ]

    correlated = correlate_observations(observations)

    assert correlated[0]["metadata"]["http_response"]["resource_exists"] is False
    assert correlated[0]["related_observations"][0]["metadata"]["http_response"]["status_code"] == 404
