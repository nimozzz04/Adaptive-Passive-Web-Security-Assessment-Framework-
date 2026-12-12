from evidence_normalization_layer import EvidenceNormalizationLayer, normalize_evidence


def test_normalize_evidence_converts_common_observations_to_unified_schema():
    evidence = {
        "source": "pila",
        "category": "headers",
        "subcategory": "response_headers",
        "type": "header",
        "value": "X-Frame-Options: DENY",
        "confidence": 0.82,
        "status": "observed",
        "metadata": {"location": "response"},
    }

    normalized = normalize_evidence(evidence)

    assert normalized["source"] == "pila"
    assert normalized["category"] == "headers"
    assert normalized["subcategory"] == "response_headers"
    assert normalized["type"] == "header"
    assert normalized["value"] == "X-Frame-Options: DENY"
    assert normalized["normalized_value"] == "X-Frame-Options: DENY"
    assert normalized["confidence"] == 0.82
    assert normalized["status"] == "observed"
    assert normalized["metadata"]["location"] == "response"


def test_layer_publishes_and_snapshots_observations_without_crashing_on_unknown_input():
    layer = EvidenceNormalizationLayer()

    normalized = layer.publish({"source": "nmap", "type": "port", "value": 443})
    fallback = layer.publish(object())

    snapshot = layer.snapshot()

    assert normalized["source"] == "nmap"
    assert normalized["type"] == "port"
    assert normalized["value"] == 443
    assert fallback["source"] == "unknown"
    assert fallback["category"] == "generic"
    assert len(snapshot) == 2


def test_http_classification_and_raw_evidence_survive_normalization():
    evidence = {
        "source": "adaptive_discovery_engine",
        "category": "security_resources",
        "subcategory": "robots.txt",
        "value": "https://example.com/robots.txt",
        "original_url": "https://example.com/robots.txt",
        "final_url": "https://example.com/robots.txt",
        "status_code": 404,
        "reachable": True,
        "resource_exists": False,
        "resource_existence": "not_found",
        "response_class": "not_found",
        "verification_status": "Not Found",
        "raw_evidence": {"body_excerpt": "not found"},
    }

    normalized = normalize_evidence(evidence)

    assert normalized["metadata"]["http_response"]["status_code"] == 404
    assert normalized["metadata"]["http_response"]["resource_exists"] is False
    assert normalized["raw_reference"] == evidence
