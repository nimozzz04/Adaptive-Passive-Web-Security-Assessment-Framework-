import pytest
from xcti_engine import technology_attribution, analyze_conflicts, build_passive_threat_stability_index
from cve_engine import _stringify_redirect_chain


def test_technology_attribution_prefers_primary_technology():
    report = technology_attribution({
        "matched_indicators": [
            {"Indicator": "Nginx", "Source": "Server Header", "Observed Value": "nginx/1.18.0"}
        ],
        "missing_indicators": [],
        "evidence_sources": ["Server Header"],
        "technology_confidence": 79,
        "primary_technology": "Nginx",
        "primary_framework": "Next.js",
    })
    assert report["detected_technology"] == "Nginx"


def test_conflicts_ignore_reverse_proxy_and_framework_pairs():
    conflict = analyze_conflicts({
        "server": "nginx",
        "cookie_technology": "",
        "html_technology": "next.js",
    })
    assert conflict["conflict_detected"] is False


def test_passive_threat_stability_index_returns_expected_structure():
    report = build_passive_threat_stability_index({
        "server_banner": "nginx/1.18.0",
        "banner": "nginx/1.18.0",
        "technologies": ["Nginx"],
        "technology": "Nginx",
        "technology_guess": "Nginx",
        "redirect_chain": [
            {"url": "http://example.com", "status_code": 301, "location": "/"}
        ],
        "tls_certificate": {"subject": "example.com", "issuer": "CA", "present": True},
        "raw_socket_banner": "nginx/1.18.0",
        "layer_results": [{"layer": "HEAD"}, {"layer": "OPTIONS"}],
        "detection_methods": ["Layer 3 HEAD Request", "Layer 4 OPTIONS Request"],
    })

    assert isinstance(report, dict)
    assert report.get("score") is None
    assert report.get("classification") == "Insufficient Evidence"
    assert report.get("status") == "insufficient_evidence"
    assert isinstance(report.get("components"), list)
    assert report.get("components")[0].get("Component") == "Source Agreement"


def test_redirect_chain_is_formatted_for_readability():
    chain = _stringify_redirect_chain([
        {"url": "http://example.com", "status_code": 301, "location": "/", "server": "nginx"},
        {"url": "https://example.com", "status_code": 200, "location": "/", "server": "nginx"},
    ])
    assert "↓" in chain
    assert "301" in chain
    assert "200" in chain
