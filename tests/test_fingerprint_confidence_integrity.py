import math
from unittest import mock

import pytest

import app
import cve_engine
import xcti_engine


@pytest.mark.parametrize(
    ("versions", "technologies", "expected"),
    [
        ({"Nginx": "1.25.4"}, ["Apache"], "Unknown"),
        ({"Apache": "2.4.59"}, ["Nginx"], "Unknown"),
        ({"Apache": "2.4.59", "Nginx": "1.25.4"}, ["Apache"], "2.4.59"),
        ({"Nginx": "1.25.4", "Apache": "2.4.59"}, ["Nginx"], "1.25.4"),
        ({}, ["Apache"], "Unknown"),
    ],
)
def test_server_version_is_not_borrowed_across_products(
    versions, technologies, expected
):
    assert cve_engine._extract_server_version(
        "untrusted/generic-9.9.9", versions, technologies
    ) == expected


@pytest.mark.parametrize(
    ("technology", "fingerprint", "evidence", "expected"),
    [
        (
            "Apache",
            {"server_banner": "nginx/1.25.4"},
            {"server_header": "nginx/1.25.4"},
            "Unknown",
        ),
        (
            "Nginx",
            {"server_banner": "Apache/2.4.59"},
            {"server_header": "Apache/2.4.59"},
            "Unknown",
        ),
        (
            "Apache",
            {"server_banner": "Apache/2.4.59"},
            {"server_header": "Apache/2.4.59"},
            "2.4.59",
        ),
        (
            "Nginx",
            {"server_banner": "nginx"},
            {"server_header": "nginx"},
            "Unknown",
        ),
        (
            "Apache",
            {"server_banner": "Apache", "server_version": "1.25.4"},
            {"server_header": "Apache"},
            "Unknown",
        ),
    ],
)
def test_origin_version_requires_product_specific_evidence(
    technology, fingerprint, evidence, expected
):
    assert xcti_engine._extract_strong_origin_version(
        fingerprint, evidence, technology
    ) == expected


def test_fingerprint_retains_version_product_and_source_provenance():
    technologies, _, versions, _, version_evidence = cve_engine._detect_technologies(
        {"Server": "Apache/2.4.59"},
        "",
        [],
    )

    assert "Apache" in technologies
    assert versions["Apache"] == "2.4.59"
    assert version_evidence["Apache"] == {
        "product": "Apache",
        "version": "2.4.59",
        "source": "HTTP Headers",
        "observed_value": "Apache/2.4.59",
    }


def _ctci_all_zero():
    return {
        "tech_confidence": 0,
        "avg_cvss": 0,
        "critical_cve_count": 0,
        "exploit_availability": 0,
        "security_header_exposure": 0,
        "evidence_reliability": 0,
        "attribution_confidence": 0,
    }


def test_ctci_empty_input_uses_original_missing_value_defaults():
    score, _ = xcti_engine.compute_ctci({})
    # (.5*.18 + .5*.10 + .5*.08) * (.5 + .5*.5) = .135
    assert score == 13.5


def test_ctci_all_zero_input_scores_zero():
    score, _ = xcti_engine.compute_ctci(_ctci_all_zero())
    assert score == 0.0


def test_ctci_mid_range_matches_independent_calculation():
    evidence = {
        "tech_confidence": 80,
        "avg_cvss": 8,
        "critical_cve_count": 2,
        "exploit_availability": 50,
        "security_header_exposure": 50,
        "evidence_reliability": 80,
        "attribution_confidence": 70,
    }
    # Raw = .144 + .160 + .18*(1-exp(-.4)) + .080 + .050 + .080 + .056
    # Adjusted = Raw * .9 = .566408..., rounded to two decimals.
    score, _ = xcti_engine.compute_ctci(evidence)
    assert score == 56.64


def test_ctci_maximum_bounded_inputs_remain_finite_and_capped_by_formula():
    evidence = {
        "tech_confidence": 100,
        "avg_cvss": 10,
        "critical_cve_count": 100,
        "exploit_availability": 100,
        "security_header_exposure": 100,
        "evidence_reliability": 100,
        "attribution_confidence": 100,
    }
    # At count 100, 1-exp(-100/5) is effectively 1; the total rounds to 100.00.
    score, breakdown = xcti_engine.compute_ctci(evidence)
    assert score == 100.0
    assert math.isfinite(breakdown["score"])


def test_ctci_missing_fields_are_distinct_from_explicit_zero():
    score, _ = xcti_engine.compute_ctci({"tech_confidence": 0})
    # (.5*.10) * (.5 + .5*.5) = .0375.
    assert score == 3.75


def test_ctci_preserves_zero_technology_confidence():
    score, breakdown = xcti_engine.compute_ctci({
        **_ctci_all_zero(),
        "tech_confidence": 0,
    })
    assert score == 0.0
    assert breakdown["raw_components"]["tech_confidence"] == 0.0


@pytest.mark.parametrize(
    "field",
    [
        "tech_confidence",
        "avg_cvss",
        "critical_cve_count",
        "exploit_availability",
        "security_header_exposure",
        "evidence_reliability",
        "attribution_confidence",
    ],
)
@pytest.mark.parametrize("invalid", [float("nan"), float("inf"), float("-inf")])
def test_ctci_rejects_non_finite_values_in_each_input(field, invalid):
    evidence = _ctci_all_zero()
    evidence[field] = invalid
    with pytest.raises(ValueError):
        xcti_engine.compute_ctci(evidence)


@pytest.mark.parametrize(
    ("field", "invalid"),
    [
        ("tech_confidence", -0.01),
        ("tech_confidence", 100.01),
        ("avg_cvss", -0.01),
        ("avg_cvss", 10.01),
        ("critical_cve_count", -1),
        ("critical_cve_count", 1.5),
        ("exploit_availability", -0.01),
        ("exploit_availability", 100.01),
        ("security_header_exposure", -0.01),
        ("security_header_exposure", 100.01),
        ("evidence_reliability", -0.01),
        ("evidence_reliability", 100.01),
        ("attribution_confidence", -0.01),
        ("attribution_confidence", 100.01),
    ],
)
def test_ctci_rejects_negative_fractional_and_out_of_range_values(field, invalid):
    evidence = _ctci_all_zero()
    evidence[field] = invalid
    with pytest.raises(ValueError):
        xcti_engine.compute_ctci(evidence)


@pytest.mark.parametrize(
    "field",
    [
        "tech_confidence",
        "avg_cvss",
        "critical_cve_count",
        "exploit_availability",
        "security_header_exposure",
        "evidence_reliability",
        "attribution_confidence",
    ],
)
@pytest.mark.parametrize("invalid", ["80", None, True, object()])
def test_ctci_rejects_invalid_numeric_types_in_every_input(field, invalid):
    evidence = _ctci_all_zero()
    evidence[field] = invalid
    with pytest.raises(TypeError):
        xcti_engine.compute_ctci(evidence)


def test_unknown_sentinel_does_not_count_as_detection_without_evidence():
    report = cve_engine.generate_confidence_report(
        evidence={},
        signature_matches={
            "Apache": {
                "technology": "Apache",
                "matched_count": 0,
                "total_indicators": 3,
                "matched_indicators": [],
                "missing_indicators": [],
            }
        },
        fingerprint={"technology": "Unknown"},
    )
    assert report["status"] == "unknown"
    assert report["detected_technology"] == "Technology Unknown"


def test_evidence_backed_technology_detection_remains_available():
    evidence = {
        "server_header": "nginx/1.25.4",
        "response_headers": "Server: nginx/1.25.4",
        "raw_socket_banner": "Server: nginx/1.25.4",
    }
    matches = cve_engine.match_technology_signatures(evidence)
    report = cve_engine.generate_confidence_report(
        evidence=evidence,
        signature_matches=matches,
        fingerprint={"technology": "Unknown"},
    )
    assert report["status"] == "detected"
    assert report["detected_technology"] == "Nginx"


def test_profile_request_failure_does_not_infer_apache(monkeypatch):
    monkeypatch.setattr(app.socket, "gethostbyname", lambda _host: "192.0.2.1")
    session = mock.Mock()
    session.request.side_effect = app.requests.exceptions.ConnectionError(
        "DNS lookup failed"
    )
    monkeypatch.setattr(app.requests, "Session", lambda: session)

    profile = app.profile_universal_website("https://example.invalid")

    assert profile["status"] == "Inconclusive"
    assert profile["tech_key"] == "generic"
    assert profile["detected_stack"] == "Unknown / Unavailable"
    assert "DNS lookup failed" in profile["error"]
