import pytest

import attack_surface_evidence_correlator as correlator


def make_discovery_result(url, category="administrative_surfaces", subcategory="/admin"):
    return {
        "url": url,
        "category": category,
        "subcategory": subcategory,
        "status_code": 200,
        "reachable": True,
        "redirect": None,
        "content_type": "text/html",
        "content_length": 10,
        "title": "Admin Panel",
        "evidence": [],
        "timestamp": "2026-07-27T00:00:00+00:00",
    }


def make_verification_result(url, category="administrative_surfaces", subcategory="/admin"):
    evidence_by_category = {
        "administrative_surfaces": [
            "login form detected",
            "admin keywords present",
            "credential fields detected",
            "authentication keywords present",
        ],
        "security_resources": ["robots.txt directives present"],
        "developer_interfaces": ["OpenAPI/Swagger markers detected"],
        "framework_evidence": [
            "generator marker detected",
            "framework header detected",
            "framework path marker detected",
        ],
        "identity_exposure": ["email pattern detected", "GitHub profile detected"],
    }
    return {
        "url": url,
        "category": category,
        "subcategory": subcategory,
        "status_code": 200,
        "title": "Admin Panel",
        "redirect": None,
        "content_type": "text/html",
        "verification_status": "Verified",
        "verification_score": 85,
        "verification_reason": "Strong evidence",
        "verification_evidence": evidence_by_category.get(category, []),
        "verification_timestamp": "2026-07-27T00:01:00+00:00",
    }


def test_object_merging_and_duplicate_removal():
    discovery_results = {
        "administrative_surfaces": [make_discovery_result("https://example.com/admin"), make_discovery_result("https://example.com/admin")],
    }
    verification_results = {
        "verified_admin_surfaces": [make_verification_result("https://example.com/admin")],
    }

    result = correlator.correlate_attack_surface(discovery_results, verification_results)
    assert len(result["attack_surface_objects"]) == 1
    obj = result["attack_surface_objects"][0]
    assert obj["evidence_count"] == 1
    assert obj["raw_observation_count"] == 3
    assert obj["unique_observation_count"] == 1
    assert obj["independent_source_family_count"] == 1
    assert obj["processing_stage_count"] == 2
    assert obj["duplicate_count"] == 2
    assert obj["agreement_level"] == "LOW"
    assert set(obj["observations"][0]["stage_history"]) == {
        "adaptive_discovery_engine", "exposure_verification_engine"
    }
    assert result["correlation_summary"]["merged_objects"] == 1


def test_agreement_calculation_and_conflict_recording():
    discovery_results = {
        "administrative_surfaces": [make_discovery_result("https://example.com/login")],
    }
    verification_results = {
        "verified_admin_surfaces": [
            {**make_verification_result("https://example.com/login"), "status_code": 201, "verification_status": "Likely"},
            {**make_verification_result("https://example.com/login"), "status_code": 200, "verification_status": "Verified"},
        ],
    }

    result = correlator.correlate_attack_surface(discovery_results, verification_results)
    obj = result["attack_surface_objects"][0]
    assert obj["agreement_level"] == "LOW"
    assert obj["conflict_count"] >= 1
    assert obj["conflicting_evidence"]


def test_relationship_creation_and_evidence_preservation():
    discovery_results = {
        "developer_interfaces": [make_discovery_result("https://example.com/swagger", category="developer_interfaces", subcategory="/swagger")],
    }
    verification_results = {
        "verified_developer_interfaces": [make_verification_result("https://example.com/swagger", category="developer_interfaces", subcategory="/swagger")],
    }

    result = correlator.correlate_attack_surface(discovery_results, verification_results)
    obj = result["attack_surface_objects"][0]
    assert obj["relationships"]
    assert any("swagger" in rel for rel in obj["relationships"])
    assert obj["observations"][0]["original_url"] == "https://example.com/swagger"


def test_normalization_and_empty_input():
    result = correlator.correlate_attack_surface({}, {})
    assert result["attack_surface_objects"] == []
    assert result["correlation_summary"]["total_objects"] == 0

    discovery_results = {"administrative_surfaces": [{"url": "https://example.com/admin/", "subcategory": "/admin", "title": "  Admin  ", "status_code": 200, "content_type": "text/html; charset=utf-8"}]}
    verification_results = {"verified_admin_surfaces": [{"url": "https://example.com/admin", "subcategory": "/admin", "verification_status": "Verified", "verification_score": 90, "verification_timestamp": "2026-07-27T00:02:00+00:00"}]}
    result = correlator.correlate_attack_surface(discovery_results, verification_results)
    obj = result["attack_surface_objects"][0]
    assert obj["normalized_resource"].endswith("/admin")
    assert obj["supporting_evidence"]


def test_large_input():
    discovery_results = {"security_resources": [make_discovery_result(f"https://example.com/{i}", category="security_resources", subcategory="robots.txt") for i in range(20)]}
    verification_results = {"verified_security_resources": [make_verification_result(f"https://example.com/{i}", category="security_resources", subcategory="robots.txt") for i in range(20)]}
    result = correlator.correlate_attack_surface(discovery_results, verification_results)
    assert len(result["attack_surface_objects"]) == 20


@pytest.mark.parametrize("host,path", [("alpha.example", "/admin"), ("beta.example", "/control/login")])
def test_stage_duplicates_do_not_become_independent_sources(host, path):
    url = f"https://{host}:443{path}?tracking=one#section"
    discovery = make_discovery_result(url)
    verification = make_verification_result(f"https://{host.lower()}{path}?tracking=two")
    result = correlator.correlate_attack_surface(
        {"administrative_surfaces": [discovery]},
        {"verified_admin_surfaces": [verification]},
    )
    obj = result["attack_surface_objects"][0]
    assert obj["independent_source_family_count"] == 1
    assert obj["agreement_level"] == "LOW"
    assert obj["requested_url"] == url


def test_explicit_independent_source_families_can_raise_agreement():
    discovery = make_discovery_result("https://alpha.example/admin")
    verification = make_verification_result("https://alpha.example/admin")
    discovery.update({"source_family": "public_index", "status_code": 202})
    verification.update({"source_family": "third_party_metadata", "status_code": 203})
    obj = correlator.correlate_attack_surface(
        {"administrative_surfaces": [discovery]},
        {"verified_admin_surfaces": [verification]},
    )["attack_surface_objects"][0]
    assert obj["independent_source_family_count"] == 2
    assert obj["agreement_level"] == "LOW"  # Conflicting statuses remain visible.


def test_missing_verification_score_remains_unavailable_not_zero():
    item = make_verification_result("https://gamma.example/admin")
    item.pop("verification_score")
    obj = correlator.correlate_attack_surface(
        {}, {"verified_admin_surfaces": [item]}
    )["attack_surface_objects"][0]
    assert obj["verification_score"] is None
    assert obj["verification_summary"]["score"] is None


def test_malformed_correlation_inputs_raise_instead_of_looking_like_empty_success():
    with pytest.raises(TypeError, match="discovery_results"):
        correlator.correlate_attack_surface([], {})
    with pytest.raises(TypeError, match="contains a non-mapping"):
        correlator.correlate_attack_surface({"administrative_surfaces": [None]}, {})


def test_public_robots_resource_stays_informational_through_correlation():
    verification = make_verification_result(
        "https://gamma.example/robots.txt", category="security_resources", subcategory="robots.txt"
    )
    result = correlator.correlate_attack_surface(
        {"security_resources": [make_discovery_result("https://gamma.example/robots.txt", category="security_resources", subcategory="robots.txt")]},
        {"verified_security_resources": [verification]},
    )
    obj = result["attack_surface_objects"][0]
    assert obj["resource_classification"] == "public_informational_resource"


def test_not_found_and_gone_resources_are_excluded_from_correlation():
    discovery_results = {
        "security_resources": [
            {**make_discovery_result("https://example.com/robots.txt", category="security_resources"), "status_code": 404},
            {**make_discovery_result("https://example.com/security.txt", category="security_resources"), "status_code": 410},
        ]
    }
    verification_results = {
        "verified_security_resources": [
            {**make_verification_result("https://example.com/robots.txt", category="security_resources"), "status_code": 404},
            {**make_verification_result("https://example.com/security.txt", category="security_resources"), "status_code": 410},
        ]
    }

    result = correlator.correlate_attack_surface(discovery_results, verification_results)

    assert result["attack_surface_objects"] == []
    assert result["correlation_summary"]["total_objects"] == 0


def test_http_response_context_and_confidence_survive_correlation():
    discovery = make_discovery_result("https://example.com/admin")
    discovery.update(
        {
            "original_url": "https://example.com/admin",
            "final_url": "https://example.com/login",
            "resource_exists": True,
            "resource_existence": "exists",
            "confidence": 0.82,
            "redirect_chain": ["https://example.com/login"],
            "raw_evidence": {"body_excerpt": "<form>"},
        }
    )
    verification = make_verification_result("https://example.com/admin")
    verification.update(
        {
            "original_url": "https://example.com/admin",
            "final_url": "https://example.com/login",
            "resource_exists": True,
            "resource_existence": "exists",
            "confidence": 0.82,
            "redirect_chain": ["https://example.com/login"],
            "raw_evidence": {"body_excerpt": "<form>"},
        }
    )

    result = correlator.correlate_attack_surface(
        {"administrative_surfaces": [discovery]},
        {"verified_admin_surfaces": [verification]},
    )
    item = result["attack_surface_objects"][0]

    assert item["resource_existence"] == "exists"
    assert item["confidence"] == 0.82
    assert item["observations"][0]["final_url"] == "https://example.com/login"
    assert item["observations"][0]["raw_evidence"] == {"body_excerpt": "<form>"}
    assert item["observations"][0]["redirect_chain"] == ["https://example.com/login"]


def test_unverified_successful_response_is_not_an_attack_surface_object():
    discovery = make_discovery_result("https://example.com/admin")
    discovery.update(
        {
            "resource_exists": None,
            "resource_existence": "unverified",
            "response_class": "successful",
        }
    )
    verification = make_verification_result("https://example.com/admin")
    verification.update(
        {
            "resource_exists": None,
            "resource_existence": "unverified",
            "verification_status": "Not Verified",
            "verification_score": 0,
            "verification_evidence": ["No meaningful administrative or authentication controls were observed"],
        }
    )

    result = correlator.correlate_attack_surface(
        {"administrative_surfaces": [discovery]},
        {"verified_admin_surfaces": [verification]},
    )

    assert result["attack_surface_objects"] == []


def test_authentication_and_restriction_responses_are_never_confirmed_exposures():
    cases = [(401, "authentication_protected"), (403, "restricted")]

    for status_code, resource_existence in cases:
        verification = make_verification_result("https://example.com/admin")
        verification.update(
            {
                "status_code": status_code,
                "resource_exists": None,
                "resource_existence": resource_existence,
                "verification_status": "Verified",
                "verification_score": 95,
            }
        )
        result = correlator.correlate_attack_surface(
            {
                "administrative_surfaces": [
                    {
                        **make_discovery_result("https://example.com/admin"),
                        "resource_exists": None,
                        "resource_existence": resource_existence,
                    }
                ]
            },
            {"verified_admin_surfaces": [verification]},
        )

        assert result["attack_surface_objects"] == []


def test_protected_responses_are_retained_as_access_controlled():
    cases = [
        (401, "Authentication Required", "authentication_protected"),
        (403, "Restricted", "restricted"),
    ]

    for status_code, verification_status, resource_existence in cases:
        verification = make_verification_result("https://example.com/admin")
        verification.update(
            {
                "status_code": status_code,
                "resource_exists": None,
                "resource_existence": resource_existence,
                "verification_status": verification_status,
                "verification_score": 0,
            }
        )
        result = correlator.correlate_attack_surface(
            {
                "administrative_surfaces": [
                    {
                        **make_discovery_result("https://example.com/admin"),
                        "resource_exists": None,
                        "resource_existence": resource_existence,
                    }
                ]
            },
            {"verified_admin_surfaces": [verification]},
        )

        assert result["attack_surface_objects"][0]["verification_summary"]["status"] == verification_status
        assert result["attack_surface_objects"][0]["verification_score"] == 0


@pytest.mark.parametrize(
    "verification_evidence",
    [None, [], ["page title: Admin Panel"], "login form detected", [None, {}]],
    ids=["missing", "empty", "irrelevant", "malformed-string", "malformed-items"],
)
def test_positive_status_without_category_evidence_is_unverified(verification_evidence):
    verification = {
        "url": "https://example.com/admin",
        "verification_status": "Verified",
        "verification_evidence": verification_evidence,
    }

    result = correlator.correlate_attack_surface(
        {}, {"verified_admin_surfaces": [verification]}
    )
    assessments = build_assessments(result["attack_surface_objects"])

    assert len(result["attack_surface_objects"]) == 1
    assert result["attack_surface_objects"][0]["verification_summary"]["status"] == "Not Verified"
    assert result["attack_surface_objects"][0]["verification_score"] == 0
    assert assessments[0]["assessment_status"] == "Unverified"


@pytest.mark.parametrize(
    "category",
    [
        "administrative_surfaces",
        "security_resources",
        "developer_interfaces",
        "framework_evidence",
        "identity_exposure",
    ],
)
def test_category_relevant_verification_evidence_remains_verified(category):
    verification = make_verification_result(
        "https://example.com/resource", category=category
    )
    verification_category = {
        "administrative_surfaces": "verified_admin_surfaces",
        "security_resources": "verified_security_resources",
        "developer_interfaces": "verified_developer_interfaces",
        "framework_evidence": "verified_framework_evidence",
        "identity_exposure": "verified_identity_exposure",
    }[category]
    result = correlator.correlate_attack_surface(
        {}, {verification_category: [verification]}
    )
    assessments = build_assessments(result["attack_surface_objects"])

    assert result["attack_surface_objects"][0]["verification_summary"]["status"] == "Verified"
    assert assessments[0]["assessment_status"] == "Confirmed"


def test_followed_redirect_is_attributed_to_final_url_and_keeps_metadata():
    requested_url = "https://example.com/admin"
    final_url = "https://example.com/login"
    verification = make_verification_result(requested_url)
    verification.update(
        {
            "original_url": requested_url,
            "final_url": final_url,
            "resource_exists": None,
            "resource_existence": "redirected",
            "redirect": final_url,
            "redirect_chain": [final_url],
            "status_code": 200,
            "raw_evidence": {"body_excerpt": "<form><input type='password'></form>"},
        }
    )

    result = correlator.correlate_attack_surface(
        {}, {"verified_admin_surfaces": [verification]}
    )
    obj = result["attack_surface_objects"][0]
    assessment = build_assessments([obj])[0]

    assert obj["resource_url"] == final_url
    assert obj["normalized_resource"] == final_url
    assert obj["observations"][0]["requested_url"] == requested_url
    assert obj["observations"][0]["final_url"] == final_url
    assert obj["observations"][0]["redirect_chain"] == [final_url]
    assert obj["redirect_chain"] == [final_url]
    assert obj["redirect"] == final_url
    assert assessment["resource"] == final_url
    assert assessment["requested_url"] == requested_url
    assert assessment["final_url"] == final_url
    assert assessment["redirect_chain"] == [final_url]
    assert assessment["machine_readable_report"]["requested_url"] == requested_url
    assert assessment["machine_readable_report"]["final_url"] == final_url


def test_redirected_destination_without_relevant_evidence_does_not_confirm_original():
    requested_url = "https://example.com/admin"
    final_url = "https://example.com/login"
    verification = {
        "url": requested_url,
        "original_url": requested_url,
        "final_url": final_url,
        "redirect_chain": [final_url],
        "resource_existence": "redirected",
        "status_code": 200,
        "verification_status": "Verified",
        "verification_evidence": ["page title: Generic Page"],
    }

    result = correlator.correlate_attack_surface(
        {}, {"verified_admin_surfaces": [verification]}
    )
    assessments = build_assessments(result["attack_surface_objects"])

    assert len(result["attack_surface_objects"]) == 1
    assert result["attack_surface_objects"][0]["resource_url"] == final_url
    assert result["attack_surface_objects"][0]["verification_summary"]["status"] == "Not Verified"
    assert assessments[0]["assessment_status"] == "Unverified"


def test_redirect_without_distinct_final_url_does_not_confirm_requested_url():
    requested_url = "https://example.com/admin"
    verification = make_verification_result(requested_url)
    verification.update(
        {
            "original_url": requested_url,
            "final_url": requested_url,
            "resource_existence": "redirected",
            "redirect": "https://example.com/login",
            "redirect_chain": ["https://example.com/login"],
        }
    )
    result = correlator.correlate_attack_surface(
        {}, {"verified_admin_surfaces": [verification]}
    )
    assessment = build_assessments(result["attack_surface_objects"])[0]

    assert result["attack_surface_objects"][0]["resource_url"] == requested_url
    assert result["attack_surface_objects"][0]["verification_summary"]["status"] == "Not Verified"
    assert assessment["assessment_status"] == "Unverified"


def test_http_response_classes_remain_gated_during_correlation():
    cases = [
        (404, "Not Found"),
        (410, "Gone"),
        (401, "Authentication Required"),
        (403, "Restricted"),
        (429, "Inconclusive"),
        (500, "Inconclusive"),
    ]
    for status_code, verification_status in cases:
        verification = make_verification_result("https://example.com/admin")
        verification.update(
            {
                "status_code": status_code,
                "verification_status": verification_status,
                "resource_exists": False if status_code in {404, 410} else None,
                "resource_existence": {
                    404: "not_found",
                    410: "gone",
                    401: "authentication_protected",
                    403: "restricted",
                    429: "inconclusive",
                    500: "inconclusive",
                }[status_code],
            }
        )
        result = correlator.correlate_attack_surface(
            {}, {"verified_admin_surfaces": [verification]}
        )

        if status_code in {404, 410, 429, 500}:
            assert result["attack_surface_objects"] == []
        else:
            assert len(result["attack_surface_objects"]) == 1
            assert (
                result["attack_surface_objects"][0]["verification_summary"]["status"]
                == verification_status
            )


def build_assessments(objects):
    from explainable_attack_surface_assessment_engine import (
        build_explainable_attack_surface_assessment,
    )

    return build_explainable_attack_surface_assessment(objects)["assessments"]
