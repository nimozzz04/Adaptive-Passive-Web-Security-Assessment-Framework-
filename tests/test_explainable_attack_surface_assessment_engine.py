import explainable_attack_surface_assessment_engine as easae


def make_object(category, subcategory, resource, evidence=None, conflicts=None, verification=None, agreement="HIGH", score=90):
    return {
        "surface_category": category,
        "surface_subcategory": subcategory,
        "resource_url": resource,
        "normalized_resource": resource,
        "supporting_evidence": evidence or ["status:200", "title:Admin"],
        "conflicting_evidence": conflicts or [],
        "verification_summary": verification or {"status": "Verified", "score": score},
        "agreement_level": agreement,
        "verification_score": score,
        "observations": [
            {"source_module": "adaptive_discovery_engine", "collection_method": "discovery", "verification_status": "Verified", "verification_score": score},
            {"source_module": "exposure_verification_engine", "collection_method": "verification", "verification_status": "Verified", "verification_score": score},
        ],
        "relationships": ["/login", "/dashboard"],
    }


def test_administrative_surface_assessment():
    result = easae.build_explainable_attack_surface_assessment([make_object("administrative_surfaces", "/admin", "https://example.com/admin")])
    assessment = result["assessments"][0]
    assert assessment["surface_category"] == "Administrative Surface"
    assert assessment["assessment_title"] == "Administrative Interface Exposure"
    assert assessment["impact"] == "Administrative Exposure"
    assert assessment["recommended_priority"] in {"High", "Medium", "Low"}


def test_authentication_surface_assessment():
    result = easae.build_explainable_attack_surface_assessment([make_object("authentication_surface", "/login", "https://example.com/login")])
    assessment = result["assessments"][0]
    assert assessment["surface_category"] == "Authentication Surface"
    assert assessment["recommendation"].startswith("Enable MFA")


def test_api_surface_assessment():
    result = easae.build_explainable_attack_surface_assessment([make_object("developer_interfaces", "/swagger", "https://example.com/swagger")])
    assessment = result["assessments"][0]
    assert assessment["surface_category"] == "Developer Surface"
    assert assessment["impact"] == "Developer Information Exposure"


def test_developer_surface_assessment():
    result = easae.build_explainable_attack_surface_assessment([make_object("developer_surface", "/docs", "https://example.com/docs")])
    assessment = result["assessments"][0]
    assert assessment["surface_category"] == "Developer Surface"


def test_configuration_surface_assessment():
    result = easae.build_explainable_attack_surface_assessment([make_object("configuration_exposure", "/robots.txt", "https://example.com/robots.txt")])
    assessment = result["assessments"][0]
    assert assessment["surface_category"] == "Configuration Surface"
    assert assessment["impact"] == "Informational Content"
    assert assessment["resource_classification"] == "public_informational_resource"
    assert "does not establish a vulnerability" in assessment["recommendation"]
    assert assessment["assessment_status"] != "Confirmed"


def test_verification_strength_and_assessment_confidence_are_separately_labelled():
    assessment = easae.build_explainable_attack_surface_assessment([
        make_object("administrative_surfaces", "/admin", "https://alpha.example/admin", score=70)
    ])["assessments"][0]
    assert assessment["verification_strength"] == 70
    assert assessment["assessment_confidence"] != assessment["verification_strength"]
    assert "verification strength is 70/100" in assessment["assessment_summary"]
    assert "assessment confidence" in assessment["assessment_summary"]
    assert "Assessment confidence (heuristic)" in assessment["human_readable_report"]
    machine = assessment["machine_readable_report"]
    assert machine["verification_strength"] == 70
    assert machine["assessment_confidence"] == assessment["assessment_confidence"]


def test_single_observation_is_not_described_as_multiple_independent_sources():
    obj = make_object("administrative_surfaces", "/admin", "https://beta.example/admin")
    obj["observations"] = [obj["observations"][0]]
    obj["independent_source_family_count"] = 1
    assessment = easae.build_explainable_attack_surface_assessment([obj])["assessments"][0]
    assert "1 unique observation(s) from 1 independent source family" in assessment["reasoning"]
    assert "Multiple independent observations" not in assessment["reasoning"]


def test_missing_verification_strength_does_not_become_zero_confidence_or_priority():
    obj = make_object("administrative_surfaces", "/admin", "https://gamma.example/admin")
    obj.pop("verification_score")
    assessment = easae.build_explainable_attack_surface_assessment([obj])["assessments"][0]
    assert assessment["verification_strength"] is None
    assert assessment["assessment_confidence"] is None
    assert assessment["recommended_priority"] == "Unknown"
    assert "Verification strength: Unavailable" in assessment["human_readable_report"]


def test_framework_surface_assessment():
    result = easae.build_explainable_attack_surface_assessment([make_object("framework_evidence", "/", "https://example.com/")])
    assessment = result["assessments"][0]
    assert assessment["surface_category"] == "Framework Surface"
    assert assessment["impact"] == "Framework Disclosure"


def test_identity_surface_assessment():
    result = easae.build_explainable_attack_surface_assessment([make_object("identity_exposure", "/", "https://example.com/")])
    assessment = result["assessments"][0]
    assert assessment["surface_category"] == "Identity Surface"
    assert assessment["impact"] == "Identity Disclosure"


def test_unknown_surface_assessment():
    result = easae.build_explainable_attack_surface_assessment([make_object("unknown", "unknown", "https://example.com/unknown")])
    assessment = result["assessments"][0]
    assert assessment["surface_category"] == "Unknown Surface"
    assert assessment["impact"] == "Unknown Impact"


def test_reason_generation_and_confidence_explanation():
    result = easae.build_explainable_attack_surface_assessment([make_object("administrative_surfaces", "/admin", "https://example.com/admin")])
    assessment = result["assessments"][0]
    assert "unique observation(s)" in assessment["reasoning"]
    assert "independent source famil" in assessment["reasoning"]
    assert "confidence" in assessment["confidence_summary"].lower()


def test_recommendation_generation_and_trace():
    result = easae.build_explainable_attack_surface_assessment([make_object("administrative_surfaces", "/admin", "https://example.com/admin")])
    assessment = result["assessments"][0]
    assert assessment["recommendation"]
    assert assessment["evidence_trace"]
    assert assessment["relationship_summary"]


def test_protected_and_unverified_endpoints_are_not_confirmed_exposures():
    protected = make_object(
        "administrative_surfaces",
        "/admin",
        "https://example.com/admin",
        verification={"status": "Authentication Required", "score": 0},
        score=0,
    )
    unverified = make_object(
        "administrative_surfaces",
        "/dashboard",
        "https://example.com/dashboard",
        verification={"status": "Not Verified", "score": 0},
        score=0,
    )

    assessments = easae.build_explainable_attack_surface_assessment([protected, unverified])["assessments"]

    assert assessments[0]["assessment_status"] == "Access Controlled"
    assert assessments[1]["assessment_status"] == "Unverified"


def test_malformed_objects_and_missing_fields():
    result = easae.build_explainable_attack_surface_assessment([{"surface_category": None}, {"bad": "value"}])
    assert len(result["assessments"]) == 0


def test_large_input():
    objects = [make_object("administrative_surfaces", f"/{i}", f"https://example.com/{i}") for i in range(20)]
    result = easae.build_explainable_attack_surface_assessment(objects)
    assert len(result["assessments"]) == 20
