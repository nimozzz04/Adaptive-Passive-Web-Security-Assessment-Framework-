import attack_surface_evidence_correlator as correlator
import cve_engine
import explainable_attack_surface_assessment_engine as easae
import exposure_verification_engine as exposure


def test_cwe_confidence_and_risk_arithmetic_are_exact():
    rule = {"confidence_base": 50}
    confidence = cve_engine.calculate_rule_confidence(rule, [1, 2], [1, 2])

    assert confidence == 76
    assert cve_engine.calculate_risk("CRITICAL", confidence) == 87


def test_cwe_confidence_caps_at_100():
    assert cve_engine.calculate_rule_confidence(
        {"confidence_base": 70}, [1] * 10, [1] * 10
    ) == 100


def test_exposure_verification_score_and_conflict_penalty_are_exact():
    assert exposure._score_from_evidence(4) == 80
    assert exposure._score_from_evidence(4, conflict=True) == 65
    assert exposure._score_from_evidence(20) == 100


def test_correlator_averages_only_available_verification_scores():
    assert correlator._calculate_verification_score([
        {"verification_score": 70},
        {"verification_score": 0},
        {"verification_score": None},
    ]) == 35
    assert correlator._calculate_verification_score([]) is None


def test_assessment_priority_and_confidence_boundaries_are_exact():
    item = {
        "surface_category": "administrative_surfaces",
        "resource_url": "https://example.invalid/admin",
        "supporting_evidence": ["verified admin marker"],
        "conflicting_evidence": [],
        "agreement_level": "HIGH",
        "verification_score": 75,
        "verification_summary": {"status": "Verified"},
    }
    assessment = easae.build_explainable_attack_surface_assessment([item])["assessments"][0]

    assert assessment["recommended_priority"] == "Medium"
    assert assessment["assessment_confidence"] == 80
