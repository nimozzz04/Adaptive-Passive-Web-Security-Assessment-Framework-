from types import SimpleNamespace

from thesis_ui_helpers import build_thesis_evidence_summary, build_thesis_pipeline_status, build_thesis_trace_items


def test_build_thesis_pipeline_status_uses_stage_status_map():
    result = SimpleNamespace(
        stage_status={
            "normalization": "COMPLETED",
            "correlation": "COMPLETED",
            "repository": "COMPLETED",
            "validation": "COMPLETED",
            "discovery": "PARTIAL",
            "verification": "FAILED",
            "attack_surface_correlation": "COMPLETED",
            "assessment": "COMPLETED",
        }
    )

    status_rows = build_thesis_pipeline_status(result)

    assert any(row["stage"] == "ENL" and row["status"] == "COMPLETED" for row in status_rows)
    assert any(row["stage"] == "Adaptive Discovery" and row["status"] == "PARTIAL" for row in status_rows)
    assert any(row["stage"] == "Exposure Verification" and row["status"] == "FAILED" for row in status_rows)


def test_build_thesis_evidence_summary_counts_available_inputs():
    result = SimpleNamespace(
        normalized_evidence=[{"source": "a"}, {"source": "b"}],
        correlated_evidence=[{"category": "x"}],
        repository_result=[{"object_id": "1"}, {"object_id": "2"}],
        validation_result=[{"validation_status": "Verified"}],
        discovery_result={"security_resources": [{"url": "https://example.com/robots.txt"}]},
        verification_result={"verified_security_resources": [{"verification_status": "Verified"}]},
        attack_surface_correlation={"attack_surface_objects": [{"object_id": "obj"}]},
        explainable_assessment={"assessments": [{"assessment_id": "1"}]},
    )

    summary = build_thesis_evidence_summary(result)

    assert summary["total_normalized"] == 2
    assert summary["total_correlated"] == 1
    assert summary["total_repository_records"] == 2
    assert summary["total_validation_reports"] == 1
    assert summary["discovery_items"] == 1
    assert summary["verification_items"] == 1
    assert summary["asec_objects"] == 1
    assert summary["easae_assessments"] == 1


def test_build_thesis_trace_items_uses_available_stages():
    result = SimpleNamespace(
        normalized_evidence=[{"source": "s"}],
        correlated_evidence=[{"category": "x"}],
        repository_result=[{"object_id": "1"}],
        validation_result=[{"validation_status": "Verified"}],
        discovery_result={"security_resources": [{"url": "https://example.com"}]},
        verification_result={"verified_security_resources": [{"verification_status": "Verified"}]},
        attack_surface_correlation={"attack_surface_objects": [{"object_id": "obj"}]},
        explainable_assessment={"assessments": [{"assessment_id": "a"}]},
    )

    trace_items = build_thesis_trace_items(result)

    assert any(item["label"] == "Normalized Evidence" for item in trace_items)
    assert any(item["label"] == "ASEC Correlation" for item in trace_items)
    assert any(item["label"] == "EASAE Assessment" for item in trace_items)
