import pickle
from dataclasses import dataclass

import app
import pytest


def test_consecutive_scan_results_are_isolated_and_thesis_is_scan_bound():
    first = app.new_live_scan_result("https://alpha.example")
    first["collection_mode"] = "authorized_non_intrusive"
    first["fingerprint"] = {"target": first["target"], "technology": "AlphaStack"}
    first["nvd"] = {"status": "complete", "records": [{"id": "CVE-ALPHA"}]}
    first["thesis_result"] = {
        "target_url": first["target"],
        "source_metadata": {"scan_id": first["scan_id"]},
    }
    finalized_first = app.finalize_live_scan_result(first)

    second = app.new_live_scan_result("https://beta.example")
    second["collection_mode"] = "strict_passive"
    finalized_second = app.finalize_live_scan_result(second)

    assert finalized_first["scan_id"] != finalized_second["scan_id"]
    assert finalized_first["result_status"] == finalized_second["result_status"] == "finalized"
    assert finalized_first["target"] == "https://alpha.example"
    assert finalized_second["target"] == "https://beta.example"
    assert "fingerprint" in finalized_first and "fingerprint" not in finalized_second
    assert finalized_second["nvd"]["records"] == []
    assert finalized_second.get("thesis_result") is None
    assert app.thesis_result_matches_scan(finalized_first["thesis_result"], finalized_first)
    assert not app.thesis_result_matches_scan(finalized_first["thesis_result"], finalized_second)


def test_finalized_snapshot_does_not_follow_later_builder_mutations():
    builder = app.new_live_scan_result("https://snapshot.example")
    snapshot = app.finalize_live_scan_result(builder)
    builder["nvd"]["records"].append({"id": "CVE-LATE"})
    assert snapshot["nvd"]["records"] == []
    with pytest.raises(TypeError, match="immutable"):
        snapshot["nvd"]["records"].append({"id": "CVE-MUTATION"})
    with pytest.raises(TypeError, match="immutable"):
        snapshot["target"] = "https://other.example"
    restored = pickle.loads(pickle.dumps(snapshot))
    assert restored == snapshot
    with pytest.raises(TypeError, match="immutable"):
        restored["target"] = "https://other.example"


def test_finalization_closes_unfinished_stages_without_dropping_evidence():
    builder = app.new_live_scan_result("https://partial.example")
    builder["profile"] = {"detected_stack": "Fixture"}
    builder["stages"]["profile_collection"] = "completed"
    builder["stages"]["nvd"] = "failed"
    builder["errors"].append({
        "stage": "nvd",
        "error": "RuntimeError",
        "message": "controlled lookup failure",
    })

    finalized = app.finalize_live_scan_result(builder)

    assert finalized["result_status"] == "finalized"
    assert finalized["scan_status"] == "partial"
    assert finalized["stages"]["profile_collection"] == "completed"
    assert finalized["stages"]["nvd"] == "failed"
    assert finalized["stages"]["thesis_pipeline"] == "unavailable"
    assert finalized["profile"]["detected_stack"] == "Fixture"
    assert finalized["errors"][0]["message"] == "controlled lookup failure"
    assert pickle.loads(pickle.dumps(finalized)) == finalized


def test_thesis_failure_payload_is_not_derived_as_completed():
    assert app._derive_thesis_pipeline_status({
        "target_url": "https://failure.example",
        "source_metadata": {"scan_id": "scan-1"},
        "payload": {
            "status": "failed",
            "errors": [{
                "stage": "thesis_runtime_bridge",
                "error": "RuntimeError",
                "message": "controlled failure",
            }],
        },
    }) == "failed"


def test_dataclass_thesis_payload_is_frozen_and_attribute_readable():
    @dataclass
    class Payload:
        stage_status: dict
        normalized_evidence: list

    builder = app.new_live_scan_result("https://payload.example")
    builder["thesis_result"] = {
        "target_url": builder["target"],
        "source_metadata": {"scan_id": builder["scan_id"]},
        "payload": Payload({"assessment": "complete"}, [{"source": "fixture"}]),
    }
    finalized = app.finalize_live_scan_result(builder)
    payload = finalized["thesis_result"]["payload"]

    assert payload.stage_status["assessment"] == "complete"
    with pytest.raises(TypeError, match="immutable"):
        payload.normalized_evidence.append({"source": "late"})
    restored = pickle.loads(pickle.dumps(finalized))
    assert restored["thesis_result"]["payload"].stage_status == {"assessment": "complete"}
    with pytest.raises(TypeError, match="immutable"):
        restored["thesis_result"]["payload"].stage_status["assessment"] = "changed"
