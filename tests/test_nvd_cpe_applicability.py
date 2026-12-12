import app
import cve_engine
import pytest


def _cpe(version="2.5", product="product", vendor="vendor", part="a"):
    return f"cpe:2.3:{part}:{vendor}:{product}:{version}:*:*:*:*:*:*:*"


def _match(version="*", product="product", vendor="vendor", part="a", vulnerable=True, **bounds):
    return {
        "criteria": _cpe(version=version, product=product, vendor=vendor, part=part),
        "vulnerable": vulnerable,
        **bounds,
    }


def _configuration(*nodes, operator="OR", negate=False):
    return [{"operator": operator, "negate": negate, "nodes": list(nodes)}]


def _node(*matches, operator="OR", negate=False, nodes=None):
    return {
        "operator": operator,
        "negate": negate,
        "cpeMatch": list(matches),
        "nodes": list(nodes or []),
    }


def _confirmed_attribution(cpe=None):
    actual_cpe = cpe or _cpe()
    return {
        "candidate_product": "product",
        "candidate_version": "2.5",
        "product_confirmed": True,
        "version_confirmed": True,
        "product_evidence": [
            {"source": "inventory", "value": "product"},
            {"source": "package metadata", "value": "product"},
        ],
        "version_evidence": [
            {"source": "inventory", "value": "2.5"},
            {"source": "package metadata", "value": "2.5"},
        ],
        "target_cpes": [{
            "cpe": actual_cpe,
            "evidence": [{"source": "inventory"}, {"source": "package metadata"}],
        }],
    }


@pytest.mark.parametrize(
    ("version", "boundary_name", "boundary", "expected"),
    [
        ("2.0", "versionStartIncluding", "2.0", "true"),
        ("1.9", "versionStartIncluding", "2.0", "false"),
        ("2.0", "versionStartExcluding", "2.0", "false"),
        ("2.1", "versionStartExcluding", "2.0", "true"),
        ("2.0", "versionEndIncluding", "2.0", "true"),
        ("2.1", "versionEndIncluding", "2.0", "false"),
        ("2.0", "versionEndExcluding", "2.0", "false"),
        ("1.9", "versionEndExcluding", "2.0", "true"),
    ],
)
def test_version_boundaries_respect_inclusive_and_exclusive_edges(
    version, boundary_name, boundary, expected
):
    target = {"cpe": _cpe(version=version)}
    result = cve_engine._evaluate_cpe_match(
        _match(**{boundary_name: boundary}), target
    )
    assert result["result"] == expected


def test_dotted_numeric_versions_compare_componentwise_and_bound_input_size():
    assert cve_engine._compare_supported_versions("1.2", "1.2.0") == 0
    assert cve_engine._compare_supported_versions("1.10", "1.9") == 1
    assert cve_engine._compare_supported_versions("1.2.3-rc1", "1.2.3") is None
    assert cve_engine._compare_supported_versions("9" * 300, "1.0") is None


def test_nested_and_and_or_nodes_preserve_configuration_logic():
    target_cpes = [
        {"cpe": _cpe(version="2.5")},
        {"cpe": _cpe(version="1.0", product="platform", part="o")},
    ]
    configuration = _configuration(
        _node(_match(version="*", versionStartIncluding="2.0", versionEndExcluding="3.0")),
        _node(_match(product="platform", part="o", vulnerable=False)),
        operator="AND",
    )

    result = cve_engine.evaluate_nvd_configurations(configuration, target_cpes)

    assert result["result"] == "true"
    assert result["positive_vulnerable_match"] is True

    missing_prerequisite = cve_engine.evaluate_nvd_configurations(
        configuration, target_cpes[:1]
    )
    assert missing_prerequisite["result"] == "false"

    nested_or = _configuration(
        _node(
            nodes=[
                _node(_match(version="*", versionEndExcluding="2.0")),
                _node(_match(version="*", versionStartIncluding="2.0")),
            ],
            operator="OR",
        )
    )
    assert cve_engine.evaluate_nvd_configurations(nested_or, target_cpes[:1])["result"] == "true"


@pytest.mark.parametrize(
    ("configuration_negate", "node_negate", "target_product", "expected"),
    [
        (False, True, "product", "false"),
        (True, False, "product", "false"),
        (False, True, "other", "true"),
    ],
)
def test_negated_nodes_do_not_claim_positive_vulnerable_match(
    configuration_negate, node_negate, target_product, expected
):
    configuration = _configuration(
        _node(_match(), negate=node_negate),
        negate=configuration_negate,
    )

    result = cve_engine.evaluate_nvd_configurations(
        configuration, [{"cpe": _cpe(product=target_product)}]
    )

    assert result["result"] == expected
    assert result["positive_vulnerable_match"] is False


def test_non_vulnerable_match_cannot_confirm_a_cve():
    record = {
        "cve_id": "CVE-2024-12345",
        "configuration_tree": _configuration(_node(_match(vulnerable=False))),
    }

    assessment = cve_engine.evaluate_cve_applicability(
        record, _confirmed_attribution()
    )

    assert assessment["configuration_result"] == "true"
    assert assessment["positive_vulnerable_match"] is False
    assert assessment["status"] == "POTENTIALLY_APPLICABLE"


def test_confirmation_requires_independent_product_version_and_cpe_provenance():
    record = {
        "cve_id": "CVE-2024-12345",
        "configuration_tree": _configuration(_node(_match())),
    }
    attribution = _confirmed_attribution()

    assessment = cve_engine.evaluate_cve_applicability(record, attribution)
    assert assessment["status"] == "CONFIRMED_APPLICABLE"

    attribution["product_evidence"][1]["source"] = "inventory"
    duplicate_source = cve_engine.evaluate_cve_applicability(record, attribution)
    assert duplicate_source["status"] == "POTENTIALLY_APPLICABLE"

    attribution = _confirmed_attribution()
    attribution["target_cpes"][0]["evidence"][1]["source"] = "inventory"
    duplicate_cpe_source = cve_engine.evaluate_cve_applicability(record, attribution)
    assert duplicate_cpe_source["status"] == "POTENTIALLY_APPLICABLE"


@pytest.mark.parametrize(
    ("attribution_change", "expected"),
    [
        ({"origin_hidden": True}, "INSUFFICIENT_EVIDENCE"),
        ({"conflict": True}, "INSUFFICIENT_EVIDENCE"),
        ({"version_evidence": []}, "POTENTIALLY_APPLICABLE"),
        ({"target_cpes": []}, "POTENTIALLY_APPLICABLE"),
    ],
)
def test_hidden_conflicting_or_missing_target_evidence_stays_unconfirmed(
    attribution_change, expected
):
    record = {
        "cve_id": "CVE-2024-12345",
        "configuration_tree": _configuration(_node(_match())),
    }
    attribution = {**_confirmed_attribution(), **attribution_change}

    assessment = cve_engine.evaluate_cve_applicability(record, attribution)

    assert assessment["status"] == expected
    assert assessment["status"] != "CONFIRMED_APPLICABLE"


def test_unsupported_version_comparison_and_missing_target_are_explicit():
    record = {
        "cve_id": "CVE-2024-12345",
        "configuration_tree": _configuration(
            _node(_match(version="*", versionStartIncluding="2.0-beta"))
        ),
    }
    unsupported = cve_engine.evaluate_nvd_configurations(
        record["configuration_tree"], [{"cpe": _cpe(version="2.5")}]
    )
    assert unsupported["result"] == "unsupported_version_comparison"
    assert cve_engine.evaluate_cve_applicability(record, {})["status"] == "UNKNOWN"
    assert cve_engine.evaluate_cve_applicability(
        record, _confirmed_attribution()
    )["status"] == "UNSUPPORTED_VERSION_COMPARISON"

    missing = cve_engine.evaluate_nvd_configurations(
        record["configuration_tree"], []
    )
    assert missing["result"] == "unknown"
    assert cve_engine.evaluate_nvd_configurations(None, [])["result"] == "configuration_unresolved"
    unresolved = cve_engine.evaluate_cve_applicability(
        {"cve_id": "CVE-2024-12345", "configuration_tree": []}, {}
    )
    assert unresolved["status"] == "NOT_EVALUATED"
    assert unresolved["configuration_result"] == "configuration_unresolved"


def test_unsupported_version_format_is_not_coerced_to_a_match():
    result = cve_engine._evaluate_cpe_match(
        _match(version="*", versionStartIncluding="2.0"),
        {"cpe": _cpe(version="2.1-rc1")},
    )
    assert result["result"] == "unsupported_version_comparison"


def test_nvd_normalization_preserves_cvss_vector_configuration_and_cpe_bounds():
    tree = _configuration(
        _node(_match(
            version="*",
            versionStartIncluding="2.0",
            versionEndExcluding="3.0",
        ))
    )
    record = cve_engine._normalize_nvd_record({
        "cve": {
            "id": "CVE-2024-12345",
            "metrics": {
                "cvssMetricV31": [{
                    "source": "nvd@nist.gov",
                    "cvssData": {
                        "version": "3.1",
                        "baseScore": 8.1,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    },
                }],
            },
            "configurations": tree,
        },
    })

    assert record["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert record["cvss_vectors"] == [{
        "version": "3.1",
        "source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }]
    assert record["configuration_tree"] == tree
    assert record["affected_cpe_matches"][0]["criteria"] == _cpe(version="*")
    assert record["affected_cpe_matches"][0]["versionStartIncluding"] == "2.0"
    assert record["affected_cpe_matches"][0]["versionEndExcluding"] == "3.0"
    assert record["applicability"] == "unknown"
    assert record["source"] == cve_engine.NVD_API_SOURCE


def test_cvss_40_vector_is_preserved_without_changing_legacy_score_selection():
    record = cve_engine._normalize_nvd_record({
        "cve": {
            "id": "CVE-2024-12346",
            "metrics": {
                "cvssMetricV40": [{
                    "source": "nvd@nist.gov",
                    "cvssData": {
                        "version": "4.0",
                        "baseScore": 8.5,
                        "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
                    },
                }],
            },
        },
    })

    assert record["score"] is None
    assert record["cvss_vector"] is None
    assert record["cvss_vectors"][0]["version"] == "4.0"
    assert record["cvss_vectors"][0]["source"] == "nvd@nist.gov"


def test_cvss_score_selection_keeps_legacy_first_metric_row_behavior():
    record = cve_engine._normalize_nvd_record({
        "cve": {
            "id": "CVE-2024-12347",
            "metrics": {
                "cvssMetricV31": [
                    {"cvssData": {"baseScore": "invalid", "vectorString": "invalid-first-row"}},
                    {"cvssData": {"baseScore": 8.5, "vectorString": "valid-second-row"}},
                ],
            },
        },
    })

    assert record["score"] is None
    assert record["cvss_vector"] is None
    assert [item["vector"] for item in record["cvss_vectors"]] == [
        "invalid-first-row",
        "valid-second-row",
    ]


def test_partial_nvd_retrieval_cannot_promote_an_applicability_result(monkeypatch):
    record = {
        "cve_id": "CVE-2024-12345",
        "score": 8.1,
        "configuration_tree": _configuration(_node(_match())),
    }
    monkeypatch.setattr(
        app.cve_engine,
        "fetch_nvd_data_structured",
        lambda *_args, **_kwargs: {
            "status": "partial",
            "complete": False,
            "records": [record],
        },
    )
    monkeypatch.setattr(app.xcti_engine, "compute_ctci", lambda _evidence: (0.0, {}))

    nvd_result, _, _, _ = app.run_live_ctci_assessment(
        "product", False, {"nvd_target_attribution": _confirmed_attribution()}
    )

    normalized = nvd_result["records"][0]
    assert nvd_result["status"] == "partial"
    assert normalized["applicability_status"] == "NVD_RETRIEVAL_INCOMPLETE"
    assert normalized["applicability"] == "unknown"
    assert normalized["applicability_assessment"]["nvd_retrieval_complete"] is False


def test_user_supplied_cpe_is_only_single_source_candidate_evidence():
    target_cpe = _cpe()
    attribution = app._nvd_target_attribution(target_cpe, True, {})
    record = {
        "cve_id": "CVE-2024-12345",
        "configuration_tree": _configuration(_node(_match())),
    }

    assessment = cve_engine.evaluate_cve_applicability(record, attribution)

    assert attribution["candidate_product"] == "product"
    assert attribution["candidate_version"] == "2.5"
    assert len(attribution["target_cpes"][0]["evidence"]) == 1
    assert assessment["status"] == "POTENTIALLY_APPLICABLE"
    assert assessment["confirmed_target_cpes"] == []


@pytest.mark.parametrize(
    ("catalog_status", "ids", "expected"),
    [
        ("fresh", ["CVE-2024-12345"], "KEV-listed"),
        ("stale", ["CVE-2024-12345"], "KEV-listed in stale catalog"),
        ("unavailable", [], "catalog unavailable; not evaluated"),
    ],
)
def test_kev_correlation_stays_separate_from_applicability(
    catalog_status, ids, expected
):
    nvd = {
        "status": "success",
        "records": [{
            "cve_id": "CVE-2024-12345",
            "applicability": "unknown",
            "applicability_status": "INSUFFICIENT_EVIDENCE",
        }],
    }

    correlated = app.correlate_nvd_kev_records(
        nvd, {"status": catalog_status, "catalog_cve_ids": ids}
    )

    assert correlated["records"][0]["kev_membership"] == expected
    assert correlated["records"][0]["applicability"] == "unknown"
    assert correlated["records"][0]["applicability_status"] == "INSUFFICIENT_EVIDENCE"


def test_applicability_state_survives_canonical_snapshot_and_report_projection(monkeypatch):
    record = {
        "cve_id": "CVE-2024-12345",
        "applicability": "unknown",
        "applicability_status": "INSUFFICIENT_EVIDENCE",
        "applicability_assessment": {"status": "INSUFFICIENT_EVIDENCE"},
    }
    nvd = app.correlate_nvd_kev_records(
        {"status": "success", "records": [record]},
        {"status": "stale", "catalog_cve_ids": []},
    )
    scan = app.new_live_scan_result("https://example.test")
    scan["nvd"] = nvd
    finalized = app.finalize_live_scan_result(scan)
    observed = {}
    monkeypatch.setattr(app.st, "session_state", {}, raising=False)
    monkeypatch.setattr(
        app,
        "run_thesis_integration",
        lambda target_url, evidence_map, **_kwargs: observed.update(
            target=target_url, evidence=evidence_map
        ) or {"status": "ok"},
    )

    projected = app.run_thesis_runtime_bridge(
        finalized["target"],
        nvd_response=list(finalized["nvd"]["records"]),
        scan_id=finalized["scan_id"],
    )

    ui_rows = app.pd.DataFrame(finalized["nvd"]["records"])
    report_rows = observed["evidence"]["cve_evidence"]
    assert ui_rows.iloc[0]["applicability_status"] == "INSUFFICIENT_EVIDENCE"
    assert report_rows[0]["applicability_status"] == "INSUFFICIENT_EVIDENCE"
    assert report_rows == list(finalized["nvd"]["records"])
    assert projected["source_metadata"]["scan_id"] == finalized["scan_id"]
