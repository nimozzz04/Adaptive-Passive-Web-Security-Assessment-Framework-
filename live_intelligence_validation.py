"""Opt-in, target-free live validation of official NVD and CISA KEV sources.

Run with RUN_LIVE_INTELLIGENCE_VALIDATION=1. Ordinary pytest never imports or
executes this module. The selected CVE is chosen from the live CISA catalog,
then looked up by exact CVE ID in NVD; no CVE is hardcoded.
"""

import json
import os
import sys
from datetime import datetime, timezone

import app
import cve_engine


def run_live_validation():
    if os.environ.get("RUN_LIVE_INTELLIGENCE_VALIDATION") != "1":
        raise RuntimeError("Set RUN_LIVE_INTELLIGENCE_VALIDATION=1 to enable official endpoint requests.")

    validation_time = datetime.now(timezone.utc).isoformat()
    report = {
        "label": "LIVE",
        "validation_timestamp_utc": validation_time,
        "target_interaction": False,
        "nvd": {"source": cve_engine.NVD_API_SOURCE, "endpoint": cve_engine.NVD_CVE_API_URL},
        "cisa_kev": {},
        "selection_method": "Most recently dateAdded valid CVE in the live CISA KEV catalog, queried by exact cveId in NVD.",
    }
    catalog = app.fetch_cisa_kev_catalog()
    report["cisa_kev"] = {
        key: catalog.get(key)
        for key in ("source", "endpoint", "status", "http_status", "retrieved_at_utc", "catalog_version", "date_released", "catalog_count", "transport_error", "error")
    }
    if catalog.get("status") in {"fresh", "stale"} and catalog.get("records"):
        selected = max(catalog["records"], key=lambda item: str(item.get("dateAdded") or ""))
        cve_id = selected["cveID"]
        report["selected_cve"] = {"cve_id": cve_id, "date_added": selected.get("dateAdded"), "selection_source": "CISA KEV Catalog"}
        report["cisa_kev"]["selected_cve_membership"] = cve_id in {item.get("cveID") for item in catalog["records"]}
        nvd = cve_engine.fetch_nvd_data_structured(cve_id)
    else:
        # Still validate NVD independently when CISA is unavailable. Select one
        # official NVD result dynamically and label the bounded query incomplete.
        nvd = cve_engine.fetch_nvd_data_structured("CVE", max_pages=1, page_size=1)
        cve_id = nvd.get("records", [{}])[0].get("cve_id") if nvd.get("records") else None
        report["selected_cve"] = {
            "cve_id": cve_id,
            "selection_source": "first record in a one-result live NVD keyword query" if cve_id else None,
        }
        report["cisa_kev"]["selected_cve_membership"] = None
    report["nvd"].update({
        key: nvd.get(key)
        for key in ("status", "complete", "total_results", "received_count", "pages", "pagination_complete", "retrieved_at_utc", "api_key_configured", "error")
    })
    matching_record = next((record for record in nvd.get("records", []) if record.get("cve_id") == cve_id), None)
    cpe_match_count = len(matching_record.get("affected_cpe_matches", [])) if matching_record else 0
    cisa_ids = {item.get("cveID") for item in catalog.get("records", []) if isinstance(item, dict)}
    report["nvd"].update({
        "valid_record_retrieved": matching_record is not None,
        "nvd_record_kev_match_in_cisa_catalog": bool(matching_record and matching_record.get("cve_id") in cisa_ids) if catalog.get("status") in {"fresh", "stale"} else None,
        "record_integrity": {
            "description_present": bool(matching_record and matching_record.get("description")),
            "published_present": bool(matching_record and matching_record.get("published")),
            "last_modified_present": bool(matching_record and matching_record.get("last_modified")),
            "cvss_version": matching_record.get("cvss_version") if matching_record else None,
            "cvss_score": matching_record.get("score") if matching_record else None,
            "cpe_match_count": cpe_match_count,
            "cpe_applicability_data_extracted": cpe_match_count > 0,
            "references_count": len(matching_record.get("references", [])) if matching_record else 0,
        },
    })
    if matching_record is not None:
        cpe_evaluation = cve_engine.evaluate_cve_applicability(matching_record, {})
        report["cpe_evaluator"] = {
            "status": cpe_evaluation["status"],
            "configuration_result": cpe_evaluation["configuration_result"],
            "positive_vulnerable_match": cpe_evaluation["positive_vulnerable_match"],
            "target_evidence_supplied": False,
            "reason": cpe_evaluation["reason"],
        }
    else:
        report["cpe_evaluator"] = {
            "status": "not_evaluated",
            "configuration_result": None,
            "positive_vulnerable_match": False,
            "target_evidence_supplied": False,
            "reason": "No live NVD record was retrieved for evaluation.",
        }
    passed = (
        catalog.get("http_status") == 200
        and catalog.get("status") == "fresh"
        and report["nvd"].get("nvd_record_kev_match_in_cisa_catalog") is True
        and nvd.get("status") == "success"
        and nvd.get("complete") is True
        and matching_record is not None
        and cpe_match_count > 0
    )
    report["label"] = "LIVE" if passed else "UNAVAILABLE"
    report["validation_status"] = "passed" if passed else "failed"
    if not passed:
        report["error"] = nvd.get("error") or catalog.get("error") or "Live NVD record validation did not complete successfully."
    return report


if __name__ == "__main__":
    try:
        result = run_live_validation()
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2)
    print(json.dumps(result, indent=2, sort_keys=True))
    raise SystemExit(0 if result.get("validation_status") == "passed" else 1)
