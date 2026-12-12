"""
xCTI Engine - Explainable Cyber Threat Intelligence helpers

This module implements deterministic, explainable scoring and
reporting functions that augment the existing Streamlit app.

All algorithms are deterministic, documented, and reproducible.
"""
from typing import Dict, List, Any, Optional, Tuple
import json
import math
import numbers
import re
from pathlib import Path

from cve_engine import collect_multi_source_evidence, match_technology_signatures, calculate_confidence

PROVIDER_INDICATORS = {
    "Cloudflare": {
        "headers": ["cf-ray", "cf-cache-status", "cf-request-id"],
        "header_values": ["cloudflare"],
        "cookies": [],
        "dns_keywords": ["cloudflare"],
        "cname_keywords": ["cloudflare"],
        "nel_report_keywords": ["cf-nel", "cloudflare"],
    },
    "F5 BIG-IP": {
        "headers": [],
        "header_values": ["big-ip", "f5 networks"],
        "cookies": ["bigipserver"],
        "dns_keywords": ["bigip", "f5networks"],
        "cname_keywords": ["bigip", "f5networks"],
    },
    "StackPath": {
        "headers": ["x-stackpath"],
        "header_values": ["stackpath"],
        "cookies": [],
        "dns_keywords": ["stackpath"],
        "cname_keywords": ["stackpath"],
    },
    "Akamai": {
        "headers": ["akamai-cache-status", "x-akamai"],
        "header_values": ["akamai"],
        "cookies": [],
        "dns_keywords": ["akamai", "edgesuite", "edgekey"],
        "cname_keywords": ["akamai", "edgesuite", "edgekey"],
    },
    "Fastly": {
        "headers": ["fastly-debug-digest"],
        "header_values": ["fastly"],
        "cookies": [],
        "dns_keywords": ["fastly"],
        "cname_keywords": ["fastly"],
    },
    "CloudFront": {
        "headers": ["x-amz-cf-id", "x-amz-cf-pop"],
        "header_values": ["cloudfront"],
        "cookies": [],
        "dns_keywords": ["cloudfront", "amazonaws"],
        "cname_keywords": ["cloudfront", "amazonaws"],
    },
    "Imperva / Incapsula": {
        "headers": ["x-iinfo"],
        "header_values": ["incapsula", "imperva"],
        "cookies": ["incap_ses", "visid_incap"],
        "dns_keywords": ["incapsula", "imperva"],
        "cname_keywords": ["incapsula", "imperva"],
    },
    "Sucuri": {
        "headers": ["x-sucuri-id", "x-sucuri-cache"],
        "header_values": ["sucuri"],
        "cookies": [],
        "dns_keywords": ["sucuri"],
        "cname_keywords": ["sucuri"],
    },
}


def safe_div(a: float, b: float) -> float:
    try:
        return a / b if b != 0 else 0.0
    except Exception:
        return 0.0


def normalize_score(value: float, min_v: float, max_v: float) -> float:
    if max_v <= min_v:
        return 0.0
    v = (value - min_v) / (max_v - min_v)
    v = max(0.0, min(1.0, v))
    return round(v * 100, 2)


def _coerce_numeric(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _normalize_technology_token(value: Any) -> str:
    if value is None:
        return ""
    return re.sub(r"[^a-z0-9]+", " ", str(value).lower()).strip()


def _known_technology_value(value: Any) -> str:
    normalized = _normalize_technology_token(value)
    if normalized in {
        "",
        "unknown",
        "technology unknown",
        "hidden",
        "hidden not directly visible",
        "not directly visible",
        "origin server hidden",
        "none",
        "null",
        "n a",
    }:
        return ""
    return str(value).strip()


def _contains_explicit_provider_token(text: Any, keyword: str) -> bool:
    if not text or not keyword:
        return False

    lowered = str(text).strip().lower()
    if not lowered:
        return False

    if keyword == "big-ip":
        return bool(re.search(r"(?<![a-z0-9])big-ip(?![a-z0-9])", lowered)) or "f5 networks" in lowered or "f5networks" in lowered
    if keyword == "f5networks":
        return bool(re.search(r"(?<![a-z0-9])f5(?:\s+networks|networks)(?![a-z0-9])", lowered)) or "f5 networks" in lowered
    if keyword == "stackpath":
        return bool(re.search(r"(?<![a-z0-9])stackpath(?![a-z0-9])", lowered)) or "stackpathdns.com" in lowered or "stackpathcdn.com" in lowered

    return bool(re.search(rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", lowered))


def get_provider_display_names(fingerprint: Dict[str, Any], provider_summary: Dict[str, Any] = None) -> List[str]:
    provider_summary = provider_summary or _detect_provider_indicators(fingerprint)
    names = []
    for item in provider_summary.get("providers", []) or []:
        provider = str(item.get("provider") or "").strip()
        if provider and provider not in names:
            names.append(provider)
    return names


def _has_strong_php_evidence(fingerprint: Dict[str, Any], evidence: Dict[str, Any]) -> bool:
    header_text = " ".join(
        str(value or "")
        for value in (
            fingerprint.get("server_banner"),
            fingerprint.get("banner"),
            evidence.get("server_header"),
            evidence.get("response_headers"),
            evidence.get("headers"),
        )
        if value
    ).lower()
    cookie_text = str(evidence.get("set_cookie") or "").lower()
    html_text = " ".join(
        str(value or "")
        for value in (
            evidence.get("html_text"),
            evidence.get("html_comments"),
            evidence.get("page_title"),
            evidence.get("meta_generator"),
        )
        if value
    ).lower()
    server_error_text = " ".join(
        str(value or "")
        for value in (
            evidence.get("server_error"),
            evidence.get("error_page"),
            evidence.get("error_text"),
        )
        if value
    ).lower()

    if re.search(r"\bx-powered-by\b[^\n]*\bphp\b", header_text):
        return True
    if re.search(r"\bphp(?:/|\s)\d+(?:\.\d+)?", header_text):
        return True
    if re.search(r"\bphpsessid\b", cookie_text):
        return True
    if re.search(r"\bphp(?:\s+fatal|\s+warning|\s+parse|\s+error)\b", server_error_text):
        return True
    if re.search(r"\bphp(?:/|\s)\d+(?:\.\d+)?", html_text):
        return True
    return False


def _has_strong_backend_technology_evidence(fingerprint: Dict[str, Any], evidence: Dict[str, Any], technology: str) -> bool:
    if _has_strong_php_evidence(fingerprint, evidence):
        return True

    server_banner = str(
        fingerprint.get("server_banner")
        or fingerprint.get("banner")
        or evidence.get("server_header")
        or ""
    ).strip().lower()
    if server_banner and not any(provider in server_banner for provider in ["cloudflare", "akamai", "cloudfront", "fastly", "stackpath", "sucuri", "imperva", "incapsula", "netlify", "vercel"]):
        if re.search(r"\b(php|nginx|apache|iis|asp\.net|wordpress|drupal|django|express|node|tomcat|jetty|litespeed|openresty)\b", server_banner):
            return True

    response_headers = str(evidence.get("response_headers") or evidence.get("headers") or "").lower()
    if response_headers and re.search(r"\b(php|nginx|apache|iis|asp\.net|wordpress|drupal|django|express|node|tomcat|jetty|litespeed|openresty)\b", response_headers):
        return True

    normalized_technology = _normalize_technology_token(technology)
    if normalized_technology and normalized_technology not in {"hidden", "unknown", "not directly visible"}:
        return True

    return False


def _extract_strong_origin_version(fingerprint: Dict[str, Any], evidence: Dict[str, Any], technology: str) -> str:
    product = _normalize_technology_token(technology)
    aliases = {
        "apache": [r"apache(?:\s+httpd)?"],
        "nginx": [r"nginx"],
        "iis": [r"microsoft[-\s]+iis", r"iis"],
        "microsoft iis": [r"microsoft[-\s]+iis", r"iis"],
        "litespeed": [r"litespeed", r"lsws"],
        "openresty": [r"openresty"],
        "caddy": [r"caddy"],
        "php": [r"php"],
        "asp net": [r"asp\.net"],
        "node": [r"node(?:\.js)?"],
        "express": [r"express"],
        "django": [r"django"],
        "wordpress": [r"wordpress"],
        "drupal": [r"drupal"],
        "tomcat": [r"tomcat"],
        "jetty": [r"jetty"],
        "gunicorn": [r"gunicorn"],
        "uwsgi": [r"u?wsgi"],
    }
    product_aliases = aliases.get(product)
    if not product_aliases:
        return "Unknown"

    version_evidence = fingerprint.get("server_version_evidence")
    if (
        isinstance(version_evidence, dict)
        and _normalize_technology_token(version_evidence.get("product")) == product
    ):
        observed_value = str(version_evidence.get("observed_value") or "")
        for alias in product_aliases:
            match = re.search(
                rf"(?i)(?<![a-z0-9]){alias}(?![a-z0-9])(?:\s*/\s*|\s+)(\d+(?:\.\d+)*)",
                observed_value,
            )
            if match and match.group(1) == str(version_evidence.get("version") or ""):
                return match.group(1)

    sources = [
        fingerprint.get("server_banner"),
        fingerprint.get("banner"),
        evidence.get("server_header"),
        evidence.get("response_headers"),
    ]
    for source_value in sources:
        if not source_value:
            continue
        text = str(source_value)
        for alias in product_aliases:
            match = re.search(
                rf"(?i)(?<![a-z0-9]){alias}(?![a-z0-9])(?:\s*/\s*|\s+)(\d+(?:\.\d+)*)",
                text,
            )
            if match:
                return match.group(1)

    for headers in (fingerprint.get("headers"), evidence.get("headers")):
        if not isinstance(headers, dict):
            continue
        for header_name, header_value in headers.items():
            text = f"{header_name}: {header_value}"
            for alias in product_aliases:
                match = re.search(
                    rf"(?i)(?<![a-z0-9]){alias}(?![a-z0-9])(?:\s*/\s*|\s+)(\d+(?:\.\d+)*)",
                    text,
                )
                if match:
                    return match.group(1)

    return "Unknown"


def _average_cvss(cve_list: List[Dict[str, Any]]) -> float:
    scores = []
    for cve in cve_list or []:
        score = None
        for key in ("score", "cvss", "cvss_score", "severity_score"):
            if key in cve:
                score = _coerce_numeric(cve.get(key), None)
                if score is not None:
                    break
        if score is None:
            continue
        if 0.0 <= score <= 10.0:
            scores.append(score)
    if not scores:
        return 0.0
    return round(sum(scores) / len(scores), 2)


def compute_ctci(evidence: Dict[str, Any]) -> Tuple[float, Dict[str, Any]]:
    """
    Compute Cyber Threat Confidence Index (CTCI) 0-100 deterministically.

    evidence keys used (all optional):
    - tech_confidence: 0-100
    - avg_cvss: 0-10
    - critical_cve_count: int
    - exploit_availability: 0-100 (percent of CVEs with known exploits)
    - security_header_exposure: 0-100 (higher means more exposed)
    - evidence_reliability: 0-100 (how reliable sources are)
    - attribution_confidence: 0-100

    Returns (score, breakdown)
    """
    if not isinstance(evidence, dict):
        raise TypeError("CTCI evidence must be a mapping.")

    def validated_input(name, default, minimum, maximum, integer=False):
        if name not in evidence:
            return default

        value = evidence[name]
        if isinstance(value, bool) or not isinstance(value, numbers.Real):
            raise TypeError(f"CTCI input '{name}' must be a real number.")

        try:
            numeric_value = float(value)
        except (OverflowError, TypeError, ValueError) as error:
            raise ValueError(f"CTCI input '{name}' must be finite.") from error

        if not math.isfinite(numeric_value):
            raise ValueError(f"CTCI input '{name}' must be finite.")
        if numeric_value < minimum or (maximum is not None and numeric_value > maximum):
            limit = (
                f"{minimum} to {maximum}"
                if maximum is not None
                else f"at least {minimum}"
            )
            raise ValueError(f"CTCI input '{name}' must be in the range {limit}.")
        if integer and not numeric_value.is_integer():
            raise ValueError(f"CTCI input '{name}' must be an integer.")

        return int(numeric_value) if integer else numeric_value

    # Missing keys retain the original defaults; explicit zero values remain valid.
    tc = validated_input("tech_confidence", 50.0, 0.0, 100.0)
    avg_cvss = validated_input("avg_cvss", 0.0, 0.0, 10.0)
    critical = validated_input("critical_cve_count", 0, 0.0, None, integer=True)
    exploit_pct = validated_input("exploit_availability", 0.0, 0.0, 100.0)
    header_exposure = validated_input("security_header_exposure", 0.0, 0.0, 100.0)
    evidence_rel = validated_input("evidence_reliability", 50.0, 0.0, 100.0)
    attrib_conf = validated_input("attribution_confidence", tc, 0.0, 100.0)

    # Component normalizations
    tech_comp = tc / 100.0
    cvss_comp = avg_cvss / 10.0
    critical_comp = 1 - math.exp(-critical / 5.0)  # saturating function
    exploit_comp = exploit_pct / 100.0
    header_comp = header_exposure / 100.0
    evidence_comp = evidence_rel / 100.0
    attrib_comp = attrib_conf / 100.0

    # Weights (tunable, deterministic)
    weights = {
        "tech_confidence": 0.18,
        "avg_cvss": 0.20,
        "critical_count": 0.18,
        "exploit_availability": 0.16,
        "header_exposure": 0.10,
        "evidence_reliability": 0.10,
        "attribution_confidence": 0.08,
    }

    # Raw score (0-1)
    raw = (
        tech_comp * weights["tech_confidence"]
        + cvss_comp * weights["avg_cvss"]
        + critical_comp * weights["critical_count"]
        + exploit_comp * weights["exploit_availability"]
        + header_comp * weights["header_exposure"]
        + evidence_comp * weights["evidence_reliability"]
        + attrib_comp * weights["attribution_confidence"]
    )

    # Adjust by evidence reliability: reduce score when evidence reliability low
    adjusted = raw * (0.5 + 0.5 * evidence_comp)

    score = round(max(0.0, min(1.0, adjusted)) * 100, 2)

    # Threat level bins
    if score < 20:
        level = "Very Low"
    elif score < 40:
        level = "Low"
    elif score < 60:
        level = "Medium"
    elif score < 80:
        level = "High"
    else:
        level = "Critical"

    breakdown = {
        "score": score,
        "level": level,
        "raw_components": {
            "tech_confidence": round(tech_comp * 100, 2),
            "avg_cvss": round(cvss_comp * 100, 2),
            "critical_count": round(critical_comp * 100, 2),
            "exploit_availability": round(exploit_comp * 100, 2),
            "header_exposure": round(header_comp * 100, 2),
            "evidence_reliability": round(evidence_comp * 100, 2),
            "attribution_confidence": round(attrib_comp * 100, 2),
        },
        "weights": weights,
        "adjusted_contributions": {
            key: round(component * weights[key] * (0.5 + 0.5 * evidence_comp) * 100, 4)
            for key, component in {
                "tech_confidence": tech_comp,
                "avg_cvss": cvss_comp,
                "critical_count": critical_comp,
                "exploit_availability": exploit_comp,
                "header_exposure": header_comp,
                "evidence_reliability": evidence_comp,
                "attribution_confidence": attrib_comp,
            }.items()
        },
        "component_details": {},
        "reliability_multiplier": round(0.5 + 0.5 * evidence_comp, 4),
        "calculation_notes": (
            "Score = 100 * sum(normalized component * weight) * "
            "(0.5 + 0.5 * evidence_reliability / 100). Adjusted contributions sum to the "
            "unrounded score; values are rounded to four decimals. This is a provisional heuristic, "
            "not a calibrated probability. Components: "
            "tech_confidence, avg_cvss, critical_count, exploit_availability, "
            "header_exposure, evidence_reliability, attribution_confidence."
        ),
    }

    component_inputs = {
        "tech_confidence": ("tech_confidence", tc, 100.0, "technology attribution"),
        "avg_cvss": ("avg_cvss", avg_cvss, 10.0, "target-attributable CVE records"),
        "critical_count": ("critical_cve_count", critical, 5.0, "target-attributable CVE records"),
        "exploit_availability": ("exploit_availability", exploit_pct, 100.0, "exploit intelligence"),
        "header_exposure": ("security_header_exposure", header_exposure, 100.0, "observed HTTP response headers"),
        "evidence_reliability": ("evidence_reliability", evidence_rel, 100.0, "evidence reliability assessment"),
        "attribution_confidence": ("attribution_confidence", attrib_conf, 100.0, "technology attribution"),
    }
    normalized_components = {
        "tech_confidence": tech_comp,
        "avg_cvss": cvss_comp,
        "critical_count": critical_comp,
        "exploit_availability": exploit_comp,
        "header_exposure": header_comp,
        "evidence_reliability": evidence_comp,
        "attribution_confidence": attrib_comp,
    }
    component_sources = evidence.get("sources") if isinstance(evidence.get("sources"), dict) else {}
    for component, (input_name, effective_value, denominator, source) in component_inputs.items():
        if input_name == "attribution_confidence" and input_name not in evidence:
            default_reason = "defaulted from effective technology confidence"
        elif input_name not in evidence:
            default_reason = "formula default; not observed evidence"
        else:
            default_reason = ""
        breakdown["component_details"][component] = {
            "observed_value": evidence.get(input_name),
            "effective_value": effective_value,
            "normalization": f"value / {denominator}" if component != "critical_count" else "1 - exp(-count / 5)",
            "normalized_value": round(normalized_components[component], 6),
            "weight": weights[component],
            "contribution": breakdown["adjusted_contributions"][component],
            "input_status": "defaulted" if input_name not in evidence else "observed",
            "default_applied": input_name not in evidence,
            "default_reason": default_reason,
            "source": component_sources.get(input_name) or (source if input_name in evidence else "formula default"),
        }

    return score, breakdown


def compute_attack_surface(evidence: Dict[str, Any]) -> Tuple[Optional[float], Dict[str, Any]]:
    """
    Compute Attack Surface Score 0-100.

    Evidence keys:
    - visible_headers_count: int
    - framework_exposure: 0-100
    - server_exposure: 0-100
    - version_exposure: 0-100
    - cookie_leakage: 0-100
    - security_headers_present_pct: 0-100 (higher means more secure)
    - allowed_methods_risk: 0-100 (higher means more risky methods allowed)
    """
    required_inputs = (
        "visible_headers_count",
        "framework_exposure",
        "server_exposure",
        "version_exposure",
        "cookie_leakage",
        "security_headers_present_pct",
        "allowed_methods_risk",
    )
    missing_inputs = [
        key for key in required_inputs
        if key not in evidence or evidence.get(key) is None
    ]
    input_sources = evidence.get("input_sources") if isinstance(evidence.get("input_sources"), dict) else {}
    completeness_report = {
        key: {
            "value": evidence.get(key),
            "source": input_sources.get(key) or ("caller-provided evidence" if key in evidence else "not supplied"),
            "status": (
                "not_collected" if key not in evidence else
                "collection_failed" if evidence.get(key) is None and input_sources.get(key) == "failed" else
                "unknown" if evidence.get(key) is None else
                "provided"
            ),
            "reason": "Required evidence was not supplied." if key not in evidence or evidence.get(key) is None else None,
        }
        for key in required_inputs
    }
    if missing_inputs:
        return None, {
            "score": None,
            "level": "Unavailable",
            "status": "incomplete",
            "missing_inputs": missing_inputs,
            "completeness_report": completeness_report,
            "calculation_notes": (
                "Attack Surface Score was not calculated because required evidence inputs "
                "were not collected. Missing values are not replaced with assumed defaults."
            ),
        }

    validating_key = "visible_headers_count"
    try:
        raw_visible_headers = evidence["visible_headers_count"]
        if isinstance(raw_visible_headers, bool):
            completeness_report["visible_headers_count"].update({"status": "invalid", "reason": "Boolean is not a header count."})
            raise ValueError("visible_headers_count must be a non-negative integer")
        vh = int(raw_visible_headers)
        if vh < 0 or float(raw_visible_headers) != vh:
            completeness_report["visible_headers_count"].update({"status": "invalid", "reason": "Expected a non-negative integer."})
            raise ValueError("visible_headers_count must be a non-negative integer")

        numeric_values = {}
        for key in required_inputs[1:]:
            validating_key = key
            value = evidence[key]
            if isinstance(value, bool):
                completeness_report[key].update({"status": "invalid", "reason": "Boolean is not a numeric exposure value."})
                raise ValueError(f"{key} must be a finite number between 0 and 100")
            numeric = float(value)
            if not math.isfinite(numeric) or not 0.0 <= numeric <= 100.0:
                completeness_report[key].update({"status": "invalid", "reason": "Expected a finite value between 0 and 100."})
                raise ValueError(f"{key} must be a finite number between 0 and 100")
            numeric_values[key] = numeric
    except (TypeError, ValueError, OverflowError) as exc:
        if completeness_report[validating_key]["status"] == "provided":
            completeness_report[validating_key].update({"status": "invalid", "reason": "Value could not be validated as a finite exposure score."})
        return None, {
            "score": None,
            "level": "Unavailable",
            "status": "invalid_input",
            "error": str(exc),
            "completeness_report": completeness_report,
            "calculation_notes": "Attack Surface Score was not calculated because one or more inputs were invalid.",
        }

    fw = numeric_values["framework_exposure"]
    se = numeric_values["server_exposure"]
    ve = numeric_values["version_exposure"]
    ck = numeric_values["cookie_leakage"]
    sh_pct = numeric_values["security_headers_present_pct"]
    methods_risk = numeric_values["allowed_methods_risk"]

    # Normalize components to 0-1 where higher = more exposed
    vh_comp = 1 - math.exp(-vh / 10.0)
    fw_comp = fw / 100.0
    se_comp = se / 100.0
    ve_comp = ve / 100.0
    ck_comp = ck / 100.0
    sh_comp = 1 - (sh_pct / 100.0)  # fewer security headers -> higher exposure
    methods_comp = methods_risk / 100.0

    weights = {
        "visible_headers": 0.12,
        "framework_exposure": 0.18,
        "server_exposure": 0.18,
        "version_exposure": 0.18,
        "cookie_leakage": 0.12,
        "security_headers": 0.12,
        "allowed_methods": 0.10,
    }

    raw = (
        vh_comp * weights["visible_headers"]
        + fw_comp * weights["framework_exposure"]
        + se_comp * weights["server_exposure"]
        + ve_comp * weights["version_exposure"]
        + ck_comp * weights["cookie_leakage"]
        + sh_comp * weights["security_headers"]
        + methods_comp * weights["allowed_methods"]
    )

    score = round(max(0.0, min(1.0, raw)) * 100, 2)

    if score < 20:
        level = "Minimal"
    elif score < 40:
        level = "Low"
    elif score < 60:
        level = "Moderate"
    elif score < 80:
        level = "High"
    else:
        level = "Critical"

    breakdown = {
        "score": score,
        "level": level,
        "status": "complete",
        "completeness_report": completeness_report,
        "raw_components": {
            "visible_headers": round(vh_comp * 100, 2),
            "framework_exposure": round(fw_comp * 100, 2),
            "server_exposure": round(se_comp * 100, 2),
            "version_exposure": round(ve_comp * 100, 2),
            "cookie_leakage": round(ck_comp * 100, 2),
            "security_headers": round(sh_comp * 100, 2),
            "allowed_methods": round(methods_comp * 100, 2),
        },
        "weights": weights,
        "weighted_contributions": {
            key: round(component * weights[key] * 100, 4)
            for key, component in {
                "visible_headers": vh_comp,
                "framework_exposure": fw_comp,
                "server_exposure": se_comp,
                "version_exposure": ve_comp,
                "cookie_leakage": ck_comp,
                "security_headers": sh_comp,
                "allowed_methods": methods_comp,
            }.items()
        },
        "calculation_notes": (
            "Score = sum(normalized exposure component * weight) * 100. Weighted contributions sum to "
            "the score before rounding. Higher score means larger exposed attack surface."
        ),
    }

    return score, breakdown


def technology_attribution(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build an explainable technology attribution report.

    Expected evidence layout:
    - matched_indicators: list of dicts {Indicator, Source, Observed Value}
    - missing_indicators: list
    - evidence_sources: list
    - technology_confidence: 0-100

    If the detection engine already identified a primary technology, prefer it.
    """
    matched = evidence.get("matched_indicators") or []
    missing = evidence.get("missing_indicators") or []
    sources = evidence.get("evidence_sources") or []
    tech_conf = _coerce_numeric(evidence.get("technology_confidence"), None)
    primary_technology = (
        evidence.get("primary_technology")
        or evidence.get("technology")
        or evidence.get("technology_guess")
        or evidence.get("detected_technology")
    )
    primary_framework = (
        evidence.get("primary_framework")
        or evidence.get("framework")
        or evidence.get("frameworks")
    )

    independent_sources = set()
    for m in matched:
        src = m.get("Source") or m.get("source") or "unknown"
        independent_sources.add(src)

    report = {
        "detected_technology": None,
        "primary_technology": primary_technology,
        "framework": primary_framework,
        "matched_indicators": matched,
        "missing_indicators": missing,
        "evidence_sources": list(sources),
        "evidence_count": len(matched),
        "technology_confidence": tech_conf,
        "confidence": tech_conf,
        "reasoning": None,
    }

    if primary_technology:
        report["detected_technology"] = primary_technology
        if matched:
            sources_text = ", ".join(
                sorted({m.get("Source") or m.get("source") or "Evidence" for m in matched if m})
            )
            report["reasoning"] = f"Technology identified using available evidence from: {sources_text}."
        else:
            report["reasoning"] = (
                f"Technology identified from primary detection evidence for {primary_technology}."
            )
    elif matched:
        report["detected_technology"] = matched[0].get("Indicator") or matched[0].get("Observed Value")
        report["reasoning"] = (
            "Technology identified from matched evidence and available indicators."
        )
    else:
        report["detected_technology"] = "Technology Unknown"
        report["reasoning"] = "Insufficient evidence for confident technology attribution."

    return report


def _has_value(value: Any) -> bool:
    text = str(value or "").strip()
    return bool(text) and text.lower() not in ("hidden/unknown", "none")


def _evidence_source_text(source: str, fingerprint: Dict[str, Any], evidence: Dict[str, Any]) -> str:
    if source == "Server Header":
        return str(
            fingerprint.get("server_banner")
            or fingerprint.get("banner")
            or evidence.get("server_header")
            or ""
        ).strip()
    if source == "TLS Certificate":
        tls = fingerprint.get("tls_certificate") or {}
        return str(
            tls.get("subject")
            or tls.get("issuer")
            or tls.get("serialNumber")
            or ""
        ).strip()
    if source == "HTML Metadata":
        return str(
            evidence.get("meta_generator")
            or evidence.get("page_title")
            or evidence.get("html_comments")
            or evidence.get("html_text")
            or ""
        ).strip()
    if source == "Cookies":
        return str(evidence.get("set_cookie") or "").strip()
    if source == "Redirect Chain":
        return str(
            evidence.get("redirect_chain")
            or fingerprint.get("redirect_chain")
            or ""
        ).strip()
    if source == "Meta Generator":
        return str(evidence.get("meta_generator") or "").strip()
    if source == "Security Headers":
        return str(evidence.get("security_headers") or "").strip()
    if source == "HTTP Status":
        return str(evidence.get("status_codes") or "").strip()
    if source == "Response Headers":
        return str(evidence.get("response_headers") or "").strip()
    return ""


def _gather_evidence_sources(fingerprint: Dict[str, Any], evidence: Dict[str, Any]) -> List[str]:
    sources = []
    for name in [
        "Server Header",
        "TLS Certificate",
        "Security Headers",
        "Redirect Chain",
        "HTTP Status",
        "HTML Metadata",
        "Cookies",
        "Response Headers",
        "Meta Generator",
    ]:
        if _has_value(_evidence_source_text(name, fingerprint, evidence)):
            sources.append(name)

    nmap_evidence = fingerprint.get("nmap_evidence") or {}
    if nmap_evidence.get("status") == "success" and (nmap_evidence.get("ports") or []):
        sources.append("Nmap")
    return sources


def _pick_best_match(primary_technology: str, signature_matches: Dict[str, Any]) -> Dict[str, Any]:
    if primary_technology and primary_technology in signature_matches:
        candidate = signature_matches[primary_technology]
        if candidate.get("matched_count", 0) > 0:
            return candidate

    ranked = []
    for name, match in signature_matches.items():
        matched_count = match.get("matched_count", 0)
        if matched_count <= 0:
            continue
        confidence = calculate_confidence(match) or 0
        ranked.append((matched_count, confidence, name, match))

    if not ranked:
        return {}

    ranked.sort(key=lambda item: (item[0], item[1], item[2]), reverse=True)
    return ranked[0][3] if ranked else {}


def _build_attribution_reason(
    fingerprint: Dict[str, Any],
    evidence: Dict[str, Any],
    conflict_report: Dict[str, Any],
) -> str:
    items = []
    if _has_value(_evidence_source_text("Server Header", fingerprint, evidence)):
        items.append("Primary Server Header matched.")
    if _has_value(_evidence_source_text("TLS Certificate", fingerprint, evidence)):
        items.append("TLS certificate evidence is present.")
    if _has_value(_evidence_source_text("Security Headers", fingerprint, evidence)):
        items.append("Security headers were observed.")
    if _has_value(_evidence_source_text("Redirect Chain", fingerprint, evidence)):
        items.append("Redirect chain evidence was observed.")
    if _has_value(_evidence_source_text("HTML Metadata", fingerprint, evidence)):
        items.append("HTML metadata or page information supports the attribution.")
    if _has_value(_evidence_source_text("Cookies", fingerprint, evidence)):
        items.append("Cookie indicators were observed.")
    if not conflict_report.get("conflict_detected"):
        items.append("No conflicting evidence was detected.")
    else:
        items.append("A potential conflict was detected across evidence sources.")
    items.append("Attribution confidence is heuristic indicator coverage; source independence depends on provenance and may be unavailable.")
    return " ".join(items) if items else "No structured reasoning available."


def _build_reliability_summary(matrix: Dict[str, Any], conflict_report: Dict[str, Any]) -> str:
    if not matrix:
        return "Reliability summary unavailable."

    level = matrix.get("reliability_level", "Unknown")
    source_count = matrix.get("available_sources", 0)
    expected_count = matrix.get("total_sources", 0)
    missing_count = len(matrix.get("missing_sources", []))
    status = "No conflict detected" if not conflict_report.get("conflict_detected") else "Potential conflicts detected"

    if level == "Unknown":
        return f"Evidence reliability is unavailable because no usable evidence categories were observed. {status}."
    summary = (
        f"Evidence quality is {level.lower()} across {source_count} of {expected_count} reported evidence categories; "
        f"{missing_count} categories were missing or unavailable. {status}."
    )
    if level == "High":
        return summary + " Attribution confidence still depends on whether the observations identify the origin or an edge layer."
    return summary + " Additional independent evidence or manual verification may be useful."


def build_technology_attribution_report(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    fingerprint = fingerprint or {}
    evidence = fingerprint.get("adaptive_evidence") or collect_multi_source_evidence(
        fingerprint=fingerprint
    )

    primary_technology = ""
    for candidate_value in (
        fingerprint.get("technology"),
        fingerprint.get("technologies"),
        fingerprint.get("technology_guess"),
    ):
        candidates = (
            candidate_value
            if isinstance(candidate_value, (list, tuple))
            else [candidate_value]
        )
        primary_technology = next(
            (
                candidate
                for candidate in candidates
                if _known_technology_value(candidate)
            ),
            "",
        )
        if primary_technology:
            break
    primary_technology = _known_technology_value(primary_technology)

    signature_matches = match_technology_signatures(evidence)
    best_match = _pick_best_match(primary_technology, signature_matches)

    matched_indicators = best_match.get("matched_indicators", [])
    missing_indicators = best_match.get("missing_indicators", [])
    evidence_sources = _gather_evidence_sources(fingerprint, evidence)
    conflict_report = summarize_evidence_conflicts(fingerprint)
    reliability_matrix = evaluate_evidence_reliability(fingerprint)
    confidence_expl = build_confidence_explanation(fingerprint, evidence)
    reliability_summary = _build_reliability_summary(reliability_matrix, conflict_report)
    provider_summary = _detect_provider_indicators(fingerprint)
    provider_detected = bool(provider_summary.get("providers"))
    provider_names = get_provider_display_names(fingerprint, provider_summary)
    visible_edge_layer = provider_names[0] if provider_names else "Unknown"
    f5_items = [
        item for item in provider_summary.get("providers", []) or []
        if str(item.get("provider") or "").strip() == "F5 BIG-IP"
    ]
    edge_attribution = {
        "status": "confirmed_vendor_specific_edge_signal" if f5_items else (
            "generic_reverse_proxy" if str(provider_summary.get("reverse_proxy_indicator") or "").lower() == "possible"
            else "unknown_edge_technology"
        ),
        "vendor": "F5 BIG-IP" if f5_items else None,
        "evidence": f5_items[0].get("matched_evidence", []) if f5_items else provider_summary.get("evidence", []),
        "source_timestamps": fingerprint.get("technology_evidence_timestamps") or [],
    }

    strong_php = _has_strong_php_evidence(fingerprint, evidence)
    normalized_primary = _normalize_technology_token(primary_technology)
    if normalized_primary == "php" and not strong_php:
        primary_technology = ""
    best_technology = _known_technology_value(best_match.get("technology"))
    if _normalize_technology_token(best_technology) == "php" and not strong_php:
        best_technology = ""

    strong_backend_evidence = _has_strong_backend_technology_evidence(fingerprint, evidence, primary_technology or best_technology)

    matched_indicators = _build_attribution_matched_indicators(fingerprint, provider_summary)
    if not matched_indicators:
        matched_indicators = best_match.get("matched_indicators", [])
    if best_match and matched_indicators:
        indicator_evaluation_status = "evaluated_missing" if missing_indicators else "evaluated_no_missing"
    elif evidence_sources:
        indicator_evaluation_status = "no_applicable_signature"
    else:
        indicator_evaluation_status = "insufficient_evidence"

    if (provider_detected or not strong_backend_evidence) and not (strong_php or primary_technology or best_technology):
        detected_technology = "Hidden / Not directly visible"
        origin_technology = "Hidden / Not directly visible"
        reasoning = (
            "Origin server is not directly visible because the visible response appears to be served by an edge/CDN/WAF layer."
        )
        technology_confidence = None
        conflict_status = "Origin hidden / incomplete evidence / manual verification recommended"
        origin_version = "Unknown"
        framework = "Unknown"
    else:
        detected_technology = primary_technology or best_technology or "Technology Unknown"
        origin_technology = detected_technology
        reasoning = _build_attribution_reason(fingerprint, evidence, conflict_report)
        attribution_match = signature_matches.get(detected_technology) or best_match
        technology_confidence = (
            calculate_confidence(attribution_match)
            if attribution_match.get("matched_count", 0) > 0
            else None
        )
        conflict_status = "CONFLICT DETECTED" if conflict_report.get("conflict_detected") else "No direct conflict detected"
        origin_version = _extract_strong_origin_version(fingerprint, evidence, detected_technology)
        framework = fingerprint.get("framework") or (fingerprint.get("frameworks") or [""])[0] if fingerprint.get("frameworks") else fingerprint.get("framework") or "Unknown"
        if _normalize_technology_token(framework) == "php" and not strong_php:
            framework = "Unknown"

    if technology_confidence is None:
        attribution_confidence_label = "Unknown"
    elif technology_confidence >= 80:
        attribution_confidence_label = "High"
    elif technology_confidence >= 60:
        attribution_confidence_label = "Medium"
    elif technology_confidence >= 40:
        attribution_confidence_label = "Low"
    else:
        attribution_confidence_label = "Reduced"

    return {
        "detected_technology": detected_technology,
        "primary_technology": primary_technology,
        "origin_technology": origin_technology,
        "visible_edge_layer": visible_edge_layer,
        "edge_attribution": edge_attribution,
        "origin_version": origin_version,
        "framework": framework,
        "version": origin_version,
        "technology_confidence": technology_confidence,
        "technology_confidence_basis": "matched indicator coverage; heuristic, not empirically calibrated",
        "evidence_collection_confidence": (
            _coerce_numeric(fingerprint.get("confidence_score", fingerprint.get("technology_confidence")), None)
        ),
        "attribution_confidence_label": attribution_confidence_label,
        "evidence_sources": evidence_sources,
        "matched_indicators": matched_indicators,
        "missing_indicators": missing_indicators,
        "indicator_evaluation_status": indicator_evaluation_status,
        "reasoning": reasoning,
        "conflict_status": conflict_status,
        "conflict_analysis": conflict_report,
        "evidence_reliability_matrix": reliability_matrix,
        "confidence_explanation": confidence_expl,
        "reliability_summary": reliability_summary,
        "confidence": _coerce_numeric(fingerprint.get("confidence_score", fingerprint.get("technology_confidence")), None),
        "provider_summary": provider_summary,
    }


ETRE_RULES_PATH = Path(__file__).resolve().parent / "etre_rules.json"
ETRE_RULES_LOAD_ERROR = ""
ETRE_REQUIRED_FIELDS = {
    "id",
    "version",
    "enabled",
    "priority",
    "category",
    "field",
    "operator",
    "value",
    "required_fields",
    "interpretation",
    "confidence",
    "recommendation",
    "impact",
}


DEFAULT_ETRE_RULES = [
    {"id": "cdn_proxy_detected", "name": "CDN/WAF/Reverse Proxy Detected", "enabled": True, "priority": 10, "category": "Infrastructure", "field": "cdn_proxy_detected", "operator": "true", "value": True, "required_fields": ["CDN/WAF or reverse proxy evidence"], "interpretation": "Visible edge/CDN/WAF layer detected.", "confidence": "High", "recommendation": "Verify origin routing and restrict direct origin access to approved edge/CDN/WAF traffic.", "impact": "Backend attribution and version-based CVE mapping should be interpreted cautiously.", "condition_key": "cdn_proxy_detected"},
    {"id": "csp_present", "name": "CSP Present", "enabled": True, "priority": 20, "category": "Headers", "field": "csp_present", "operator": "true", "value": True, "required_fields": ["Content-Security-Policy"], "interpretation": "Content Security Policy header is present.", "confidence": "Medium", "recommendation": "Review CSP strictness and keep it aligned with application requirements.", "impact": "A CSP may reduce browser-side attack impact when configured properly.", "condition_key": "csp_present"},
    {"id": "csp_missing", "name": "CSP Missing", "enabled": True, "priority": 21, "category": "Headers", "field": "csp_present", "operator": "false", "value": False, "required_fields": ["Content-Security-Policy"], "interpretation": "Content Security Policy header was not observed.", "confidence": "Medium", "recommendation": "Implement a restrictive Content-Security-Policy header.", "impact": "Missing CSP may increase browser-side attack exposure.", "condition_key": "csp_missing"},
    {"id": "hsts_present", "name": "HSTS Present", "enabled": True, "priority": 30, "category": "Headers", "field": "hsts_present", "operator": "true", "value": True, "required_fields": ["Strict-Transport-Security"], "interpretation": "Transport security hardening is present.", "confidence": "Medium", "recommendation": "Maintain HTTPS/HSTS configuration.", "impact": "HSTS helps reduce downgrade and insecure transport risk.", "condition_key": "hsts_present"},
    {"id": "hsts_missing", "name": "HSTS Missing", "enabled": True, "priority": 31, "category": "Headers", "field": "hsts_present", "operator": "false", "value": False, "required_fields": ["Strict-Transport-Security"], "interpretation": "Strict-Transport-Security header was not observed.", "confidence": "Medium", "recommendation": "Enable HSTS after confirming HTTPS is fully deployed.", "impact": "Missing HSTS may reduce transport security hardening.", "condition_key": "hsts_missing"},
    {"id": "version_hidden", "name": "Version Unknown / Hidden", "enabled": True, "priority": 40, "category": "Version", "field": "version_observed", "operator": "false", "value": False, "required_fields": ["Server version"], "interpretation": "Exact backend version is not directly exposed.", "confidence": "Medium", "recommendation": "Avoid exact CVE overclaiming and perform authorized internal verification if required.", "impact": "Version-based vulnerability mapping should be treated cautiously.", "condition_key": "version_hidden"},
    {"id": "modern_tls_observed", "name": "Modern TLS Observed", "enabled": True, "priority": 50, "category": "TLS", "field": "tls_modern", "operator": "true", "value": True, "required_fields": ["TLS version"], "interpretation": "Modern TLS configuration observed.", "confidence": "Medium", "recommendation": "Maintain modern TLS configuration.", "impact": "Modern TLS improves encrypted communication security.", "condition_key": "tls_modern"},
]


def _load_etree_rules() -> List[Dict[str, Any]]:
    global ETRE_RULES_LOAD_ERROR
    rules: List[Dict[str, Any]] = []
    ETRE_RULES_LOAD_ERROR = ""

    if not ETRE_RULES_PATH.exists():
        ETRE_RULES_LOAD_ERROR = "ETRE configuration file not found. ETRE rules will be skipped."
        return DEFAULT_ETRE_RULES

    try:
        raw_data = json.loads(ETRE_RULES_PATH.read_text(encoding="utf-8"))
        if not isinstance(raw_data, list):
            ETRE_RULES_LOAD_ERROR = "ETRE rule file is malformed. Expected an array of rules."
            return DEFAULT_ETRE_RULES

        seen_ids = set()
        for rule in raw_data:
            if not isinstance(rule, dict):
                continue
            missing = ETRE_REQUIRED_FIELDS - set(rule.keys())
            if missing:
                continue
            if not rule.get("enabled", False):
                continue
            rule_id = str(rule.get("id", "")).strip()
            if not rule_id or rule_id in seen_ids:
                continue
            seen_ids.add(rule_id)
            rules.append(rule)
    except Exception:
        ETRE_RULES_LOAD_ERROR = "ETRE rule file could not be parsed. Invalid JSON format."
        return DEFAULT_ETRE_RULES

    if not rules:
        return DEFAULT_ETRE_RULES

    return sorted(rules, key=lambda item: int(item.get("priority", 0)))


ETRE_RULES = _load_etree_rules()
ETRE_RULES_BY_ID = {rule["id"]: rule for rule in ETRE_RULES}


def get_etree_recommendation(rule_id: str) -> str:
    return str(ETRE_RULES_BY_ID.get(rule_id, {}).get("recommendation", "") or "")


def get_etree_impact(rule_id: str) -> str:
    return str(ETRE_RULES_BY_ID.get(rule_id, {}).get("impact", "") or "")


def _normalize_etree_header_name(header_name: Any) -> str:
    return str(header_name or "").strip().lower()


def _collect_etree_headers(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    normalized_headers = {}
    header_sources = [
        fingerprint.get("inspected_headers"),
        fingerprint.get("advanced_headers"),
        fingerprint.get("headers"),
        fingerprint.get("response_headers"),
    ]

    for raw_headers in header_sources:
        if isinstance(raw_headers, dict):
            for name, value in raw_headers.items():
                normalized_headers[_normalize_etree_header_name(name)] = value
        elif isinstance(raw_headers, list):
            for entry in raw_headers:
                if isinstance(entry, dict):
                    for name, value in entry.items():
                        normalized_headers[_normalize_etree_header_name(name)] = value

    return normalized_headers


def _etree_http_response_observed(fingerprint: Dict[str, Any], headers: Dict[str, Any]) -> bool:
    if headers:
        return True
    for layer in fingerprint.get("layer_results") or []:
        if not isinstance(layer, dict):
            continue
        status = str(layer.get("status") or "").strip().lower()
        if status in {"success", "ok", "complete"} and layer.get("status_code") is not None:
            return True
    return False


def _is_generic_evidence_text(text: Any) -> bool:
    lowered = str(text or "").strip().lower()
    if not lowered:
        return True
    generic_markers = [
        "google",
        "gtm",
        "googletagmanager",
        "csrftoken",
        "csrf",
        "xsrf",
        "analytics",
        "tracking",
    ]
    return any(marker in lowered for marker in generic_markers)


def _build_attribution_matched_indicators(fingerprint: Dict[str, Any], provider_summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    indicators = []
    headers = _collect_etree_headers(fingerprint)
    normalized_headers = {name.lower(): value for name, value in headers.items()}

    server_header = str(fingerprint.get("server_banner") or fingerprint.get("banner") or "").strip()
    if server_header:
        indicators.append({
            "Indicator": "Server Header",
            "Source": "HTTP Header",
            "Observed Value": server_header,
        })

    for provider in provider_summary.get("providers", []) or []:
        for evidence_item in provider.get("matched_evidence", []) or []:
            indicators.append({
                "Indicator": provider.get("provider", "Provider"),
                "Source": "Provider Evidence",
                "Observed Value": evidence_item,
            })

    tls_version = ""
    if _has_value(fingerprint.get("tls_version")):
        tls_version = str(fingerprint.get("tls_version")).strip()
    elif _has_value(fingerprint.get("tls_protocol")):
        tls_version = str(fingerprint.get("tls_protocol")).strip()
    elif isinstance(fingerprint.get("tls_certificate"), dict):
        tls_version = str(fingerprint.get("tls_certificate", {}).get("version") or "").strip()

    if tls_version:
        indicators.append({
            "Indicator": "TLS Version",
            "Source": "TLS",
            "Observed Value": tls_version,
        })

    if normalized_headers.get("content-security-policy"):
        indicators.append({
            "Indicator": "CSP",
            "Source": "Security Header",
            "Observed Value": "Present",
        })
    if normalized_headers.get("strict-transport-security"):
        indicators.append({
            "Indicator": "HSTS",
            "Source": "Security Header",
            "Observed Value": "Present",
        })

    redirect_chain = fingerprint.get("redirect_chain") or []
    if redirect_chain:
        indicators.append({
            "Indicator": "Redirect/Status",
            "Source": "HTTP Behavior",
            "Observed Value": str(redirect_chain[0]) if isinstance(redirect_chain[0], str) else str(redirect_chain[0].get("url") or redirect_chain[0]) if isinstance(redirect_chain[0], dict) else str(redirect_chain[0]),
        })

    return indicators


def _detect_provider_indicators(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    fingerprint = fingerprint or {}
    headers = _collect_etree_headers(fingerprint)
    providers = []
    evidence = []
    cookie_names = []
    cookies = fingerprint.get("cookies") or fingerprint.get("set_cookie") or ""
    server_banner = str(fingerprint.get("server_banner") or fingerprint.get("banner") or "").strip().lower()
    if isinstance(cookies, str):
        cookie_names = [item.split("=")[0].strip().lower() for item in cookies.split(";") if "=" in item]
    elif isinstance(cookies, list):
        cookie_names = [str(item).split("=")[0].strip().lower() for item in cookies if str(item)]

    dns_values = []
    for key in ("cname_records", "dns_cname_records", "dns_records"):
        value = fingerprint.get(key)
        if isinstance(value, list):
            dns_values.extend([str(item).lower() for item in value if str(item)])
        elif value:
            dns_values.append(str(value).lower())

    header_values = [str(value).strip() for value in headers.values() if value]
    header_names = [str(name).strip().lower() for name in headers.keys() if name]
    tls_certificate = fingerprint.get("tls_certificate") or {}
    tls_values = []
    if isinstance(tls_certificate, dict):
        for key in ("subject_cn", "issuer", "subject", "common_name", "serialNumber"):
            value = tls_certificate.get(key)
            if value:
                tls_values.append(str(value))
        sans = tls_certificate.get("sans") or tls_certificate.get("subjectAltName") or []
        if isinstance(sans, list):
            tls_values.extend([str(item) for item in sans if item])
        elif sans:
            tls_values.append(str(sans))

    explicit_candidates = header_values + [server_banner] + dns_values + tls_values

    for provider_name, indicators in PROVIDER_INDICATORS.items():
        matched = []
        for header in indicators.get("headers", []):
            if header.lower() in header_names:
                matched.append(f"Header {header} observed")
        for header_value in indicators.get("header_values", []):
            if any(_contains_explicit_provider_token(value, header_value) for value in header_values) or _contains_explicit_provider_token(server_banner, header_value):
                matched.append(f"Header value contains {header_value}")
        for cookie_name in indicators.get("cookies", []):
            if any(cookie_name in name for name in cookie_names):
                matched.append(f"Cookie {cookie_name} observed")
        for dns_keyword in indicators.get("dns_keywords", []):
            if any(_contains_explicit_provider_token(value, dns_keyword) for value in dns_values) or _contains_explicit_provider_token(server_banner, dns_keyword) or any(_contains_explicit_provider_token(value, dns_keyword) for value in tls_values):
                matched.append(f"DNS/CNAME/TLS contains {dns_keyword}")
        for cname_keyword in indicators.get("cname_keywords", []):
            if any(_contains_explicit_provider_token(value, cname_keyword) for value in dns_values) or _contains_explicit_provider_token(server_banner, cname_keyword) or any(_contains_explicit_provider_token(value, cname_keyword) for value in tls_values):
                matched.append(f"DNS/CNAME/TLS contains {cname_keyword}")
        if matched:
            providers.append({"provider": provider_name, "category": "CDN/WAF", "confidence": "High", "matched_evidence": matched})
            evidence.extend(matched)

    if providers:
        return {"providers": providers, "evidence": evidence, "reverse_proxy_indicator": "Possible" if any([fingerprint.get("reverse_proxy_detected"), fingerprint.get("reverse_proxy")]) else "Not Detected"}

    if fingerprint.get("reverse_proxy_detected") or any(token in " ".join(header_values).lower() for token in ["x-forwarded-for", "x-real-ip", "via", "cf-ray", "x-cache"]):
        return {"providers": [], "evidence": ["Generic reverse proxy behavior observed"], "reverse_proxy_indicator": "Possible"}

    return {"providers": [], "evidence": [], "reverse_proxy_indicator": "Not Detected"}


def _build_etree_context(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    fingerprint = fingerprint or {}
    headers = _collect_etree_headers(fingerprint)
    normalized_headers = {name.lower(): value for name, value in headers.items()}
    http_response_observed = _etree_http_response_observed(fingerprint, headers)

    server_header = str(fingerprint.get("server_banner") or fingerprint.get("banner") or "").strip()
    server_version = str(fingerprint.get("server_version") or fingerprint.get("version") or "").strip()

    framework = ""
    if _has_value(fingerprint.get("framework")):
        framework = str(fingerprint.get("framework")).strip()
    elif isinstance(fingerprint.get("frameworks"), list) and fingerprint.get("frameworks"):
        framework = str(fingerprint.get("frameworks")[0]).strip()
    elif _has_value(fingerprint.get("technologies")):
        tech = fingerprint.get("technologies")
        if isinstance(tech, list):
            framework = str(tech[0]).strip()
        else:
            framework = str(tech).strip()

    tls_version = ""
    if _has_value(fingerprint.get("tls_version")):
        tls_version = str(fingerprint.get("tls_version")).strip()
    elif _has_value(fingerprint.get("tls_protocol")):
        tls_version = str(fingerprint.get("tls_protocol")).strip()
    elif _has_value(fingerprint.get("tls")):
        tls_version = str(fingerprint.get("tls")).strip()
    elif isinstance(fingerprint.get("tls_certificate"), dict):
        tls_version = str(fingerprint.get("tls_certificate").get("version") or "").strip()

    waf = ""
    if fingerprint.get("waf_detected"):
        waf = str(
            fingerprint.get("waf")
            or fingerprint.get("waf_name")
            or fingerprint.get("waf_vendor")
            or "Detected"
        ).strip()
    elif _has_value(fingerprint.get("waf")):
        waf = str(fingerprint.get("waf")).strip()
    elif _has_value(fingerprint.get("waf_name")):
        waf = str(fingerprint.get("waf_name")).strip()
    elif _has_value(fingerprint.get("waf_vendor")):
        waf = str(fingerprint.get("waf_vendor")).strip()

    provider_summary = _detect_provider_indicators(fingerprint)
    provider_evidence = provider_summary.get("providers", [])
    reverse_proxy_indicator = provider_summary.get("reverse_proxy_indicator", "Not Detected")

    hsts_raw = normalized_headers.get("strict-transport-security")
    csp_raw = normalized_headers.get("content-security-policy")
    hsts_present = bool(hsts_raw)
    csp_present = bool(csp_raw)

    observed_facts = []
    if _has_value(server_header):
        observed_facts.append(f"Server Header: {server_header}")
    else:
        observed_facts.append("Server Header: Hidden/Unknown")

    if _has_value(framework):
        observed_facts.append(f"Framework: {framework}")

    if _has_value(tls_version):
        observed_facts.append(f"TLS: {tls_version}")

    observed_facts.append("HSTS: Present" if hsts_present else "HSTS: Missing" if http_response_observed else "HSTS: Unknown (no HTTP response evidence)")
    observed_facts.append("CSP: Present" if csp_present else "CSP: Missing" if http_response_observed else "CSP: Unknown (no HTTP response evidence)")

    if _has_value(waf):
        observed_facts.append(f"WAF: {waf}")

    if provider_evidence:
        observed_facts.append("Provider: " + ", ".join(item["provider"] for item in provider_evidence))

    if _has_value(server_version):
        observed_facts.append(f"Version: {server_version}")

    return {
        "server_header": server_header,
        "server_version": server_version,
        "framework": framework,
        "tls_version": tls_version,
        "waf": waf,
        "hsts_present": hsts_present,
        "csp_present": csp_present,
        "http_response_observed": http_response_observed,
        "missing_security_headers": sum(
            1
            for header in [
                "strict-transport-security",
                "content-security-policy",
                "x-frame-options",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
            ]
            if header not in normalized_headers
        ) if http_response_observed else None,
        "banner_hidden": not _has_value(server_header),
        "tls_modern": "1.3" in tls_version.lower() if _has_value(tls_version) else False,
        "version_observed": _has_value(server_version),
        "framework_detected": _has_value(framework),
        "cdn_proxy_detected": bool(provider_evidence) or reverse_proxy_indicator == "Possible",
        "reverse_proxy_indicator": reverse_proxy_indicator,
        "provider_summary": provider_summary,
        "observed_facts": observed_facts,
    }


def _evaluate_etree_conditions(context: Dict[str, Any]) -> Dict[str, Any]:
    http_observed = bool(context.get("http_response_observed", False))
    return {
        "hsts_present": bool(context.get("hsts_present", False)),
        "hsts_missing": http_observed and not bool(context.get("hsts_present", False)),
        "csp_present": bool(context.get("csp_present", False)),
        "csp_missing": http_observed and not bool(context.get("csp_present", False)),
        "waf_detected": bool(context.get("waf")),
        "banner_hidden": bool(context.get("banner_hidden", False)),
        "missing_security_headers": context.get("missing_security_headers") is not None and context.get("missing_security_headers") > 0,
        "tls_modern": bool(context.get("tls_modern", False)),
        "version_observed": bool(context.get("version_observed", False)),
        "version_hidden": not bool(context.get("version_observed", False)),
        "framework_detected": bool(context.get("framework_detected", False)),
        "cdn_proxy_detected": bool(context.get("cdn_proxy_detected", False)),
    }


def _evaluate_etree_rules(context: Dict[str, Any]) -> List[Dict[str, Any]]:
    conditions = _evaluate_etree_conditions(context)
    results = []
    for rule in ETRE_RULES:
        if not isinstance(rule, dict):
            continue
        if conditions.get(rule.get("condition_key")):
            reason = str(rule.get("reason") or rule.get("interpretation") or rule.get("name") or "Evidence matched an ETRE rule.").strip()
            recommendation = str(rule.get("recommendation") or "Review the observed evidence and verify the relevant control.").strip()
            impact = str(rule.get("impact") or "The observed condition may influence interpretation and prioritization.").strip()
            results.append({
                "rule_id": rule["id"],
                "rule_name": rule.get("name", ""),
                "interpretation": rule["interpretation"],
                "confidence": rule["confidence"],
                "reason": reason,
                "evidence_used": list(rule.get("required_fields", [])),
                "recommendation": recommendation,
                "impact": impact,
            })
    return results


def build_evidence_transition_reasoning_report(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    context = _build_etree_context(fingerprint)
    interpretations = _evaluate_etree_rules(context)

    reason_trace = []
    interpretation_confidence = []
    for item in interpretations:
        reason_trace.append({
            "rule_id": item["rule_id"],
            "reason": item["reason"],
            "evidence_used": item["evidence_used"],
            "interpretation": item["interpretation"],
            "recommendation": item.get("recommendation", ""),
            "impact": item.get("impact", ""),
        })
        interpretation_confidence.append({
            "rule_id": item["rule_id"],
            "confidence": item["confidence"],
        })

    return {
        "observed_facts": context.get("observed_facts", []),
        "rule_interpretations": interpretations,
        "interpretation_confidence": interpretation_confidence,
        "reason_trace": reason_trace,
    }


def build_evidence_timeline(events: List[Dict[str, Any]]) -> List[str]:
    """
    Convert sequential evidence events into a textual timeline.

    Each event expected to contain 'step' or 'action' keys.
    Returns ordered list of timeline steps.
    """
    timeline = []
    for ev in events:
        label = ev.get("step") or ev.get("action") or ev.get("name") or str(ev)
        timeline.append(str(label))
    return timeline


def analyze_conflicts(evidence_map: Dict[str, Any]) -> Dict[str, Any]:
    """
    Detect conflicting evidence only when the indicators are genuinely contradictory.

    Returns a dict with 'conflict_detected': bool and possible causes.
    """
    conflicts = []
    server = str(evidence_map.get("server", "")).lower()
    cookie = str(evidence_map.get("cookie_technology", "")).lower()
    html = str(evidence_map.get("html_technology", "")).lower()

    techs = {"server": server, "cookie": cookie, "html": html}
    non_empty = {k: v for k, v in techs.items() if v}

    def is_non_conflicting(token: str) -> bool:
        token = _normalize_technology_token(token)
        if not token:
            return True
        if any(item in token for item in ["cloudflare", "cdn", "proxy", "edge", "next", "node", "laravel", "django", "wordpress", "drupal"]):
            return True
        return False

    def has_real_conflict(server_token: str, html_token: str) -> bool:
        server_token = _normalize_technology_token(server_token)
        html_token = _normalize_technology_token(html_token)
        if not server_token or not html_token:
            return False
        if is_non_conflicting(server_token) or is_non_conflicting(html_token):
            return False
        if server_token == html_token:
            return False
        conflict_pairs = [
            ("apache", "iis"),
            ("php", "asp.net"),
            ("nginx", "iis"),
        ]
        return (server_token, html_token) in conflict_pairs or (html_token, server_token) in conflict_pairs

    if len(non_empty) >= 2:
        if has_real_conflict(server, cookie) or has_real_conflict(server, html) or has_real_conflict(cookie, html):
            conflicts.append("Evidence Conflict Detected")
            conflicts.append("Contradictory server/framework indicators across layers")

    if conflicts:
        return {
            "conflict_detected": True,
            "conflicts": conflicts,
            "observed": techs,
            "status": "Conflict detected",
        }

    return {
        "conflict_detected": False,
        "conflicts": [],
        "observed": techs,
        "status": "No direct conflict detected",
    }


def false_positive_guard(evidence_confidence: float, cve_list: List[Dict[str, Any]]) -> Tuple[bool, str]:
    """
    Determine whether mapping CVEs is safe given evidence confidence.

    - evidence_confidence: 0-100
    - cve_list: list of CVE dicts

    Returns (allow_mapping, message)
    """
    if evidence_confidence < 40:
        return False, "Evidence insufficient to confidently map vulnerabilities."

    if not cve_list:
        return False, "No CVEs available to map."

    return True, "Evidence sufficient to map CVEs."


def patch_priority_summary(cve_list: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Classify only target-attributable CVEs into patch priority buckets.
    """
    buckets = {
        "Patch Immediately": [],
        "Patch Within 7 Days": [],
        "Patch Within 30 Days": [],
        "Monitor": [],
        "Needs Review (CVSS Unknown)": [],
    }

    for c in cve_list or []:
        applicability = str(c.get("applicability", "")).strip().lower()
        if applicability not in {"target-attributable", "target attributable", "target"}:
            continue
        score = _coerce_numeric(c.get("score"), None)
        score = score if score is not None and math.isfinite(score) and 0.0 <= score <= 10.0 else None
        exploit = c.get("exploit_available") is True
        cisa = c.get("cisa_kev") is True

        if cisa or exploit or (score is not None and score >= 9.0):
            buckets["Patch Immediately"].append(c)
        elif score is None:
            buckets["Needs Review (CVSS Unknown)"].append(c)
        elif score >= 7.0:
            buckets["Patch Within 7 Days"].append(c)
        elif score >= 4.0:
            buckets["Patch Within 30 Days"].append(c)
        else:
            buckets["Monitor"].append(c)

    summary = {k: len(v) for k, v in buckets.items()}
    target_count = sum(1 for c in cve_list or [] if str(c.get("applicability", "")).strip().lower() in {"target-attributable", "target attributable", "target"})
    note = (
        "No target-attributable CVEs confirmed. Reference CVE intelligence is not used for patch priority."
        if target_count == 0
        else "Patch priority uses only target-attributable CVEs."
    )
    return {"buckets": buckets, "summary": summary, "note": note}


def _normalize_evidence_text(value: Any) -> str:
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()


def _get_primary_detected_technology(fingerprint: Dict[str, Any]) -> str:
    for value in (
        fingerprint.get("technology"),
        fingerprint.get("technology_guess"),
        fingerprint.get("technologies"),
        fingerprint.get("framework"),
        fingerprint.get("frameworks"),
    ):
        candidates = value if isinstance(value, (list, tuple)) else [value]
        for candidate in candidates:
            technology = _known_technology_value(candidate)
            if technology:
                return technology
    return ""


def _build_evidence_matrix_rows(
    fingerprint: Dict[str, Any],
    evidence: Dict[str, Any],
) -> Dict[str, Any]:
    detected_technology = _get_primary_detected_technology(fingerprint)
    detected_token = _extract_technology_token(detected_technology).lower()

    source_values = [
        (
            "Server Header",
            str(
                fingerprint.get("server_banner")
                or fingerprint.get("banner")
                or evidence.get("server_header")
                or ""
            ).strip(),
        ),
        (
            "TLS Certificate",
            " ".join(
                str(
                    fingerprint.get("tls_certificate", {}).get(key, "")
                    or ""
                ).strip()
                for key in [
                    "subject",
                    "issuer",
                    "common_name",
                    "serialNumber",
                ]
            ).strip(),
        ),
        ("Cookie", str(evidence.get("set_cookie") or "").strip()),
        (
            "HTML",
            " ".join(
                [
                    str(evidence.get("html_text") or ""),
                    str(evidence.get("html_comments") or ""),
                    str(evidence.get("page_title") or ""),
                ]
            ).strip(),
        ),
        ("Meta Generator", str(evidence.get("meta_generator") or "").strip()),
        (
            "Redirect Chain",
            str(
                evidence.get("redirect_chain")
                or fingerprint.get("redirect_chain")
                or ""
            ).strip(),
        ),
        (
            "Raw Socket / Nmap",
            str(
                fingerprint.get("raw_socket_banner")
                or (fingerprint.get("nmap_evidence") or {}).get("banner")
                or ""
            ).strip(),
        ),
    ]

    rows = []
    reliable_sources = []
    medium_sources = []
    weak_sources = []
    missing_sources = []

    for name, raw_value in source_values:
        observed = _normalize_evidence_text(raw_value)

        if name == "Raw Socket / Nmap" and (fingerprint.get("nmap_evidence") or {}).get("status") == "success" and not observed:
            rows.append(
                {
                    "Source": name,
                    "Status": "Reliable",
                    "Observation": "Nmap service/version evidence corroborates the exposed service profile.",
                }
            )
            reliable_sources.append(name)
            continue

        if not observed:
            rows.append(
                {
                    "Source": name,
                    "Status": "Missing",
                    "Observation": "Unavailable",
                }
            )
            missing_sources.append(name)
            continue

        if _is_generic_evidence_text(observed):
            rows.append(
                {
                    "Source": name,
                    "Status": "Unavailable",
                    "Observation": "Generic tracking or cookie marker; not backend technology proof.",
                }
            )
            missing_sources.append(name)
            continue

        token = _extract_technology_token(observed).lower()

        if name == "TLS Certificate" and observed and not token and bool(_normalize_evidence_text(fingerprint.get("tls_version") or fingerprint.get("tls_protocol") or fingerprint.get("tls_certificate", {}).get("version"))):
            status = "Partial"
            medium_sources.append(name)
        elif token and detected_token and token == detected_token:
            status = "Reliable"
            reliable_sources.append(name)
        elif token and detected_token and token != detected_token:
            status = "Weak"
            weak_sources.append(name)
        else:
            status = "Partial"
            medium_sources.append(name)

        rows.append(
            {
                "Source": name,
                "Status": status,
                "Observation": observed,
            }
        )

    server_header = str(
        fingerprint.get("server_banner")
        or fingerprint.get("banner")
        or evidence.get("server_header")
        or ""
    ).strip()
    tls_certificate = fingerprint.get("tls_certificate") or {}
    tls_matched = bool(
        tls_certificate.get("present")
        or any(
            _normalize_evidence_text(tls_certificate.get(key))
            for key in (
                "issuer",
                "subject",
                "serialNumber",
                "notBefore",
                "notAfter",
            )
        )
    )
    html_signature_available = bool(
        _normalize_evidence_text(evidence.get("html_text"))
        or _normalize_evidence_text(evidence.get("html_comments"))
        or _normalize_evidence_text(evidence.get("page_title"))
    )
    cookie_signature_available = bool(_normalize_evidence_text(evidence.get("set_cookie")))
    meta_generator_available = bool(_normalize_evidence_text(evidence.get("meta_generator")))
    redirect_analysis_available = bool(
        _normalize_evidence_text(evidence.get("redirect_chain"))
        or bool(evidence.get("redirect_chain_items"))
        or _normalize_evidence_text(fingerprint.get("redirect_chain"))
    )
    banner_fingerprint_available = bool(
        server_header and server_header.lower() != "hidden/unknown"
    )

    # Reliability measures the quality of reported categories; coverage is
    # reported separately so a single clean header cannot imply broad coverage.
    total_sources = len(rows)
    available_statuses = {"Reliable", "Partial", "Weak"}
    available_sources = sum(row["Status"] in available_statuses for row in rows)
    matched_sources = sum(row["Status"] == "Reliable" for row in rows)
    quality_points = sum(
        1.0 if row["Status"] == "Reliable" else 0.5 if row["Status"] == "Partial" else 0.0
        for row in rows
        if row["Status"] in available_statuses
    )
    reliability_pct = round((quality_points / available_sources) * 100, 2) if available_sources else None
    coverage_pct = round((available_sources / total_sources) * 100, 2) if total_sources else 0.0

    if reliability_pct is None:
        reliability_level = "Unknown"
    elif reliability_pct >= 80:
        reliability_level = "High"
    elif reliability_pct >= 60:
        reliability_level = "Medium"
    else:
        reliability_level = "Low"

    explanation = (
        f"The detected technology is supported by {len(reliable_sources)} reliable evidence category(s). "
        f"{len(medium_sources)} medium source(s) provide broader confirmation. "
        f"{len(weak_sources)} weak source(s) report conflicting information. "
        f"{len(missing_sources)} of {total_sources} evidence categories were missing or unavailable."
    )

    return {
        "rows": rows,
        "matched_sources": matched_sources,
        "available_sources": available_sources,
        "total_sources": total_sources,
        "coverage_pct": coverage_pct,
        "reliability_pct": reliability_pct,
        "reliability_level": reliability_level,
        "formula": "(Reliable + 0.5 * Partial) / Available evidence categories * 100; coverage reported separately",
        "reliable_sources": reliable_sources,
        "medium_sources": medium_sources,
        "weak_sources": weak_sources,
        "missing_sources": missing_sources,
        "supporting_sources": reliable_sources + medium_sources,
        "conflicting_sources": weak_sources,
        "missing_sources_list": missing_sources,
        "explanation": explanation,
    }


def evaluate_evidence_reliability(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    """
    Summarize existing collected evidence sources for explainability.

    This is a visualization-only layer and does not affect detection,
    confidence, CTCI, or attack surface calculations.
    """
    if not isinstance(fingerprint, dict):
        fingerprint = {}

    evidence = fingerprint.get("adaptive_evidence") or collect_multi_source_evidence(
        fingerprint=fingerprint
    )

    return _build_evidence_matrix_rows(fingerprint, evidence)


def _extract_technology_token(value: Any) -> str:
    text = str(value or "").lower()
    if not text.strip():
        return ""

    tokens = [
        "apache",
        "nginx",
        "litespeed",
        "cloudflare",
        "iis",
        "php",
        "asp.net",
        "wordpress",
        "django",
        "express",
        "node",
        "tomcat",
        "jetty",
        "openresty",
        "emc",
        "java",
        "golang",
    ]

    for token in tokens:
        if token in text:
            return token.title()

    return ""


def summarize_evidence_conflicts(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build an explainable evidence conflict report using already-collected data.

    This is a visualization-only component and does not influence detection,
    confidence, CTCI, or existing scoring logic.
    """
    fingerprint = fingerprint or {}
    evidence = fingerprint.get("adaptive_evidence") or collect_multi_source_evidence(
        fingerprint=fingerprint
    )

    detected_technology = _get_primary_detected_technology(fingerprint)
    detected_token = _extract_technology_token(detected_technology).lower()

    def _strong_conflict_token(value: Any) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        lowered = text.lower()
        if not lowered or _is_generic_evidence_text(text):
            return ""
        if any(provider in lowered for provider in ["cloudflare", "akamai", "cloudfront", "fastly", "stackpath", "incapsula", "imperva", "sucuri", "proxy", "cdn", "edge"]):
            return ""
        token = _extract_technology_token(text).lower()
        if token == "php" and not _has_strong_php_evidence(fingerprint, evidence):
            return ""
        if token in {"php", "apache", "nginx", "iis", "asp.net", "wordpress", "drupal", "django", "express", "node", "tomcat", "jetty", "litespeed"}:
            return token
        return ""

    source_definitions = [
        (
            "Header",
            str(
                fingerprint.get("server_banner")
                or fingerprint.get("banner")
                or evidence.get("server_header")
                or ""
            ).strip(),
        ),
        (
            "TLS",
            " ".join(
                str(
                    fingerprint.get("tls_certificate", {}).get(key, "")
                    or ""
                ).strip()
                for key in ["subject", "issuer", "common_name", "serialNumber"]
            ).strip(),
        ),
        ("Cookies", str(evidence.get("set_cookie") or "").strip()),
        (
            "HTML",
            " ".join(
                [
                    str(evidence.get("html_text") or ""),
                    str(evidence.get("html_comments") or ""),
                    str(evidence.get("page_title") or ""),
                ]
            ).strip(),
        ),
        ("Meta", str(evidence.get("meta_generator") or "").strip()),
        (
            "Redirect",
            str(evidence.get("redirect_chain") or fingerprint.get("redirect_chain") or "").strip(),
        ),
        (
            "Banner",
            str(
                fingerprint.get("raw_socket_banner")
                or fingerprint.get("server_banner")
                or fingerprint.get("banner")
                or ""
            ).strip(),
        ),
    ]

    conflict_rows = []
    supporting_sources = []
    conflicting_sources = []
    missing_sources = []
    unique_tokens = set()

    for name, value in source_definitions:
        observed = value if value else "Unavailable"
        token = _strong_conflict_token(value)

        if not value:
            missing_sources.append(name)
            conflict_flag = "NO"
        elif token and detected_token and token != detected_token:
            conflicting_sources.append(name)
            unique_tokens.add(token.title())
            conflict_flag = "YES"
        else:
            supporting_sources.append(name)
            if token:
                unique_tokens.add(token.title())
            conflict_flag = "NO"

        conflict_rows.append({
            "Source": name,
            "Observed": observed,
            "Conflict": conflict_flag,
        })

    conflict_detected = len({
        token for token in unique_tokens
        if token not in ("", "Unknown", "Unavailable")
    }) > 1
    report_status = "CONFLICT DETECTED" if conflict_detected else "CONSISTENT"

    return {
        "status": report_status,
        "conflict_detected": conflict_detected,
        "rows": conflict_rows,
        "unique_tokens": sorted(unique_tokens),
        "supporting_sources": supporting_sources,
        "conflicting_sources": conflicting_sources,
        "missing_sources": missing_sources,
    }


def build_confidence_explanation(fingerprint: Dict[str, Any], evidence: Dict[str, Any] = None) -> Dict[str, Any]:
    fingerprint = fingerprint or {}
    evidence = evidence or fingerprint.get("adaptive_evidence") or collect_multi_source_evidence(
        fingerprint=fingerprint
    )

    raw_confidence_value = fingerprint.get("confidence_score")
    if raw_confidence_value is None:
        raw_confidence_value = fingerprint.get("technology_confidence")
    confidence_value = float(raw_confidence_value) if raw_confidence_value is not None else 0.0

    def _has_value(value: Any) -> bool:
        return bool(str(value or "").strip()) and str(value or "").strip().lower() not in ("hidden/unknown", "none", "unavailable", "unknown")

    def _source_detail(source: str) -> str:
        if source == "Server Header":
            return str(
                fingerprint.get("server_banner")
                or fingerprint.get("banner")
                or evidence.get("server_header")
                or ""
            ).strip()
        if source == "TLS Certificate":
            tls = fingerprint.get("tls_certificate") or {}
            return str(tls.get("subject") or tls.get("issuer") or "").strip()
        if source == "HTML Metadata":
            return str(
                evidence.get("meta_generator")
                or evidence.get("page_title")
                or evidence.get("html_comments")
                or evidence.get("html_text")
                or ""
            ).strip()
        if source == "Cookies":
            return str(evidence.get("set_cookie") or "").strip()
        if source == "Redirect Chain":
            return str(
                evidence.get("redirect_chain")
                or fingerprint.get("redirect_chain")
                or ""
            ).strip()
        if source == "Meta Generator":
            return str(evidence.get("meta_generator") or "").strip()
        return ""

    def _is_meaningful_backend_signal(source: str, observed: str) -> bool:
        if not _has_value(observed):
            return False
        lowered = str(observed).lower()
        if source == "Server Header":
            if any(token in lowered for token in ["cloudflare", "akamai", "cloudfront", "fastly", "stackpath", "sucuri", "imperva", "incapsula", "netlify", "vercel"]):
                return False
            return bool(re.search(r"\b(php|nginx|apache|iis|asp\.net|wordpress|drupal|django|express|node|tomcat|jetty|litespeed|openresty)\b", lowered))
        if source == "HTML Metadata":
            if any(marker in lowered for marker in ["google", "gtm", "googletagmanager", "csrftoken", "csrf", "xsrf", "analytics", "tracking"]):
                return False
            return bool(re.search(r"\b(php|nginx|apache|iis|asp\.net|wordpress|drupal|django|express|node|tomcat|jetty|litespeed|openresty)\b", lowered))
        if source == "Cookies":
            if any(marker in lowered for marker in ["csrftoken", "csrf", "xsrf", "gtm", "google", "analytics", "tracking"]):
                return False
            return "phpsessid" in lowered
        if source == "TLS Certificate":
            return False
        if source == "Redirect Chain":
            return bool(re.search(r"\b(php|nginx|apache|iis|asp\.net|wordpress|drupal|django|express|node|tomcat|jetty|litespeed|openresty)\b", lowered))
        if source == "Meta Generator":
            return bool(re.search(r"\b(php|nginx|apache|iis|asp\.net|wordpress|drupal|django|express|node|tomcat|jetty|litespeed|openresty)\b", lowered))
        return False

    rows = []
    for source in (
        "Server Header", "TLS Certificate", "HTML Metadata", "Cookies",
        "Redirect Chain", "Meta Generator",
    ):
        observed = _source_detail(source)
        if source == "Cookies" and _has_value(observed):
            status = "Observed" if _is_meaningful_backend_signal(source, observed) else "Ignored"
            observed_value = observed or "Unavailable"
        elif _is_meaningful_backend_signal(source, observed):
            status = "Observed"
            observed_value = observed
        else:
            status = "Ignored" if _has_value(observed) else "Unavailable"
            observed_value = observed or "Unavailable"

        rows.append({
            "Source": source,
            "Contribution": "Not included",
            "Status": status,
            "Observed": observed_value,
        })

    provider_summary = _detect_provider_indicators(fingerprint)
    provider_names = [item.get("provider") for item in provider_summary.get("providers", []) if item.get("provider")]
    if provider_names:
        rows.append({
            "Source": "CDN/Proxy",
            "Contribution": "Not included",
            "Status": "Observed",
            "Observed": ", ".join(provider_names),
        })

    return {
        "current_confidence": confidence_value,
        "confidence_type": "heuristic, not empirically calibrated",
        "rows": rows,
        "final_confidence": confidence_value,
        "note": (
            "These rows describe observations and do not contribute points. The existing deterministic "
            "heuristic is capped at 100 and adds: exposed banner +20; known version +15; technologies "
            "up to +25 (8 each); frameworks up to +15 (7 each); WAF +10; CDN +8; reverse proxy +5; "
            "TLS certificate +7; advanced headers up to +10 (2 each); detection methods up to +10 (1 each). "
            "Because several terms can come from the same response, this percentage is not a calibrated "
            "probability or a count of independent evidence sources."
        ),
    }


def build_validation_recommendation(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    fingerprint = fingerprint or {}
    evidence = fingerprint.get("adaptive_evidence") or collect_multi_source_evidence(
        fingerprint=fingerprint
    )

    fields = [
        ("Header", fingerprint.get("server_banner") or fingerprint.get("banner") or evidence.get("server_header")),
        ("TLS", fingerprint.get("tls_certificate") and fingerprint.get("tls_certificate").get("present") and "Present" or None),
        ("Cookie", evidence.get("set_cookie")),
        ("HTML", evidence.get("html_text") or evidence.get("html_comments")),
        ("Meta", evidence.get("meta_generator")),
        ("Redirect", evidence.get("redirect_chain") or fingerprint.get("redirect_chain")),
    ]

    detected = [name for name, value in fields if bool(str(value or "").strip())]
    missing = [name for name, value in fields if not bool(str(value or "").strip())]
    evidence_count = len(detected)

    conflict_report = summarize_evidence_conflicts(fingerprint)
    if conflict_report.get("conflict_detected"):
        recommendation = "Manual Verification Recommended"
        reason = "Evidence conflict exists across multiple sources."
    elif evidence_count >= 3:
        recommendation = "Strong Evidence Finding"
        reason = "Three or more independent evidence sources agree."
    elif evidence_count == 2:
        recommendation = "Medium Confidence Finding"
        reason = "Two independent evidence sources agree."
    elif evidence_count == 1:
        recommendation = "Low Confidence Finding"
        reason = "Only one weak evidence source is available."
    else:
        recommendation = "Insufficient Evidence"
        reason = "No usable evidence source was available to support a finding."

    return {
        "recommendation": recommendation,
        "reason": reason,
        "evidence_count": evidence_count,
        "missing_sources": missing,
    }


def _normalize_ptsi_token(value: Any) -> str:
    if value is None:
        return ""
    token = _normalize_technology_token(value)
    return token.title() if token else ""


def _collect_ptsi_tokens(fingerprint: Dict[str, Any], evidence: Dict[str, Any]) -> Dict[str, str]:
    # PTSI only accepts explicitly provenance-tagged passive observations.
    # HTTP/TLS handshakes, raw sockets, and Nmap are active collection and must
    # never silently enter this passive score.
    passive = fingerprint.get("passive_evidence") or {}
    if isinstance(passive, list):
        items = ((str(index), item) for index, item in enumerate(passive))
    elif isinstance(passive, dict):
        items = passive.items()
    else:
        return {}

    tokens = {}
    for _name, item in items:
        if not isinstance(item, dict) or str(item.get("collection_mode", "")).lower() != "passive":
            continue
        source_id = str(item.get("source_id") or "").strip()
        token = _normalize_ptsi_token(item.get("technology") or item.get("value"))
        if token and source_id:
            tokens[source_id] = token
    return tokens


def _calculate_ptsi_source_agreement(fingerprint: Dict[str, Any], evidence: Dict[str, Any]) -> Optional[int]:
    tokens = _collect_ptsi_tokens(fingerprint, evidence)
    if not tokens:
        return None

    frequency = {}
    for token in tokens.values():
        frequency[token] = frequency.get(token, 0) + 1

    top_count = max(frequency.values())
    agreement = int(round((top_count / len(tokens)) * 100))
    return max(0, min(100, agreement))


def _calculate_ptsi_evidence_completeness(fingerprint: Dict[str, Any], evidence: Dict[str, Any]) -> int:
    tokens = _collect_ptsi_tokens(fingerprint, evidence)
    # Completeness is the fraction of three passive observations supplied by
    # the caller. This is an explicit design choice, not an empirically derived baseline.
    completeness = int(round(min(len(tokens), 3) / 3 * 100))
    return max(0, min(100, completeness))


def _calculate_ptsi_evidence_consistency(fingerprint: Dict[str, Any], evidence: Dict[str, Any]) -> Optional[int]:
    tokens = list(_collect_ptsi_tokens(fingerprint, evidence).values())
    if not tokens:
        return None

    frequency = {}
    for token in tokens:
        frequency[token] = frequency.get(token, 0) + 1

    top_count = max(frequency.values())
    consistency = int(round((top_count / len(tokens)) * 100))
    return max(0, min(100, consistency))


def _calculate_ptsi_detection_stability(
    fingerprint: Dict[str, Any], evidence: Dict[str, Any]
) -> Optional[int]:
    # Collection methods and request attempts are not repeated detections.
    # Require two distinct observation groups before assigning stability.
    tokens = list(_collect_ptsi_tokens(fingerprint, evidence).values())
    if len(tokens) < 2:
        return None
    counts = {}
    for token in tokens:
        counts[token] = counts.get(token, 0) + 1
    return int(round(max(counts.values()) / len(tokens) * 100))


def _classify_ptsi_score(score: int) -> str:
    if score >= 90:
        return "Excellent Stability"
    if score >= 75:
        return "High Stability"
    if score >= 60:
        return "Moderate Stability"
    if score >= 40:
        return "Low Stability"
    return "Very Low Stability"


def _build_ptsi_explanation(
    score: int,
    agreement: int,
    completeness: int,
    consistency: int,
    stability: int,
) -> str:
    if score >= 75:
        return (
            "The available evidence groups show strong agreement and coverage. PTSI is a provisional stability "
            "heuristic and does not establish independent confirmation or threat severity."
        )
    if score >= 60:
        return (
            "Passive evidence is generally consistent, but some sources or detection layers show minor "
            "variation. Interpret technology stability with moderate confidence."
        )
    if score >= 40:
        return (
            "The available evidence groups do not fully agree or provide limited coverage. "
            "Technology stability is low and should be interpreted carefully."
        )
    return (
        "Passive evidence is unstable or incomplete, with conflicting source groups or limited coverage. "
            "Technology attribution stability is very low."
    )


def _build_ptsi_research_notes(
    score: int,
    agreement: int,
    completeness: int,
    consistency: int,
    stability: int,
) -> Dict[str, str]:
    strength = (
        "The available evidence groups agree on the same technology signal."
        if agreement >= 75 and consistency >= 70
        else "Some passive sources provide supporting evidence even if agreement is not complete."
    )
    weakness = (
        "Disagreeing passive sources or inconsistent detections reduce evidence stability."
        if agreement < 75 or consistency < 60
        else "Evidence completeness may still be improved by additional passive source collection."
    )
    return {
        "ptsi_reason": (
            "PTSI evaluates stability across grouped passive observations without measuring threat or severity. "
            "Repeated fields from one HTTP response count as one observation group."
        ),
        "ptsi_interpretation": _classify_ptsi_score(score),
        "ptsi_strength": strength,
        "ptsi_weakness": weakness,
    }


def build_passive_threat_stability_index(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    fingerprint = fingerprint or {}
    evidence = fingerprint.get("adaptive_evidence") or collect_multi_source_evidence(
        fingerprint=fingerprint
    )

    agreement = _calculate_ptsi_source_agreement(fingerprint, evidence)
    completeness = _calculate_ptsi_evidence_completeness(fingerprint, evidence)
    consistency = _calculate_ptsi_evidence_consistency(fingerprint, evidence)
    stability = _calculate_ptsi_detection_stability(fingerprint, evidence)

    if agreement is None or consistency is None or stability is None:
        score = None
        classification = "Insufficient Evidence"
        explanation = (
            "PTSI is unavailable because fewer than two distinct passive technology-bearing evidence groups "
            "were collected. Missing observations are not treated as disagreement."
        )
        research_notes = {
            "ptsi_reason": "PTSI needs at least two distinct passive technology-bearing evidence groups to assess stability.",
            "ptsi_interpretation": classification,
            "ptsi_strength": "No stability conclusion is available from the collected evidence.",
            "ptsi_weakness": "Collect another independent evidence group before interpreting technology stability.",
        }
    else:
        score = int(round(
            agreement * 0.40
            + completeness * 0.25
            + consistency * 0.20
            + stability * 0.15
        ))
        score = max(0, min(100, score))
        classification = _classify_ptsi_score(score)
        explanation = _build_ptsi_explanation(score, agreement, completeness, consistency, stability)
        research_notes = _build_ptsi_research_notes(score, agreement, completeness, consistency, stability)

    return {
        "status": "complete" if score is not None else "insufficient_evidence",
        "score": score,
        "classification": classification,
        "agreement": agreement,
        "completeness": completeness,
        "consistency": consistency,
        "stability": stability,
        "components": [
            {
                "Component": "Source Agreement",
                "Weight": "0.40",
                "Contribution": round(agreement * 0.40, 2) if agreement is not None else None,
                "Score": agreement,
            },
            {
                "Component": "Evidence Completeness",
                "Weight": "0.25",
                "Contribution": round(completeness * 0.25, 2) if score is not None else None,
                "Score": completeness,
            },
            {
                "Component": "Evidence Consistency",
                "Weight": "0.20",
                "Contribution": round(consistency * 0.20, 2) if consistency is not None else None,
                "Score": consistency,
            },
            {
                "Component": "Detection Stability",
                "Weight": "0.15",
                "Contribution": round(stability * 0.15, 2) if stability is not None else None,
                "Score": stability,
            },
        ],
        "calculation_notes": (
            "PTSI = round(0.40*agreement + 0.25*completeness + 0.20*consistency + 0.15*stability). "
            "Only observations explicitly supplied in passive_evidence with collection_mode='passive' are eligible; "
            "HTTP probes, TLS handshakes, raw sockets, and Nmap are excluded. Completeness uses three observations "
            "as its denominator, and stability requires at least two eligible groups. Missing groups lower completeness "
            "but are not treated as conflicting signals. "
            "The result is rounded to an integer and is not scientifically calibrated. A final score is unavailable "
            "when a required evidence group is missing."
        ),
        "explanation": explanation,
        "research_notes": research_notes,
    }


# =====================================================================
# FEATURE 8: RESEARCH DASHBOARD
# =====================================================================
def build_research_dashboard(analysis_state: Dict[str, Any]) -> Dict[str, Any]:
    """
    Build a comprehensive research dashboard containing all key metrics.

    Expected analysis_state keys:
    - ctci_score: float (0-100)
    - attack_surface_score: float (0-100)
    - avg_cvss: float (0-10)
    - critical_cve_count: int
    - exploit_availability_pct: float (0-100)
    - tech_confidence: float (0-100)
    - evidence_reliability: float (0-100)
    - scan_reliability: float (0-100)
    - cve_list: list
    - fingerprint: dict

    Returns dict with all dashboard metrics properly formatted.
    """
    # Extract metrics with safe defaults
    ctci_status = str(analysis_state.get("ctci_status", "complete")).lower()
    ctci_value = _coerce_numeric(analysis_state.get("ctci_score"), None)
    ctci = float(ctci_value) if ctci_value is not None else None
    attack_surface_value = analysis_state.get("attack_surface_score")
    attack_surface = _coerce_numeric(attack_surface_value, None)
    if (
        isinstance(attack_surface_value, bool)
        or attack_surface is None
        or not math.isfinite(attack_surface)
        or not 0.0 <= attack_surface <= 100.0
    ):
        attack_surface = None
    avg_cvss = _coerce_numeric(analysis_state.get("avg_cvss"), None)
    if avg_cvss is None:
        avg_cvss = _average_cvss(analysis_state.get("cve_list") or [])
    else:
        avg_cvss = float(avg_cvss)
    critical_value = _coerce_numeric(analysis_state.get("critical_cve_count"), None)
    critical_count = int(critical_value) if critical_value is not None else None
    exploit_pct = _coerce_numeric(analysis_state.get("exploit_availability_pct"), None)
    tech_conf = _coerce_numeric(analysis_state.get("tech_confidence"), None)
    evidence_rel = _coerce_numeric(analysis_state.get("evidence_reliability"), None)
    scan_rel = _coerce_numeric(analysis_state.get("scan_reliability"), None)
    cve_list = analysis_state.get("cve_list") or []
    fingerprint = analysis_state.get("fingerprint") or {}

    target_attributable = [item for item in cve_list if str(item.get("applicability", "")).strip().lower() in {"target-attributable", "target attributable", "target"}]
    reference_cves = [item for item in cve_list if str(item.get("applicability", "")).strip().lower() in {"reference", "reference-only", "reference only"}]
    unclassified_cves = [item for item in cve_list if item not in target_attributable and item not in reference_cves]
    target_cvss_scores = [
        value for item in target_attributable
        if (value := _coerce_numeric(item.get("score"), None)) is not None and 0.0 <= value <= 10.0
    ]
    target_avg_cvss = round(sum(target_cvss_scores) / len(target_cvss_scores), 2) if target_cvss_scores else None
    target_critical_count = sum(1 for value in target_cvss_scores if value >= 9.0) if target_cvss_scores else None

    pps = patch_priority_summary(cve_list)
    patch_summary = pps.get("summary", {})

    dashboard = {
        "metrics": {
            "ctci": round(ctci, 2) if ctci is not None else None,
            "ctci_status": ctci_status,
            "attack_surface": round(attack_surface, 2) if attack_surface is not None else None,
            "attack_surface_status": "available" if attack_surface is not None else "unavailable",
            "avg_cvss": target_avg_cvss,
            "critical_cves": target_critical_count,
            "exploit_availability_pct": round(exploit_pct, 2) if exploit_pct is not None else None,
            "total_cves": len(cve_list),
            "target_attributable_cves": len(target_attributable),
            "reference_cves": len(reference_cves),
            "unclassified_cves": len(unclassified_cves),
            "critical_target_cves": target_critical_count,
        },
        "reliability": {
            "technology_confidence": round(tech_conf, 2) if tech_conf is not None else None,
            "evidence_reliability": round(evidence_rel, 2) if evidence_rel is not None else None,
            "scan_reliability": round(scan_rel, 2) if scan_rel is not None else None,
            "evidence_validation": build_validation_recommendation(fingerprint),
        },
        "evidence_reliability_matrix": evaluate_evidence_reliability(fingerprint),
        "evidence_conflict_report": summarize_evidence_conflicts(fingerprint),
        "confidence_explanation": build_confidence_explanation(fingerprint),
        "patch_priorities": patch_summary,
        "threat_status": {
            "ctci_level": _threat_level_from_ctci(ctci) if ctci_status == "complete" and ctci is not None else "Provisional" if ctci is not None else "Incomplete",
            "attack_surface_level": _exposure_level_from_score(attack_surface) if attack_surface is not None else "Unknown",
        }
    }

    return dashboard


def _threat_level_from_ctci(score: float) -> str:
    """Map CTCI score to threat level."""
    if score < 20:
        return "Very Low"
    elif score < 40:
        return "Low"
    elif score < 60:
        return "Medium"
    elif score < 80:
        return "High"
    else:
        return "Critical"


def _exposure_level_from_score(score: float) -> str:
    """Map attack surface score to exposure level."""
    if score < 20:
        return "Minimal"
    elif score < 40:
        return "Low"
    elif score < 60:
        return "Moderate"
    elif score < 80:
        return "High"
    else:
        return "Critical"


# =====================================================================
# FEATURE 9: RESEARCH CONTRIBUTION PANEL HELPERS
# =====================================================================
def explain_evidence_collection(fingerprint: Dict[str, Any]) -> Dict[str, Any]:
    """
    Explain how evidence was collected across all detection layers.

    Returns explanation of evidence collection methodology.
    """
    explanation = {
        "title": "Evidence Collection Methodology",
        "layers": [
            {
                "layer": "HTTP Layer",
                "description": "Detection via HTTP headers, response codes, server banners",
                "evidence_collected": bool(fingerprint.get("server_banner") or fingerprint.get("banner")),
            },
            {
                "layer": "TLS/SSL Layer",
                "description": "Certificate inspection, cipher analysis, protocol version detection",
                "evidence_collected": bool(fingerprint.get("tls_certificate")),
            },
            {
                "layer": "HTML/Content Layer",
                "description": "HTML signature analysis, technology stack fingerprinting",
                "evidence_collected": bool(fingerprint.get("technologies") or fingerprint.get("html_signature")),
            },
            {
                "layer": "Cookie Analysis",
                "description": "Session cookie examination for technology leakage",
                "evidence_collected": bool(fingerprint.get("cookies") or fingerprint.get("cookie_analysis")),
            },
            {
                "layer": "Response Header Analysis",
                "description": "Security header presence/absence evaluation",
                "evidence_collected": bool(fingerprint.get("inspected_headers") or fingerprint.get("headers")),
            },
            {
                "layer": "HTTP Methods",
                "description": "Allowed HTTP methods detection (OPTIONS, HEAD, etc.)",
                "evidence_collected": bool(fingerprint.get("allowed_methods") or fingerprint.get("methods")),
            },
        ]
    }
    return explanation


def explain_cross_validation(evidence: Dict[str, Any]) -> Dict[str, Any]:
    """
    Explain how cross-validation was performed between evidence sources.
    """
    return {
        "title": "Cross-Validation Process",
        "description": (
            "Available indicators are compared for conflicts. Related fields and processing stages "
            "may derive from one response; independent source families require explicit provenance."
        ),
        "sources_evaluated": [
            "Server headers",
            "HTTP response behavior",
            "TLS certificate data",
            "HTML content patterns",
            "Cookie technology signals",
        ],
        "validation_method": (
            "Compare available indicators and retain conflicts. This implementation does not infer "
            "independence from the number of fields or modules that processed a response."
        ),
    }


def explain_confidence_calculation() -> Dict[str, Any]:
    """
    Explain the confidence score calculation methodology.
    """
    return {
        "title": "CTCI Heuristic Calculation",
        "formula": "Weighted sum of normalized components, adjusted by evidence reliability",
        "components": [
            {"name": "Technology Confidence", "weight": "18%", "rationale": "How well server identity is established"},
            {"name": "Average CVSS Score", "weight": "20%", "rationale": "Vulnerability severity baseline"},
            {"name": "Critical CVE Count", "weight": "18%", "rationale": "High-severity vulnerability presence"},
            {"name": "Exploit Availability", "weight": "16%", "rationale": "Public exploit availability"},
            {"name": "Security Header Exposure", "weight": "10%", "rationale": "Defensive security posture"},
            {"name": "Evidence Reliability", "weight": "10%", "rationale": "Quality of evidence sources"},
            {"name": "Attribution Confidence", "weight": "8%", "rationale": "Technology identification certainty"},
        ],
        "output_range": "0-100",
        "calculation_notes": "CTCI is a provisional 0-100 heuristic, not a calibrated probability. Missing inputs may use explicitly disclosed formula defaults; evidence reliability appears in both the weighted sum and multiplier.",
    }


def explain_threat_scoring() -> Dict[str, Any]:
    """
    Explain the threat scoring methodology.
    """
    return {
        "title": "CTCI Score Band Interpretation",
        "threat_level_mapping": {
            "Very Low (0-20)": "Lowest band of the provisional CTCI heuristic",
            "Low (20-40)": "Low band of the provisional CTCI heuristic",
            "Medium (40-60)": "Middle band of the provisional CTCI heuristic",
            "High (60-80)": "High band of the provisional CTCI heuristic",
            "Critical (80-100)": "Highest band of the provisional CTCI heuristic",
        },
        "deterministic_factors": [
            "CVSS scores of detected CVEs",
            "Availability of public exploits",
            "Target-attributable CVSS and critical-CVE inputs where available",
            "Exploit-availability input where verified",
            "Technology attribution and security-header exposure heuristics",
        ],
        "limitations": "This score is not vulnerability severity, target applicability, or calibrated probability. Missing CVE/exploit evidence is not evidence of absence.",
    }


def explain_decision_logic() -> Dict[str, Any]:
    """
    Explain the decision-making logic used in CVE mapping and attribution.
    """
    return {
        "title": "Decision Logic",
        "cve_mapping_policy": (
            "A technology-keyword lookup requires a supported, non-conflicted origin technology; "
            "a valid user-supplied CPE is a separate lookup mode. Returned candidates do not establish target applicability."
        ),
        "false_positive_prevention": [
            "Keep unknown or hidden origin attribution explicit",
            "Do not count processing stages or fields from one response as independent evidence",
            "Flag conflicting evidence for manual review",
            "Never invent or guess technology stack",
        ],
        "technology_attribution_requirements": [
            "Use signature-matched indicators as heuristic coverage",
            "Keep edge and origin attribution distinct",
            "Explicit rejection of insufficient evidence",
        ],
    }


def explain_false_positive_reduction() -> Dict[str, Any]:
    """
    Explain the false positive reduction strategy.
    """
    return {
        "title": "False Positive Reduction Engine",
        "mechanisms": [
            {
                "mechanism": "Origin Attribution Gate",
                "description": "Technology-keyword lookup requires a supported origin label; valid CPE is supplied separately",
                "rationale": "Unknown origin is not substituted with an edge product",
            },
            {
                "mechanism": "Multi-Source Corroboration",
                "description": "Distinct source families require explicit provenance",
                "rationale": "Fields and stages from one target response are correlated",
            },
            {
                "mechanism": "Conflict Detection",
                "description": "Inconsistencies between detection layers trigger warnings",
                "rationale": "Signals reverse proxies, CDNs, or multi-tier architectures",
            },
            {
                "mechanism": "Insufficient Evidence Display",
                "description": "When evidence is weak, display 'Technology Unknown'",
                "rationale": "Honest admission of limitations prevents false conclusions",
            },
        ]
    }


def explain_technology_attribution() -> Dict[str, Any]:
    """
    Explain the technology attribution methodology.
    """
    return {
        "title": "Technology Attribution Methodology",
        "detection_layers": [
            "HTTP response headers (especially 'Server' header)",
            "TLS certificate issuer and subject patterns",
            "HTML source code signatures (framework-specific patterns)",
            "Cookie naming conventions and structure",
            "HTTP method support patterns",
            "Response timing and behavior patterns",
        ],
        "attribution_confidence_calculation": (
            "A heuristic based on matched indicator coverage; it is not a calibrated probability "
            "and does not infer independent sources from separate processing layers."
        ),
        "insufficient_evidence_policy": (
            "If evidence does not support an origin attribution, report Unknown or Hidden with "
            "explicit reasoning. A generic server header or edge product alone is insufficient."
        ),
    }


# =====================================================================
# HELPER: AGGREGATE RESEARCH CONTRIBUTION DATA
# =====================================================================
def build_research_contribution_data() -> Dict[str, Any]:
    """
    Aggregate all research contribution explanations into a single data structure.

    Returns dict suitable for displaying in a collapsible Streamlit section.
    """
    return {
        "evidence_collection": explain_evidence_collection({}),
        "cross_validation": explain_cross_validation({}),
        "confidence_calculation": explain_confidence_calculation(),
        "threat_scoring": explain_threat_scoring(),
        "decision_logic": explain_decision_logic(),
        "false_positive_reduction": explain_false_positive_reduction(),
        "technology_attribution": explain_technology_attribution(),
    }
