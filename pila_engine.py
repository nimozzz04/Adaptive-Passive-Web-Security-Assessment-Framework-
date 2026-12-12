import json
import re
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlparse

import requests
from scoped_http import (
    ScopeValidationError,
    create_pinned_socket,
    resolve_pinned_address,
)

DEFAULT_TIMEOUT = 4.5
SENSITIVE_KEYWORDS = [
    "dev",
    "staging",
    "test",
    "uat",
    "admin",
    "portal",
    "vpn",
    "api",
    "internal",
    "backup",
    "mail",
    "db",
    "panel",
]
EDGE_PROVIDER_KEYWORDS = [
    "cloudflare",
    "akamai",
    "cloudfront",
    "fastly",
    "imperva",
    "incapsula",
    "azureedge",
    "netlify",
    "vercel",
    "sucuri",
    "stackpath",
]


def _normalize_target(target: str) -> str:
    if not target:
        return ""
    value = str(target).strip()
    if not value:
        return ""
    if "://" not in value:
        value = f"https://{value}"
    parsed = urlparse(value)
    hostname = parsed.hostname or parsed.netloc or parsed.path or ""
    if not hostname:
        return ""
    return hostname.lower().strip(".")


def _safe_request(url: str, timeout: float = DEFAULT_TIMEOUT) -> Optional[requests.Response]:
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (compatible; PILA/1.0; +https://example.invalid)",
            "Accept": "application/json,text/plain,*/*",
        }
        response = requests.get(
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=False,
        )
        return response
    except Exception:
        return None


def _extract_subject_cn(cert: Dict[str, Any]) -> Optional[str]:
    try:
        subject = cert.get("subject", [])
        if not subject:
            return None
        for item in subject:
            if isinstance(item, (list, tuple)):
                for part in item:
                    if isinstance(part, (list, tuple)) and len(part) >= 2:
                        key, value = part[0], part[1]
                        if isinstance(key, tuple):
                            key = key[0]
                        if str(key).lower() == "commonname" and value:
                            return str(value)
    except Exception:
        return None
    return None


def _extract_issuer(cert: Dict[str, Any]) -> str:
    try:
        issuer = cert.get("issuer", [])
        if not issuer:
            return "Unknown"
        pieces = []
        for item in issuer:
            if isinstance(item, (list, tuple)):
                for part in item:
                    if isinstance(part, (list, tuple)) and len(part) >= 2:
                        key, value = part[0], part[1]
                        if isinstance(key, tuple):
                            key = key[0]
                        if value:
                            pieces.append(f"{key}={value}")
        return "; ".join(pieces) if pieces else "Unknown"
    except Exception:
        return "Unknown"


def _extract_sans(cert: Dict[str, Any]) -> List[str]:
    try:
        alt_names = cert.get("subjectAltName", []) or []
        names = []
        for item in alt_names:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                name_type, name_value = item[0], item[1]
                if str(name_type).upper() == "DNS" and name_value:
                    names.append(str(name_value).lower().strip())
        return sorted(set(names))
    except Exception:
        return []


def _parse_cert_time(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except Exception:
        try:
            return datetime.strptime(value, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
        except Exception:
            return None


def _collect_tls_certificate(hostname: str, port: int = 443) -> Dict[str, Any]:
    result = {
        "status": "Unavailable",
        "metadata_status": "Unavailable",
        "verification_status": "unverified",
        "chain_verified": False,
        "hostname_verified": False,
        "subject_cn": "Unknown",
        "issuer": "Unknown",
        "sans": [],
        "not_before": "Unavailable",
        "not_after": "Unavailable",
        "days_until_expiry": "Unavailable",
        "field_status": {
            "subject_cn": "unavailable",
            "issuer": "unavailable",
            "sans": "unavailable",
            "not_before": "unavailable",
            "not_after": "unavailable",
            "days_until_expiry": "unavailable",
        },
        "error": "",
    }

    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        result["error"] = "Invalid TLS port"
        return result

    def _set_certificate_metadata(cert: Dict[str, Any], verified: bool) -> None:
        result["subject_cn"] = _extract_subject_cn(cert) or "Unknown"
        result["issuer"] = _extract_issuer(cert) or "Unknown"
        result["sans"] = _extract_sans(cert)
        result["not_before"] = cert.get("notBefore", "Unavailable")
        result["not_after"] = cert.get("notAfter", "Unavailable")
        result["field_status"].update({
            "subject_cn": "available" if result["subject_cn"] != "Unknown" else "unavailable",
            "issuer": "available" if result["issuer"] != "Unknown" else "unavailable",
            "sans": "available" if result["sans"] else "unavailable",
            "not_before": "available" if result["not_before"] != "Unavailable" else "unavailable",
            "not_after": "available" if result["not_after"] != "Unavailable" else "unavailable",
        })
        not_after = _parse_cert_time(cert.get("notAfter"))
        if not_after:
            delta = not_after - datetime.now(timezone.utc)
            result["days_until_expiry"] = max(0, int(delta.days))
            result["field_status"]["days_until_expiry"] = "available"
        elif cert.get("notAfter"):
            result["days_until_expiry"] = "Unable to parse expiry date"
            result["field_status"]["not_after"] = "invalid"
            result["field_status"]["days_until_expiry"] = "invalid"
            result["error"] = "Certificate expiry date could not be parsed"
        else:
            result["days_until_expiry"] = "Unavailable"

        has_metadata = (
            result["subject_cn"] != "Unknown"
            or result["issuer"] != "Unknown"
            or result["not_before"] != "Unavailable"
            or result["not_after"] != "Unavailable"
        )
        complete = all(result["field_status"][key] == "available" for key in result["field_status"])
        result["status"] = "Available" if complete else "Partial" if has_metadata else "Unavailable"
        result["metadata_status"] = result["status"]
        result["verification_status"] = "verified" if verified else "unverified"
        result["chain_verified"] = bool(verified)
        result["hostname_verified"] = bool(verified)
        if not has_metadata:
            result["error"] = "TLS certificate unavailable"
        elif result["status"] == "Partial" and not result["error"]:
            result["error"] = "Some certificate fields are missing or invalid"

    try:
        pinned_address = resolve_pinned_address(hostname, port)
    except (OSError, ScopeValidationError, ValueError) as error:
        result["verification_error"] = type(error).__name__
        result["error"] = str(error)
        return result

    try:
        context = ssl.create_default_context()
        with create_pinned_socket(
            hostname,
            port,
            timeout=DEFAULT_TIMEOUT,
            pinned_address=pinned_address,
        ) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as wrapped:
                result["verification_status"] = "verified"
                result["chain_verified"] = True
                result["hostname_verified"] = True
                cert = wrapped.getpeercert()
                if cert:
                    _set_certificate_metadata(cert, verified=True)
                    return result
    except ScopeValidationError as verified_error:
        result["verification_error"] = type(verified_error).__name__
        result["error"] = str(verified_error)
        return result
    except (OSError, ssl.SSLError, ValueError) as verified_error:
        result["verification_error"] = type(verified_error).__name__
        try:
            context = ssl._create_unverified_context()
            with create_pinned_socket(
                hostname,
                port,
                timeout=DEFAULT_TIMEOUT,
                pinned_address=pinned_address,
            ) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as wrapped:
                    cert = wrapped.getpeercert()
                    if cert:
                        _set_certificate_metadata(cert, verified=False)
                        return result
        except ScopeValidationError as metadata_error:
            result["status"] = "Unavailable"
            result["metadata_status"] = "Unavailable"
            result["verification_status"] = "unverified"
            result["chain_verified"] = False
            result["hostname_verified"] = False
            result["error"] = str(metadata_error)
            return result
        except (OSError, ssl.SSLError, ValueError) as metadata_error:
            result["status"] = "Unavailable"
            result["metadata_status"] = "Unavailable"
            result["verification_status"] = "unverified"
            result["chain_verified"] = False
            result["hostname_verified"] = False
            result["error"] = type(metadata_error).__name__
            return result

    return result


def _normalize_subdomain_name(name: str) -> str:
    value = (name or "").strip().lower()
    value = value.replace("*.", "")
    value = value.replace("\n", " ").replace("\r", "")
    value = re.sub(r"\s+", "", value)
    return value.strip(".")


def _collect_ct_logs(hostname: str) -> Dict[str, Any]:
    result = {
        "status": "Unavailable",
        "entries": [],
        "subdomains": [],
        "display_subdomains": [],
        "sensitive_subdomains": [],
        "error": "Certificate Transparency data unavailable",
        "source": "crt.sh",
        "collection_method": "third_party_metadata_query",
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        url = f"https://crt.sh/?q={quote(hostname)}&output=json"
        response = _safe_request(url, timeout=DEFAULT_TIMEOUT)
        if response and response.status_code == 200:
            try:
                payload = response.json()
            except Exception:
                result["status"] = "Malformed"
                result["error"] = "Certificate Transparency response was not valid JSON"
                return result
            if isinstance(payload, list):
                entries = payload[:20]
                seen = set()
                collected = []
                for entry in entries:
                    name_value = entry.get("name_value", "")
                    if not name_value:
                        continue
                    for raw_name in re.split(r"[\s,]+", str(name_value)):
                        candidate = _normalize_subdomain_name(raw_name)
                        if not candidate:
                            continue
                        if candidate in seen:
                            continue
                        if hostname and candidate == hostname:
                            continue
                        if candidate.endswith(hostname) or candidate == hostname:
                            seen.add(candidate)
                            collected.append(candidate)
                collected = sorted(collected)[:20]
                sensitive = [
                    item for item in collected
                    if any(keyword in item for keyword in SENSITIVE_KEYWORDS)
                ]
                result["status"] = "Available" if collected else "Empty"
                result["entries"] = entries[:10]
                result["subdomains"] = collected
                result["display_subdomains"] = collected
                result["sensitive_subdomains"] = sensitive
                result["error"] = ""
                return result
            result["error"] = f"Certificate Transparency service returned HTTP {response.status_code}"
    except Exception as exc:
        result["error"] = f"Certificate Transparency query failed ({type(exc).__name__})"

    return result


def _dns_query_result(hostname: str, record_type: str) -> Dict[str, Any]:
    url = f"https://cloudflare-dns.com/dns-query?name={quote(hostname)}&type={record_type}"
    response = _safe_request(url, timeout=DEFAULT_TIMEOUT)
    if not response:
        return {"status": "Unavailable", "records": [], "error": "DNS-over-HTTPS query failed"}
    if response.status_code != 200:
        return {"status": "Unavailable", "records": [], "error": f"DNS service returned HTTP {response.status_code}"}
    try:
        payload = response.json()
    except Exception:
        return {"status": "Malformed", "records": [], "error": "DNS response was not valid JSON"}
    if not isinstance(payload, dict) or not isinstance(payload.get("Status"), int):
        return {"status": "Malformed", "records": [], "error": "DNS response lacked a valid DNS status"}
    # NOERROR and NXDOMAIN are completed lookups; transport/service errors are not absence.
    if payload["Status"] not in {0, 3}:
        return {"status": "Unavailable", "records": [], "error": f"DNS lookup returned status {payload['Status']}"}
    answers = payload.get("Answer", [])
    if not isinstance(answers, list):
        return {"status": "Malformed", "records": [], "error": "DNS Answer field was malformed"}
    records = [answer for answer in answers if isinstance(answer, dict)]
    return {"status": "Available" if records else "Empty", "records": records, "error": ""}


def _dns_query(hostname: str, record_type: str) -> List[Dict[str, Any]]:
    return _dns_query_result(hostname, record_type)["records"]


def _collect_dns_metadata(hostname: str) -> Dict[str, Any]:
    result = {
        "status": "Unavailable",
        "a_records": [],
        "aaaa_records": [],
        "cname_records": [],
        "mx_records": [],
        "txt_records": [],
        "ns_records": [],
        "caa_records": [],
        "spf_record": "Unavailable",
        "dmarc_record": "Unavailable",
        "caa_present": None,
        "error": "DNS data unavailable",
        "source": "Cloudflare DNS-over-HTTPS",
        "collection_method": "third_party_metadata_query",
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "query_statuses": {},
    }

    try:
        query_results = {record_type: _dns_query_result(hostname, record_type) for record_type in ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "CAA")}
        result["query_statuses"] = {record_type: query["status"] for record_type, query in query_results.items()}
        answers_a = query_results["A"]["records"]
        answers_aaaa = query_results["AAAA"]["records"]
        answers_cname = query_results["CNAME"]["records"]
        answers_mx = query_results["MX"]["records"]
        answers_txt = query_results["TXT"]["records"]
        answers_ns = query_results["NS"]["records"]
        answers_caa = query_results["CAA"]["records"]

        result["a_records"] = [ans.get("data", "") for ans in answers_a if ans.get("data")]
        result["aaaa_records"] = [ans.get("data", "") for ans in answers_aaaa if ans.get("data")]
        result["cname_records"] = [ans.get("data", "") for ans in answers_cname if ans.get("data")]
        result["mx_records"] = [
            {"priority": ans.get("priority", ""), "exchange": ans.get("exchange", "")}
            for ans in answers_mx if ans.get("exchange")
        ]
        result["txt_records"] = [ans.get("data", "") for ans in answers_txt if ans.get("data")]
        result["ns_records"] = [ans.get("data", "") for ans in answers_ns if ans.get("data")]
        result["caa_records"] = [ans.get("data", "") for ans in answers_caa if ans.get("data")]

        for record in result["txt_records"]:
            if isinstance(record, str) and record.lower().startswith("v=spf1"):
                result["spf_record"] = record
            if isinstance(record, str) and record.lower().startswith("v=dmarc1"):
                result["dmarc_record"] = record

        if query_results["TXT"]["status"] in {"Available", "Empty"}:
            if result["spf_record"] == "Unavailable":
                result["spf_record"] = "Not observed in completed TXT lookup"
            if result["dmarc_record"] == "Unavailable":
                result["dmarc_record"] = "Not observed in completed TXT lookup"
        if query_results["CAA"]["status"] in {"Available", "Empty"}:
            result["caa_present"] = bool(result["caa_records"])
        records_found = any([
            result["a_records"],
            result["aaaa_records"],
            result["cname_records"],
            result["mx_records"],
            result["txt_records"],
            result["ns_records"],
            result["caa_records"],
        ])
        statuses = set(result["query_statuses"].values())
        if "Malformed" in statuses:
            result["status"] = "Partial" if records_found else "Malformed"
        elif "Unavailable" in statuses:
            result["status"] = "Partial" if records_found or "Available" in statuses or "Empty" in statuses else "Unavailable"
        else:
            result["status"] = "Available" if records_found else "Empty"
        failures = [query["error"] for query in query_results.values() if query["error"]]
        result["error"] = "; ".join(failures)
    except Exception as exc:
        result["status"] = "Failed"
        result["error"] = f"DNS collection failed ({type(exc).__name__})"

    return result


def _detect_edge_indicators(dns_data: Dict[str, Any], cert_data: Dict[str, Any]) -> Dict[str, Any]:
    names = []
    names.extend(dns_data.get("cname_records", []))
    names.extend(dns_data.get("a_records", []))
    names.extend(dns_data.get("aaaa_records", []))
    names.extend(cert_data.get("sans", []))

    detected = []
    for name in names:
        lowered = str(name).lower()
        if any(keyword in lowered for keyword in EDGE_PROVIDER_KEYWORDS):
            detected.append(lowered)

    usable_metadata = any(
        status in {"Available", "Partial", "Empty"}
        for status in (dns_data.get("status"), cert_data.get("status"))
    ) or bool(names)

    if detected:
        status = "Detected"
    elif not usable_metadata:
        status = "Unknown"
    else:
        status = "No indicator observed"

    return {
        "status": status,
        "providers": sorted(set(detected))[:5],
        "evidence": ", ".join(detected) if detected else "No visible edge/CDN/WAF indicator was observed in the available inputs.",
        "input_status": {"dns": dns_data.get("status", "Unknown"), "certificate": cert_data.get("status", "Unknown")},
        "interpretation": "No provider signal was observed in usable inputs; this does not establish that no edge service exists." if status == "No indicator observed" else None,
    }


def _build_findings(hostname: str, cert_data: Dict[str, Any], dns_data: Dict[str, Any], ct_data: Dict[str, Any], edge_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []

    if cert_data.get("field_status", {}).get("days_until_expiry") == "available" or cert_data.get("status") == "Available":
        days = cert_data.get("days_until_expiry")
        # Expired certificates must be classified before the broader
        # approaching-expiry window (which also includes zero/negative days).
        if isinstance(days, int) and not isinstance(days, bool) and days <= 0:
            findings.append({
                "title": "Certificate appears expired",
                "category": "TLS Certificate",
                "source": "TLS Certificate",
                "evidence": f"The certificate for {hostname} appears to be expired or already past the notAfter date.",
                "confidence": "High",
                "severity": "High",
                "impact": "Expired certificates may reduce trust and create user-facing disruption even though this module only observes metadata.",
                "recommendation": "Verify certificate renewal and deployment status promptly.",
            })
        elif isinstance(days, int) and not isinstance(days, bool) and days <= 30:
            findings.append({
                "title": "Certificate expiry window is approaching",
                "category": "TLS Certificate",
                "source": "TLS Certificate",
                "evidence": f"The certificate for {hostname} expires in {days} days.",
                "confidence": "Medium",
                "severity": "Medium",
                "impact": "Public infrastructure metadata suggests the certificate lifecycle should be verified to avoid service disruption and trust issues.",
                "recommendation": "Review certificate renewal and monitoring processes before expiry.",
            })
        san_entries = cert_data.get("sans", []) or []
        if len(san_entries) > 6:
            findings.append({
                "title": "Certificate SAN exposure appears broad",
                "category": "TLS Certificate",
                "source": "TLS Certificate",
                "evidence": f"The certificate exposes {len(san_entries)} SAN entries.",
                "confidence": "Medium",
                "severity": "Informational",
                "impact": "Broad SAN exposure may increase the amount of publicly visible infrastructure naming information.",
                "recommendation": "Review certificate SAN scope and ensure only approved hostnames are included.",
            })

        sensitive_sans = [item for item in san_entries if any(keyword in item for keyword in SENSITIVE_KEYWORDS)]
        if sensitive_sans:
            findings.append({
                "title": "Potentially sensitive naming exposure in SAN entries",
                "category": "TLS Certificate",
                "source": "TLS Certificate",
                "evidence": f"Sensitive-looking SAN entries were observed: {', '.join(sensitive_sans)}.",
                "confidence": "Medium",
                "severity": "Low",
                "impact": "Publicly visible naming patterns may indicate internal or non-production infrastructure exposure.",
                "recommendation": "Verify that any sensitive-facing names are intended for public exposure and properly protected.",
            })

    if ct_data.get("status") == "Available" and ct_data.get("display_subdomains"):
        findings.append({
            "title": "Public subdomain exposure observed in CT logs",
            "category": "Certificate Transparency",
            "source": "CT Logs",
            "evidence": f"Observed CT evidence for: {', '.join(ct_data['display_subdomains'][:8])}",
            "confidence": "Medium",
            "severity": "Low",
            "impact": "Publicly visible certificate metadata may expose additional hostnames that should be reviewed for defensive coverage.",
            "recommendation": "Review which subdomains are intentionally public and ensure they are protected behind expected controls.",
        })

    if ct_data.get("status") == "Available" and ct_data.get("sensitive_subdomains"):
        findings.append({
            "title": "Potentially sensitive naming exposure",
            "category": "Certificate Transparency",
            "source": "CT Logs",
            "evidence": f"Sensitive-looking subdomain names were observed: {', '.join(ct_data['sensitive_subdomains'][:8])}",
            "confidence": "Medium",
            "severity": "Low",
            "impact": "Names such as admin, api, or vpn may indicate infrastructure exposure that deserves review.",
            "recommendation": "Validate that these names are intended for public visibility and that access is restricted appropriately.",
        })

    if dns_data.get("spf_record") and isinstance(dns_data.get("spf_record"), str):
        spf = dns_data["spf_record"].lower()
        if "+all" in spf:
            findings.append({
                "title": "SPF policy appears permissive",
                "category": "DNS Security Posture",
                "source": "DNS TXT",
                "evidence": f"The SPF record includes '+all', which may indicate a broad mail-sending posture.",
                "confidence": "High",
                "severity": "Medium",
                "impact": "A permissive SPF policy may increase mail spoofing exposure and requires evaluation.",
                "recommendation": "Tighten SPF policy to reduce unintended mail-sending allowances.",
            })
        elif "~all" in spf or "?all" in spf:
            findings.append({
                "title": "SPF policy is not strongly restrictive",
                "category": "DNS Security Posture",
                "source": "DNS TXT",
                "evidence": f"The SPF record uses '{dns_data['spf_record']}'.",
                "confidence": "Medium",
                "severity": "Low",
                "impact": "The current SPF posture may be more permissive than intended.",
                "recommendation": "Review SPF policy to align with the expected mail-sending infrastructure.",
            })

    if dns_data.get("dmarc_record") and isinstance(dns_data.get("dmarc_record"), str):
        dmarc = dns_data["dmarc_record"].lower()
        if "p=none" in dmarc:
            findings.append({
                "title": "DMARC policy is set to monitor-only",
                "category": "DNS Security Posture",
                "source": "DNS TXT",
                "evidence": f"The DMARC record indicates a monitor-only posture: {dns_data['dmarc_record']}",
                "confidence": "Medium",
                "severity": "Low",
                "impact": "Observed DMARC posture may not enforce stronger handling of spoofed mail.",
                "recommendation": "Consider strengthening DMARC enforcement policy where appropriate.",
            })
        elif "p=quarantine" in dmarc:
            findings.append({
                "title": "DMARC policy is partially enforced",
                "category": "DNS Security Posture",
                "source": "DNS TXT",
                "evidence": f"The DMARC record indicates quarantine handling: {dns_data['dmarc_record']}",
                "confidence": "Medium",
                "severity": "Informational",
                "impact": "Observed policy is more protective than monitor-only but may still need review.",
                "recommendation": "Review DMARC alignment and reporting configuration.",
            })

    if dns_data.get("status") == "Available" and not dns_data.get("caa_present"):
        findings.append({
            "title": "CAA records were not observed",
            "category": "DNS Security Posture",
            "source": "DNS CAA",
            "evidence": "No CAA record was observed for the target domain.",
            "confidence": "Medium",
            "severity": "Low",
            "impact": "Certificate issuance controls may be less constrained than desired.",
            "recommendation": "Consider configuring CAA records to limit certificate issuance to approved authorities.",
        })
    elif dns_data.get("status") != "Available":
        findings.append({
            "title": "CAA could not be verified",
            "category": "DNS Security Posture",
            "source": "DNS CAA",
            "evidence": "CAA could not be verified because DNS data was unavailable.",
            "confidence": "Low",
            "severity": "Informational",
            "impact": "DNS data was unavailable, so CAA presence could not be verified.",
            "recommendation": "Retry DNS query or verify CAA manually.",
        })

    if edge_data.get("status") == "Detected":
        findings.append({
            "title": "Visible edge/CDN/WAF layer detected",
            "category": "Infrastructure Exposure",
            "source": "DNS / HTTP Metadata",
            "evidence": edge_data.get("evidence", "Visible edge/CDN/WAF indicator detected from public metadata."),
            "confidence": "Medium",
            "severity": "Informational",
            "impact": "Visible edge layer detected; backend origin is not directly confirmed.",
            "recommendation": "Verify origin routing and restrict direct origin access to approved CDN/WAF traffic.",
        })

    if edge_data.get("status") == "Detected":
        findings.append({
            "title": "Possible origin exposure indicator",
            "category": "Infrastructure Exposure",
            "source": "DNS / HTTP Metadata",
            "evidence": "The public infrastructure metadata suggests that some assets may require verification to ensure they are properly protected behind the intended CDN/WAF layer.",
            "confidence": "Low",
            "severity": "Low",
            "impact": "The observed metadata does not confirm a direct origin path, but it may indicate a need for verification of origin protection.",
            "recommendation": "Verify origin routing and restrict direct origin access to approved CDN/WAF traffic.",
        })

    return findings


def analyze_passive_infrastructure_leakage(target: str) -> Dict[str, Any]:
    normalized_target = _normalize_target(target)
    domain = normalized_target or "Unknown"
    hostname = normalized_target or "Unknown"
    errors: List[str] = []

    if not hostname or hostname == "Unknown":
        return {
            "target": target,
            "domain": "Unknown",
            "status": "Failed",
            "summary": "PILA could not resolve a valid hostname from the supplied target.",
            "certificate": {
                "status": "Unavailable",
                "subject_cn": "Unknown",
                "issuer": "Unknown",
                "sans": [],
                "not_before": "Unavailable",
                "not_after": "Unavailable",
                "days_until_expiry": "Unknown",
                "error": "TLS certificate unavailable",
            },
            "dns": {
                "status": "Unavailable",
                "error": "DNS data unavailable",
            },
            "ct_logs": {
                "status": "Unavailable",
                "error": "Certificate Transparency data unavailable",
            },
            "findings": [],
            "evidence_table": [],
            "recommendations": [
                "Provide a valid hostname or URL so infrastructure metadata can be analyzed.",
            ],
            "errors": ["Invalid target supplied"],
        }

    parsed_target = urlparse(
        target if "://" in str(target) else f"https://{target}"
    )
    try:
        tls_port = parsed_target.port if parsed_target.port is not None else 443
    except ValueError:
        tls_port = None
    certificate = (
        _collect_tls_certificate(hostname, tls_port)
        if tls_port is not None
        else {
            "status": "Unavailable",
            "metadata_status": "Unavailable",
            "verification_status": "unverified",
            "chain_verified": False,
            "hostname_verified": False,
            "error": "Invalid TLS port in target URL",
        }
    )
    dns = _collect_dns_metadata(hostname)
    ct_logs = _collect_ct_logs(hostname)
    edge = _detect_edge_indicators(dns, certificate)

    if certificate.get("error"):
        errors.append(certificate.get("error", "TLS certificate unavailable"))
    if dns.get("error"):
        errors.append(dns.get("error", "DNS data unavailable"))
    if ct_logs.get("error"):
        errors.append(ct_logs.get("error", "Certificate Transparency data unavailable"))

    findings = _build_findings(hostname, certificate, dns, ct_logs, edge)
    recommendations = []
    for finding in findings:
        rec = finding.get("recommendation", "").strip()
        if rec and rec not in recommendations:
            recommendations.append(rec)

    source_availability = {
        "certificate": certificate.get("status"),
        "dns": dns.get("status"),
        "certificate_transparency": ct_logs.get("status"),
    }
    usable_sources = sum(
        status in {"Available", "Partial", "Empty"}
        for status in source_availability.values()
    )

    if not findings and usable_sources:
        recommendations.append("No exposure indicators were identified in the metadata sources that completed; this is not proof that none exist.")
    elif not findings:
        recommendations.append("No conclusion is available because none of the metadata sources returned usable results.")

    summary_parts = [f"PILA analyzed public infrastructure metadata for {hostname}."]
    if findings:
        summary_parts.append(f"Observed {len(findings)} exposure-related findings from available infrastructure metadata.")
    else:
        summary_parts.append("No exposure indicators were identified in the metadata sources that completed.")
    if errors:
        summary_parts.append("Some sources returned unavailable data, so the report is partial.")

    status = "Completed" if usable_sources == len(source_availability) else "Partial" if usable_sources else "Failed"
    if errors and findings and usable_sources:
        status = "Partial"
    elif errors and not findings and not usable_sources:
        status = "Failed"

    evidence_table = []
    for finding in findings:
        evidence_table.append({
            "title": finding.get("title", ""),
            "category": finding.get("category", ""),
            "source": finding.get("source", ""),
            "evidence": finding.get("evidence", ""),
            "confidence": finding.get("confidence", "Low"),
            "severity": finding.get("severity", "Informational"),
            "recommendation": finding.get("recommendation", ""),
        })

    return {
        "target": target,
        "domain": domain,
        "status": status,
        "summary": " ".join(summary_parts),
        "certificate": certificate,
        "dns": dns,
        "ct_logs": ct_logs,
        "findings": findings,
        "evidence_table": evidence_table,
        "recommendations": recommendations,
        "errors": errors,
        "source_availability": source_availability,
        "collection_mode": "authorized_non_intrusive",
        "limitations": [
            "TLS certificate collection performs a direct target TLS handshake.",
            "DNS and Certificate Transparency records are retrieved from third-party services and may be incomplete or stale.",
            "Empty results mean the query completed without matching records; unavailable results are not evidence of absence.",
        ],
    }
