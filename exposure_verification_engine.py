from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request
from requests.exceptions import RequestException

from http_response_classification import classify_http_response, classify_request_failure
from scoped_http import ScopeValidationError, ensure_same_origin, scoped_request


DEFAULT_TIMEOUT = 5.0
DEFAULT_USER_AGENT = "ExposureVerificationEngine/1.0"
MAX_RESPONSE_SIZE = 2_000_000


def verify_discovered_surface(
    discovery_results: Dict[str, List[Dict[str, Any]]],
    target_url: str,
    local_validation_mode: bool = False,
) -> Dict[str, Any]:
    """Verify discovered surface objects using safe read-only requests."""
    normalized_target = _normalize_target(target_url)
    if not normalized_target:
        return {
            "verified_security_resources": [],
            "verified_admin_surfaces": [],
            "verified_developer_interfaces": [],
            "verified_framework_evidence": [],
            "verified_identity_exposure": [],
            "verification_summary": {
                "target_url": target_url,
                "total_verified": 0,
                "category_counts": {},
            },
        }

    verified_security_resources = []
    verified_admin_surfaces = []
    verified_developer_interfaces = []
    verified_framework_evidence = []
    verified_identity_exposure = []

    for discovery in discovery_results.get("security_resources", []) or []:
        verified_security_resources.append(
            _verify_security_resource(
                discovery, normalized_target, local_validation_mode
            )
        )

    for discovery in discovery_results.get("administrative_surfaces", []) or []:
        verified_admin_surfaces.append(
            _verify_admin_surface(discovery, normalized_target, local_validation_mode)
        )

    for discovery in discovery_results.get("developer_interfaces", []) or []:
        verified_developer_interfaces.append(
            _verify_developer_interface(
                discovery, normalized_target, local_validation_mode
            )
        )

    for discovery in discovery_results.get("framework_evidence", []) or []:
        verified_framework_evidence.append(
            _verify_framework_evidence(
                discovery, normalized_target, local_validation_mode
            )
        )

    for discovery in discovery_results.get("identity_exposure", []) or []:
        verified_identity_exposure.append(
            _verify_identity_exposure(
                discovery, normalized_target, local_validation_mode
            )
        )

    summary = {
        "target_url": normalized_target,
        "total_verified": sum(
            _count_verified(category)
            for category in (
                verified_security_resources,
                verified_admin_surfaces,
                verified_developer_interfaces,
                verified_framework_evidence,
                verified_identity_exposure,
            )
        ),
        "category_counts": {
            "security_resources": _count_verified(verified_security_resources),
            "administrative_surfaces": _count_verified(verified_admin_surfaces),
            "developer_interfaces": _count_verified(verified_developer_interfaces),
            "framework_evidence": _count_verified(verified_framework_evidence),
            "identity_exposure": _count_verified(verified_identity_exposure),
        },
    }

    return {
        "verified_security_resources": verified_security_resources,
        "verified_admin_surfaces": verified_admin_surfaces,
        "verified_developer_interfaces": verified_developer_interfaces,
        "verified_framework_evidence": verified_framework_evidence,
        "verified_identity_exposure": verified_identity_exposure,
        "verification_summary": summary,
    }


def _verify_admin_surface(
    discovery: Dict[str, Any],
    target_url: str,
    local_validation_mode: bool = False,
) -> Dict[str, Any]:
    response = _safe_fetch(
        discovery.get("url") or target_url,
        scope_url=target_url,
        local_validation_mode=local_validation_mode,
    )
    evidence: List[str] = []
    score = 0
    status = "Not Verified"

    body = response["body"]
    headers = response["headers"]
    title = response["title"]
    content_type = response["content_type"]
    status_code = response["status_code"]
    redirect = response["redirect"]

    gated_result = _build_gated_result(discovery, response)
    if gated_result:
        return gated_result

    if title:
        evidence.append(f"page title: {title}")
    if content_type:
        evidence.append(f"content type: {content_type}")
    if status_code in {401, 403, 429}:
        evidence.append(f"protected status: {status_code}")
    if status_code in {301, 302, 303, 307, 308}:
        evidence.append(f"redirect: {redirect or 'unknown'}")
    if _looks_like_login_form(body):
        evidence.append("login form detected")
    if _contains_admin_keywords(body, title):
        evidence.append("admin keywords present")
    if _contains_auth_fields(body):
        evidence.append("credential fields detected")
    if _contains_auth_keywords(body, title):
        evidence.append("authentication keywords present")
    if headers.get("WWW-Authenticate"):
        evidence.append("WWW-Authenticate present")
    if headers.get("Set-Cookie"):
        evidence.append("Set-Cookie present")

    if not evidence:
        return _build_result(
            discovery,
            "Not Verified",
            0,
            "No meaningful evidence was observed",
            [],
            response,
        )

    score = _score_from_evidence(len(evidence), conflict=False)
    has_auth_interface = (
        _looks_like_login_form(body)
        or _contains_auth_fields(body)
        or bool(headers.get("WWW-Authenticate"))
    )
    if has_auth_interface and len(evidence) >= 4 and _contains_admin_keywords(body, title):
        status = "Verified"
        reason = "Strong admin-facing indicators were observed"
    elif has_auth_interface:
        status = "Likely"
        reason = "Authentication controls support an administrative or login surface"
    else:
        status = "Not Verified"
        reason = "No meaningful administrative or authentication controls were observed"
        score = 0

    return _build_result(discovery, status, score, reason, evidence, response)


def _verify_developer_interface(
    discovery: Dict[str, Any],
    target_url: str,
    local_validation_mode: bool = False,
) -> Dict[str, Any]:
    response = _safe_fetch(
        discovery.get("url") or target_url,
        scope_url=target_url,
        local_validation_mode=local_validation_mode,
    )
    evidence: List[str] = []
    status = "Not Verified"
    score = 0

    body = response["body"]
    headers = response["headers"]
    title = response["title"]
    content_type = response["content_type"]
    status_code = response["status_code"]

    gated_result = _build_gated_result(discovery, response)
    if gated_result:
        return gated_result

    if title:
        evidence.append(f"page title: {title}")
    if _is_swagger_payload(body, title, content_type):
        evidence.append("OpenAPI/Swagger markers detected")
    if _contains_openapi_version(body):
        evidence.append("OpenAPI version detected")
    if _contains_swagger_ui_assets(body, headers):
        evidence.append("Swagger UI assets detected")
    if _contains_graphql_markers(body, title):
        evidence.append("GraphQL playground markers detected")
    if _contains_developer_keywords(body, title):
        evidence.append("developer keywords detected")

    if _is_swagger_payload(body, title, content_type):
        status = "Verified"
        reason = "The endpoint presented Swagger or OpenAPI markers"
        score = 80
    elif len(evidence) >= 3:
        status = "Verified"
        reason = "The endpoint presented multiple developer-interface indicators"
        score = _score_from_evidence(len(evidence))
    elif len(evidence) == 2:
        status = "Likely"
        reason = "The endpoint showed several developer-interface hints"
        score = _score_from_evidence(len(evidence))
    elif len(evidence) == 1:
        status = "Weak Evidence"
        reason = "Only limited evidence supports a developer interface"
        score = _score_from_evidence(len(evidence))
    else:
        status = "Not Verified"
        reason = "No developer-interface markers were observed"
        score = 10

    return _build_result(discovery, status, score, reason, evidence, response)


def _verify_security_resource(
    discovery: Dict[str, Any],
    target_url: str,
    local_validation_mode: bool = False,
) -> Dict[str, Any]:
    response = _safe_fetch(
        discovery.get("url") or target_url,
        scope_url=target_url,
        local_validation_mode=local_validation_mode,
    )
    gated_result = _build_gated_result(discovery, response)
    if gated_result:
        return gated_result

    body = response["body"]
    text = body.decode("utf-8", errors="ignore")
    subcategory = (discovery.get("subcategory") or "").lower()
    evidence: List[str] = []

    if subcategory.endswith("security.txt") or "security.txt" in subcategory:
        if _looks_like_security_txt(text):
            status = "Verified"
            reason = "security.txt contains expected directives"
            score = 85
            evidence = ["required security.txt fields present"]
        else:
            status = "Malformed"
            reason = "security.txt is present but missing required fields"
            score = 45
            evidence = ["security.txt formatting was incomplete"]
    elif subcategory == "robots.txt" or "robots" in subcategory:
        if _looks_like_robots_txt(text):
            status = "Verified"
            reason = "robots.txt contains standard directives"
            score = 80
            evidence = ["robots.txt directives present"]
        else:
            status = "Malformed"
            reason = "robots.txt did not present recognizable directives"
            score = 35
            evidence = ["robots.txt structure was incomplete"]
    else:
        if text and _looks_like_well_known_resource(text):
            status = "Verified"
            reason = "Well-known resource content appears structured"
            score = 75
            evidence = ["well-known resource structure detected"]
        elif text:
            status = "Unexpected"
            reason = "The resource was reachable but did not resemble a standard well-known file"
            score = 25
            evidence = ["resource content was not recognized"]
        else:
            status = "Unexpected"
            reason = "The resource returned no content"
            score = 10
            evidence = []

    return _build_result(discovery, status, score, reason, evidence, response)


def _verify_framework_evidence(
    discovery: Dict[str, Any],
    target_url: str,
    local_validation_mode: bool = False,
) -> Dict[str, Any]:
    response = _safe_fetch(
        discovery.get("url") or target_url,
        scope_url=target_url,
        local_validation_mode=local_validation_mode,
    )
    gated_result = _build_gated_result(discovery, response)
    if gated_result:
        return gated_result

    body = response["body"]
    headers = response["headers"]
    title = response["title"]
    evidence: List[str] = []

    if _extract_generator(body, headers):
        evidence.append("generator marker detected")
    if _extract_framework_headers(headers):
        evidence.append("framework header detected")
    if _contains_framework_path_markers(body, title):
        evidence.append("framework path marker detected")

    if len(evidence) >= 3:
        status = "Strong Evidence"
        reason = "Multiple independent framework indicators were observed"
        score = 90
    elif len(evidence) == 2:
        status = "Medium Evidence"
        reason = "Several framework clues were observed"
        score = 65
    elif len(evidence) == 1:
        status = "Weak Evidence"
        reason = "Only a single weak framework clue was observed"
        score = 35
    else:
        status = "Weak Evidence"
        reason = "No framework evidence was observed"
        score = 10

    return _build_result(discovery, status, score, reason, evidence, response)


def _verify_identity_exposure(
    discovery: Dict[str, Any],
    target_url: str,
    local_validation_mode: bool = False,
) -> Dict[str, Any]:
    response = _safe_fetch(
        discovery.get("url") or target_url,
        scope_url=target_url,
        local_validation_mode=local_validation_mode,
    )
    gated_result = _build_gated_result(discovery, response)
    if gated_result:
        return gated_result

    body = response["body"]
    text = body.decode("utf-8", errors="ignore")
    evidence: List[str] = []

    if re.search(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", text, re.IGNORECASE):
        evidence.append("email pattern detected")
    if re.search(r"github\.com/[A-Za-z0-9._-]+", text, re.IGNORECASE):
        evidence.append("GitHub profile detected")
    if re.search(r"linkedin\.com/in/[A-Za-z0-9._-]+", text, re.IGNORECASE):
        evidence.append("LinkedIn profile detected")
    if re.search(r"<meta[^>]+name=['\"]author['\"]", text, re.IGNORECASE):
        evidence.append("author metadata detected")
    if re.search(r"<meta[^>]+name=['\"]generator['\"]", text, re.IGNORECASE):
        evidence.append("generator metadata detected")

    if len(evidence) >= 2:
        status = "Verified"
        reason = "Identity-related content was exposed in page content"
        score = 75
    elif len(evidence) == 1:
        status = "Likely"
        reason = "A single identity hint was observed"
        score = 40
    else:
        status = "Weak Evidence"
        reason = "No clear identity exposure pattern was observed"
        score = 10

    return _build_result(discovery, status, score, reason, evidence, response)


def _safe_fetch(
    url: Optional[str],
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    scope_url: Optional[str] = None,
    local_validation_mode: bool = False,
) -> Dict[str, Any]:
    if not url:
        return {
            "body": b"",
            "headers": {},
            "title": "",
            "content_type": "",
            "status_code": 0,
            "redirect": None,
            "error": "Missing URL",
            "error_type": "ValueError",
            "failure_reason": "ValueError: Missing URL",
            "reachable": False,
            "original_url": None,
            "final_url": None,
        }

    try:
        if scope_url is not None:
            ensure_same_origin(url, scope_url)
        request = Request(url, headers={"User-Agent": user_agent}, method="GET")
        if local_validation_mode:
            response = _perform_safe_request(
                request,
                timeout=timeout,
                user_agent=user_agent,
                local_validation_mode=True,
            )
        else:
            response = _perform_safe_request(
                request,
                timeout=timeout,
                user_agent=user_agent,
            )
        return _normalize_response(response, timeout=timeout, requested_url=url)
    except HTTPError as exc:
        return _normalize_response(exc, timeout=timeout, requested_url=url)
    except (
        URLError,
        ssl.SSLError,
        TimeoutError,
        socket.timeout,
        ConnectionError,
        OSError,
        RequestException,
    ) as exc:
        failure = classify_request_failure(exc)
        return {
            "body": b"",
            "headers": {},
            "title": "",
            "content_type": "",
            "status_code": 0,
            "redirect": None,
            "error": str(exc),
            "reachable": False,
            "original_url": url,
            "final_url": url,
            **failure,
        }


def _perform_safe_request(
    request: Request,
    timeout: float = DEFAULT_TIMEOUT,
    user_agent: Optional[str] = None,
    scope_url: Optional[str] = None,
    local_validation_mode: bool = False,
) -> Any:
    request_headers = dict(request.header_items())
    if user_agent:
        request_headers["User-Agent"] = user_agent
    verify = not (
        local_validation_mode
        and urlparse(request.full_url).scheme.lower() == "https"
    )
    if hasattr(request, "method") and request.method == "HEAD":
        try:
            return scoped_request(
                "HEAD",
                request.full_url,
                timeout=timeout,
                headers=request_headers,
                verify=verify,
                scope_url=scope_url,
                local_validation=local_validation_mode,
                max_response_bytes=MAX_RESPONSE_SIZE,
            )
        except HTTPError:
            raise
        except ScopeValidationError:
            raise
        except (
            URLError,
            ssl.SSLError,
            TimeoutError,
            socket.timeout,
            ConnectionError,
            OSError,
            RequestException,
        ):
            # Fall back to GET for servers that do not support HEAD.
            pass

    return scoped_request(
        "GET",
        request.full_url,
        timeout=timeout,
        headers=request_headers or {"User-Agent": DEFAULT_USER_AGENT},
        verify=verify,
        scope_url=scope_url,
        local_validation=local_validation_mode,
        max_response_bytes=MAX_RESPONSE_SIZE,
    )


def _normalize_response(
    response: Any,
    timeout: float = DEFAULT_TIMEOUT,
    requested_url: Optional[str] = None,
) -> Dict[str, Any]:
    try:
        if hasattr(response, "content"):
            body = response.content
        elif hasattr(response, "read"):
            try:
                body = response.read(MAX_RESPONSE_SIZE)
            except TypeError:
                body = response.read()
            except Exception:
                body = b""
        else:
            body = b""
    except Exception:
        body = b""

    if isinstance(body, str):
        body = body.encode("utf-8")

    headers = getattr(response, "headers", {}) or {}
    status_code = getattr(
        response,
        "status_code",
        getattr(response, "status", getattr(response, "code", 0)),
    )
    title = _extract_title(body)
    redirect = _extract_redirect(headers)
    final_url_getter = getattr(response, "geturl", None)
    final_url = (
        final_url_getter()
        if callable(final_url_getter)
        else getattr(response, "url", requested_url)
    )
    final_url = str(final_url or requested_url or "")
    if final_url != requested_url and not redirect:
        redirect = final_url
    elif redirect and requested_url:
        redirect = urljoin(requested_url, redirect)

    if status_code in {301, 302, 303, 307, 308}:
        redirect = redirect or ""

    classification = classify_http_response(status_code)
    if final_url != requested_url:
        classification = {
            **classification,
            "resource_exists": None,
            "resource_existence": "redirected",
        }
    return {
        "body": body,
        "headers": headers,
        "title": title,
        "content_type": headers.get("Content-Type", "") if headers else "",
        "status_code": status_code,
        "redirect": redirect,
        "redirect_chain": [
            {
                "requested_url": hop.url,
                "status_code": getattr(
                    hop, "status_code", getattr(hop, "status", None)
                ),
                "location": getattr(hop, "headers", {}).get("Location"),
                "final_url": getattr(hop, "url", None),
            }
            for hop in getattr(response, "history", [])
        ] or ([redirect] if redirect else []),
        "reachable": True,
        "original_url": requested_url,
        "final_url": final_url,
        **classification,
        "raw_evidence": {
            "body_excerpt": body[:16_384].decode("utf-8", errors="replace"),
            "body_truncated": (
                len(body) > 16_384
                or bool(getattr(response, "scoped_body_truncated", False))
            ),
            "content_length": len(body),
            "headers": dict(headers),
        },
        "error": None,
    }


def _build_gated_result(discovery: Dict[str, Any], response: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if response.get("error"):
        status, score, reason = "Not Verified", 0, response.get("failure_reason") or response["error"]
    else:
        status_code = response.get("status_code", 0)
        classification = classify_http_response(status_code)
        response_class = classification["response_class"]
        if response_class == "successful":
            return None
        if response_class == "not_found":
            status, score, reason = "Not Found", 0, "The endpoint returned HTTP 404."
        elif response_class == "gone":
            status, score, reason = "Gone", 0, "The endpoint returned HTTP 410."
        elif response_class == "authentication_required":
            status, score, reason = "Authentication Required", 0, "The endpoint requires authentication."
        elif response_class == "restricted":
            status, score, reason = "Restricted", 0, "The endpoint is access-controlled."
        elif response_class == "redirect":
            status, score, reason = "Redirected", 0, "The endpoint redirected before content could be verified."
        elif response_class == "rate_limited":
            status, score, reason = "Inconclusive", 0, "The endpoint rate-limited the verification request."
        elif response_class == "server_error":
            status, score, reason = "Inconclusive", 0, f"The endpoint returned HTTP {status_code}."
        else:
            status, score, reason = "Inconclusive", 0, f"HTTP status {status_code} did not verify the resource."
    return _build_result(discovery, status, score, reason, [reason], response)


def _count_verified(items: List[Dict[str, Any]]) -> int:
    verified_statuses = {"Verified", "Likely", "Strong Evidence", "Medium Evidence"}
    return sum(item.get("verification_status") in verified_statuses for item in items)


def _build_result(
    discovery: Dict[str, Any],
    status: str,
    score: int,
    reason: str,
    evidence: List[str],
    response: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    result = dict(discovery)
    result.update(
        {
            "verification_status": status,
            "verification_score": int(max(0, min(100, score))),
            "verification_reason": reason,
            "verification_evidence": evidence,
            "verification_timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )
    if response is not None:
        for key in (
            "original_url",
            "final_url",
            "status_code",
            "redirect",
            "redirect_chain",
            "reachable",
            "resource_exists",
            "resource_existence",
            "response_class",
            "confidence",
            "raw_evidence",
            "error",
            "error_type",
            "failure_reason",
        ):
            if key in response:
                result[key] = response[key]
        result["verification_status"] = status
        if response.get("resource_existence") != "redirected":
            if status in {"Verified", "Likely", "Strong Evidence", "Medium Evidence"}:
                result["resource_exists"] = True
                result["resource_existence"] = "exists"
            elif response.get("status_code") is not None and 200 <= response.get("status_code", 0) <= 299:
                result["resource_exists"] = None
                result["resource_existence"] = "unverified"
    return result


def _score_from_evidence(evidence_count: int, conflict: bool = False) -> int:
    score = 20 + (evidence_count * 15)
    if conflict:
        score -= 15
    return int(max(0, min(100, score)))


def _looks_like_login_form(body: bytes) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    return "<form" in text and ("password" in text or "username" in text or "login" in text)


def _contains_admin_keywords(body: bytes, title: str) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    title_text = title.lower()
    keywords = ["admin", "dashboard", "control", "management", "cpanel", "console"]
    return any(keyword in text or keyword in title_text for keyword in keywords)


def _contains_auth_fields(body: bytes) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    return "type=\"password\"" in text or "name=\"password\"" in text or "input" in text and "username" in text


def _contains_auth_keywords(body: bytes, title: str) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    title_text = title.lower()
    keywords = ["login", "signin", "authenticate", "authorization", "credential", "session"]
    return any(keyword in text or keyword in title_text for keyword in keywords)


def _is_swagger_payload(body: bytes, title: str, content_type: str) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    title_text = title.lower()
    return ("swagger" in text or "openapi" in text or "redoc" in text) and ("json" in content_type.lower() or "text/html" in content_type.lower())


def _contains_openapi_version(body: bytes) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    return "openapi" in text and re.search(r"\b3\.[0-9]+\b", text)


def _contains_swagger_ui_assets(body: bytes, headers: Dict[str, Any]) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    return "swagger-ui" in text or "swagger-ui.css" in text or "swagger-ui-bundle" in text


def _contains_graphql_markers(body: bytes, title: str) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    title_text = title.lower()
    return "graphql" in text or "graphiql" in text or "playground" in title_text


def _contains_developer_keywords(body: bytes, title: str) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    title_text = title.lower()
    keywords = ["developer", "api", "docs", "documentation", "portal"]
    return any(keyword in text or keyword in title_text for keyword in keywords)


def _looks_like_security_txt(text: str) -> bool:
    normalized = text.strip().splitlines()
    if not normalized:
        return False
    required = ["contact:", "expires:"]
    present = [line.lower().startswith(prefix) for prefix in ["contact:", "expires:"] for line in normalized if line.lower().startswith(prefix)]
    return any(present) and len([line for line in normalized if line.strip()]) >= 2


def _looks_like_robots_txt(text: str) -> bool:
    lower_text = text.lower()
    return "user-agent" in lower_text and ("disallow" in lower_text or "allow" in lower_text)


def _looks_like_well_known_resource(text: str) -> bool:
    lower_text = text.lower()
    return bool(text.strip()) and ("{" in lower_text or "http" in lower_text or "contact" in lower_text or "issuer" in lower_text)


def _extract_generator(body: bytes, headers: Dict[str, Any]) -> Optional[str]:
    text = body.decode("utf-8", errors="ignore")
    meta_match = re.search(r"<meta[^>]+name=['\"]generator['\"][^>]+content=['\"]([^\"]+)['\"]", text, re.IGNORECASE)
    if meta_match:
        return meta_match.group(1)
    header_values = [headers.get(name, "") for name in ["X-Powered-By", "Server"] if headers.get(name)]
    return header_values[0] if header_values else None


def _extract_framework_headers(headers: Dict[str, Any]) -> bool:
    return any(header.lower() in {"x-powered-by", "server"} for header in headers.keys())


def _contains_framework_path_markers(body: bytes, title: str) -> bool:
    text = body.decode("utf-8", errors="ignore").lower()
    title_text = title.lower()
    markers = ["wordpress", "wp-content", "laravel", "drupal", "django", "flask", "rails", "spring", "react"]
    return any(marker in text or marker in title_text for marker in markers)


def _extract_title(body: bytes) -> str:
    text = body.decode("utf-8", errors="ignore")
    match = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()


def _extract_redirect(headers: Dict[str, Any]) -> Optional[str]:
    return headers.get("Location") or headers.get("location")


def _normalize_target(target_url: str) -> Optional[str]:
    if not isinstance(target_url, str):
        return None
    value = target_url.strip()
    if not value:
        return None
    parsed = urlparse(value)
    if not parsed.scheme or not parsed.netloc:
        return None
    return value.rstrip("/")
