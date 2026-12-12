from __future__ import annotations

from typing import Any, Dict, Optional


def classify_http_response(status_code: Any) -> Dict[str, Any]:
    """Classify HTTP reachability separately from resource existence."""
    try:
        status = int(status_code)
    except (TypeError, ValueError):
        status = 0

    if 200 <= status <= 299:
        response_class = "successful"
        resource_existence = "unverified"
        resource_exists: Optional[bool] = None
        verification_status = "Not Verified"
    elif 300 <= status <= 399:
        response_class = "redirect"
        resource_existence = "redirected"
        resource_exists = None
        verification_status = "Redirected"
    elif status == 401:
        response_class = "authentication_required"
        resource_existence = "authentication_protected"
        resource_exists = None
        verification_status = "Authentication Required"
    elif status == 403:
        response_class = "restricted"
        resource_existence = "restricted"
        resource_exists = None
        verification_status = "Restricted"
    elif status == 404:
        response_class = "not_found"
        resource_existence = "not_found"
        resource_exists = False
        verification_status = "Not Found"
    elif status == 410:
        response_class = "gone"
        resource_existence = "gone"
        resource_exists = False
        verification_status = "Gone"
    elif status == 429:
        response_class = "rate_limited"
        resource_existence = "inconclusive"
        resource_exists = None
        verification_status = "Inconclusive"
    elif 500 <= status <= 599:
        response_class = "server_error"
        resource_existence = "inconclusive"
        resource_exists = None
        verification_status = "Inconclusive"
    else:
        response_class = "inconclusive"
        resource_existence = "inconclusive"
        resource_exists = None
        verification_status = "Inconclusive"

    return {
        "response_class": response_class,
        "resource_existence": resource_existence,
        "resource_exists": resource_exists,
        "verification_status": verification_status,
    }


def classify_request_failure(error: BaseException) -> Dict[str, Any]:
    """Preserve request failure details without implying an HTTP response."""
    reason = getattr(error, "reason", error)
    error_type = type(reason).__name__
    error_reason = str(reason)
    return {
        "response_class": "network_error",
        "resource_existence": "inconclusive",
        "resource_exists": None,
        "verification_status": "Not Verified",
        "error_type": error_type,
        "failure_reason": f"{error_type}: {error_reason}",
    }
