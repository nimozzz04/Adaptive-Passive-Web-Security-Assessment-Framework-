from __future__ import annotations

import re
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse
from urllib.request import Request
from urllib.error import HTTPError, URLError, URLError as UrlError
from requests.exceptions import RequestException

from http_response_classification import classify_http_response, classify_request_failure
from scoped_http import ScopeValidationError, scoped_request


def urlopen(
    request: Request,
    timeout: float,
    local_validation_mode: bool = False,
    scope_url: Optional[str] = None,
) -> Any:
    return scoped_request(
        request.get_method(),
        request.full_url,
        timeout=timeout,
        verify=not (
            local_validation_mode
            and urlparse(request.full_url).scheme.lower() == "https"
        ),
        headers=dict(request.header_items()),
        local_validation=local_validation_mode,
        scope_url=scope_url,
    )


class AdaptiveDiscoveryEngine:
    """Read-only discovery engine for public evidence collection."""

    def __init__(
        self,
        timeout: float = 5.0,
        user_agent: Optional[str] = None,
        local_validation_mode: bool = False,
    ) -> None:
        self.timeout = timeout
        self.user_agent = user_agent or "AdaptiveDiscoveryEngine/1.0"
        self.local_validation_mode = local_validation_mode
        self._scope_url: Optional[str] = None
        self._seen_urls: set[str] = set()
        self._probe_results: List[Dict[str, Any]] = []

    def run(self, target_url: str) -> Dict[str, Any]:
        normalized_target = self._normalize_target(target_url)
        if not normalized_target:
            return self._empty_result()

        self._scope_url = normalized_target
        self._seen_urls.clear()
        self._probe_results.clear()
        result = {
            "security_resources": self._discover_security_resources(normalized_target),
            "administrative_surfaces": self._discover_administrative_surfaces(normalized_target),
            "developer_interfaces": self._discover_developer_interfaces(normalized_target),
            "framework_evidence": self._discover_framework_evidence(normalized_target),
            "identity_exposure": self._discover_identity_exposure(normalized_target),
            "configuration_exposure": self._discover_configuration_exposure(normalized_target),
            "probe_results": self._probe_results,
        }
        return result

    def _discover_security_resources(self, target_url: str) -> List[Dict[str, Any]]:
        paths = [
            "robots.txt",
            "security.txt",
            "humans.txt",
            "sitemap.xml",
            "manifest.json",
            "/.well-known/security.txt",
            "/.well-known/change-password",
            "/.well-known/openid-configuration",
            "/.well-known/assetlinks.json",
            "/.well-known/apple-app-site-association",
        ]
        return self._discover_paths(target_url, paths, category="security_resources")

    def _discover_administrative_surfaces(self, target_url: str) -> List[Dict[str, Any]]:
        paths = [
            "/admin",
            "/login",
            "/signin",
            "/dashboard",
            "/auth",
            "/user/login",
            "/admin/login",
            "/cpanel",
            "/phpmyadmin",
            "/wp-admin",
        ]
        return self._discover_paths(target_url, paths, category="administrative_surfaces")

    def _discover_developer_interfaces(self, target_url: str) -> List[Dict[str, Any]]:
        paths = [
            "/swagger",
            "/swagger-ui",
            "/openapi.json",
            "/swagger.json",
            "/api/docs",
            "/graphql",
            "/redoc",
        ]
        return self._discover_paths(target_url, paths, category="developer_interfaces")

    def _discover_framework_evidence(self, target_url: str) -> List[Dict[str, Any]]:
        return []

    def _discover_identity_exposure(self, target_url: str) -> List[Dict[str, Any]]:
        return []

    def _discover_configuration_exposure(self, target_url: str) -> List[Dict[str, Any]]:
        paths = ["README", "CHANGELOG", "LICENSE", "VERSION"]
        return self._discover_paths(target_url, paths, category="configuration_exposure")

    def _discover_paths(self, target_url: str, paths: Sequence[str], category: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for path in paths:
            url = self._build_url(target_url, path)
            if not url or url in self._seen_urls:
                continue
            self._seen_urls.add(url)
            result = self._probe(url, category=category, subcategory=path)
            self._probe_results.append(result)
            if result["resource_exists"] is True or result["resource_existence"] in {
                "unverified",
                "redirected",
                "authentication_protected",
                "restricted",
            }:
                results.append(result)
        return results

    def _probe(self, url: str, category: str, subcategory: str) -> Dict[str, Any]:
        request = Request(url, headers={"User-Agent": self.user_agent}, method="GET")
        body = b""
        response_headers: Dict[str, Any] = {}
        error_details: Dict[str, Any] = {}
        try:
            response = self._open_with_retry(request)
            if response is None:
                raise ConnectionError("The HTTP client returned no response")
            body = (
                getattr(response, "content", None)
                if response
                else b""
            )
            if body is None and response:
                body = response.read()
            body = body or b""
            status_code = getattr(
                response, "status_code", getattr(response, "status", 200)
            )
            response_headers = dict(getattr(response, "headers", {}) or {})
            content_type = response_headers.get("Content-Type", "")
            content_length = len(body)
            title = self._extract_title(body)
            redirect = self._extract_redirect(response)
            reachable = True
            final_url = self._get_final_url(response, url)
        except HTTPError as exc:
            body = exc.read() if exc else b""
            status_code = getattr(exc, "code", 0)
            response_headers = dict(getattr(exc, "headers", {}) or {})
            content_type = response_headers.get("Content-Type", "")
            content_length = len(body)
            title = self._extract_title(body)
            redirect = self._extract_redirect(exc)
            reachable = True
            final_url = self._get_final_url(exc, url)
        except (URLError, ssl.SSLError, TimeoutError, socket.timeout, ConnectionError, OSError) as exc:
            status_code = 0
            content_type = ""
            content_length = 0
            title = ""
            redirect = None
            reachable = False
            final_url = url
            error_details = classify_request_failure(exc)
        except Exception as exc:
            if getattr(exc, "code", None) is not None:
                body = exc.read() if hasattr(exc, "read") else b""
                status_code = getattr(exc, "code", 0)
                response_headers = dict(getattr(exc, "headers", {}) or {})
                content_type = response_headers.get("Content-Type", "")
                content_length = len(body)
                title = self._extract_title(body)
                redirect = self._extract_redirect(exc)
                reachable = True
                final_url = self._get_final_url(exc, url)
            else:
                status_code = 0
                content_type = ""
                content_length = 0
                title = ""
                redirect = None
                reachable = False
                final_url = url
                error_details = classify_request_failure(exc)

        classification = classify_http_response(status_code)
        if redirect:
            redirect = urljoin(url, redirect)
        if final_url != url and not redirect:
            redirect = final_url
        if final_url != url:
            classification = {
                **classification,
                "resource_exists": None,
                "resource_existence": "redirected",
                "verification_status": "Redirected",
            }
        redirect_chain = [redirect] if redirect else []
        return {
            "url": url,
            "original_url": url,
            "final_url": final_url,
            "category": category,
            "subcategory": subcategory,
            "status_code": status_code,
            "reachable": reachable,
            "resource_exists": classification["resource_exists"],
            "resource_existence": classification["resource_existence"],
            "response_class": classification["response_class"],
            "verification_status": classification["verification_status"],
            "redirect": redirect,
            "redirect_chain": redirect_chain,
            "content_type": content_type,
            "content_length": content_length,
            "title": title,
            "response_headers": response_headers,
            "raw_evidence": {
                "body_excerpt": body[:16_384].decode("utf-8", errors="replace"),
                "body_truncated": len(body) > 16_384,
                "content_length": content_length,
                "headers": response_headers,
            },
            "evidence": self._build_evidence(status_code, reachable, redirect, title),
            "timestamp": self._timestamp(),
            **error_details,
        }

    def _open_with_retry(self, request: Request, retries: int = 2) -> Any:
        last_error: Optional[Exception] = None
        for attempt in range(retries + 1):
            try:
                if self.local_validation_mode:
                    return urlopen(
                        request,
                        timeout=self.timeout,
                        local_validation_mode=True,
                        scope_url=self._scope_url,
                    )
                return urlopen(
                    request,
                    timeout=self.timeout,
                    scope_url=self._scope_url,
                )
            except HTTPError as exc:
                raise exc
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
            ) as exc:
                last_error = exc
                if attempt == retries:
                    raise exc
                time.sleep(0.2)
        raise last_error if last_error is not None else RuntimeError("Request failed")

    def _build_evidence(self, status_code: int, reachable: bool, redirect: Optional[str], title: str) -> List[Dict[str, Any]]:
        evidence: List[Dict[str, Any]] = []
        if reachable:
            evidence.append({"type": "reachable", "value": True})
        if status_code:
            evidence.append({"type": "status_code", "value": status_code})
        if redirect:
            evidence.append({"type": "redirect", "value": redirect})
        if title:
            evidence.append({"type": "title", "value": title})
        return evidence

    def _extract_title(self, body: bytes) -> str:
        try:
            text = body.decode("utf-8", errors="ignore")
        except Exception:
            return ""
        match = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        if match:
            return re.sub(r"\s+", " ", match.group(1)).strip()
        return ""

    def _extract_redirect(self, response: Any) -> Optional[str]:
        if response is None:
            return None
        headers = getattr(response, "headers", None)
        if headers is None:
            return None
        location = headers.get("Location") or headers.get("location")
        return location if location else None

    def _get_final_url(self, response: Any, requested_url: str) -> str:
        if response is None:
            return requested_url
        geturl = getattr(response, "geturl", None)
        final_url = geturl() if callable(geturl) else getattr(response, "url", requested_url)
        return str(final_url or requested_url)

    def _build_url(self, base_url: str, path: str) -> Optional[str]:
        if not base_url:
            return None
        if path.startswith("http://") or path.startswith("https://"):
            return path
        if path.startswith("/"):
            return urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        return urljoin(base_url.rstrip("/") + "/", path)

    def _normalize_target(self, target_url: str) -> Optional[str]:
        if not isinstance(target_url, str):
            return None
        trimmed = target_url.strip()
        if not trimmed:
            return None
        parse_result = urlparse(trimmed)
        if not parse_result.scheme or not parse_result.netloc:
            return None
        return trimmed.rstrip("/")

    def _empty_result(self) -> Dict[str, Any]:
        return {
            "security_resources": [],
            "administrative_surfaces": [],
            "developer_interfaces": [],
            "framework_evidence": [],
            "identity_exposure": [],
            "configuration_exposure": [],
            "probe_results": [],
        }

    def _timestamp(self) -> str:
        return datetime.now(timezone.utc).isoformat()


def run_adaptive_discovery(
    target_url: str,
    local_validation_mode: bool = False,
) -> Dict[str, Any]:
    return AdaptiveDiscoveryEngine(
        local_validation_mode=local_validation_mode
    ).run(target_url)
