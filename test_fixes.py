import pytest
from urllib.parse import parse_qs, urlparse

import pila_engine
import xcti_engine


class _FakeResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def test_pila_dns_unavailable_does_not_report_missing_dns_records(monkeypatch):
    requested_urls = []
    tls_attempts = []

    def unavailable_request(url, timeout=pila_engine.DEFAULT_TIMEOUT):
        requested_urls.append(url)
        return None

    def unavailable_tls(hostname, port, **kwargs):
        tls_attempts.append((hostname, port, kwargs["pinned_address"]))
        raise OSError("mocked offline TLS")

    monkeypatch.setattr(pila_engine, "_safe_request", unavailable_request)
    monkeypatch.setattr(
        pila_engine,
        "resolve_pinned_address",
        lambda *_args, **_kwargs: "203.0.113.8",
    )
    monkeypatch.setattr(pila_engine, "create_pinned_socket", unavailable_tls)

    report = pila_engine.analyze_passive_infrastructure_leakage("https://example.invalid")
    assert report["dns"]["status"] == "Unavailable"
    assert report["dns"]["spf_record"] == "Unavailable"
    assert report["dns"]["dmarc_record"] == "Unavailable"
    assert report["dns"]["caa_present"] is None
    assert report["certificate"]["status"] == "Unavailable"
    assert report["ct_logs"]["status"] == "Unavailable"
    assert len(tls_attempts) == 2
    assert len(requested_urls) == 8
    assert all(urlparse(url).hostname in {"cloudflare-dns.com", "crt.sh"} for url in requested_urls)


def test_pila_parses_mocked_dns_and_certificate_transparency_success(monkeypatch):
    dns_answers = {
        "A": [{"data": "192.0.2.10"}],
        "AAAA": [{"data": "2001:db8::10"}],
        "CNAME": [{"data": "edge.example.com"}],
        "MX": [{"priority": 10, "exchange": "mail.example.com"}],
        "TXT": [{"data": "v=spf1 -all"}, {"data": "v=DMARC1; p=reject"}],
        "NS": [{"data": "ns1.example.com"}],
        "CAA": [{"data": "0 issue \"ca.example\""}],
    }
    requested_urls = []

    def mocked_request(url, timeout=pila_engine.DEFAULT_TIMEOUT):
        requested_urls.append(url)
        parsed = urlparse(url)
        if parsed.hostname == "cloudflare-dns.com":
            record_type = parse_qs(parsed.query)["type"][0]
            return _FakeResponse(200, {"Status": 0, "Answer": dns_answers[record_type]})
        if parsed.hostname == "crt.sh":
            return _FakeResponse(200, [
                {"name_value": "www.example.com\nadmin.example.com"},
                {"name_value": "example.net"},
            ])
        raise AssertionError(f"Unexpected mocked infrastructure URL: {url}")

    monkeypatch.setattr(pila_engine, "_safe_request", mocked_request)
    dns = pila_engine._collect_dns_metadata("example.com")
    ct_logs = pila_engine._collect_ct_logs("example.com")

    assert dns["status"] == "Available"
    assert dns["a_records"] == ["192.0.2.10"]
    assert dns["spf_record"] == "v=spf1 -all"
    assert dns["dmarc_record"] == "v=DMARC1; p=reject"
    assert dns["caa_present"] is True
    assert ct_logs["status"] == "Available"
    assert ct_logs["display_subdomains"] == ["admin.example.com", "www.example.com"]
    assert len(requested_urls) == 8


def test_etre_generates_interpretations_when_evidence_exists():
    fingerprint = {
        "server_banner": "cloudflare",
        "inspected_headers": {"Content-Security-Policy": "default-src 'self'", "Strict-Transport-Security": "max-age=31536000"},
        "tls_certificate": {"version": "TLS 1.3"},
        "server_version": "",
        "framework": "",
        "waf_detected": True,
        "waf": "Cloudflare",
    }
    report = xcti_engine.build_evidence_transition_reasoning_report(fingerprint)
    assert report["rule_interpretations"]
    assert any(item["rule_id"] == "cdn_proxy_detected" for item in report["rule_interpretations"])


def test_conflict_detection_ignores_missing_evidence():
    report = xcti_engine.analyze_conflicts({"server": "", "cookie_technology": "", "html_technology": ""})
    assert report["conflict_detected"] is False
    assert report["status"] == "No direct conflict detected"


def test_provider_detection_only_reports_explicit_matches():
    fingerprint = {
        "server_banner": "cloudflare",
        "headers": {"cf-ray": "abc123"},
        "inspected_headers": {"x-sp-url": "https://cdn.example.net"},
    }
    provider_summary = xcti_engine._detect_provider_indicators(fingerprint)
    providers = [item["provider"] for item in provider_summary.get("providers", [])]
    assert providers == ["Cloudflare"]


def test_php_is_not_inferred_from_generic_markers():
    fingerprint = {
        "server_banner": "cloudflare",
        "adaptive_evidence": {
            "set_cookie": "csrftoken=abc; xsrf=xyz",
            "html_text": "Google Tag Manager gtag.js",
            "meta_generator": "Google",
        },
    }
    report = xcti_engine.build_technology_attribution_report(fingerprint)
    assert report["origin_technology"] == "Hidden / Not directly visible"
    assert report["origin_version"] == "Unknown"
