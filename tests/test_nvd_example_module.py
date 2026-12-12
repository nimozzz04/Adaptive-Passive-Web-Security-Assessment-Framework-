import importlib

import nvd_test


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


def test_nvd_example_module_import_has_no_request(monkeypatch):
    def unexpected_request(*args, **kwargs):
        raise AssertionError("Import must not make an NVD request")

    monkeypatch.setattr(nvd_test.requests, "get", unexpected_request)
    importlib.reload(nvd_test)


def test_nvd_example_callable_returns_cves_and_http_error(monkeypatch):
    calls = []

    def success(url, params, timeout):
        calls.append((url, params, timeout))
        return FakeResponse(200, {"vulnerabilities": [
            {"cve": {"id": "CVE-2024-0001", "metrics": {"cvssMetricV2": [
                {"cvssData": {"baseScore": 7.5}}
            ]}}}
        ]})

    monkeypatch.setattr(nvd_test.requests, "get", success)
    cpe = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    assert nvd_test.get_nvd_vulnerabilities(cpe) == [
        {"id": "CVE-2024-0001", "score": 7.5}
    ]
    assert calls[0][1] == {"cpeName": cpe}
    assert calls[0][2] == 10

    monkeypatch.setattr(nvd_test.requests, "get", lambda *args, **kwargs: FakeResponse(429))
    assert nvd_test.get_nvd_vulnerabilities(cpe) == "Error: 429"
