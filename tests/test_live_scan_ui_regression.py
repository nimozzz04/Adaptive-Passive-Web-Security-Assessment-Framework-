from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import app
import cve_engine
import pila_engine
import requests
import thesis_orchestrator
import xcti_engine
from streamlit.testing.v1 import AppTest


class _LoopbackHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><title>Offline fixture</title><body>fixture</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "FixtureHTTP/1.0")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def test_streamlit_scan_button_finalizes_partial_and_failed_scan_runs(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{server.server_port}"
    report_failure_enabled = [True]
    original_requests_get = requests.get
    app_path = Path(app.__file__).resolve()

    def controlled_requests_get(url, *args, **kwargs):
        if str(url).startswith("https://api.cisa.gov/"):
            return _JsonResponse({"vulnerabilities": []})
        return original_requests_get(url, *args, **kwargs)

    class _JsonResponse:
        status_code = 200

        def __init__(self, payload):
            self.payload = payload

        def json(self):
            return self.payload

    def controlled_dashboard(state):
        if report_failure_enabled[0]:
            raise RuntimeError("controlled dashboard failure")
        return original_build_dashboard(state)

    def failed_thesis_bridge(*_args, **_kwargs):
        raise RuntimeError("controlled thesis bridge failure")

    original_build_dashboard = xcti_engine.build_research_dashboard
    monkeypatch.setattr(requests, "get", controlled_requests_get)
    monkeypatch.setattr(
        cve_engine,
        "fetch_nvd_data_structured",
        lambda *_args, **_kwargs: {"status": "empty", "records": [], "complete": True},
    )
    monkeypatch.setattr(
        pila_engine,
        "analyze_passive_infrastructure_leakage",
        lambda _target: {
            "status": "Completed",
            "certificate": {},
            "dns": {},
            "ct_logs": {"status": "Unavailable"},
            "findings": [],
            "recommendations": [],
            "errors": [],
            "summary": "Loopback test fixture.",
        },
    )
    monkeypatch.setattr(
        xcti_engine,
        "build_research_dashboard",
        controlled_dashboard,
    )

    try:
        app_test = AppTest.from_file(str(app_path), default_timeout=60).run()
        assert not app_test.exception
        app_test.text_input[0].set_value(target)
        next(box for box in app_test.checkbox if box.label.startswith("I confirm")).check()
        next(button for button in app_test.button if button.label == "Run Live CVE Scan").click()
        app_test.run()
        assert not app_test.exception

        first_result = app_test.session_state["live_scan_result"]
        first_scan_id = first_result["scan_id"]
        assert first_result["result_status"] == "finalized"
        assert first_result["target"] == target
        assert first_result["collection_mode"] == "authorized_non_intrusive"
        assert first_result["stages"]["target_validation"] == "completed"
        assert first_result["stages"]["profile_collection"] == "completed"
        assert first_result["stages"]["nmap"] == "skipped"
        assert first_result["stages"]["research_reporting"] == "failed"
        assert first_result["errors"][0]["message"] == "controlled dashboard failure"
        assert first_result["fingerprint"]["scan_id"] == first_scan_id
        assert first_result["evidence_bundle"]["fingerprint"] == first_result["fingerprint"]
        assert "ctci" in first_result["final_assessment"]
        assert first_result["stages"]["thesis_pipeline"] in {
            "completed", "partial", "failed", "unavailable"
        }

        report_failure_enabled[0] = False
        monkeypatch.setattr(thesis_orchestrator, "run_thesis_integration", failed_thesis_bridge)
        next(button for button in app_test.button if button.label == "Run Live CVE Scan").click()
        app_test.run()
        assert not app_test.exception

        second_result = app_test.session_state["live_scan_result"]
        thesis_result = second_result["thesis_result"]
        assert second_result["scan_id"] != first_scan_id
        assert second_result["result_status"] == "finalized"
        assert second_result["target"] == target
        assert thesis_result["source_metadata"]["scan_id"] == second_result["scan_id"]
        assert thesis_result["payload"]["status"] == "failed"
        assert second_result["stages"]["thesis_pipeline"] == "failed"
        assert any(
            error.get("message") == "controlled thesis bridge failure"
            for error in thesis_result["payload"]["errors"]
        )
        assert first_scan_id not in repr(thesis_result)
        assert app_test.session_state["thesis_result"] == thesis_result
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_streamlit_scan_button_finalizes_invalid_target_without_requests():
    app_path = Path(app.__file__).resolve()
    app_test = AppTest.from_file(str(app_path), default_timeout=45).run()
    assert not app_test.exception
    app_test.text_input[0].set_value("not-a-valid-url")
    next(box for box in app_test.checkbox if box.label.startswith("I confirm")).check()
    next(button for button in app_test.button if button.label == "Run Live CVE Scan").click()
    app_test.run()

    result = app_test.session_state["live_scan_result"]
    assert not app_test.exception
    assert result["result_status"] == "finalized"
    assert result["scan_status"] == "failed"
    assert result["stages"]["target_validation"] == "failed"
    assert result["stages"]["profile_collection"] == "unavailable"
    assert result["errors"][0]["stage"] == "target_validation"
