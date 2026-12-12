from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import app
from adaptive_discovery_engine import run_adaptive_discovery
from attack_surface_evidence_correlator import correlate_attack_surface
from explainable_attack_surface_assessment_engine import build_explainable_attack_surface_assessment
from exposure_verification_engine import verify_discovered_surface


class _FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/robots.txt":
            status, body, content_type = 200, "User-agent: *\nDisallow: /admin\n", "text/plain"
        elif self.path == "/admin":
            status, body, content_type = 200, (
                "<html><title>Admin Login</title><form><input name='username'>"
                "<input type='password'></form></html>"
            ), "text/html"
        else:
            status, body, content_type = 404, "Not found", "text/plain"
        encoded = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Server", "FixtureHTTP/1.0")
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *_args):
        pass


def test_authorized_non_intrusive_scan_against_controlled_local_fixture():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{server.server_port}"
    try:
        scan = app.new_live_scan_result(target)
        scan["collection_mode"] = "authorized_non_intrusive"
        profile = app.profile_universal_website(target)
        discovery = run_adaptive_discovery(target)
        verification = verify_discovered_surface(discovery, target)
        correlation = correlate_attack_surface(discovery, verification)
        assessment = build_explainable_attack_surface_assessment(correlation["attack_surface_objects"])

        scan["profile"] = profile
        scan["evidence_bundle"] = {
            "discovery": discovery,
            "verification": verification,
            "correlation": correlation,
        }
        scan["final_assessment"] = assessment
        scan["stages"].update({
            "target_validation": "completed",
            "target_collection": "completed",
            "attack_surface": "completed",
        })
        result = app.finalize_live_scan_result(scan)

        assert result["result_status"] == "finalized"
        assert result["target"] == target
        assert result["collection_mode"] == "authorized_non_intrusive"
        assert profile["status"] == "Active", profile.get("error")
        assert any(item["url"].endswith("/robots.txt") for item in discovery["security_resources"])
        assert any(item["url"].endswith("/admin") for item in discovery["administrative_surfaces"])
        assert len(result["final_assessment"]["assessments"]) >= 1
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
