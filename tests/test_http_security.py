from __future__ import annotations
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest
from lab.http_security import AssessmentError, assess_headers, assess_methods, run_assessment

class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=()")
        self.send_header("Set-Cookie", "session=secret-value; HttpOnly; SameSite=Lax")
        self.end_headers()
        self.wfile.write(b"synthetic")

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Allow", "GET, HEAD, OPTIONS, TRACE")
        self.end_headers()

    def log_message(self, fmt, *args):
        return

@pytest.fixture
def local_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

def test_rejects_invalid_ports():
    for port in (0, -1, 65536, True, 1.5):
        with pytest.raises(ValueError):
            run_assessment(port=port)

def test_rejects_unbounded_timeout():
    for timeout in (0, 0.01, 5.1, True):
        with pytest.raises(ValueError):
            run_assessment(timeout=timeout)

def test_cookie_values_are_never_disclosed():
    headers = [
        ("Content-Security-Policy", "default-src 'self'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=()"),
        ("Set-Cookie", "session=top-secret; HttpOnly; SameSite=Lax"),
    ]
    findings, observed = assess_headers(headers)
    assert not any(item["check"] == "cookie:1:httponly" for item in findings)
    assert observed["cookies"][0]["name"] == "session"
    assert "top-secret" not in repr(observed)
    assert "top-secret" not in repr(findings)

def test_missing_cookie_flags_are_reported():
    findings, _ = assess_headers([("Set-Cookie", "lab_session=synthetic; Path=/")])
    checks = {item["check"] for item in findings}
    assert {"cookie:1:secure", "cookie:1:httponly", "cookie:1:samesite"} <= checks

def test_hsts_is_not_assessed_over_plain_http():
    _, observed = assess_headers([])
    assert observed["strict-transport-security"]["status"] == "not_assessed"

def test_trace_method_is_flagged():
    findings, methods = assess_methods([("Allow", "GET, HEAD, OPTIONS, TRACE")])
    assert "TRACE" in methods
    assert any(item["check"] == "method:trace" and item["severity"] == "high" for item in findings)

def test_end_to_end_assessment_is_loopback_only(local_server):
    report = run_assessment(port=local_server)
    assert report["scope"]["host"] == "127.0.0.1"
    assert report["http_response"]["status"] == 200
    assert any(item["check"] == "method:trace" for item in report["findings"])
    assert report["summary"]["finding_count"] >= 1

def test_connection_failure_has_no_remote_fallback():
    with pytest.raises(AssessmentError):
        run_assessment(port=1, timeout=0.2)
