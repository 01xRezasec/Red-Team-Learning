from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest

from lab.audit import ALLOWED_HOST, audit, probe_http, validate_ports


class Handler(BaseHTTPRequestHandler):
    def do_HEAD(self):  # noqa: N802
        self.send_response(204)
        self.send_header("Server", "LabFixture/1.0")
        self.end_headers()

    def log_message(self, *_args):
        pass


@pytest.fixture
def http_service():
    server = ThreadingHTTPServer((ALLOWED_HOST, 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_probe_identifies_loopback_http_service(http_service):
    result = probe_http(ALLOWED_HOST, http_service)
    assert result["state"] == "open"
    assert result["protocol"] == "http"
    assert result["http_status_line"].startswith("HTTP/")


def test_audit_marks_unapproved_open_port_unexpected(http_service):
    result = audit(ALLOWED_HOST, [http_service], expected_ports=[http_service + 1])
    assert result["summary"]["unexpected_open_ports"] == [http_service]
    assert result["summary"]["finding_count"] == 1


def test_remote_target_is_rejected_before_network_activity():
    with pytest.raises(ValueError, match="remote targets are prohibited"):
        audit("192.0.2.10", [80])


@pytest.mark.parametrize("ports", [[], [80, 80], [0], [65536], [True]])
def test_invalid_port_sets_are_rejected(ports):
    with pytest.raises(ValueError):
        validate_ports(ports)


def test_probe_rejects_non_loopback_target():
    with pytest.raises(ValueError, match="remote targets are prohibited"):
        probe_http("198.51.100.10", 8080)


def test_probe_rejects_unbounded_timeout(http_service):
    with pytest.raises(ValueError, match="timeout must be between"):
        probe_http(ALLOWED_HOST, http_service, timeout=60)
