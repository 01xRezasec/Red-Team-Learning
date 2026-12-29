"""Synthetic HTTP fixture for the local security-configuration lab."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class LabHandler(BaseHTTPRequestHandler):
    server_version = "ScaryNetLab/1.0"
    sys_version = ""

    def _send(self, body=True):
        if self.server.secure_mode:
            self.send_response(200)
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Set-Cookie", "lab_session=synthetic; Secure; HttpOnly; SameSite=Lax; Path=/")
        else:
            self.send_response(200)
            self.send_header("Set-Cookie", "lab_session=synthetic; Path=/")
        payload = b"Synthetic ScaryNet lab fixture\n"
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if body:
            self.wfile.write(payload)

    def do_GET(self):
        self._send()

    def do_HEAD(self):
        self._send(body=False)

    def do_OPTIONS(self):
        self.send_response(204)
        methods = "GET, HEAD, OPTIONS" if self.server.secure_mode else "GET, HEAD, OPTIONS, TRACE"
        self.send_header("Allow", methods)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_TRACE(self):
        self.send_response(200)
        self.send_header("Content-Type", "message/http")
        self.end_headers()
        self.wfile.write(b"TRACE is intentionally exposed by this synthetic weak fixture.\n")

    def log_message(self, fmt, *args):
        return

def main():
    parser = argparse.ArgumentParser(description="Start a synthetic HTTP fixture on IPv4 loopback only.")
    parser.add_argument("--port", type=int, default=8765, help="Local TCP port (default: 8765)")
    parser.add_argument("--secure", action="store_true", help="Serve the hardened comparison profile")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), LabHandler)
    server.daemon_threads = True
    server.secure_mode = args.secure
    profile = "hardened comparison" if args.secure else "intentionally weak training"
    print(f"ScaryNet {profile} fixture listening on http://127.0.0.1:{args.port}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping fixture.")
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
