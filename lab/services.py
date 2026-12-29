#!/usr/bin/env python3
"""Start deterministic HTTP services bound exclusively to IPv4 loopback."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread


class LabHandler(BaseHTTPRequestHandler):
    server_version = "ScaryNetLab/1.0"
    sys_version = ""

    def do_HEAD(self) -> None:  # noqa: N802 - stdlib handler API
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler API
        body = b"ScaryNet isolated exposure assessment lab\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        print("[lab-service] " + (fmt % args))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-port", type=int, default=8765)
    parser.add_argument("--debug-port", type=int, default=8766)
    parser.add_argument("--without-debug", action="store_true", help="Start only the expected application service")
    args = parser.parse_args()

    ports = [args.app_port] + ([] if args.without_debug else [args.debug_port])
    if len(set(ports)) != len(ports) or any(port < 1024 or port > 65535 for port in ports):
        parser.error("ports must be unique integers in the range 1024..65535")

    servers: list[ThreadingHTTPServer] = []
    threads: list[Thread] = []
    try:
        for port in ports:
            server = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
            servers.append(server)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            threads.append(thread)
            role = "expected application" if port == args.app_port else "intentionally unexpected debug service"
            print(f"Started {role} at http://127.0.0.1:{port}")
        print("Services are loopback-only. Press Ctrl+C to stop the lab.")
        for thread in threads:
            thread.join()
    except KeyboardInterrupt:
        print("\nStopping lab services...")
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    main()
