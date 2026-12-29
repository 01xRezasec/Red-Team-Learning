#!/usr/bin/env python3
"""Conservative TCP/HTTP exposure audit restricted to 127.0.0.1."""
from __future__ import annotations

import argparse
import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

ALLOWED_HOST = "127.0.0.1"
EXPECTED_PORTS = (8765,)


def validate_ports(ports: Iterable[int]) -> list[int]:
    values = list(ports)
    if not values:
        raise ValueError("at least one port is required")
    if len(values) != len(set(values)):
        raise ValueError("duplicate ports are not allowed")
    if any(not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535 for port in values):
        raise ValueError("ports must be integers in the range 1..65535")
    return values


def probe_http(host: str, port: int, timeout: float = 0.5) -> dict[str, object]:
    """Observe TCP reachability first, then make a bounded HTTP HEAD probe."""
    if host != ALLOWED_HOST:
        raise ValueError(f"target must be exactly {ALLOWED_HOST}; remote targets are prohibited")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer in the range 1..65535")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not 0.1 <= timeout <= 5:
        raise ValueError("timeout must be between 0.1 and 5 seconds")

    try:
        conn = socket.create_connection((ALLOWED_HOST, port), timeout=timeout)
    except OSError:
        return {
            "port": port,
            "state": "closed_or_unresponsive",
            "protocol": None,
            "probe_status": "connection_failed",
            "http_status_line": None,
            "server_header": None,
        }

    # A successful TCP handshake is evidence of an open TCP port. Failures
    # after this point must not downgrade that observation to "closed".
    with conn:
        conn.settimeout(timeout)
        try:
            conn.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response = conn.recv(4096)
        except OSError:
            response = b""

    first_line = response.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    headers = response.split(b"\r\n\r\n", 1)[0].split(b"\r\n")[1:]
    server_header = next(
        (
            line.split(b":", 1)[1].strip().decode("latin-1", errors="replace")
            for line in headers
            if line.lower().startswith(b"server:")
        ),
        None,
    )
    is_http = first_line.startswith("HTTP/")
    return {
        "port": port,
        "state": "open",
        "protocol": "http" if is_http else "unknown",
        "probe_status": "http_response" if is_http else "no_http_response",
        "http_status_line": first_line or None,
        "server_header": server_header,
    }


def audit(host: str, ports: Iterable[int], expected_ports: Iterable[int] = EXPECTED_PORTS,
          timeout: float = 0.5) -> dict[str, object]:
    if host != ALLOWED_HOST:
        raise ValueError(f"target must be exactly {ALLOWED_HOST}; remote targets are prohibited")
    checked_ports = validate_ports(ports)
    expected = set(validate_ports(expected_ports))
    observations = [probe_http(host, port, timeout) for port in checked_ports]
    for item in observations:
        item["classification"] = "expected" if item["state"] == "open" and item["port"] in expected else (
            "unexpected" if item["state"] == "open" else "not_observed")
    open_ports = [item["port"] for item in observations if item["state"] == "open"]
    unexpected = [item["port"] for item in observations if item["classification"] == "unexpected"]
    return {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": host,
        "scope": "IPv4 loopback only; no remote hosts are permitted",
        "checked_ports": checked_ports,
        "expected_ports": sorted(expected),
        "observations": observations,
        "summary": {"open_ports": open_ports, "unexpected_open_ports": unexpected,
                    "finding_count": len(unexpected)},
        "limitations": [
            "Only the explicitly supplied TCP ports were checked.",
            "A successful HTTP HEAD response is a protocol hint, not a complete service fingerprint.",
            "A TCP-open service that does not return HTTP is reported as open with an unknown protocol.",
            "Closed and unresponsive ports are grouped together when a TCP connection cannot be established.",
            "This result does not assess vulnerabilities, authentication, TLS, or external reachability.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=ALLOWED_HOST, help="Must be exactly 127.0.0.1")
    parser.add_argument("--ports", default="8765,8766", help="Comma-separated TCP ports to check")
    parser.add_argument("--expected-ports", default="8765", help="Comma-separated ports approved by this lab")
    parser.add_argument("--timeout", type=float, default=0.5, help="Per-connection timeout in seconds (0.1..5)")
    parser.add_argument("--output", type=Path, default=Path("assessment.json"), help="JSON report path")
    args = parser.parse_args()
    if not 0.1 <= args.timeout <= 5:
        parser.error("--timeout must be between 0.1 and 5 seconds")
    try:
        ports = [int(value.strip()) for value in args.ports.split(",") if value.strip()]
        expected = [int(value.strip()) for value in args.expected_ports.split(",") if value.strip()]
        result = audit(args.host, ports, expected, args.timeout)
    except ValueError as exc:
        parser.error(str(exc))
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], indent=2))
    print(f"Report written to {args.output}")


if __name__ == "__main__":
    main()
