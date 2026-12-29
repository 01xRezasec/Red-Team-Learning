"""Loopback-only HTTP security configuration assessment."""
from __future__ import annotations
import argparse
import http.client
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

TARGET = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_TIMEOUT = 2.0
MAX_RESPONSE_BYTES = 4096
TOKEN_RE = re.compile(r"^[!#$%&'*+.^_|~0-9A-Za-z-]+$")

HEADER_RULES = (
    ("content-security-policy", "medium", "Define a restrictive Content-Security-Policy appropriate to the application."),
    ("x-content-type-options", "low", "Set X-Content-Type-Options: nosniff."),
    ("referrer-policy", "low", "Set an explicit Referrer-Policy."),
    ("permissions-policy", "low", "Restrict browser features the application does not need."),
)

class AssessmentError(Exception):
    """A bounded local assessment could not be completed."""

def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer between 1 and 65535")
    return port

def _parse_allow(value: str | None) -> list[str]:
    if not value:
        return []
    return sorted({part.strip().upper() for part in value.split(",")
                   if part.strip() and TOKEN_RE.fullmatch(part.strip())})

def _cookie_attributes(raw: str) -> tuple[str, set[str], dict[str, str]]:
    parts = [part.strip() for part in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    flags: set[str] = set()
    values: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        if not sep:
            flags.add(key)
        else:
            values[key] = value.strip()
    return name, flags, values

def _finding(check: str, severity: str, title: str, evidence: dict, remediation: str) -> dict:
    return {"check": check, "severity": severity, "title": title,
            "evidence": evidence, "remediation": remediation}

def assess_headers(headers: list[tuple[str, str]]) -> tuple[list[dict], dict]:
    normalized: dict[str, list[str]] = {}
    for name, value in headers:
        normalized.setdefault(name.lower(), []).append(value.strip())
    findings = []
    observed = {}
    titles = {
        "content-security-policy": "Content Security Policy not observed",
        "x-content-type-options": "Missing MIME-sniffing protection",
        "referrer-policy": "Referrer policy not observed",
        "permissions-policy": "Permissions Policy not observed",
    }
    for header, severity, remediation in HEADER_RULES:
        values = normalized.get(header, [])
        observed[header] = values
        if not values:
            findings.append(_finding(f"header:{header}", severity, titles[header],
                                     {"header": header, "observed": False}, remediation))
    csp = normalized.get("content-security-policy", [])
    xfo = normalized.get("x-frame-options", [])
    observed["x-frame-options"] = xfo
    if not csp and not xfo:
        findings.append(_finding("header:frame-protection", "low",
            "No clickjacking protection observed",
            {"content_security_policy": False, "x_frame_options": False},
            "Use CSP frame-ancestors; consider X-Frame-Options for legacy clients."))
    observed["strict-transport-security"] = {
        "status": "not_assessed",
        "reason": "Plain HTTP is used; HSTS must be assessed over HTTPS."
    }
    cookies = []
    for index, raw in enumerate(normalized.get("set-cookie", []), 1):
        name, flags, values = _cookie_attributes(raw)
        item = {"index": index, "name": name or f"unnamed-{index}",
                "secure": "secure" in flags, "httponly": "httponly" in flags,
                "samesite": values.get("samesite", "").lower() or None}
        cookies.append(item)
        if "secure" not in flags:
            findings.append(_finding(f"cookie:{index}:secure", "medium",
                "Cookie missing Secure attribute", {"cookie_name": item["name"], "secure": False},
                "Set Secure on cookies that must only be sent over HTTPS."))
        if "httponly" not in flags:
            findings.append(_finding(f"cookie:{index}:httponly", "medium",
                "Cookie missing HttpOnly attribute", {"cookie_name": item["name"], "httponly": False},
                "Set HttpOnly when client-side scripts do not need to read the cookie."))
        if not item["samesite"]:
            findings.append(_finding(f"cookie:{index}:samesite", "low",
                "Cookie missing SameSite attribute", {"cookie_name": item["name"], "samesite": None},
                "Set an appropriate SameSite policy; SameSite=None requires Secure."))
        elif item["samesite"] == "none" and "secure" not in flags:
            findings.append(_finding(f"cookie:{index}:samesite-none", "medium",
                "SameSite=None cookie lacks Secure",
                {"cookie_name": item["name"], "samesite": "none", "secure": False},
                "Cookies using SameSite=None must also include Secure."))
    observed["cookies"] = cookies
    return findings, observed

def assess_methods(headers: list[tuple[str, str]]) -> tuple[list[dict], list[str]]:
    allow = [value for name, value in headers if name.lower() == "allow"]
    methods = sorted({method for value in allow for method in _parse_allow(value)})
    findings = []
    for method in methods:
        if method in {"TRACE", "CONNECT"}:
            findings.append(_finding(f"method:{method.lower()}", "high",
                f"Potentially unsafe HTTP method advertised: {method}",
                {"method": method, "source": "Allow response header"},
                f"Disable {method} unless a documented application requirement justifies it."))
        elif method in {"PUT", "DELETE"}:
            findings.append(_finding(f"method:{method.lower()}", "medium",
                f"State-changing HTTP method advertised: {method}",
                {"method": method, "source": "Allow response header"},
                f"Confirm {method} is required and protected by authorization, CSRF defenses, and audit logging."))
    return findings, methods

def run_assessment(port: int = DEFAULT_PORT, timeout: float = DEFAULT_TIMEOUT) -> dict:
    _validate_port(port)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 5.0:
        raise ValueError("timeout must be between 0.1 and 5.0 seconds")
    def request(method: str):
        connection = http.client.HTTPConnection(TARGET, port, timeout=float(timeout))
        try:
            connection.request(method, "/", headers={
                "User-Agent": "ScaryNet-Local-Lab/1.0", "Connection": "close"})
            response = connection.getresponse()
            status, reason, headers = response.status, response.reason, response.getheaders()
            response.read(MAX_RESPONSE_BYTES)
            return status, reason, headers
        except (OSError, http.client.HTTPException, TimeoutError) as exc:
            raise AssessmentError(f"Local {method} request failed: {type(exc).__name__}") from exc
        finally:
            connection.close()
    status, reason, headers = request("GET")
    options_status, _, options_headers = request("OPTIONS")
    findings, observed = assess_headers(headers)
    method_findings, methods = assess_methods(options_headers)
    findings.extend(method_findings)
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    findings.sort(key=lambda item: (-order[item["severity"]], item["check"]))
    return {
        "schema_version": "1.0",
        "tool": "ScaryNet HTTP Security Configuration Assessment",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "scope": {"scheme": "http", "host": TARGET, "port": port, "path": "/"},
        "http_response": {"status": status, "reason": reason},
        "observations": {"security_headers": observed, "allowed_methods": methods,
                         "options_status": options_status},
        "findings": findings,
        "summary": {"finding_count": len(findings),
            "severity_counts": {level: sum(f["severity"] == level for f in findings)
                                for level in ("critical", "high", "medium", "low", "info")}},
        "limitations": [
            "Target is fixed to IPv4 loopback 127.0.0.1; no hostname or remote target is accepted.",
            "Only one selected TCP port and the root path are assessed.",
            "Plain HTTP is used; HSTS and TLS configuration are not assessed.",
            "Header presence is checked, not the semantic strength of every policy directive.",
            "Allow is an advertised-method hint, not proof each method is executable.",
            "Authentication, authorization, CSRF, application logic, and exploitability are out of scope.",
            "Cookie values and response bodies are not included in evidence."
        ]
    }

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Assess HTTP security on 127.0.0.1 only.")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Local TCP port (default: 8765)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Per-request timeout (0.1-5.0 seconds)")
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args(argv)
    try:
        report = run_assessment(args.port, args.timeout)
    except (ValueError, AssessmentError) as exc:
        print(f"Assessment error: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(rendered, end="")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
