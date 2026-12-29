"""Bounded DNS security posture assessment for one explicitly supplied domain."""
from __future__ import annotations

import argparse
import json
import re
import sys
import ipaddress
from datetime import datetime, timezone
from pathlib import Path

import dns.flags
import dns.rcode
import dns.resolver

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "CAA")
MAX_SELECTORS = 10
DEFAULT_TIMEOUT = 2.0


class AssessmentError(Exception):
    """A bounded DNS assessment could not be completed."""


def normalize_domain(value: str) -> str:
    value = value.strip().rstrip(".")
    if not value or len(value) > 253 or "/" in value or ":" in value:
        raise ValueError("provide one valid DNS domain name")
    try:
        normalized = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("domain name is not valid IDNA") from exc
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        pass
    else:
        raise ValueError("provide a DNS domain name, not an IP address")
    labels = normalized.split(".")
    if any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
        raise ValueError("domain name contains an invalid label")
    return normalized


def normalize_selectors(values: list[str] | None) -> list[str]:
    selectors = []
    for value in values or []:
        item = value.strip().lower()
        if not item or not re.fullmatch(r"[a-z0-9_-]{1,63}", item):
            raise ValueError(f"invalid DKIM selector: {value!r}")
        if item not in selectors:
            selectors.append(item)
    if len(selectors) > MAX_SELECTORS:
        raise ValueError(f"at most {MAX_SELECTORS} explicit DKIM selectors are allowed")
    return selectors


def _txt(record) -> str:
    return b"".join(record.strings).decode("utf-8", errors="replace")


def _has_servfail_response(exc: Exception) -> bool:
    """Return true only when dnspython exposes an actual SERVFAIL response."""
    for item in getattr(exc, "kwargs", {}).get("errors", []):
        if isinstance(item, tuple) and item:
            response = item[-1]
            if response is not None and hasattr(response, "rcode"):
                try:
                    if response.rcode() == dns.rcode.SERVFAIL:
                        return True
                except (AttributeError, ValueError):
                    pass
    return False


def collect_records(domain: str, timeout: float = DEFAULT_TIMEOUT,
                    nameserver: str | None = None,
                    selectors: list[str] | None = None) -> tuple[dict[str, list[str]], dict]:
    domain = normalize_domain(domain)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.2 <= timeout <= 5.0:
        raise ValueError("timeout must be between 0.2 and 5.0 seconds")
    selectors = normalize_selectors(selectors)
    resolver = dns.resolver.Resolver(configure=True)
    resolver.search = []
    resolver.timeout = float(timeout)
    resolver.lifetime = float(timeout)
    if nameserver:
        try:
            import ipaddress
            nameserver = str(ipaddress.ip_address(nameserver))
        except ValueError as exc:
            raise ValueError("resolver must be an IPv4 or IPv6 address") from exc
        resolver.nameservers = [nameserver]

    queries: dict[str, list[str]] = {}
    dnssec_signals = []
    names = {kind: domain for kind in RECORD_TYPES}
    names["DMARC"] = f"_dmarc.{domain}"
    for selector in selectors:
        names[f"DKIM:{selector}"] = f"{selector}._domainkey.{domain}"

    domain_status = "unknown"
    query_count = 0
    for kind, qname in names.items():
        rrtype = "TXT" if kind == "DMARC" or kind.startswith("DKIM:") else kind
        is_apex_query = qname == domain
        query_count += 1
        try:
            answer = resolver.resolve(qname, rrtype, search=False, raise_on_no_answer=False)
            values = []
            if answer.rrset is not None:
                for record in answer:
                    if rrtype == "TXT":
                        values.append(_txt(record))
                    elif rrtype == "SOA":
                        values.append(f"mname={record.mname} rname={record.rname} serial={record.serial}")
                    else:
                        values.append(record.to_text())
            queries[kind] = values
            if answer.response is not None:
                dnssec_signals.append(bool(answer.response.flags & dns.flags.AD))
                if is_apex_query and answer.response.rcode() == dns.rcode.NOERROR:
                    domain_status = "exists"
            if is_apex_query and answer.rrset is None:
                queries[f"_status:{kind}"] = ["NOANSWER"]
        except dns.resolver.NXDOMAIN:
            queries[kind] = []
            queries[f"_status:{kind}"] = ["NXDOMAIN"]
            if is_apex_query:
                domain_status = "not_found"
                break
        except dns.resolver.NoAnswer:
            queries[kind] = []
            queries[f"_status:{kind}"] = ["NOANSWER"]
            if is_apex_query:
                domain_status = "exists"
        except dns.resolver.NoNameservers as exc:
            queries[kind] = []
            error_kind = "SERVFAIL" if _has_servfail_response(exc) else "NO_NAMESERVERS"
            queries[f"_error:{kind}"] = [error_kind]
            if is_apex_query:
                domain_status = "indeterminate"
                break
        except (dns.resolver.LifetimeTimeout, dns.exception.Timeout):
            queries[kind] = []
            queries[f"_error:{kind}"] = ["TIMEOUT"]
            if is_apex_query:
                domain_status = "indeterminate"
                break
    meta = {
        "resolver": nameserver or "system-configured",
        "dnssec_ad_observed": any(dnssec_signals) if dnssec_signals else None,
        "dnssec_note": "AD is a resolver-provided signal, not independent DNSSEC validation by this tool.",
        "query_count": query_count,
        "domain_status": domain_status,
    }
    return queries, meta


def analyze_records(domain: str, records: dict[str, list[str]], metadata: dict | None = None) -> dict:
    domain = normalize_domain(domain)
    findings = []
    domain_status = (metadata or {}).get("domain_status", "exists")
    assessment_status = "completed"
    if domain_status == "not_found":
        assessment_status = "domain_not_found"
    elif domain_status == "indeterminate":
        assessment_status = "dns_error"

    def add(check, severity, title, evidence, remediation):
        findings.append({"check": check, "severity": severity, "title": title,
                         "evidence": evidence, "remediation": remediation})

    if assessment_status != "completed":
        return {
            "schema_version": "1.0",
            "tool": "ScaryNet DNS Security Configuration Assessment",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "scope": {"domain": domain, "mode": "single-domain DNS record assessment"},
            "assessment_status": assessment_status,
            "metadata": metadata or {},
            "records": {},
            "findings": [],
            "summary": {"finding_count": 0, "severity_counts": {
                level: 0 for level in ("critical", "high", "medium", "low", "info")
            }},
            "limitations": [
                "Security posture checks are skipped when the domain does not exist or DNS resolution is indeterminate.",
                "DNS errors are not evidence that SPF, DMARC, or CAA records are missing."
            ]
        }

    spf = [v for v in records.get("TXT", []) if v.lower().startswith("v=spf1")]
    if not spf:
        add("spf:missing", "medium", "No SPF policy observed", {"record_type": "TXT", "count": 0},
            "Publish one SPF record for the domain after inventorying all legitimate sending services.")
    elif len(spf) > 1:
        add("spf:multiple", "high", "Multiple SPF records observed", {"spf_record_count": len(spf)},
            "Consolidate senders into one SPF policy; multiple SPF records cause PermError.")
    else:
        policy = spf[0].lower()
        if re.search(r"(?:^|\s)\+all(?:\s|$)", policy):
            add("spf:plus-all", "high", "SPF policy uses +all", {"all_mechanism": "+all"},
                "Replace +all with a policy aligned to verified senders; test before enforcement.")
        elif re.search(r"(?:^|\s)\?all(?:\s|$)", policy):
            add("spf:neutral-all", "low", "SPF policy ends with ?all", {"all_mechanism": "?all"},
                "Review whether a neutral policy meets the domain's anti-spoofing objectives.")
        elif re.search(r"(?:^|\s)~all(?:\s|$)", policy):
            add("spf:softfail", "info", "SPF uses a softfail policy", {"all_mechanism": "~all"},
                "Consider -all only after all legitimate senders are identified and monitored.")
        elif not re.search(r"(?:^|\s)-all(?:\s|$)", policy):
            add("spf:no-terminal-all", "low", "SPF policy has no explicit all mechanism", {"record_observed": True},
                "Review the intended default treatment of senders not matched by the policy.")

    dmarc = [v for v in records.get("DMARC", []) if v.lower().startswith("v=dmarc1")]
    if not dmarc:
        add("dmarc:missing", "medium", "No DMARC policy observed", {"record_name": f"_dmarc.{domain}"},
            "Publish a DMARC record, initially monitoring legitimate mail flows before enforcement.")
    elif len(dmarc) > 1:
        add("dmarc:multiple", "high", "Multiple DMARC records observed", {"record_count": len(dmarc)},
            "Publish one valid DMARC record at the organizational domain.")
    else:
        tags = {}
        duplicate = []
        for part in dmarc[0].split(";"):
            key, sep, value = part.strip().partition("=")
            if sep:
                key = key.strip().lower()
                if key in tags:
                    duplicate.append(key)
                tags[key] = value.strip().lower()
        if duplicate:
            add("dmarc:duplicate-tags", "medium", "Duplicate DMARC tags observed",
                {"duplicate_tags": sorted(set(duplicate))}, "Remove duplicate tags and validate the record syntax.")
        policy = tags.get("p")
        if policy == "none":
            add("dmarc:monitor-only", "info", "DMARC is in monitoring mode", {"policy": "none"},
                "Review aggregate reports and consider quarantine/reject only after validating legitimate senders.")
        elif policy not in {"quarantine", "reject"}:
            add("dmarc:policy-invalid-or-missing", "medium", "DMARC policy is missing or unrecognized",
                {"policy_present": policy is not None}, "Set a valid p=none, p=quarantine, or p=reject policy.")

    if not records.get("CAA"):
        add("caa:missing", "info", "No CAA record observed", {"record_type": "CAA"},
            "Consider CAA records to declare which certificate authorities may issue certificates.")

    if records.get("NS") and len(set(records["NS"])) < 2:
        add("ns:single-observed", "info", "Only one NS target observed",
            {"observed_ns_count": len(set(records["NS"]))},
            "Confirm authoritative DNS redundancy with the DNS provider; this lookup alone cannot assess provider resilience.")

    for key in records:
        if key.startswith("DKIM:") and not records[key]:
            selector = key.split(":", 1)[1]
            add(f"dkim:not-found:{selector}", "info", "Explicit DKIM selector not found",
                {"selector": selector}, "Confirm the selector from legitimate mail headers and verify its DNS publication.")

    findings.sort(key=lambda item: ({"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[item["severity"]], item["check"]), reverse=True)
    counts = {level: sum(item["severity"] == level for item in findings)
              for level in ("critical", "high", "medium", "low", "info")}
    return {
        "schema_version": "1.0",
        "tool": "ScaryNet DNS Security Configuration Assessment",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "scope": {"domain": domain, "mode": "single-domain DNS record assessment"},
        "assessment_status": assessment_status,
        "metadata": metadata or {},
        "records": records,
        "findings": findings,
        "summary": {"finding_count": len(findings), "severity_counts": counts},
        "limitations": [
            "Only the explicitly supplied domain and explicitly supplied DKIM selectors are queried.",
            "No subdomain discovery, brute force, zone transfer, zone walking, or recursive enumeration is performed.",
            "DNS responses depend on the selected resolver and may be cached or filtered.",
            "DNSSEC AD is reported only as a resolver signal; this tool does not independently validate the DNSSEC chain.",
            "SPF and DMARC checks are intentionally limited and are not complete RFC validators.",
            "DKIM is checked only for selectors explicitly provided by the operator.",
            "Absence of CAA or a single observed NS answer is informational, not proof of vulnerability.",
            "Generic TXT values may contain verification tokens and are not collected into the report."
        ]
    }


def run_assessment(domain: str, timeout: float = DEFAULT_TIMEOUT,
                   nameserver: str | None = None,
                   selectors: list[str] | None = None) -> dict:
    records, metadata = collect_records(domain, timeout, nameserver, selectors)
    # Generic TXT data is intentionally excluded; SPF is retained for policy analysis.
    generic = records.get("TXT", [])
    records["TXT"] = [value for value in generic if value.lower().startswith("v=spf1")]
    return analyze_records(domain, records, metadata)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Assess DNS security records for one explicitly named domain.")
    parser.add_argument("--domain", required=True, help="One domain you own or are authorized to assess")
    parser.add_argument("--resolver", help="Optional DNS resolver IP address")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Per-query timeout in seconds (0.2-5)")
    parser.add_argument("--dkim-selector", action="append", default=[], help="Explicit DKIM selector; may be repeated (max 10)")
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args(argv)
    try:
        report = run_assessment(args.domain, args.timeout, args.resolver, args.dkim_selector)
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
