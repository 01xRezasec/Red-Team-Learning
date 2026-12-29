# DNS Security Assessment

**ScaryNet Red-Team-Learning | Practical Lab 03**

A bounded DNS posture assessment for one explicitly supplied domain. It collects selected DNS record types and evaluates a small set of defensible email and certificate-issuance configuration signals.

> **Authorization boundary:** Assess only a domain you own or have explicit permission to assess. This lab queries one domain; it does not discover subdomains or perform broad reconnaissance.

## Learning objectives

- Inspect common DNS records and understand their operational roles.
- Review SPF and DMARC posture without treating every non-enforcing policy as a vulnerability.
- Check DKIM only when selectors are explicitly supplied.
- Understand the limits of resolver-based DNSSEC signals.
- Produce a sanitized JSON report with evidence, severity, and remediation.

## Requirements

- Python 3.10 or newer.
- `dnspython` runtime dependency.
- pytest for the test suite.

Install dependencies from the repository root:

```bash
python -m pip install -r requirements.txt
python -m pip install pytest
```

## Run an assessment

Use a domain in your authorized scope:

```bash
python -m lab.dns_security --domain example.com --output dns-assessment.json
```

Optionally choose a resolver and explicitly known DKIM selectors:

```bash
python -m lab.dns_security --domain example.com --resolver 1.1.1.1 --dkim-selector selector1 --dkim-selector selector2
```

The resolver option accepts an IP address only. Query timeout is bounded from 0.2 to 5 seconds; at most ten explicit DKIM selectors are accepted.

## Checks performed

| Area | Assessment |
|---|---|
| DNS records | A, AAAA, CNAME, MX, NS, SOA, TXT, CAA |
| SPF | Missing/multiple records and selected terminal mechanisms |
| DMARC | Missing/multiple records, duplicate tags, policy recognition, monitor-only mode |
| DKIM | TXT lookup for explicitly supplied selectors only |
| CAA | Presence/absence signal |
| DNSSEC | Reports resolver AD bit as a signal; no independent chain validation |

Generic TXT values are excluded from the report to avoid publishing domain-verification tokens. SPF and DMARC records are retained because their policy content is the subject of the assessment.

## DNS response handling

The tool distinguishes an absent record (NOANSWER/NODATA) from a nonexistent name (NXDOMAIN) and resolver failures (SERVFAIL, other nameserver errors, and TIMEOUT). If the explicitly supplied apex domain returns NXDOMAIN, the assessment stops and reports `assessment_status: domain_not_found` with no SPF/DMARC/CAA findings. If the apex lookup fails due to a resolver error or timeout, it reports `assessment_status: dns_error` and skips posture findings. These states must not be interpreted as missing security records.

## Interpretation notes

- Multiple SPF records are a strong configuration error because receivers may return PermError.
- SPF `~all` is reported as informational; it is not automatically classified as a vulnerability.
- DMARC `p=none` is monitoring mode, not inherently a defect. Enforcement should follow legitimate-sender inventory and report analysis.
- Missing CAA and a single observed NS target are informational observations, not proof of exploitable weakness.
- A missing DKIM selector means only that the explicitly supplied selector was not observed. It does not establish that the domain lacks DKIM; other selectors may exist.
- DNS answers depend on resolver configuration, caching, filtering, and authoritative propagation.

## Safety and limitations

- One explicit domain is required; URLs, IP literals, paths, and wildcard scopes are rejected.
- No subdomain enumeration, wordlists, brute force, zone transfer, zone walking, or high-volume queries.
- Only up to ten operator-supplied DKIM selectors are checked.
- The DNSSEC AD bit is trusted as resolver-provided metadata and is not independent validation.
- SPF/DMARC parsing is intentionally limited, not a complete standards validator.
- Generic TXT records are not retained in the report.
- This is configuration assessment, not exploit validation or a guarantee of email deliverability.

## Tests

```bash
python -m pytest -q
```

Tests use deterministic record fixtures and do not require live DNS access.

## Cleanup

Remove the generated `dns-assessment.json` report when it is no longer needed. No persistent host or DNS configuration is changed.

---

Maintained by **ScaryNet** — Reza Mahmoudi.
