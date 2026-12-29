# Local Service Exposure Assessment

**ScaryNet Red-Team-Learning | Practical Lab 01**

A small, reproducible assessment exercise for identifying unexpected local TCP services, validating HTTP behavior, comparing observations with an explicit service baseline, and producing machine-readable evidence.

> **Safety boundary:** This lab is hard-coded to IPv4 loopback (`127.0.0.1`). It rejects all other targets and does not scan networks, public hosts, or third-party systems. Run it only on a machine you control.

## Learning objectives

- Distinguish an observed open service from an approved service.
- Collect bounded, sanitized protocol evidence.
- Explain why a port being open is not, by itself, proof of a vulnerability.
- Produce a repeatable JSON assessment and verify remediation.

## Requirements

- Python 3.10 or newer.
- No third-party runtime dependencies.
- A local TCP port pair available (defaults: `8765` and `8766`).

## Quick start

From the repository root, open two terminals.

**Terminal A — start the isolated lab services:**

```bash
python -m lab.services
```

The app service listens on `127.0.0.1:8765`; an intentionally unexpected debug-like service listens on `127.0.0.1:8766`. Both are synthetic HTTP fixtures and contain no real credentials or sensitive data.

**Terminal B — perform the assessment:**

```bash
python -m lab.audit --host 127.0.0.1 --ports 8765,8766 --expected-ports 8765 --output assessment.json
```

Expected result: port `8765` is classified as `expected`; port `8766` is classified as `unexpected`; `finding_count` is `1`. The report includes a UTC timestamp, scope, observations, and limitations.

## Validate remediation

Stop the services with `Ctrl+C` in Terminal A. Restart only the expected application service:

```bash
python -m lab.services --without-debug
```

Run the same assessment command again. The unexpected-open-port finding should disappear. A port that is not observed is not proof that the service was securely removed in every possible execution context; verify the process and host configuration independently.

## Optional Nmap cross-check

If Nmap is already installed, you may independently compare the local observation:

```bash
nmap -sT -sV -p 8765,8766 127.0.0.1
```

Keep the target exactly `127.0.0.1`. Nmap is optional and is not required by the lab. Its service-detection output may differ from this lab's deliberately conservative HTTP hint.

## Evidence and interpretation

Retain `assessment.json` as the primary machine-readable artifact. For a professional finding, record:

- Assessment date and exact scope.
- Approved service baseline and its owner/rationale.
- Observed port, protocol hint, and sanitized response metadata.
- Why the service is unexpected and whether business need exists.
- Remediation performed and a repeated verification result.

Do not label an unexpected open port as a confirmed vulnerability without validating its exposure, access controls, business context, and impact.

## Security properties and limitations

- The scanner accepts only the literal target `127.0.0.1`; remote destinations are rejected before socket creation.
- The service fixtures bind only to `127.0.0.1`, never `0.0.0.0` or a LAN interface.
- Only explicitly supplied TCP ports are checked; this is not a full port scan.
- The HTTP HEAD probe reads at most 4096 bytes and uses a bounded connection timeout.
- Closed and unresponsive ports are grouped together.
- A protocol hint is not comprehensive fingerprinting. TLS, UDP, authentication, vulnerabilities, firewall policy, and external reachability are out of scope.
- The report timestamp is generated locally in UTC; it is not a trusted timestamping service.

## Tests

```bash
python -m pip install pytest
python -m pytest -q
```

Tests use an ephemeral loopback-only HTTP fixture and verify target restrictions, port validation, protocol observation, and finding classification.

## Cleanup

Stop the lab process with `Ctrl+C`. Remove the generated `assessment.json` when it is no longer needed. No persistent system configuration is changed.

---

Maintained by **ScaryNet** — Reza Mahmoudi.
