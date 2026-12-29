# HTTP Security Configuration Assessment

**ScaryNet Red-Team-Learning | Practical Lab 02**

A controlled assessment of HTTP security headers, cookie attributes, and advertised methods using a synthetic web fixture bound exclusively to IPv4 loopback.

> **Authorization and scope:** The fixture binds to 127.0.0.1 only. The auditor has no target-host option and connects only to the literal address 127.0.0.1. Use this exercise only on the machine you control.

## Learning objectives

- Inspect common browser-facing security headers.
- Review Secure, HttpOnly, and SameSite cookie attributes without collecting cookie values.
- Identify potentially risky methods advertised by an HTTP Allow header.
- Distinguish an observed configuration weakness from a confirmed exploitable vulnerability.
- Compare an intentionally weak synthetic profile with a hardened profile.

## Requirements

- Python 3.10 or newer.
- No third-party runtime dependencies for the lab itself.
- pytest is required only to run the test suite.

## Run the intentionally weak fixture

From the repository root, open two terminals.

**Terminal A — start the synthetic service:**

\`\`\`bash
python -m lab.web_fixture
\`\`\`

It listens on http://127.0.0.1:8765 and intentionally omits several security headers and cookie flags. It also advertises TRACE to demonstrate why method exposure should be reviewed.

**Terminal B — run the assessment:**

\`\`\`bash
python -m lab.http_security --port 8765 --output http-assessment.json
\`\`\`

The report contains sanitized observations and findings. Cookie values and response bodies are not stored.

## Compare with the hardened profile

Stop the first fixture with Ctrl+C, then start:

\`\`\`bash
python -m lab.web_fixture --secure
\`\`\`

Run the same assessment command again. The hardened profile supplies the selected security headers and cookie flags and does not advertise TRACE. The report should contain fewer findings.

The hardened profile is an instructional comparison, not a universal production configuration. Policy directives must be tailored to the real application's assets, identity flows, embedding requirements, and browser support.

## Checks performed

| Area | Assessment |
|---|---|
| Content Security Policy | Presence check only; directive semantics are not fully evaluated |
| X-Content-Type-Options | Checks for header presence |
| Referrer-Policy | Checks for header presence |
| Permissions-Policy | Checks for header presence |
| Frame protection | Checks CSP or X-Frame-Options presence |
| Cookies | Checks Secure, HttpOnly, SameSite; values are discarded |
| HTTP methods | Reviews methods advertised by OPTIONS/Allow |
| HSTS and TLS | Not assessed because this fixture uses plain HTTP |

## Evidence and interpretation

A missing header is a configuration observation, not proof of an exploitable vulnerability. Validate the application's context, browser behavior, reverse-proxy configuration, authentication model, and deployment architecture before assigning final risk.

The Allow header is advisory evidence. It does not prove that a method is accepted on every route or that authorization is missing.

## Security properties and limitations

- The target address is hard-coded as 127.0.0.1; there is no hostname or remote-target input.
- The fixture binds to 127.0.0.1, not 0.0.0.0.
- One explicitly selected TCP port and the root path are assessed.
- Each request has a bounded timeout (0.1–5 seconds).
- Response reads are bounded; response bodies and cookie values are excluded from reports.
- Redirects are not followed.
- HSTS, TLS versions, certificates, authentication, authorization, CSRF, application logic, and exploitability are out of scope.
- Header presence checks do not prove that policy values are sufficiently restrictive.
- An advertised method is not proof of effective method availability.

## Tests

\`\`\`bash
python -m pip install pytest
python -m pytest -q
\`\`\`

## Cleanup

Stop the fixture with Ctrl+C and remove the generated http-assessment.json when no longer needed. The lab does not modify persistent system configuration.

---

Maintained by **ScaryNet** — Reza Mahmoudi.
