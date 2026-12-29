# ScaryNet — Red Team Learning

**Think. Build. Secure.**

An independently maintained learning and lab workspace by **ScaryNet**, created by **Reza Mahmoudi**. Its purpose is to turn authorized security experiments into clear, reproducible exercises with evidence, analysis, and defensive takeaways.

> **Authorization boundary:** Use this material only in systems and environments you own or have explicit permission to assess. Do not apply lab procedures to public or third-party systems.

## Start here

1. Read the scope and safety boundary before attempting any exercise.
2. Check the repository folders and the status of each exercise.
3. Reproduce only documented steps inside an authorized lab.
4. Record observations and sanitized evidence.
5. Review limitations, remediation, and cleanup instructions.

## Available practical exercises

| Exercise | Focus | Status |
|---|---|---|
| [Local Service Exposure Assessment](lab/README.md) | Loopback-only TCP service inventory, approved-baseline comparison, evidence, and remediation verification | Available for review |
| [HTTP Security Configuration Assessment](labs/http-security-configuration/README.md) | Loopback-only HTTP headers, cookie attributes, and advertised methods | Under review |
| [DNS Security Assessment](labs/dns-security-assessment/README.md) | Bounded single-domain DNS records, SPF/DMARC posture, explicit DKIM selectors, and CAA | Under review |

The exercises are intentionally non-linear; this repository is not a sequential course. See [the lab index](labs/README.md) for the current inventory.

## Roadmap

| Area | Expected material | Status |
|---|---|---|
| Lab setup | Local lab architecture, prerequisites, and environment configuration | Initial lab available |
| Reconnaissance | Controlled discovery and attack-surface observation exercises | Planned |
| Enumeration | Service, HTTP, and DNS configuration analysis within explicit scope | Initial exercises available |
| Scenarios | Documented, reproducible Red Team exercises | Planned |
| Evidence | Sanitized sample evidence and integrity workflows | Initial JSON evidence workflows available |
| Analysis | Findings, validation, impact, and technical reasoning | Initial exercises available |
| Remediation | Defensive fixes and verification steps | Initial exercises available |
| Reports | Clear technical reports and case studies | Planned |

**Status accuracy:** A roadmap label is not a claim that an area is complete. An exercise is available only when its documentation, required files, and validation are present.

## Exercise quality standard

Each published exercise should include, where relevant:

- Objective and explicit authorized scope
- Lab topology and prerequisites
- Exact setup and execution steps
- Expected observations and sample output
- Evidence collection and validation method
- Findings, impact, and defensive remediation
- Known limitations and cleanup instructions

A short, verifiable exercise is more useful than an undocumented collection of commands.

## Contributing

Contributions should improve reproducibility, safety, clarity, or defensive value. Before proposing a new exercise, describe its objective, required lab environment, authorization boundary, evidence plan, and cleanup method. Do not submit secrets, live credentials, private keys, access tokens, personal information, or unredacted third-party data.

## Evidence and privacy

Use synthetic or sanitized lab data. Keep sensitive raw evidence outside this public repository. Never commit credentials, private keys, access tokens, personal information, real customer data, or unredacted evidence from third-party systems.

## Related ScaryNet projects

- [ScaryNet GitHub profile](https://github.com/01xRezasec)
- [ScaryNet website](https://01xrezasec.github.io/)
- [Linux Security Auditor](https://github.com/01xRezasec/linux-security-auditor) — a separate read-only SSH configuration assessment tool.

Each project has its own purpose, documentation, and development lifecycle; this repository is not a combined toolkit.

## Maintainer and contact

**ScaryNet** — created and maintained by **Reza Mahmoudi**.

- GitHub: <https://github.com/01xRezasec>
- Website: <https://01xrezasec.github.io/>
- Email: scarynet3@gmail.com

## License

A license will be added when the repository's distributable content and licensing scope are finalized. Until then, no open-source reuse permission is granted by this README.
