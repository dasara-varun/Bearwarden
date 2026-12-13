# Security policy

## Status

Bearwarden is **pre-alpha** and its cryptography has not been independently audited. Do not use it for real secrets yet.

## Reporting a vulnerability

Please **do not** open a public issue for a security vulnerability.

Until a dedicated security mailbox is published, report privately to the maintainer listed in the repository profile, or use GitHub’s private vulnerability reporting for this repository. Include:

- affected component and version/commit,
- a description of the issue and impact,
- reproduction steps or a proof of concept,
- any suggested fix or mitigation.

We aim to acknowledge within 3 business days and to provide a remediation plan within 10 business days. Please give us 90 days before public disclosure, or less if the issue is already public or actively exploited.

## Scope

In scope:

- `crates/bearwarden-core` cryptography and formats,
- the CLI and any client applications,
- the server fork and API,
- self-host deployment artifacts.

Out of scope for now:

- missing hardening that depends on the hosting provider,
- issues in third-party dependencies that are already public and not exploitable in Bearwarden,
- social engineering,
- physical access to an unlocked device.

## Safe harbor

We will not pursue legal action against researchers who act in good faith, avoid privacy violations and service disruption, and give us reasonable time to fix the issue before disclosure.

## Bug bounty

A paid bounty program will launch before the public beta. The planned range is $100–$5,000 depending on severity, with a larger reward for critical cryptographic flaws. Details will be published here.

## Release signing

Releases will be signed and accompanied by an SBOM and checksums. Until then, treat all builds as development builds.
