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
- `crates/bearwarden-vault` storage, importers, exporters, and share bundles,
- the CLI, sync client/API, and client applications (`web/`, `extension/`,
  and future desktop/mobile builds),
- the hosted control plane (`services/control-plane/`) and its API,
- the pinned Vaultwarden server integration/patch process and self-host
  deployment artifacts (`deploy/`).

Out of scope for now:

- missing hardening that depends on the hosting provider,
- issues in third-party dependencies that are already public and not exploitable in Bearwarden,
- social engineering,
- physical access to an unlocked device,
- Tauri/mobile shells until they are compiled and device-tested (scaffolds
  currently).

The detailed audit scope, penetration-test checklist, and planned vulnerability
disclosure process live in [`docs/security/`](docs/security/).

## Safe harbor

We will not pursue legal action against researchers who act in good faith, avoid privacy violations and service disruption, and give us reasonable time to fix the issue before disclosure.

## Bug bounty

There is **no paid bug bounty** at this time: Bearwarden is an unfunded hobby
project. Valid reports are handled under coordinated disclosure and credited
unless anonymity is requested. The ranges/rules in
[`docs/security/bug-bounty.md`](docs/security/bug-bounty.md) are retained only
as an optional reference if funding ever exists; they are not an offer or
promise of payment. See
[`docs/security/zero-budget-testing.md`](docs/security/zero-budget-testing.md)
for how testing is done with free tools instead of a paid audit/program.

## Release signing

Releases will be signed and accompanied by an SBOM and checksums. Until then, treat all builds as development builds.
