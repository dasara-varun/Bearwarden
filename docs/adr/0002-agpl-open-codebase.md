# ADR 0002 — One AGPL codebase, hosted convenience as the business

**Status:** accepted
**Date:** 2026-12-13

## Context

Bearwarden must be open source on GitHub so people can self-host it, and it must satisfy Vaultwarden’s AGPL-3.0 network-copyleft obligation. At the same time, the project needs a commercial hosted product for non-technical users.

An “open-core” split (paid features withheld from the public repo) would conflict with the trust story and make the hosted product harder to audit.

## Decision

- The entire codebase — server fork, Rust core, all clients, control plane, billing, deployment — is AGPL-3.0-only and public.
- The hosted service runs the same artifacts as the self-hosted release.
- Revenue comes from hosting, managed upgrades/backups, support, SLA, dedicated cells, branding, and migration services.
- Security features are never paywalled.
- Self-hosting is free with all features.
- Every hosted modification is published; the app footer and docs contain a source offer.

## Consequences

- Positive: maximal trust and auditability; clean AGPL compliance; community contributions improve the hosted product too.
- Negative: competitors can host the code. The moat is execution, operations, support, brand, and enterprise accountability — not source secrecy.
- We must keep operational secrets (keys, tenant data, billing credentials) out of the repo; code is public, data is not.

## Alternatives considered

- Open-core: rejected for trust and license reasons.
- Source-available license: rejected; not open source and not AGPL-compatible.
- Closed SaaS fork: rejected; would violate the stated non-negotiable and the AGPL network-use clause.
