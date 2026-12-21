# Cryptography and security audit scope

This document prepares an independent review of Bearwarden. It is not an audit
report, and no audit has been engaged or completed. Publishing or merging this
file does not change Bearwarden's pre-alpha status.

> **Zero-budget note:** Bearwarden is currently an unfunded hobby project. An
> independent audit is **not funded and not claimed**. The project instead runs
> free/self-assessment testing described in
> [`zero-budget-testing.md`](zero-budget-testing.md) and logs results in
> [`self-assessment.md`](self-assessment.md). This scope remains ready if an
> auditor or volunteer reviewer is ever available; never describe the
> zero-budget self-assessment as an independent audit.

## Goals of the review

1. Verify the hybrid v2 envelopes, key derivation, AAD binding, key rotation,
   sharing, emergency access, and sync blob formats against
   `docs/spec-v2.md` and `docs/threat-model.md`.
2. Check that the server/control plane are zero-knowledge by construction and
   that no client path leaks vault plaintext, master passwords, account keys,
   item keys, or bearer tokens to persistent storage or logs.
3. Validate the web/extension/desktop/mobile trust boundaries (WASM boundary,
   extension content script and optional host permissions, CSP, Tauri
   capabilities, mobile keystore snippets) for the shipped code at the audited
   commit.
4. Review the hosted control plane for authentication, webhook signature
   handling, tenant isolation, erasure, quota enforcement, and abuse controls.

## In scope (with paths)

| Area | Paths | Notes |
|---|---|---|
| Core primitives | `crates/bearwarden-core/src/{aead,hybrid,identity,kdf,totp,generator,util,vault,emergency}.rs` | Argon2id, AES-256-GCM, X25519 + ML-KEM-768 wrap, Ed25519 + ML-DSA-65 identities, v2 account/item/share/org/emergency envelopes |
| Local vault + importers | `crates/bearwarden-vault/src/{store,import,export}.rs` | AAD owner rebinding, atomic save perms, CSV/JSON/XML/1PUX parsing |
| Sync API client | `crates/bearwarden-api/`, `web/src/sync.ts`, `docs/sync.md` | Bitwarden PBKDF2 auth hash, opaque v2 cipher blobs, token handling |
| WASM/CLI | `crates/bearwarden-wasm/`, `crates/bearwarden-cli/` | JS boundary, CLI `run`/`health`/`emergency`/`share`, zeroization and filesystem modes |
| Browser clients | `web/src/`, `extension/src/`, `extension/public/manifest.json`, `extension/public/content.js` | CSP, optional host permissions, autofill matching, on-demand injection, health breach check |
| Hosted control plane | `services/control-plane/` | Signup/API keys, Stripe HMAC webhooks, rate limiting, admin auth, SQLite, erasure/export, S3/local storage config |
| Deploy | `deploy/` | Caddy hybrid TLS config, hardened Compose, Helm, systemd unit, backup/restore scripts, Terraform cloud-init scaffold |

## Out of scope / explicitly pending

- Tauri and mobile native builds are scaffolds and not compiled here; audit only
  after they are built and wired into real projects.
- Unmodified Vaultwarden upstream (pinned in `server/upstream.lock`); review the
  pin/update process and Bearwarden-specific patches (`server/patches/` is
  currently empty).
- Third-party dependencies (tracked via `deny.toml`, `Cargo.lock`, SBOM plan).
- Cloud provider infrastructure and DNS/CDN configuration outside this repo.
- Marketing/legal documents (counsel review, not security audit).

## Evidence for auditors

- **Spec and threat model**: `docs/spec-v2.md`, `docs/threat-model.md`,
  `docs/adr/`.
- **Test vectors and tests**: `cargo test --workspace --locked`,
  `scripts/test-wasm.cjs` (19 checks), `scripts/test-web-sync.mjs`,
  `scripts/test-extension.mjs` (9 checks), `scripts/test-health.mjs`,
  `scripts/dev-check.sh`, `docs/control-plane.md` tests (11 Node tests), and
  robustness tests (`crates/*/tests/robustness.rs`).
- **Fuzz harness**: `fuzz/` cargo-fuzz targets (scaffold; deterministic
  robustness tests run in CI).
- **Crypto inventory**: Argon2id; AES-256-GCM; X25519; ML-KEM-768 (FIPS 203);
  Ed25519; ML-DSA-65 (FIPS 204); SHA-256; SHA-1 only for TOTP and HIBP
  k-anonymity prefix; HKDF-SHA256 for hybrid combiner; getrandom/OS CSPRNG.
- **Known non-goals**: PQC protects item/key wrapping and identity signatures;
  AES-256-GCM confidentiality is treated as quantum-resistant under Grover
  (~128-bit). Server auth uses Bitwarden PBKDF2 for compatibility and is not
  used for vault encryption. Conflict merging and delete propagation are absent
  from sync by design.
- **Open improvements already documented**: offline emergency delay is
  advisory without server enforcement; version history is design-only;
  outbound webhooks are design-only; SSO is proxy-based design; no native
  mobile/desktop build has been verified.

## Suggested engagement structure

1. **Desk review + threat model workshop** (1–2 weeks): spec, AAD layout,
   parsing boundaries, zero-knowledge assumptions.
2. **Implementation review** (2–3 weeks): core Rust, WASM boundary, browser
   clients, sync, CLI, control plane.
3. **Targeted penetration test** (1–2 weeks): hosted control plane, extension
   permissions, CSP, webhook forgery, tenant isolation, erasure, rate limits,
   and self-host edge config.
4. **Remediation verification** (1 week): re-test findings and publish a report
   summary with scope, commit hash, date, and unresolved low-risk items.

## Pre-audit checklist (status)

- [x] Threat model and v2 spec written (`docs/threat-model.md`,
      `docs/spec-v2.md`).
- [x] Core crypto unit tests, CLI end-to-end tests, WASM smoke tests, web sync
      and extension offline checks, control-plane HTTP tests.
- [x] Deterministic malformed-input robustness tests in core/vault.
- [x] Fuzz targets scaffolded (`fuzz/`, not yet run).
- [x] Dependency deny policy (`deny.toml`) and CI fmt/clippy/tests.
- [ ] Run cargo-fuzz targets for ≥24 CPU-hours each and archive artifacts.
- [ ] Generate SBOM and reproducible build hashes for release artifacts.
- [ ] Compile and test desktop/mobile shells before including them in scope.
- [ ] Engage an independent auditor and publish the report (external gate).
- [ ] Resolve or document all findings before dropping the pre-alpha label.

## External gates

The following cannot be completed from this repository alone and remain
**pending / not claimed**: independent cryptographic audit and third-party
penetration test (unfunded; replaced by the documented self-assessment, not an
equivalent), paid bug bounty (not offered; no-payout coordinated disclosure
only), legal counsel review (not claimed), real cloud deployment, third-party
store fees/code-signing certificates, and app store review. Free-tier services
(Cloudflare DNS/TLS, GitHub CodeQL/Scorecard/Actions, open-source scanners,
Sigstore keyless signing) are used where available.
