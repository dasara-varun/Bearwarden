# Zero-budget security testing plan

This project has **no budget** for paid audits, bug bounties, or commercial
scanners. That does not mean skipping security work; it means being explicit
about what has been tested, how, and what an unpaid self-assessment cannot
prove.

> **Honesty rule:** automated scans and self-review are **not** an independent
> audit. Never describe Bearwarden as "audited", "certified", or "proven
> secure" unless a genuinely independent reviewer publishes a report. Until
> then the repository stays labeled pre-alpha/beta and "not independently
> audited".

## Plan

### 1. Continuous automated checks (free on public GitHub)

- `ci.yml`: fmt, clippy `-D warnings`, workspace tests, WASM/web/extension/
  control-plane tests, Playwright extension browser E2E, deploy validation.
- `codeql.yml`: CodeQL analysis for Rust, JavaScript/TypeScript, and GitHub
  Actions on every push/PR and weekly.
- `scorecard.yml`: OpenSSF Scorecard SARIF published for the public repo.
- `dependabot.yml`: weekly Cargo, npm (`web/`, `extension/`,
  `services/control-plane/`), and GitHub Actions updates.
- `audit` job: `cargo audit`, `cargo deny check`, `npm audit --omit=dev` for
  web and extension, and `gitleaks` when installed, via
  `scripts/security-scan.sh`. The job is allowed to continue on error while
  triaging, never ignored silently.
- GitHub native features for public repos: Dependabot alerts, secret scanning
  and push protection, private vulnerability reporting, branch protection
  requiring CI/CodeQL on `main`.

### 2. Local/deep testing with free open-source tools

Run `./scripts/security-scan.sh` for the local dependency/secret checks (skips
tools that are not installed), and record release results in
`docs/security/self-assessment.md`:

| Area | Tool / test | Cost |
|---|---|---|
| Rust dependencies | `cargo audit`, `cargo deny check` | free |
| JS dependencies | `npm audit --omit=dev` in `web/`, `extension/`, `services/control-plane/` | free |
| Secrets | `gitleaks detect` (or git history scan) | free |
| Static analysis | CodeQL + Semgrep OSS rules where available | free |
| Fuzzing | `cargo +nightly fuzz run <target>` for `parse_account`, `parse_store`, `import_bytes` | free (CPU time) |
| Core property/robustness | `cargo test --workspace`, `crates/*/tests/robustness.rs` | free |
| Browser extension E2E | Playwright + cached/open Chromium against unpacked `extension/dist` (autofill, sync permission, lock, backup, erasure) | free |
| Web E2E/accessibility | Playwright/axe/Lighthouse on local build | free |
| HTTP/header/TLS checks | `testssl.sh`, `curl`/`nmap --script ssl-enum-ciphers`, Mozilla Observatory, securityheaders.com, SSL Labs | free |
| Dynamic web scan | OWASP ZAP baseline scan against local/staging stack | free |
| Container/IaC | Trivy/Grype/dockle on built images; `kubeconform`, `hadolint`, `helm lint`, `cargo deny` | free |
| Load/abuse | `k6`/`oha` and targeted rate-limit tests on local/staging | free |
| Backup/recovery | restore drill script on production-like data | free |

### 3. Hosted staging on free tiers (if available)

- Cloudflare free DNS/proxy/TLS/WAF basics (HSTS, minimum TLS 1.3, Bot Fight
  Mode where free), Cloudflare Pages for static site/web client if usable.
- Free-tier VM/tunnel for staging only if the owner has one; otherwise the
  hosted control plane stays undeployed and only self-host + static site ship.
- Free uptime checks (e.g. UptimeRobot free tier) and a static status page.
- Stripe **test mode** only until live keys/tax settings exist; no paid plan is
  advertised as live before end-to-end test-mode checkout and webhook checks
  pass.

### 4. Release and supply chain (free)

- GitHub Releases with SHA-256 checksums, CycloneDX SBOM
  (`cargo cyclonedx`/`syft`), and Sigstore keyless signatures (`cosign sign-blob`
  via GitHub OIDC) — no paid code-signing certificate required.
- GitHub-hosted build provenance attestations (`actions/attest-build-provenance`)
  for release artifacts.
- Chrome Web Store ($5 one-time), Apple Developer ($99/yr), Google Play ($25)
  are paid and therefore **not** part of the zero-budget path; free channels are
  GitHub Releases (signed checksums), Firefox Add-ons (free), Edge Add-ons
  (free), direct APK/desktop downloads with clear unsigned warnings, or defer
  store listing until the owner chooses to pay the fee.

### 5. Vulnerability disclosure without payouts

- GitHub private vulnerability reporting + published contact email.
- Coordinated disclosure, credit/hall-of-fame, no monetary bounty.
- `docs/security/advisory-policy.md` and `SECURITY.md` remain the process.

## Known limits of self-assessment

- No independent cryptographic review; a subtle protocol/AAD/implementation
  flaw could remain even after all automated checks pass.
- No human red-team exercise beyond the checklist in
  `docs/security/pen-test-checklist.md`.
- Free-tier accounts can change limits/terms; no SLA or paid support exists.
- Paid platform signing/store distribution and notarization are unavailable
  without budget.

## Current status

Results from the 2026-12-21 run are recorded in
[`self-assessment.md`](self-assessment.md). `scripts/security-scan.sh` runs
`npm audit --omit=dev` (web/extension), `cargo audit`, `cargo deny check`, and
`gitleaks`; `scripts/test-extension-e2e.mjs` runs in CI (Playwright is a locked
devDependency of `extension/`) and in `scripts/dev-check.sh` when Chromium is
installed.

If budget ever becomes available, prioritize an independent cryptography review
first, then a hosted-service penetration test.
