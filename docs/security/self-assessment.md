# Zero-budget security self-assessment

**Date:** 2026-12-21
**Revision:** `chore/zero-budget-security` on top of `8cd7e12` (merged to `main`)
**Assessor:** Bearwarden contributors, using free/open-source tools and manual
self-review.
**Status:** **Self-assessment only.** Bearwarden remains pre-alpha and has
**not** been independently audited, certified, or penetration-tested. Nothing
in this report should be read as a security guarantee or as an audit opinion.

## Scope and method

Bearwarden has no budget for paid audits, penetration tests, bug bounties, or
commercial scanners. This pass followed
[`zero-budget-testing.md`](zero-budget-testing.md): free automated scans,
deterministic robustness tests, a real-browser extension end-to-end run, local
deployment-asset validation, and review of findings. The hosted service was
not deployed and no real user data was involved.

## Environment

- Linux x86_64, Rust 1.100.0, Node v26.15.1 locally (CI pins Node 22/24),
  Playwright 1.66.0 with Chromium 1259.
- Tools installed locally: `cargo-audit`, `cargo-deny`, `gitleaks`,
  `actionlint`, `zizmor` 1.33.1, `shellcheck`, `hadolint` 2.12.0,
  `caddy` 2.10.2, `helm`, `kubeconform`, `trivy` 0.77.0, `syft` 1.58.0.
- A Docker engine was **not** available, so image builds, Compose runtime
  checks, and container scans of built images were skipped.
- A local unmodified Vaultwarden release binary (the pinned upstream checkout)
  was started temporarily at `http://127.0.0.1:8080` for the live sync test and
  stopped afterwards.

## Results

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | Pass |
| Lints | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Pass |
| Rust tests | `cargo test --workspace --locked` | Pass: 124 tests (11 API + 19 CLI + 46 core + 4 core robustness + 40 vault + 2 vault robustness + 1 API integration placeholder + 1 doctest) |
| Live Vaultwarden sync | `./scripts/compat-vaultwarden.sh http://127.0.0.1:8080` | Pass: registration, key bootstrap, opaque v2 blob upload, sync, decrypt on a joined device, no plaintext in server response |
| WASM smoke checks | `node scripts/test-wasm.cjs` | Pass: 19 checks |
| Web sync client | `node scripts/test-web-sync.mjs` | Pass: 10 checks |
| Password health | `node scripts/test-health.mjs` | Pass |
| Extension static checks | `node scripts/test-extension.mjs` | Pass: 9 checks |
| Extension real-browser E2E | `node scripts/test-extension-e2e.mjs` | Pass: 14 checks in headless Chromium with the unpacked MV3 extension |
| Control plane | `(cd services/control-plane && npm test)` | Pass: 11 tests |
| Full local gate | `./scripts/dev-check.sh` | Pass, including the browser E2E run |
| Rust advisories | `cargo audit` | Pass: 0 advisories for 212 locked crates |
| Rust license/ban/source policy | `cargo deny check` | Pass: advisories, bans, licenses, sources all ok (three harmless "unmatched license allowance" warnings) |
| JS production advisories | `npm audit --omit=dev --audit-level=high` in `web/`, `extension/` | Pass: 0 vulnerabilities. `services/control-plane/` has zero npm dependencies and no lockfile, so npm audit does not apply. |
| Extension dev advisories | `npm audit` in `extension/` | Pass: 0 vulnerabilities |
| Secret scan | `gitleaks detect --source . --no-banner --redact` | Pass: 21 commits scanned, no leaks |
| Workflow syntax | `actionlint` | Pass |
| Workflow security | `zizmor --format plain .github/workflows` | Pass: no findings |
| Shell scripts | `shellcheck` on scripts, deploy, and integration scripts | Pass |
| Dockerfiles | `hadolint deploy/compose/Dockerfile deploy/compose/Dockerfile.web` | Pass |
| Deployment assets | `./scripts/validate-deploy.sh` | Pass: bash syntax, shellcheck, backup/restore round trip, installer dry-run, Caddy validate, Helm lint, kubeconform 14/14 valid; `docker compose config` skipped (no Docker) |
| IaC/container config | `trivy config --severity HIGH,CRITICAL --exit-code 1 ... .` | Pass: 10 targets, 0 HIGH/CRITICAL misconfigurations after fixes |
| Dependency/secret scan | `trivy fs --scanners vuln,secret --severity HIGH,CRITICAL ... .` | Pass: 0 HIGH/CRITICAL vulnerabilities and 0 secrets in `Cargo.lock`, `web/package-lock.json`, `extension/package-lock.json` |
| SBOM generation | `syft dir:. ... -o spdx-json=...` | Pass: 235-package SPDX document generated locally (not committed; reproducible) |
| SSH/TLS and web dynamic scans | ZAP baseline, testssl.sh, headers/Lighthouse/axe | **Not run** in this pass (no deployed stack or Docker runtime) |
| Fuzzing | `cargo +nightly fuzz run <target>` | **Not run** (no nightly toolchain, cargo-fuzz, or clang installed; deterministic robustness tests passed) |

The browser E2E run verified: popup boot with the extension CSP blocking
inline script, local encrypted vault creation/unlock, login + live TOTP
rendering, ciphertext-only `chrome.storage`, wrong-password rejection, password
and passphrase generator output, content-script autofill (username, password,
TOTP) without auto-submit or touching the new-password field, auto-lock
preference persistence, backup export without plaintext secrets, erase clearing
extension storage, restore rejecting a wrong backup password and succeeding
with the right one, master-password change re-wrapping the vault, delete
confirmation, lock clearing the session, and zero remote requests or
unexpected console errors during offline flows.

## Findings and fixes from this pass

1. **`cargo-deny` failures:** path dependencies lacked versions (wildcard ban)
   and the allowed-license list was missing `CDLA-Permissive-2.0` pulled in by
   `webpki-roots`. Added workspace dependency versions and the license
   allowance; `cargo deny check` now passes.
2. **GitHub Actions supply chain (`zizmor`):** action references were pinned to
   mutable tags and checkout steps persisted credentials. Pinned all actions to
   full commit SHAs, set `persist-credentials: false` on every checkout, fixed a
   duplicated `with:` block in the Scorecard workflow, and moved Playwright
   into the locked extension devDependencies instead of an ad-hoc CI install.
3. **Shell script lint findings (`shellcheck`):** removed an unused variable
   path in `scripts/build-wasm.sh` by adding a real check that the installed
   `wasm-bindgen` CLI matches the version pinned in `Cargo.lock`; reworked the
   backup checksum manifest write to avoid SC2094.
4. **Edge container ran as root (`trivy` DS-0002, HIGH):**
   `deploy/compose/Dockerfile.web` now creates and switches to a dedicated
   non-root `caddy` user (UID/GID 10001), and Compose keeps all capabilities
   dropped while allowing unprivileged low-port binding inside the container
   network namespace via `net.ipv4.ip_unprivileged_port_start=0`.
5. **Extension session bug found by E2E:** the master-password change handler
   called an undefined `setSessionState` instead of `setSession`, leaving the
   old session in place. Fixed in `extension/src/App.tsx`.
6. **Erase behavior found by E2E:** `deleteVault()` removed the vault and sync
   state but left the auto-lock preference behind. It now clears that key too,
   and the E2E test asserts storage is empty after erase.
7. **E2E and scanner hygiene:** made generator checks deterministic, corrected
   assertions about the stored document format, and added `.gitleaks.toml`
   allowlists for explicit test/documentation placeholders only.
8. **Policy and documentation:** removed paid-audit/bounty claims, added the
   zero-budget testing plan and CI audit/CodeQL/Scorecard/Dependabot coverage,
   and rewrote the launch checklist for the free-tool path.

## Not performed / residual risk

- **No independent cryptographic, protocol, or human red-team review.** A
  subtle design or implementation flaw could remain despite all automated checks
  passing.
- **Docker was unavailable:** image builds, `docker compose config`, runtime
  hardening of the non-root Caddy container, container vulnerability scans, and
  ZAP/header/TLS scans against a running stack were not executed. Verify the
  non-root edge container on the first Docker host.
- **Fuzzing remains a launch gate:** the `fuzz/` targets are scaffolds;
  deterministic malformed-input tests ran, but no coverage-guided fuzzing was
  performed. The launch checklist still asks for extended fuzz runs before
  public launch.
- **CodeQL and OpenSSF Scorecard** workflows exist but will produce results
  only after the repository is pushed to GitHub; those results were not
  observed.
- **Hosted deployment and external services:** no public deployment,
  Cloudflare/DNS/TLS audit, live Stripe billing, SSO/IdP integration, real
  domain/email, legal review, or production backup drill.
- **Desktop and mobile apps** are uncompiled scaffolds.
- The local Vaultwarden integration test used a temporary local account on the
  unmodified upstream server; it does not exercise a production deployment.

## Conclusion

All free checks available in this environment pass after the fixes above, and
no unresolved HIGH/CRITICAL findings remain in the scans that could run. This is
evidence of basic hygiene, not proof of security. Bearwarden stays labeled
**pre-alpha**, **self-tested**, and **not independently audited**; if budget
ever becomes available, an independent cryptography review and a hosted-service
penetration test remain the first priorities.
