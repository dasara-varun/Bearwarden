# Launch checklist

Status: **not launched.** This checklist separates what is complete in the
repository from external gates that cannot be completed locally. Do not remove
the pre-alpha label or publish paid service claims until every blocking item is
done and verified.

## Implemented and locally verified in this repository

- [x] Rust core (v2 envelopes, Argon2id, AES-256-GCM, hybrid X25519+ML-KEM-768,
      Ed25519+ML-DSA-65 identities, TOTP, generator), vault store/import/export,
      sharing/org keys, master-password/key rotation, emergency-access grant,
      CLI (`init/list/get/add/remove/import/export/totp/health/run/register/
      join/push/pull/change-password/rotate-key/share/emergency`), WASM bindings.
- [x] Web client (vault CRUD, generator, settings, import/export, sync, join,
      sharing, rotation, password health with opt-in HIBP k-anonymity,
      auto-lock, strict CSP) and PWA/browser build.
- [x] Chromium MV3 extension (offline vault, autofill, TOTP, generator, backup,
      auto-lock/themes, optional server sync/join with per-origin optional host
      permission, sync state, erasure).
- [x] Hosted control plane (`services/control-plane/`): plans/entitlements,
      add-ons/quota, hashed API keys/rotation, Stripe Checkout + signed
      idempotent webhooks, mock billing, admin suspend/plan/delete, GDPR export/
      erasure, audit, metrics, rate limits, Dockerfile/Compose/systemd.
- [x] Self-host assets: installer, hardened Compose, Helm chart, Caddy hybrid
      TLS, backups/restore/restic, logrotate, validation scripts.
- [x] Test gates: `cargo fmt --check`, `cargo clippy -D warnings`,
      `cargo test --workspace`, 19 WASM smoke checks, 10 web-sync checks,
      9 extension checks, health checks, 11 control-plane HTTP tests,
      deterministic malformed-input robustness tests, deploy validation.
- [x] Docs: v2 spec, threat model, ADRs, web/extension/sync/sharing/cli/
      health/emergency access/control plane/operations/GDPR/SSO/version
      history/SLA/mobile/desktop/webhooks/openapi, legal drafts, security audit
      scope/pen-test checklist/bug bounty/advisory policy, launch docs, and
      static site/pricing/status scaffolding.
- [x] Local Git history with DCO sign-off, CI workflow, backup remote.

## External / environment gates (blocking public launch)

### Security and legal (zero-budget path)

- [ ] Complete the self-assessment using free tools
      (`docs/security/zero-budget-testing.md`): CodeQL, Scorecard, cargo
      audit/deny, npm audit, gitleaks, fuzzing, Playwright extension E2E,
      TLS/header scans, ZAP baseline, backup restore drill; log results and
      fixes in `docs/security/self-assessment.md`.
- [ ] Independent cryptographic/security audit and third-party penetration test:
      **not funded and not claimed**. If budget ever exists, engage an auditor
      and publish the report; until then keep the "not independently audited"
      label everywhere (README, site, store listings, app about screens) and
      never use "audited"/"certified".
- [ ] Run cargo-fuzz targets (`fuzz/`) for ≥24 CPU-hours each and archive
      results; fix any crashes.
- [ ] Legal docs: with no counsel budget, publish honest plain-language drafts
      with real owner/contact/jurisdiction placeholders filled and a clear "not
      legal advice, governed by local consumer law" note; have counsel review
      only if/when free/affordable. Do not claim lawyer review.
- [ ] No paid bug bounty is offered; publish the no-payout coordinated
      disclosure policy (`SECURITY.md`, `docs/security/advisory-policy.md`) and
      credit/hall of fame.
- [ ] Real security contact live (GitHub private vulnerability reporting plus a
      monitored email or forwarding address; PGP optional).

### Hosted service and operations (free-tier only unless budget appears)

- [ ] Real deployment on free resources available to the owner (for example
      Cloudflare free DNS/proxy/TLS + static Pages for site/web, and a free-tier
      VM/tunnel only if the owner has one): cell router/provisioning worker,
      wildcard DNS/TLS, per-tenant cell databases, object storage, transactional
      email.
- [ ] If no free server hosting is available, launch self-host + offline/web
      clients + static site, keep the hosted control plane clearly "not open for
      signup", and do not advertise a live paid cloud.
- [ ] Stripe: test-mode end-to-end checkout/webhook tests only; live mode,
      products/prices, tax/receipt/refund configuration only if/when actually
      charging money. Never claim paid plans are live before then.
- [ ] Backups running off-site with encryption and retention; restore drill
      executed on production-like data.
- [ ] Free monitoring/uptime checks configured; static status page hosted and
      linked; incident response contact published.
- [ ] Load/abuse testing; free-tier Cloudflare/WAF/rate limiting where
      available plus application limits.
- [ ] Support via GitHub issues/discussions and listed contact email (best
      effort, no paid SLA).
- [ ] Pricing page live with accurate limits and explicit "not on sale yet" or
      real live status; no fake testimonials or audit badges.

### Clients and distribution (free channels first)

- [ ] Public GitHub repository published with all components, license notices,
      CI status, and real commit identity; repository URL placeholders replaced.
- [ ] Tagged release artifacts with checksums, free Sigstore keyless signatures,
      SBOM, and build provenance.
- [ ] Extension distributed free via Firefox Add-ons / Edge Add-ons and GitHub
      Releases; Chrome Web Store ($5 fee) only if the owner chooses to pay.
- [ ] Desktop (Tauri) app compiled for available platforms and downloaded
      unsigned-with-warning or self-signed unless the owner buys signing certs;
      auto-update signing keys generated free (minisign/Sigstore where
      possible). Currently scaffold.
- [ ] Mobile app compiled with UniFFI bindings where toolchains exist;
      device-test FLAG_SECURE/keyboard warning/biometric/cert-pinning/wipe.
      Apple ($99/yr) / Google Play ($25) stores deferred unless the owner pays;
      direct APK/TestFlight-free alternatives only where allowed. Currently
      scaffold.
- [ ] Real-browser automated verification of extension autofill/sync
      permission flow (Playwright + Chromium) plus manual spot check done.
- [ ] Live Vaultwarden integration rerun against the release server pin.
- [ ] Real-device/automated accessibility review and Lighthouse budget
      confirmed on final web build; translations only if actually provided.

### Documentation and communications

- [ ] Hosted website, pricing, status page, and docs deployed from `site/`/
      `docs/` with placeholders replaced.
- [ ] Beta program waitlist and feedback/survey tools live (`docs/beta-program.md`).
- [ ] Support/knowledge base articles (install, import, sync, recovery,
      self-host, backup restore, troubleshooting).
- [ ] Launch announcement, changelog, and security/audit summary prepared.
- [ ] Post-launch metrics/review cadence agreed.

## Release readiness sign-off

| Area | Owner | Status |
|---|---|---|
| Core crypto + clients | — | Implemented; independent audit not funded/not claimed |
| Control plane + self-host | — | Implemented/local tests pass; free-tier deployment pending |
| Security testing | — | Zero-budget self-assessment plan (`docs/security/zero-budget-testing.md`); run + log pending |
| Independent audit + pen test | — | **Not funded / not claimed** (optional if funding appears) |
| Legal | — | Plain-language drafts; lawyer review **not claimed** |
| Payments/Stripe live | — | Code ready; test-mode only unless actually charging |
| Desktop/mobile | — | Scaffolds only; toolchains pending |
| Stores | — | Free channels first; paid stores optional/deferred |

Until the zero-budget gates above are complete and verified, Bearwarden remains
**pre-alpha (not independently audited)**: do not store irreplaceable secrets in
it and do not represent it as audited or production-ready.
