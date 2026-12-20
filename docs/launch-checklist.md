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

### Security and legal

- [ ] Independent cryptographic/security audit engaged and passed; report
      published with scope and commit.
- [ ] Third-party penetration test completed; critical/high findings fixed and
      retested (`docs/security/pen-test-checklist.md`).
- [ ] Run cargo-fuzz targets (`fuzz/`) for ≥24 CPU-hours each and archive
      results; fix any crashes.
- [ ] Legal counsel review and finalize Terms, Privacy Policy, DPA, refund/
      cancellation policy, acceptable use, trademark/brand clearance; fill all
      placeholders (legal entity, address, contact, jurisdiction, subprocessor
      URL, effective date).
- [ ] Bug bounty program funded and live if publicly advertised (currently a
      draft plan, no payouts promised).
- [ ] Real security mailbox/PGP key and vulnerability disclosure process live.

### Hosted service and operations

- [ ] Real cloud deployment: cell router/provisioning worker, wildcard DNS/TLS,
      per-tenant cell databases, object storage, transactional email.
- [ ] Stripe live-mode products/prices, webhook endpoint registered with live
      signing secret, tax/receipt/refund configuration, test-mode and live-mode
      end-to-end checkout tests.
- [ ] Backups running off-site with encryption and retention; restore drill
      executed on production-like data.
- [ ] Monitoring/alerting/on-call configured; status page hosted and linked;
      incident response contacts published.
- [ ] Load/abuse testing; shared rate limiter/WAF at edge.
- [ ] Support tooling and rota staffed; support email live.
- [ ] Pricing page and signup funnel live with accurate limits; no fake
      testimonials or audit badges.

### Clients and distribution

- [ ] Public GitHub repository published with all components, license notices,
      CI status, and real commit identity; repository URL placeholders replaced.
- [ ] Tagged release artifacts with checksums, signed releases, SBOM.
- [ ] Chrome Web Store listing submitted and approved (manifest permissions
      justified; screenshots from real build).
- [ ] Desktop (Tauri) app compiled for Windows/macOS/Linux, signed/notarized,
      tested, and auto-update signing configured (currently scaffold).
- [ ] Mobile app compiled with UniFFI bindings, device-tested for
      FLAG_SECURE/keyboard warning/biometric/cert-pinning/wipe, store listings
      submitted (currently scaffold).
- [ ] Real-browser manual verification of extension autofill/sync permission
      flow (Playwright/manual) done.
- [ ] Live Vaultwarden integration rerun against the release server pin.
- [ ] Real device accessibility review and Lighthouse budget confirmed on final
      web build; translations (at least Tier 1) if claimed.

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
| Core crypto + clients | — | Implemented; audit pending |
| Control plane + self-host | — | Implemented/local tests pass; cloud provisioning pending |
| Security audit + pen test | — | **Pending (external)** |
| Legal | — | Drafts only; counsel **pending** |
| Payments/Stripe live | — | Code ready; live config **pending** |
| Desktop/mobile | — | Scaffolds only; toolchains **pending** |
| Stores | — | Drafts only; **pending** |

Until the external gates above are complete, Bearwarden remains **pre-alpha**:
do not store irreplaceable secrets in it and do not represent it as audited or
production-ready.
