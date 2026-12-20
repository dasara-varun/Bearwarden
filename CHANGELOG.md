# Changelog

All notable changes to Bearwarden are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Password health in the web client (`web/src/health.ts`, `HealthPanel.tsx`):
  local weak/short/common-pattern/reuse checks plus an opt-in Have I Been Pwned
  k-anonymity breach check that sends only a 5-character SHA-1 prefix with
  `Add-Padding: true`. CSP allows `https://api.pwnedpasswords.com`; offline tests
  in `scripts/test-health.mjs` are wired into `dev-check.sh` and CI. CLI
  `bearwarden health` prints the local checks offline. See `docs/health.md`.
- CLI `bearwarden run --item NAME [--env VAR=field]... -- <command>` injects
  `BEARWARDEN_ITEM/USERNAME/PASSWORD/URL/NOTES/TOTP` into a child process and
  propagates its exit code. Composite GitHub Action wrapper in
  `integrations/github-action/`.
- Emergency access primitives (`EmergencyGrant`, core/CLI/WASM): owner seals a
  grant to a contact's hybrid identity with a policy-bound waiting period;
  contact claims with their own vault after the delay. CLI
  `emergency create|claim`; WASM `createEmergencyGrant`/`claimEmergencyGrant`.
  Waiting-period enforcement is offline/advisory; server enforcement and UI are
  future work. See `docs/emergency-access.md`.
- Desktop shell scaffold (`apps/desktop/`, Tauri 2) hosting the shared web UI
  with strict CSP and minimal capabilities; mobile app scaffold
  (`apps/mobile/`, React Native five-tab shell + UniFFI Rust façade) with
  Android/iOS security references (`FLAG_SECURE`, keyboard warning, Keychain/
  Keystore biometrics, cert pinning, local wipe). Neither has been compiled in
  this environment. See `docs/desktop.md` and `docs/mobile.md`.
- Hetzner Cloud Terraform starter (`deploy/terraform/`), OpenAPI 3.1 control
  plane description (`docs/openapi/control-plane.yaml`), outbound webhook design
  (`docs/webhooks.md`), brand assets/guide (`branding/`), and static site/
  pricing/status placeholders (`site/`).
- Assurance and launch preparation: audit scope, penetration-test checklist,
  bug-bounty draft, advisory policy (`docs/security/`), beta program, store
  listing drafts, translation plan, SLA plan, launch checklist
  (`docs/launch-checklist.md`), deterministic malformed-input robustness tests
  for core and vault, and cargo-fuzz target scaffolds (`fuzz/`).

- Hosted control plane (`services/control-plane/`): tenant signup, plan
  catalog and entitlements (Free 1 GB, Pro $4.99 10 GB, Family $7.99 6 users,
  Team $8/seat 25 GB/seat, Enterprise), 100 GB storage add-ons, local/S3
  storage config, hashed API keys with rotation, Stripe Checkout session
  creation, signed and idempotent Stripe webhooks, mock billing for local
  development, suspend/delete admin endpoints, GDPR/CCPA export and erasure
  receipts, audit log, Prometheus metrics, rate limiting, Dockerfile, Compose,
  systemd unit, env template, and 11 HTTP tests. See `docs/control-plane.md`.
- Extension server sync: optional server connection and account join using the
  shared web sync client, with `optional_host_permissions` and per-origin
  `chrome.permissions.request` only when the user connects a server; sync state
  persists under `bearwarden.sync` and tokens stay in memory. Extension checks
  grew to 9; permissions helper tests added.
- Operations and compliance docs: `docs/operations.md`, `docs/gdpr.md`,
  `docs/sso.md`, `docs/version-history.md`, draft legal documents in
  `docs/legal/`, `deploy/backup/restic-backup.sh`, `deploy/logrotate/bearwarden`.
- CI job and `scripts/dev-check.sh` gate for the control plane; deployment
  validation covers the control-plane Compose stack and restic script.

- Post-quantum sharing: `OrgKeyEnvelope` with a stable random id, per-member
  X25519 + ML-KEM-768 wraps, shared items with AAD bound to `(org_key_id,
  item_id)`, portable `bearwarden-share` bundles (`exportShareBundle`,
  `exportOrgBundle`, `importShareBundle`), `share` CLI subcommands, WASM
  bindings, and a web Settings → Sharing & teams panel. See `docs/sharing.md`.
- Master password change and account key rotation: `rotate_master_key` /
  `rotate_account_key` in core, `changePassword` / `rotateAccountKey` in WASM,
  `change-password` / `rotate-key` in the CLI, and Settings dialogs in the web
  and extension clients.
- Importers now cover Chrome `note`, LastPass `extra` (skipping `http://sn`
  secure notes), KeePass 1.x/2.x CSV headers, KeePass 2 XML exports, 1Password
  CSV login/non-login filtering, and 1Password `.1pux` ZIP archives
  (`export.data`), with binary import support in WASM (`importBytes`) and the
  web file picker.
- Identity bundles: `IdentityPublic::from_json` accepts bare public keys or
  signed bundles (dual signature verified); `identity --public` and
  `identityPublic` export public keys only for sharing.

- Chromium Manifest V3 popup extension (`extension/`) on the shared Rust/WASM
  core: offline vault create/unlock/CRUD/search, site-aware autofill injected on
  demand into the active tab with `activeTab` (no host permissions), live TOTP,
  password/passphrase generator, encrypted backup export/restore, 1/5/15/30
  minute auto-lock, erase vault, and light/dark themes.
- Extension packaging and checks: `extension/package.json` + Vite build to
  `extension/dist`, PNG icons, strict extension-page CSP with `wasm-unsafe-eval`
  only, `scripts/test-extension.mjs` (offline checks), CI build/check step,
  and `docs/extension.md`.

- Browser server sync: Settings → Server sync registers a new account on an
  unmodified Vaultwarden server, pushes new/changed v2 blobs, pulls missing
  items, and disconnects. Tokens stay in memory and the master password is
  requested for each operation.
- Joining an existing account on a fresh device: CLI `bearwarden join` and
  browser Welcome → Join a server recover the account from the opaque `bw2.`
  account envelope stored in the server's `key` field, unlock locally with
  Argon2id, and pull remote v2 blobs.
- Same-origin web hosting in the Compose edge image: `Dockerfile.web` builds
  WASM + Vite from the repo and Caddy serves the SPA with strict CSP alongside
  the API reverse proxy. The installer stages a clean source build context.
- Tests: 16-check WASM smoke test, 10-stage browser sync mock-server test, and
  live Vaultwarden join coverage in the integration test and compatibility
  script.

### Security

- Account key envelopes are validated before use and bound to the server profile
  id; classic/malformed keys and cross-account blobs fail closed.
- Deterministic robustness tests feed random/truncated/mutated inputs to
  account envelopes, identities, emergency grants, vault stores, TOTP URIs, and
  every importer; invalid input must return an error, never panic.
- `SECURITY.md` scope expanded to the vault crate, clients, control plane, and
  hosted edge, linking the audit scope and advisory-policy drafts.

## [0.1.0-alpha.1] - 2026-12-13

### Added

- Hybrid post-quantum core: Argon2id, AES-256-GCM, X25519 + ML-KEM-768 key
  wrapping, and Ed25519 + ML-DSA-65 identity bundles with dual signatures.
- Versioned v2 account and item envelopes with context-bound AAD.
- Local CLI: init, status, add, list, get, remove, generate, identity.
- Atomic vault writes with `0600` files and a `0700` data directory.
- v2 format specification, threat model, and architecture decision records.
- Caddy edge configuration and a verification script for TLS 1.3
  `X25519MLKEM768`.
- Design tokens and a dependency-free vault UI prototype.
- AGPL-3.0 licensing, security policy, contribution guide, CI, and Git
  workflow with committed hooks.

### Security

- Fail-closed unlock and item decryption on wrong keys, wrong context, or
  tampering.
- 12-character minimum for new master passwords.
- DCO sign-off and pre-commit secret scanning.
