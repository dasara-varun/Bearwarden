# Bearwarden

**A zero-knowledge password vault with hybrid post-quantum cryptography, built to be self-hosted or used as a managed service.**

> **Status: pre-alpha.** The Rust core, CLI, browser vault client, Chromium MV3 extension, self-host stack, and hosted control-plane service work and are covered by local tests. Desktop and mobile apps are source scaffolds that have not been compiled; the hosted service is not deployed and has no live signup/billing. The cryptography has **not been independently audited**, and several features are designed or partially implemented rather than finished. Do not store real credentials in it. See [`docs/launch-checklist.md`](docs/launch-checklist.md) for implemented vs externally blocked items.

Bearwarden is the product that came out of the planning material in `res/`. It is an AGPL-3.0 fork-in-spirit of [Vaultwarden](https://github.com/dani-garcia/vaultwarden): the same fast, zero-knowledge sync server, extended with a versioned hybrid-PQC vault format, first-class self-hosting, and an open-source control plane for a managed cloud aimed at people who do not want to run a server.

---

## Why

Password managers already encrypt vaults with AES-256, which is quantum-resistant for confidentiality. The real quantum risks are elsewhere:

| Layer | Risk | Bearwarden |
|---|---|---|
| Vault items | Grover only → ~128-bit effective | AES-256-GCM, per-item keys, AAD |
| Sharing / org keys | RSA is broken by Shor | **X25519 + ML-KEM-768** hybrid KEM |
| Key authenticity | RSA/ECDSA signatures are forgeable | **Ed25519 + ML-DSA-65**, both required |
| Transport | Harvest-now-decrypt-later | **TLS 1.3 hybrid `X25519MLKEM768`** |
| Password KDF | Weak or fixed-salt KDFs | **Argon2id**, random per-account salt |

We say that plainly instead of claiming “Kyber encrypts your vault.” The vault was already symmetric; the meaningful upgrades are transport, sharing, and signatures.

## What works today

- `bearwarden-core`: Argon2id → master key → random account key → per-item AES-256-GCM keys, with context-bound AAD and zeroization.
- Hybrid identity keys: X25519 + ML-KEM-768 (FIPS 203) and Ed25519 + ML-DSA-65 (FIPS 204), with dual signatures on the public bundle.
- Hybrid key wrapping for sharing: an org key is wrapped to each member identity with X25519 + ML-KEM-768, and shared logins use per-share DEKs bound to the org key id and item id.
- Portable encrypted share bundles (`bearwarden-share`) exported/imported from the web UI, CLI, and WASM. Members unwrap and decrypt with their own account identity; non-members fail closed.
- Master password change (`rotate_master_key`) and account key rotation (`rotate_account_key`), both failing closed on a wrong password, with web, extension, CLI, and WASM entry points.
- Local **emergency access** primitives: an owner can seal a recovery grant to a contact's hybrid identity with a waiting period; the contact can claim it with their own vault after the delay. Available in core, CLI (`emergency create|claim`), and WASM; server-side waiting-period enforcement and UI are not implemented yet (see [`docs/emergency-access.md`](docs/emergency-access.md)).
- **Password health**: the web client checks weak and reused passwords locally, and offers an opt-in breach check using the HIBP k-anonymity range API (only a 5-character SHA-1 prefix leaves the browser). The CLI `health` command does the local checks offline (see [`docs/health.md`](docs/health.md)).
- A local CLI: `init`, `status`, `add`, `list`, `get`, `generate`, `remove`, `totp`, `identity`, `import`, `export`, `health`, `run`, `change-password`, `rotate-key`, `share …`, `emergency …`, plus server sync via `register`, `join`, `push`, `pull`, and `server`. `run` injects one item's fields as environment variables into a child command and propagates its exit code. See [`docs/cli.md`](docs/cli.md).
- `bearwarden-api`: Bitwarden-compatible auth, opaque v2 cipher blobs stored in `ciphers.data`, and a blocking sync client for unmodified Vaultwarden. Verified end-to-end against a live Vaultwarden by `scripts/compat-vaultwarden.sh`.
- A shared `bearwarden-vault` crate used by the CLI, the WASM bindings, and the web app: encrypted `vault.json`, login CRUD, health counts, and import/export for Bitwarden JSON/CSV, 1Password CSV/1PUX, LastPass CSV, Chrome CSV, KeePass CSV/XML, and Bearwarden exports.
- TOTP (RFC 6238) with `otpauth://` parsing, SHA-1/SHA-256/SHA-512, 6–8 digits, and 30/60-second periods. Codes are computed on the client.
- A browser client (`web/`) compiled from the same Rust core through WebAssembly: create/unlock, search, add/edit/delete, password and passphrase generator, live TOTP countdown, import/export, encrypted backup and restore, optional Vaultwarden sync (register, join on a fresh browser, push, pull missing), change master password, account-key rotation, sharing/teams (org keys, member wraps, share/unshare, decrypt, bundle export/import), password health, light/dark/system themes, and auto-lock.
- A Chromium Manifest V3 popup extension (`extension/`) on the same Rust/WASM core: local vault, site-aware autofill via on-demand activeTab injection, TOTP with live countdown, password/passphrase generator, encrypted backup export/restore, change master password, optional server sync/join with a per-origin optional host permission, erasing the local vault with sync state, auto-lock, light/dark themes, and least-privilege install permissions (no install-time host permissions, no network requests until a server is connected).
- A hosted control plane (`services/control-plane/`, AGPL-3.0, zero npm dependencies): tenant signup, Free/Pro/Family/Team/Enterprise plan catalog and entitlements, storage add-ons and quota accounting, local/S3 storage configuration, hashed API keys with rotation, signed and idempotent Stripe webhooks + Checkout sessions (plus mock billing for local development), suspend/delete admin operations, GDPR/CCPA export and erasure receipts, audit log, Prometheus metrics, and hardened Docker/Compose/systemd assets. See [`docs/control-plane.md`](docs/control-plane.md) and [`docs/openapi/control-plane.yaml`](docs/openapi/control-plane.yaml).
- Hosted operations and compliance docs: [`docs/operations.md`](docs/operations.md) (backups/restic, restores, log rotation, fail2ban/edge rate limits, migrations, API-key rotation, monitoring, incident response), [`docs/gdpr.md`](docs/gdpr.md), [`docs/sso.md`](docs/sso.md) (OIDC/SAML design and gaps), [`docs/version-history.md`](docs/version-history.md) (design), [`docs/sla.md`](docs/sla.md) (planning targets), and draft legal documents in [`docs/legal/`](docs/legal/).
- **Client and integration scaffolds**: a Tauri 2 desktop shell (`apps/desktop/`, shared web UI, strict CSP, minimal capabilities) and a React Native + UniFFI mobile app (`apps/mobile/`, five-tab shell, Rust UniFFI façade, Android/iOS security references) are checked in but not compiled. Also a Hetzner Terraform cloud-init starter (`deploy/terraform/`), a GitHub Action for `bearwarden run` (`integrations/github-action/`), an OpenAPI description, brand assets (`branding/`), and static site placeholders (`site/`). See [`docs/desktop.md`](docs/desktop.md), [`docs/mobile.md`](docs/mobile.md), and [`docs/webhooks.md`](docs/webhooks.md).
- **Assurance and launch preparation**: audit scope, penetration-test checklist,
  zero-budget free-tool testing plan, no-payout coordinated disclosure policy
  (the bug-bounty document is only an optional future blueprint, not an offer),
  beta plan, store listing drafts, translation plan, and launch checklist
  (`docs/launch-checklist.md`). Deterministic malformed-input robustness tests
  and cargo-fuzz target scaffolds (`fuzz/`). There is **no budget** for an
  independent audit, pen test, or paid bounty; the project is not claimed to be
  independently audited.
- **124 Rust tests** (46 core + 4 core robustness, 40 vault + 2 vault robustness, 19 end-to-end CLI, 11 API, 1 API integration, 1 doctest) plus a live Vaultwarden sync test, 19 Node WASM smoke checks, a 10-stage browser-sync client test, 9 offline extension checks, 14 real-Chromium extension E2E checks, offline password-health tests, and 11 control-plane tests against a real HTTP server. `scripts/dev-check.sh` runs fmt, clippy (`-D warnings`), tests, WASM/web/extension builds and checks, the browser E2E run, and the control-plane tests. The web build is typechecked and passes Lighthouse 100/100/100 (accessibility, best practices, SEO). See [`docs/security/self-assessment.md`](docs/security/self-assessment.md) for the free-tool security self-assessment.

## Quickstart (web client)

Requires Node 22+ and the Rust toolchain (for the WASM build).

```bash
cd web
npm install
npm run dev          # http://localhost:5173
```

`npm run build` typechecks the app and writes a static bundle to `web/dist/`. The bundle loads `bearwarden_wasm_bg.wasm` from the same origin. By default it is a local vault: nothing is sent to a server. You can optionally connect a new account to an unmodified Vaultwarden server from Settings → Server sync, or join an existing account on a fresh browser from Welcome → Join a server; requests then go only to the server URL you enter. The encrypted vault is stored in IndexedDB (localStorage fallback), and the master password and keys live only in memory until you lock. Password health lives in the sidebar footer; only clicking **Check breaches** contacts Have I Been Pwned.

See [`docs/web-client.md`](docs/web-client.md) for the storage model, keyboard shortcuts, and import/export details, [`docs/sharing.md`](docs/sharing.md) for org keys and portable share bundles, and [`docs/health.md`](docs/health.md) for password health and breach-check privacy.

## Quickstart (browser extension)

Requires Node 22+ and the Rust toolchain for the shared WASM build.

```bash
cd extension
npm install
npm run build        # unpacked MV3 extension in extension/dist/
node ../scripts/test-extension.mjs
```

Open `chrome://extensions`, enable Developer mode, choose **Load unpacked**, and
select `extension/dist`. By default it is an offline local vault: create a
vault or open an encrypted backup, add logins, and click **Autofill** on a site
whose host matches the saved login. Settings → Server sync can optionally
connect to a server (Chrome asks for permission for that origin only) or join
an existing account from Onboarding. See
[`docs/extension.md`](docs/extension.md) for the permission model, autofill
matching rules, manual test checklist, and current limits (no passkeys, extension
importers, or health panel yet).

## Self-host the server

```bash
./deploy/install.sh --domain vault.example.com --email you@example.com
```

This builds the pinned upstream Vaultwarden image and the browser client image,
puts Caddy with hybrid TLS and the same-origin web app in front, writes hardened
Compose/backup scripts to `/opt/bearwarden`, and starts the stack. Open
`https://<domain>` to create a vault in the browser; Settings → Server sync
connects it to the server on that origin. Kubernetes users can install
`deploy/helm/bearwarden` (API server only today) instead, and
`deploy/terraform/` has an unvalidated Hetzner cloud-init starter. See
[`deploy/README.md`](deploy/README.md) for Compose, Helm, backup/restore, and
Cloudflare notes, and run `./scripts/validate-deploy.sh` to check the assets.

## Quickstart (local CLI)

Requires Rust 1.100+ (the repo pins the toolchain).

```bash
cargo build --release -p bearwarden-cli
./target/release/bearwarden init
./target/release/bearwarden add "GitHub"
./target/release/bearwarden list
./target/release/bearwarden get GitHub
./target/release/bearwarden health
./target/release/bearwarden run --item GitHub -- ./script.sh
```

See [`docs/cli.md`](docs/cli.md) for the full command reference, including
password health, credential injection for automation, and emergency-access
grants.

Run `./scripts/dev-check.sh` for the full local gate.

### Sync with a Vaultwarden server

The server stays unmodified; Bearwarden stores each item as an opaque v2 blob in `ciphers.data` and authenticates with Bitwarden's PBKDF2 scheme while keeping its own Argon2id vault KDF.

```bash
./target/release/bearwarden register --server http://127.0.0.1:8080 --email you@example.com
./target/release/bearwarden join --server http://127.0.0.1:8080 --email you@example.com  # on a fresh device
./target/release/bearwarden push      # upload new and changed items
./target/release/bearwarden pull      # download and decrypt new items
./target/release/bearwarden server    # show remote profile and blob counts
```

To test against a running Vaultwarden (signups enabled), run `./scripts/compat-vaultwarden.sh http://127.0.0.1:8080`. See [`docs/sync.md`](docs/sync.md) for the protocol, security notes, and current limits, and [`server/README.md`](server/README.md) for the pinned upstream and patch policy.

The vault file lives in `~/.config/bearwarden/vault.json` (0600, inside a 0700 directory). Override it with `--home` or `BEARWARDEN_HOME`.

For automation:

```bash
printf 'correct horse battery staple\n' | bearwarden --password-stdin status
```

## Repository layout

```
bearwarden/
├── crates/
│   ├── bearwarden-core/   # crypto, envelopes, key hierarchy, TOTP, generators, emergency access (no I/O)
│   ├── bearwarden-vault/  # shared encrypted store, import/export, sharing
│   ├── bearwarden-wasm/   # wasm-bindgen API used by the web client and extension
│   ├── bearwarden-api/    # Vaultwarden sync client and v2 blob layer
│   └── bearwarden-cli/    # CLI client, local and synced
├── web/                   # React + Vite browser client (AGPL-3.0)
├── extension/             # Chromium MV3 popup extension on shared WASM (AGPL-3.0)
├── apps/
│   ├── desktop/           # Tauri 2 desktop shell scaffold hosting the web UI
│   └── mobile/            # React Native + UniFFI five-tab scaffold and security references
├── server/                # pinned Vaultwarden upstream and patch queue
├── services/              # hosted control plane (tenants, plans, Stripe, quotas)
├── deploy/                # installer, hardened Compose, control plane Compose/systemd, Helm, Terraform starter, backups, Caddy
├── integrations/          # GitHub Action for `bearwarden run`
├── fuzz/                  # cargo-fuzz targets (scaffold)
├── branding/              # logo, wordmark, brand guide
├── site/                  # static site/pricing/status placeholders (not deployed)
├── docs/                  # spec, threat model, clients, sync, sharing, health, control plane, ops, legal, security, launch
├── design/                # design tokens and UI prototype
├── scripts/               # dev gate, WASM build, server build, compatibility test
└── .github/workflows/     # CI
```

The server component under `server/` pins the upstream Vaultwarden commit and applies a numbered patch queue (currently empty). The core never depends on the server; it compiles to WASM, native, and UniFFI.

## Security model

- The server stores only opaque envelopes. It never receives the master password, derived keys, or plaintext.
- AAD binds every ciphertext to its owner, item ID, item type, and key version, so ciphertexts cannot be swapped between records.
- Hybrid means **AND**, not OR: both X25519 and ML-KEM-768 contribute to a wrapping key; both Ed25519 and ML-DSA-65 must verify.
- Downgrade protection is explicit: v2 accounts declare a mode and clients refuse to write v0 items silently.
- Passwords are never logged, and secret key material is zeroized where practical.

Transport is covered separately: the edge runs TLS 1.3 with `X25519MLKEM768`. See [`deploy/README.md`](deploy/README.md) and [`deploy/verify-tls.sh`](deploy/verify-tls.sh).

See [`docs/spec-v2.md`](docs/spec-v2.md), [`docs/threat-model.md`](docs/threat-model.md), [`docs/security/audit-scope.md`](docs/security/audit-scope.md), and [`SECURITY.md`](SECURITY.md).

## Roadmap

| Phase | Focus | Status |
|---|---|---|
| P0 | Vaultwarden baseline, feasibility review, crypto design | Done |
| P1 | v2 spec, core crypto, CLI, CI, hybrid TLS | Done |
| P2 | Web SPA, import/export, design system, encrypted backup | Done |
| P3 | Sync client, opaque v2 blobs, device join, rotation, sharing/org keys, importers | Done |
| P4 | Offline+synced extension, hosted control plane, ops/GDPR/SSO/legal docs | Done locally; deployment pending |
| P5 | Desktop/mobile scaffolds, password health, CLI `run`/`health`, emergency primitives, Terraform/GitHub Action/branding/SLA | Local pieces done; native apps not compiled |
| P6 | Audit scope, robustness/fuzz harness, pen-test checklist, bug bounty/advisory drafts, beta/store/translation/launch docs, site placeholders | Local preparation done; audit, beta, and launch pending |

## Design prototype

![Bearwarden vault UI](design/prototype/screenshot-light.png)

`design/prototype/index.html` is a self-contained, dependency-free UI prototype built from `design/tokens.json`. Open it in a browser. It demonstrates the vault list, item detail, generator, lock screen, light/dark themes, and responsive layout. It uses fake data.

The real client in `web/` implements that design against the Rust core. It stores the encrypted vault in IndexedDB and can optionally push/pull opaque v2 envelopes to a server.

## Current limitations

- **No independent audit yet.** The pre-alpha label stays until an external audit and pen test are complete and critical/high findings are fixed. Fuzz targets are scaffolded but have not been run; deterministic malformed-input robustness tests run in CI.
- **Hosted cloud is not deployed.** The control plane, entitlement logic, Stripe integration, and ops docs exist and pass local tests (including mock billing), but there is no public signup, live Stripe, provisioned tenant cells, monitoring, or status page. See [`docs/launch-checklist.md`](docs/launch-checklist.md).
- **Sync limits**: one-way push/pull without conflict resolution or delete propagation; the server stores only opaque v2 blobs; changing master password and rotating the account key are local operations not yet propagated to other clients beyond re-encrypted uploads.
- **Extension**: offline-first and loaded unpacked from `extension/dist`; no passkeys, save-on-submit prompts, importers, or health panel yet; no Firefox package; automated checks do not launch a real browser.
- **Desktop/mobile**: source scaffolds only. Tauri/UniFFI crates and Android/iOS toolchains were not available locally, so they have not been compiled, signed, or device-tested. Biometric/keychain unlock, remote wipe, cert pinning, and screen-capture protection are documented/reference snippets, not verified builds.
- **Emergency access**: cryptographic grant/claim works offline in core/CLI/WASM, but there is no server-enforced waiting period, cancel/notify flow, or web/mobile UI yet.
- **Sharing**: org membership is a list of hybrid wraps in the org key envelope; no server-side team directory, roles, collections enforcement, or org-key rotation command yet. Shares are login items only.
- **Not implemented**: attachments, passkeys, native SSO/SAML/SCIM (OIDC proxy design only), version history (design only), outbound tenant webhooks (design only), conflict merging, browser/extension automated UI tests, translations, and store distribution.
- Classic Bitwarden clients can still use a classic account on the same server, but Bearwarden does not migrate or read legacy ciphers from another client yet.
- Web storage is per-browser: clearing site data without a backup loses the encrypted vault, and auto-lock is a timeout, not a secure enclave.
- Import/export covers logins; cards, identities, and secure notes are skipped.

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md). We use DCO, not a CLA. Cryptography changes need a spec update, test vectors, and review.

## License

AGPL-3.0-only. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). The hosted service will run this same public code once live; the paid product is the hosting, upgrades, support, and accountability — not withheld features.
