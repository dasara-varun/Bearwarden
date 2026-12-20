# Bearwarden

**A zero-knowledge password vault with hybrid post-quantum cryptography, built to be self-hosted or used as a managed service.**

> **Status: pre-alpha.** The Rust core, local CLI, browser vault client, and Chromium MV3 browser extension work and are covered by tests, including optional server sync, joining an existing account on a fresh device, master-password/key rotation, and portable post-quantum item sharing. The cryptography has **not been independently audited**, conflict handling and hosted-service billing are not complete, and the published clients/store listings are not available. Do not store real credentials in it.

Bearwarden is the product that came out of the planning material in `res/`. It is an AGPL-3.0 fork-in-spirit of [Vaultwarden](https://github.com/dani-garcia/vaultwarden): the same fast, zero-knowledge sync server, extended with a versioned hybrid-PQC vault format, first-class self-hosting, and a managed cloud for people who do not want to run a server.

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
- A local CLI: `init`, `status`, `add`, `list`, `get`, `update`, `remove`, `generate`, `totp`, `identity`, `import`, `export`, `change-password`, `rotate-key`, `share …`, plus server sync via `register`, `join`, `push`, `pull`, and `server`.
- `bearwarden-api`: Bitwarden-compatible auth, opaque v2 cipher blobs stored in `ciphers.data`, and a blocking sync client for unmodified Vaultwarden. Verified end-to-end against a live Vaultwarden by `scripts/compat-vaultwarden.sh`.
- A shared `bearwarden-vault` crate used by the CLI, the WASM bindings, and the web app: encrypted `vault.json`, login CRUD, health counts, and import/export for Bitwarden JSON/CSV, 1Password CSV/1PUX, LastPass CSV, Chrome CSV, KeePass CSV/XML, and Bearwarden exports.
- TOTP (RFC 6238) with `otpauth://` parsing, SHA-1/SHA-256/SHA-512, 6–8 digits, and 30/60-second periods. Codes are computed on the client.
- A browser client (`web/`) compiled from the same Rust core through WebAssembly: create/unlock, search, add/edit/delete, password and passphrase generator, live TOTP countdown, import/export, encrypted backup and restore, optional Vaultwarden sync (register, join on a fresh browser, push, pull missing), change master password, sharing/teams (org keys, member wraps, share/unshare, decrypt, bundle export/import), light/dark/system themes, and auto-lock.
- A Chromium Manifest V3 popup extension (`extension/`) on the same Rust/WASM core: local vault, site-aware autofill via on-demand activeTab injection, TOTP with live countdown, password/passphrase generator, encrypted backup export/restore, change master password, optional server sync/join with a per-origin optional host permission, erasing the local vault with sync state, auto-lock, light/dark themes, and least-privilege install permissions (no install-time host permissions, no network requests until a server is connected).
- A hosted control plane (`services/control-plane/`, AGPL-3.0, zero npm dependencies): tenant signup, Free/Pro/Family/Team/Enterprise plan catalog and entitlements, storage add-ons and quota accounting, local/S3 storage configuration, hashed API keys with rotation, signed and idempotent Stripe webhooks + Checkout sessions (plus mock billing for local development), suspend/delete admin operations, GDPR/CCPA export and erasure receipts, audit log, Prometheus metrics, and hardened Docker/Compose/systemd assets. See [`docs/control-plane.md`](docs/control-plane.md).
- Hosted operations and compliance docs: [`docs/operations.md`](docs/operations.md) (backups/restic, restores, log rotation, fail2ban/edge rate limits, migrations, API-key rotation, monitoring, incident response), [`docs/gdpr.md`](docs/gdpr.md), [`docs/sso.md`](docs/sso.md) (OIDC/SAML design and gaps), [`docs/version-history.md`](docs/version-history.md) (design), and draft legal documents in [`docs/legal/`](docs/legal/).
- **111 Rust tests** (42 core, 40 vault, 16 end-to-end CLI, 11 API, 1 API integration) plus a doctest, a live Vaultwarden sync test, 18 Node WASM smoke checks, a 10-stage browser-sync client test, 9 offline extension checks, and 11 control-plane tests against a real HTTP server. The web build is typechecked and passes Lighthouse 100/100/100 (accessibility, best practices, SEO).

## Quickstart (web client)

Requires Node 22+ and the Rust toolchain (for the WASM build).

```bash
cd web
npm install
npm run dev          # http://localhost:5173
```

`npm run build` typechecks the app and writes a static bundle to `web/dist/`. The bundle loads `bearwarden_wasm_bg.wasm` from the same origin. By default it is a local vault: nothing is sent to a server. You can optionally connect a new account to an unmodified Vaultwarden server from Settings → Server sync, or join an existing account on a fresh browser from Welcome → Join a server; requests then go only to the server URL you enter. The encrypted vault is stored in IndexedDB (localStorage fallback), and the master password and keys live only in memory until you lock.

See [`docs/web-client.md`](docs/web-client.md) for the storage model, keyboard shortcuts, and import/export details, and [`docs/sharing.md`](docs/sharing.md) for org keys and portable share bundles.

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
matching rules, manual test checklist, and current limits (no passkeys or
extension importers yet).

## Self-host the server

```bash
./deploy/install.sh --domain vault.example.com --email you@example.com
```

This builds the pinned upstream Vaultwarden image and the browser client image,
puts Caddy with hybrid TLS and the same-origin web app in front, writes hardened
Compose/backup scripts to `/opt/bearwarden`, and starts the stack. Open
`https://<domain>` to create a vault in the browser; Settings → Server sync
connects it to the server on that origin. Kubernetes users can install
`deploy/helm/bearwarden` (API server only today) instead. See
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
```

Run the whole test suite with `cargo test --workspace`.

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
│   ├── bearwarden-core/   # crypto, envelopes, key hierarchy, TOTP, generators (no I/O)
│   ├── bearwarden-vault/  # shared encrypted store, import/export
│   ├── bearwarden-wasm/   # wasm-bindgen API used by the web client
│   ├── bearwarden-api/    # Vaultwarden sync client and v2 blob layer
│   └── bearwarden-cli/    # CLI client, local and synced
├── web/                   # React + Vite browser client (AGPL-3.0)
├── extension/             # Chromium MV3 popup extension on shared WASM (AGPL-3.0)
├── server/                # pinned Vaultwarden upstream and patch queue
├── services/              # hosted control plane (tenants, plans, Stripe, quotas)
├── docs/                  # v2 spec, threat model, web client, extension, sync, sharing, control plane, ops, legal drafts, ADRs
├── deploy/                # Installer, hardened Compose stack, control plane Compose/systemd, Helm chart, backups, logrotate, Caddy hybrid TLS
├── design/                # design tokens and UI assets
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

See [`docs/spec-v2.md`](docs/spec-v2.md) and [`docs/threat-model.md`](docs/threat-model.md).

## Roadmap

| Phase | Focus |
|---|---|
| P0 (done) | Vaultwarden baseline, feasibility review, crypto design |
| P1 (done) | v2 spec, core crypto, CLI, CI, hybrid TLS |
| P2 (done) | Web SPA, import/export, design system, encrypted backup |
| P3 (in progress) | Vaultwarden sync client, opaque v2 blob layer, device join via account envelope, compatibility harness; next: key rotation/password change, teams, org keys, audit log |
| P4 (in progress) | MV3 offline extension with autofill, TOTP, generator, encrypted backups; next: extension sync/join, passkeys, control plane, entitlements, storage |
| P5 | Desktop and mobile clients, autofill, biometrics |
| P6 | External audit, bug bounty, beta, launch |

## Design prototype

![Bearwarden vault UI](design/prototype/screenshot-light.png)

`design/prototype/index.html` is a self-contained, dependency-free UI prototype built from `design/tokens.json`. Open it in a browser. It demonstrates the vault list, item detail, generator, lock screen, light/dark themes, and responsive layout. It uses fake data.

The real client in `web/` implements that design against the Rust core. It stores the encrypted vault in IndexedDB and can optionally push/pull opaque v2 envelopes to a server.

## Current limitations

- The CLI and web client can register a new account against unmodified Vaultwarden, join it on a fresh device, push, and pull. Sync is one-way push/pull without conflict resolution or delete propagation, and changing the master password/rotating keys is not implemented. Joining in the browser is offered on the fresh-browser onboarding screen; browser sync requires same-origin hosting or server CORS.
- The Chromium MV3 extension is offline-only and loaded unpacked from `extension/dist`: it does not sync/join servers, store a passkey, or run in an automated browser test yet; use encrypted backups to move a vault between it and the web/CLI clients. Firefox packaging and a store listing are not done. There is no desktop or mobile app yet.
- Single-node self-hosting works via `deploy/install.sh`, Compose, or Helm, with backups and restore. The hosted service, billing, and control plane are designed but not built.
- Sharing, organization keys, attachments, and recovery kits are specified but not implemented. Import/export is implemented for logins.
- Classic Bitwarden clients can still use a classic account on the same server, but Bearwarden does not migrate or read legacy ciphers from another client yet.
- Web storage is per-browser: clearing site data without a backup loses the encrypted vault, and auto-lock is a timeout, not a secure enclave.
- The cryptography has not been independently audited. Do not store real credentials.

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md). We use DCO, not a CLA. Cryptography changes need a spec update, test vectors, and review.

## License

AGPL-3.0-only. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). The hosted service will run this same public code; the paid product is the hosting, upgrades, support, and accountability — not withheld features.

Bearwarden is not affiliated with Bitwarden Inc. or the Vaultwarden project.
