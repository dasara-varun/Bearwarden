# Changelog

All notable changes to Bearwarden are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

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
  only, `scripts/test-extension.mjs` (8 offline checks), CI build/check step,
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
