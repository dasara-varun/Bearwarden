# Bearwarden

**A zero-knowledge password vault with hybrid post-quantum cryptography, built to be self-hosted or used as a managed service.**

> **Status: pre-alpha.** The Rust core and local CLI work and are covered by tests, but the cryptography has **not been independently audited**, the server integration is not wired up yet, and the clients do not exist yet. Do not store real credentials in it.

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
- Hybrid key wrapping for sharing: an org/user key can be wrapped to another identity’s hybrid public key.
- Versioned v2 envelopes that fit inside Vaultwarden’s existing opaque `ciphers.data` field.
- A local CLI: `init`, `status`, `add`, `list`, `get`, `remove`, `generate`, `identity`.
- 36 tests: 26 core unit tests (KDF, AEAD, AAD binding, tamper detection, identity signatures, hybrid wrapping, envelopes) plus 10 end-to-end CLI tests (init, add, list, get, remove, wrong password, permissions, plaintext leakage, atomic writes, password policy).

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

The vault file lives in `~/.config/bearwarden/vault.json` (0600, inside a 0700 directory). Override it with `--home` or `BEARWARDEN_HOME`.

For automation:

```bash
printf 'correct horse battery staple\n' | bearwarden --password-stdin status
```

## Repository layout

```
bearwarden/
├── crates/
│   ├── bearwarden-core/   # crypto, envelopes, key hierarchy (no I/O)
│   └── bearwarden-cli/    # local CLI client
├── docs/                  # v2 spec, threat model, ADRs
├── deploy/                # Caddy hybrid TLS, verification, Compose/Helm (in progress)
├── design/                # design tokens and UI assets (in progress)
└── .github/workflows/     # CI
```

The server fork will live under `server/` and reuse the upstream Vaultwarden tree with small, isolated patches (key metadata, entitlements, quotas). The core never depends on the server; it compiles to WASM, native, and UniFFI.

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
| P1 (in progress) | v2 spec, core crypto, CLI, CI, hybrid TLS |
| P2 | Web SPA + classic-compatible mode, import/export, design system |
| P3 | Hybrid vault migration, teams, org-key envelopes, audit log |
| P4 | Managed cloud, entitlements, storage, self-host installer, extension |
| P5 | Desktop and mobile clients, autofill, biometrics |
| P6 | External audit, bug bounty, beta, launch |

## Design prototype

![Bearwarden vault UI](design/prototype/screenshot-light.png)

`design/prototype/index.html` is a self-contained, dependency-free UI prototype built from `design/tokens.json`. Open it in a browser. It demonstrates the vault list, item detail, generator, lock screen, light/dark themes, and responsive layout. It uses fake data and is not connected to the crypto core yet.

## Current limitations

- The CLI is local-only. There is no sync server integration, web client, browser extension, or mobile app yet.
- The hosted service, billing, and control plane are designed but not built.
- Sharing, organization keys, attachments, import/export, and recovery kits are specified but not implemented.
- Classic Bitwarden compatibility is a design requirement, not working code.
- The cryptography has not been independently audited. Do not store real credentials.

## Contributing

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md). We use DCO, not a CLA. Cryptography changes need a spec update, test vectors, and review.

## License

AGPL-3.0-only. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). The hosted service will run this same public code; the paid product is the hosting, upgrades, support, and accountability — not withheld features.

Bearwarden is not affiliated with Bitwarden Inc. or the Vaultwarden project.
