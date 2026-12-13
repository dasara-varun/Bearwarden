# ADR 0001 — Keep the server zero-knowledge; implement PQC in clients

**Status:** accepted
**Date:** 2026-12-13

## Context

The original planning material proposed adding Kyber/Dilithium “inside Vaultwarden’s Rust encryption.” Vaultwarden is a zero-knowledge sync server: it stores opaque ciphertexts, wrapped account keys, and encrypted private keys. It has no master password, no plaintext, and no vault key. Modifying server-side encryption would either be security theater or would require breaking the zero-knowledge model.

## Decision

- The server never receives keys or plaintext.
- All vault cryptography lives in `bearwarden-core`, compiled to WASM for web/extension, UniFFI for mobile, and native for CLI/desktop.
- Use hybrid **X25519 + ML-KEM-768** for key wrapping and sharing.
- Use hybrid **Ed25519 + ML-DSA-65** for key-bundle authenticity; both signatures must verify.
- Keep AES-256-GCM for item encryption, with per-item DEKs and context-bound AAD.
- Terminate TLS with a hybrid-capable edge (Caddy/Go 1.24+) to protect transport immediately.

## Consequences

- Positive: preserves the security model, allows one audited crypto implementation across platforms, and makes the PQC story honest.
- Negative: hybrid vaults are not readable by stock Bitwarden clients. We therefore keep an explicit classic-compatible mode.
- Server work is limited to opaque key metadata, mode/capability enforcement, entitlements, and quotas.

## Alternatives considered

- Server-side PQC re-encryption: rejected; server has no plaintext.
- PQC-only signatures with a single algorithm: rejected; hybrid and dual verification are stricter and avoid betting on one assumption.
- PQC in the browser via WebCrypto only: rejected; WebCrypto does not expose ML-KEM/ML-DSA.
