# Changelog

All notable changes to Bearwarden are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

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
