# Contributing to Bearwarden

Thanks for helping build a password manager people can trust.

## Ground rules

- Be kind. See `CODE_OF_CONDUCT.md`.
- This project is AGPL-3.0-only. By contributing you agree to license your work under the same terms (inbound = outbound) and to sign off commits with the Developer Certificate of Origin (`git commit -s`). We do not use a CLA.
- Security-sensitive changes need tests and a spec update.

## Development

```bash
rustup toolchain install 1.100.0
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

The repo uses a pinned toolchain in `rust-toolchain.toml`.

## Where things live

- `crates/bearwarden-core` — cryptography and formats. No network, no filesystem.
- `crates/bearwarden-cli` — local CLI.
- `docs/` — spec, threat model, ADRs.
- `deploy/` — Caddy, Compose, Helm.
- `server/` — Vaultwarden fork (coming in P2/P3).

## Pull requests

1. Open an issue for anything larger than a typo.
2. Keep changes focused; one concern per PR.
3. Add tests. Cryptography changes also need vectors and a spec diff.
4. Run fmt, clippy, and tests.
5. Describe the security impact in the PR template.

## Cryptography review checklist

- [ ] No secret is logged, serialized to an error, or left unzeroized.
- [ ] Nonces are random and never reused.
- [ ] AAD binds every context that matters.
- [ ] Version and length checks are strict.
- [ ] Failure paths are fail-closed.
- [ ] Test vectors cover round-trip, tamper, wrong key, and wrong context.
- [ ] Spec updated if the wire format changes.

## Commit style

Use imperative, scoped messages:

```
core: bind hybrid KEM info to ciphertext
cli: add remove command
docs: clarify downgrade policy
```

## Reporting security issues

Do **not** open a public issue. See `SECURITY.md`.
