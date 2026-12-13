# Contributing to Bearwarden

Thanks for helping build a password manager people can trust.

## Ground rules

- Be kind. See `CODE_OF_CONDUCT.md`.
- This project is AGPL-3.0-only. By contributing you agree to license your work under the same terms (inbound = outbound) and to sign off commits with the Developer Certificate of Origin (`git commit -s`). We do not use a CLA.
- Security-sensitive changes need tests and a spec update.

## Development

```bash
rustup toolchain install 1.100.0
./scripts/setup-git.sh          # local hooks and Git defaults
git config user.name  "Your Name"
git config user.email "you@example.com"

./scripts/dev-check.sh          # fmt, clippy, tests
```

The repo uses a pinned toolchain in `rust-toolchain.toml`. The full workflow is
in [`docs/git-workflow.md`](docs/git-workflow.md).

## Where things live

- `crates/bearwarden-core` — cryptography and formats. No network, no filesystem.
- `crates/bearwarden-cli` — local CLI.
- `docs/` — spec, threat model, ADRs, Git workflow.
- `deploy/` — Caddy, Compose, Helm.
- `design/` — design tokens and the UI prototype.
- `scripts/` — developer checks, savepoints, Git setup.
- `.githooks/` — versioned commit, message, and push checks.
- `server/` — Vaultwarden fork (coming in P2/P3).

## Branches and pull requests

`main` is the releasable branch. Work on a short-lived branch:

- `feat/<slug>` for a capability
- `fix/<slug>` for a bug
- `docs/<slug>`, `test/<slug>`, `refactor/<slug>`, `chore/<slug>`,
  `security/<slug>` as appropriate

1. Open an issue for anything larger than a typo.
2. Keep changes focused; one concern per PR.
3. Add tests. Cryptography changes also need vectors and a spec diff.
4. Run `./scripts/dev-check.sh`.
5. Describe the security impact in the PR template.
6. Merge with **Squash and merge** and a Conventional PR title.

## Cryptography review checklist

- [ ] No secret is logged, serialized to an error, or left unzeroized.
- [ ] Nonces are random and never reused.
- [ ] AAD binds every context that matters.
- [ ] Version and length checks are strict.
- [ ] Failure paths are fail-closed.
- [ ] Test vectors cover round-trip, tamper, wrong key, and wrong context.
- [ ] Spec updated if the wire format changes.

## Commit style

Use Conventional Commits, imperative and lower case, with a scope when useful:

```
feat(core): bind hybrid KEM info to ciphertext
fix(cli): write vault files atomically
docs(spec): clarify the downgrade policy
```

Every commit needs a DCO sign-off (`Signed-off-by:`). `format.signOff` is set by
`scripts/setup-git.sh`, and `scripts/savepoint.sh "type(scope): subject"`
stages, runs the full gate, and commits with sign-off. Commit after every
coherent change; do not leave work uncommitted for days.

The `commit-msg` hook rejects malformed subjects and missing sign-offs. Do not
bypass it except for a genuine emergency.

## Reporting security issues

Do **not** open a public issue. See `SECURITY.md`.
