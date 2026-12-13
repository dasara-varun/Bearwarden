## Summary

<!-- What changes, and why? Link the issue. -->

## Security impact

<!-- Which assets, formats, or trust boundaries does this touch? Write "none" if it is UI/docs only. -->

## Checklist

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] Tests cover the new behavior, including failure paths
- [ ] Wire-format changes update `docs/spec-v2.md`
- [ ] No secrets, keys, or plaintext appear in logs or fixtures
- [ ] Commits are signed off with `git commit -s` (DCO)
- [ ] I did not add a CLA or a proprietary dependency

## Notes for reviewers

<!-- Screenshots for UI changes, threat-model notes for crypto changes, migration steps for schema changes. -->
