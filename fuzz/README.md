# Fuzz targets (cargo-fuzz)

This directory holds coverage-guided fuzz targets for Bearwarden's untrusted
input boundaries:

| Target | Surface |
|---|---|
| `parse_account` | `AccountEnvelope::from_json`, `IdentityPublic::from_json`, `EmergencyGrant::from_json` |
| `parse_store` | `Store::from_json` (vault documents, org keys, shared references) |
| `import_bytes` | Every `ImportFormat` (`Bearwarden`, `Bitwarden`, `1PUX` ZIP/inflate, `KeePassXml`, `Csv`) and `detect` |

> **Status:** targets are scaffolds; they have not been run here because
> `cargo-fuzz`/nightly libFuzzer and the `libfuzzer-sys` crate require network
> access and are not in this repository's offline cache. The deterministic
> robustness tests in `crates/bearwarden-core/tests/robustness.rs` and
> `crates/bearwarden-vault/tests/robustness.rs` run in the normal `cargo test`
> gate and cover random bytes, truncations, and mutations without libFuzzer.

## Run

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run parse_account
cargo +nightly fuzz run parse_store
cargo +nightly fuzz run import_bytes
```

Seed corpora can be collected from:

- generated `vault.json` / `AccountEnvelope` / `EmergencyGrant` outputs and
  examples in `docs/spec-v2.md`;
- sample Bitwarden JSON, CSV exports, KeePass 2 XML, and 1PUX archives;
- `crates/bearwarden-vault/src/import.rs` unit tests.

Run each target for at least 24 CPU-hours before a public beta, add any crash
artifact to the regression suite, and record the run (date, commit, duration)
in the audit evidence folder. For OSS-Fuzz or CI integration, bounds on input
size and Argon2-in-fuzz loops matter: these targets parse only and do not
derive master keys, so they are fast.
