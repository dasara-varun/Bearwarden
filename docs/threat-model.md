# Bearwarden threat model

**Status:** draft, to be reviewed with the v2 spec and updated after the external audit.

## 1. Assets

| Asset | Where it lives | Impact if lost |
|---|---|---|
| Vault plaintext | client memory only | full account compromise |
| Master password | user’s head / password manager | full account compromise |
| Account key (AK) | client memory, wrapped at rest | full vault compromise |
| Identity secret | client memory, wrapped under AK | ability to decrypt shared keys |
| Item DEKs | client memory, wrapped under AK | one item |
| Organization keys | members’ devices, wrapped per member | shared collections |
| Ciphertexts | server DB, object storage, backups | confidentiality if keys leak |
| Authentication tokens | client, server | session hijack |
| Key-bundle authenticity | signatures + client pinning | impersonation / key substitution |

## 2. Trust boundaries

```
user device (trusted)  ── HTTPS/TLS ──▶  edge (Caddy)  ──▶  app cell  ──▶  DB / S3
        │                                                                    │
        └── local cache / OS keystore                          backups / operators
```

- The **client** is trusted for plaintext and key handling. A compromised client defeats any cryptography.
- The **edge** is trusted for transport termination and rate limiting, not for plaintext.
- The **server** is untrusted for confidentiality. It must be treated as able to read, modify, replay, and withhold ciphertexts.
- **Operators** and **backups** are untrusted for plaintext, but trusted for availability and integrity of the service they operate (with detection via client-side checks).

## 3. Adversaries

1. **Passive network attacker** — records traffic for harvest-now-decrypt-later.
2. **Active network attacker** — MITM, downgrade, replay.
3. **Malicious or compromised server** — swaps ciphertexts, public keys, or version metadata.
4. **Database/backup thief** — obtains ciphertexts and wrapped keys.
5. **Malicious org member** — tries to read collections they lost access to.
6. **Stolen device / browser extension compromise** — has local cache and possibly an unlocked session.
7. **Supply-chain attacker** — compromises a dependency or release artifact.
8. **Insider** — has server/operator access.

## 4. Threats and mitigations

| # | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T1 | Harvest-now-decrypt-later on transport | TLS 1.3 hybrid `X25519MLKEM768` at the edge; TLS 1.3 only; HSTS | TLS library or CA compromise |
| T2 | Quantum break of RSA key wrapping for sharing | Hybrid X25519 + ML-KEM-768; both secrets feed HKDF | implementation bug |
| T3 | Quantum forgery of key bundles | Ed25519 + ML-DSA-65; both must verify | implementation bug |
| T4 | Server swaps a user’s public key to intercept sharing | signed identity bundle; TOFU pinning; warning on key change; future transparency log | first-contact trust |
| T5 | Server swaps item ciphertexts between records | AAD binds owner, item ID, type, key version | server can delete/withhold |
| T6 | Rollback / downgrade to classical | account mode pinning; version checks; server rejects non-capable clients; user-visible warning | malicious server can lie about mode; client-side pin is authoritative |
| T7 | Offline password guessing after DB theft | Argon2id with random salt, 64 MiB / t=3 / p=4; strong password policy | weak user passwords |
| T8 | Nonce reuse | 96-bit random nonces; per-item DEKs; no deterministic nonces | RNG failure |
| T9 | Tampered ciphertext accepted | AES-256-GCM authentication; strict length checks | none expected |
| T10 | Plaintext/key leakage in logs or crash dumps | no secret logging; zeroization; panic hygiene; no plaintext in errors | OS/core dumps |
| T11 | Malicious dependency / build | pinned lockfile, `cargo-deny`, `cargo-audit`, signed releases, SBOM, reproducible builds | zero-day in dependency |
| T12 | XSS or malicious extension steals unlocked vault | CSP, no third-party scripts, SRI, extension least privilege, auto-lock, clipboard clearing | compromised browser |
| T13 | Stolen device | OS keystore, biometrics, auto-lock, remote revoke, cache wipe next launch | unlocked device |
| T14 | Org member retains old org key after removal | rotate org key on removal and re-wrap for remaining members | old ciphertexts already copied |
| T15 | Metadata leakage | minimal logs, IP truncation, no third-party analytics, retention policy | traffic analysis |
| T16 | Denial of service | rate limits, quotas, WAF, per-tenant limits | large-scale DDoS |
| T17 | Backup theft | encrypted backups (age/KMS), separate key custody, restore drills | operator key compromise |
| T18 | Key-substitution at first contact | signed bundles, TOFU, safety-number comparison, transparency log later | user ignores warning |

## 5. Out of scope for v1

- Protection against a compromised OS, kernel, or browser.
- Coerced disclosure / duress features.
- Protecting metadata from a global passive adversary.
- Post-quantum WebAuthn/passkeys.
- Formally verified cryptography (we rely on audited libraries and test vectors).
- Multi-party computation or threshold decryption.

## 6. Cryptographic assumptions

- AES-256-GCM is secure with unique nonces and random keys.
- Argon2id is memory-hard and the chosen parameters are acceptable on target devices.
- ML-KEM-768 and ML-DSA-65 provide NIST category 3 security.
- X25519 and Ed25519 remain secure against classical attackers.
- HKDF-SHA256 is a secure KDF/PRF.
- The OS CSPRNG is unbiased and unpredictable.
- Hybrid combiners are safe when both shared secrets are included and domain-separated.

## 7. Operational security

- TLS terminated by Caddy with TLS 1.3 and hybrid groups; HSTS preload after launch.
- Server containers run non-root, read-only root filesystem where possible, dropped capabilities.
- Secrets in a KMS/SOPS, never in the repo.
- Database and object storage encrypted at rest; backups encrypted separately.
- Admin access with hardware 2FA; least privilege; audit logging.
- Rate limits and fail2ban at the edge; per-tenant quotas.
- Dependency and container scanning in CI; signed images with cosign; SBOM published.
- Incident response: 90-day disclosure, advisories, post-mortems, status page.

## 8. Assurance plan

1. Unit tests and property tests for all formats.
2. ACVP/CAVP vectors for ML-KEM-768 and ML-DSA-65; Wycheproof for AES-GCM.
3. `cargo-fuzz` on every parser (JSON envelopes, base64, import files).
4. Cross-implementation tests: native Rust vs WASM vs mobile bindings.
5. External cryptographic review before any public PQC claim.
6. Penetration test of the web app, API, and self-host installer.
7. Bug bounty with a sliding payout and a published scope.
8. Reproducible builds and signed releases.

## 9. Open questions

1. Key-transparency log: design, operation, and privacy trade-offs.
2. Whether to use a hybrid signature combiner other than “both must verify” (e.g., XEdDSA-style) — currently both is simpler and stricter.
3. Recovery kit: store encrypted identity secret, or a separate recovery key that unwraps AK?
4. Attachment chunking and nonce derivation for large files.
5. Metadata minimization for sync (size padding, batching).
6. Tenant isolation in the managed cloud (per-cell vs per-tenant DB).
