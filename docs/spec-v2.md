# Bearwarden vault format v2

**Status:** draft for implementation and external review
**Version:** 2
**Date:** 2026-12-13
**Normative algorithms:** FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), RFC 9106 (Argon2), NIST SP 800-38D (GCM)

This document specifies the client-side cryptographic format used by Bearwarden. The server is a zero-knowledge store: it receives only the envelopes described here and never derives keys or decrypts content.

The key words MUST, MUST NOT, SHOULD, and MAY are used as in RFC 2119.

---

## 1. Design goals

1. Preserve the zero-knowledge server model.
2. Make vault confidentiality post-quantum safe (AES-256-GCM already is, modulo Grover).
3. Make key sharing and key authenticity post-quantum safe with hybrid constructions.
4. Keep all formats versioned and self-describing.
5. Allow classic Bitwarden-compatible accounts and hybrid accounts to coexist.
6. Fail closed on tampering, wrong context, wrong keys, or downgrade attempts.

## 2. Non-goals

- Protecting plaintext on a compromised client.
- Hiding metadata (item counts, timestamps, sizes, IP addresses) from the server.
- Replacing WebAuthn/passkeys with PQC. Passkeys remain classical until WebAuthn standardizes PQ algorithms.
- Server-side verification of item plaintext.

---

## 3. Key hierarchy

```
master password
  │  Argon2id(salt = 16 random bytes, m, t, p)
  ▼
Master Key (MK, 32 bytes)
  │  AES-256-GCM
  ▼
Account Key (AK, 32 random bytes)
  ├── AES-256-GCM ──▶ item payload (per-item DEK)
  ├── AES-256-GCM ──▶ attachment payload (per-file DEK)
  └── AES-256-GCM ──▶ encrypted identity secret

Identity keys (generated once, backed up encrypted under AK):
  KEM:  X25519 static key + ML-KEM-768 key
  SIG:  Ed25519 key + ML-DSA-65 key
```

### 3.1 Master key derivation

- KDF: Argon2id, version 0x13.
- Salt: 16 bytes from the operating-system CSPRNG, unique per account.
- Output: 32 bytes.
- Default profile: `m = 65536 KiB`, `t = 3`, `p = 4`.
- Mobile profile: `m = 19456 KiB`, `t = 2`, `p = 1`, disclosed in the account record.
- Parameters are stored with the account and validated on unlock. Clients MUST reject parameters below the profile minimums and unreasonable maximums.
- Master password: at least 12 characters. Clients SHOULD encourage longer passphrases.

The master password and MK are never sent to the server and MUST NOT be persisted.

### 3.2 Account key

- 32 random bytes from the OS CSPRNG.
- Wrapped under MK with AES-256-GCM.
- AAD: `AAD("bearwarden/v2/account-key", [])`.
- Must be re-wrapped when the master password changes; item keys do not change.

### 3.3 Identity keys

| Purpose | Secret encoding | Public encoding | Size |
|---|---|---|---|
| Classical KEM | X25519 static secret, 32 bytes | X25519 public, 32 bytes | 32 |
| PQ KEM | ML-KEM-768 seed, 64 bytes | ML-KEM-768 encapsulation key | 1184 |
| Classical signature | Ed25519 seed, 32 bytes | Ed25519 verifying key | 32 |
| PQ signature | ML-DSA-65 seed, 32 bytes | ML-DSA-65 verifying key | 1952 |

Seeds are expanded deterministically with the FIPS 203/204 key-generation routines. Secret identity material is serialized as JSON, encrypted under AK with AES-256-GCM, and stored as `wrapped_identity` in the account envelope. A backup copy may be placed in the recovery kit only if the user explicitly exports it.

---

## 4. AEAD construction

All symmetric encryption uses AES-256-GCM.

- Key: 32 bytes.
- Nonce: 12 bytes from the OS CSPRNG, unique per encryption.
- Tag: 16 bytes appended to the ciphertext, as produced by the AEAD API.
- AAD: constructed with the length-prefixed function below.
- On authentication failure, clients MUST return a generic failure and MUST NOT expose partial plaintext.

### 4.1 AAD encoding

`AAD(label, parts)` is:

```
u32be(len(label)) || label ||
for each part: u32be(len(part)) || part
```

Length prefixes make the encoding unambiguous even when identifiers contain separator characters. Every label is a UTF-8 byte string beginning with `bearwarden/v2/`.

### 4.2 Labels

| Label | Used for | Parts |
|---|---|---|
| `bearwarden/v2/account-key` | wrap AK under MK | none |
| `bearwarden/v2/identity-secret` | encrypt identity JSON under AK | none |
| `bearwarden/v2/item` | encrypt item payload under DEK | owner, item ID, item type, key version |
| `bearwarden/v2/item-dek` | wrap item DEK under AK | owner, item ID, item type, key version |

`key version` is a 4-byte big-endian integer. v2 starts at `1`.

---

## 5. Account envelope

```json
{
  "v": 2,
  "kdf": {
    "algorithm": "argon2id",
    "m_cost": 65536,
    "t_cost": 3,
    "p_cost": 4,
    "salt": "<base64 16 bytes>"
  },
  "wrapped_account_key": {
    "nonce": "<base64 12 bytes>",
    "ciphertext": "<base64>"
  },
  "identity": {
    "public": {
      "v": 2,
      "x25519": "<base64 32 bytes>",
      "ml_kem": "<base64 1184 bytes>",
      "ed25519": "<base64 32 bytes>",
      "ml_dsa": "<base64 1952 bytes>"
    },
    "ed25519_signature": "<base64 64 bytes>",
    "ml_dsa_signature": "<base64 3309 bytes>"
  },
  "wrapped_identity": {
    "nonce": "<base64 12 bytes>",
    "ciphertext": "<base64>"
  }
}
```

The server may store this as opaque key material (the equivalent of Vaultwarden’s `users.akey` plus key columns). It MUST reject unknown versions and malformed lengths if it chooses to validate.

### 5.1 Identity bundle signature

The canonical signed message is:

```
u32be(len(label)) || label || u8(version) ||
u32be(len(x25519)) || x25519 ||
u32be(len(ml_kem)) || ml_kem ||
u32be(len(ed25519)) || ed25519 ||
u32be(len(ml_dsa)) || ml_dsa
```

where `label = "bearwarden/v2/identity-bundle"` and `version = 2`.

Both signatures cover the same message. A bundle is valid only if **both** signatures verify. There is no “one of two” mode in v2.

---

## 6. Item envelope

```json
{
  "v": 2,
  "alg": "AES-256-GCM",
  "key_version": 1,
  "payload": {
    "nonce": "<base64 12 bytes>",
    "ciphertext": "<base64>"
  },
  "wrapped_dek": {
    "nonce": "<base64 12 bytes>",
    "ciphertext": "<base64>"
  }
}
```

Encryption:

1. Generate a random 32-byte DEK.
2. Encrypt the serialized item with the DEK, using `bearwarden/v2/item` AAD.
3. Wrap the DEK under AK, using `bearwarden/v2/item-dek` AAD.
4. Zeroize the DEK.

Decryption verifies the envelope version, algorithm, wrapped DEK, and payload before returning plaintext. The caller must supply the same owner/item/type context; a mismatch is an authentication failure.

This envelope fits in Vaultwarden’s existing `ciphers.data` string. No server schema change is required for item encryption.

---

## 7. Hybrid KEM for sharing

Sharing wraps a 32-byte key (an organization key, collection key, or one-off share key) to a recipient identity.

```json
{
  "v": 2,
  "ephemeral_x25519": "<base64 32 bytes>",
  "ml_kem_ciphertext": "<base64 1088 bytes>",
  "payload": {
    "nonce": "<base64 12 bytes>",
    "ciphertext": "<base64>"
  }
}
```

Sender:

1. Generate an ephemeral X25519 keypair.
2. `ss1 = X25519(ephemeral_secret, recipient_x25519_public)`.
3. `(ml_kem_ct, ss2) = ML-KEM-768.Encapsulate(recipient_ml_kem_public)`.
4. `binding = ephemeral_x25519_public || ml_kem_ct`.
5. `KEK = HKDF-SHA256(ikm = ss1 || ss2, salt = empty, info = "bearwarden/v2/hybrid-kem/x25519-ml-kem-768" || u32be(len(binding)) || binding, L = 32)`.
6. Encrypt the shared key under KEK with AES-256-GCM and caller-supplied AAD.
7. Zeroize secrets.

Recipient performs the mirror operation. Both the classical and PQ shared secrets contribute to the KEK; an attacker must break both to recover it.

### 7.1 Organization keys

An organization key is 32 random bytes with a random 128-bit hex `id`.

```json
{
  "id": "<32 hex chars>",
  "v": 1,
  "org_key_wrapped": { "v": 2, "wrap": { … } },
  "members": [
    {
      "identity_public": { "v": 2, "x25519": "…", "ml_kem": "…", "ed25519": "…", "ml_dsa": "…" },
      "wrapped_org_key": { "v": 2, "ephemeral_x25519": "…", "ml_kem_ciphertext": "…", "payload": { … } }
    }
  ]
}
```

- `org_key_wrapped` wraps the org key under the creator's account key so the
  creator can recover it locally.
- Each member wrap uses the hybrid KEM (§7) with AAD
  `bearwarden/v2/org-key-share`.
- A shared login generates a fresh 256-bit DEK, wraps it under the org key with
  AAD bound to `org_key_id` and the item's local id, and re-encrypts the login
  payload. Moving a share to another org key or item fails authentication.
- On member removal, the org key MUST be rotated and re-wrapped for remaining
  members. Stale wrapped keys are deleted. The current build removes the member
  wrap; org-key rotation is a pending follow-up.

A portable share bundle (`format: "bearwarden-share"`, `v: 1`) contains one
`OrgKeyEnvelope` and one or more `SharedItem` entries. It has no plaintext and
is safe to send over any channel; only identities listed in `members` can
unwrap the org key and decrypt the items. Importing validates format, version,
org-key binding, and duplicate ids before merging.

---

## 8. Modes and downgrade protection

Each account has a mode:

| Mode | Meaning |
|---|---|
| `classic` | v0 Bitwarden-compatible items. Official clients work. No hybrid item encryption. |
| `hybrid` | v2 items. Bearwarden clients required. Hybrid KEM/signatures in use. |

- New Bearwarden accounts default to `hybrid` once clients support it. Classic remains available for interoperability.
- A hybrid account stores `pqc_mode`, `min_client_version`, and the v2 account envelope. The server rejects writes from clients that do not advertise the required version.
- Clients pin the expected mode locally for the account. A mode mismatch produces a loud warning and requires explicit user action.
- Downgrade to classic is a deliberate, authenticated operation that re-encrypts all items. It MUST NOT happen silently.
- The server cannot cryptographically verify item contents; it can only enforce declared capabilities. The client is the final authority.

---

## 9. Migration v0 → v2

1. User opts in and authenticates.
2. Client downloads all v0 items and decrypts them with the classic account key.
3. Client generates hybrid identity keys and the v2 account envelope.
4. Client generates a per-item DEK and v2 envelope for each item, preserving item IDs and revision metadata.
5. Client uploads v2 items in batches and keeps v0 copies until the server confirms all writes.
6. Client publishes the signed identity bundle and sets `pqc_mode=hybrid`.
7. Other devices see the mode and prompt for an upgrade. Devices that cannot upgrade cannot read v2 items; they are offered export.

Rollback is explicit and signed, with a warning that v2 guarantees are lost for re-encrypted items.

---

## 10. Randomness

All random values come from the operating-system CSPRNG (`getrandom` on Unix-like systems, `WebCrypto.getRandomValues` in browsers, `SecRandomCopyBytes` on Apple platforms, `SecureRandom` on Android). Userspace PRNGs MUST NOT be used for keys or nonces.

---

## 11. Validation rules

Clients and servers MUST enforce:

- Version fields match a supported version.
- Base64 decodes with the expected length for each key, nonce, signature, and ciphertext.
- Argon2 parameters are within range and above minimums.
- AEAD ciphertext includes a tag (at least 16 bytes).
- Both identity signatures verify.
- The account key unwraps only under the correct KDF output.
- Item context matches the AAD.
- No silent fallback from hybrid to classical.

## 12. Test vectors

The repository contains unit tests for:

- Ed25519 RFC 8032 vector 1.
- Argon2id determinism and salt separation.
- AES-GCM round-trip and tamper rejection.
- AAD ambiguity resistance.
- Hybrid KEM round-trip, wrong-recipient rejection, and binding separation.
- Identity bundle dual-signature verification and tamper rejection.
- Account and item envelope round-trips, wrong-password rejection, context mismatch, and tamper rejection.

Before a public PQC claim, add NIST ACVP/CAVP vectors for ML-KEM-768 and ML-DSA-65, Wycheproof AES-GCM vectors, and cross-implementation checks between native Rust and the WASM build.

## 13. Open items for review

1. Whether to bind recipient public keys into the hybrid KEM `info` (currently binding is ephemeral public + ML-KEM ciphertext; recipient keys are implicit in the derived secrets).
2. Whether the account envelope should carry a monotonically increasing key epoch for rotation.
3. Whether identity bundles should include a creation timestamp and expiry.
4. Key-transparency log design for detecting server-side key substitution.
5. Attachment streaming format and per-chunk nonce derivation.
6. Recovery-kit format and whether it stores the identity secret or only an account recovery key.

---

*This spec describes the implementation in `crates/bearwarden-core`. Any divergence is a bug; protocol changes require an ADR and a version bump.*
