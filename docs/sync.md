# Server sync and the Vaultwarden compatibility layer

Bearwarden's server is an unmodified Vaultwarden. This document describes how
the Rust client (`bearwarden-api`), the CLI (`bearwarden register|push|pull`),
and the stock server fit together, and what the compatibility tests prove.

## Why no server fork is required

Vaultwarden already stores each vault item in a `ciphers` row whose `data`
column is a JSON string. Recent upstream releases treat that column as an opaque
v2 blob whenever the parsed JSON has a top-level `format_version` key:

- `vaultwarden/src/db/models/cipher.rs` checks `data.get("format_version")`
  and, when present, skips the legacy plaintext-per-field validation and
  `name`/`notes` requirement.
- `POST /api/ciphers`, `PUT /api/ciphers/<id>`, `GET /api/sync`, and the delete
  route pass the string through unchanged.

Bearwarden writes exactly that shape:

```json
{
  "format_version": 2,
  "id": "<client item id, bound into the envelope AAD>",
  "kind": "login",
  "envelope": {
    "v": 2,
    "alg": "AES-256-GCM",
    "key_version": 1,
    "payload": { "nonce": "...", "ciphertext": "..." },
    "wrapped_dek": { "alg": "...", "nonce": "...", "ciphertext": "..." }
  }
}
```

The legacy `name`, `notes`, `login`, and `fields` columns stay empty or null.
Only the blob is stored, and the blob is a standard Bearwarden v2 item envelope
(see [`spec-v2.md`](spec-v2.md)). The AAD binds the owner profile id, the client
item id, the kind, and the key version.

## Authentication without weakening the vault

- The vault KDF is Bearwarden's own Argon2id with a random per-account salt.
- A stock Vaultwarden expects a Bitwarden PBKDF2 `masterPasswordHash` for login
  and registration. `bearwarden-api/src/auth.rs` implements that derivation
  (`PBKDF2-HMAC-SHA256` over the normalized email, then one more pass over the
  master key) purely for server authentication. The raw password and vault keys
  never leave the device.
- Registration publishes only the public hybrid identity bundle and the wrapped
  identity/account keys (base64 in `publicKey` / `encryptedPrivateKey`). The
  server's legacy `user.key` field carries the full v2 `AccountEnvelope` as a
  `bw2.` + URL-safe-base64 string: Argon2id parameters and salt, the wrapped
  account key, the hybrid identity bundle, and the wrapped identity. Vaultwarden
  stores and returns it as an opaque string; without the master password it is
  useless to the server. This is what lets a fresh device join an account.
- Registration uses `POST /identity/accounts/register/send-verification-email`
  followed by `POST /identity/accounts/register/finish`, with the server's
  default PBKDF2 work factor (600,000 iterations). If a server is configured to
  send real email, an operator must complete verification first.
- Login uses `POST /identity/connect/token` with `grant_type=password` and the
  client version header the server requires. Bearwarden accounts are always
  registered as PBKDF2, so `prelogin` returns KDF 0 for them; `login` rejects
  other KDFs instead of guessing.

## Binding to the server profile

Vaultwarden assigns the user profile UUID (`sync.profile.id`) at registration.
Bearwarden uses that id as the envelope AAD owner. `Store::rebind_owner` and
`bearwarden register` re-encrypt any existing local items under the new owner id
before the first upload; later syncs verify `store.owner_id == profile.id` and
refuse to mix vaults.

## Joining an existing account on a fresh device

A fresh browser or CLI home directory can bootstrap the account without an
encrypted backup file:

1. The client signs in with the email and master password using the Bitwarden
   PBKDF2 handshake and fetches `/api/sync`.
2. The server returns the opaque `bw2.` account envelope in `profile.key` (also
   returned as `Key` by `/identity/connect/token`). The client decodes and
   validates it with `decode_account_key`, then builds an empty store bound to
   `profile.id` via `Store::from_account`.
3. The master password unlocks the envelope locally with Argon2id. A wrong
   password fails closed before anything is written.
4. Every active v2 cipher is decrypted and inserted, and the mapping is saved in
   `sync.json`. The token is held in memory only.

In the browser this is **Welcome → Join a server**; in the CLI:

```bash
# On a new machine or fresh BEARWARDEN_HOME:
bearwarden join --server http://127.0.0.1:8080 --email you@example.com
bearwarden list
```

`join` refuses to overwrite an existing `vault.json`. A classic Bitwarden
account (whose server `key` is not a `bw2.` envelope) is rejected with a clear
message rather than guessed at.

## CLI workflow

```bash
# 1. Create a local vault (or use an existing one) and register it.
bearwarden init
bearwarden add "GitHub"
bearwarden register --server http://127.0.0.1:8080 --email you@example.com

# 2. Upload new and changed items (never deletes remote items).
bearwarden push

# 3. On another machine, join the existing account once, then pull updates.
bearwarden join --server http://127.0.0.1:8080 --email you@example.com
bearwarden pull

# 4. Inspect the remote profile and blob counts.
bearwarden server
```

`register` needs the vault to be local; if `vault.json` does not exist it
creates one with a fresh Argon2id account and registers that account. The CLI
keeps the access token in memory only. `sync.json` in the Bearwarden home
directory stores the server URL, email, and `local item id -> server cipher id`
map with `0600` permissions; it contains no keys or secrets.

## Library surface (`bearwarden-api`)

| Item | Purpose |
|---|---|
| `auth::{master_key, master_password_hash, pbkdf2_sha256}` | Bitwarden server-auth derivation; RFC 7914 PBKDF2 test vectors |
| `blob::{CipherBlob, is_v2_blob}` | Encode/decode, validate, and decrypt the `ciphers.data` blob |
| `blob::{encode_account_key, decode_account_key, ACCOUNT_KEY_PREFIX}` | Encode/decode the opaque `bw2.` account envelope stored in `users.key` for device join |
| `Client::{prelogin, register, login, logout, sync, create_blob, update_blob, delete_cipher}` | Blocking HTTP client (`ureq`, rustls) for the routes above |
| `push_all`, `decrypt_remote`, `decrypt_sync` | First-sync helpers and full-sync decryption with per-cipher error reporting |

`decrypt_sync` skips ciphers with a `deletedDate` and returns both decrypted
logins and `(cipher id, error)` failures so a caller can show unreadable items
instead of silently dropping them. Non-blob ciphers, unknown blob formats, and
tampered ciphertext are rejected.

## Verification

Unit tests cover PBKDF2 vectors, email normalization, blob round trips, AAD
binding, rejection of legacy ciphers, and tampered server data.

A live end-to-end test runs against an unmodified Vaultwarden when
`BEARWARDEN_TEST_URL` is set:

```bash
BEARWARDEN_TEST_URL=http://127.0.0.1:8080 \
  cargo test -p bearwarden-api --test live_vaultwarden -- --nocapture
```

or run `./scripts/compat-vaultwarden.sh http://127.0.0.1:8080`. The test
registers a fresh throwaway account, verifies `prelogin`, logs in, checks the
sync response contains no plaintext fields, joins a fresh device from the
server-returned account envelope and proves it can decrypt uploaded items,
updates an item in place, proves the ciphertext fails under a different owner
id, adds a second item, trashes the first, and checks unauthenticated sync
fails. The server must allow signups and return the verification token from
the registration endpoint (Vaultwarden's default when SMTP is unset).

Result on Vaultwarden `37b3da1b2c76fc2ff3dbe6b56cc776b51e408f77`: passing.

## Known limits

- One-way push/pull, not a full conflict-resolving sync engine. There is no
  delete propagation: trashing on the server leaves a local copy, and deleting
  locally does not delete remotely.
- Only login items and only Bearwarden v2 blobs. Classic Bitwarden ciphers
  created by other clients are reported as unreadable rather than migrated.
- Changing the account password/master password or rotating account keys is not
  implemented. Changing a password with a classic Bitwarden client would not
  rewrap the `bw2.` envelope, so do not mix clients on a Bearwarden account; a
  server-side password reset can also invalidate the join envelope.
- Organizations, collections, sharing, and attachments need server patches or
  the v2 account-key flow and are not part of this milestone.
