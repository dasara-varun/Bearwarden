# Emergency access

Emergency access lets a vault owner designate a trusted contact who can
recover access after a waiting period. Bearwarden implements the cryptographic
grant in the shared Rust core and CLI, with WASM bindings for future web/mobile
UI. Server-side waiting-period enforcement and takeover of a hosted account
require the deployment changes described below and are **not** wired into
hosted sync yet.

## What exists today

`bearwarden_core::EmergencyGrant` (`crates/bearwarden-core/src/emergency.rs`):

- Owner (unlocked) creates a grant addressed to a contact's hybrid identity
  (`IdentityPublic`: X25519 + ML-KEM-768).
- A random 32-byte grant key is wrapped to the contact's identity with
  `hybrid::wrap_key` (AAD binds grant id, contact canonical key bytes,
  `created_at`, `delay_hours`).
- The sealed payload contains:
  - the owner's `AccountEnvelope` (KDF params, wrapped account key, signed
    identity bundle, wrapped identity secret),
  - the raw 32-byte owner account key,
  - the owner identity secret (needed to decrypt shared items),
  - grant id and creation time.
- Payload is sealed with AES-256-GCM under the grant key, AAD domain-separated
  as `bearwarden/v2/emergency-access` with `wrap`/`payload` labels.
- `delay_hours` is capped at 365 days. `available_at()` computes
  `created_at + delay_hours * 3600`.
- `claim(contact_account, now)` requires the contact's unlocked identity to
  match the grant contact, rejects claims before `available_at()`, unwraps the
  grant key, opens the payload, and validates that the payload's identity
  secret derives the envelope's public identity.
- Wrong contact, tampered id/delay/AAD, tampered ciphertext, and expired or
  missing fields fail closed.

CLI:

```bash
# Owner: create grant for a contact's public identity (identity --public)
bearwarden emergency create --contact contact-identity.json \
  --delay-hours 48 --out grant.json

# Contact (in their own vault): claim after the waiting period
bearwarden emergency claim grant.json --out recovered-material.json
```

The claim output is written with mode `0600` and contains the owner's raw
account key and identity secret. It is equivalent to the owner's vault
credentials: store it offline, use it once, then delete it.

WASM bindings: `createEmergencyGrant(...)` and `claimEmergencyGrant(...)` in
`crates/bearwarden-wasm`; typed wrappers in `web/src/wasm.ts`.

## How a contact uses recovered material

With the account key and owner envelope, the contact can decrypt the owner's
encrypted vault items offline (item DEKs are wrapped under the account key and
item payload AAD binds owner id, item id, type, and key version). A future
client UI should:

1. Import the owner's encrypted vault document (from a backup or server
   export) plus `recovered-material.json`.
2. Rebuild an unlocked session from `owner_envelope` and `account_key` using a
   `UnlockedAccount::from_recovered` helper (to be added with the recovery UI).
3. Offer export or re-encryption under the contact's own vault.

Today this last step is a library-level capability: the core exposes
`AccountEnvelope` and `EmergencyPayload::account_key_bytes()`, but no
end-user "open recovered vault" screen ships yet.

## Offline delay is advisory

A file on the contact's machine cannot enforce a waiting period: a holder can
change their clock or edit the timestamp. The core still checks `now` against
`available_at()`, which is useful for honest clients and tests, but a
production emergency-access guarantee needs a trusted server:

- Store the grant on the control plane or cell database with owner id, contact
  identity, grant id, ciphertext, `created_at`, and `delay_hours`.
- Only the contact can fetch the grant; the server enforces `available_at`
  using its own clock and records request/approval audit events.
- Owner can cancel/replace a pending grant during the waiting period; every
  change is audited and notified to the owner by email.
- On claim, the server issues a short-lived recovery token; it never sees the
  grant key or plaintext.
- Rate-limit claim attempts and require re-authentication of the contact.

## Not implemented yet (tracked for a later phase)

- Server-side grant storage, waiting-period enforcement, cancel/approve flow.
- Web/mobile UI for creating and claiming grants (CLI + WASM only today).
- Automatic notification emails.
- Tests for the hosted flow above.

## Threat notes

- A grant is as sensitive as the owner's account key. Treat grant files as
  secrets; they contain no plaintext, but the contact identity and grant
  timing are metadata.
- Revoking a contact means cancelling the grant before creation of a new key;
  if a grant already leaked, rotate the account key (`rotate-key`) so old
  grants no longer decrypt newly wrapped DEKs. Existing item DEKs are re-wrapped
  under the new account key by `rotate_account_key`.
- Do not store the raw account key in the owner's vault or logs; it is only
  materialized during claim.
