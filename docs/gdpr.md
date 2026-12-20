# Privacy, export, and erasure (GDPR / CCPA)

This document describes the data Bearwarden processes and the controls in the
repository. It is an engineering description, not legal advice; the public
legal drafts live in [`legal/`](legal/).

## Data map

| Category | Hosted control plane | Vaultwarden cell | Client |
|---|---|---|---|
| Account identifier | tenant id, email, slug, plan, Stripe customer/subscription ids | account email + auth hash (PBKDF2, server-side verifier) | email in local sync state |
| Vault content | **never** | opaque v2 ciphertext blobs (`ciphers.data`) | plaintext only in memory while unlocked; encrypted `vault.json` at rest |
| Encryption keys | **never** | `bw2.` account envelope (wrapped, client-held password required) | master password never stored |
| Billing | Stripe ids + subscription state via webhooks | — | — |
| Audit | tenant events (plan, key rotation, checkout, deletion), details scrubbed on erasure | server admin audit | no server for local vault |
| Support/diagnostics | request method/path/status logs | server logs | none (no analytics) |

## Access and portability

- **Vault export**: web Settings → Export (JSON/CSV) and the encrypted
  `vault.json` backup; CLI `export`; extension backup export. Vault data is
  client-held, so portability does not depend on the operator.
- **Control-plane export**: `GET /v1/export` with the tenant API key returns
  tenant metadata, usage, entitlements, and audit events. It notes that vault
  ciphertext is exported separately from the cell or client.
- **Self-service**: Customers can rotate API keys (`POST /v1/api-keys/rotate`)
  and delete their tenant (`DELETE /v1/tenant` with slug confirmation).

## Erasure

`DELETE /v1/tenant` (or admin `DELETE /admin/tenants/:id`) runs in a
transaction:

1. Deletes all API keys and usage rows for the tenant.
2. Replaces email with `deleted+<tenant_id>@invalid`, clears Stripe ids,
   custom storage, seats, and add-ons, sets status to `deleted`.
3. Clears audit `detail` payloads and appends a minimal `tenant.deleted`
   receipt.
4. Returns a deletion receipt with `cellCleanupRequired: true`.

The deployment must then run its cell-cleanup worker: drop the tenant's
Vaultwarden database/object-store prefix, remove DNS/routes, and expire backups
per the published retention schedule (suggested: 35 days for rotating backups,
then cryptographic erasure by deleting cell keys). The encrypted vault is
unreadable without the user's master password even before cleanup, but erasure
obligations still require deleting the stored bytes.

## Legal drafts

- [`legal/privacy.md`](legal/privacy.md) — privacy policy draft (data
  categories, purposes, processors, retention, rights, contact placeholders).
- [`legal/terms.md`](legal/terms.md) — terms of service draft.
- [`legal/dpa.md`](legal/dpa.md) — data processing agreement draft (controller
  / processor roles, subprocessors, security measures, breach notification,
  deletion).

All three are marked **DRAFT — not legal advice** and contain placeholders
that must be reviewed by counsel and filled with the real legal entity,
jurisdiction, and contact address before launch.

## CCPA/CPRA notes

- Bearwarden does not sell personal information and does not share it for
  cross-context behavioral advertising. The web and extension clients ship no
  analytics or third-party trackers.
- Requests to know/delete are served by `GET /v1/export` and
  `DELETE /v1/tenant`; an operator can also handle them via admin endpoints.
- Do Not Sell/Share: not applicable by design; keep it that way when adding
  marketing tags (host marketing pages separately if cookies are introduced).

## Retention summary (recommended)

| Data | Retention |
|---|---|
| Active tenant metadata | While the account is active |
| Deleted tenant tombstone (`deleted+…@invalid`, id, timestamps) | 90 days, then hard-delete |
| Cell vault data | Deleted by cell cleanup within 30 days of erasure |
| Backups containing vault ciphertext | 35 days rolling |
| Control-plane audit | 1 year (Team/Enterprise), 90 days (others), or as contracted |
| Application logs (no vault content) | 30 days |
| Stripe records | Per Stripe account settings and tax law |
