# Webhooks and API integration

There are two webhook surfaces to distinguish: **inbound Stripe webhooks**,
which the control plane implements today, and **outbound tenant webhooks** for
automation/audit integrations (Team/Enterprise), which are designed but not yet
implemented.

## Inbound Stripe webhooks (implemented)

`POST /webhooks/stripe` in `services/control-plane/`:

- Verifies `Stripe-Signature: t=<unix>,v1=<hmac-sha256>` over
  `timestamp + "." + rawBody` with `STRIPE_WEBHOOK_SECRET`, using a timing-safe
  compare and a 300-second timestamp tolerance.
- Deduplicates by Stripe event id in the `webhook_events` table.
- Handles `checkout.session.completed`,
  `customer.subscription.created/updated/deleted`, and
  `invoice.payment_failed` (audit only). Deletion/cancellation falls back to
  Free only after signature verification.
- Body is size-capped at 256 KiB; malformed or unsigned requests are rejected
  before any state change.

See `docs/control-plane.md` for the exact flow and configuration.

## Outbound tenant webhooks (design, not implemented)

Goal: let Team/Enterprise owners subscribe HTTPS endpoints to account events
without exposing vault plaintext or secrets.

### Events

| Event | When | Payload highlights |
|---|---|---|
| `tenant.plan_changed` | Verified checkout/subscription or admin plan change | tenant id, old/new plan, seats, add-ons, effective timestamp |
| `tenant.suspended` / `tenant.unsuspended` | Admin action | tenant id, reason code, actor kind |
| `tenant.deleted` | Erasure receipt | tenant id, deleted timestamp (no PII) |
| `usage.over_quota` | Usage report exceeds quota | reported bytes, quota bytes, overage bytes |
| `apikey.rotated` | Key rotation | key prefix/last4 id only, timestamp |
| `member.changed` | SSO/SCIM provisioning (future) | member id, role change type |

No event includes vault item names, usernames, URLs, passwords, keys, or
ciphertext. Customer-supplied URLs are treated as untrusted.

### Delivery contract

- Endpoint subscription per tenant: URL (HTTPS only; loopback/private/link-local
  destinations rejected unless an admin overrides for self-hosted/internal use),
  event filter, secret (random 32 bytes, returned once), created/disabled
  timestamps.
- Request: `POST <url>` with JSON body `{ "id": "evt_...", "type": "...",
  "created": 1760000000, "tenant": "<id>", "data": { ... } }` and headers
  `Bearwarden-Event-Id`, `Bearwarden-Event-Type`, `Bearwarden-Timestamp`,
  `Bearwarden-Signature: v1=<hex hmac-sha256 of timestamp + "." + body>`.
- Receiver must verify signature with timing-safe compare, enforce timestamp
  tolerance (5 minutes recommended), and deduplicate on event id.
- Retries: exponential backoff (e.g. 10 s, 1 m, 5 m, 30 m, 2 h, 6 h, 24 h) with
  a maximum of 8 attempts, then disabled with an audit event and email to the
  tenant owner. `2xx` within 10 seconds is success.
- Delivery is at-least-once; ordering is not guaranteed. Receivers must be
  idempotent on event id.
- Delivery workers must not follow redirects, must time out connections and
  reads (e.g. 5 s connect, 10 s total), and must re-resolve and check the
  destination IP at connect time to reduce DNS-rebinding SSRF.
- Signing secrets are stored encrypted or hashed where verification permits;
  rotation supports a short overlap window with two active signatures
  (`v1=old,v1=new`).

### Why not implemented yet

Outbound delivery needs a durable queue, retry worker, SSRF-safe HTTP client,
secret storage, and an audit/UI surface. None of these exist in
`services/control-plane/` yet; treat the table above as the contract to build
against, not a shipped feature.

## API documentation

- OpenAPI 3.1 description of the control-plane API:
  [`openapi/control-plane.yaml`](openapi/control-plane.yaml). Keep it in sync
  with `services/control-plane/src/app.mjs`; it is documentation, not used for
  code generation in CI.
- The Vaultwarden/Bearwarden sync API used by clients is described in
  [`sync.md`](sync.md). Clients send Bitwarden-compatible `/identity/*` auth
  requests and opaque v2 cipher blobs in `/api/ciphers`.

## GitHub Action

A composite action scaffold for injecting vault credentials into CI commands
using the CLI `run` command lives in
[`integrations/github-action/`](../integrations/github-action/). It is not
published to the GitHub Marketplace and requires a prebuilt `bearwarden` binary
on the runner (or a checkpoint that installs/compiles it). See its README for
the security cautions around passing a vault and master password to CI.
