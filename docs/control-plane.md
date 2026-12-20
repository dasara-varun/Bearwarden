# Hosted control plane

`services/control-plane/` is the AGPL-3.0 hosted-service control plane for
Bearwarden Cloud. It manages tenant metadata, plans and entitlements, storage
quota accounting, API keys, audit events, Stripe Checkout sessions, and signed
Stripe webhooks. It **never receives vault plaintext, master passwords, account
keys, or item keys**; vault contents stay in the tenant's Vaultwarden cell as
opaque v2 blobs.

> Status: local/self-contained implementation covered by automated tests
> (`services/control-plane/test`). It has zero npm dependencies and uses Node's
> built-in `node:sqlite`, `node:http`, and `node:crypto`. Real cloud cell
> provisioning, DNS/TLS automation, transactional email, and Stripe live-mode
> verification are deployment tasks not included in this repository.

## Run locally

Requires Node 22.5+ (Node 24 LTS recommended).

```bash
cd services/control-plane
DATABASE_PATH=./data/control-plane.sqlite \
STORAGE_DIR=./data/storage \
CONTROL_PLANE_ADMIN_TOKEN="$(openssl rand -hex 32)" \
ALLOW_MOCK_BILLING=true \
npm start
```

Then:

```bash
curl http://127.0.0.1:8787/healthz
curl http://127.0.0.1:8787/v1/plans
curl -X POST http://127.0.0.1:8787/v1/signup \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","slug":"my-vault"}'
```

The signup response includes a one-time API key (`bw_live_…`). Only a SHA-256
hash is stored. Use it as `Authorization: Bearer <key>` or `X-API-Key`.

```bash
npm test              # 11 tests against a real HTTP server on an ephemeral port
```

Or with Docker Compose (copy `.env.example` in `deploy/` first):

```bash
CONTROL_PLANE_ADMIN_TOKEN="$(openssl rand -hex 32)" \
  docker compose -f deploy/docker-compose.control-plane.yml up -d --build
```

A hardened systemd unit and environment template are in
[`deploy/systemd/`](../deploy/systemd/) and
[`deploy/control-plane.env.example`](../deploy/control-plane.env.example).

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `HOST` / `PORT` | `127.0.0.1` / `8787` | Listen address. Put a TLS proxy in front. |
| `DATABASE_PATH` | `./data/control-plane.sqlite` | SQLite database (WAL mode). |
| `CONTROL_PLANE_ADMIN_TOKEN` | unset | Bearer token for `/admin/*`. If unset, admin endpoints are disabled. |
| `ALLOW_MOCK_BILLING` | `true` without Stripe key | Enables `/v1/checkout` mock mode and `/v1/dev/complete-checkout`. Disable in production. |
| `STRIPE_SECRET_KEY` | unset | Stripe API key for Checkout sessions. |
| `STRIPE_WEBHOOK_SECRET` | unset | Signing secret for `/webhooks/stripe` (`whsec_…`). Required for webhooks. |
| `STRIPE_PRICE_PRO_MONTHLY` / `_YEARLY` | unset | Stripe price ids for Pro. |
| `STRIPE_PRICE_FAMILY_MONTHLY` / `_YEARLY` | unset | Stripe price ids for Family. |
| `STRIPE_PRICE_TEAM_MONTHLY` / `_YEARLY` | unset | Stripe price ids for Team (per seat). |
| `STRIPE_API_BASE` | `https://api.stripe.com` | Override for tests/proxies. |
| `STORAGE_BACKEND` | `local` | `local` or `s3`. |
| `STORAGE_DIR` | `./data/storage` | Root directory for the local backend. |
| `STORAGE_BUCKET`, `STORAGE_REGION`, `STORAGE_ACCESS_KEY_ID`, `STORAGE_SECRET_ACCESS_KEY`, `STORAGE_ENDPOINT`, `STORAGE_FORCE_PATH_STYLE` | — | S3-compatible object storage configuration (all credentials required for `s3`). Credentials are never returned by the API. |
| `TENANT_BASE_DOMAIN` | `bearwarden.app` | Tenant endpoint host suffix (`<slug>.<domain>`). |
| `APP_BASE_URL` | `https://bearwarden.app` | Checkout success/cancel URLs. |
| `RATE_LIMIT_PER_MINUTE` | `120` | Per-API-key rate limit. |
| `SIGNUPS_PER_MINUTE` | `10` | Per-IP signup rate limit. |

## Plans

Derived from `MASTER_PLAN.md §4.7`; security features are never paywalled and
self-hosting is free with all features. Prices are in cents.

| Plan | Price | Storage | Seats | History | Sharing | Audit log | SSO | Add-ons |
|---|---|---|---|---|---|---|---|---|
| Free | $0 | 1 GB | 1 | 30 days | 1 person | — | — | — |
| Pro | $4.99/mo or $39/yr | 10 GB | 1 | 90 days | 5 people | — | — | Yes |
| Family | $7.99/mo or $79/yr | 30 GB shared | 6 | 90 days | 6 users | — | — | Yes |
| Team | $8/user/mo or $80/user/yr | 25 GB per seat | per seat | 1 year | Unlimited in team | Yes | OIDC | Yes |
| Enterprise | Custom | Custom | Custom | Custom | Unlimited | Yes + export | SAML/SCIM | Yes (up to 1 TB+) |

Storage add-ons are sold in 100 GB blocks for $3/month on Pro, Family, Team,
and Enterprise. The control plane rejects add-ons on Free and reports the
effective quota as `included + add-on bytes`.

Requesting a higher plan through `/v1/checkout` does **not** change
entitlements until a verified Stripe webhook (or an admin/mock action) applies
it. A cancelled/customer-deleted subscription falls back to Free.

## API

All responses are JSON with `Cache-Control: no-store`. Errors are
`{ "error": { "code": "...", "message": "..." } }`.

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/healthz`, `/readyz` | none | Liveness and readiness. |
| `GET` | `/metrics` | none | Prometheus text metrics (tenant count, storage, requests). |
| `GET` | `/v1/plans` | none | Public plan catalog and add-on pricing. |
| `POST` | `/webhooks/stripe` | Stripe signature | Signed, idempotent Stripe events. |
| `POST` | `/v1/signup` | none | Create a tenant on Free, return the one-time API key. Rate-limited per IP. |
| `GET` | `/v1/me` | API key | Tenant view: tenant, entitlements, usage, storage description, endpoints. |
| `GET` | `/v1/entitlements` | API key | Effective entitlements and usage. |
| `POST` | `/v1/usage` | API key | Report storage bytes; returns quota verdict, overage and records an audit event when over quota. |
| `POST` | `/v1/checkout` | API key | Create a Stripe Checkout session (or mock session when Stripe is unconfigured and mock billing is enabled). |
| `POST` | `/v1/dev/complete-checkout` | API key | Mock-only plan change; rejected when `ALLOW_MOCK_BILLING=false`. |
| `POST` | `/v1/api-keys/rotate` | API key | Revoke the current key and return a new one. |
| `GET` | `/v1/export` | API key | GDPR/CCPA data export: tenant metadata, usage, audit, entitlements. Vault ciphertext is exported from the cell. |
| `GET` | `/v1/audit` | API key | Audit events; Team and Enterprise only. |
| `DELETE` | `/v1/tenant` | API key | Self-serve erasure; body must contain `{"confirm":"<slug>"}`. Revokes keys and erases PII. Returns a deletion receipt. |
| `GET` | `/admin/tenants` | admin token | List tenants. |
| `GET` | `/admin/tenants/:id` | admin token | Tenant detail with recent audit. |
| `POST` | `/admin/tenants/:id/plan` | admin token | Set plan, seats, add-on, or custom storage bytes. |
| `POST` | `/admin/tenants/:id/suspend` | admin token | `{"suspend":true}` / `{"suspend":false}`. Suspended tenants get `403` on authenticated API calls but keep data. |
| `DELETE` | `/admin/tenants/:id` | admin token | Erasure. |

### Stripe flow

1. Client calls `POST /v1/checkout` with `{"plan":"pro","interval":"monthly"}`
   (Team accepts `seats`). The control plane calls
   `POST https://api.stripe.com/v1/checkout/sessions` with subscription mode,
   the configured price id, tenant metadata, and customer email or id.
2. Stripe sends `checkout.session.completed` and
   `customer.subscription.*` to `/webhooks/stripe`.
3. The control plane verifies `Stripe-Signature` (`t=…,v1=…` HMAC-SHA256 over
   `timestamp.body`, 300 s tolerance, timing-safe compare), deduplicates by
   event id, and updates the tenant. `customer.subscription.deleted` drops to
   Free; `invoice.payment_failed` is audited.
4. Configure the Stripe webhook endpoint to send at least
   `checkout.session.completed`, `customer.subscription.created`,
   `customer.subscription.updated`, `customer.subscription.deleted`, and
   `invoice.payment_failed`.

### GDPR/CCPA erasure

`DELETE /v1/tenant` with slug confirmation, or admin `DELETE /admin/tenants/:id`,
replaces the email with `deleted+<id>@invalid`, removes API keys, usage, and
Stripe ids, clears audit details, and returns a receipt with
`cellCleanupRequired: true`. Deleting the Vaultwarden cell's database/volume and
backups is the deployment's cell-deprovisioning worker's job; the encrypted
vault is unreadable without the user's master password even if a backup copy
lingers. See [`gdpr.md`](gdpr.md).

## Tenant provisioning boundary

This repository stops at the control-plane API. A production Cloud deployment
still needs:

- **Cell router / provisioning worker** — maps `tenant.slug` to a Vaultwarden
  cell, creates the cell database, configures virtual-host routing, and calls
  `POST /v1/usage` from cell backups/metrics.
- **DNS/TLS automation** — wildcard certificate for `*.<TENANT_BASE_DOMAIN>`
  and per-tenant DNS records if dedicated cells are used.
- **Transactional email** — verification and password reset for hosted signup.
- **External rate limiting** — the in-memory limiter is per process; put a
  shared limiter or Cloudflare/WAF rules in front when running more than one
  instance.
- **Backups** — SQLite backups plus cell object-store lifecycle; see
  [`operations.md`](operations.md).

## Security notes

- The admin token is compared with a timing-safe equality check; when unset all
  admin routes return `403`.
- API keys are 192-bit random values (`bw_live_` + 48 hex chars), returned once
  and stored only as SHA-256 hashes. Rotation revokes the previous key in the
  same transaction.
- Stripe webhooks are verified over the raw request body, bounded to 256 KiB,
  timestamp-checked, and idempotent via the `webhook_events` table.
- Request bodies are capped at 256 KiB; SQL uses prepared statements; every
  response carries `X-Content-Type-Options: nosniff` and
  `Referrer-Policy: no-referrer`.
- Run behind TLS only. The service does not terminate TLS itself; put Caddy or
  another reverse proxy in front and avoid exposing port 8787 publicly.
