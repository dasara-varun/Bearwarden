# Operations runbook

This runbook covers running Bearwarden Cloud and self-hosted deployments in
production: backups, restores, log rotation, rate limiting, TLS/proxy headers,
database migrations, API-key rotation, monitoring, and incident response.

## Backup strategy

Three different things need backing up:

| Data | Where | Tool | Retention |
|---|---|---|---|
| Vaultwarden SQLite DB + attachments/RSA keys | cell `/data` | `deploy/backup/backup.sh` (sqlite3 `.backup` + tar) or restic | 7 daily / 4 weekly / 12 monthly |
| Control-plane SQLite DB (tenants, entitlements, audit) | `DATABASE_PATH` | `deploy/backup/restic-backup.sh` or sqlite3 `.backup` | 14 daily / 8 weekly |
| Control-plane `.env` / Stripe and admin secrets | secret store | password manager / cloud secret manager | rotate annually or on staff change |

The self-host stack already mounts `deploy/backup/backup.sh` and
`restore.sh`; see [`../deploy/README.md`](../deploy/README.md). For off-site
copies use restic with an S3-compatible bucket and a separate retention host:

```bash
export RESTIC_REPOSITORY=s3:s3.eu-central-003.backblazeb2.com/bearwarden-backups
export RESTIC_PASSWORD_FILE=/etc/bearwarden/restic-password
./deploy/backup/restic-backup.sh /opt/bearwarden/data /var/lib/bearwarden-control-plane
```

Schedule daily from cron or a systemd timer; run `restic check --read-data-subset=5%`
weekly and a restore drill monthly. A backup is not real until a restore has
been verified. The test suite exercises the self-host sqlite/tar round trip
(`scripts/test-backup.sh`).

### Restore drill

1. Stop the service (`docker compose down` or `systemctl stop bearwarden-control-plane`).
2. Restore the latest cell snapshot into a clean data directory and the
   control-plane snapshot into `DATABASE_PATH` (remove stale `-wal`/`-shm`).
3. Start the stack on an isolated hostname first, verify `/healthz`,
   `/readyz`, sign-in on a test tenant, and checkout webhook signature checks.
4. Confirm ciphertext count matches expectations; decrypt one test item with
   the test account's master password.
5. Record date, snapshot id, operator, and result in the incident log.

## Log rotation

Both the self-host Compose stack and the control-plane systemd unit write JSON
lines to stdout/stderr. Prefer the container runtime's log driver
(`json-file` with `max-size=20m`, `max-file=5` or journald) and ship copies to
the central log store. For a bare-metal control-plane install, install
`deploy/logrotate/bearwarden` in `/etc/logrotate.d/bearwarden` when logging to
files. Never log vault plaintext, master passwords, bearer tokens, or full
request bodies; the control plane logs method, path, and status only.

## Reverse proxy, TLS, and rate limiting

- Terminate TLS at Caddy (automatic certificates, TLS 1.3, hybrid
  `X25519MLKEM768`) or your cloud load balancer. Enable HSTS, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, and a strict CSP for the web app (the bundled Caddyfile
  does this).
- Expose only 443/80 publicly. Bind the control plane to `127.0.0.1` or a
  private network; admin routes require `Authorization: Bearer <CONTROL_PLANE_ADMIN_TOKEN>`.
- Apply edge rate limits in Cloudflare/WAF or Caddy for `/identity/*`,
  `/api/*`, `/v1/signup`, `/v1/checkout`, and `/webhooks/stripe`. The control
  plane also has an in-memory per-key/per-IP limiter; it is per process and not
  a replacement for edge controls.
- fail2ban example for self-hosted Caddy access logs (JSON log format):

```ini
[bearwarden-auth]
enabled = true
filter = bearwarden-auth
logpath = /var/log/caddy/vault-access.log
maxretry = 10
findtime = 600
bantime = 3600
port = http,https
```

with filter `bearwarden-auth` matching `"status":401` and `"status":429` on
`/identity/connect/token` and `/identity/accounts/prelogin`. Verify the log
path before enabling. Fail2ban is defense-in-depth; account lockout and edge
bot protection remain the primary controls.

## Database migrations

- **Control plane**: schema is created idempotently on startup (`CREATE TABLE IF
  NOT EXISTS`). Before deploying a release that changes schema, stop writes,
  back up the SQLite file, run the new version, then verify `/readyz` and a
  `/v1/me` smoke test. Keep migrations additive; never rewrite tenant rows in
  place without a backup.
- **Vaultwarden cell**: use the pinned upstream and its built-in migrations;
  back up `/data/db.sqlite3` before upgrading the image tag in
  `server/upstream.lock`. Bearwarden's v2 cipher blobs are opaque strings in
  `ciphers.data`, so upstream migrations do not need to understand them.

## API keys and secrets

- Tenant API keys can be rotated with `POST /v1/api-keys/rotate`; the old key
  is revoked immediately. Key material is shown once and stored hashed.
- Rotate `CONTROL_PLANE_ADMIN_TOKEN`, Stripe restricted keys, and the webhook
  signing secret at least annually and immediately after staff departures or
  suspected exposure. Update `/etc/bearwarden/control-plane.env` (0600) and
  restart the service; confirm old tokens get `401`/`403`.
- The control plane never stores vault encryption keys.

## Monitoring

- Scrape `GET /metrics` (Prometheus text format): request count, signups,
  accepted webhooks, active tenants, reported storage bytes.
- Alert on: `/readyz` failing for 2 minutes, 5xx rate >1%, webhook signature
  failures, quota overage spikes, signup rate spikes, disk >80% on the DB
  volume, backup job failure, and certificate expiry <14 days.
- Health checks: `/healthz` for liveness, `/readyz` for readiness. The
  Dockerfile health check uses `/healthz`.
- Track p95 API latency on the cell (target ≤150 ms cloud) and sync error
  rates; never include vault item names or URLs in metrics labels.

## Incident response

1. **Triage** — confirm scope: control plane, edge, cell, or client. Preserve
   logs and snapshots before changing state.
2. **Contain** — suspend affected tenants (`POST /admin/tenants/:id/suspend`),
   rotate admin/Stripe/API keys, block abusive IPs at the edge.
3. **Eradicate** — patch, redeploy, verify with tests; if a signing key or
   account key may be exposed, revoke sessions and advise users to rotate their
   account key (`rotate-key`).
4. **Recover** — restore from the last known-good snapshot if data integrity is
   in doubt; verify health and a test vault sync.
5. **Notify** — follow the legal/regulatory timeline (GDPR 72 hours where
   required) using the contact in the privacy policy; publish a post-incident
   report without exposing customer data.
6. **Learn** — add a regression test and update this runbook.

## Tenant lifecycle

- **Create**: `/v1/signup` records tenant + slug + API key on Free. The cell
  router (deployment-specific) provisions the `slug` host and database.
- **Suspend** (non-payment/abuse): admin suspend returns `403` to the tenant
  API while preserving data; the cell may still serve existing sessions until
  its own token expires.
- **Delete**: tenant self-serve or admin erasure scrubs PII and returns
  `cellCleanupRequired: true`. A worker must remove the cell volume, DNS entry,
  and backups per retention policy.
