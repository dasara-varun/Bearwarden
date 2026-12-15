# Deployment

Bearwarden is designed to run as a small, boring stack: one edge proxy, the
server, and a data volume. This directory contains the single-node installer,
the Docker Compose stack, a Helm chart, backup/restore scripts, and the Caddy
hybrid-TLS configuration.

```text
Internet ──TLS 1.3 (X25519MLKEM768)──▶ Caddy :443 ──┬──▶ /srv/web (React + WASM browser vault)
                                                    └──▶ Bearwarden server :8080
                                                           (pinned Vaultwarden, non-root,
                                                            read-only rootfs)
                                                              └──▶ /data/db.sqlite3
```

Clients send only opaque v2 envelopes; the server stores each item as a blob in
`ciphers.data` and never derives keys. See [`../docs/sync.md`](../docs/sync.md)
and [`../server/README.md`](../server/README.md).

## Single-node self-host

Requirements: a Linux host with Docker Engine and the Compose v2 plugin, DNS for
your domain pointing at the host, and inbound TCP 80/443 plus UDP 443 open.

### One command

From a checkout:

```bash
./deploy/install.sh --domain vault.example.com --email you@example.com
```

Or standalone:

```bash
curl -fsSL https://raw.githubusercontent.com/bearwarden/bearwarden/main/deploy/install.sh | sh
```

The installer writes to `/opt/bearwarden` by default (`--dir` to change):
`docker-compose.yml`, `Caddyfile`, server and web `Dockerfile`s, a staged copy
of the web build context in `source/`, hardened `backup/` scripts, and a `0600`
`.env` containing a generated admin token, the host uid/gid that owns `data/`,
and `BEARWARDEN_WEB_CONTEXT=./source`. It then builds the server image from the
pinned upstream commit and the edge image that compiles the browser client with
WASM, and starts the stack. The first build compiles Vaultwarden and the web
client and takes several minutes.

After DNS propagates, open `https://<domain>` to create a local vault in the
browser. Settings → Server sync creates the server account on the same origin
and uploads the vault as opaque v2 blobs; tokens are never stored. CLI users can
instead run:

```bash
bearwarden register --server https://vault.example.com --email you@example.com
bearwarden push
```

When your accounts exist, close signups in `/opt/bearwarden/.env`
(`SIGNUPS_ALLOWED=false`) and apply with `cd /opt/bearwarden && docker compose up -d`.
The admin panel is at `https://<domain>/admin`; its token is `ADMIN_TOKEN` in
`.env`.

To update the web client later, replace `/opt/bearwarden/source` with a fresh
source copy (or re-run the installer against a new directory and copy the
`source/` tree) and run `docker compose build caddy && docker compose up -d`.

### Manual Compose

```bash
cd deploy/compose
cp .env.example .env
# edit .env: domain, ACME email, admin token (openssl rand -base64 48), uid/gid
# leave BEARWARDEN_WEB_CONTEXT unset so the default ../.. uses the repo root
mkdir -p data && chmod 700 data && chown "$(id -u):$(id -g)" data
docker compose up -d --build
```

What the stack does by default:

- Only Caddy publishes ports (80/443 TCP and 443 UDP). The server is reachable
  only on the internal Compose network.
- Caddy serves the built browser client from `/srv/web` with a strict CSP and
  reverse-proxies `/api/*`, `/identity/*`, `/admin*`, `/alive`, `/events*`,
  `/notifications*`, icons/images, sends, attachments, and WebFinger to the
  server, so the SPA and API share one origin and browser sync needs no CORS
  changes. The web image builds WASM from the same Rust core and Vite bundle;
  `BEARWARDEN_WEB_CONTEXT` (default `../..` for direct Compose from
  `deploy/compose`) selects its build context.
- The server image is built from the pinned upstream commit
  (`server/upstream.lock`) with no web-vault assets (`WEB_VAULT_ENABLED=false`),
  runs as non-root uid/gid 1000 (or `BEARWARDEN_UID/GID`), drops all Linux
  capabilities, has a read-only root filesystem, a 64 MiB `noexec` `/tmp`, and a
  PID limit. Data lives in `./data` (mode 0700).
- Caddy terminates TLS 1.3 and negotiates `X25519MLKEM768` on Go 1.24+ builds,
  adds HSTS and defensive headers, and discards access logs.
- `SENDS_ALLOWED=false` and `SHOW_PASSWORD_HINT=false`; signups stay on until you
  turn them off.

### Cloudflare and DNS

- DNS-only (grey cloud) records give clients an end-to-end hybrid TLS handshake
  with your Caddy edge.
- With the orange cloud enabled, Cloudflare terminates TLS: the browser-to-CDN
  leg is what clients negotiate, and the origin leg may be classical. Do not
  claim end-to-end hybrid TLS in that setup unless Cloudflare's edge negotiates
  `X25519MLKEM768` and you state that it does. Use the TLS mode "Full (strict)";
  never "Flexible".
- `deploy/verify-tls.sh vault.example.com` checks the negotiated group on the
  public endpoint and exits non-zero unless it is hybrid.

## Kubernetes (Helm)

The chart in `deploy/helm/bearwarden` deploys the same hardened server image
with a PVC, Secret, optional Ingress, NetworkPolicy, PDB, and an optional SQLite
snapshot CronJob.

```bash
helm template bearwarden deploy/helm/bearwarden --namespace bearwarden > rendered.yaml
helm upgrade --install bearwarden deploy/helm/bearwarden \
  --namespace bearwarden --create-namespace \
  --set config.domain=https://vault.example.com \
  --set ingress.enabled=true \
  --set ingress.className=nginx \
  --set 'ingress.hosts[0].host=vault.example.com' \
  --set 'ingress.tls[0].secretName=bearwarden-tls' \
  --set 'ingress.tls[0].hosts[0]=vault.example.com'
```

Key values (see `values.yaml` for all of them):

| Value | Default | Notes |
|---|---|---|
| `config.domain` | `https://vault.example.com` | Required; public base URL |
| `config.signupsAllowed` | `true` | Set `false` after creating accounts |
| `config.databaseUrl` | `""` | External PostgreSQL/MySQL URL; empty uses SQLite on the PVC |
| `adminToken` | `""` | If empty, a 64-char token is generated and preserved on upgrade via `lookup` |
| `existingSecret` | `""` | Pre-created Secret with `ADMIN_TOKEN` (and `DATABASE_URL` when used) |
| `persistence.size` | `10Gi` | Data PVC; `ReadWriteOnce` by default |
| `networkPolicy.enabled` | `true` | Allows same-namespace pods plus `networkPolicy.ingressNamespace` |
| `networkPolicy.ingressNamespace` | `ingress-nginx` | Match your ingress controller namespace |
| `ingress.enabled` | `false` | Ingress is left off so TLS can be terminated by your controller or a hybrid-TLS proxy |
| `backup.enabled` | `false` | SQLite snapshot CronJob into a separate PVC |

Production notes:

- The Deployment uses `strategy: Recreate` because the SQLite PVC is
  ReadWriteOnce. For multi-replica high availability use an external database
  and configure `config.databaseUrl` via `existingSecret`.
- Ingress controllers typically terminate TLS at the controller. Check the
  controller's support for `X25519MLKEM768` or put a Caddy hybrid-TLS proxy in
  front; the chart deliberately does not assume a specific controller.
- The optional SQLite backup CronJob mounts the data PVC and therefore needs a
  ReadWriteMany data volume or a single-node storage class. With an external
  database, use your normal `pg_dump`/snapshot pipeline instead.
- Rendered manifests are intended to pass Kubernetes 1.27+ admission with
  restricted Pod Security: non-root, no privilege escalation, all capabilities
  dropped, read-only root filesystem, RuntimeDefault seccomp, no service account
  token mounted.

### Publishing the image

Compose builds `deploy/compose/Dockerfile` from the pinned upstream commit. For
Kubernetes, build and push the same Dockerfile with your registry:

```bash
docker build -t registry.example.com/bearwarden/server:0.1.0 deploy/compose
docker push registry.example.com/bearwarden/server:0.1.0
helm upgrade --install bearwarden deploy/helm/bearwarden --set image.repository=registry.example.com/bearwarden/server --set image.tag=0.1.0 ...
```

## Backups and restore

`deploy/backup/backup.sh` takes a consistent online SQLite backup (using
`sqlite3 .backup` or Python's SQLite backup API), copies `rsa_key.pem`,
`config.json`, `attachments/`, and `sends/`, writes a per-file SHA-256 manifest
and archive checksum, optionally encrypts the archive with
`BACKUP_PASSPHRASE` (AES-256-CBC, PBKDF2 600,000 iterations), prunes local
archives older than `RETENTION_DAYS`, and optionally uploads with `restic` when
`RESTIC_REPOSITORY` is set. Setting `PG_URL` switches to `pg_dump --format=custom`.

```bash
# Local archive with 14-day retention
DATA_DIR=/opt/bearwarden/data BACKUP_DIR=/var/backups/bearwarden \
  /opt/bearwarden/backup/backup.sh

# Encrypted + offsite restic copy
DATA_DIR=/opt/bearwarden/data BACKUP_DIR=/var/backups/bearwarden \
BACKUP_PASSPHRASE='long backup passphrase' \
RESTIC_REPOSITORY=s3:https://s3.example.com/bucket \
RESTIC_PASSWORD_FILE=/root/.restic-pass \
  /opt/bearwarden/backup/backup.sh
```

Schedule it with cron or a systemd timer, for example:

```cron
15 3 * * * DATA_DIR=/opt/bearwarden/data BACKUP_DIR=/var/backups/bearwarden RESTIC_REPOSITORY=s3:https://s3.example.com/bucket RESTIC_PASSWORD_FILE=/root/.restic-pass /opt/bearwarden/backup/backup.sh >>/var/log/bearwarden-backup.log 2>&1
```

Restore into a stopped service (the script verifies archive checksum, manifest,
safe paths, and SQLite `PRAGMA integrity_check` before replacing the data
directory):

```bash
cd /opt/bearwarden && docker compose stop server
/opt/bearwarden/backup/restore.sh /var/backups/bearwarden/bearwarden-backup-YYYYMMDDTHHMMSSZ.tar.gz \
  --data-dir /opt/bearwarden/data --force
chown -R "$(grep ^BEARWARDEN_UID .env | cut -d= -f2):$(grep ^BEARWARDEN_GID .env | cut -d= -f2)" data
cd /opt/bearwarden && docker compose start server
```

`scripts/test-backup.sh` exercises plain, encrypted, tampered-archive, and
overwrite-refusal paths on a synthetic data directory. Run a restore drill on a
schedule; a backup that has never been restored is only a hope.

## Hybrid TLS at the edge

Transport is the one place where post-quantum protection is available today
without changing clients: TLS 1.3 with the `X25519MLKEM768` key-exchange group.

Use **Caddy 2.10 or newer** (built with Go 1.24 or newer). Caddy negotiates the
hybrid group by default on those versions. The Compose configuration is in
[`compose/Caddyfile`](compose/Caddyfile); the standalone verification examples
live in [`Caddyfile`](Caddyfile) and [`Caddyfile.local`](Caddyfile.local).

### Verify it

Always send SNI, and always use TLS 1.3:

```bash
openssl s_client \
  -connect vault.example.com:443 \
  -servername vault.example.com \
  -tls1_3 \
  -groups X25519MLKEM768 \
  -brief
```

A working edge prints:

```
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_128_GCM_SHA256
Negotiated TLS1.3 group: X25519MLKEM768
```

`./verify-tls.sh vault.example.com` runs the same check and exits non-zero when
the negotiated group is not hybrid.

### What hybrid TLS does not fix

- It protects new connections, not data already recorded before deployment.
- It does not make the vault format post-quantum; that is handled by the item
  envelopes and hybrid sharing keys in `bearwarden-core`.
- It does not replace certificate validation or HSTS.

## Static validation

`./scripts/validate-deploy.sh` runs bash syntax checks, ShellCheck, the backup
round-trip test, installer dry-run/staging checks, `docker compose config` when
Docker is available, Hadolint, `helm lint`, `helm template`, and kubeconform
schema validation when those tools are installed. CI runs the full set.

## Files

| Path | Purpose |
|---|---|
| `install.sh` | One-command single-node installer |
| `compose/` | Hardened Compose stack, server and web/edge Dockerfiles, Caddyfile, `.env.example` |
| `helm/bearwarden/` | Kubernetes chart (Deployment, Service, PVC, Secret, Ingress, NetworkPolicy, PDB, optional backup CronJob) |
| `backup/backup.sh`, `backup/restore.sh` | Online consistent backup, optional encryption/restic, verified restore |
| `Caddyfile`, `Caddyfile.local`, `verify-tls.sh` | Standalone Caddy hybrid-TLS examples and negotiation check |

## Next steps

- Publish signed server and web images plus a Helm chart repository from CI; add a web-serving option to the Helm chart (it currently deploys the API server only).
- Add hosted control-plane/auth service, per-tenant cell provisioning, and S3
  attachment storage once the organization and sharing model lands.
- Add automated offsite restore drills and PostgreSQL integration tests.
