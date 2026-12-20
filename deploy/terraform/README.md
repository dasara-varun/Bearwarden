# Terraform starter (Hetzner Cloud)

> **Status: scaffold, not validated.** Terraform is not installed in this
> repository's local environment and provider plugins require network access,
> so this module has not been `terraform init`/`validate`/`plan` tested. Review
> it and run `terraform validate` with network access before applying.

This starter provisions one Ubuntu 24.04 VPS on Hetzner Cloud with a firewall
allowing only SSH, HTTP/HTTPS, and QUIC, then runs
`deploy/install.sh --domain <domain> --email <email>` via cloud-init to bring
up the self-hosted Bearwarden stack (Caddy + pinned Vaultwarden + web client).

## Usage

```bash
cd deploy/terraform
terraform init
terraform plan \
  -var hcloud_token="$HCLOUD_TOKEN" \
  -var domain=vault.example.com \
  -var acme_email=you@example.com \
  -var 'ssh_public_keys=["ssh-ed25519 AAAA... you@example"]' \
  -var bearwarden_repo_url="https://github.com/<you>/bearwarden.git"
terraform apply ...
```

1. Create DNS `A`/`AAAA` records using the `server_ipv4`/`server_ipv6` outputs
   (ideally before apply so Caddy can obtain certificates on first start).
2. Wait for cloud-init: `ssh root@<ip> tail -f /var/log/bearwarden-bootstrap.log`.
3. Verify the stack and hybrid TLS: `./deploy/verify-tls.sh vault.example.com`.
4. Optional: set `install_control_plane = true` and pass a complete
   `control_plane_env` secret value. The control plane binds to `127.0.0.1:8787`
   in the repo Compose file, so you must add your own TLS reverse proxy/DNS
   entry for it; do not expose the raw port. This mode has not been tested.

## Notes and limits

- Replace the placeholder `bearwarden_repo_url` default with your fork; the
  `bearwarden/bearwarden` URL is illustrative until the public repository is
  published.
- The starter uses one server and local disk. Production hosted deployment
  needs separate control-plane and cell infrastructure, object storage,
  backups (restic), monitoring, and DNS/TLS automation as described in
  `docs/control-plane.md` and `docs/operations.md`.
- Backups are not configured by cloud-init; add `deploy/backup/restic-backup.sh`
  to cron/systemd timers with an off-site repository and a separate credential.
- Terraform state can contain the Hetzner token or cloud-init user-data
  (including `control_plane_env`); use a remote encrypted state backend and do
  not commit state files.
- A full Bearwarden Terraform provider (managing tenants/plans/API keys against
  the control-plane API) does **not** exist yet. The control-plane API and
  `docs/openapi/control-plane.yaml` are the contract for such a provider.
