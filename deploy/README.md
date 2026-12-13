# Deployment

Bearwarden is designed to run as a small, boring stack: one edge proxy, the
application, a database, and object storage. This directory will grow into the
one-command self-host installer, Compose file, Helm chart, and hosted-cloud
cell definition.

## Hybrid TLS at the edge

Transport is the one place where post-quantum protection is available today
without changing clients: TLS 1.3 with the `X25519MLKEM768` key-exchange group.

Use **Caddy 2.10 or newer** (built with Go 1.24 or newer). Caddy negotiates the
hybrid group by default on those versions. The example configuration is in
[`Caddyfile`](Caddyfile).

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

### Local test

The repository's prototype check used a self-signed certificate and a Caddy
instance in front of a local service:

```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout /tmp/bearwarden-local-key.pem \
  -out /tmp/bearwarden-local-cert.pem \
  -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'

caddy run --config deploy/Caddyfile.local
# in another terminal:
./deploy/verify-tls.sh localhost --port 8443 --insecure
```

### Cloudflare and other CDNs

A proxy that terminates TLS sees only its own connection to the origin. If the
orange-cloud proxy is enabled, the hybrid handshake that matters is between the
client and that proxy; the origin connection may be classical. For an
end-to-end hybrid transport guarantee, either:

- run the edge yourself with DNS-only records, or
- confirm that your CDN terminates `X25519MLKEM768` and document that in your
  threat model.

Do not claim end-to-end hybrid TLS when a third party terminates it.

### What hybrid TLS does not fix

- It protects new connections, not data already recorded before deployment.
- It does not make the vault format post-quantum; that is handled by the item
  envelopes and hybrid sharing keys in `bearwarden-core`.
- It does not replace certificate validation or HSTS.

## Next steps

- `docker-compose.yml` and a hardened container image for the server fork.
- Helm chart with per-tenant cells, Postgres, and S3-compatible storage.
- Automatic upgrades, backups, and restore drills.
- `curl -fsSL https://get.bearwarden.app | sh` installer.
