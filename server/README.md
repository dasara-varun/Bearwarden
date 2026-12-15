# Bearwarden server component

Bearwarden's hosted and self-hosted server is built from a **pinned, unmodified
Vaultwarden** plus a small, explicit patch queue. Keeping the upstream source
untouched lets Bearwarden ship security fixes by moving the pin, while any
Bearwarden-specific change is reviewable as a numbered patch.

```text
server/
  upstream.lock      # repo URL + full commit hash
  patches/           # numbered *.patch files applied in order (empty today)
  README.md
```

## Current pin

- Repository: `https://github.com/dani-garcia/vaultwarden.git`
- Commit: `37b3da1b2c76fc2ff3dbe6b56cc776b51e408f77` (see `upstream.lock`)

No patches are required for the v2 item sync: upstream already treats
`ciphers.data` containing a top-level `format_version` key as an opaque blob.
See [`../docs/sync.md`](../docs/sync.md) for the request flow and the
compatibility test.

## Building

```bash
./scripts/build-server.sh
```

The script reads `server/upstream.lock`, clones or updates a work tree under
`.server-src/` (override with `SERVER_SRC=/path`), checks out the exact commit,
applies any `server/patches/*.patch` in lexical order with `git apply`, and
builds the release binary with Cargo. It refuses to reuse a dirty work tree.

## Adding a patch

1. Make the change in a separate checkout at the pinned commit.
2. Keep it minimal and add or update a test in the patch.
3. Export it with `git format-patch -1 --stdout > server/patches/NNNN-name.patch`.
4. Run `./scripts/compat-vaultwarden.sh` against the patched server and record
   the result in the commit message.

Patch only what cannot live in Bearwarden clients: v2 account-key registration
for classic compatibility if needed, organization/sharing bridges, server-side
policy hooks. Never add code that derives vault keys or decrypts item content.

## What stays upstream

- `/api/sync`, `/api/ciphers`, `/identity/connect/token`, registration routes
- SQLite/Postgres schema, admin panel, web vault assets
- TLS termination (handled by Caddy in front, see `deploy/`)
