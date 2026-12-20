# CLI reference

The `bearwarden` binary lives in `crates/bearwarden-cli` and links the same
`bearwarden-core` and `bearwarden-vault` crates as the web, desktop, and mobile
clients. Build it with:

```bash
cargo build --release -p bearwarden-cli
```

The vault lives in `~/.config/bearwarden/vault.json` (mode `0600` inside a
`0700` directory). Override the directory with `--home DIR` or
`BEARWARDEN_HOME`. Master passwords are prompted on the TTY, or read from stdin
with `--password-stdin` for automation. Bearwarden never logs passwords, keys,
or item fields.

## Everyday commands

```bash
bearwarden init                 # create a vault (--mobile for lower-memory Argon2)
bearwarden status               # show vault metadata and item counts
bearwarden add "GitHub"         # add a login (--generate creates a password)
bearwarden list                 # list item summaries
bearwarden get GitHub --field password
bearwarden generate --length 24 # or --passphrase --words 12
bearwarden totp GitHub          # current RFC 6238 code
bearwarden remove GitHub --yes
bearwarden identity --public    # export public hybrid identity (for sharing/recovery)
bearwarden export backup.json --yes
```

`get` accepts `name`, `username`, `password`, `url`, `notes`, or `totp`.
Import/export formats and share-bundle commands are covered in
[`web-client.md`](web-client.md) and [`sharing.md`](sharing.md).

## Server sync

See [`sync.md`](sync.md) for the protocol and limits.

```bash
bearwarden register --server https://vault.example.com --email you@example.com
bearwarden join --server https://vault.example.com --email you@example.com
bearwarden push
bearwarden pull
bearwarden server
```

Sync is one-way push/pull without delete propagation or conflict merging.
Tokens are held in memory only; the local mapping (`server`, email, local id →
server cipher id) is stored beside the vault.

## Rotation

```bash
bearwarden change-password  # re-wrap account key under a new master key
bearwarden rotate-key       # fresh account key; re-wraps every item DEK
```

Both require the current password and fail closed if it is wrong.

## Password health

```bash
bearwarden health
```

Prints weak items with reasons, groups of items sharing a password, and a
summary line. This command is completely offline; it never contacts Have I Been
Pwned. For the same rules with an opt-in k-anonymity breach check, use the web
client (`docs/health.md`).

## Injecting credentials into a command

```bash
bearwarden run --item "Deploy API" --env API_TOKEN=password -- ./deploy.sh
```

`run` unlocks the vault, looks up one item by name (case-insensitive), sets
these environment variables for the child process, and propagates its exit
code:

| Variable | Value |
|---|---|
| `BEARWARDEN_ITEM` | Item name |
| `BEARWARDEN_USERNAME` | Username |
| `BEARWARDEN_PASSWORD` | Password |
| `BEARWARDEN_URL` | Website URL |
| `BEARWARDEN_NOTES` | Notes |
| `BEARWARDEN_TOTP` | Current TOTP code if the item has one |

Extra `--env NAME=field` mappings add variables (`field` is one of the item
fields above; `NAME` must be uppercase snake case). The command runs after `--`
and inherits the parent environment. Credentials are not written to disk by
`run`; they are visible to the child process and potentially its
subprocesses/logs, so run trusted commands only.

A composite GitHub Action wrapper for CI use is in
[`../integrations/github-action/`](../integrations/github-action/).

## Emergency access

The CLI implements the local emergency-access grant primitive (see
[`emergency-access.md`](emergency-access.md)); waiting-period enforcement is
offline/advisory and hosted enforcement is not implemented yet.

```bash
# Owner, with the contact's `identity --public` JSON:
bearwarden emergency create --contact contact.json --delay-hours 48 --out grant.json

# Contact, from their own vault, at/after the delay:
bearwarden emergency claim grant.json --out recovered.json
```

`claim` writes the recovered owner material with mode `0600`. Treat that file
like the owner's master key, use it offline, and delete it when done.

## Exit codes and errors

- `0` on success (including the child command's exit code `0` for `run`).
- `1` on error, with a message on stderr.
- `run` returns the child process's exit code unchanged.

Errors for wrong passwords, tampered ciphertext/AAD, malformed documents,
unknown item names, and invalid inputs fail closed without partial writes.
