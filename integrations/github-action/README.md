# Bearwarden Run — GitHub Action scaffold

> **Status: scaffold, not published.** No marketplace listing or prebuilt CLI
> download exists. The action expects a `bearwarden` binary on `PATH` (for
> example built in an earlier step with
> `cargo build --release -p bearwarden-cli` and added to `$GITHUB_PATH`).

This composite action stages an encrypted `vault.json` in a private temp
directory, unlocks one item, injects its fields as environment variables, and
runs a command. It wraps the CLI `run` command (`crates/bearwarden-cli`).

## Inputs

| Input | Required | Notes |
|---|---|---|
| `item` | yes | Item name in the vault |
| `password` | yes | Master password; pass `${{ secrets.BEARWARDEN_MASTER_PASSWORD }}` |
| `vault` | one of | Path written by an earlier step (for example from a secret file) |
| `vault-json-base64` | one of | Base64 of the encrypted `vault.json` |
| `env` | no | Newline-separated `NAME=field` mappings; `field` is `name`, `username`, `password`, `url`, `notes`, or `totp` (raw secret) |
| `command` | yes | Shell command to run with the variables |

Variables always injected: `BEARWARDEN_ITEM`, `BEARWARDEN_USERNAME`,
`BEARWARDEN_PASSWORD`, `BEARWARDEN_URL`, `BEARWARDEN_NOTES`, and
`BEARWARDEN_TOTP` (current 6-digit code when the item has a TOTP secret).
The child exit code is returned as the action result.

## Example

```yaml
- uses: actions/checkout@v4
- name: Build CLI
  run: |
    cargo build --release -p bearwarden-cli
    echo "$PWD/target/release" >> "$GITHUB_PATH"
- name: Call API with vaulted token
  uses: ./integrations/github-action
  with:
    item: Staging API
    password: ${{ secrets.BEARWARDEN_MASTER_PASSWORD }}
    vault: ${{ runner.temp }}/vault.json
    env: |
      API_TOKEN=password
      API_USER=username
    command: ./scripts/deploy-staging.sh
```

## Security cautions

- **Long-lived master passwords in CI are risky.** Prefer a dedicated vault for
  automation containing short-lived, least-privilege tokens; rotate them
  regularly and restrict which workflows/environments can access the secret.
- GitHub masks registered secrets in logs, but child processes can still leak
  environment variables; only run trusted scripts and avoid `set -x` around
  credential use.
- The staged `vault.json` exists only in `$RUNNER_TEMP` with mode `0600` and is
  removed by an EXIT trap. The CLI keeps passwords and keys in memory only.
- Fork pull requests do not receive repository secrets by default; never use
  `pull_request_target` to expose this action to untrusted code.
- Use GitHub environment protection rules and required reviewers for
  production credentials.
