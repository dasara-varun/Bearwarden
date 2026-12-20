#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Composite-action helper: stage an encrypted vault in a private temp home and
# run the requested command with item fields injected as environment variables.
set -euo pipefail

if ! command -v bearwarden >/dev/null 2>&1; then
	echo "bearwarden CLI not found on PATH; build it with: cargo build --release -p bearwarden-cli" >&2
	exit 1
fi
if [ -z "${BW_ITEM:-}" ]; then
	echo "input 'item' is required" >&2
	exit 1
fi
if [ -z "${BW_COMMAND:-}" ]; then
	echo "input 'command' is required" >&2
	exit 1
fi
if [ -z "${BW_MASTER_PASSWORD:-}" ]; then
	echo "input 'password' is required" >&2
	exit 1
fi

temp_home=$(mktemp -d "${RUNNER_TEMP:-/tmp}/bearwarden-home.XXXXXX")
cleanup() {
	rm -rf "$temp_home"
}
trap cleanup EXIT
chmod 700 "$temp_home"

if [ -n "${BW_VAULT_B64:-}" ]; then
	printf '%s' "$BW_VAULT_B64" | base64 --decode >"$temp_home/vault.json"
elif [ -n "${BW_VAULT:-}" ]; then
	cp "$BW_VAULT" "$temp_home/vault.json"
else
	echo "provide either 'vault' (path) or 'vault-json-base64'" >&2
	exit 1
fi
chmod 600 "$temp_home/vault.json"

env_args=()
if [ -n "${BW_ENV:-}" ]; then
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		env_args+=(--env "$line")
	done <<<"$BW_ENV"
fi

printf '%s\n' "$BW_MASTER_PASSWORD" | bearwarden \
	--home "$temp_home" \
	--password-stdin \
	run --item "$BW_ITEM" "${env_args[@]}" -- bash -c "$BW_COMMAND"
