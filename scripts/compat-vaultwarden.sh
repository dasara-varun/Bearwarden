#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Run Bearwarden's end-to-end compatibility test against a running, unmodified
# (or patched) Vaultwarden server.
#
# Usage:
#   ./scripts/compat-vaultwarden.sh [http://127.0.0.1:8080]
#
# The server must allow signups and return the email verification token from the
# registration endpoint. Each run creates a unique throwaway account.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
url="${1:-${BEARWARDEN_TEST_URL:-http://127.0.0.1:8080}}"
url="${url%/}"

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

echo "==> checking $url/alive"
alive=$(curl -fsS --max-time 5 "$url/alive" || true)
if [ -z "$alive" ]; then
	echo "error: $url is not responding to /alive" >&2
	exit 1
fi

echo "==> live sync test"
cd "$root"
BEARWARDEN_TEST_URL="$url" cargo test -p bearwarden-api --test live_vaultwarden -- --nocapture

echo
echo "Compatibility test passed against $url"
