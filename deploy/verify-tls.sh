#!/usr/bin/env sh
# SPDX-License-Identifier: AGPL-3.0-only
# Verify that an edge negotiates the hybrid X25519MLKEM768 TLS 1.3 group.
#
# Usage: ./verify-tls.sh HOST [--port PORT] [--insecure]
set -eu

host=${1:-}
if [ -z "$host" ]; then
  echo "usage: $0 HOST [--port PORT] [--insecure]" >&2
  exit 2
fi
shift

port=443
insecure=0
while [ $# -gt 0 ]; do
  case "$1" in
    --port) port=${2:?missing port}; shift 2 ;;
    --insecure) insecure=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if ! command -v openssl >/dev/null 2>&1; then
  echo "openssl is required" >&2
  exit 2
fi

set -- -connect "${host}:${port}" -servername "$host" -tls1_3 \
  -groups X25519MLKEM768 -brief
# openssl s_client completes the handshake despite a self-signed cert; the
# --insecure flag exists so callers can document that intent.
: "${insecure:=0}"

out=$(printf '' | openssl s_client "$@" 2>&1 || true)
echo "$out"

if printf '%s\n' "$out" | grep -q 'Negotiated TLS1.3 group: X25519MLKEM768'; then
  echo "OK: hybrid TLS negotiated" >&2
  exit 0
fi

echo "FAIL: edge did not negotiate X25519MLKEM768" >&2
exit 1
