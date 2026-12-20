#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Example off-site backup wrapper using restic. Requires restic and these env
# vars: RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE (or RESTIC_PASSWORD).
# Usage: restic-backup.sh <path> [<path> ...]
set -euo pipefail

if ! command -v restic >/dev/null 2>&1; then
	echo "restic is not installed" >&2
	exit 1
fi
if [ -z "${RESTIC_REPOSITORY:-}" ]; then
	echo "RESTIC_REPOSITORY is not set" >&2
	exit 1
fi
if [ "$#" -eq 0 ]; then
	echo "usage: $0 <path> [<path> ...]" >&2
	exit 2
fi
backup_paths=()
for path in "$@"; do
	[ -e "$path" ] || { echo "missing backup path: $path" >&2; exit 1; }
	backup_paths+=("$path")
done

host_tag=$(hostname -s)
restic backup --host "$host_tag" --tag bearwarden "${backup_paths[@]}"
restic forget --host "$host_tag" --tag bearwarden \
	--keep-daily 14 --keep-weekly 8 --keep-monthly 12 --prune
