#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Restore a Bearwarden backup archive into a data directory.
#
# Usage:
#   ./deploy/backup/restore.sh ARCHIVE [--data-dir DIR] [--force]
#
# Environment:
#   DATA_DIR            Target data directory (default: /opt/bearwarden/data)
#   BACKUP_PASSPHRASE   Required when ARCHIVE ends in .enc
#   RESTORE_UID/GID     If set and running as root, chown restored files
#
# Stop the server before restoring. The target directory must be absent or
# empty unless --force is given. The archive checksum and SQLite integrity are
# verified before files are moved into place.

set -euo pipefail
umask 077

DATA_DIR="${DATA_DIR:-/opt/bearwarden/data}"
BACKUP_PASSPHRASE="${BACKUP_PASSPHRASE:-}"
RESTORE_UID="${RESTORE_UID:-}"
RESTORE_GID="${RESTORE_GID:-}"
force=0
archive=""

usage() {
	sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--data-dir)
		DATA_DIR="${2:?--data-dir needs a value}"
		shift 2
		;;
	--force)
		force=1
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	-*)
		echo "error: unknown option: $1" >&2
		usage >&2
		exit 2
		;;
	*)
		if [ -n "$archive" ]; then
			echo "error: only one archive may be restored at a time" >&2
			exit 2
		fi
		archive="$1"
		shift
		;;
	esac
done

if [ -z "$archive" ]; then
	echo "error: archive path is required" >&2
	usage >&2
	exit 2
fi
if [ ! -f "$archive" ]; then
	echo "error: archive not found: $archive" >&2
	exit 1
fi
if [ -f "$archive.sha256" ]; then
	echo "==> verifying archive checksum"
	(cd "$(dirname "$archive")" && sha256sum -c "$(basename "$archive").sha256")
fi

if [ -d "$DATA_DIR" ] && [ -n "$(ls -A "$DATA_DIR" 2>/dev/null)" ] && [ "$force" -ne 1 ]; then
	echo "error: $DATA_DIR is not empty; stop the server and pass --force to replace its contents" >&2
	exit 1
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/bearwarden-restore.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

plain="$archive"
case "$archive" in
*.enc)
	if [ -z "$BACKUP_PASSPHRASE" ]; then
		echo "error: archive is encrypted; set BACKUP_PASSPHRASE" >&2
		exit 1
	fi
	command -v openssl >/dev/null 2>&1 || {
		echo "error: openssl is required for an encrypted archive" >&2
		exit 1
	}
	echo "==> decrypting archive"
	plain="$tmp/backup.tar.gz"
	printf '%s\n' "$BACKUP_PASSPHRASE" | openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
		-in "$archive" -out "$plain" -pass stdin
	;;
esac

echo "==> checking archive contents"
members="$tmp/members.txt"
if ! tar -tzf "$plain" >"$members" 2>/dev/null; then
	echo "error: archive is not a valid gzip tar file (wrong passphrase?)" >&2
	exit 1
fi
if grep -Eq '(^/|(^|/)\.\.(/|$))' "$members"; then
	echo "error: archive contains an unsafe path" >&2
	exit 1
fi

mkdir -p "$tmp/extract"
tar --no-same-owner -xzf "$plain" -C "$tmp/extract"

if [ -f "$tmp/extract/MANIFEST.sha256" ]; then
	echo "==> verifying file manifest"
	(cd "$tmp/extract" && sha256sum -c --quiet MANIFEST.sha256)
fi

if [ -f "$tmp/extract/db.sqlite3" ]; then
	echo "==> checking SQLite integrity"
	if command -v sqlite3 >/dev/null 2>&1; then
		result=$(sqlite3 "$tmp/extract/db.sqlite3" 'PRAGMA integrity_check;')
		if [ "$result" != "ok" ]; then
			echo "error: SQLite integrity check failed: $result" >&2
			exit 1
		fi
	elif command -v python3 >/dev/null 2>&1; then
		python3 - "$tmp/extract/db.sqlite3" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
row = db.execute("PRAGMA integrity_check;").fetchone()
if not row or row[0] != "ok":
    raise SystemExit(f"error: SQLite integrity check failed: {row}")
PY
	fi
fi

echo "==> restoring into $DATA_DIR"
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"
if [ "$force" -eq 1 ]; then
	find "$DATA_DIR" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
fi
cp -a "$tmp/extract/." "$DATA_DIR/"
rm -f "$DATA_DIR/MANIFEST.sha256" "$DATA_DIR/manifest.txt"

if [ -f "$DATA_DIR/db.sqlite3" ]; then
	chmod 600 "$DATA_DIR/db.sqlite3"
	rm -f "$DATA_DIR/db.sqlite3-wal" "$DATA_DIR/db.sqlite3-shm"
fi
if [ -f "$DATA_DIR/rsa_key.pem" ]; then
	chmod 600 "$DATA_DIR/rsa_key.pem"
fi
if [ -f "$DATA_DIR/config.json" ]; then
	chmod 600 "$DATA_DIR/config.json"
fi
if [ "$(id -u)" -eq 0 ] && [ -n "$RESTORE_UID" ] && [ -n "$RESTORE_GID" ]; then
	chown -R "$RESTORE_UID:$RESTORE_GID" "$DATA_DIR"
fi

echo "Restore complete: $DATA_DIR"
if [ -f "$DATA_DIR/db.dump" ]; then
	echo "This is a PostgreSQL dump. Restore it with:"
	echo "  pg_restore --clean --if-exists --no-owner -d \"\$PG_URL\" \"$DATA_DIR/db.dump\""
fi
echo "Start the server and sign in with an existing account to verify."
