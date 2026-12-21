#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Back up a Bearwarden/Vaultwarden data directory (SQLite) or a PostgreSQL
# database, with optional OpenSSL encryption and optional restic upload.
#
# Usage:
#   ./deploy/backup/backup.sh [--data-dir DIR] [--backup-dir DIR]
#
# Environment:
#   DATA_DIR              Server data directory (default: /opt/bearwarden/data)
#   BACKUP_DIR            Local archive directory (default: /var/backups/bearwarden)
#   RETENTION_DAYS        Delete local archives older than N days (default: 14, 0 = keep)
#   BACKUP_PASSPHRASE     If set, encrypt each archive with AES-256-CBC + PBKDF2
#   PG_URL                If set, dump this PostgreSQL URL with pg_dump instead of SQLite
#   RESTIC_REPOSITORY     If set (and restic is installed), also upload with restic
#   RESTIC_PASSWORD_FILE  Passed through to restic when set
#
# The archive contains db.sqlite3 (consistent online backup), rsa_key.pem,
# config.json, attachments/, and sends/. Run it while the service is up: the
# SQLite backup API takes a consistent snapshot.

set -euo pipefail
umask 077

DATA_DIR="${DATA_DIR:-/opt/bearwarden/data}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/bearwarden}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
BACKUP_PASSPHRASE="${BACKUP_PASSPHRASE:-}"
PG_URL="${PG_URL:-}"
RESTIC_REPOSITORY="${RESTIC_REPOSITORY:-}"

usage() {
	sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--data-dir)
		DATA_DIR="${2:?--data-dir needs a value}"
		shift 2
		;;
	--backup-dir)
		BACKUP_DIR="${2:?--backup-dir needs a value}"
		shift 2
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		echo "error: unknown argument: $1" >&2
		usage >&2
		exit 2
		;;
	esac
done

command -v tar >/dev/null 2>&1 || {
	echo "error: tar is required" >&2
	exit 1
}
command -v sha256sum >/dev/null 2>&1 || {
	echo "error: sha256sum is required" >&2
	exit 1
}

if [ -n "$PG_URL" ]; then
	command -v pg_dump >/dev/null 2>&1 || {
		echo "error: PG_URL is set but pg_dump is not installed" >&2
		exit 1
	}
else
	if [ ! -d "$DATA_DIR" ]; then
		echo "error: data directory not found: $DATA_DIR" >&2
		exit 1
	fi
	if [ ! -f "$DATA_DIR/db.sqlite3" ]; then
		echo "error: no db.sqlite3 in $DATA_DIR" >&2
		exit 1
	fi
fi
if [ -n "$BACKUP_PASSPHRASE" ]; then
	command -v openssl >/dev/null 2>&1 || {
		echo "error: BACKUP_PASSPHRASE is set but openssl is not installed" >&2
		exit 1
	}
fi

mkdir -p "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/bearwarden-backup.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

staging="$tmp/staging"
mkdir -p "$staging"

if [ -n "$PG_URL" ]; then
	echo "==> dumping PostgreSQL database"
	pg_dump --format=custom --no-owner --no-privileges --file="$staging/db.dump" "$PG_URL"
else
	echo "==> backing up SQLite database"
	if command -v sqlite3 >/dev/null 2>&1; then
		# .backup uses the online backup API and produces a consistent snapshot.
		(
			cd "$staging"
			sqlite3 "$DATA_DIR/db.sqlite3" ".timeout 10000" ".backup 'db.sqlite3'"
		)
	else
		command -v python3 >/dev/null 2>&1 || {
			echo "error: need sqlite3 or python3 to back up SQLite safely" >&2
			exit 1
		}
		python3 - "$DATA_DIR/db.sqlite3" "$staging/db.sqlite3" <<'PY'
import sqlite3, sys
source = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
target = sqlite3.connect(sys.argv[2])
with target:
    source.backup(target)
target.close()
source.close()
PY
	fi
fi

# Copy the rest of the data directory when using local storage.
if [ -z "$PG_URL" ] && [ -d "$DATA_DIR" ]; then
	for item in rsa_key.pem config.json attachments sends; do
		if [ -e "$DATA_DIR/$item" ]; then
			cp -a "$DATA_DIR/$item" "$staging/"
		fi
	done
fi

{
	echo "format=bearwarden-backup-v1"
	echo "created=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "host=$(hostname 2>/dev/null || echo unknown)"
	if [ -n "$PG_URL" ]; then
		echo "database=postgresql"
	else
		echo "database=sqlite"
	fi
} >"$staging/manifest.txt"

# Write the checksum manifest to the temp directory first so find never reads a
# directory while the shell redirects output into it (SC2094).
(
	cd "$staging"
	find . -type f ! -name MANIFEST.sha256 -print0 \
		| sort -z \
		| xargs -0 sha256sum >"$tmp/MANIFEST.sha256"
)
mv "$tmp/MANIFEST.sha256" "$staging/MANIFEST.sha256"

stamp=$(date -u +%Y%m%dT%H%M%SZ)
name="bearwarden-backup-$stamp.tar.gz"
plain="$tmp/$name"

tar --numeric-owner -C "$staging" -czf "$plain" .

if [ -n "$BACKUP_PASSPHRASE" ]; then
	echo "==> encrypting archive"
	archive="$BACKUP_DIR/$name.enc"
	printf '%s\n' "$BACKUP_PASSPHRASE" | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
		-in "$plain" -out "$archive" -pass stdin
	rm -f "$plain"
else
	archive="$BACKUP_DIR/$name"
	mv "$plain" "$archive"
fi
chmod 600 "$archive"
(cd "$BACKUP_DIR" && sha256sum "$(basename "$archive")" >"$(basename "$archive").sha256")
chmod 600 "$archive.sha256"

size=$(du -h "$archive" | awk '{print $1}')
echo "Backup written: $archive ($size)"
echo "Checksum:       $archive.sha256"

if [ "$RETENTION_DAYS" -gt 0 ] 2>/dev/null; then
	find "$BACKUP_DIR" -maxdepth 1 -type f \( -name 'bearwarden-backup-*.tar.gz' -o -name 'bearwarden-backup-*.tar.gz.enc' \) \
		-mtime +"$RETENTION_DAYS" -delete
	find "$BACKUP_DIR" -maxdepth 1 -type f -name 'bearwarden-backup-*.sha256' -mtime +"$RETENTION_DAYS" -delete
fi

if [ -n "$RESTIC_REPOSITORY" ]; then
	if command -v restic >/dev/null 2>&1; then
		echo "==> uploading to restic repository"
		export RESTIC_REPOSITORY
		if [ -n "${RESTIC_PASSWORD_FILE:-}" ]; then
			export RESTIC_PASSWORD_FILE
		fi
		restic backup "$archive" "$archive.sha256"
		restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune
		restic check
	else
		echo "warning: RESTIC_REPOSITORY is set but restic is not installed; skipping upload" >&2
	fi
fi
