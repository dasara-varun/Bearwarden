#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Round-trip test for deploy/backup/backup.sh and restore.sh using a synthetic
# data directory. No server, Docker, or root access is required.

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
backup="$root/deploy/backup/backup.sh"
restore="$root/deploy/backup/restore.sh"

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

for tool in python3 tar sha256sum; do
	command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/bearwarden-backup-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

data="$tmp/data"
mkdir -p "$data/attachments"
python3 - "$data/db.sqlite3" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, secret TEXT)")
db.execute("INSERT INTO items (name, secret) VALUES ('GitHub', 'hunter2')")
db.commit()
db.close()
PY
printf 'PRIVATE KEY PLACEHOLDER\n' >"$data/rsa_key.pem"
printf '{"config":true}\n' >"$data/config.json"
printf 'attachment-bytes\n' >"$data/attachments/note.txt"
# Stale WAL/SHM files must not be needed in a consistent backup.
printf 'stale' >"$data/db.sqlite3-wal"

# 1. Plain backup and restore.
DATA_DIR="$data" BACKUP_DIR="$tmp/backups" RETENTION_DAYS=0 "$backup" >/dev/null
archive=$(find "$tmp/backups" -maxdepth 1 -type f -name 'bearwarden-backup-*.tar.gz' | head -n 1)
[ -n "$archive" ] || fail "no plain archive created"
[ -f "$archive.sha256" ] || fail "missing checksum file"
[ "$(stat -c '%a' "$archive")" = "600" ] || fail "archive mode is not 600"
[ "$(stat -c '%a' "$tmp/backups")" = "700" ] || fail "backup dir mode is not 700"

"$restore" "$archive" --data-dir "$tmp/restored" >/dev/null
python3 - "$tmp/restored/db.sqlite3" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
row = db.execute("SELECT name, secret FROM items").fetchone()
assert row == ("GitHub", "hunter2"), row
assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
db.close()
PY
cmp "$data/attachments/note.txt" "$tmp/restored/attachments/note.txt" || fail "attachment mismatch"
cmp "$data/rsa_key.pem" "$tmp/restored/rsa_key.pem" || fail "rsa key mismatch"
[ "$(stat -c '%a' "$tmp/restored/db.sqlite3")" = "600" ] || fail "restored db mode is not 600"
[ ! -f "$tmp/restored/MANIFEST.sha256" ] || fail "manifest leaked into data dir"

# 2. Restore refuses a non-empty target without --force and succeeds with it.
printf 'old' >"$tmp/restored/old.txt"
if "$restore" "$archive" --data-dir "$tmp/restored" >/dev/null 2>&1; then
	fail "restore overwrote a non-empty directory without --force"
fi
"$restore" "$archive" --data-dir "$tmp/restored" --force >/dev/null
[ ! -e "$tmp/restored/old.txt" ] || fail "--force did not replace target contents"

# 3. Tampered archive is rejected by checksum.
cp "$archive" "$tmp/tampered.tar.gz"
cp "$archive.sha256" "$tmp/tampered.tar.gz.sha256"
printf 'x' >>"$tmp/tampered.tar.gz"
if "$restore" "$tmp/tampered.tar.gz" --data-dir "$tmp/tampered-out" >/dev/null 2>&1; then
	fail "tampered archive was accepted"
fi

# 4. Encrypted backup requires the passphrase and restores correctly.
DATA_DIR="$data" BACKUP_DIR="$tmp/enc" RETENTION_DAYS=0 BACKUP_PASSPHRASE='test-passphrase-123' "$backup" >/dev/null
enc_archive=$(find "$tmp/enc" -maxdepth 1 -type f -name 'bearwarden-backup-*.tar.gz.enc' | head -n 1)
[ -n "$enc_archive" ] || fail "no encrypted archive created"
if "$restore" "$enc_archive" --data-dir "$tmp/enc-out" >/dev/null 2>&1; then
	fail "encrypted archive restored without a passphrase"
fi
if BACKUP_PASSPHRASE='wrong-passphrase' "$restore" "$enc_archive" --data-dir "$tmp/enc-out" >/dev/null 2>&1; then
	fail "encrypted archive restored with the wrong passphrase"
fi
BACKUP_PASSPHRASE='test-passphrase-123' "$restore" "$enc_archive" --data-dir "$tmp/enc-out" >/dev/null
cmp "$data/rsa_key.pem" "$tmp/enc-out/rsa_key.pem" || fail "encrypted restore mismatch"

echo "backup round-trip tests passed"
