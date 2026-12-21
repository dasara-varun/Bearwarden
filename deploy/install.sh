#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# One-command self-host installer for a single-node Bearwarden stack.
#
# Usage:
#   ./deploy/install.sh [--domain HOST] [--email EMAIL] [--dir DIR]
#                       [--admin-token TOKEN] [--no-start] [--dry-run]
#
# Run from a checkout:
#   ./deploy/install.sh --domain vault.example.com --email you@example.com
#
# Or standalone (downloads the repo archive, override URL with
# BEARWARDEN_ARCHIVE_URL):
#   curl -fsSL https://raw.githubusercontent.com/bearwarden/bearwarden/main/deploy/install.sh | sh
#
# It writes docker-compose.yml, Caddyfile, server/web Dockerfiles, the browser
# client build context (source/), backup scripts, and a 0600 .env with a
# generated admin token to DIR (default /opt/bearwarden), then builds and starts
# the stack. DNS for the domain and inbound ports 80/443 must point at this
# machine. Requires Docker Engine with the Compose v2 plugin.

set -euo pipefail
umask 077

SELF="${BASH_SOURCE[0]:-}"
script_dir=""
if [ -n "$SELF" ] && [ -f "$SELF" ]; then
	script_dir=$(cd "$(dirname "$SELF")" && pwd)
fi

DOMAIN=""
EMAIL=""
DIR="/opt/bearwarden"
ADMIN_TOKEN=""
NO_START=0
DRY_RUN=0

usage() {
	awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

die() {
	echo "error: $*" >&2
	exit 1
}

while [ "$#" -gt 0 ]; do
	case "$1" in
	--domain)
		DOMAIN="${2:?--domain needs a value}"
		shift 2
		;;
	--email)
		EMAIL="${2:?--email needs a value}"
		shift 2
		;;
	--dir)
		DIR="${2:?--dir needs a value}"
		shift 2
		;;
	--admin-token)
		ADMIN_TOKEN="${2:?--admin-token needs a value}"
		shift 2
		;;
	--no-start)
		NO_START=1
		shift
		;;
	--dry-run)
		DRY_RUN=1
		shift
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

if [ -z "$DOMAIN" ]; then
	if [ -t 0 ]; then
		read -r -p "Domain for your vault (e.g. vault.example.com): " DOMAIN
	else
		die "--domain is required in non-interactive mode"
	fi
fi
DOMAIN="${DOMAIN#https://}"
DOMAIN="${DOMAIN#http://}"
DOMAIN="${DOMAIN%%/}"
if ! printf '%s' "$DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'; then
	die "invalid domain: $DOMAIN"
fi

if [ -z "$EMAIL" ] && [ -t 0 ]; then
	read -r -p "Email for TLS certificate notices (optional): " EMAIL || true
fi

if [ -z "$ADMIN_TOKEN" ]; then
	if command -v openssl >/dev/null 2>&1; then
		ADMIN_TOKEN=$(openssl rand -base64 48 | tr -d '\n')
	else
		ADMIN_TOKEN=$(od -An -N48 -tx1 /dev/urandom | tr -d ' \n')
	fi
fi
[ "${#ADMIN_TOKEN}" -ge 16 ] || die "admin token must be at least 16 characters"

if [ "$DRY_RUN" -eq 1 ]; then
	echo "Dry run: would install Bearwarden into $DIR"
	echo "  domain:  $DOMAIN"
	echo "  email:   ${EMAIL:-<none>}"
	echo "  start:   $([ "$NO_START" -eq 1 ] && echo no || echo yes)"
	echo "  files:   docker-compose.yml Caddyfile Dockerfile Dockerfile.web .env source/ backup/*.sh data/"
	echo "  .env contains a generated admin token and mode 0600"
	exit 0
fi

# Source of compose files: local checkout first, otherwise a downloaded archive.
src=""
tmp=""
cleanup() {
	if [ -n "$tmp" ]; then
		rm -rf "$tmp"
	fi
}
trap cleanup EXIT

if [ -n "$script_dir" ] && [ -f "$script_dir/compose/docker-compose.yml" ] && [ -f "$script_dir/backup/backup.sh" ]; then
	src="$script_dir"
else
	command -v curl >/dev/null 2>&1 || die "curl is required for a standalone install"
	command -v tar >/dev/null 2>&1 || die "tar is required for a standalone install"
	archive_url="${BEARWARDEN_ARCHIVE_URL:-https://github.com/dasara-varun/Bearwarden/archive/refs/heads/main.tar.gz}"
	tmp=$(mktemp -d "${TMPDIR:-/tmp}/bearwarden-install.XXXXXX")
	echo "==> downloading ${archive_url}"
	curl -fsSL "$archive_url" -o "$tmp/repo.tar.gz" || die "could not download $archive_url"
	mkdir -p "$tmp/src"
	tar -xzf "$tmp/repo.tar.gz" -C "$tmp/src" --strip-components=1
	[ -f "$tmp/src/deploy/compose/docker-compose.yml" ] || die "archive did not contain deploy/compose"
	src="$tmp/src/deploy"
fi

if [ -f "$DIR/.env" ]; then
	die "$DIR/.env already exists; edit it in place or remove $DIR first"
fi

command -v tar >/dev/null 2>&1 || die "tar is required to stage the web client build context"

if [ "$NO_START" -eq 0 ]; then
	command -v docker >/dev/null 2>&1 || die "Docker is not installed. Install Docker Engine and the Compose v2 plugin, or pass --no-start."
	docker compose version >/dev/null 2>&1 || die "Docker Compose v2 plugin is missing (need 'docker compose')."
fi

if [ "$(id -u)" -eq 0 ]; then
	uid=1000
	gid=1000
else
	uid=$(id -u)
	gid=$(id -g)
fi

repo_root=$(cd "$src/.." && pwd)
[ -f "$repo_root/deploy/compose/Dockerfile.web" ] || die "source tree is missing deploy/compose/Dockerfile.web"
[ -f "$repo_root/web/package-lock.json" ] || die "source tree is missing the web client"

echo "==> installing into $DIR"
mkdir -p "$DIR/data" "$DIR/backup" "$DIR/source/deploy/compose"
chmod 755 "$DIR"
chmod 700 "$DIR/data"

cp "$src/compose/docker-compose.yml" "$DIR/docker-compose.yml"
cp "$src/compose/Caddyfile" "$DIR/Caddyfile"
cp "$src/compose/Dockerfile" "$DIR/Dockerfile"
cp "$src/compose/Dockerfile.web" "$DIR/Dockerfile.web"
cp "$src/compose/Dockerfile.web" "$DIR/source/deploy/compose/Dockerfile.web"
tar -C "$repo_root" -cf - \
	--exclude='web/node_modules' \
	--exclude='web/dist' \
	--exclude='web/src/wasm' \
	--exclude='web/.vite' \
	.cargo .dockerignore Cargo.toml Cargo.lock rust-toolchain.toml crates scripts web \
	| tar -C "$DIR/source" -xf -
cp "$src/backup/backup.sh" "$DIR/backup/backup.sh"
cp "$src/backup/restore.sh" "$DIR/backup/restore.sh"
chmod 755 "$DIR/backup/backup.sh" "$DIR/backup/restore.sh"

cat >"$DIR/.env" <<EOF
BEARWARDEN_DOMAIN=$DOMAIN
ACME_EMAIL=$EMAIL
ADMIN_TOKEN=$ADMIN_TOKEN
SIGNUPS_ALLOWED=true
BEARWARDEN_UID=$uid
BEARWARDEN_GID=$gid
BEARWARDEN_WEB_CONTEXT=./source
EOF
chmod 600 "$DIR/.env"

if [ "$(id -u)" -eq 0 ]; then
	chown -R "$uid:$gid" "$DIR/data"
fi

if [ "$NO_START" -eq 0 ]; then
	echo "==> building and starting the stack (first build compiles Vaultwarden and the web client; it can take a while)"
	(
		cd "$DIR"
		docker compose up -d --build
	)
fi

cat <<EOF

Bearwarden is installed in $DIR.

  Web app:      https://$DOMAIN
  Admin panel:  https://$DOMAIN/admin  (token is in $DIR/.env)
  Data:         $DIR/data
  Source copy:  $DIR/source  (build context for the web client image)
  Backups:      $DIR/backup/backup.sh
  Restore:      $DIR/backup/restore.sh ARCHIVE --data-dir $DIR/data

Next steps:
  1. Point DNS for $DOMAIN at this machine and allow inbound TCP 80/443 and UDP 443.
  2. Open https://$DOMAIN to create a vault in the browser. Settings -> Server sync
     creates the server account on the same origin and uploads opaque v2 blobs.
     CLI users can also run:
       bearwarden register --server https://$DOMAIN --email you@example.com
       bearwarden push
  3. After creating accounts, set SIGNUPS_ALLOWED=false in $DIR/.env and run:
       (cd $DIR && docker compose up -d)
  4. Schedule backups, for example in root's crontab:
       15 3 * * * DATA_DIR=$DIR/data BACKUP_DIR=/var/backups/bearwarden $DIR/backup/backup.sh
EOF
