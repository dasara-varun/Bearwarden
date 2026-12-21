#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Static and behavioral checks for the deployment assets. Tools that are not
# installed are skipped with a note so the script still works on a dev laptop;
# CI installs helm, kubeconform, shellcheck, and hadolint so nothing is skipped.

set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

note() {
	echo "==> $*"
}

skip() {
	echo "    skipped: $*"
}

note "bash syntax"
bash_files=(
	deploy/install.sh
	deploy/backup/backup.sh
	deploy/backup/restore.sh
	deploy/backup/restic-backup.sh
	integrations/github-action/run.sh
	scripts/build-server.sh
	scripts/compat-vaultwarden.sh
	scripts/dev-check.sh
	scripts/savepoint.sh
	scripts/security-scan.sh
	scripts/setup-git.sh
	scripts/validate-deploy.sh
	scripts/test-backup.sh
)
for file in "${bash_files[@]}"; do
	[ -f "$file" ] || fail "missing $file"
	bash -n "$file" || fail "syntax error in $file"
done

if command -v shellcheck >/dev/null 2>&1; then
	note "shellcheck"
	shellcheck --severity=warning \
		deploy/install.sh \
		deploy/backup/backup.sh \
		deploy/backup/restore.sh \
		deploy/backup/restic-backup.sh \
		integrations/github-action/run.sh \
		scripts/build-server.sh \
		scripts/compat-vaultwarden.sh \
		scripts/dev-check.sh \
		scripts/savepoint.sh \
		scripts/security-scan.sh \
		scripts/setup-git.sh \
		scripts/validate-deploy.sh \
		scripts/test-backup.sh
else
	note "shellcheck"
	skip "shellcheck not installed"
fi

note "backup and restore round trip"
./scripts/test-backup.sh

note "installer dry-run and staging"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/bearwarden-install-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
./deploy/install.sh --dry-run --domain vault.test.example --email ops@test.example --dir "$tmp/dry" >/dev/null
[ ! -e "$tmp/dry" ] || fail "--dry-run created files"
./deploy/install.sh --no-start --domain vault.test.example --email ops@test.example --dir "$tmp/installed" >/dev/null
for f in docker-compose.yml Caddyfile Dockerfile Dockerfile.web .env source/deploy/compose/Dockerfile.web source/Cargo.toml source/web/package.json backup/backup.sh backup/restore.sh; do
	[ -f "$tmp/installed/$f" ] || fail "installer did not write $f"
done
[ "$(stat -c '%a' "$tmp/installed/.env")" = "600" ] || fail "installer .env mode is not 600"
[ "$(stat -c '%a' "$tmp/installed/data")" = "700" ] || fail "installer data dir mode is not 700"
grep -q '^BEARWARDEN_DOMAIN=vault.test.example$' "$tmp/installed/.env" || fail ".env missing domain"
grep -q '^ADMIN_TOKEN=.\{32,\}$' "$tmp/installed/.env" || fail ".env missing generated admin token"
grep -q '^BEARWARDEN_WEB_CONTEXT=\./source$' "$tmp/installed/.env" || fail ".env missing web build context"
[ ! -e "$tmp/installed/source/web/node_modules" ] || fail "installer copied web/node_modules into the build context"
if ./deploy/install.sh --no-start --domain vault.test.example --dir "$tmp/installed" >/dev/null 2>&1; then
	fail "installer overwrote an existing installation"
fi
if ./deploy/install.sh --dry-run --domain 'bad domain' --dir "$tmp/bad" >/dev/null 2>&1; then
	fail "installer accepted an invalid domain"
fi
rm -rf "$tmp/dry" "$tmp/installed"

if command -v caddy >/dev/null 2>&1; then
	note "caddy validate"
	BEARWARDEN_DOMAIN=vault.example.com ACME_EMAIL='' caddy validate \
		--config deploy/compose/Caddyfile --adapter caddyfile >/dev/null 2>&1 || fail "Caddyfile is invalid"
else
	note "caddy validate"
	skip "caddy not installed"
fi

if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
	note "docker compose config"
	BEARWARDEN_DOMAIN=vault.test.example ADMIN_TOKEN=test-token-not-secret \
		docker compose -f deploy/compose/docker-compose.yml config -q
	CONTROL_PLANE_ADMIN_TOKEN=test-token-not-secret \
		docker compose -f deploy/docker-compose.control-plane.yml config -q
else
	note "docker compose config"
	skip "docker compose not installed"
fi

if command -v hadolint >/dev/null 2>&1; then
	note "hadolint"
	hadolint deploy/compose/Dockerfile deploy/compose/Dockerfile.web
else
	note "hadolint"
	skip "hadolint not installed"
fi

if command -v helm >/dev/null 2>&1; then
	note "helm lint and template"
	helm lint deploy/helm/bearwarden
	helm template bearwarden deploy/helm/bearwarden --namespace bearwarden \
		--set ingress.enabled=true \
		--set ingress.tls[0].secretName=bearwarden-tls \
		--set 'ingress.tls[0].hosts[0]=vault.example.com' \
		--set backup.enabled=true \
		--set podDisruptionBudget.enabled=true >"$tmp/rendered-default.yaml"
	helm template bearwarden deploy/helm/bearwarden --namespace bearwarden \
		--set existingSecret=external-secret \
		--set config.databaseUrl=postgresql://user:pass@db:5432/bearwarden \
		--set persistence.enabled=false \
		--set networkPolicy.ingressNamespace= >"$tmp/rendered-external-db.yaml"
	if command -v kubeconform >/dev/null 2>&1; then
		note "kubeconform"
		# Offline-friendly when schemas are cached; CI has network access.
		timeout 60 kubeconform -strict -summary -ignore-missing-schemas \
			"$tmp/rendered-default.yaml" "$tmp/rendered-external-db.yaml" || fail "kubeconform rejected rendered manifests"
	else
		note "kubeconform"
		skip "kubeconform not installed"
	fi
else
	note "helm lint and template"
	skip "helm not installed"
fi

echo
echo "Deployment checks passed."
