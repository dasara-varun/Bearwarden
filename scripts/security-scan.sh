#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Free/offline-friendly security checks for the zero-budget testing plan.
# Tools that are not installed are skipped with a note; install cargo-audit,
# cargo-deny, gitleaks, etc. to run the full local scan.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

skip() {
	echo "    skipped: $*"
}

echo "==> npm audit (production dependencies)"
for dir in web extension services/control-plane; do
	if [ -f "$dir/package-lock.json" ] && command -v npm >/dev/null 2>&1; then
		if ! (cd "$dir" && npm audit --omit=dev --audit-level=high >/dev/null); then
			echo "FAIL: npm audit reported high/critical issues in $dir" >&2
			exit 1
		fi
		echo "    $dir: clean"
	else
		skip "$dir npm audit (npm or lockfile missing)"
	fi
done

echo "==> cargo audit"
if command -v cargo-audit >/dev/null 2>&1; then
	cargo audit
else
	skip "cargo-audit not installed (cargo install cargo-audit --locked)"
fi

echo "==> cargo deny"
if command -v cargo-deny >/dev/null 2>&1; then
	cargo deny check
else
	skip "cargo-deny not installed (cargo install cargo-deny --locked)"
fi

echo "==> secret scan"
if command -v gitleaks >/dev/null 2>&1; then
	gitleaks detect --source . --no-banner --redact
else
	skip "gitleaks not installed (see docs/security/zero-budget-testing.md)"
fi

echo
echo "Security scan completed."
