#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# The full local gate: formatting, lints, and tests. CI runs the same commands.
set -euo pipefail

root=$(git rev-parse --show-toplevel 2>/dev/null || true)
if [ -z "$root" ]; then
	root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
fi
cd "$root"

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

printf '==> cargo fmt --check\n'
cargo fmt --all -- --check

printf '==> cargo clippy\n'
cargo clippy --workspace --all-targets --locked -- -D warnings

printf '==> cargo test\n'
cargo test --workspace --locked

if command -v node >/dev/null 2>&1 && command -v wasm-bindgen >/dev/null 2>&1; then
	printf '==> wasm build and smoke test\n'
	./scripts/build-wasm.sh >/dev/null
	node ./scripts/test-wasm.cjs >/dev/null
	node ./scripts/test-web-sync.mjs >/dev/null
	if [ -d web/node_modules ] && command -v npm >/dev/null 2>&1; then
		printf '==> web typecheck and build\n'
		(cd web && npm run build >/dev/null)
		node ./scripts/test-health.mjs >/dev/null
	else
		printf '    web build skipped (run npm install in web/ first)\n'
	fi
	if [ -d extension/node_modules ] && command -v npm >/dev/null 2>&1; then
		printf '==> extension typecheck, build, and checks\n'
		(cd extension && npm run build >/dev/null)
		node ./scripts/test-extension.mjs >/dev/null
		playwright_root=""
		if [ -d extension/node_modules/playwright ]; then
			playwright_root=1
		elif command -v npm >/dev/null 2>&1; then
			global_npm_root=$(npm root -g 2>/dev/null || true)
			if [ -n "$global_npm_root" ] && [ -d "$global_npm_root/playwright" ]; then
				playwright_root=1
			fi
		fi
		if [ -n "${PLAYWRIGHT_MODULE:-}" ] || [ -n "$playwright_root" ]; then
			printf '==> extension browser E2E\n'
			node ./scripts/test-extension-e2e.mjs >/dev/null
		else
			printf '    extension browser E2E skipped (install Playwright Chromium with npx playwright install chromium)\n'
		fi
	else
		printf '    extension build skipped (run npm install in extension/ first)\n'
	fi
	if node -e 'const {DatabaseSync}=require("node:sqlite"); new DatabaseSync(":memory:").close()' >/dev/null 2>&1; then
		printf '==> control-plane tests\n'
		(cd services/control-plane && npm test >/dev/null)
	else
		printf '    control-plane tests skipped (node:sqlite requires Node 22.5+)\n'
	fi
else
	printf '==> wasm/web checks skipped (node or wasm-bindgen missing)\n'
fi

printf '\nAll checks passed.\n'
