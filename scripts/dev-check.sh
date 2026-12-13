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

printf '\nAll checks passed.\n'
