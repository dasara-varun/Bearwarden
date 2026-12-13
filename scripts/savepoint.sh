#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Stage everything, run the full local gate, and create a signed-off commit.
# Use this at natural checkpoints so work is never left uncommitted for long.
#
#   scripts/savepoint.sh "feat(core): add WASM bindings"
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

if [ "$#" -lt 1 ] || [ -z "${1//[[:space:]]/}" ]; then
	printf 'usage: scripts/savepoint.sh "type(scope): subject"\n' >&2
	printf 'example: scripts/savepoint.sh "feat(core): add WASM bindings"\n' >&2
	exit 2
fi

message=$1
shift

git add -A

if git diff --cached --quiet; then
	printf 'savepoint: nothing to commit\n'
	exit 0
fi

"$root/scripts/dev-check.sh"
git commit -s -m "$message" "$@"
