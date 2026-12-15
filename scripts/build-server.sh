#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Clone/update the pinned Vaultwarden upstream, apply Bearwarden's patch queue,
# and build the release server binary.
#
# Usage:
#   ./scripts/build-server.sh            # build
#   ./scripts/build-server.sh --prepare  # clone, checkout, apply patches only
#
# Env:
#   SERVER_SRC   work tree path (default: <repo>/.server-src)
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
lock="$root/server/upstream.lock"
patches_dir="$root/server/patches"
src="${SERVER_SRC:-$root/.server-src}"
prepare_only=0
if [ "${1:-}" = "--prepare" ]; then
	prepare_only=1
fi

repo=$(sed -n 's/^repo=//p' "$lock")
commit=$(sed -n 's/^commit=//p' "$lock")
if [ -z "$repo" ] || [ -z "$commit" ]; then
	echo "error: $lock is missing repo= or commit=" >&2
	exit 1
fi

export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

if [ ! -d "$src/.git" ]; then
	echo "==> cloning $repo"
	git clone --filter=blob:none "$repo" "$src"
fi

if [ -n "$(git -C "$src" status --porcelain)" ]; then
	echo "error: $src has local changes; commit or clean them before building" >&2
	exit 1
fi

current=$(git -C "$src" rev-parse HEAD)
if [ "$current" != "$commit" ]; then
	if ! git -C "$src" cat-file -e "$commit^{commit}" 2>/dev/null; then
		echo "==> fetching $commit"
		git -C "$src" fetch --filter=blob:none origin "$commit" || git -C "$src" fetch origin
	fi
	echo "==> checking out $commit"
	git -C "$src" checkout --detach "$commit"
fi

shopt -s nullglob
patches=("$patches_dir"/[0-9]*.patch)
shopt -u nullglob
if [ "${#patches[@]}" -gt 0 ]; then
	echo "==> applying ${#patches[@]} patch(es)"
	for patch in "${patches[@]}"; do
		echo "    $(basename "$patch")"
		git -C "$src" apply --index "$patch"
	done
fi

echo "Server source ready at $src ($commit)"
if [ "$prepare_only" -eq 1 ]; then
	exit 0
fi

echo "==> cargo build --release"
(cd "$src" && cargo build --release --locked)
echo "Binary: $src/target/release/vaultwarden"
