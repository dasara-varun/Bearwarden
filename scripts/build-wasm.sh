#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) Bearwarden Contributors
#
# Build the shared Rust core to WebAssembly and generate JS bindings.
# Requires: rustup target add wasm32-unknown-unknown, cargo install wasm-bindgen-cli
set -euo pipefail

root=$(git rev-parse --show-toplevel 2>/dev/null || true)
if [ -z "$root" ]; then
	root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
fi
cd "$root"
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"

expected=$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p' | head -1)
if ! command -v wasm-bindgen >/dev/null; then
	printf 'error: wasm-bindgen not found.\n' >&2
	printf '  cargo install wasm-bindgen-cli --version %s --locked\n' "${expected:-0.2.130}" >&2
	exit 1
fi
version=$(wasm-bindgen --version | awk '{print $2}')
if [ -n "$expected" ] && [ "$version" != "$expected" ]; then
	printf 'error: wasm-bindgen %s is installed, but Cargo.lock pins %s.\n' "$version" "$expected" >&2
	printf '  cargo install wasm-bindgen-cli --version %s --locked --force\n' "$expected" >&2
	exit 1
fi

cargo build -p bearwarden-wasm --release --target wasm32-unknown-unknown --locked

mkdir -p web/src/wasm
wasm-bindgen \
	--target web \
	--out-dir web/src/wasm \
	--out-name bearwarden_wasm \
	target/wasm32-unknown-unknown/release/bearwarden_wasm.wasm

mkdir -p target/wasm-node
wasm-bindgen \
	--target nodejs \
	--out-dir target/wasm-node \
	--out-name bearwarden_wasm \
	target/wasm32-unknown-unknown/release/bearwarden_wasm.wasm

size=$(wc -c <web/src/wasm/bearwarden_wasm_bg.wasm | tr -d ' ')
printf 'WASM built: web/src/wasm (%s bytes) and target/wasm-node\n' "$size"
