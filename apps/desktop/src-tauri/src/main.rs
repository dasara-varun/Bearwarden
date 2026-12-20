// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Bearwarden desktop shell.
//!
//! The shell hosts the same React + WASM vault bundle as the browser client
//! (`web/`) inside a hardened Tauri webview. No native vault crypto lives
//! here: the shared Rust core compiled to WASM performs all key derivation and
//! encryption, so desktop, web, and extension share one implementation.

fn main() {
    tauri::Builder::default()
        // No shell, filesystem, or dialog plugins are enabled. If a future
        // feature needs one (for example native keychain storage), add it as a
        // separate capability with the narrowest possible permission set.
        .run(tauri::generate_context!())
        .expect("error while running Bearwarden desktop");
}
