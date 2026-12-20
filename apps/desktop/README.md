# Bearwarden desktop (Tauri 2 scaffold)

This directory is the desktop shell for Bearwarden. It loads the same React +
WASM vault UI as the web client (`web/`) inside a Tauri 2 webview, so there is
no second crypto implementation and no duplicated screens.

> **Status: scaffold.** The Tauri configuration, CSP, capability file, icons,
> and Rust entry point are checked in, but the app has **not** been compiled or
> packaged locally: the Tauri CLI/crates and platform webview libraries
> (WebKitGTK on Linux, WebView2 on Windows, WKWebView on macOS) are not
> installed in this environment. Treat build instructions as the intended
> workflow, not a verified release pipeline.

## Layout

| Path | Purpose |
|---|---|
| `src-tauri/src/main.rs` | Minimal shell: starts Tauri with no shell/filesystem/dialog plugins. |
| `src-tauri/tauri.conf.json` | Window config, strict CSP, `freezePrototype`, bundle metadata. |
| `src-tauri/capabilities/default.json` | Only `core:default` for the `main` window. |
| `src-tauri/icons/` | 32 px and 128 px app icons copied from the extension icon set. |
| `../../web/` | Shared UI, Rust/WASM crypto core, sync client, health panel. |

## Build (requires network and system toolchain)

1. Install Node 22+, Rust 1.98+, and the Tauri 2 prerequisites for your OS
   (`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`,
   `librsvg2-dev`, `patchelf` on Debian/Ubuntu).
2. `cd web && npm install`
3. `cd ../apps/desktop && npm install`
4. `npm run dev` for development, `npm run build` for bundles.

The Tauri config runs `web`'s build as `beforeBuildCommand` and bundles
`web/dist` as `frontendDist`.

## Security posture

- **Shared core**: key derivation, hybrid KEM wrapping, AEAD, TOTP, and parsing
  run in the `bearwarden-core`/`bearwarden-vault` Rust code compiled to WASM,
  identical to the browser build. A future native-core variant must consume the
  same versioned envelopes (see `docs/spec-v2.md`).
- **Minimal capabilities**: no shell, filesystem, dialog, updater, or arbitrary
  HTTP plugins are enabled. `core:default` plus the window is the whole
  permission surface. Server sync uses the browser-fetch path inside the web UI,
  limited by CSP `connect-src` to HTTPS and loopback.
- **Strict CSP**: `script-src 'self' 'wasm-unsafe-eval'`, no inline scripts, no
  remote code, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`.
- **Storage**: IndexedDB/localStorage inside the app's isolated webview data
  directory, same encrypted `vault.json` and sync state as the web client.
  Auto-lock, lock-now, and encrypted backup export/restore come from the shared
  UI.
- **No telemetry**: the bundled UI makes no analytics or third-party calls
  except the opt-in HIBP k-anonymity breach check and user-configured server.

## Planned desktop hardening (not implemented yet)

- OS keychain/biometric quick-unlock wrapping the account key (Keychain,
  Credential Manager, libsecret) with explicit lock/wipe on logout.
- Native auto-update with signed metadata and key pinning; keep the update
  capability out until signing keys and a release channel exist.
- Platform screen-capture protection and clipboard auto-clear after copy.
- Desktop-specific keyboard shortcuts and window blur auto-lock.
- Reproducible signed bundles for macOS notarization, Windows code signing,
  and Linux AppImage/deb/rpm in CI (external signing credentials required).
