# Desktop client (Tauri)

The desktop app in `apps/desktop/` is a Tauri 2 shell that hosts the shared
React + WASM vault UI from `web/`. It is a scaffold: config, strict CSP,
capability file, icons, and entry point are present, but the app has not been
compiled or packaged locally because Tauri's CLI/crates and platform webview
dependencies are not installed in this environment.

## Why Tauri + shared web UI

- One crypto core and one UI codebase across web, desktop, and extension.
- Tauri uses the OS webview (WebKitGTK / WebView2 / WKWebView), keeping bundles
  small compared with Electron.
- No Node runtime ships in the app; the frontend is static HTML/JS/WASM.
- Native capabilities use explicit Tauri capabilities; the scaffold grants only
  `core:default` to the main window and enables no shell, filesystem, dialog,
  updater, or HTTP plugins.

## Configuration (`apps/desktop/src-tauri/tauri.conf.json`)

- **CSP**: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; ...;
  connect-src 'self' https://* http://localhost:* http://127.0.0.1:*;
  object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors
  'none'`. `wasm-unsafe-eval` is required for WASM instantiation; there is no
  `unsafe-eval` or remote script.
- **`freezePrototype: true`** hardens the JS environment.
- **`withGlobalTauri: false`** keeps the Tauri API off `window`.
- Window defaults to 1120×760, minimum 380×560.
- Bundles target all formats; signing/notarization credentials are external.

## Build

See `apps/desktop/README.md`. Requires network access for crates and npm, plus
system webview development libraries.

## Desktop security roadmap

Implemented by the shared UI today: zero-knowledge vault, Argon2id KDF,
hybrid PQC wrapping, encrypted vault at rest in the isolated webview profile,
auto-lock, lock-now, encrypted backup export/restore, master password change,
account key rotation, sharing, password health, optional server sync, and
emergency-access primitives in the core.

Planned desktop hardening (not yet implemented):

- OS keychain / biometric quick-unlock wrapping the account key (macOS
  Keychain + Touch ID, Windows Credential Manager + Hello, Linux Secret
  Service). Master password remains the recovery path.
- Native auto-update with signed update metadata and pinned update signing key;
  requires release signing infrastructure.
- Screen-capture exclusion and clipboard auto-clear.
- Window-blur auto-lock and remembered window geometry.
- Signed installers and reproducible CI builds per OS.
