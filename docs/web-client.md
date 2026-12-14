# Web client

The browser client in `web/` is a React + Vite app that runs the shared Rust core
through WebAssembly. It is the reference UI for the hosted service and a usable
local vault today.

## Architecture

```
React UI (TypeScript)
    │  typed wrapper: web/src/wasm.ts
    ▼
wasm-bindgen API (bearwarden-wasm)
    ▼
bearwarden-vault  ──►  bearwarden-core (Argon2id, AES-256-GCM, hybrid PQC, TOTP)
    ▼
IndexedDB  ──►  ciphertext only (`vault.json` document)
```

- No JavaScript reimplementation of crypto. Key derivation, wrapping, AEAD, and
  TOTP all run in the Rust core compiled to `wasm32-unknown-unknown`.
- The generated bindings live in `web/src/wasm/` and are ignored by Git. Build
  them with `scripts/build-wasm.sh` (run automatically by `npm run dev` and
  `npm run build`).
- Only the wrapper document reaches storage. Plaintext exists in the `Session`
  object in memory and is dropped by `session.free()` on lock.
- The app makes no network requests at runtime. The WASM file is same-origin.

## Build and run

```bash
cd web
npm install
npm run dev        # Vite dev server on 5173
npm run build      # typecheck + static bundle in web/dist/
npm run preview    # serve the production bundle
```

Requirements: Node 22+, Rust with the `wasm32-unknown-unknown` target, and
`wasm-bindgen-cli` matching the crate version (0.2.130).

## Storage

| Key | Where | Contents |
|---|---|---|
| `vault` | IndexedDB `bearwarden` / `kv`, localStorage fallback | Encrypted `vault.json` document |
| `bearwarden.theme` | localStorage | `light`, `dark`, or absent for system |

Nothing else is persisted, and nothing is sent anywhere. Browser storage is
origin-bound: a vault created at one origin is invisible at another.

## Flows

- **Create**: Argon2id (64 MiB, t=3, p=4) derives the master key, which unwraps a
  random account key. The document is written before the session is unlocked.
- **Unlock**: the stored document is unlocked with the master password. A wrong
  password fails authenticated decryption; it never reveals partial data.
- **Add / edit**: each item gets its own AES-256-GCM data key, wrapped to the
  account key, with AAD bound to owner, item id, kind, and key version.
- **Delete**: removes the item and rewrites the document.
- **Import**: Bitwarden JSON, generic CSV (1Password / LastPass / Chrome), and
  Bearwarden exports. `skip_existing` compares name + username.
- **Export**: Bitwarden JSON/CSV, plain CSV, and Bearwarden JSON. Plaintext
  exports require typing `EXPORT`; the UI warns that the file is unencrypted.
- **Encrypted backup**: downloads `vault.json`. It is already encrypted and still
  requires the master password. Restore accepts that file from the lock screen.
- **Auto-lock**: locks after 15 minutes without pointer, key, wheel, or touch
  activity. `Ctrl+Shift+L` locks immediately.
- **TOTP**: codes are generated from a raw base32 secret or a full
  `otpauth://totp/...` URI. The detail pane shows a countdown ring.

## Keyboard shortcuts

| Keys | Action |
|---|---|
| `/` | Focus vault search |
| `N` | New item |
| `Ctrl+Shift+L` | Lock vault |
| `Esc` | Close dialogs |

## Security notes

- The threat model is the same as the CLI: the stored document is ciphertext, and
  the master password is required to decrypt it. The browser is the trusted
  computing base while unlocked.
- A cross-site scripting bug, a malicious extension, or another script in the
  same origin could read an unlocked vault. Hosting must serve a strict CSP and
  no third-party scripts. `web/` renders text through React, validates link
  protocols, and never injects HTML.
- Clipboard clearing is best-effort: the app re-reads the clipboard after 30
  seconds and clears it only if the copied value is unchanged.
- Auto-lock resets on activity; it is not a defense against a compromised OS.
- Clearing site data without an encrypted backup is data loss. There is no
  password reset, by design.

## Verification

- `cargo test --workspace` — core, vault, and CLI tests (74).
- `node scripts/test-wasm.cjs` — 13 end-to-end checks against the Node WASM build:
  create/unlock, wrong password, CRUD, rename, AAD tamper detection, import/export,
  idempotent import, generators, TOTP, and identity exposure.
- Manual browser pass on the production bundle: create, reload, wrong password,
  unlock, add with generated password and TOTP, import (1 added / 2 skipped),
  plaintext export, edit, search, delete, encrypted backup, restore, theme
  switch, keyboard lock, and unlock.
- Lighthouse on the unlocked vault screen: **100 accessibility, 100 best
  practices, 100 SEO**.

The server-sync and multi-device paths are not implemented yet; this client is
single-browser.
