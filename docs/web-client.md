# Web client

The browser client in `web/` is a React + Vite app that runs the shared Rust core
through WebAssembly. It is the reference UI for the hosted service and a usable
local vault today, with optional server sync for new accounts and joining
existing accounts on a fresh browser.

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
- The app makes no third-party requests by default. The WASM file is
  same-origin; if you connect a server from Settings, the browser calls only that
  server URL (`/identity/*` and `/api/*`). The sync client lives in
  `web/src/sync.ts`. The only other outbound request is the opt-in password
  health breach check: when you click **Check breaches**, the client sends a
  5-character SHA-1 prefix to `https://api.pwnedpasswords.com` (see
  [`health.md`](health.md)).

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
| `sync` | IndexedDB `bearwarden` / `kv`, localStorage fallback | Server URL, account email, and local-item-id → server-cipher-id mapping (no secrets) |
| `bearwarden.theme` | localStorage | `light`, `dark`, or absent for system |

Tokens, master passwords, and derived keys are never persisted. Browser storage
is origin-bound: a vault created at one origin is invisible at another. Deleting
the vault also deletes the sync mapping.

## Flows

- **Create**: Argon2id (64 MiB, t=3, p=4) derives the master key, which unwraps a
  random account key. The document is written before the session is unlocked.
- **Unlock**: the stored document is unlocked with the master password. A wrong
  password fails authenticated decryption; it never reveals partial data.
- **Add / edit**: each item gets its own AES-256-GCM data key, wrapped to the
  account key, with AAD bound to owner, item id, kind, and key version.
- **Delete**: removes the item and rewrites the document.
- **Import**: Bitwarden JSON/CSV, 1Password CSV and 1PUX, LastPass CSV, Chrome
  CSV, KeePass CSV and KeePass 2 XML, and Bearwarden exports. Non-login rows
  (cards, identities, secure notes) are skipped. `skip_existing` compares name +
  username.
- **Sharing & teams**: Settings → Sharing & teams creates org keys wrapped to
  member hybrid identities, shares logins under an org key, decrypts shared
  items with the account identity, and exports/imports encrypted
  `bearwarden-share` bundles. See [`sharing.md`](sharing.md).
- **Change master password**: Settings → Security re-wraps the account key with
  a new master key. Items are not re-encrypted.
- **Export**: Bitwarden JSON/CSV, plain CSV, and Bearwarden JSON. Plaintext
  exports require typing `EXPORT`; the UI warns that the file is unencrypted.
- **Encrypted backup**: downloads `vault.json`. It is already encrypted and still
  requires the master password. Restore accepts that file from the lock screen.
- **Auto-lock**: locks after 15 minutes without pointer, key, wheel, or touch
  activity. `Ctrl+Shift+L` locks immediately.
- **TOTP**: codes are generated from a raw base32 secret or a full
  `otpauth://totp/...` URI. The detail pane shows a countdown ring.
- **Password health**: the sidebar footer opens a local report of weak and
  reused passwords. **Check breaches** is opt-in and uses the HIBP k-anonymity
  range API (only a 5-character SHA-1 prefix leaves the browser). See
  [`health.md`](health.md).
- **Emergency access (primitives)**: the core and WASM expose encrypted
  owner-to-contact grants with an offline waiting-period check; there is no web
  UI or server enforcement yet. See [`emergency-access.md`](emergency-access.md).
- **Server sync**: Settings → Server sync creates a new account for the supplied
  email on an unmodified Vaultwarden/Bearwarden server, generates the Bitwarden
  PBKDF2 authentication hash in WASM (never sent as a raw password), rebinds the
  local vault owner to the server profile id, and uploads each item as an opaque
  v2 blob in `ciphers.data`. Later operations ask for the master password again,
  sign in for a short-lived token kept in memory, and either push new/changed
  items or pull missing remote items. Existing local items win on id conflicts;
  deletes are not propagated. The UI must be served from the same origin as the
  server (or the server must allow the origin via CORS).
- **Join an existing account**: On a fresh browser, Welcome → Join a server asks
  for the server URL, account email, and master password. Signing in fetches the
  server's opaque `bw2.` account key envelope, `vaultFromAccountKey` builds an
  empty store bound to the server profile id, the master password unlocks it
  with Argon2id, and all readable v2 ciphers are pulled and merged. The mapping
  is saved so Settings → Server sync can push/pull afterward. Classic Bitwarden
  accounts and wrong passwords are rejected before anything is stored.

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
  no third-party scripts. The bundled `deploy/compose/Caddyfile` sends
  `script-src 'self' 'wasm-unsafe-eval'` and
  `connect-src 'self' https://api.pwnedpasswords.com` (the HIBP origin is only
  used on explicit breach-check clicks); the theme bootstrap lives in `public/theme-init.js` so the HTML has no inline script.
  `web/` renders text through React, validates link protocols, and never injects
  HTML.
- Clipboard clearing is best-effort: the app re-reads the clipboard after 30
  seconds and clears it only if the copied value is unchanged.
- Auto-lock resets on activity; it is not a defense against a compromised OS.
- Clearing site data without an encrypted backup is data loss. There is no
  password reset, by design.

## Verification

- `cargo test --workspace` — workspace Rust tests (including sync API tests).
- `node scripts/test-wasm.cjs` — 19 end-to-end checks against the Node WASM build:
  create/unlock, wrong password, CRUD, rename, AAD tamper detection, import/export,
  idempotent import, generators, TOTP, identity exposure, auth hash/registration
  keys, account-key device join, v2 blob pull/rebind/cross-vault rejection, and
  emergency grant create/claim.
- `node scripts/test-health.mjs` — offline health tests for weak-password rules,
  reuse grouping, SHA-1 vectors, k-anonymity range parsing, and request shape.
- `node scripts/test-web-sync.mjs` — 10-stage browser sync client test against an
  in-process mock of the Vaultwarden API using the real WASM core, including
  registration, login, push/update, 404 handling, joining a fresh device from the
  server account key, pull into the joined device, cross-account rejection, and
  URL/email validation.
- Manual browser pass on the production bundle: create, reload, wrong password,
  unlock, add with generated password and TOTP, import (1 added / 2 skipped),
  plaintext export, edit, search, delete, encrypted backup, restore, theme
  switch, keyboard lock, and unlock.
- Lighthouse on the unlocked vault screen: **100 accessibility, 100 best
  practices, 100 SEO**.

## Sync limitations

- Registering creates a new server account from the current vault. Joining on a
  fresh browser requires the Welcome onboarding screen (a browser that already
  holds a local vault must delete it or restore/export separately first).
- Changing the master password and rotating the account key are supported
  (web, extension, CLI). There is no org-key rotation command yet; Classic
  Bitwarden clients do not understand
  the `bw2.` account envelope or v2 cipher blobs; do not mix clients on one
  account.
- Sync is push/pull, not delta reconciliation. Push refreshes every linked item;
  pull adds missing items and keeps local copies of existing ids. Deletes do not
  propagate, and concurrent edits are not surfaced.
- Browser `fetch` follows CORS. Vaultwarden only allows its configured `DOMAIN`
  origin, so for the stock server host the web app on the same origin (reverse
  proxy `/api` and `/identity`) or configure a compatible CORS proxy.
- The server stores registration keys and opaque v2 blobs. A classic Bitwarden
  client signing into the same account will not understand those blobs, and
  Bearwarden refuses to read non-v2 ciphers.
