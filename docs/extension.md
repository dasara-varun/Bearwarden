# Browser extension (MV3)

`extension/` is Bearwarden's Chromium Manifest V3 popup extension. It reuses
the shared Rust core through the same typed WASM wrapper as the web client and
adds site-aware autofill. By default the extension is an **offline local
vault** with no host permissions. Server sync is optional: when the user
connects a server, Chrome is asked for permission to contact only that one
origin, and only opaque encrypted blobs are uploaded.

> Status: pre-alpha. The extension builds, is covered by offline checks, and is
> loaded unpacked from `extension/dist`. It has not been published to the Chrome
> Web Store or independently audited. Do not store real credentials in it.

## Build and load

```bash
cd extension
npm install
npm run build        # tsc --noEmit && vite build; prebuild also builds WASM
node ../scripts/test-extension.mjs
```

`npm run build` writes a complete unpacked extension to `extension/dist/`:

```
dist/
├── manifest.json
├── popup.html
├── assets/          # popup JS/CSS + bearwarden_wasm_bg-*.wasm
├── content.js       # injected on demand into the active tab
└── icons/           # 16/32/48/128 PNGs
```

Load it in Chrome, Edge, Brave, or another Chromium 120+ browser:

1. Open `chrome://extensions`.
2. Enable **Developer mode**.
3. Choose **Load unpacked** and select `extension/dist`.
4. Pin Bearwarden to the toolbar and open it on any `http(s)` page.

Rebuild and press the reload icon on the extension card after code changes.

## What it does

- **Onboarding**: create a local vault, open an encrypted Bearwarden backup
  (`vault.json`), or join an existing Bearwarden server account.
- **Unlock**: Argon2id runs locally in WASM. A wrong password fails before
  anything is read or written.
- **Vault**: search, add, edit, and delete logins with name, username,
  password, website, authenticator key/URI, and notes.
- **Site-aware autofill**: the popup checks the active tab's URL and lists
  saved logins for that host first. Selecting a login shows an **Autofill**
  button only when the saved website matches the active page. The button fills
  username, password, and a current 2FA code into an `autocomplete="one-time-code"`
  or OTP-like field when one exists.
- **TOTP**: live RFC 6238 code with countdown bar, computed in WASM from an
  `otpauth://` URI or base32 secret. Copying a code clears the clipboard after
  30 seconds on a best-effort basis.
- **Generator**: password (12–64 chars, all character classes, ambiguous
  characters excluded) and passphrase (10–20 words from the 256-word list),
  with an entropy estimate.
- **Settings**: auto-lock (1/5/15/30 minutes), lock now, change master
  password, optional server sync (register or join a Vaultwarden account, push
  changes, pull missing, disconnect), export an encrypted backup, restore a
  backup after unlocking it, and erase the local vault after typing `DELETE`.
- **Themes**: follows the OS light/dark preference using the shared design
  tokens.

## Architecture

```
popup (React + TypeScript, 384×580)
  │  shared wrapper: web/src/wasm.ts (aliased as @web/wasm)
  ▼
bearwarden-wasm ──► bearwarden-vault ──► bearwarden-core
  │                                     (Argon2id, AES-256-GCM,
  │                                      X25519+ML-KEM-768, TOTP)
  ▼
chrome.storage.local: encrypted vault document + auto-lock minutes only

popup ── chrome.scripting.executeScript(active tab) ──► content.js
      ── chrome.tabs.sendMessage({type:"bw:fill", credentials}) ──► fill fields
```

- **No crypto in JavaScript.** Vault creation, unlock, item encryption,
  re-encryption, TOTP, and generators all run in the shared Rust core compiled
  to WebAssembly. The extension imports the web client's typed WASM wrapper,
  icon set, and helper library directly; there is no second crypto
  implementation to drift.
- **The master password and derived keys exist only in WASM/JS memory** while
  the popup is open. Closing the popup destroys the context. Auto-lock frees the
  `Session` (zeroizing key material where practical) and returns to the unlock
  screen. The master password is never persisted, logged, or sent anywhere.
- **Storage** uses `chrome.storage.local` under `bearwarden.vault` (the encrypted
  `vault.json` document), `bearwarden.autoLockMinutes` (a number string), and
  `bearwarden.sync` (server URL, account email, and local-id → server-cipher-id
  mapping when a server is connected; no secrets or tokens). Erasing the vault
  removes all three. When the popup is previewed outside an extension context,
  the wrapper falls back to `localStorage` so the UI can be rendered in a normal
  browser.
- **Exports are the same v2 `vault.json` document** used by the web and CLI
  clients, so a backup can move between them as long as the master password is
  known. Importing a backup replaces only the extension's local vault after the
  backup's password successfully unlocks it.

## Permissions and privacy

| Manifest entry | Why it is needed |
|---|---|
| `storage`, `unlimitedStorage` | Persist the encrypted vault, sync link, and auto-lock preference; no size cap for large vaults. |
| `activeTab` | Read the active tab's URL and act on that tab only after the user opens the toolbar popup. |
| `scripting` | Inject `content.js` into the active tab on demand. |
| `optional_host_permissions` (`https://*/*`, `http://localhost/*`, `http://127.0.0.1/*`) | Optional server sync only. Nothing is granted at install; when the user connects a server, the extension calls `chrome.permissions.request` for that single origin (`https://host/*`). Disconnecting or erasing the vault calls `chrome.permissions.remove` for it. |

There are **no** install-time `host_permissions`, **no** declared
`content_scripts`, **no** web-accessible resources, and no background service
worker. The extension ships no analytics, no remote fonts, and no third-party
scripts. It makes **no network requests** until the user explicitly connects a
server in Settings → Server sync or Onboarding → Join account; those requests go
only to the server URL entered, using the same client as the web app
(`web/src/sync.ts`). The sync record in `chrome.storage.local`
(`bearwarden.sync`) contains only the server URL, email, and local-id to
server-cipher-id mapping; bearer tokens stay in memory. `content.js` is
injected only into the current tab when the popup opens and is guarded so it
registers its listener once per page.

The extension page CSP is:

```
script-src 'self' 'wasm-unsafe-eval'; object-src 'self'; base-uri 'none'; form-action 'none'
```

`'wasm-unsafe-eval'` is required to instantiate the bundled WASM module; there
is no `'unsafe-eval'`, no inline script, and no remote script allowance.

## Autofill security model

1. The popup queries the active tab with `chrome.tabs.query` (allowed by
   `activeTab`) and derives the page host from the browser's tab URL, not from
   anything the page reports.
2. A login matches only if its saved host equals the page host after stripping a
   leading `www.` and trailing dot, or if the page host is a **subdomain of the
   saved host**. Matching never widens a specific saved host to a parent or
   shared suffix: a login saved for `accounts.google.com` does not match
   `mail.google.com`, and `alice.github.io` does not match `bob.github.io`.
   Non-`http(s)` pages (browser pages, `file:`, `javascript:`, extension pages)
   never match.
3. Only when the user clicks **Autofill** (or a matching row's **Fill** button)
   does the popup read the decrypted login and send username, password, and a
   fresh TOTP code to the content script in that tab. The content script only
   fills fields in response to that message; it never reads or returns field
   values or page content.
4. The content script prefers a visible `autocomplete="current-password"`
   password field over `new-password` fields, picks the nearest preceding
   username/email field, uses the native `HTMLInputElement.prototype.value`
   setter plus `input`/`change` events so framework-controlled forms notice the
   change, and focuses the filled field.
5. Filling is top-frame only. Cross-origin login iframes, shadow DOM forms,
   multi-page logins that replace the username field with a password field on
   the next screen, and pages that intentionally reject scripted input are not
   supported; use copy/paste in those cases.

The extension never auto-submits a form.

## Tests

- `node scripts/test-extension.mjs` (9 checks, offline) validates the built
  manifest and CSP, least-privilege permission list (including the optional
  single-origin server permission), PNG icons, local-only popup asset wiring and
  WASM presence, content-script static safety, URL matching rules (including
  shared-suffix and parent-domain rejection), the storage wrapper with sync
  state, and the per-origin permission helper.
- `./scripts/dev-check.sh` and the CI `web` job build the extension and run the
  same checks when `extension/node_modules` is present.

The automated checks do not launch a Chromium browser. Manual verification on a
desktop Chromium browser should cover:

1. Load `extension/dist`, open the popup, create a 12+ character vault, close
   and reopen the popup, and confirm it is locked with the right item count.
2. Unlock with a wrong password (rejected) and the right password (unlocked).
3. Add a login for the current site, fill a form on that site with one click,
   and confirm username/password/2FA fields are populated without auto-submit.
4. Open a different site and confirm the saved login is not offered for
   autofill and a cross-site fill is refused.
5. Add an `otpauth://` entry and confirm the code matches a reference
   authenticator and the progress bar resets on the period boundary.
6. Use Generator password/passphrase modes, copy, and confirm the copied value
   clears best-effort after 30 seconds.
7. Export an encrypted backup, erase the vault, restore the backup, and unlock;
   confirm a wrong backup password leaves the vault untouched.
8. Change auto-lock to 1 minute, wait unlocked without interaction, and confirm
   the vault locks.
9. Reload an HTTP page whose content script was already injected and confirm
   autofill still works once (guard prevents duplicate listeners).
10. Settings → Server sync: connect to a local Vaultwarden server, confirm the
    Chrome permission prompt names only that origin, push a change, pull from a
    second client, then disconnect and confirm the local vault remains and the
    origin permission is removed (`chrome://extensions` → site access).

## Limitations (current)

- **No passkeys, save-on-submit prompt, importers, password-health panel, or
  native messaging in the extension yet.** Import, sharing, and the health panel
  stay in the web/CLI clients (the shared health rules are in
  `web/src/health.ts`); the extension can join/sync a server account or open an
  encrypted backup.
- **Sync is one-way push/pull** without delete propagation or conflict merging,
  same as the web client. Joining from Settings replaces the local vault with
  the server account.
- **No Firefox package tested yet**; the manifest targets Chromium MV3 120+.
  `chrome.*` callbacks are used for tab messaging, but the build and checks are
  Chromium-focused.
- **No store listing or signing**: load unpacked for now.
- **No native browser integration for other devices** (desktop/mobile clients
  are later phases).
- **Single-browser storage**: backups are the only way to move the vault
  between browsers or profiles.
- Front-end strings are English only. Accessibility was designed in (labels,
  focus rings, semantic roles, live regions, reduced-motion support) but has not
  had a dedicated screen-reader audit.
- The extension shares the unaudited Rust core; see the repository status note.
