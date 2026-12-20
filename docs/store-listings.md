# Store listing drafts

> Status: drafts for future submission. The extension, desktop, and mobile
> apps are not published on any store or marketplace. Screenshots must be
> captured from real builds; no listing assets are fabricated here.

## Browser extension (Chrome Web Store, MV3)

**Name:** Bearwarden — Post-quantum password manager

**Short description (≤132 chars):**  
Zero-knowledge password vault with hybrid post-quantum encryption. Offline-first; server sync is optional.

**Category:** Productivity → Privacy & Security

**Permissions justification (required by review):**

- `storage`, `unlimitedStorage`: store the encrypted vault document and sync
  mapping locally; large vaults need no quota cap. No plaintext secrets stored.
- `activeTab`: read the current tab's URL only after the user clicks the
  toolbar icon, to match saved logins to the site.
- `scripting`: inject the bundled `content.js` into the active tab on demand to
  fill credentials after the user clicks Autofill.
- Optional host permission (`https://*/*`, `http://localhost/*`,
  `http://127.0.0.1/*`): requested at runtime for one server origin when the
  user connects a Vaultwarden/Bearwarden server. No host permissions are
  granted at install; disconnecting or erasing removes the permission.

**Single purpose statement:** Provide a local, encrypted password vault with
site-aware autofill and optional encrypted synchronization to a user-chosen
server.

**Data use disclosures:** The extension does not collect or sell browsing data.
Vault data stays encrypted on-device except when the user connects a server (to
that server) or explicitly clicks the opt-in breach check (only a 5-character
SHA-1 prefix goes to Have I Been Pwned). No analytics, no remote code, no
advertising. (If a future version adds health checks in the extension, update
this disclosure.)

**Privacy policy URL placeholder:** `https://bearwarden.example/privacy`

**Screenshot plan (1280×800 or 640×400):**

1. Popup vault list with sample data and the lock/generator controls.
2. Autofill suggestion on a demo login page with matching host.
3. Generator with strong password and entropy estimate.
4. Settings showing auto-lock, encrypted backup, and optional Server sync with
   the per-origin permission prompt.
5. Offline/zero-knowledge graphic using `branding/logo.svg`.

**Review notes:** Explain offline-first behavior, on-demand injection (no
content script declared in manifest), strict CSP `wasm-unsafe-eval` only, and
that no network host permission exists until the user connects a server.

## Desktop (future Windows/macOS/Linux distribution)

- **Name:** Bearwarden Desktop
- **Tagline:** Your vault, encrypted with hybrid post-quantum cryptography.
- **Description:** Native desktop shell around the same open-source Rust/WASM
  vault used in the browser: offline-first, Argon2id + AES-256-GCM, hybrid
  X25519+ML-KEM-768 key wrapping, TOTP, generator, password health, optional
  sync, encrypted backups. AGPL-3.0 source available.
- **Permissions/entitlements:** Network client (user-configured server only;
  optional HIBP host); no shell/filesystem access; bundled WebView.
- **Screenshots:** vault, item detail with TOTP, generator, health, settings.
- **Not ready until:** compiled/signed bundles, OS keychain/biometric unlock,
  auto-update signing, and privacy policy live URL.

## Mobile (Google Play / Apple App Store, future)

- **Name:** Bearwarden
- **Subtitle (iOS 30 chars):** Zero-knowledge password vault
- **Short description (Play 80 chars):** Post-quantum encrypted password vault. Offline-first; sync optional.
- **Full description (draft):**  
  Bearwarden is a simple, zero-knowledge password manager built with hybrid
  post-quantum cryptography. Your master password never leaves your device.
  Generate strong passwords, auto-lock, check weak or reused passwords, share
  items with teammates, and optionally sync to your own server or Bearwarden
  Cloud. No trackers, no ads, no paywalled security features. Source code is
  open under AGPL-3.0.
- **Data safety / privacy labels (planned answers):**
  - No data collected by default; optional server sync transmits encrypted
    vault data to a user-chosen server; opt-in breach check sends only a
    5-character SHA-1 prefix to HIBP; account email if hosted signup is used.
  - Data encrypted in transit (TLS 1.3); vault encrypted at rest; users can
    request deletion via in-app account deletion (hosted) or local wipe.
  - No third-party ads/analytics SDKs.
- **Screenshots (phone/tablet):** lock screen, vault list, item detail, 5-tab
  generator/health/sharing, settings with screen-capture protection notice.
- **Not ready until:** compiled app, store review assets, privacy policy URL,
  app privacy/data-safety forms, export compliance (encryption), content rating
  questionnaires, and account-deletion URL for hosted signup.

## Common assets and compliance

- [ ] Final legal entity, privacy policy, terms, DPA, support URLs.
- [ ] Screenshots generated from real builds with fictional sample data.
- [ ] `branding/` icons exported at required store sizes (including 1024 px
      App Store icon and 512 px Play icon).
- [ ] Permission/entitlement justifications match the shipped manifest/config.
- [ ] Version/changelog and known-limitations note included in each release.
- [ ] Store review test account (if required for server features) provided with
      test-mode data only.
