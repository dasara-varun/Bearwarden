# Bearwarden mobile (React Native + UniFFI scaffold)

> **Status: scaffold.** The five-tab React Native UI, UniFFI Rust façade, and
> native security snippets are checked in, but the app has **not** been
> compiled or run on a device or simulator. This environment has no Android
> SDK/NDK, Xcode, or cached `uniffi` crate. Treat the code as the intended
> starting point and verify on real devices before any release claim.

## Structure

| Path | Purpose |
|---|---|
| `src/App.tsx` | Five-tab shell: Vault, Generator, Health, Sharing, Settings. |
| `src/screens/` | Screen scaffolds; Vault and Generator call the native façade, Health/Sharing/Settings describe the wired policy. |
| `src/native/bearwarden.ts` | Typed façade over generated UniFFI bindings (throws until bindings are generated). |
| `rust/` | Standalone crate `bearwarden-mobile-core` exposing `MobileVault` via UniFFI proc macros over `bearwarden-core`/`bearwarden-vault`. Excluded from the root Cargo workspace. |
| `security/AndroidSecurity.kt` | `FLAG_SECURE`, third-party keyboard warning, remote wipe, Keystore alias policy. |
| `security/iOSSecurity.swift` | App-switcher/recording shield, Keychain storage, biometric gate, certificate pinning hook. |
| `docs/mobile.md` | Full architecture, security model, and release checklist. |

## Generate bindings and run (external toolchain required)

1. Install Node 22+, Rust, Android Studio/NDK and/or Xcode, and
   `cargo install uniffi_bindgen` (matching `uniffi = "0.29"`).
2. Build the native library per target, for example:
   `cd rust && cargo build --release --target aarch64-linux-android`
3. Generate Kotlin/Swift bindings from `bearwarden_mobile_core` and place them
   under `src/native/generated/`.
4. Replace the stub in `src/native/bearwarden.ts` with the generated module.
5. `npm install && npm run android` or `npm run ios`.

No npm packages are installed in this repository for the mobile app, so
`npm run typecheck` is also a manual/external step.

## Security model

- **Shared core**: all key derivation, AES-256-GCM, hybrid X25519 + ML-KEM-768
  wrapping, TOTP, and vault parsing run in `bearwarden-core`/`bearwarden-vault`
  through UniFFI, never reimplemented in JavaScript.
- **Master password**: never stored. Mobile Argon2 parameters come from
  `KdfParams::generate_mobile()` (lower memory profile for phones). Biometric
  quick-unlock uses a Keystore/Keychain-protected device key that wraps the
  account key; failure falls back to the master password.
- **At rest**: only encrypted `vault.json` and sync metadata are persisted, in
  app-private storage backed by Keychain/Keystore. Tokens stay in memory.
- **Screen capture**: `FLAG_SECURE` on Android; app-switcher shield and
  recording detection on iOS.
- **Keyboard**: warn on third-party IMEs before master-password entry.
- **Transport**: TLS only; certificate pinning with overlapping rotation pins
  when sync is wired. Pin sets are app-config, not hardcoded per release.
- **Remote wipe / local wipe**: clears encrypted vault, sync metadata, cached
  tokens, and the biometric device key. It cannot and does not erase server
  backups (account deletion handles those).
- **No telemetry**: no analytics SDKs, no third-party trackers; breach check is
  opt-in HIBP k-anonymity only.

## Before shipping

- [ ] Compile and run on a physical Android and iOS device; test lock/unlock,
      rotation, backup/restore, sync, and wipe.
- [ ] Verify `FLAG_SECURE` blocks screenshots and recordings on Android; verify
      app-switcher shield on iOS.
- [ ] Verify biometric enrollment change invalidates the device key and falls
      back to master password.
- [ ] Verify certificate pinning rejects a wrong pin and accepts rotation pins.
- [ ] Complete store listings, privacy labels/data-safety form, and export
      compliance (see `docs/launch-checklist.md` and `docs/store-listings.md`).
- [ ] Independent security review of the native bindings and keystore code.
