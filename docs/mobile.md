# Mobile client architecture and security

This document covers the React Native + UniFFI mobile client scaffold in
`apps/mobile/`. Read the honest status first:

> **Scaffold only.** Screens and native security references are checked in, but
> the app has not been compiled, signed, or run on a device. Release gating
> items are listed at the end.

## Architecture

```
React Native screens (TypeScript)
    │  apps/mobile/src/native/bearwarden.ts (generated UniFFI bindings)
    ▼
bearwarden-mobile-core (Rust cdylib/staticlib via UniFFI)
    ▼
bearwarden-vault ──► bearwarden-core (Argon2id, AES-256-GCM, hybrid PQC, TOTP)
    ▼
App-private encrypted storage (Keychain/Keystore-backed)
```

- **One crypto implementation.** Mobile links the same native Rust crates as the
  CLI (`bearwarden-core`, `bearwarden-vault`) through UniFFI. JavaScript never
  implements key derivation or encryption.
- **UniFFI façade** (`apps/mobile/rust/src/lib.rs`): `MobileVault` create/unlock
  /lock/add/list/get/health. `KdfParams::generate_mobile()` selects the
  lower-memory Argon2 profile for phones; desktop/web keep the standard profile.
- **Storage**: the encrypted `vault.json` document and the `sync` mapping (server
  URL, email, local→server id map) are the only persisted vault data. Master
  passwords, derived keys, and bearer tokens are memory-only.
- **Sync**: same Vaultwarden PBKDF2 auth + opaque v2 cipher blobs as web/CLI;
  the shared sync client is `web/src/sync.ts` in JS clients and equivalent Rust
  in native clients. Server URLs default to HTTPS.
- **Emergency access**: `bearwarden-core::EmergencyGrant` is available to the
  native crate; UI is a follow-up.

## Five-tab navigation

1. **Vault** — unlock/create, search, list, item detail, add/edit/delete,
   autofill integration where the OS allows it.
2. **Generator** — password (12–64 chars) and passphrase generation via the
   Rust core.
3. **Health** — local weak/reuse checks and opt-in HIBP k-anonymity breach
   check (`docs/health.md`).
4. **Sharing** — public identity export, encrypted `bearwarden-share` bundles,
   org-key item decryption.
5. **Settings** — auto-lock (1/5/15/30 min, default 5), biometric quick-unlock,
   sync server, emergency access, export/backup, remote/local wipe, about.

## Platform security controls

### Android

- `FLAG_SECURE` on the vault activity blocks screenshots, screen recording, and
  recent-apps thumbnails (`apps/mobile/security/AndroidSecurity.kt`).
- Third-party keyboard detection warns before master-password entry; the
  system keyboard is recommended. Do not block custom keyboards outright unless
  the UX is reviewed.
- Biometric quick-unlock: Keystore key with
  `setUserAuthenticationRequired(true)` (strong biometric class where
  available) wraps the account key; new biometric enrollment invalidates it,
  falling back to the master password. Never store the master password.
- Backup: set `android:allowBackup="false"` and exclude vault storage and
  Keystore-wrapped keys from auto-backup / device transfer.
- Network security config: cleartext disabled; TLS only; optional certificate
  pinning with rotation pins.

### iOS

- Hide vault UI in the app switcher (`applicationWillResignActive`) and when
  `UIScreen.main.isCaptured` indicates screen recording or mirroring.
- Keychain items use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (no iCloud
  backup of vault keys).
- Biometric quick-unlock: `SecAccessControl` with `.biometryCurrentSet` or
  `.userPresence` protects a device key wrapping the account key; fall back to
  master password when biometrics change or lock out.
- Disable sensitive pasteboard persistence: clear clipboard after a short
  timeout; set `UIPasteboard` options to avoid universal clipboard where
  possible for passwords.
- App Transport Security with TLS 1.2+ (prefer TLS 1.3); no arbitrary loads.

### Cross-platform

- **Remote wipe**: user-initiated local wipe clears encrypted vault, sync
  mapping, cached tokens, biometric device key, and clipboard. A server-side
  "sign out all devices" revocation flow is a server enhancement; wiping a
  lost device cannot be guaranteed unless a push/remote-management mechanism is
  added, so describe it accurately as remote sign-out + local wipe on next
  launch when implemented.
- **Certificate pinning**: pin leaf/intermediate SPKI SHA-256 with at least two
  pins (current + next key) and overlap during rotation; never fail open on
  pin mismatch. Pin sets are configuration per environment, and self-hosters
  may leave pinning off by default because they control their own CA.
- **Auto-lock**: on backgrounding, after 1/5/15/30 minutes, and on device lock.
  Screenshot protection engages immediately on backgrounding.

## Threat model notes

| Threat | Control |
|---|---|
| Lost/stolen unlocked device | Auto-lock, screen-capture protection, biometric/device lock, encrypted at-rest vault |
| Malicious keyboard logging master password | Trusted keyboard warning; secure input fields |
| Network attacker / MITM | TLS 1.3 with hybrid `X25519MLKEM768` where supported, optional pinning, zero-knowledge envelopes |
| Server compromise | Only opaque v2 ciphertext and wrapped keys stored server-side |
| Malicious backup extraction | Vault is encrypted; biometric key excluded from backups |
| Shoulder surfing / screenshots | `FLAG_SECURE`, iOS capture shield, masked password fields |

## Release checklist (external toolchains required)

- [ ] Build `bearwarden-mobile-core` for Android ABIs (`arm64-v8a`,
      `armeabi-v7a`, `x86_64`) and iOS (`aarch64-apple-ios`, simulator), with
      generated Kotlin/Swift bindings committed or built in CI.
- [ ] Wire secure storage, biometrics, and screen protection into the native
      project templates; test on physical devices.
- [ ] Verify app-switcher snapshots show no vault content.
- [ ] Verify master password is never logged, persisted, or included in crash
      reports; strip crash reporting or disable it for vault views.
- [ ] Complete store listings (`docs/store-listings.md`), privacy/data-safety
      forms, export compliance, and beta distribution plan
      (`docs/beta-program.md`).
- [ ] Independent review of native code and the UniFFI boundary.
