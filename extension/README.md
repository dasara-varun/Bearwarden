# Bearwarden browser extension

Manifest V3 popup extension for Chromium browsers: offline vault, autofill,
TOTP, generator, and encrypted backups on the shared Bearwarden Rust/WASM core.

```bash
npm install
npm run build        # outputs the unpacked extension to dist/
node ../scripts/test-extension.mjs
```

Load `extension/dist` from `chrome://extensions` with Developer mode enabled
(**Load unpacked**). See [`../docs/extension.md`](../docs/extension.md) for the
architecture, permission model, autofill security rules, manual test checklist,
and current limitations.
