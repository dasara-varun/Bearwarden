# Browser checks

These are manual fixtures for exercising the web client end to end. They are not
run by CI; automated coverage of the vault logic lives in the Rust and WASM
suites.

- `fixtures/bitwarden-import.json` — a Bitwarden export with one duplicate, one
  new login (with TOTP), and a secure note that import must skip.

Suggested pass on `npm run preview`:

1. Create a vault, reload, and confirm the lock screen shows the item count.
2. Unlock with a wrong password, then the right one.
3. Add a login, generate its password, and add an `otpauth://` URI.
4. Settings → Import the fixture with "skip existing" enabled: expect
   "Added 1, skipped 2".
5. Settings → Export (type `EXPORT`) and check the plaintext contents.
6. Edit, search, and delete an item.
7. Settings → Encrypted backup, lock, restore the file, and unlock again.
8. Switch theme, press `Ctrl+Shift+L`, and unlock.
