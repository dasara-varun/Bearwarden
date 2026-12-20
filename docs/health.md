# Password health and breach checks

Bearwarden's password health view is **local-first**. It runs entirely in the
client over the unlocked vault, with an optional breach check that uses the
Have I Been Pwned (HIBP) k-anonymity range API.

## Location

- Web: the **Password health** button in the vault sidebar footer opens the
  Password health dialog (`web/src/HealthPanel.tsx`, logic in
  `web/src/health.ts`).
- CLI: `bearwarden health` prints weak items, reused-password groups, and a
  summary line. It is offline only (no network requests).
- Extension: not yet exposed in the popup; the web/CLI checks share the same
  heuristics.

## Local checks (no network)

| Check | Rule |
|---|---|
| Missing password | Empty password field |
| Very short | Under 8 characters |
| Short | Under 12 characters |
| Common/guessable prefix | Starts with values such as `password`, `123456`, `qwerty`, `letmein`, `welcome`, `admin`, … |
| Predictive sequence | Starts with `0123456789`, `abcdefghijklmnopqrstuvwxyz`, `qwertyuiop`, `asdfghjkl`, `zxcvbnm`, `1q2w3e4r`, … |
| Low variety | 4+ characters with at most `max(2, floor(length / 4))` unique characters |
| Single repeated character | All characters identical |

Reuse is reported by grouping items with identical non-empty passwords. The
dialog lists weak items with reasons and reused groups; clicking an item opens
it in the vault. Nothing is written to disk, logged, or measured.

## Breach check (opt-in, k-anonymity)

The breach button is the only health feature that makes a network request, and
it runs only when clicked:

1. The client computes SHA-1 of each unique saved password **in the browser**
   using WebCrypto.
2. It sends only the first 5 hex characters of the hash to
   `GET https://api.pwnedpasswords.com/range/<prefix>` with the
   `Add-Padding: true` header (the HIBP padding feature blunts response-size
   analysis).
3. The response is a list of `SUFFIX:COUNT` pairs for every hash sharing that
   prefix. The client matches the remaining 35 hex characters locally.
4. Prefix responses are cached for the current dialog session only. No password
   or full hash is sent, and no result is persisted.

Failures (offline, non-200, CSP block) show an inline error and leave local
results intact. Requests are same-origin policy controlled: the bundled Caddy
edge allows `connect-src 'self' https://api.pwnedpasswords.com`; a self-hoster
whose CSP omits that origin simply gets the local checks.

### Privacy notes

- HIBP learns a 5-hex-character bucket (about 1 in 1 million of the hash space)
  and your IP address, not your password or full hash. This is the published
  HIBP k-anonymity model.
- The request only happens on explicit user action. There is no background
  call, telemetry, or automatic check on unlock.
- The breach check does not send passwords to Bearwarden Cloud or your own
  server; the control plane and Vaultwarden cells never see it.

## Testing

`node scripts/test-health.mjs` bundles `web/src/health.ts` with esbuild and
checks weak-password rules, reuse grouping, SHA-1 vectors, range parsing
(including padded zero-count entries), request shape (only 5-char prefix,
`Add-Padding` header, no password in URLs), and error handling with a mocked
`fetch`. It runs offline in `scripts/dev-check.sh` and CI.
