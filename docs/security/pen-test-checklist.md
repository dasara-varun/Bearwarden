# Penetration test checklist

Scope: Bearwarden Cloud control plane, hosted cell edge (Caddy + Vaultwarden),
web client, and browser extension. Self-host stacks are in scope where they use
the provided Compose/Helm/Caddy assets. Desktop/mobile shells are out of scope
until compiled.

> Status: checklist only. No third-party penetration test has been performed or
> funded. Use it as the internal self-test checklist alongside the free tools in
> [`zero-budget-testing.md`](zero-budget-testing.md), and record results in
> [`self-assessment.md`](self-assessment.md). Use test accounts and
> non-production data only.

## Authentication and authorization

- [ ] Signup: slug/email validation, duplicate handling, enumeration resistance,
      rate limiting per IP (`429` + `Retry-After`), no secrets in responses/logs.
- [ ] API keys: one-time display, hashed at rest, revoked immediately on
      rotation, suspended tenants get `403`, deleted tenant keys fail `401`.
- [ ] Admin routes: unset `CONTROL_PLANE_ADMIN_TOKEN` returns `403`; wrong token
      is rejected with timing-safe comparison; token is not accepted via query
      string or cookies; no admin route reachable through tenant API.
- [ ] Vaultwarden identity: PBKDF2 auth hash, account lockout/rate limits, no
      raw password in request logs, WebAuthn/2FA behavior unchanged from
      upstream, classic account keys rejected by clients fail-closed.
- [ ] Session/tokens: tokens only in memory in web/extension; no token in URLs,
      localStorage/IndexedDB/chrome.storage, logs, or error toasts.
- [ ] Stripe webhook: unsigned, wrong HMAC, stale timestamp (>300 s), duplicate
      event id, reordered events, unknown event types, oversized body, plan
      metadata tampering from an authenticated tenant.
- [ ] Checkout: cannot buy add-ons/features not allowed on plan; cannot set
      custom seats/prices from the client; success/cancel redirects do not grant
      entitlements without a verified webhook.

## Tenant isolation and data handling

- [ ] Tenant A cannot read, update, export, delete, or infer Tenant B metadata
      through `/v1/*` or admin misconfiguration; IDs are checked against the
      authenticated tenant.
- [ ] `DELETE /v1/tenant` requires exact slug confirmation; receipt says
      `cellCleanupRequired`; PII/API keys/Stripe ids removed; audit details
      scrubbed.
- [ ] `GET /v1/export` includes only the caller's data.
- [ ] `/v1/audit` returns `403` on Free/Pro/Family and only own events on Team+.
- [ ] Quota accounting: negative/overflow/huge bytes, repeated reports, overage
      audit event; add-on caps and Free rejection enforced server-side.
- [ ] S3/local storage config never leaks credentials through `/v1/me`,
      errors, metrics, or logs.

## Web client and extension

- [ ] CSP blocks inline/remote scripts; only `wasm-unsafe-eval` allowed for
      WASM; `connect-src` contacts only same-origin/configured server and
      opt-in HIBP on explicit click.
- [ ] Extension permissions: no install-time host permissions; connecting a
      server prompts only for that origin; disconnect/erase removes it; no
      background service worker/network activity.
- [ ] Autofill matching: only exact host or subdomain of saved host; no parent
      domain widening; `www.` normalization; shared-suffix hosts (`evil-example.com`
      vs `example.com`) rejected; `javascript:`/data URLs rejected.
- [ ] Content script: injected on demand via `activeTab`, guarded against
      duplicate listeners, no eval/storage/network; hostile page cannot read
      credentials or trigger autofill on a mismatched host.
- [ ] XSS/injection: item names/usernames/URLs/notes are rendered as text;
      external links use safe schemes; importers cannot inject HTML/JS or path
      traversal via ZIP entries/output names.
- [ ] Malformed/oversized vaults, huge imports, truncated ZIPs, XML bombs/entity
      expansion, deeply nested JSON never hang or crash the UI; quotas/timeouts
      behave.
- [ ] Backup/restore and export require confirmation; exported plaintext warns;
      no plaintext in service worker caches or browser storage.
- [ ] Password health: HIBP requests only on click, only 5-char SHA-1 prefix,
      `Add-Padding`, no results persisted, offline/error handling safe.

## Hosted edge and self-host deployment

- [ ] Caddy: TLS 1.3/hybrid group verified with `scripts/verify-tls.sh` where
      supported; no TLS 1.0/1.1; HSTS; security headers; HTTP→HTTPS redirect;
      no directory listing or admin exposure unintended.
- [ ] Compose/Helm: only intended ports published; server non-root, read-only
      rootfs, dropped capabilities, no-new-privileges; data dir 0700; `.env`
      0600; admin token strong and not default.
- [ ] Vaultwarden admin panel protected; signups can be disabled; `/admin`
      token not logged; backup files not world-readable; attachments/sends
      disabled by default.
- [ ] Control-plane Compose/systemd: bound to loopback/private network,
      read-only rootfs, tmpfs, env placeholders not default secrets, SQLite/data
      permissions, health endpoints.
- [ ] SSRF: webhook/outbound integration (when implemented) blocks loopback,
      link-local, metadata IPs, redirects, DNS rebinding; delivered events
      contain no vault content.
- [ ] DoS: request body limits, header limits, slowloris protection at proxy,
      rate limits at edge for `/v1/signup`, `/v1/checkout`, `/identity/*`,
      `/webhooks/stripe`.
- [ ] Backups: restore drill passes; backups encrypted off-site; retention
      deletion verified; secrets not in backup filenames/logs.
- [ ] Logs: no vault plaintext, passwords, tokens, auth headers, or full
      request bodies; log rotation works.

## Supply chain and release

- [ ] `cargo deny check` / `npm audit` status reviewed and documented.
- [ ] Lockfiles pinned; CI uses locked installs; release artifacts signed with
      checksums and SBOM.
- [ ] WASM bundle matches source commit; no unexpected network endpoints in
      built JS/CSS/manifest.
- [ ] GitHub Actions: least-privilege permissions, pinned actions or reviewed
      tags, no secrets exposed to pull_request_target.

## Reporting

Record for each finding: severity (CVSS or qualitative), affected commit,
component, reproduction, impact, evidence, remediation, and retest result.
Critical/high findings block public launch and require a re-test before the
pre-alpha label is removed.
