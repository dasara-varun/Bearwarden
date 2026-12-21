# Bug bounty and disclosure policy (zero-budget status)

> **Status: no paid bounty program.** Bearwarden is an unfunded hobby project;
> there is no bounty platform, prize pool, or payout promise. `SECURITY.md` and
> `docs/security/advisory-policy.md` define the current no-payout coordinated
> disclosure process. The scope and reward table below is kept only as an
> optional blueprint if funding ever becomes available — it is **not** an offer
> and must not be advertised as one.

## Current no-payout process

- Report privately per `SECURITY.md` (GitHub private vulnerability reporting or
  the published contact).
- Valid reports receive acknowledgement, triage, a fix/mitigation, and public
  credit/hall of fame unless anonymity is requested.
- Safe harbor applies to good-faith research within the scope below.
- No monetary payment is offered or implied.

## Scope

In scope (production service and latest release binaries/source):

- `crates/bearwarden-core` cryptography, AAD/domain separation, key wrapping,
  identity signatures, TOTP, generator, emergency access, rotation, sharing.
- `crates/bearwarden-vault` storage, importers, exporters, share bundles.
- `crates/bearwarden-api`, `web/`, `extension/` sync, auth, CSP, permissions,
  autofill, health breach check.
- Hosted control plane (`services/control-plane/`): auth, API keys, Stripe
  webhook verification, tenant isolation, rate limiting, quota enforcement,
  GDPR export/erasure, admin authorization.
- Hosted edge and self-host artifacts (`deploy/`), including Caddy config,
  Compose/Helm/systemd hardening, backup/restore scripts.
- Desktop/mobile shells once compiled and released for beta.

Out of scope:

- Findings requiring a compromised device, unlocked vault, or malicious
  browser extension with existing permissions.
- Social engineering, phishing, physical access, DoS by volume without a
  bypass, missing best-practice headers without exploit impact, automated
  scanner output without a proof of concept.
- Issues in third-party dependencies already publicly disclosed and not
  exploitable in Bearwarden; report upstream first.
- Self-hosted deployments misconfigured by the operator (e.g., exposed admin
  token, disabled TLS, public database port).
- Do not test against other tenants' data, send spam/phishing, or run
  destructive tests. Use test accounts and report suspected data exposure
  immediately without further access.

## Reward ranges (optional future blueprint — not offered)

| Severity | Examples | Planned reward |
|---|---|---|
| Critical | Remote plaintext/key recovery, authentication bypass to another tenant's vault, RCE on edge/control plane, signature/verification bypass, master-password verification bypass | $3,000–$5,000+ |
| High | Stored XSS in web/extension vault UI, permission bypass exposing credentials to a page, CSRF leading to account takeover, control-plane privilege escalation, webhook forgery with entitlement impact, auth hash leakage | $1,000–$3,000 |
| Medium | Limited info disclosure of metadata, rate-limit bypass enabling abuse, SSRF with limited impact, CSP bypass not yielding secrets, audit/erasure gap | $300–$1,000 |
| Low | Defense-in-depth issues, minor header/configuration weaknesses, documentation of risky defaults | $100–$300 (or swag/credit) |
| Informational | Best-practice suggestions with no security impact | Recognition |

Final amounts depend on exploitability, data sensitivity, and report quality.
Cryptographic flaws that break the threat model are treated as critical even
if hard to exploit. Duplicate reports are credited to the first complete
report. Decisions are final at the maintainers' discretion; no payment obligation
exists until the program is formally launched with published terms and a funded
pool.

## Process

1. Report privately via the channel published in `SECURITY.md` (or the bounty
   platform when live). Encrypt sensitive PoCs if a key is published.
2. Acknowledgement within 3 business days; initial triage/severity within 10
   business days.
3. Good-faith research safe harbor applies while following this policy; avoid
   privacy violations, service disruption, and data exfiltration beyond the
   minimum needed to prove impact.
4. Coordinated disclosure: 90 days from report (or earlier by agreement) for
   public write-up after a fix is deployed. We will credit researchers unless
   anonymity is requested.
5. Payouts via the bounty platform after verification and any required tax
   forms. Critical findings block public launch.

## Duplicates and handling

- Duplicates are judged by first complete report with a reproducible PoC.
- Findings in code copied from upstream Vaultwarden may be forwarded upstream;
  reward eligibility for novel Bearwarden-specific impact only.
- We may decline reports that rely on intentionally documented limitations
  (pre-alpha status, advisory emergency-access delay offline, design-only
  features not yet implemented).

## Future paid-program readiness (not planned without funding)

- [ ] Independent audit complete and critical/high fixed (unfunded; not
      required for the source-available pre-alpha/beta, and never implied).
- [ ] Funded bounty pool and platform/program page live.
- [ ] Published legal terms, tax handling, and safe-harbor language.
- [ ] Triage rota and internal SLA defined.

For the zero-budget process that is actually used, see
[`zero-budget-testing.md`](zero-budget-testing.md).
