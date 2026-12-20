# Beta program plan

> Status: plan only. No beta cohort, waitlist, or recruitment is active yet.
> Launching a beta requires the audit and operational gates in
> `docs/launch-checklist.md`.

## Objectives

- Validate onboarding, sync reliability, import/export, and premium flows with
  real (non-critical) vaults.
- Exercise hosted provisioning, billing webhooks, support, incident response,
  and backup restore drills under realistic load.
- Collect structured feedback on the simple UI, extension sync/autofill, health
  checks, and migration friction—without collecting vault plaintext, master
  passwords, or item contents.

## Cohorts

| Phase | Size | Profile | Duration | Focus |
|---|---|---|---|---|
| Private alpha | 25–50 | Maintainers, contributors, security reviewers, self-hosters | 4 weeks | Core flows, crashes, sync, imports, self-host install script |
| Closed beta | 200–500 | Waitlist split: non-technical consumers, families, small teams, self-hosters | 8 weeks | Onboarding, paid checkout in Stripe test mode then live, support load, extension sync, migration |
| Public beta (labeled) | Open with caps | General public; Free tier + paid plans | ≥8 weeks before v1.0 | Scale, abuse, billing, reliability, documentation |

## Recruitment and consent

- Waitlist form (hosted separately from the vault app to keep apps tracker-free)
  collects email, intended use (personal/family/team/self-host), platform, and
  consent to beta terms. Keep minimal; delete after cohort close per retention.
- Beta terms: pre-release software, no SLA unless explicitly stated, may require
  independent backups, feedback license for submitted ideas, confidentiality
  expectations for security issues.
- Security researchers: coordinate via `SECURITY.md`; do not test on other
  participants' accounts.

## Feedback channels

- In-app feedback link (opens support email/form; never auto-attaches vault
  contents or logs containing secrets).
- Short survey at day 1 and day 14: install friction, import success, sync
  issues, missing features, trust/understanding of zero-knowledge, willingness
  to pay.
- Optional diagnostic export that shows only non-sensitive metadata (app
  version, browser, item count bucket, error codes) after user review; never
  plaintext or tokens.
- Issue tracker with a `beta` label for bugs; security reports stay private.

## Instrumentation and privacy

- No analytics SDKs or third-party trackers in vault clients. Product metrics
  come from server-side aggregates (signup counts, sync success/error rates,
  checkout conversion) and voluntary surveys.
- Do not log vault item names, URLs, usernames, passwords, tokens, or key
  material from beta accounts.
- Support access is limited; never ask a beta tester for their master password.
  Ask for screenshots with data redacted or an encrypted diagnostic bundle.

## Operations for beta

- Hosted control plane + per-tenant cells (deployment-specific) with backups and
  restore drills completed; status page live.
- Stripe test mode for first cohort, live mode only after tax/receipt settings
  and refund process are confirmed.
- Support rota with documented response targets (`docs/sla.md`), incident
  runbook (`docs/operations.md`), and rollback plan for client/server releases.
- Extension distributed as unpacked build initially; store listings after
  review criteria in `docs/store-listings.md` are met.

## Exit criteria to public launch

- No open critical/high audit or pen-test findings; remediation verified.
- Sync/restore success rate and crash-free sessions meet targets for two
  consecutive weeks; support ticket volume within rota capacity.
- Backup restore drill passed; billing refund and cancellation flows tested.
- Launch checklist (`docs/launch-checklist.md`) items checked or explicitly
  waived with owner and date.
- Legal counsel approved Terms, Privacy, DPA, and refund policy; real company,
  address, and contact placeholders filled.
- Pricing/site/status pages live and monitoring/alerts configured.
