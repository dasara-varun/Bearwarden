# Service level and support policy (plan)

> **Draft targeting, not a current commitment.** Bearwarden Cloud is pre-alpha
> and has no public paid service or SLA at this time. This document records the
> intended support/availability targets and exclusions so pricing, status page,
> and contracts stay consistent before launch. Legal review is required; no
> service credits are offered until a launch announcement says otherwise.

## Availability targets

| Plan | Monthly uptime target | Support channel | Initial response target |
|---|---|---|---|
| Free | Best effort, no SLA | Community (repository issues/discussions) | Best effort |
| Pro | 99.9% | Email support | 2 business days |
| Family | 99.9% | Email support | 2 business days |
| Team | 99.95% | Email + shared channel/onboarding | 1 business day (P1: 4 business hours) |
| Enterprise | Negotiated (default 99.95%) | Dedicated contact, order form | Per contract |

Uptime is measured monthly at the edge for authenticated vault API requests
(`/api/*`, `/identity/*`), excluding scheduled maintenance announced at least
48 hours in advance, force majeure, customer-side network/device issues,
third-party identity providers, and requests rejected with 4xx (including rate
limits).

## Severity definitions

- **P1**: service unavailable or vault sync failing for many tenants, data
  integrity risk, or confirmed security incident.
- **P2**: degraded performance or a major feature unavailable for a tenant
  segment, or a single tenant blocked.
- **P3**: minor feature issue with a workaround.
- **P4**: question or cosmetic issue.

## Status and incident communication

- Public status page planned at `status.bearwarden.example` (placeholder; not
  yet live) with component status: Edge/Web, Identity/Auth, Sync API, Hosted
  control plane, Billing checkout.
- During P1/P2, post an initial status update within 30 minutes of detection,
  updates at least every 60 minutes, and a post-incident report within 5
  business days for P1 incidents (what happened, impact, timeline, root cause,
  remediation). See `docs/operations.md` for the internal runbook.
- Security incidents follow the disclosure policy in `SECURITY.md` and
  `docs/security/advisory-policy.md`.

## Backups and recovery targets

- Encrypted off-site backups with restore drills (see `docs/operations.md`).
- Target RPO ≤ 24 hours (more frequent for Enterprise by contract).
- Target RTO ≤ 8 hours for self-contained single-cell outages; dependency on
  DNS/TLS and cloud provider recovery may extend this.
- Because vaults are end-to-end encrypted, loss of a customer's master password
  cannot be remediated by support; account recovery is limited to access to
  encrypted data, not decryption.

## Maintenance

- Planned maintenance windows: typically low-traffic UTC hours on weekdays,
  with at least 48 hours' notice for any expected interruption. Rolling
  upgrades without downtime are preferred.
- Emergency maintenance may occur without notice for active security threats;
  notify affected customers promptly.

## Service credits (draft)

For paid plans, if monthly uptime falls below the target:
99.0–99.9%: 10% of that month's fee; 95.0–99.0%: 25%; below 95.0%: 50%.
Credits must be requested within 30 days, are applied to future invoices, and
are the sole remedy for availability failures, subject to mandatory law. This
is a draft and must align with the final Terms of Service and legal review.

## Exclusions

- Customer-side misconfiguration, unsupported devices/browsers, self-hosted
  deployments, and third-party internet/cloud providers.
- IdP outages when SSO is enabled (the identity provider is a third party;
  break-glass admin access follows `docs/sso.md`).
- Beta/preview features marked as such and the pre-alpha period.
- Free plan and self-hosted deployments (community support, no SLA).
