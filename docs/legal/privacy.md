# Bearwarden Cloud Privacy Policy (DRAFT)

> **DRAFT — not legal advice.** Last updated: 2026-12-20. This template must be
> reviewed by qualified counsel in the operator's jurisdiction and completed
> with the legal entity name, address, contact email, and region before launch.

## Who we are

Bearwarden Cloud is operated by **\[LEGAL ENTITY\]**, **\[ADDRESS\]**
("Bearwarden", "we"). Contact for privacy requests: **\[PRIVACY EMAIL\]**.
EU/UK representative (if applicable): **\[REPRESENTATIVE\]**.

## What we process

- **Account data**: email address, tenant slug, plan, seat count, API key
  hashes, and Stripe customer/subscription identifiers.
- **Billing data**: handled by Stripe. We do not receive or store full card
  numbers.
- **Vault data**: encrypted ciphertext blobs and wrapped key envelopes. We do
  not receive your master password, derived keys, or plaintext item contents.
  Because encryption is end-to-end, we cannot read your vault or recover your
  master password.
- **Operational logs**: request method, path, status code, IP address, and
  timestamp, retained for security and reliability. We do not log vault
  contents or bearer tokens in production.
- **Support communications**: messages you send us.

We do not sell personal information and do not use third-party advertising
trackers in the vault applications.

## Purposes and legal bases

| Purpose | Legal basis (GDPR) |
|---|---|
| Provide and secure the vault service | Performance of a contract (Art. 6(1)(b)) |
| Process payments and prevent fraud | Contract; legitimate interests (Art. 6(1)(f)) |
| Maintain logs, backups, and incident response | Legitimate interests; legal obligations |
| Send service and security emails | Contract; legal obligations |
| Respond to privacy requests | Legal obligation (Art. 6(1)(c)) |

## Processors

We use the following categories of subprocessors: cloud hosting (cell and
control-plane compute), object storage, email delivery, payment processing
(Stripe), error/monitoring, and support tooling. A current list is available at
**\[SUBPROCESSOR URL\]** or on request. We enter data processing agreements with
processors and require equivalent protection.

## Retention

- Active account data: while your account exists.
- Encrypted vault data: deleted within 30 days after account deletion (backups
  roll off within 35 days).
- Deletion tombstone (`deleted+<id>@invalid`, id, timestamps): 90 days.
- Audit events: 1 year for Team/Enterprise, 90 days otherwise.
- Logs: 30 days.
- Billing records: as required by tax and accounting law and Stripe's settings.

## Your rights

Depending on your location (GDPR/UK GDPR, CCPA/CPRA, and similar laws), you may
request access, correction, export, deletion, restriction, or objection, and
you may lodge a complaint with a supervisory authority. You can export vault
data directly from the app at any time, delete your tenant via
`DELETE /v1/tenant`, or contact **\[PRIVACY EMAIL\]**. We respond within the
time required by law (generally 30 days under GDPR; 45 days under CCPA).

## Security

Vault data is encrypted on your device with Argon2id and AES-256-GCM; sharing
and key exchange use hybrid X25519 + ML-KEM-768. Transport uses TLS 1.3 with
hybrid post-quantum key exchange where supported. No system is perfectly secure;
see our **\[SECURITY PAGE\]** for disclosure contact and audit status.

## International transfers

Where data leaves the EEA/UK, we rely on **\[SCCs / adequacy decision\]**.
Contact **\[PRIVACY EMAIL\]** for a copy.

## Changes

We will post material changes here and notify account holders by email before
they take effect. **\[EFFECTIVE DATE\]**.
