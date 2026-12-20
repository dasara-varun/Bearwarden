# Data Processing Agreement (DRAFT)

> **DRAFT — not legal advice.** Standard controller-to-processor DPA for
> Bearwarden Cloud customers using Team/Enterprise or any paid plan where
> GDPR Art. 28 applies. Fill in placeholders and have counsel review before
> execution.

## 1. Parties

This Data Processing Agreement ("DPA") forms part of the agreement between
**\[CUSTOMER LEGAL NAME\]** ("Controller", "Customer") and **\[LEGAL ENTITY\]**
("Processor", "Bearwarden") for the Bearwarden Cloud service.

## 2. Subject matter and details of processing

| Item | Description |
|---|---|
| Nature/purpose | Hosted zero-knowledge password management and sync |
| Categories of data subjects | Controller's authorized users |
| Personal data | Account email, tenant metadata, IP/request logs, billing identifiers; vault data is encrypted client-side ciphertext that Processor cannot read |
| Special category data | None intended; Controller must not store unlawful or special-category data in plaintext metadata |
| Duration | Term of the subscription until deletion per Section 9 |

## 3. Processor obligations

1. Process personal data only to provide the service and on documented
   instructions from Controller, unless required by Union or Member State law
   (notifying Controller first unless legally prohibited).
2. Maintain appropriate technical and organizational measures under GDPR
   Art. 32, including the measures in Schedule B.
3. Ensure personnel authorized to process data are bound by confidentiality.
4. Assist Controller with data subject rights requests using the export,
   deletion, and admin endpoints described in the Privacy Policy and
   [`../gdpr.md`](../gdpr.md), taking into account the zero-knowledge design.
5. Notify Controller without undue delay and within **\[72\] hours** after
   becoming aware of a personal data breach, with available details; content of
   encrypted vault data is not readable by Processor, but account/log metadata
   may be affected.
6. Conduct a data protection impact assessment with Controller where required,
   and assist with prior consultations.
7. Not engage subprocessors without general written authorization and prior
   notice of changes (via the subprocessor list/email), allowing Controller to
   object for reasonable data protection reasons.
8. Delete or return personal data at the end of the service, per Section 9.
9. Make available information necessary to demonstrate compliance and allow
   audits per Section 5.

## 4. Subprocessors

Controller authorizes the subprocessors listed at **\[SUBPROCESSOR URL\]**.
Processor will impose data protection obligations no less protective than
this DPA by contract. Processor remains liable for subprocessors' performance.

## 5. Audits

Processor will allow Controller to inspect compliance through the latest
independent security audit report (under NDA), certifications where available,
and written responses to security questionnaires. On-site audits are available
once per year on 30 days' notice where required by law, at Controller's cost,
scoped to prevent harm to other tenants and with no access to other tenants'
encrypted data or secrets.

## 6. International transfers

Processor will use appropriate safeguards under GDPR Chapter V, such as
European Commission Standard Contractual Clauses (Module 2), an adequacy
decision, or the UK Addendum. Details: **\[TRANSFER MECHANISM\]**.

## 7. Confidentiality and security

Each party will protect the other's confidential information with at least
reasonable care. Processor's technical and organizational measures are set out
in Schedule B (summary; the full security documentation is available under
NDA).

## 8. Liability and governing law

This DPA is subject to the limitations and governing law in the Terms of
Service except where mandatory data protection law requires otherwise: **\[GOVERNING
LAW\]**.

## 9. Deletion, return, and retention

On termination, Processor deletes tenant personal data and encrypted vault data
within **\[30\] days** and backups within **\[35\] days**, except data required
by law to be retained (e.g., billing records), and certifies deletion on
written request. Controller can export vault data and control-plane metadata
before termination via the app and `GET /v1/export`. Any retained data remains
protected by this DPA.

## Schedule A — Annex I summary

- Controller: **\[CUSTOMER\]**, contact **\[DPO/CONTACT\]**, representative if
  any.
- Data subjects: authorized users of Controller.
- Data: as in Section 2.
- Purpose: password management and sync per subscription.
- Retention: per Section 9 and Privacy Policy.
- Subprocessors: **\[SUBPROCESSOR URL\]**.

## Schedule B — Technical and organizational measures

- Encryption in transit with TLS 1.3 and hybrid `X25519MLKEM768` where
  supported; HTTP HSTS and strict security headers at the edge.
- Client-side end-to-end encryption (Argon2id, AES-256-GCM, hybrid
  X25519+ML-KEM-768 key wrapping). Processor has no ability to access plaintext
  vault contents.
- Least-privilege access, non-root read-only containers, hardened host, admin
  token authentication for control plane, and API keys stored only as hashes.
- Rate limiting at edge and application layer; audit logging of control-plane
  events without vault contents.
- Encrypted off-site backups with periodic restore drills and retention limits.
- Vulnerability management, dependency audits in CI, security disclosure policy,
  and incident response runbook (`docs/operations.md`).
- Annual review and rotation of secrets and access; secure development and code
  review practices; independent cryptography audit before public launch.

**Signatures**

| Controller | Processor |
|---|---|
| Name / title / date: | Name / title / date: |
| Signature: | Signature: |
