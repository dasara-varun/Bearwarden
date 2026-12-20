# Security advisory and disclosure policy

> Draft; applies from the first public release. No advisories have been issued
> yet. This is a process policy, not legal advice.

## Reporting and initial handling

- Report privately per `SECURITY.md` (GitHub private vulnerability reporting or
  the published maintainer channel). Do not file public issues for suspected
  vulnerabilities.
- Maintainers acknowledge within 3 business days, assign a private tracking
  issue and a severity estimate, and request a CVE via GitHub Security
  Advisories (GHSA) for validated vulnerabilities in released versions.
- We aim to provide a remediation plan within 10 business days and a fix or
  mitigation timeline based on severity (critical/high targeted ≤30 days, medium
  ≤60 days where feasible).
- Good-faith researchers receive safe harbor per `SECURITY.md`; credit is
  offered unless anonymity is requested. Coordinated disclosure default is 90
  days or until a fix is deployed, whichever is earlier by agreement.

## Advisory contents

Each advisory published through GitHub Security Advisories should include:

- affected components, versions/commits, and fixed version;
- severity (CVSS vector if assigned) and impact on confidentiality, integrity,
  and availability;
- prerequisites (e.g., requires unlocked vault, specific browser permission);
- workaround or mitigation if a fix is not yet available;
- credit and links to the patch;
- note on whether user data/keys need rotation (for example, rotate the account
  key with `bearwarden rotate-key` if a grant or key might have leaked).

## Release and disclosure sequence

1. Prepare and test the fix in a private fork/security advisory.
2. Draft advisory and release notes; update `CHANGELOG.md` security section.
3. Publish patched artifacts and advisories; notify the reporter and, for
   hosted service incidents, affected tenants per `docs/sla.md` and
   `docs/operations.md`.
4. If a hosted service is affected, rotate secrets/keys, verify via logs and
   audit events, and issue a post-incident report for P1 issues within 5
   business days.
5. After the embargo, publish a technical write-up without customer data.

## Version support

Until v1.0, only the latest release/branch is supported. Security fixes are
backported to the latest minor only. Hosted service runs the latest patched
release.

## CVE and advisory ownership

GHSA/CVE IDs are requested through GitHub Security Advisories. Maintainers keep
a published advisory index once the first advisory is issued.

## Coordinating with downstream and self-hosters

- Self-hosters are notified via release notes, the repository security
  advisory feed, and (when a public announce list exists) email/RSS.
- Operators should watch the repository's advisories, run supported versions,
  and keep off-site encrypted backups before upgrades.
- If a vulnerability affects the Vaultwarden upstream pin, coordinate with
  upstream maintainers and include the upstream fix in `server/upstream.lock`
  and `docs/operations.md` migration notes.

## Status page and transparency

Incidents affecting the hosted service are posted on the status page
(`site/status.html` once live) with timestamped updates. Past incidents remain
listed with resolution summaries. Security audits and penetration test letters
of attestation are listed under `docs/security/` when available.
