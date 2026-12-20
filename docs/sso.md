# SSO (OIDC, SAML via proxy)

SSO is a Team and Enterprise entitlement in the plan catalog. This document
records the intended integration and what exists in the repo today.

> Status: entitlement gating and plan metadata exist in the control plane
> (`sso: true` on Team/Enterprise). Native OIDC login in Vaultwarden and SAML
> proxying are deployment/integration work not implemented or tested in this
> repository. Do not represent SSO as shipped until a real IdP test matrix
> passes.

## Browser clients and the server

The vault stays zero-knowledge under SSO. SSO replaces *account authentication
to the server*, not vault encryption. A user still has a local master password
(or, in future, PRF/passkey-wrapped key) to unwrap the master key; the server
never receives it.

### Option A — OIDC via reverse proxy (works today with unmodified server)

Deploy an OIDC proxy (oauth2-proxy, Pomerium, or Cloudflare Access) in front of
the cell's admin and identity routes for a tenant:

1. Configure the IdP application with the tenant's callback URL and map
   required claims (`email`, `groups`).
2. Put the proxy in front of `/admin` (and, for SSO-only sign-in, `/identity`)
   with the same session cookie domain. Leave `/api/*` on the Vaultwarden
   server so device tokens continue to work.
3. For JIT provisioning, enable Vaultwarden invitations/SCIM through a small
   directory sync worker that calls the server admin API; the proxy only
   proves identity.
4. Enforce `sso` entitlement in the control plane before provisioning the
   proxy route for a tenant. Self-hosted deployments have all features free
   and can enable the proxy unconditionally.

This keeps the server fork untouched and is the recommended path for Team.

### Option B — native OIDC in a future server patch

If native OIDC lands upstream or as a numbered patch in `server/patches/`:

- Add an `sso_connections` table (tenant, issuer, client id, secret ref,
  scopes, allowed domains).
- Use Authorization Code + PKCE; validate issuer, audience, nonce, and
  `email_verified`; never trust unverified email for account linking.
- Link SSO to an existing account only after the user proves control of the
  account (signed-in session or master-password confirmation). Otherwise an
  attacker-controlled IdP claim could take over a vault.
- Keep master-password fallback for account recovery unless the org explicitly
  disables it; never store the master password hash as an SSO secret.

## SAML / SCIM (Enterprise)

SAML lacks a clean story in the existing server API. Use an identity bridge
(proxy or IdP that speaks OIDC downstream and SAML upstream) and a directory
sync worker for SCIM users/groups. Map IdP groups to Bearwarden org/collection
roles; all membership changes must be written to the control-plane audit log
(Team/Enterprise `auditLog` entitlement).

## Audit and testing checklist before claiming SSO support

- [ ] IdP-initiated and SP-initiated login tested with at least two providers
      (for example Keycloak and Entra ID).
- [ ] Unverified email cannot link to an existing vault; domain verification
      enforced per tenant.
- [ ] Role/group mapping creates least-privilege org membership.
- [ ] Deactivated IdP user loses access on the next token lifetime; active
      device sessions can be revoked.
- [ ] Entitlement enforcement returns `403 feature_not_in_plan` on Free/Pro.
- [ ] Audit events recorded for login, provisioning, role change, and removal.
- [ ] Runbook covers IdP outage (break-glass admin token) and certificate
      rotation.
