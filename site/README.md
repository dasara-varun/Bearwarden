# Static site scaffold

Static HTML/CSS pages intended for the future public marketing site, pricing
page, and status page. They have no JavaScript, no analytics, no cookies, and
no external requests; the logo is referenced from `../branding/logo.svg`.

> **Status: placeholder, not deployed.** URLs, legal entity, support contacts,
> and hosted service do not exist yet. Copy states pre-alpha status and does not
> claim an audit, live service, or paid offering. Pricing mirrors
> `services/control-plane/src/plans.mjs`.

## Pages

| File | Purpose |
|---|---|
| `index.html` | Product overview and honest pre-alpha notice |
| `pricing.html` | Plan comparison matching the control-plane catalog and add-on price |
| `status.html` | Static status scaffold; explicitly says not live/monitored |

## Deploying later

Serve the `site/` directory and `branding/` at the same relative paths over
HTTPS (for example behind Caddy/Cloudflare Pages). Replace placeholder legal
links with live Privacy/Terms/DPA URLs after counsel review, wire the status
page to real monitoring/incidents only when the hosted service is live, and
remove the "placeholder — not yet deployed" footer text at that time. Keep the
site separate from the vault origins where practical and do not add trackers
that would contradict `docs/legal/privacy.md`.
