# Bearwarden brand guide

Assets: `logo.svg` (square mark) and `wordmark.svg` (mark + name). The browser
favicon and extension icons use the same shield-and-bear-face geometry.

## Name

- Written **Bearwarden**, one word, capital B only. Never "BearWarden",
  "Bear Warden", or "Icebear".
- Descriptor in prose: "a zero-knowledge password manager with hybrid
  post-quantum cryptography".
- License/legal entity references use the placeholder legal entity in
  `docs/legal/` until counsel/company details exist.

## Color tokens

| Token | Light | Dark | Use |
|---|---|---|---|
| Accent | `#1d67d7` | `#6ea8ff` | Primary actions, links, focus |
| Ink | `#101828` | `#f4f7fc` | Primary text |
| Muted | `#5b6478` | `#9aa6bd` | Secondary text |
| Canvas | `#f6f8fc` | `#0d1117` | App background |
| Surface | `#ffffff` | `#151b25` | Cards/dialogs |
| Border | `#d5dbe8` | `#273244` | Dividers, inputs |
| Warning | `#b54708` | `#fdb022` | Weak-password notices |
| Danger | `#b42318` | `#f97066` | Destructive actions/errors |
| Success | `#087443` | `#47cd89` | Confirmations, readable vault |

The product palette intentionally mirrors the web client CSS variables so
desktop, mobile, website, and store artwork stay consistent.

## Typography

- UI: system sans stack (`Inter, ui-sans-serif, system-ui, -apple-system,
  Segoe UI, Roboto, sans-serif`). No remote font loads in the vault apps.
- Wordmark: heavy weight, tight tracking.
- Body copy: short sentences, plain language, active voice. Explain security
  properties without fear-mongering or absolute claims (never "unhackable",
  "100% secure", "military-grade").

## Voice and claims

- Be exact about status: "pre-alpha", "not independently audited", "designed
  for post-quantum risk", not "quantum-proof" or "post-quantum certified".
- Say **zero-knowledge**: the server stores opaque ciphertext and cannot decrypt
  your vault. Say **security is never paywalled**: free and self-hosted tiers
  include the same crypto.
- Avoid implying conflict merging, passkeys, SSO, or mobile apps are shipped
  when they are only designed or scaffolded.
- Never use stock imagery of padlocks as a security guarantee; prefer the
  shield/bear mark, diagrammatic flows, and clear labels.

## Logo usage

- Minimum clear space: 25% of mark width on all sides.
- Do not stretch, recolor outside the palette, add gradients/shadows, or place
  the blue mark on low-contrast backgrounds. Use the white-on-accent mark on
  dark/blue surfaces; keep the wordmark in `#101828` (light) or `#f4f7fc`
  (dark).
- Square icon exports: 16/32/48/128 px PNG for extension and store icons; SVG
  for web/site. Store listing artwork and export screenshots still need to be
  produced from real builds (see `docs/store-listings.md`).
