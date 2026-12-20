# Translations and localization plan

> Status: plan only. All shipped UI strings are currently English; no
> localization framework or translated catalogs exist yet.

## Goals

- Keep the vault UI simple and safe to translate: short labels, no machine
  translation of security-critical warnings, and accurate right-to-left (RTL)
  layout.
- Make the hosted marketing/site pages and legal documents translatable
  separately from in-app strings, with legal review per locale.
- Never translate or alter cryptographic format labels, AAD domains, CLI
  field names, or API error codes.

## Scope and priority order

1. **Tier 1 (initial beta):** English, German, French, Spanish, Portuguese (BR),
   Japanese.
2. **Tier 2:** Italian, Dutch, Polish, Swedish, Turkish, Korean.
3. **Tier 3:** Arabic, Hebrew, Hindi, Indonesian, Chinese (Simplified/Traditional),
   Ukrainian, Czech, Romanian, Vietnamese.

Priority is based on beta waitlist demand and self-hoster community interest;
final list should be data-driven.

## Technical approach

- Web/desktop/extensions: extract strings from React components into a
  message catalog (planned JSON per locale, e.g. `web/src/locales/<lang>.json`)
  with stable keys grouped by screen; start with a lightweight typed helper and
  add ICU MessageFormat for plurals/numbers/dates. Avoid adding a large runtime
  i18n dependency to the vault bundle without size review; keep WASM unchanged.
- Extension manifest name/description per locale via `_locales/<locale>/messages.json`
  when listings/localization begin.
- Mobile: same key names in the React Native app, using a shared catalog where
  practical.
- CLI: `clap` help text and messages can use a catalog later; CLI output used
  by scripts must remain stable/English by default, with `--lang` opt-in.
- Locale detection: browser/OS language with user override in Settings,
  persisted alongside theme (`bearwarden.locale`) so it can be changed before
  unlock.
- Fonts: system fonts only (no remote fonts) must support target scripts; add
  bundled Noto fallbacks only if OS coverage is insufficient, with CSP
  `font-src 'self'` and license notices.
- RTL: set `dir="rtl"` on the app root when locale is RTL and verify logical CSS
  properties (`margin-inline`, `inset-inline`) replace left/right rules.

## Security strings require special care

- "Zero-knowledge", "hybrid post-quantum", "master password", "account key",
  "emergency access waiting period", "not independently audited", and payment
  plan names must be translated consistently and reviewed by a native speaker
  plus a security-aware reviewer.
- Never soften warnings (e.g., plaintext export confirmation, master password
  irrecoverability, breach check privacy explanation, pre-alpha notice).
- Preserve interpolation placeholders exactly; add automated checks that every
  catalog has the same keys and placeholder set as English.

## Workflow and QA

1. Freeze English strings at a release candidate; export catalog with context
   notes/screenshots.
2. Translate via professional translators or vetted community contributors
   under a translation license (strings dedicated to the project, attribution in
   `translations/`).
3. Automated checks: catalog schema/placeholder parity, no missing keys, no
   hard-coded user-facing English strings in new UI (lint or test), UTF-8 and
   RTL smoke screenshots.
4. Native-speaker review on real builds; verify truncation on mobile/extension
   popup (384 px) and with long German strings.
5. Legal documents (Terms, Privacy, DPA) are translated only if a localized
   version is legally reviewed and marked as a convenience translation with the
   English version governing unless required otherwise by law.

## Deliverables (future)

- `web/src/locales/en.json` reference catalog and typed lookup helper.
- CI check verifying all locale files share keys/placeholders.
- `TRANSLATING.md` with glossary and contribution workflow.
- Locale coverage table in README once translations ship.
- Store listings localized (title/description/screenshots) for active locales.
