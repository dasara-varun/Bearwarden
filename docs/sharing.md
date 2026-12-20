# Sharing and teams

Bearwarden shares logins end-to-end with post-quantum org keys. The sync server
stays zero-knowledge: it only stores ciphertext and never receives org keys,
item keys, or plaintext.

> Status: shipping in the local vault, WASM, CLI, and web UI. There is no
> server-side team directory, role management, or automatic member discovery
> yet; bundles are exchanged out of band (email, chat, file share). Removing a
> member does not retroactively revoke keys they already downloaded — rotate the
> org key and re-share, or unshare and recreate, when access must be revoked.

## Keys

- **Org key**: 32 random bytes. Wrapped under the creator's account key
  (`OrgKeyEnvelope.org_key_wrapped`) and wrapped to each member's hybrid identity
  (`X25519 + ML-KEM-768`, AAD `bearwarden/v2/org-key-share`).
- **Org key id**: a random 128-bit hex id stored in the envelope. It is bound
  into shared-item AAD and selects the right org key when a vault holds several.
- **Shared item**: a login re-encrypted under the org key. A fresh 256-bit DEK
  wraps the payload under the org key with AAD bound to `(org_key_id, item_id)`,
  so a share cannot be moved between org keys or items.
- **Creator fallback**: the creator can always unwrap the org key with the
  account key. Other members unwrap it with their account identity secret.

All sharing envelopes live inside the encrypted local vault document. Nothing
is uploaded by the sharing code.

## Portable share bundles

A share bundle is a JSON document that can be sent over any channel:

```json
{
  "format": "bearwarden-share",
  "v": 1,
  "org_key": { "id": "…", "v": 1, "org_key_wrapped": { … }, "members": [ … ] },
  "items": [
    {
      "id": "local-share-id",
      "org_key_id": "…",
      "envelope": { "v": 1, "org_key_id": "…", "item_id": "…", "…": "…" }
    }
  ]
}
```

It contains no plaintext. Anyone can import it; only identities listed in
`org_key.members` can decrypt the items. A bundle can carry one shared item
(`exportShareBundle`) or every item under an org key (`exportOrgBundle`).

Import validates the format, version, org-key binding, and duplicate ids before
merging the org key and shared item references into the vault. Importing an
org key replaces an existing envelope with the same id (so newly added members
receive the updated member wraps).

## Web UI

Settings → **Sharing & teams**:

1. Copy **Your public identity** and give it to the person sharing with you.
2. **Create org key**: paste member public identities (or create empty and add
   later).
3. **Add member** / **Remove**: manage member wraps on an org key.
4. **Share a login**: choose a login and an org key.
5. **Export bundle**: per shared item, or the whole org key collection.
6. **Import share bundle**: load or paste a bundle you received; decrypt with
   the same account identity.

`Stop sharing` removes the local share reference only. It does not delete
copies already exported or decrypted by other members.

## CLI

```bash
bearwarden identity --public > me.json            # give this to the sharer
bearwarden share create members.txt               # one identity JSON (or path) per line
bearwarden share list-orgs                        # prints org ids and member counts
bearwarden share add-member --org <id> --member bob.json
bearwarden share remove-member --org <id> --member bob.json
bearwarden share share-item "Bank" --org <id>
bearwarden share list-shares
bearwarden share export-share <shared-id> bank.share.json
bearwarden share export-org <org-id> team.share.json
bearwarden share import-share team.share.json     # on the member's machine
bearwarden share decrypt-share <shared-id>
bearwarden share unshare <shared-id>
```

Use `-` as the file path to write a bundle to stdout or read one from stdin.

## WASM API

`Session` methods (and matching standalone functions where noted):
`identityPublic`, `listOrgKeys`, `createOrgKey`, `addOrgMember`,
`removeOrgMember`, `shareItem`, `listSharedItems`, `decryptSharedItem`,
`unshareItem`, `exportShareBundle`, `exportOrgBundle`, `importShareBundle`.

Standalone functions remain available for scripted use:
`publicIdentity`, `listOrgKeys`, `createOrgKey`, `addOrgMember`,
`removeOrgMember`, `shareItem`, `listSharedItems`, `decryptSharedItem`,
`unshareItem`, `exportShareBundle`, `exportOrgBundle`, `importShareBundle`.

## Limits and next steps

- No server-side team management, collections sharing, or role enforcement.
  Org membership is the list of hybrid wraps in the org key envelope.
- No org key rotation command yet. Re-share under a fresh org key after removing
  a member.
- Shares are login items only. Secure notes, cards, and identities are imported
  as skipped (not yet represented in the v1 store).
- Member identities are exchanged out of band. The signed identity bundle can be
  verified with `IdentityPublic::from_json`, but there is no transparency log or
  directory yet.
