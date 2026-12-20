# Version history (design)

Plan catalog: 30 days on Free, 90 days on Pro/Family, 1 year on Team, custom
on Enterprise. The plan fields and entitlement outputs exist in the control
plane; encrypted revision storage is **not implemented yet**.

## Goals

- History must stay zero-knowledge: the server stores only opaque encrypted
  revisions, never previous plaintext, and cannot read item history.
- Restoring an old revision must not silently revert newer edits or break
  sharing AAD bindings.
- Retention is enforced by the deployment based on the tenant entitlement.

## Storage model

Each item revision is an ordinary v2 envelope encrypted under a per-item
history key derived from the item DEK (or a fresh DEK wrapped under the account
key) with AAD extended by the revision id:

```
AAD = "bearwarden/v2/item" || owner_id || item_id || type || revision_id
```

Revisions are stored as additional `CipherBlob` entries with a distinct kind
(e.g. `"revision"`) in the server's `ciphers.data`, or in a sibling table if a
server patch is accepted. Because the blob is opaque, no upstream server change
is required for an initial version: push the revision as a hidden cipher linked
by metadata in the blob and filter it out of the normal vault list.

## Client behavior

1. On save of an existing item, first write the previous payload as a revision
   with `created_at`, `replaced_by`, and an encrypted display name for the
   history list.
2. Keep the newest N revisions per item keyed by the entitlement's
   `historyDays`; prune older ones during sync push.
3. History view decrypts revisions locally, shows timestamps, and offers
   restore/copy-field. Replacing the current item is a normal edit (new AAD
   context) so other devices pull it as an update.
4. Deleting an item marks current + revision blobs deleted; permanent purge
   removes them after the retention window.

## Open gaps

- No revision writer or retention pruner yet.
- Conflict handling is still one-way push/pull without merge; history needs a
  monotonic revision counter to detect lost updates.
- Storage quota accounting must include revision bytes.
- Shared items: history of items encrypted under an org key must be visible to
  current org members only; re-wrapping revisions on member removal is part of
  org-key rotation.
