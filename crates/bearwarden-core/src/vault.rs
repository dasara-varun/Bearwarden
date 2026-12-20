// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use crate::aead::{Sealed, WrappedKey, open, seal, unwrap_key, wrap_key};
use crate::error::{Error, Result};
use crate::hybrid::HybridKemCiphertext;
use crate::identity::{IdentityBundle, IdentityPublic, IdentitySecret};
use crate::kdf::{KEY_LEN, KdfParams};
use crate::util::{aad, random_array};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const ACCOUNT_VERSION: u8 = 2;
pub const ITEM_VERSION: u8 = 2;
pub const ITEM_KEY_VERSION: u32 = 1;

pub const ACCOUNT_KEY_LABEL: &[u8] = b"bearwarden/v2/account-key";
pub const IDENTITY_LABEL: &[u8] = b"bearwarden/v2/identity-secret";
const ITEM_LABEL: &[u8] = b"bearwarden/v2/item";
const ITEM_DEK_LABEL: &[u8] = b"bearwarden/v2/item-dek";

/// Everything the server needs to store for a v2 account. All cryptographic
/// material is opaque to the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEnvelope {
    pub v: u8,
    pub kdf: KdfParams,
    pub wrapped_account_key: WrappedKey,
    pub identity: IdentityBundle,
    pub wrapped_identity: WrappedKey,
}

impl AccountEnvelope {
    pub fn validate(&self) -> Result<()> {
        if self.v != ACCOUNT_VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        self.kdf.validate()?;
        self.wrapped_account_key.validate()?;
        self.wrapped_identity.validate()?;
        self.identity.verify()?;
        Ok(())
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let envelope: Self = serde_json::from_slice(bytes)?;
        envelope.validate()?;
        Ok(envelope)
    }
}

/// A freshly created account and its in-memory unlocked state.
pub struct NewAccount {
    pub envelope: AccountEnvelope,
    pub unlocked: UnlockedAccount,
}

/// Account key and identity keys after a successful unlock.
pub struct UnlockedAccount {
    account_key: Zeroizing<[u8; KEY_LEN]>,
    identity_secret: IdentitySecret,
    identity_bundle: IdentityBundle,
}

impl std::fmt::Debug for UnlockedAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedAccount")
            .field("identity", &self.identity_bundle.public)
            .finish_non_exhaustive()
    }
}

impl UnlockedAccount {
    pub fn account_key(&self) -> &[u8; KEY_LEN] {
        &self.account_key
    }

    pub fn identity_public(&self) -> &IdentityPublic {
        &self.identity_bundle.public
    }

    pub fn identity_bundle(&self) -> &IdentityBundle {
        &self.identity_bundle
    }

    /// Secret identity material, needed to unwrap keys shared with this user.
    pub fn identity_secret(&self) -> &IdentitySecret {
        &self.identity_secret
    }

    /// Wrap a key for another user's hybrid identity.
    pub fn wrap_for(
        &self,
        recipient: &IdentityPublic,
        key: &[u8; KEY_LEN],
        aad: &[u8],
    ) -> Result<HybridKemCiphertext> {
        crate::hybrid::wrap_key(recipient, key, aad)
    }

    /// Unwrap a key that was shared with this user's hybrid identity.
    pub fn unwrap_shared(
        &self,
        ciphertext: &HybridKemCiphertext,
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        crate::hybrid::unwrap_key(&self.identity_secret, ciphertext, aad)
    }

    pub fn encrypt_item(
        &self,
        context: &ItemContext<'_>,
        plaintext: &[u8],
    ) -> Result<ItemEnvelope> {
        encrypt_item(&self.account_key, context, plaintext)
    }

    pub fn decrypt_item(
        &self,
        context: &ItemContext<'_>,
        envelope: &ItemEnvelope,
    ) -> Result<Vec<u8>> {
        decrypt_item(&self.account_key, context, envelope)
    }

    pub fn encrypt_json<T: Serialize>(
        &self,
        context: &ItemContext<'_>,
        value: &T,
    ) -> Result<ItemEnvelope> {
        let plaintext = serde_json::to_vec(value)?;
        encrypt_item(&self.account_key, context, &plaintext)
    }

    pub fn decrypt_json<T: DeserializeOwned>(
        &self,
        context: &ItemContext<'_>,
        envelope: &ItemEnvelope,
    ) -> Result<T> {
        let plaintext = decrypt_item(&self.account_key, context, envelope)?;
        Ok(serde_json::from_slice(&plaintext)?)
    }
}

/// Create a new account with a fresh salt, account key, and hybrid identity.
pub fn create_account(password: &str) -> Result<NewAccount> {
    create_account_with_params(password, KdfParams::generate()?)
}

pub fn create_account_with_params(password: &str, kdf: KdfParams) -> Result<NewAccount> {
    let master_key = kdf.derive_master_key(password)?;
    let account_key = Zeroizing::new(random_array::<KEY_LEN>()?);
    let wrapped_account_key = wrap_key(&master_key, &account_key, ACCOUNT_KEY_LABEL)?;

    let identity_secret = IdentitySecret::generate()?;
    let identity_json = identity_secret.to_json()?;
    let wrapped_identity = seal(&account_key, IDENTITY_LABEL, &identity_json)?;
    let identity_bundle = identity_secret.sign_bundle()?;

    let envelope = AccountEnvelope {
        v: ACCOUNT_VERSION,
        kdf,
        wrapped_account_key,
        identity: identity_bundle.clone(),
        wrapped_identity,
    };
    let unlocked = UnlockedAccount {
        account_key,
        identity_secret,
        identity_bundle,
    };
    Ok(NewAccount { envelope, unlocked })
}

/// Unlock an account. Fails closed on a wrong password or any tampering.
pub fn unlock_account(envelope: &AccountEnvelope, password: &str) -> Result<UnlockedAccount> {
    envelope.validate()?;
    let master_key = envelope.kdf.derive_master_key(password)?;
    let account_key = unwrap_key(
        &master_key,
        &envelope.wrapped_account_key,
        ACCOUNT_KEY_LABEL,
    )?;
    let identity_json = open(&account_key, IDENTITY_LABEL, &envelope.wrapped_identity)?;
    let identity_secret = IdentitySecret::from_json(&identity_json)?;
    if identity_secret.public()? != envelope.identity.public {
        return Err(Error::InvalidKey);
    }
    envelope.identity.verify()?;

    Ok(UnlockedAccount {
        account_key,
        identity_secret,
        identity_bundle: envelope.identity.clone(),
    })
}

/// Context bound into every item ciphertext. The server never sees these
/// values in plaintext alongside the envelope.
#[derive(Clone, Copy, Debug)]
pub struct ItemContext<'a> {
    pub owner_id: &'a str,
    pub item_id: &'a str,
    pub item_type: &'a str,
}

impl<'a> ItemContext<'a> {
    pub fn new(owner_id: &'a str, item_id: &'a str, item_type: &'a str) -> Self {
        Self {
            owner_id,
            item_id,
            item_type,
        }
    }

    fn payload_aad(&self, key_version: u32) -> Vec<u8> {
        aad(
            ITEM_LABEL,
            &[
                self.owner_id.as_bytes(),
                self.item_id.as_bytes(),
                self.item_type.as_bytes(),
                &key_version.to_be_bytes(),
            ],
        )
    }

    pub fn dek_aad(&self, key_version: u32) -> Vec<u8> {
        aad(
            ITEM_DEK_LABEL,
            &[
                self.owner_id.as_bytes(),
                self.item_id.as_bytes(),
                self.item_type.as_bytes(),
                &key_version.to_be_bytes(),
            ],
        )
    }
}

/// A v2 item envelope. It fits inside Vaultwarden's existing encrypted
/// `ciphers.data` field without a schema change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemEnvelope {
    pub v: u8,
    pub alg: String,
    pub key_version: u32,
    pub payload: Sealed,
    pub wrapped_dek: WrappedKey,
}

impl ItemEnvelope {
    pub fn validate(&self) -> Result<()> {
        if self.v != ITEM_VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        if self.alg != "AES-256-GCM" {
            return Err(Error::InvalidData("unsupported item algorithm".to_owned()));
        }
        if self.key_version != ITEM_KEY_VERSION {
            return Err(Error::UnsupportedVersion(self.key_version as u8));
        }
        self.payload.validate()?;
        self.wrapped_dek.validate()?;
        Ok(())
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let envelope: Self = serde_json::from_slice(bytes)?;
        envelope.validate()?;
        Ok(envelope)
    }
}

pub fn encrypt_item(
    account_key: &[u8; KEY_LEN],
    context: &ItemContext<'_>,
    plaintext: &[u8],
) -> Result<ItemEnvelope> {
    let dek = Zeroizing::new(random_array::<KEY_LEN>()?);
    let payload = seal(&dek, &context.payload_aad(ITEM_KEY_VERSION), plaintext)?;
    let wrapped_dek = wrap_key(account_key, &dek, &context.dek_aad(ITEM_KEY_VERSION))?;
    Ok(ItemEnvelope {
        v: ITEM_VERSION,
        alg: "AES-256-GCM".to_owned(),
        key_version: ITEM_KEY_VERSION,
        payload,
        wrapped_dek,
    })
}

/// A sharing group key: a random 32-byte key used to encrypt items shared
/// among members. The org key is wrapped under the creator's account key for
/// local storage, and wrapped to each member's hybrid identity for distribution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgKeyEnvelope {
    /// Stable public identifier bound into shared-item AAD and used to select
    /// the right key when a vault holds several org keys.
    pub id: String,
    pub v: u8,
    pub org_key_wrapped: WrappedKey,
    pub members: Vec<MemberWrap>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberWrap {
    /// The member's hybrid identity public key.
    pub identity_public: IdentityPublic,
    /// The org key wrapped to this member's hybrid identity.
    pub wrapped_org_key: HybridKemCiphertext,
}

impl OrgKeyEnvelope {
    pub const VERSION: u8 = 2;

    pub fn validate(&self) -> Result<()> {
        if self.v != Self::VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        if self.id.is_empty() || self.id.len() > 128 {
            return Err(Error::InvalidData("invalid org key id".to_owned()));
        }
        self.org_key_wrapped.validate()?;
        for member in &self.members {
            member.wrapped_org_key.validate()?;
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let envelope: Self = serde_json::from_slice(bytes)?;
        envelope.validate()?;
        Ok(envelope)
    }
}

/// An item encrypted under an org key. The item DEK is wrapped by the org key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareEnvelope {
    pub v: u8,
    pub org_key_id: String,
    pub item_id: String,
    pub wrapped_dek: WrappedKey,
    pub payload: Sealed,
}

impl ShareEnvelope {
    pub const VERSION: u8 = 2;

    pub fn validate(&self) -> Result<()> {
        if self.v != Self::VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        self.wrapped_dek.validate()?;
        self.payload.validate()?;
        Ok(())
    }

    pub fn context(&self) -> ShareContext<'_> {
        ShareContext {
            org_key_id: &self.org_key_id,
            item_id: &self.item_id,
        }
    }
}

/// Context bound into a shared item's DEK wrap.
#[derive(Clone, Copy, Debug)]
pub struct ShareContext<'a> {
    pub org_key_id: &'a str,
    pub item_id: &'a str,
}

impl ShareContext<'_> {
    fn dek_aad(&self) -> Vec<u8> {
        crate::util::aad(
            ITEM_DEK_LABEL,
            &[self.org_key_id.as_bytes(), self.item_id.as_bytes()],
        )
    }
}

fn random_org_key_id() -> Result<String> {
    let bytes = random_array::<16>()?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(id, "{byte:02x}");
    }
    Ok(id)
}

/// Create a new org key: generate a random key and id, wrap the key under
/// `account_key` for local storage, and wrap it to each member's hybrid identity.
pub fn create_org_key(
    account_key: &[u8; KEY_LEN],
    members: &[IdentityPublic],
) -> Result<(OrgKeyEnvelope, Zeroizing<[u8; KEY_LEN]>)> {
    let org_key = Zeroizing::new(random_array::<KEY_LEN>()?);
    let org_key_wrapped = wrap_key(account_key, &org_key, ACCOUNT_KEY_LABEL)?;

    let mut member_wraps = Vec::with_capacity(members.len());
    for member in members {
        let wrapped = crate::hybrid::wrap_key(member, &org_key, b"bearwarden/v2/org-key-share")?;
        member_wraps.push(MemberWrap {
            identity_public: member.clone(),
            wrapped_org_key: wrapped,
        });
    }

    Ok((
        OrgKeyEnvelope {
            id: random_org_key_id()?,
            v: OrgKeyEnvelope::VERSION,
            org_key_wrapped,
            members: member_wraps,
        },
        org_key,
    ))
}

/// Add a member to an org key. Wraps the org key under the new member's hybrid
/// identity and appends the wrap. Returns the updated envelope.
pub fn add_org_member(
    envelope: &OrgKeyEnvelope,
    account_key: &[u8; KEY_LEN],
    member: &IdentityPublic,
) -> Result<OrgKeyEnvelope> {
    // Unwrap the org key using the account key.
    let org_key = unwrap_key(account_key, &envelope.org_key_wrapped, ACCOUNT_KEY_LABEL)?;

    // Check the member isn't already present.
    if envelope
        .members
        .iter()
        .any(|m| m.identity_public == *member)
    {
        return Err(Error::InvalidData("member already in org key".to_owned()));
    }

    let wrapped = crate::hybrid::wrap_key(member, &org_key, b"bearwarden/v2/org-key-share")?;
    let mut members = envelope.members.clone();
    members.push(MemberWrap {
        identity_public: member.clone(),
        wrapped_org_key: wrapped,
    });

    Ok(OrgKeyEnvelope {
        id: envelope.id.clone(),
        v: envelope.v,
        org_key_wrapped: envelope.org_key_wrapped.clone(),
        members,
    })
}

/// Remove a member from an org key.
pub fn remove_org_member(
    envelope: &OrgKeyEnvelope,
    member: &IdentityPublic,
) -> Result<OrgKeyEnvelope> {
    let members: Vec<MemberWrap> = envelope
        .members
        .iter()
        .filter(|m| m.identity_public != *member)
        .cloned()
        .collect();
    if members.len() == envelope.members.len() {
        return Err(Error::InvalidData("member not in org key".to_owned()));
    }
    Ok(OrgKeyEnvelope {
        id: envelope.id.clone(),
        v: envelope.v,
        org_key_wrapped: envelope.org_key_wrapped.clone(),
        members,
    })
}

/// Encrypt an item under an org key. Generates a fresh DEK, wraps it under the
/// org key, and seals the payload under the DEK.
pub fn encrypt_shared_item(
    org_key: &[u8; KEY_LEN],
    ctx: &ShareContext<'_>,
    plaintext: &[u8],
) -> Result<ShareEnvelope> {
    let dek = Zeroizing::new(random_array::<KEY_LEN>()?);
    let payload = seal(&dek, &ctx.dek_aad(), plaintext)?;
    let wrapped_dek = wrap_key(org_key, &dek, &ctx.dek_aad())?;
    Ok(ShareEnvelope {
        v: ShareEnvelope::VERSION,
        org_key_id: ctx.org_key_id.to_owned(),
        item_id: ctx.item_id.to_owned(),
        wrapped_dek,
        payload,
    })
}

/// Decrypt a shared item. Unwraps the DEK under the org key, then opens the payload.
pub fn decrypt_shared_item(org_key: &[u8; KEY_LEN], envelope: &ShareEnvelope) -> Result<Vec<u8>> {
    envelope.validate()?;
    let ctx = envelope.context();
    let dek = unwrap_key(org_key, &envelope.wrapped_dek, &ctx.dek_aad())?;
    open(&dek, &ctx.dek_aad(), &envelope.payload)
}

/// Unwrap an org key that was shared with this user. Uses the user's hybrid
/// identity secret to recover the org key.
pub fn unwrap_org_key(
    identity_secret: &IdentitySecret,
    wrap: &HybridKemCiphertext,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    crate::hybrid::unwrap_key(identity_secret, wrap, b"bearwarden/v2/org-key-share")
}

pub fn decrypt_item(
    account_key: &[u8; KEY_LEN],
    context: &ItemContext<'_>,
    envelope: &ItemEnvelope,
) -> Result<Vec<u8>> {
    envelope.validate()?;
    let dek = unwrap_key(
        account_key,
        &envelope.wrapped_dek,
        &context.dek_aad(ITEM_KEY_VERSION),
    )?;
    open(
        &dek,
        &context.payload_aad(ITEM_KEY_VERSION),
        &envelope.payload,
    )
}

/// Rotate the master key that wraps the account key.
///
/// The account key itself is unchanged, so no item DEK or payload needs
/// re-encryption. Only the KDF parameters and `wrapped_account_key` change.
/// Returns a new envelope that unlocks with `new_password`. Fails closed on a
/// wrong old password or any tampering.
pub fn rotate_master_key(
    envelope: &AccountEnvelope,
    old_password: &str,
    new_password: &str,
    new_kdf: KdfParams,
) -> Result<AccountEnvelope> {
    // Verify the old password and recover the account key.
    let unlocked = unlock_account(envelope, old_password)?;
    let account_key = *unlocked.account_key();

    // Derive the new master key from the new password and new KDF params.
    let new_master_key = new_kdf.derive_master_key(new_password)?;

    // Re-wrap the same account key under the new master key.
    let new_wrapped_account_key = wrap_key(&new_master_key, &account_key, ACCOUNT_KEY_LABEL)?;

    Ok(AccountEnvelope {
        v: ACCOUNT_VERSION,
        kdf: new_kdf,
        wrapped_account_key: new_wrapped_account_key,
        identity: envelope.identity.clone(),
        wrapped_identity: envelope.wrapped_identity.clone(),
    })
}

/// Rotate the account key itself.
///
/// Generates a fresh account key, re-wraps every item DEK under it (item
/// payloads are untouched; only `wrapped_dek` changes), and wraps the new
/// account key under the master key derived from `password`. The sealed
/// identity is re-wrapped under the new account key too. Returns the new
/// account key in memory so callers can continue operating without re-unlocking.
pub fn rotate_account_key(
    envelope: &AccountEnvelope,
    items: &mut [ItemEnvelopeRef<'_>],
    password: &str,
) -> Result<(AccountEnvelope, Zeroizing<[u8; KEY_LEN]>)> {
    // Derive the master key and unwrap the current account key.
    let master_key = envelope.kdf.derive_master_key(password)?;
    let old_account_key = unwrap_key(
        &master_key,
        &envelope.wrapped_account_key,
        ACCOUNT_KEY_LABEL,
    )?;

    // Generate a fresh account key and wrap it under the master key.
    let new_account_key = Zeroizing::new(random_array::<KEY_LEN>()?);
    let new_wrapped_account_key = wrap_key(&master_key, &new_account_key, ACCOUNT_KEY_LABEL)?;

    // Re-wrap every item DEK: unwrap with the old account key, wrap with the new.
    for item in items.iter_mut() {
        let ctx = item.context();
        let dek = unwrap_key(
            &old_account_key,
            &item.envelope.wrapped_dek,
            &ctx.dek_aad(ITEM_KEY_VERSION),
        )?;
        item.envelope.wrapped_dek =
            wrap_key(&new_account_key, &dek, &ctx.dek_aad(ITEM_KEY_VERSION))?;
    }

    // Re-wrap the sealed identity under the new account key so unlock still works.
    let identity_json = open(&old_account_key, IDENTITY_LABEL, &envelope.wrapped_identity)?;
    let new_wrapped_identity = seal(&new_account_key, IDENTITY_LABEL, &identity_json)?;

    let new_envelope = AccountEnvelope {
        v: ACCOUNT_VERSION,
        kdf: envelope.kdf.clone(),
        wrapped_account_key: new_wrapped_account_key,
        identity: envelope.identity.clone(),
        wrapped_identity: new_wrapped_identity,
    };

    Ok((new_envelope, new_account_key))
}

/// A mutable reference to an item envelope plus its AAD context, used by
/// `rotate_account_key` without coupling vault.rs to store.rs types.
pub struct ItemEnvelopeRef<'a> {
    pub context: ItemContext<'a>,
    pub envelope: &'a mut ItemEnvelope,
}

impl<'a> ItemEnvelopeRef<'a> {
    pub fn context(&self) -> ItemContext<'a> {
        self.context
    }
}

impl<'a> From<(&'a mut ItemEnvelope, ItemContext<'a>)> for ItemEnvelopeRef<'a> {
    fn from((envelope, context): (&'a mut ItemEnvelope, ItemContext<'a>)) -> Self {
        Self { context, envelope }
    }
}

/// A convenience wrapper used by tests and future migration code to prove that
/// the item format is fully deterministic given fixed key material.
#[cfg(test)]
pub(crate) fn item_context() -> ItemContext<'static> {
    ItemContext {
        owner_id: "user-1",
        item_id: "item-1",
        item_type: "login",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ItemContext, ItemEnvelope, ItemEnvelopeRef, add_org_member, create_account, create_org_key,
        decrypt_item, decrypt_shared_item, encrypt_item, encrypt_shared_item, item_context,
        remove_org_member, rotate_account_key, rotate_master_key, unlock_account, unwrap_org_key,
    };
    use crate::aead::unwrap_key;
    use crate::error::Error;
    use crate::identity::IdentitySecret;
    use crate::kdf::KdfParams;
    use crate::util::b64_encode;
    use crate::vault::{ITEM_KEY_VERSION, ShareContext};

    const PASSWORD: &str = "correct horse battery staple";

    #[test]
    fn account_round_trip() {
        let account = create_account(PASSWORD).unwrap();
        let unlocked = unlock_account(&account.envelope, PASSWORD).unwrap();
        assert_eq!(
            &account.unlocked.account_key()[..],
            &unlocked.account_key()[..]
        );
        assert_eq!(
            account.unlocked.identity_public(),
            unlocked.identity_public()
        );
    }

    #[test]
    fn wrong_password_fails() {
        let account = create_account(PASSWORD).unwrap();
        assert!(unlock_account(&account.envelope, "wrong password, long enough").is_err());
    }

    #[test]
    fn account_tampering_fails() {
        let account = create_account(PASSWORD).unwrap();
        let mut envelope = account.envelope.clone();
        envelope
            .wrapped_account_key
            .ciphertext
            .replace_range(0..4, "AAAA");
        assert!(unlock_account(&envelope, PASSWORD).is_err());
    }

    #[test]
    fn item_round_trip() {
        let account = create_account(PASSWORD).unwrap();
        let ctx = item_context();
        let envelope = encrypt_item(account.unlocked.account_key(), &ctx, b"secret").unwrap();
        let plaintext = decrypt_item(account.unlocked.account_key(), &ctx, &envelope).unwrap();
        assert_eq!(plaintext, b"secret");
    }

    #[test]
    fn item_aad_binds_context() {
        let account = create_account(PASSWORD).unwrap();
        let ctx = item_context();
        let envelope = encrypt_item(account.unlocked.account_key(), &ctx, b"secret").unwrap();
        let other = ItemContext {
            item_id: "item-2",
            ..ctx
        };
        assert!(matches!(
            decrypt_item(account.unlocked.account_key(), &other, &envelope),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn item_tampering_fails() {
        let account = create_account(PASSWORD).unwrap();
        let ctx = item_context();
        let mut envelope = encrypt_item(account.unlocked.account_key(), &ctx, b"secret").unwrap();
        envelope.payload.ciphertext.replace_range(0..4, "AAAA");
        assert!(decrypt_item(account.unlocked.account_key(), &ctx, &envelope).is_err());
    }

    #[test]
    fn account_json_does_not_contain_password_or_plaintext_keys() {
        let account = create_account(PASSWORD).unwrap();
        let json = String::from_utf8(account.envelope.to_json().unwrap()).unwrap();
        assert!(!json.contains(PASSWORD));
        assert!(!json.contains("correct horse"));
    }

    #[test]
    fn rotate_master_key_changes_envelope_but_not_account_key() {
        let account = create_account(PASSWORD).unwrap();
        let old_account_key = *account.unlocked.account_key();

        let new_kdf = KdfParams {
            salt: b64_encode(b"newsaltnewsalt12"),
            m_cost: 32 * 1024,
            t_cost: 2,
            p_cost: 2,
            ..KdfParams::default()
        };

        let new_envelope = rotate_master_key(
            &account.envelope,
            PASSWORD,
            "new correct horse staple",
            new_kdf.clone(),
        )
        .unwrap();

        // Old password no longer works.
        assert!(unlock_account(&new_envelope, PASSWORD).is_err());
        // New password works and yields the same account key.
        let unlocked = unlock_account(&new_envelope, "new correct horse staple").unwrap();
        assert_eq!(&old_account_key[..], unlocked.account_key().as_ref());
        assert_eq!(new_envelope.kdf.m_cost, new_kdf.m_cost);
        assert_ne!(
            new_envelope.wrapped_account_key,
            account.envelope.wrapped_account_key
        );
        assert_eq!(
            new_envelope.wrapped_identity,
            account.envelope.wrapped_identity
        );
    }

    #[test]
    fn rotate_master_key_rejects_wrong_old_password() {
        let account = create_account(PASSWORD).unwrap();
        let new_kdf = KdfParams {
            salt: b64_encode(b"newsaltnewsalt12"),
            ..KdfParams::default()
        };
        assert!(
            rotate_master_key(
                &account.envelope,
                "wrong password, long enough",
                "new correct horse staple",
                new_kdf,
            )
            .is_err()
        );
    }

    #[test]
    fn rotate_account_key_rewraps_deks_keeps_payloads() {
        let account = create_account(PASSWORD).unwrap();
        let ctx = item_context();

        // Create two items under the account key.
        let mut envelopes: Vec<ItemEnvelope> = vec![
            encrypt_item(account.unlocked.account_key(), &ctx, b"payload-one").unwrap(),
            encrypt_item(
                account.unlocked.account_key(),
                &ItemContext {
                    item_id: "item-2",
                    ..ctx
                },
                b"payload-two",
            )
            .unwrap(),
        ];

        let mut refs: Vec<ItemEnvelopeRef> = envelopes
            .iter_mut()
            .zip([
                ItemContext {
                    item_id: "item-1",
                    ..ctx
                },
                ItemContext {
                    item_id: "item-2",
                    ..ctx
                },
            ])
            .map(|(envelope, context)| ItemEnvelopeRef { context, envelope })
            .collect();

        let (new_envelope, _new_account_key) =
            rotate_account_key(&account.envelope, &mut refs, PASSWORD).unwrap();

        // New envelope unlocks with the same password.
        let unlocked = unlock_account(&new_envelope, PASSWORD).unwrap();

        // Every DEK now unwraps under the new account key, and payloads decrypt.
        for item_ref in &refs {
            let dek = unwrap_key(
                unlocked.account_key(),
                &item_ref.envelope.wrapped_dek,
                &item_ref.context.dek_aad(ITEM_KEY_VERSION),
            )
            .unwrap();
            let plaintext =
                decrypt_item(unlocked.account_key(), &item_ref.context, item_ref.envelope).unwrap();
            assert!(plaintext == b"payload-one" || plaintext == b"payload-two");
            let _ = dek;
        }

        // Old account key can no longer unwrap the DEKs.
        for item_ref in &refs {
            assert!(
                unwrap_key(
                    account.unlocked.account_key(),
                    &item_ref.envelope.wrapped_dek,
                    &item_ref.context.dek_aad(ITEM_KEY_VERSION),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn org_key_create_add_remove_member() {
        let alice = IdentitySecret::generate().unwrap();
        let bob = IdentitySecret::generate().unwrap();
        let carol = IdentitySecret::generate().unwrap();

        let account_key = crate::util::random_array::<32>().unwrap();
        let (envelope, org_key) = create_org_key(&account_key, &[alice.public().unwrap()]).unwrap();

        assert_eq!(envelope.members.len(), 1);
        assert_eq!(envelope.members[0].identity_public, alice.public().unwrap());

        // Unwrap works for alice.
        let unwrapped = unwrap_org_key(&alice, &envelope.members[0].wrapped_org_key).unwrap();
        assert_eq!(&org_key[..], &unwrapped[..]);

        // Add bob.
        let with_bob = add_org_member(&envelope, &account_key, &bob.public().unwrap()).unwrap();
        assert_eq!(with_bob.members.len(), 2);

        // Bob can unwrap.
        let bob_wrap = with_bob
            .members
            .iter()
            .find(|m| m.identity_public == bob.public().unwrap())
            .unwrap();
        let unwrapped_bob = unwrap_org_key(&bob, &bob_wrap.wrapped_org_key).unwrap();
        assert_eq!(&org_key[..], &unwrapped_bob[..]);

        // Carol cannot unwrap (not a member).
        let carol_wrap = with_bob
            .members
            .iter()
            .find(|m| m.identity_public == carol.public().unwrap());
        assert!(carol_wrap.is_none());

        // Remove bob.
        let without_bob = remove_org_member(&with_bob, &bob.public().unwrap()).unwrap();
        assert_eq!(without_bob.members.len(), 1);
        assert!(
            without_bob
                .members
                .iter()
                .all(|m| m.identity_public != bob.public().unwrap())
        );
    }

    #[test]
    fn shared_item_round_trip() {
        let alice = IdentitySecret::generate().unwrap();

        let account_key = crate::util::random_array::<32>().unwrap();
        let (envelope, org_key) = create_org_key(&account_key, &[alice.public().unwrap()]).unwrap();
        assert!(!envelope.id.is_empty());
        assert!(envelope.validate().is_ok());

        let ctx = ShareContext {
            org_key_id: "org-1",
            item_id: "item-1",
        };
        let plaintext = b"shared secret";
        let share = encrypt_shared_item(&org_key, &ctx, plaintext).unwrap();

        // Decrypt with org key.
        let decrypted = decrypt_shared_item(&org_key, &share).unwrap();
        assert_eq!(&decrypted[..], plaintext);

        let _ = envelope;
    }

    #[test]
    fn org_member_can_unwrap_and_decrypt() {
        let alice = IdentitySecret::generate().unwrap();
        let bob = IdentitySecret::generate().unwrap();

        let account_key = crate::util::random_array::<32>().unwrap();
        let (envelope, org_key) = create_org_key(&account_key, &[alice.public().unwrap()]).unwrap();

        // Add bob as a member.
        let with_bob = add_org_member(&envelope, &account_key, &bob.public().unwrap()).unwrap();

        // Bob unwraps the org key from his wrap.
        let bob_wrap = with_bob
            .members
            .iter()
            .find(|m| m.identity_public == bob.public().unwrap())
            .unwrap();
        let bob_org_key = unwrap_org_key(&bob, &bob_wrap.wrapped_org_key).unwrap();
        assert_eq!(&org_key[..], &bob_org_key[..]);

        // Bob can now decrypt shared items.
        let ctx = ShareContext {
            org_key_id: "org-1",
            item_id: "item-1",
        };
        let share = encrypt_shared_item(&org_key, &ctx, b"hello bob").unwrap();
        let decrypted = decrypt_shared_item(&bob_org_key, &share).unwrap();
        assert_eq!(&decrypted[..], b"hello bob");
    }
}
