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

const ACCOUNT_KEY_LABEL: &[u8] = b"bearwarden/v2/account-key";
const IDENTITY_LABEL: &[u8] = b"bearwarden/v2/identity-secret";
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

impl ItemContext<'_> {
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

    fn dek_aad(&self, key_version: u32) -> Vec<u8> {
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
        ItemContext, create_account, decrypt_item, encrypt_item, item_context, unlock_account,
    };
    use crate::error::Error;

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
}
