// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! The v2 cipher blob stored in Vaultwarden's `ciphers.data` field.
//!
//! Vaultwarden (since the 2025 vault format work) treats `data` as an opaque
//! blob when the parsed JSON has a top-level `format_version`. That is exactly
//! the extension point Bearwarden needs: the entire v2 item envelope, plus the
//! client-side item id and kind used for AAD, travels as one string, and the
//! server never sees a login field.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use bearwarden_core::{AccountEnvelope, ItemContext, ItemEnvelope, UnlockedAccount};
use bearwarden_vault::{Login, Store, StoredItem};
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// The blob format written into `ciphers.data`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherBlob {
    /// Must be present and equal to [`Self::FORMAT_VERSION`]; Vaultwarden uses
    /// its presence to treat the cipher as an opaque blob.
    pub format_version: u8,
    /// Client-side item id, also bound into the envelope's AAD.
    pub id: String,
    /// Item kind, also bound into the AAD.
    pub kind: String,
    pub envelope: ItemEnvelope,
}

impl CipherBlob {
    pub const FORMAT_VERSION: u8 = 2;

    pub fn new(item: &StoredItem) -> Self {
        Self {
            format_version: Self::FORMAT_VERSION,
            id: item.id.clone(),
            kind: item.kind.clone(),
            envelope: item.envelope.clone(),
        }
    }

    pub fn encode(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn decode(data: &str) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_str(data)?;
        if value.get("format_version").is_none() {
            return Err(Error::Blob("not a v2 cipher blob".to_owned()));
        }
        let blob: Self = serde_json::from_value(value)?;
        if blob.format_version != Self::FORMAT_VERSION {
            return Err(Error::Blob(format!(
                "unsupported blob format {}",
                blob.format_version
            )));
        }
        blob.envelope.validate()?;
        if blob.id.trim().is_empty() || blob.kind.trim().is_empty() {
            return Err(Error::Blob(
                "blob is missing its item id or kind".to_owned(),
            ));
        }
        Ok(blob)
    }

    pub fn to_item(&self) -> StoredItem {
        StoredItem {
            id: self.id.clone(),
            kind: self.kind.clone(),
            envelope: self.envelope.clone(),
        }
    }

    /// Decrypt the blob for an unlocked account. Fails if the owner, item id,
    /// kind, key version, or ciphertext was changed.
    pub fn decrypt(&self, account: &UnlockedAccount, owner_id: &str) -> Result<Login> {
        let context = ItemContext {
            owner_id,
            item_id: &self.id,
            item_type: &self.kind,
        };
        Ok(account.decrypt_json::<Login>(&context, &self.envelope)?)
    }
}

/// Prefix for a Bearwarden account envelope stored in the server's `users.key`
/// field. The value is the JSON [`AccountEnvelope`] in URL-safe base64, which
/// contains the Argon2id KDF parameters/salt, wrapped account key, hybrid
/// identity bundle, and wrapped identity. Vaultwarden stores and returns it as
/// an opaque string; the server still cannot unlock it without the password.
pub const ACCOUNT_KEY_PREFIX: &str = "bw2.";

/// Encode an account envelope for a server's opaque `key` field so a fresh
/// device can bootstrap the same vault after signing in.
pub fn encode_account_key(envelope: &AccountEnvelope) -> Result<String> {
    envelope.validate()?;
    let json = envelope.to_json()?;
    Ok(format!(
        "{ACCOUNT_KEY_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(json)
    ))
}

/// Decode and validate an account envelope returned by a server's login or
/// sync profile. Rejects malformed values and classic Bitwarden key strings.
pub fn decode_account_key(key: &str) -> Result<AccountEnvelope> {
    let encoded = key.strip_prefix(ACCOUNT_KEY_PREFIX).ok_or_else(|| {
        Error::Blob(
            "this server account does not contain a Bearwarden v2 account envelope".to_owned(),
        )
    })?;
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|error| Error::Blob(format!("invalid account key encoding: {error}")))?;
    let envelope = AccountEnvelope::from_json(&bytes)?;
    Ok(envelope)
}

/// Keys a new account publishes to the server. They are opaque to Vaultwarden:
/// the public hybrid identity bundle, the encrypted identity key, and the full
/// account envelope in the `key` field so another device can join later.
#[derive(Clone, Debug)]
pub struct RegistrationKeys {
    pub public_key: String,
    pub wrapped_private_key: String,
    /// Full account envelope encoded with [`encode_account_key`].
    pub key: String,
}

impl RegistrationKeys {
    pub fn from_store(store: &Store) -> Result<Self> {
        let public = serde_json::to_vec(&store.account.identity)?;
        let wrapped = serde_json::to_vec(&store.account.wrapped_identity)?;
        Ok(Self {
            public_key: B64.encode(public),
            wrapped_private_key: B64.encode(wrapped),
            key: encode_account_key(&store.account)?,
        })
    }
}

/// Whether a string is a Vaultwarden-recognized v2 blob.
pub fn is_v2_blob(data: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(data)
        .is_ok_and(|value| value.get("format_version").is_some())
}

#[cfg(test)]
mod tests {
    use bearwarden_core::KdfParams;
    use bearwarden_vault::{ITEM_KIND_LOGIN, Login, Store};

    use super::{CipherBlob, RegistrationKeys, decode_account_key, encode_account_key, is_v2_blob};

    fn cheap_kdf() -> KdfParams {
        KdfParams {
            m_cost: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
            salt: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
            ..KdfParams::default()
        }
    }

    #[test]
    fn round_trips_and_decrypts_a_login() {
        let (mut store, account) =
            Store::create("correct horse battery staple", cheap_kdf()).unwrap();
        let login = Login {
            name: "GitHub".to_owned(),
            password: "hunter2".to_owned(),
            ..Login::default()
        };
        let id = store.add_login(&account, login).unwrap();
        let item = store
            .items
            .iter()
            .find(|item| item.id == id)
            .unwrap()
            .clone();

        let blob = CipherBlob::new(&item);
        let encoded = blob.encode().unwrap();
        assert!(is_v2_blob(&encoded));
        assert!(encoded.contains("\"format_version\":2"));

        let decoded = CipherBlob::decode(&encoded).unwrap();
        assert_eq!(decoded.to_item(), item);
        let login = decoded.decrypt(&account, &store.owner_id).unwrap();
        assert_eq!(login.name, "GitHub");
        assert_eq!(login.password, "hunter2");
    }

    #[test]
    fn rejects_unknown_formats_and_missing_fields() {
        assert!(
            CipherBlob::decode(r#"{"format_version":1,"id":"a","kind":"login","envelope":{}}"#)
                .is_err()
        );
        assert!(CipherBlob::decode(r#"{"id":"a","kind":"login"}"#).is_err());
        assert!(!is_v2_blob(r#"{"v":2}"#));
    }

    #[test]
    fn binds_the_client_side_id() {
        let (mut store, account) =
            Store::create("correct horse battery staple", cheap_kdf()).unwrap();
        let id = store.add_login(&account, Login::new("Mail")).unwrap();
        let item = store
            .items
            .iter()
            .find(|item| item.id == id)
            .unwrap()
            .clone();
        let mut blob = CipherBlob::new(&item);
        blob.id = "another-id".to_owned();
        assert!(blob.decrypt(&account, &store.owner_id).is_err());

        let mut blob = CipherBlob::new(&item);
        blob.kind = "note".to_owned();
        assert!(blob.decrypt(&account, &store.owner_id).is_err());

        let blob = CipherBlob::new(&item);
        assert!(blob.decrypt(&account, "someone-else").is_err());
        assert_eq!(blob.kind, ITEM_KIND_LOGIN);
    }

    #[test]
    fn account_key_round_trips_the_full_envelope() {
        let (store, _account) = Store::create("correct horse battery staple", cheap_kdf()).unwrap();
        let keys = RegistrationKeys::from_store(&store).unwrap();
        assert!(keys.key.starts_with(super::ACCOUNT_KEY_PREFIX));
        assert!(!keys.key.contains("correct horse"));
        let decoded = decode_account_key(&keys.key).unwrap();
        assert_eq!(decoded, store.account);
        assert_eq!(encode_account_key(&decoded).unwrap(), keys.key);

        // A fresh device can unlock the recovered envelope with the same
        // password and gets the same account key.
        let joined = Store::from_account("server-profile-id", decoded).unwrap();
        let account = joined.unlock("correct horse battery staple").unwrap();
        let original = store.unlock("correct horse battery staple").unwrap();
        assert_eq!(account.account_key(), original.account_key());
        assert_eq!(joined.owner_id, "server-profile-id");
        assert!(joined.unlock("wrong password long enough").is_err());
        assert!(Store::from_account("  ", store.account.clone()).is_err());
    }

    #[test]
    fn classic_or_corrupt_account_keys_are_rejected() {
        assert!(decode_account_key("2.abc|def|").is_err());
        assert!(decode_account_key("").is_err());
        assert!(decode_account_key("bw2.not-base64!").is_err());
        let valid = encode_account_key(
            &Store::create("correct horse battery staple", cheap_kdf())
                .unwrap()
                .0
                .account,
        )
        .unwrap();
        let mut tampered = valid.clone();
        tampered.push('A');
        assert!(decode_account_key(&tampered).is_err());
    }
}
