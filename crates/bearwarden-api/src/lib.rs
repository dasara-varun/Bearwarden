// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Vaultwarden-compatible sync for Bearwarden.
//!
//! The server stays unmodified: it stores each item as an opaque v2 blob in
//! `ciphers.data`, authenticates with Bitwarden's PBKDF2 scheme, and never sees
//! a login object, the master password, or any derived vault key.
//!
//! ```no_run
//! use bearwarden_api::{Client, RegistrationKeys};
//! use bearwarden_vault::Store;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let (store, _account) = Store::create_default("correct horse battery staple")?;
//! let keys = RegistrationKeys::from_store(&store)?;
//! let mut client = Client::new("https://vault.example.com");
//! client.register("you@example.com", "You", "correct horse battery staple", &keys)?;
//! client.login("you@example.com", "correct horse battery staple")?;
//! let sync = client.sync()?;
//! println!("connected as {}", sync.profile.email);
//! # Ok(())
//! # }
//! ```

pub mod auth;
pub mod blob;
#[cfg(feature = "client")]
pub mod client;
pub mod models;

pub use auth::{DEFAULT_KDF_ITERATIONS, master_key, master_password_hash, normalize_email};
pub use blob::{
    ACCOUNT_KEY_PREFIX, CipherBlob, RegistrationKeys, decode_account_key, encode_account_key,
    is_v2_blob,
};
#[cfg(feature = "client")]
pub use client::Client;
pub use models::{CLIENT_VERSION, LoginTokens, Prelogin, Profile, RemoteCipher, SyncResponse};

use bearwarden_core::UnlockedAccount;
use bearwarden_vault::{Login, StoredItem};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("server returned HTTP {status}: {message}")]
    Http { status: u16, message: String },
    #[error("network error: {0}")]
    Transport(String),
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Core(#[from] bearwarden_core::Error),
    #[error(transparent)]
    Vault(#[from] bearwarden_vault::VaultError),
    #[error("invalid v2 blob: {0}")]
    Blob(String),
    #[error("{0}")]
    Api(String),
}

/// A login fetched from the server and decrypted locally.
#[derive(Clone, Debug)]
pub struct RemoteLogin {
    pub server_id: String,
    pub item: StoredItem,
    pub login: Login,
}

/// Upload every local item as a v2 blob. Returns `(client item id, server id)`.
///
/// This is a first-sync helper: it always creates new ciphers. Conflict-aware
/// reconciliation belongs to the sync engine.
#[cfg(feature = "client")]
pub fn push_all(client: &Client, store: &bearwarden_vault::Store) -> Result<Vec<(String, String)>> {
    let mut pushed = Vec::with_capacity(store.items.len());
    for item in &store.items {
        let server_id = client.create_blob(&CipherBlob::new(item))?;
        pushed.push((item.id.clone(), server_id));
    }
    Ok(pushed)
}

/// Decrypt one remote cipher. Non-blob ciphers (for example items created by a
/// classic Bitwarden client) are rejected rather than half-parsed.
pub fn decrypt_remote(
    account: &UnlockedAccount,
    owner_id: &str,
    cipher: &RemoteCipher,
) -> Result<RemoteLogin> {
    let data = cipher
        .data
        .as_deref()
        .ok_or_else(|| Error::Blob(format!("cipher {} has no data blob", cipher.id)))?;
    let blob = CipherBlob::decode(data)?;
    let login = blob.decrypt(account, owner_id)?;
    Ok(RemoteLogin {
        server_id: cipher.id.clone(),
        item: blob.to_item(),
        login,
    })
}

/// Decrypt every active v2 blob in a sync response. Returns the readable logins
/// and the ciphers that failed, without silently dropping either.
pub fn decrypt_sync(
    account: &UnlockedAccount,
    sync: &SyncResponse,
) -> (Vec<RemoteLogin>, Vec<(String, Error)>) {
    let mut logins = Vec::new();
    let mut failed = Vec::new();
    for cipher in &sync.ciphers {
        if cipher.deleted_date.is_some() {
            continue;
        }
        match decrypt_remote(account, &sync.profile.id, cipher) {
            Ok(login) => logins.push(login),
            Err(error) => failed.push((cipher.id.clone(), error)),
        }
    }
    logins.sort_by(|a, b| {
        a.login
            .name
            .to_lowercase()
            .cmp(&b.login.name.to_lowercase())
    });
    (logins, failed)
}

#[cfg(test)]
mod tests {
    use bearwarden_core::KdfParams;
    use bearwarden_vault::{Login, Store};

    use super::{CipherBlob, RemoteCipher, decrypt_remote};
    use crate::Error;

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
    fn rejects_plaintext_bitwarden_ciphers() {
        let (store, account) = Store::create("correct horse battery staple", cheap_kdf()).unwrap();
        let cipher = RemoteCipher {
            id: "server-id".to_owned(),
            r#type: 1,
            data: Some(r#"{"password":"2.abc"}"#.to_owned()),
            name: Some("legacy".to_owned()),
            deleted_date: None,
        };
        match decrypt_remote(&account, &store.owner_id, &cipher) {
            Err(Error::Blob(_)) => {}
            other => panic!("expected blob error, got {other:?}"),
        }
    }

    #[test]
    fn tampered_server_data_is_rejected() {
        let (mut store, account) =
            Store::create("correct horse battery staple", cheap_kdf()).unwrap();
        let id = store.add_login(&account, Login::new("Mail")).unwrap();
        let item = store.items.iter().find(|item| item.id == id).unwrap();
        let mut blob = CipherBlob::new(item);
        blob.envelope.payload.ciphertext = "AAAA".to_owned();
        let cipher = RemoteCipher {
            id: "server-id".to_owned(),
            r#type: 1,
            data: Some(blob.encode().unwrap()),
            name: None,
            deleted_date: None,
        };
        assert!(decrypt_remote(&account, &store.owner_id, &cipher).is_err());
    }
}
