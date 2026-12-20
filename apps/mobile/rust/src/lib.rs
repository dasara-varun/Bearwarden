// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! UniFFI façade over the Bearwarden shared Rust core.
//!
//! This crate is intentionally thin: it exposes `Store` and the unlocked
//! account operations to Kotlin/Swift without re-implementing any crypto. The
//! same `bearwarden-core`/`bearwarden-vault` crates power the CLI, WASM web
//! client, desktop shell, and extension.
//!
//! Status: scaffold. Building it requires the `uniffi` crate (not vendored in
//! this repository's offline cache) and Android NDK / Xcode targets. See
//! `docs/mobile.md`.

uniffi::setup_scaffolding!();

use bearwarden_core::{KdfParams, UnlockedAccount};
use bearwarden_vault::{Login, Store};
use std::sync::{Arc, Mutex};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    #[error("{message}")]
    Failed { message: String },
}

fn failed(error: impl std::fmt::Display) -> MobileError {
    MobileError::Failed {
        message: error.to_string(),
    }
}

/// An unlocked (or locked) mobile vault.
#[derive(uniffi::Object)]
pub struct MobileVault {
    store: Mutex<Store>,
    account: Mutex<Option<UnlockedAccount>>,
}

#[uniffi::export]
impl MobileVault {
    /// Create a new vault document and return an unlocked handle.
    #[uniffi::constructor]
    pub fn create(password: String, mobile: bool) -> Result<Arc<Self>, MobileError> {
        let kdf = if mobile {
            KdfParams::generate_mobile().map_err(failed)?
        } else {
            KdfParams::generate().map_err(failed)?
        };
        let (store, account) = Store::create(&password, kdf).map_err(failed)?;
        Ok(Arc::new(Self {
            store: Mutex::new(store),
            account: Mutex::new(Some(account)),
        }))
    }

    /// The encrypted vault document to persist in secure storage.
    pub fn store_json(&self) -> Result<String, MobileError> {
        let store = self.store.lock().map_err(|_| failed("vault lock poisoned"))?;
        store.to_json_compact().map_err(failed)
    }

    /// Drop the decrypted keys from memory.
    pub fn lock(&self) {
        if let Ok(mut account) = self.account.lock() {
            *account = None;
        }
    }

    /// Add a login and return its item id.
    #[allow(clippy::too_many_arguments)]
    pub fn add_login(
        &self,
        name: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        totp: String,
    ) -> Result<String, MobileError> {
        let mut store = self.store.lock().map_err(|_| failed("vault lock poisoned"))?;
        let account = self
            .account
            .lock()
            .map_err(|_| failed("account lock poisoned"))?;
        let account = account.as_ref().ok_or_else(|| failed("vault is locked"))?;
        store
            .add_login(
                account,
                Login {
                    name,
                    username,
                    password,
                    url,
                    notes,
                    totp,
                },
            )
            .map_err(failed)
    }

    /// JSON array of login summaries (`id`, `name`, `username`, `url`, flags).
    pub fn list_logins(&self) -> Result<String, MobileError> {
        let store = self.store.lock().map_err(|_| failed("vault lock poisoned"))?;
        let account = self
            .account
            .lock()
            .map_err(|_| failed("account lock poisoned"))?;
        let account = account.as_ref().ok_or_else(|| failed("vault is locked"))?;
        let (rows, failed_items) = store.list_logins(account);
        let rows: Vec<_> = rows
            .into_iter()
            .map(|(id, login)| {
                serde_json::json!({
                    "id": id,
                    "name": login.name,
                    "username": login.username,
                    "url": login.url,
                    "hasPassword": !login.password.is_empty(),
                    "hasTotp": !login.totp.is_empty(),
                })
            })
            .collect();
        serde_json::to_string(&serde_json::json!({
            "items": rows,
            "failed": failed_items.len(),
        }))
        .map_err(failed)
    }

    /// JSON login detail for one item.
    pub fn get_login(&self, id: String) -> Result<String, MobileError> {
        let store = self.store.lock().map_err(|_| failed("vault lock poisoned"))?;
        let account = self
            .account
            .lock()
            .map_err(|_| failed("account lock poisoned"))?;
        let account = account.as_ref().ok_or_else(|| failed("vault is locked"))?;
        let login = store.login(account, &id).map_err(failed)?;
        serde_json::to_string(&login).map_err(failed)
    }

    /// Item counts for the health header.
    pub fn health(&self) -> Result<String, MobileError> {
        let store = self.store.lock().map_err(|_| failed("vault lock poisoned"))?;
        let account = self
            .account
            .lock()
            .map_err(|_| failed("account lock poisoned"))?;
        let total = store.items.len();
        let unreadable = match account.as_ref() {
            Some(account) => store.list_logins(account).1.len(),
            None => 0,
        };
        serde_json::to_string(&serde_json::json!({
            "total": total,
            "readable": total - unreadable,
            "unreadable": unreadable,
        }))
        .map_err(failed)
    }
}

#[uniffi::export]
pub fn create_vault_document(password: String, mobile: bool) -> Result<String, MobileError> {
    let kdf = if mobile {
        KdfParams::generate_mobile().map_err(failed)?
    } else {
        KdfParams::generate().map_err(failed)?
    };
    let (store, _account) = Store::create(&password, kdf).map_err(failed)?;
    store.to_json_compact().map_err(failed)
}

#[uniffi::export]
pub fn unlock_vault(store_json: String, password: String) -> Result<Arc<MobileVault>, MobileError> {
    let store = Store::from_json_str(&store_json).map_err(failed)?;
    let account = store.unlock(&password).map_err(failed)?;
    Ok(Arc::new(MobileVault {
        store: Mutex::new(store),
        account: Mutex::new(Some(account)),
    }))
}
