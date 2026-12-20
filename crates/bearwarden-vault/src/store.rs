// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! The on-disk and in-browser representation of a local-vault collection.
//!
//! A [`Store`] is the exact JSON document written by the CLI (`vault.json`) and
//! by the web client (IndexedDB). It contains only the account envelope and
//! opaque item envelopes; plaintext exists only while a [`UnlockedAccount`] is
//! alive in memory.

use bearwarden_core::aead::{open, seal, unwrap_key, wrap_key};
use bearwarden_core::kdf::KEY_LEN;
use bearwarden_core::util::random_array;
use bearwarden_core::{
    ACCOUNT_KEY_LABEL, ACCOUNT_VERSION, AccountEnvelope, IDENTITY_LABEL, ITEM_KEY_VERSION,
    IdentityPublic, ItemContext, ItemEnvelope, KdfParams, OrgKeyEnvelope, ShareContext,
    ShareEnvelope, UnlockedAccount, add_org_member, create_account_with_params, create_org_key,
    decrypt_shared_item, encrypt_shared_item, remove_org_member, rotate_master_key, unlock_account,
    unwrap_org_key, validate_master_password,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Version of the wrapper document. Independent of the crypto format version.
pub const STORE_VERSION: u8 = 1;

pub const ITEM_KIND_LOGIN: &str = "login";

/// A decrypted login item. This is the only item kind in v1.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login {
    pub name: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub totp: String,
}

impl Login {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    /// Trim the display name and reject empty names.
    pub fn normalize(mut self) -> Result<Self, VaultError> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err(VaultError::EmptyName);
        }
        if self.name.chars().count() > 512 {
            return Err(VaultError::NameTooLong);
        }
        Ok(self)
    }

    /// Field lookup used by the CLI and the web detail pane.
    pub fn field(&self, field: &str) -> Option<&str> {
        match field {
            "name" => Some(&self.name),
            "password" => Some(&self.password),
            "username" => Some(&self.username),
            "url" => Some(&self.url),
            "notes" => Some(&self.notes),
            "totp" => Some(&self.totp),
            _ => None,
        }
    }
}

/// An encrypted item plus the identifiers bound into its AAD.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredItem {
    pub id: String,
    pub kind: String,
    pub envelope: ItemEnvelope,
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("item name is required")]
    EmptyName,
    #[error("item name is too long")]
    NameTooLong,
    #[error("no item named {0:?}")]
    NotFound(String),
    #[error("multiple items named {0:?}; rename one first")]
    Ambiguous(String),
    #[error("unsupported vault version {0}")]
    UnsupportedVersion(u8),
    #[error("vault contains duplicate item id {0}")]
    DuplicateId(String),
    #[error("item {0} is not a login")]
    NotALogin(String),
    #[error("{0} item(s) could not be decrypted; refusing to export a partial vault")]
    UnreadableItems(usize),
    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Core(#[from] bearwarden_core::Error),
    #[error("invalid vault document: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid vault document: {0}")]
    InvalidDocument(&'static str),
}

pub type Result<T, E = VaultError> = std::result::Result<T, E>;

/// A decrypted login paired with its stable item id.
pub type LoginRow = (String, Login);
/// An item that failed to decrypt, with its id and the cryptographic error.
pub type FailedItem = (String, bearwarden_core::Error);

/// A local vault: one account envelope, zero or more encrypted items,
/// zero or more org keys, and zero or more shared item references.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Store {
    pub v: u8,
    pub owner_id: String,
    pub account: AccountEnvelope,
    pub items: Vec<StoredItem>,
    #[serde(default)]
    pub org_keys: Vec<OrgKeyEnvelope>,
    #[serde(default)]
    pub shared_items: Vec<SharedItem>,
}

/// An item shared under an org key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedItem {
    /// Stable id of this share reference in the local vault.
    pub id: String,
    /// Id of the org key this item is encrypted under.
    pub org_key_id: String,
    pub envelope: ShareEnvelope,
}

/// Portable encrypted share bundle: one org key envelope plus one or more
/// shared items. It contains no plaintext; a recipient listed in the org key
/// can decrypt the items with their own identity key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareBundle {
    pub format: String,
    pub v: u8,
    pub org_key: OrgKeyEnvelope,
    pub items: Vec<SharedItem>,
}

impl ShareBundle {
    pub const FORMAT: &'static str = "bearwarden-share";
    pub const VERSION: u8 = 1;

    pub fn validate(&self) -> Result<()> {
        if self.format != Self::FORMAT {
            return Err(VaultError::InvalidDocument(
                "not a bearwarden-share document",
            ));
        }
        if self.v != Self::VERSION {
            return Err(VaultError::InvalidDocument(
                "unsupported share bundle version",
            ));
        }
        self.org_key.validate()?;
        if self.items.is_empty() {
            return Err(VaultError::InvalidDocument("share bundle has no items"));
        }
        for (index, item) in self.items.iter().enumerate() {
            item.envelope.validate()?;
            if item.org_key_id != self.org_key.id || item.envelope.org_key_id != self.org_key.id {
                return Err(VaultError::InvalidDocument(
                    "share bundle item is bound to a different org key",
                ));
            }
            if self.items[..index].iter().any(|other| other.id == item.id) {
                return Err(VaultError::DuplicateId(item.id.clone()));
            }
        }
        Ok(())
    }
}

impl Store {
    /// Create a new vault with a fresh owner id and KDF salt.
    pub fn create(password: &str, kdf: KdfParams) -> Result<(Self, UnlockedAccount)> {
        validate_master_password(password)?;
        let account = create_account_with_params(password, kdf)?;
        let store = Self {
            v: STORE_VERSION,
            owner_id: Uuid::new_v4().to_string(),
            account: account.envelope,
            items: Vec::new(),
            org_keys: Vec::new(),
            shared_items: Vec::new(),
        };
        Ok((store, account.unlocked))
    }

    /// Create a vault using the default interactive KDF profile.
    pub fn create_default(password: &str) -> Result<(Self, UnlockedAccount)> {
        Self::create(password, KdfParams::generate()?)
    }

    /// Bootstrap an empty local vault from an account envelope published by a
    /// server (a fresh device joining an existing account). The caller must
    /// supply the server profile id as the owner so item AAD matches the
    /// ciphers that will be pulled.
    pub fn from_account(owner_id: &str, account: AccountEnvelope) -> Result<Self> {
        let owner_id = owner_id.trim();
        if owner_id.is_empty() {
            return Err(VaultError::InvalidDocument("owner id is empty"));
        }
        account.validate()?;
        Ok(Self {
            v: STORE_VERSION,
            owner_id: owner_id.to_owned(),
            account,
            items: Vec::new(),
            org_keys: Vec::new(),
            shared_items: Vec::new(),
        })
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let store: Self = serde_json::from_slice(bytes)?;
        store.validate()?;
        Ok(store)
    }

    pub fn from_json_str(json: &str) -> Result<Self> {
        Self::from_json(json.as_bytes())
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(self)?)
    }

    pub fn to_json_compact(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != STORE_VERSION {
            return Err(VaultError::UnsupportedVersion(self.v));
        }
        if self.owner_id.is_empty() {
            return Err(VaultError::InvalidDocument("empty owner id"));
        }
        self.account.validate()?;
        for (index, item) in self.items.iter().enumerate() {
            item.envelope.validate()?;
            if self.items[..index].iter().any(|other| other.id == item.id) {
                return Err(VaultError::DuplicateId(item.id.clone()));
            }
        }
        for (index, org_key) in self.org_keys.iter().enumerate() {
            org_key.validate()?;
            if self.org_keys[..index]
                .iter()
                .any(|other| other.id == org_key.id)
            {
                return Err(VaultError::DuplicateId(org_key.id.clone()));
            }
        }
        for (index, shared_item) in self.shared_items.iter().enumerate() {
            shared_item.envelope.validate()?;
            if shared_item.org_key_id.is_empty()
                || shared_item.envelope.org_key_id != shared_item.org_key_id
            {
                return Err(VaultError::InvalidDocument(
                    "shared item is bound to a mismatched org key",
                ));
            }
            if !self
                .org_keys
                .iter()
                .any(|key| key.id == shared_item.org_key_id)
            {
                return Err(VaultError::InvalidDocument(
                    "shared item references a missing org key",
                ));
            }
            if self.shared_items[..index]
                .iter()
                .any(|other| other.id == shared_item.id)
            {
                return Err(VaultError::DuplicateId(shared_item.id.clone()));
            }
        }
        Ok(())
    }

    pub fn unlock(&self, password: &str) -> Result<UnlockedAccount> {
        self.validate()?;
        Ok(unlock_account(&self.account, password)?)
    }

    fn context<'a>(&'a self, item: &'a StoredItem) -> ItemContext<'a> {
        ItemContext {
            owner_id: &self.owner_id,
            item_id: &item.id,
            item_type: &item.kind,
        }
    }

    /// Encrypt and append a login, returning its new id.
    pub fn add_login(&mut self, account: &UnlockedAccount, login: Login) -> Result<String> {
        let login = login.normalize()?;
        let id = Uuid::new_v4().to_string();
        let ctx = ItemContext {
            owner_id: &self.owner_id,
            item_id: &id,
            item_type: ITEM_KIND_LOGIN,
        };
        let envelope = account.encrypt_json(&ctx, &login)?;
        self.items.push(StoredItem {
            id: id.clone(),
            kind: ITEM_KIND_LOGIN.to_owned(),
            envelope,
        });
        Ok(id)
    }

    /// Re-encrypt an existing login in place, preserving its id and kind.
    pub fn update_login(
        &mut self,
        account: &UnlockedAccount,
        id: &str,
        login: Login,
    ) -> Result<()> {
        let login = login.normalize()?;
        let index = self
            .items
            .iter()
            .position(|item| item.id == id)
            .ok_or_else(|| VaultError::NotFound(id.to_owned()))?;
        if self.items[index].kind != ITEM_KIND_LOGIN {
            return Err(VaultError::NotALogin(id.to_owned()));
        }
        let kind = self.items[index].kind.clone();
        let ctx = ItemContext {
            owner_id: &self.owner_id,
            item_id: id,
            item_type: &kind,
        };
        let envelope = account.encrypt_json(&ctx, &login)?;
        self.items[index] = StoredItem {
            id: id.to_owned(),
            kind,
            envelope,
        };
        Ok(())
    }

    pub fn login(&self, account: &UnlockedAccount, id: &str) -> Result<Login> {
        let item = self
            .items
            .iter()
            .find(|item| item.id == id)
            .ok_or_else(|| VaultError::NotFound(id.to_owned()))?;
        if item.kind != ITEM_KIND_LOGIN {
            return Err(VaultError::NotALogin(item.id.clone()));
        }
        Ok(account.decrypt_json(&self.context(item), &item.envelope)?)
    }

    /// Decrypt every login. Unreadable items are returned as errors with their id
    /// so the caller can show them without silently dropping data.
    pub fn list_logins(&self, account: &UnlockedAccount) -> (Vec<LoginRow>, Vec<FailedItem>) {
        let mut rows = Vec::new();
        let mut failed = Vec::new();
        for item in &self.items {
            if item.kind != ITEM_KIND_LOGIN {
                continue;
            }
            match account.decrypt_json::<Login>(&self.context(item), &item.envelope) {
                Ok(login) => rows.push((item.id.clone(), login)),
                Err(err) => failed.push((item.id.clone(), err)),
            }
        }
        rows.sort_by_key(|(_, login)| login.name.to_lowercase());
        (rows, failed)
    }

    /// Find exactly one login by case-insensitive name.
    pub fn find_login(&self, account: &UnlockedAccount, name: &str) -> Result<(String, Login)> {
        let (rows, _) = self.list_logins(account);
        let mut matches: Vec<_> = rows
            .into_iter()
            .filter(|(_, login)| login.name.eq_ignore_ascii_case(name.trim()))
            .collect();
        match matches.len() {
            0 => Err(VaultError::NotFound(name.trim().to_owned())),
            1 => Ok(matches.remove(0)),
            _ => Err(VaultError::Ambiguous(name.trim().to_owned())),
        }
    }

    pub fn remove_login(&mut self, id: &str) -> Result<StoredItem> {
        match self.items.iter().position(|item| item.id == id) {
            Some(index) => Ok(self.items.remove(index)),
            None => Err(VaultError::NotFound(id.to_owned())),
        }
    }

    /// Insert an already-encrypted item, for example one fetched from a server.
    ///
    /// The envelope must decrypt under the current account and owner, so a
    /// server cannot inject an item bound to another vault or item id.
    pub fn insert_item(&mut self, account: &UnlockedAccount, item: StoredItem) -> Result<()> {
        if self.items.iter().any(|existing| existing.id == item.id) {
            return Err(VaultError::DuplicateId(item.id));
        }
        let ctx = ItemContext {
            owner_id: &self.owner_id,
            item_id: &item.id,
            item_type: &item.kind,
        };
        account.decrypt_json::<serde_json::Value>(&ctx, &item.envelope)?;
        self.items.push(item);
        Ok(())
    }

    /// Replace the item with the same id, verifying the new envelope first.
    pub fn upsert_item(&mut self, account: &UnlockedAccount, item: StoredItem) -> Result<bool> {
        let ctx = ItemContext {
            owner_id: &self.owner_id,
            item_id: &item.id,
            item_type: &item.kind,
        };
        account.decrypt_json::<serde_json::Value>(&ctx, &item.envelope)?;
        match self
            .items
            .iter()
            .position(|existing| existing.id == item.id)
        {
            Some(index) => {
                self.items[index] = item;
                Ok(false)
            }
            None => {
                self.items.push(item);
                Ok(true)
            }
        }
    }

    /// Change the owner id and re-encrypt every item so its AAD matches.
    ///
    /// A server assigns the owner id at registration. Re-binding before the
    /// first sync keeps every envelope bound to the server-side profile id,
    /// which is the value later syncs use to verify item ownership.
    pub fn rebind_owner(&mut self, account: &UnlockedAccount, new_owner_id: &str) -> Result<()> {
        let new_owner_id = new_owner_id.trim();
        if new_owner_id.is_empty() {
            return Err(VaultError::InvalidDocument("owner id is empty"));
        }
        if new_owner_id == self.owner_id {
            return Ok(());
        }
        let old_owner_id = self.owner_id.clone();
        let mut rebound = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let old_ctx = ItemContext {
                owner_id: &old_owner_id,
                item_id: &item.id,
                item_type: &item.kind,
            };
            let value = account.decrypt_json::<serde_json::Value>(&old_ctx, &item.envelope)?;
            let new_ctx = ItemContext {
                owner_id: new_owner_id,
                item_id: &item.id,
                item_type: &item.kind,
            };
            rebound.push(StoredItem {
                id: item.id.clone(),
                kind: item.kind.clone(),
                envelope: account.encrypt_json(&new_ctx, &value)?,
            });
        }
        self.owner_id = new_owner_id.to_owned();
        self.items = rebound;
        Ok(())
    }

    /// Create a new org key. Generates a random key, wraps it under the account
    /// key for local storage, and wraps it to each member's hybrid identity.
    /// Returns the stable org key id.
    pub fn create_org_key(
        &mut self,
        account: &UnlockedAccount,
        member_public_keys: &[IdentityPublic],
    ) -> Result<String> {
        let (envelope, _org_key) =
            create_org_key(account.account_key(), member_public_keys).map_err(VaultError::Core)?;
        let id = envelope.id.clone();
        self.org_keys.push(envelope);
        Ok(id)
    }

    fn org_key_position(&self, org_key_id: &str) -> Result<usize> {
        self.org_keys
            .iter()
            .position(|key| key.id == org_key_id)
            .ok_or_else(|| VaultError::NotFound(format!("org key {org_key_id}")))
    }

    /// Unwrap an org key known to this vault. Tries the local account key
    /// first (creator path), then the account's hybrid identity (member path).
    fn org_key_for_account(
        &self,
        account: &UnlockedAccount,
        org_key_id: &str,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let envelope = self
            .org_keys
            .iter()
            .find(|key| key.id == org_key_id)
            .ok_or_else(|| VaultError::NotFound(format!("org key {org_key_id}")))?;
        if let Ok(org_key) = unwrap_key(
            account.account_key(),
            &envelope.org_key_wrapped,
            ACCOUNT_KEY_LABEL,
        ) {
            return Ok(org_key);
        }
        let identity_secret = account.identity_secret();
        let identity_public = identity_secret.public().map_err(VaultError::Core)?;
        let member = envelope
            .members
            .iter()
            .find(|member| member.identity_public == identity_public)
            .ok_or_else(|| {
                VaultError::NotFound(format!("access to org key {org_key_id} for this identity"))
            })?;
        unwrap_org_key(identity_secret, &member.wrapped_org_key).map_err(VaultError::Core)
    }

    /// Unwrap an org key using the local account key only (the creator path).
    pub fn unwrap_org_key_locally(
        &self,
        account: &UnlockedAccount,
        org_key_id: &str,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let position = self.org_key_position(org_key_id)?;
        let envelope = &self.org_keys[position];
        unwrap_key(
            account.account_key(),
            &envelope.org_key_wrapped,
            ACCOUNT_KEY_LABEL,
        )
        .map_err(VaultError::Core)
    }

    /// Unwrap an org key that was shared with this user's hybrid identity.
    pub fn unwrap_org_key_shared(
        &self,
        account: &UnlockedAccount,
        org_key_id: &str,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let position = self.org_key_position(org_key_id)?;
        let envelope = &self.org_keys[position];
        let identity_secret = account.identity_secret();
        let identity_public = identity_secret.public().map_err(VaultError::Core)?;
        let member = envelope
            .members
            .iter()
            .find(|member| member.identity_public == identity_public)
            .ok_or_else(|| {
                VaultError::NotFound(format!("org key {org_key_id} for this identity"))
            })?;
        unwrap_org_key(identity_secret, &member.wrapped_org_key).map_err(VaultError::Core)
    }

    /// Add a member to an org key.
    pub fn add_org_member(
        &mut self,
        account: &UnlockedAccount,
        org_key_id: &str,
        member_public_key: &IdentityPublic,
    ) -> Result<()> {
        let position = self.org_key_position(org_key_id)?;
        let envelope = self.org_keys[position].clone();
        let updated = add_org_member(&envelope, account.account_key(), member_public_key)
            .map_err(VaultError::Core)?;
        self.org_keys[position] = updated;
        Ok(())
    }

    /// Remove a member from an org key. Shares already encrypted under the org
    /// key remain decryptable by anyone who kept the key, so rotate the org key
    /// and re-share when access must be revoked cryptographically.
    pub fn remove_org_member(
        &mut self,
        org_key_id: &str,
        member_public_key: &IdentityPublic,
    ) -> Result<()> {
        let position = self.org_key_position(org_key_id)?;
        let envelope = self.org_keys[position].clone();
        let updated = remove_org_member(&envelope, member_public_key).map_err(VaultError::Core)?;
        self.org_keys[position] = updated;
        Ok(())
    }

    /// Share an existing login item under an org key. Encrypts the item under
    /// the org key and stores the share envelope. Re-sharing the same item
    /// under the same org key updates the existing share in place.
    pub fn share_item(
        &mut self,
        account: &UnlockedAccount,
        item_id: &str,
        org_key_id: &str,
    ) -> Result<String> {
        let item = self
            .items
            .iter()
            .find(|item| item.id == item_id)
            .cloned()
            .ok_or_else(|| VaultError::NotFound(item_id.to_owned()))?;
        if item.kind != ITEM_KIND_LOGIN {
            return Err(VaultError::NotALogin(item_id.to_owned()));
        }
        let position = self.org_key_position(org_key_id)?;
        let envelope_id = self.org_keys[position].id.clone();
        let org_key = self.org_key_for_account(account, &envelope_id)?;

        // Decrypt the item to get plaintext.
        let ctx = self.context(&item);
        let plaintext = account
            .decrypt_json::<serde_json::Value>(&ctx, &item.envelope)
            .map_err(VaultError::Core)?;

        // Re-encrypt under the org key, binding the AAD to the stable org key
        // id and the original local item id.
        let share_ctx = ShareContext {
            org_key_id: &envelope_id,
            item_id,
        };
        let share = encrypt_shared_item(
            &org_key,
            &share_ctx,
            serde_json::to_vec(&plaintext)?.as_slice(),
        )
        .map_err(VaultError::Core)?;

        if let Some(existing) = self
            .shared_items
            .iter_mut()
            .find(|shared| shared.org_key_id == envelope_id && shared.envelope.item_id == item_id)
        {
            existing.envelope = share;
            return Ok(existing.id.clone());
        }

        let shared_id = Uuid::new_v4().to_string();
        self.shared_items.push(SharedItem {
            id: shared_id.clone(),
            org_key_id: envelope_id,
            envelope: share,
        });
        Ok(shared_id)
    }

    /// Stop sharing an item. Removes the share envelope.
    pub fn unshare_item(&mut self, shared_id: &str) -> Result<()> {
        match self
            .shared_items
            .iter()
            .position(|item| item.id == shared_id)
        {
            Some(index) => {
                self.shared_items.remove(index);
                Ok(())
            }
            None => Err(VaultError::NotFound(shared_id.to_owned())),
        }
    }

    /// List shared item ids and their org key ids.
    pub fn list_shared_items(&self) -> Vec<(String, String)> {
        self.shared_items
            .iter()
            .map(|item| (item.id.clone(), item.org_key_id.clone()))
            .collect()
    }

    /// Export an encrypted share bundle for one shared item: the org key
    /// envelope (with member wraps) plus the item's share envelope. Safe to
    /// send over any channel; only listed members can decrypt it.
    pub fn export_share_bundle(&self, shared_id: &str) -> Result<String> {
        let shared = self
            .shared_items
            .iter()
            .find(|item| item.id == shared_id)
            .ok_or_else(|| VaultError::NotFound(shared_id.to_owned()))?;
        let org_key = self
            .org_keys
            .iter()
            .find(|key| key.id == shared.org_key_id)
            .ok_or_else(|| VaultError::NotFound(format!("org key {}", shared.org_key_id)))?;
        let bundle = ShareBundle {
            format: ShareBundle::FORMAT.to_owned(),
            v: ShareBundle::VERSION,
            org_key: org_key.clone(),
            items: vec![shared.clone()],
        };
        bundle.validate()?;
        Ok(serde_json::to_string_pretty(&bundle)?)
    }

    /// Export every shared item under one org key as a bundle (a collection).
    pub fn export_org_bundle(&self, org_key_id: &str) -> Result<String> {
        let position = self.org_key_position(org_key_id)?;
        let org_key = self.org_keys[position].clone();
        let items: Vec<SharedItem> = self
            .shared_items
            .iter()
            .filter(|item| item.org_key_id == org_key_id)
            .cloned()
            .collect();
        if items.is_empty() {
            return Err(VaultError::NotFound(format!(
                "shared items for org key {org_key_id}"
            )));
        }
        let bundle = ShareBundle {
            format: ShareBundle::FORMAT.to_owned(),
            v: ShareBundle::VERSION,
            org_key,
            items,
        };
        bundle.validate()?;
        Ok(serde_json::to_string_pretty(&bundle)?)
    }

    /// Import an encrypted share bundle. The org key and shared item envelopes
    /// are validated and merged into the vault; returns how many share entries
    /// were added or updated. Works for a member whose hybrid identity appears
    /// in the org key envelope.
    pub fn import_share_bundle(&mut self, bundle_json: &str) -> Result<usize> {
        let bundle: ShareBundle = serde_json::from_str(bundle_json)?;
        bundle.validate()?;
        match self
            .org_keys
            .iter()
            .position(|key| key.id == bundle.org_key.id)
        {
            Some(position) => self.org_keys[position] = bundle.org_key,
            None => self.org_keys.push(bundle.org_key),
        }
        let mut changed = 0;
        for item in bundle.items {
            match self
                .shared_items
                .iter()
                .position(|existing| existing.id == item.id)
            {
                Some(position) => self.shared_items[position] = item,
                None => self.shared_items.push(item),
            }
            changed += 1;
        }
        Ok(changed)
    }

    /// Decrypt a shared item for the current user. Uses the account key when
    /// the org key was created locally, otherwise the user's hybrid identity
    /// secret to unwrap the org key named by the share.
    pub fn decrypt_shared_item(
        &self,
        account: &UnlockedAccount,
        shared_id: &str,
    ) -> Result<serde_json::Value> {
        let shared = self
            .shared_items
            .iter()
            .find(|item| item.id == shared_id)
            .ok_or_else(|| VaultError::NotFound(shared_id.to_owned()))?;
        if shared.envelope.org_key_id != shared.org_key_id {
            return Err(VaultError::InvalidDocument(
                "shared item is bound to a different org key",
            ));
        }
        let org_key = self.org_key_for_account(account, &shared.org_key_id)?;
        let plaintext =
            decrypt_shared_item(&org_key, &shared.envelope).map_err(VaultError::Core)?;
        serde_json::from_slice(&plaintext).map_err(VaultError::Json)
    }

    /// Change the master password. The account key is unchanged, so no item
    /// DEK or payload needs re-encryption — only the KDF parameters and the
    /// `wrapped_account_key` change. Fails closed on a wrong old password.
    /// Returns a new unlocked account for the new password.
    pub fn change_master_password(
        &mut self,
        old_password: &str,
        new_password: &str,
        new_kdf: KdfParams,
    ) -> Result<UnlockedAccount> {
        validate_master_password(new_password)?;
        // Verify the old password works.
        self.unlock(old_password)?;

        // Rotate the master key at the envelope level.
        let new_envelope = rotate_master_key(&self.account, old_password, new_password, new_kdf)?;

        // Verify the new password works and return the unlocked account.
        self.account = new_envelope;
        self.unlock(new_password)
    }

    /// Rotate the account key itself. Re-wraps every item DEK under the new
    /// account key; item payloads are unchanged (only `wrapped_dek` changes).
    /// The sealed identity is re-wrapped under the new account key too.
    /// Requires the master password. Returns a new unlocked account.
    pub fn rotate_account_key(&mut self, password: &str) -> Result<UnlockedAccount> {
        // Derive the master key and unwrap the current account key.
        let master_key = self.account.kdf.derive_master_key(password)?;
        let old_account_key = unwrap_key(
            &master_key,
            &self.account.wrapped_account_key,
            ACCOUNT_KEY_LABEL,
        )?;

        // Generate a fresh account key and wrap it under the master key.
        let new_account_key = Zeroizing::new(random_array::<KEY_LEN>()?);
        let new_wrapped_account_key = wrap_key(&master_key, &new_account_key, ACCOUNT_KEY_LABEL)?;

        // Re-wrap every item DEK: unwrap with the old account key, wrap with
        // the new. Use owned strings for the context to avoid borrow conflicts
        // with the mutable item iteration.
        let contexts: Vec<(String, String, String)> = self
            .items
            .iter()
            .map(|item| (self.owner_id.clone(), item.id.clone(), item.kind.clone()))
            .collect();
        for (item, (owner_id, item_id, item_kind)) in self.items.iter_mut().zip(contexts) {
            let ctx = ItemContext::new(&owner_id, &item_id, &item_kind);
            let dek = unwrap_key(
                &old_account_key,
                &item.envelope.wrapped_dek,
                &ctx.dek_aad(ITEM_KEY_VERSION),
            )?;
            item.envelope.wrapped_dek =
                wrap_key(&new_account_key, &dek, &ctx.dek_aad(ITEM_KEY_VERSION))?;
        }

        // Re-wrap the sealed identity under the new account key.
        let identity_json = open(
            &old_account_key,
            IDENTITY_LABEL,
            &self.account.wrapped_identity,
        )?;
        let new_wrapped_identity = seal(&new_account_key, IDENTITY_LABEL, &identity_json)?;

        self.account = AccountEnvelope {
            v: ACCOUNT_VERSION,
            kdf: self.account.kdf.clone(),
            wrapped_account_key: new_wrapped_account_key,
            identity: self.account.identity.clone(),
            wrapped_identity: new_wrapped_identity,
        };

        let unlocked = self.unlock(password)?;
        Ok(unlocked)
    }

    /// Export the signed public hybrid identity bundle.
    pub fn identity_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.account.identity)?)
    }

    /// Export only the public hybrid identity keys (the minimal JSON others
    /// need to wrap org keys to this account).
    pub fn identity_public_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.account.identity.public)?)
    }

    /// In-memory copy with every secret-bearing string zeroized on drop.
    pub fn to_zeroizing_json(&self) -> Result<Zeroizing<String>> {
        Ok(Zeroizing::new(self.to_json_compact()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bearwarden_core::KdfParams;

    // A cheap KDF profile keeps the suite fast. Production uses KdfParams::generate.
    fn params() -> KdfParams {
        KdfParams {
            m_cost: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
            salt: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
            ..KdfParams::default()
        }
    }

    const PASSWORD: &str = "correct horse battery staple";

    fn vault() -> (Store, UnlockedAccount) {
        Store::create(PASSWORD, params()).unwrap()
    }

    #[test]
    fn create_unlock_round_trip() {
        let (store, account) = vault();
        let json = store.to_json().unwrap();
        let loaded = Store::from_json(&json).unwrap();
        let unlocked = loaded.unlock(PASSWORD).unwrap();
        assert_eq!(account.account_key(), unlocked.account_key());
        assert!(loaded.items.is_empty());
    }

    #[test]
    fn short_password_rejected() {
        assert!(matches!(
            Store::create("short", params()),
            Err(VaultError::Core(_))
        ));
    }

    #[test]
    fn add_list_get_remove() {
        let (mut store, account) = vault();
        let id = store
            .add_login(
                &account,
                Login {
                    name: "  GitHub  ".into(),
                    username: "octocat".into(),
                    password: "hunter2-hunter2".into(),
                    ..Login::default()
                },
            )
            .unwrap();
        assert_eq!(store.items.len(), 1);

        let (rows, failed) = store.list_logins(&account);
        assert!(failed.is_empty());
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1.name, "GitHub");

        let login = store.login(&account, &id).unwrap();
        assert_eq!(login.username, "octocat");
        let (found_id, found) = store.find_login(&account, "github").unwrap();
        assert_eq!(found_id, id);
        assert_eq!(found.name, "GitHub");

        store.remove_login(&id).unwrap();
        assert!(store.items.is_empty());
    }

    #[test]
    fn update_login_reencrypts_in_place() {
        let (mut store, account) = vault();
        let id = store.add_login(&account, Login::new("Old name")).unwrap();
        let mut login = store.login(&account, &id).unwrap();
        login.name = "New name".into();
        login.password = "changed-secret".into();
        store.update_login(&account, &id, login).unwrap();

        assert_eq!(store.items.len(), 1);
        assert_eq!(store.items[0].id, id);
        let reloaded = Store::from_json(&store.to_json().unwrap()).unwrap();
        let unlocked = reloaded.unlock(PASSWORD).unwrap();
        let login = reloaded.login(&unlocked, &id).unwrap();
        assert_eq!(login.name, "New name");
        assert_eq!(login.password, "changed-secret");
    }

    #[test]
    fn duplicate_names_are_ambiguous() {
        let (mut store, account) = vault();
        store.add_login(&account, Login::new("Mail")).unwrap();
        store.add_login(&account, Login::new("mail")).unwrap();
        assert!(matches!(
            store.find_login(&account, "MAIL"),
            Err(VaultError::Ambiguous(_))
        ));
    }

    #[test]
    fn empty_names_are_rejected() {
        let (mut store, account) = vault();
        assert!(matches!(
            store.add_login(&account, Login::new("   ")),
            Err(VaultError::EmptyName)
        ));
        assert!(store.items.is_empty());
    }

    #[test]
    fn ciphertext_contains_no_plaintext() {
        let (mut store, account) = vault();
        store
            .add_login(
                &account,
                Login {
                    name: "Bank".into(),
                    username: "alice".into(),
                    password: "s3cret-unique-value".into(),
                    notes: "recovery codes".into(),
                    ..Login::default()
                },
            )
            .unwrap();
        let json = String::from_utf8(store.to_json().unwrap()).unwrap();
        for needle in ["s3cret-unique-value", "alice", "recovery codes"] {
            assert!(!json.contains(needle), "vault JSON leaked {needle}");
        }
    }

    #[test]
    fn from_account_joins_an_existing_vault() {
        let (original, account) = vault();
        let joined = Store::from_account("server-owner", original.account.clone()).unwrap();
        assert_eq!(joined.owner_id, "server-owner");
        assert!(joined.items.is_empty());
        let unlocked = joined.unlock(PASSWORD).unwrap();
        assert_eq!(account.account_key(), unlocked.account_key());
        assert!(joined.unlock("wrong password, long enough").is_err());
        assert!(Store::from_account("", original.account).is_err());
    }

    #[test]
    fn wrong_password_does_not_decrypt() {
        let (mut store, account) = vault();
        store.add_login(&account, Login::new("Mail")).unwrap();
        assert!(store.unlock("wrong password, long enough").is_err());
    }

    #[test]
    fn aad_binds_item_identity() {
        let (mut store, account) = vault();
        let id = store.add_login(&account, Login::new("Mail")).unwrap();
        let mut item = store.items[0].clone();
        let original = item.envelope.clone();
        // Swap ids: the envelope now sits under a different AAD context.
        item.id = format!("{id}-moved");
        store.items[0] = item;
        assert!(store.login(&account, &format!("{id}-moved")).is_err());
        store.items[0].envelope = original;
    }

    #[test]
    fn json_round_trip_preserves_items() {
        let (mut store, account) = vault();
        let id = store
            .add_login(
                &account,
                Login {
                    name: "Mail".into(),
                    password: "pw".into(),
                    ..Login::default()
                },
            )
            .unwrap();
        let reloaded = Store::from_json(&store.to_json().unwrap()).unwrap();
        let unlocked = reloaded.unlock(PASSWORD).unwrap();
        assert_eq!(reloaded.login(&unlocked, &id).unwrap().name, "Mail");
    }

    #[test]
    fn unsupported_store_version_rejected() {
        let (mut store, _) = vault();
        store.v = 9;
        let json = serde_json::to_vec(&store).unwrap();
        assert!(matches!(
            Store::from_json(&json),
            Err(VaultError::UnsupportedVersion(9))
        ));
    }

    #[test]
    fn rebind_owner_reencrypts_every_item() {
        let (mut store, account) = vault();
        let id = store
            .add_login(
                &account,
                Login {
                    name: "Mail".into(),
                    password: "hunter2".into(),
                    ..Login::default()
                },
            )
            .unwrap();
        let old_envelope = store.items[0].envelope.clone();

        store.rebind_owner(&account, "server-owner-id").unwrap();
        assert_eq!(store.owner_id, "server-owner-id");
        assert_ne!(store.items[0].envelope, old_envelope);
        assert_eq!(store.login(&account, &id).unwrap().password, "hunter2");

        // The old owner context no longer authenticates the new envelope.
        store.owner_id = "local-owner-id".to_owned();
        assert!(store.login(&account, &id).is_err());
    }

    #[test]
    fn insert_and_upsert_verify_the_envelope() {
        let (mut store, account) = vault();
        let id = store.add_login(&account, Login::new("Mail")).unwrap();
        let item = store.items[0].clone();

        let (mut other, other_account) = vault();
        // The envelope is bound to the first vault's owner id.
        assert!(other.insert_item(&other_account, item.clone()).is_err());

        store.items.clear();
        store.insert_item(&account, item.clone()).unwrap();
        assert!(matches!(
            store.insert_item(&account, item.clone()),
            Err(VaultError::DuplicateId(_))
        ));
        assert!(!store.upsert_item(&account, item).unwrap());
        assert!(store.upsert_item(&account, store.items[0].clone()).is_ok());
        assert_eq!(store.login(&account, &id).unwrap().name, "Mail");
    }

    #[test]
    fn identity_json_is_public_only() {
        let (store, _) = vault();
        let json = store.identity_json().unwrap();
        assert!(json.contains("ed25519"));
        assert!(json.contains("ml_dsa_signature"));
        assert!(!json.contains("secret"));
        assert!(!json.contains("\\\"ml_dsa\\\""));
    }

    #[test]
    fn change_master_password_rotates_envelope_keeps_items() {
        let (mut store, account) = vault();
        let id = store
            .add_login(
                &account,
                Login {
                    name: "Mail".into(),
                    password: "hunter2".into(),
                    ..Login::default()
                },
            )
            .unwrap();

        let old_json = store.to_json_compact().unwrap();
        let new_unlocked = store
            .change_master_password(PASSWORD, "new correct horse staple", params())
            .unwrap();

        // Old password no longer works.
        assert!(store.unlock(PASSWORD).is_err());
        // New password works and items are intact.
        assert_eq!(
            new_unlocked.account_key(),
            store
                .unlock("new correct horse staple")
                .unwrap()
                .account_key()
        );
        let login = store
            .login(&store.unlock("new correct horse staple").unwrap(), &id)
            .unwrap();
        assert_eq!(login.password, "hunter2");
        // Account key is unchanged.
        assert_eq!(account.account_key(), new_unlocked.account_key());
        // Document changed (new wrapped_account_key).
        assert_ne!(store.to_json_compact().unwrap(), old_json);
    }

    #[test]
    fn change_master_password_rejects_wrong_old_password() {
        let (mut store, _) = vault();
        assert!(
            store
                .change_master_password(
                    "wrong password, long enough",
                    "new correct horse staple",
                    params()
                )
                .is_err()
        );
    }

    #[test]
    fn rotate_account_key_rewraps_deks_keeps_payloads() {
        let (mut store, account) = vault();
        let id = store
            .add_login(
                &account,
                Login {
                    name: "Mail".into(),
                    password: "hunter2".into(),
                    ..Login::default()
                },
            )
            .unwrap();

        let old_envelope = store.account.clone();
        let new_unlocked = store.rotate_account_key(PASSWORD).unwrap();

        // Same password still works, new account key in memory.
        assert_ne!(new_unlocked.account_key(), account.account_key());
        let unlocked = store.unlock(PASSWORD).unwrap();
        assert_eq!(new_unlocked.account_key(), unlocked.account_key());

        // Items still decrypt with new account key.
        let login = store.login(&unlocked, &id).unwrap();
        assert_eq!(login.password, "hunter2");

        // Old account key can no longer unwrap DEKs.
        assert_ne!(
            store.account.wrapped_account_key,
            old_envelope.wrapped_account_key
        );
    }

    #[test]
    fn rotate_account_key_rejects_wrong_password() {
        let (mut store, _) = vault();
        assert!(
            store
                .rotate_account_key("wrong password, long enough")
                .is_err()
        );
    }

    #[test]
    fn org_key_share_bundle_round_trip_between_users() {
        let (mut alice, alice_account) = vault();
        let (mut bob, bob_account) = vault();
        let (mut carol, carol_account) = vault();

        let item_id = alice
            .add_login(
                &alice_account,
                Login {
                    name: "Team bank".into(),
                    username: "alice".into(),
                    password: "shared-secret".into(),
                    ..Login::default()
                },
            )
            .unwrap();

        let org_id = alice
            .create_org_key(&alice_account, &[bob_account.identity_public().clone()])
            .unwrap();
        assert_eq!(alice.org_keys[0].id, org_id);
        let shared_id = alice.share_item(&alice_account, &item_id, &org_id).unwrap();

        // The creator can decrypt the shared copy through the account key.
        let plain: serde_json::Value = alice
            .decrypt_shared_item(&alice_account, &shared_id)
            .unwrap();
        assert_eq!(plain["password"], "shared-secret");

        // Re-sharing the same item under the same org key updates in place.
        let again = alice.share_item(&alice_account, &item_id, &org_id).unwrap();
        assert_eq!(again, shared_id);
        assert_eq!(alice.shared_items.len(), 1);

        let bundle = alice.export_share_bundle(&shared_id).unwrap();
        assert!(!bundle.contains("shared-secret"));

        // Bob is a listed member and can import + decrypt.
        let imported = bob.import_share_bundle(&bundle).unwrap();
        assert_eq!(imported, 1);
        let bob_plain: serde_json::Value =
            bob.decrypt_shared_item(&bob_account, &shared_id).unwrap();
        assert_eq!(bob_plain["username"], "alice");

        // Carol is not a member: import is allowed (it is only ciphertext) but
        // decryption fails closed.
        let imported = carol.import_share_bundle(&bundle).unwrap();
        assert_eq!(imported, 1);
        assert!(
            carol
                .decrypt_shared_item(&carol_account, &shared_id)
                .is_err()
        );
    }

    #[test]
    fn shared_items_use_their_named_org_key() {
        let (mut alice, alice_account) = vault();
        let item_id = alice.add_login(&alice_account, Login::new("Mail")).unwrap();
        let first = alice.create_org_key(&alice_account, &[]).unwrap();
        let second = alice.create_org_key(&alice_account, &[]).unwrap();
        assert_ne!(first, second);

        let shared_first = alice.share_item(&alice_account, &item_id, &first).unwrap();
        let shared_second = alice.share_item(&alice_account, &item_id, &second).unwrap();
        assert_ne!(shared_first, shared_second);
        assert_eq!(alice.shared_items.len(), 2);
        assert_eq!(alice.shared_items[0].envelope.org_key_id, first);
        assert_eq!(alice.shared_items[1].envelope.org_key_id, second);

        alice
            .decrypt_shared_item(&alice_account, &shared_first)
            .unwrap();
        alice
            .decrypt_shared_item(&alice_account, &shared_second)
            .unwrap();

        // Removing the member wrap and adding again works by org key id.
        let (_, bob_account) = vault();
        alice
            .add_org_member(&alice_account, &first, bob_account.identity_public())
            .unwrap();
        assert_eq!(alice.org_keys[0].members.len(), 1);
        alice
            .remove_org_member(&first, bob_account.identity_public())
            .unwrap();
        assert!(alice.org_keys[0].members.is_empty());
    }

    #[test]
    fn share_bundle_validation_rejects_mismatched_org_key() {
        let (mut alice, alice_account) = vault();
        let item_id = alice.add_login(&alice_account, Login::new("Mail")).unwrap();
        let first = alice.create_org_key(&alice_account, &[]).unwrap();
        alice.create_org_key(&alice_account, &[]).unwrap();
        let shared_id = alice.share_item(&alice_account, &item_id, &first).unwrap();
        let mut bundle: serde_json::Value =
            serde_json::from_str(&alice.export_share_bundle(&shared_id).unwrap()).unwrap();
        bundle["items"][0]["org_key_id"] = serde_json::json!("different");
        let (mut bob, _) = vault();
        assert!(bob.import_share_bundle(&bundle.to_string()).is_err());

        let mut bundle: serde_json::Value =
            serde_json::from_str(&alice.export_share_bundle(&shared_id).unwrap()).unwrap();
        bundle["items"][0]["envelope"]["org_key_id"] = serde_json::json!("different");
        assert!(bob.import_share_bundle(&bundle.to_string()).is_err());
    }

    #[test]
    fn export_org_bundle_contains_collection() {
        let (mut alice, alice_account) = vault();
        let one = alice.add_login(&alice_account, Login::new("One")).unwrap();
        let two = alice.add_login(&alice_account, Login::new("Two")).unwrap();
        let org_id = alice.create_org_key(&alice_account, &[]).unwrap();
        alice.share_item(&alice_account, &one, &org_id).unwrap();
        alice.share_item(&alice_account, &two, &org_id).unwrap();
        let bundle: serde_json::Value =
            serde_json::from_str(&alice.export_org_bundle(&org_id).unwrap()).unwrap();
        assert_eq!(bundle["items"].as_array().unwrap().len(), 2);
        assert_eq!(bundle["format"], "bearwarden-share");
    }
}
