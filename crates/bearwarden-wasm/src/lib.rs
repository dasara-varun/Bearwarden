// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! WebAssembly bindings for the Bearwarden browser client.
//!
//! The JavaScript boundary is deliberately small and string-based: vault
//! documents are the same JSON the CLI writes, and every secret crosses the
//! boundary only when the UI explicitly asks for it.

use bearwarden_api::{CipherBlob, RegistrationKeys, RemoteCipher, decode_account_key};
use bearwarden_core::generator::{generate_passphrase, generate_password};
use bearwarden_core::{
    IdentityPublic, KdfParams, TotpConfig,
};
use bearwarden_vault::{ExportFormat, ImportFormat, Login, Store};
use serde_json::json;
use wasm_bindgen::prelude::*;

// Enable getrandom 0.4's wasm backend through feature unification.
#[cfg(target_arch = "wasm32")]
use getrandom_v4 as _;

fn js_err(error: impl std::fmt::Display) -> JsError {
    JsError::new(&error.to_string())
}

/// Install a readable panic message in the browser console.
#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
}

/// Create a fresh vault and return its encrypted JSON document.
#[wasm_bindgen(js_name = createVault)]
pub fn create_vault(password: &str, mobile: bool) -> Result<String, JsError> {
    let kdf = if mobile {
        KdfParams::generate_mobile().map_err(js_err)?
    } else {
        KdfParams::generate().map_err(js_err)?
    };
    let (store, _account) = Store::create(password, kdf).map_err(js_err)?;
    store.to_json_compact().map_err(js_err)
}

/// Unlock a vault document, returning a session that owns the decrypted keys.
#[wasm_bindgen(js_name = unlockVault)]
pub fn unlock_vault(store_json: &str, password: &str) -> Result<Session, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    Ok(Session { store, account })
}

/// Non-secret metadata for the unlock screen.
#[wasm_bindgen(js_name = vaultMeta)]
pub fn vault_meta(store_json: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    Ok(json!({
        "format": store.account.v,
        "storeVersion": store.v,
        "items": store.items.len(),
        "ownerId": store.owner_id,
        "kdf": store.account.kdf.algorithm,
        "mCost": store.account.kdf.m_cost,
        "tCost": store.account.kdf.t_cost,
        "pCost": store.account.kdf.p_cost,
    })
    .to_string())
}

#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password_js(length: usize) -> String {
    generate_password(length)
}

#[wasm_bindgen(js_name = generatePassphrase)]
pub fn generate_passphrase_js(words: usize) -> String {
    generate_passphrase(words)
}

/// Current TOTP code and countdown for an item's `otpauth` URI or base32 secret.
#[wasm_bindgen(js_name = totpCode)]
pub fn totp_code(secret: &str, unix_seconds: f64) -> Result<String, JsError> {
    let config = TotpConfig::parse(secret).map_err(js_err)?;
    let time = if unix_seconds.is_finite() && unix_seconds > 0.0 {
        unix_seconds as u64
    } else {
        0
    };
    Ok(json!({
        "code": config.code(time),
        "digits": config.digits(),
        "period": config.period(),
        "remaining": config.remaining(time),
    })
    .to_string())
}

/// Bitwarden-compatible server authentication hash for registration/login.
///
/// Used only for the server handshake; vault encryption keeps its own Argon2id
/// KDF and never uses this value.
#[wasm_bindgen(js_name = authHash)]
pub fn auth_hash(password: &str, email: &str, iterations: u32) -> Result<String, JsError> {
    if iterations == 0 || iterations > 10_000_000 {
        return Err(JsError::new("unreasonable KDF iteration count"));
    }
    Ok(bearwarden_api::master_password_hash(
        password, email, iterations,
    ))
}

/// Opaque registration keys derived from a vault document.
#[wasm_bindgen(js_name = registrationKeys)]
pub fn registration_keys(store_json: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    let keys = RegistrationKeys::from_store(&store).map_err(js_err)?;
    Ok(json!({
        "key": keys.key,
        "publicKey": keys.public_key,
        "wrappedPrivateKey": keys.wrapped_private_key,
    })
    .to_string())
}

/// Bootstrap an empty local vault document from a server account's opaque
/// `key` envelope. Unlock it with the master password and pull ciphers next.
#[wasm_bindgen(js_name = vaultFromAccountKey)]
pub fn vault_from_account_key(account_key: &str, owner_id: &str) -> Result<String, JsError> {
    let envelope = decode_account_key(account_key).map_err(js_err)?;
    let store = Store::from_account(owner_id, envelope).map_err(js_err)?;
    store.to_json_compact().map_err(js_err)
}

#[wasm_bindgen(js_name = coreVersion)]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Change the master password of a vault document.
///
/// Returns a new encrypted vault document that unlocks with `new_password`.
/// Items are untouched because the account key is unchanged.
#[wasm_bindgen(js_name = changePassword)]
pub fn change_password(
    store_json: &str,
    old_password: &str,
    new_password: &str,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    let new_kdf = KdfParams {
        m_cost,
        t_cost,
        p_cost,
        ..store.account.kdf.clone()
    };
    new_kdf.validate().map_err(js_err)?;
    let _unlocked = store
        .change_master_password(old_password, new_password, new_kdf)
        .map_err(js_err)?;
    store.to_json_compact().map_err(js_err)
}

/// Rotate the account key of a vault document.
///
/// Re-wraps every item DEK under a fresh account key; item payloads are
/// unchanged. Returns a new encrypted vault document that unlocks with the
/// same `password`.
#[wasm_bindgen(js_name = rotateAccountKey)]
pub fn rotate_account_key_js(store_json: &str, password: &str) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    let _unlocked = store.rotate_account_key(password).map_err(js_err)?;
    store.to_json_compact().map_err(js_err)
}

/// Create a new org key. Wraps the org key under the account key (derived from
/// `password`) and to each member's hybrid identity. Returns the org key JSON.
#[wasm_bindgen(js_name = createOrgKey)]
pub fn create_org_key_js(
    store_json: &str,
    password: &str,
    member_public_keys_json: &str,
) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    let members: Vec<IdentityPublic> = serde_json::from_str(member_public_keys_json)
        .map_err(|e| JsError::new(&format!("invalid member public keys: {e}")))?;
    let _org_key_id = store
        .create_org_key(&account, &members)
        .map_err(js_err)?;
    Ok(store.to_json_compact().map_err(js_err)?)
}

/// List org keys as JSON array of {id, memberCount}.
#[wasm_bindgen(js_name = listOrgKeys)]
pub fn list_org_keys_js(store_json: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    let org_keys: Vec<_> = store
        .org_keys
        .iter()
        .enumerate()
        .map(|(i, e)| {
            serde_json::json!({
                "index": i,
                "memberCount": e.members.len(),
            })
        })
        .collect();
    Ok(serde_json::to_string(&org_keys).map_err(js_err)?)
}

/// Unwrap org keys shared with this user. Returns JSON array of unwrapped org keys.
#[wasm_bindgen(js_name = unwrapOrgKeysShared)]
pub fn unwrap_org_keys_shared_js(store_json: &str, password: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    let keys = store
        .unwrap_org_key_shared(&account)
        .map_err(js_err)?
        .into_iter()
        .map(|k| serde_json::to_string(&k.as_ref()).map_err(js_err))
        .collect::<Result<Vec<_>, JsError>>()?;
    Ok(serde_json::to_string(&keys).map_err(js_err)?)
}

/// Share an item under an org key. Returns the shared item id.
#[wasm_bindgen(js_name = shareItem)]
pub fn share_item_js(
    store_json: &str,
    password: &str,
    item_id: &str,
    org_key_index: u32,
) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    let _shared_id = store
        .share_item(&account, item_id, org_key_index as usize)
        .map_err(js_err)?;
    Ok(store.to_json_compact().map_err(js_err)?)
}

/// List shared items as JSON array of {id, orgKeyId}.
#[wasm_bindgen(js_name = listSharedItems)]
pub fn list_shared_items_js(store_json: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    let items: Vec<_> = store
        .list_shared_items()
        .into_iter()
        .map(|(id, org_key_id)| {
            serde_json::json!({ "id": id, "orgKeyId": org_key_id })
        })
        .collect();
    Ok(serde_json::to_string(&items).map_err(js_err)?)
}

/// Decrypt a shared item. Returns the decrypted item JSON.
#[wasm_bindgen(js_name = decryptSharedItem)]
pub fn decrypt_shared_item_js(
    store_json: &str,
    password: &str,
    shared_id: &str,
) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    let value = store.decrypt_shared_item(&account, shared_id).map_err(js_err)?;
    Ok(serde_json::to_string(&value).map_err(js_err)?)
}

/// Stop sharing an item.
#[wasm_bindgen(js_name = unshareItem)]
pub fn unshare_item_js(store_json: &str, shared_id: &str) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    store.unshare_item(shared_id).map_err(js_err)?;
    Ok(store.to_json_compact().map_err(js_err)?)
}

/// An unlocked vault held in browser memory. Dropping it drops the account key.
#[wasm_bindgen]
pub struct Session {
    store: Store,
    account: bearwarden_core::UnlockedAccount,
}

#[wasm_bindgen]
impl Session {
    /// The full encrypted document; persist this after every mutation.
    #[wasm_bindgen(js_name = storeJson)]
    pub fn store_json(&self) -> Result<String, JsError> {
        self.store.to_json_compact().map_err(js_err)
    }

    #[wasm_bindgen(js_name = itemCount)]
    pub fn item_count(&self) -> usize {
        self.store.items.len()
    }

    #[wasm_bindgen(js_name = addLogin)]
    pub fn add_login(
        &mut self,
        name: &str,
        username: &str,
        password: &str,
        url: &str,
        notes: &str,
        totp: &str,
    ) -> Result<String, JsError> {
        let login = Login {
            name: name.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            url: url.to_owned(),
            notes: notes.to_owned(),
            totp: totp.to_owned(),
        };
        self.store.add_login(&self.account, login).map_err(js_err)
    }

    /// A JSON array without passwords, suitable for the list pane.
    #[wasm_bindgen(js_name = list)]
    pub fn list(&self) -> Result<String, JsError> {
        let (rows, _failed) = self.store.list_logins(&self.account);
        let items: Vec<_> = rows
            .iter()
            .map(|(id, login)| {
                json!({
                    "id": id,
                    "name": login.name,
                    "username": login.username,
                    "url": login.url,
                    "hasPassword": !login.password.is_empty(),
                    "hasTotp": !login.totp.is_empty(),
                })
            })
            .collect();
        serde_json::to_string(&items).map_err(js_err)
    }

    /// The complete decrypted login for the detail pane.
    /// Replace every field of an existing login, re-encrypting in place.
    // A flat argument list is the friendliest shape for JavaScript callers.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(js_name = updateLogin)]
    pub fn update_login(
        &mut self,
        id: &str,
        name: &str,
        username: &str,
        password: &str,
        url: &str,
        notes: &str,
        totp: &str,
    ) -> Result<(), JsError> {
        let login = Login {
            name: name.to_owned(),
            username: username.to_owned(),
            password: password.to_owned(),
            url: url.to_owned(),
            notes: notes.to_owned(),
            totp: totp.to_owned(),
        };
        self.store
            .update_login(&self.account, id, login)
            .map_err(js_err)
    }

    #[wasm_bindgen(js_name = getLogin)]
    pub fn get_login(&self, id: &str) -> Result<String, JsError> {
        let login = self.store.login(&self.account, id).map_err(js_err)?;
        serde_json::to_string(&json!({
            "id": id,
            "name": login.name,
            "username": login.username,
            "password": login.password,
            "url": login.url,
            "notes": login.notes,
            "totp": login.totp,
        }))
        .map_err(js_err)
    }

    #[wasm_bindgen(js_name = getField)]
    pub fn get_field(&self, id: &str, field: &str) -> Result<String, JsError> {
        let login = self.store.login(&self.account, id).map_err(js_err)?;
        login
            .field(field)
            .map(str::to_owned)
            .ok_or_else(|| JsError::new("unknown field"))
    }

    #[wasm_bindgen(js_name = renameLogin)]
    pub fn rename_login(&mut self, id: &str, name: &str) -> Result<(), JsError> {
        let mut login = self.store.login(&self.account, id).map_err(js_err)?;
        login.name = name.to_owned();
        self.store
            .update_login(&self.account, id, login)
            .map_err(js_err)
    }

    #[wasm_bindgen(js_name = remove)]
    pub fn remove(&mut self, id: &str) -> Result<(), JsError> {
        self.store.remove_login(id).map_err(js_err)?;
        Ok(())
    }

    /// Import logins from text. Returns `{added, skipped}` as JSON.
    #[wasm_bindgen(js_name = import)]
    pub fn import(
        &mut self,
        format: &str,
        text: &str,
        skip_existing: bool,
    ) -> Result<String, JsError> {
        let format = ImportFormat::parse(format)
            .ok_or_else(|| JsError::new("format must be bearwarden, bitwarden, or csv"))?;
        let report = bearwarden_vault::parse(format, text.as_bytes()).map_err(js_err)?;
        let existing: Vec<(String, String)> = if skip_existing {
            self.store
                .list_logins(&self.account)
                .0
                .into_iter()
                .map(|(_, login)| (login.name.to_lowercase(), login.username.to_lowercase()))
                .collect()
        } else {
            Vec::new()
        };
        let mut added = 0usize;
        let mut skipped = report.skipped;
        for login in report.items {
            if skip_existing
                && existing.iter().any(|(name, username)| {
                    *name == login.name.to_lowercase() && *username == login.username.to_lowercase()
                })
            {
                skipped += 1;
                continue;
            }
            self.store.add_login(&self.account, login).map_err(js_err)?;
            added += 1;
        }
        Ok(json!({ "added": added, "skipped": skipped }).to_string())
    }

    /// Plaintext export. The UI must confirm and warn before showing this.
    #[wasm_bindgen(js_name = export)]
    pub fn export(&self, format: &str) -> Result<String, JsError> {
        let format = ExportFormat::parse(format).ok_or_else(|| {
            JsError::new("format must be bearwarden, bitwarden, csv, or bitwarden-csv")
        })?;
        let bytes = bearwarden_vault::export(&self.store, &self.account, format).map_err(js_err)?;
        String::from_utf8(bytes).map_err(js_err)
    }

    #[wasm_bindgen(js_name = identity)]
    pub fn identity(&self) -> Result<String, JsError> {
        self.store.identity_json().map_err(js_err)
    }

    /// The owner id bound into every item's AAD.
    #[wasm_bindgen(js_name = ownerId)]
    pub fn owner_id(&self) -> String {
        self.store.owner_id.clone()
    }

    /// Re-bind all items to a server-assigned profile id, re-encrypting them.
    #[wasm_bindgen(js_name = rebindOwner)]
    pub fn rebind_owner(&mut self, owner_id: &str) -> Result<(), JsError> {
        self.store
            .rebind_owner(&self.account, owner_id)
            .map_err(js_err)
    }

    /// The opaque v2 blob to upload for one local item.
    #[wasm_bindgen(js_name = blobForItem)]
    pub fn blob_for_item(&self, id: &str) -> Result<String, JsError> {
        let item = self
            .store
            .items
            .iter()
            .find(|item| item.id == id)
            .ok_or_else(|| JsError::new("item not found"))?;
        CipherBlob::new(item).encode().map_err(js_err)
    }

    /// Decrypt and merge remote ciphers from `/api/sync`.
    ///
    /// Returns `{added, present, failed:[{serverId,error}], items:[{id,serverId}]}`.
    /// Unreadable or non-blob ciphers are reported in `failed`, never silently
    /// dropped, and existing local items are left untouched.
    #[wasm_bindgen(js_name = pullCiphers)]
    pub fn pull_ciphers(&mut self, ciphers_json: &str) -> Result<String, JsError> {
        let ciphers: Vec<RemoteCipher> = serde_json::from_str(ciphers_json).map_err(js_err)?;
        let mut added = 0usize;
        let mut present = 0usize;
        let mut failed = Vec::new();
        let mut items = Vec::new();
        for cipher in &ciphers {
            if cipher.deleted_date.is_some() {
                continue;
            }
            match bearwarden_api::decrypt_remote(&self.account, &self.store.owner_id, cipher) {
                Ok(remote) => {
                    let item_id = remote.item.id.clone();
                    items.push(json!({ "id": item_id, "serverId": remote.server_id }));
                    if self.store.items.iter().any(|item| item.id == item_id) {
                        present += 1;
                    } else {
                        self.store
                            .insert_item(&self.account, remote.item)
                            .map_err(js_err)?;
                        added += 1;
                    }
                }
                Err(error) => {
                    failed.push(json!({ "serverId": cipher.id, "error": error.to_string() }));
                }
            }
        }
        Ok(json!({
            "added": added,
            "present": present,
            "failed": failed,
            "items": items,
        })
        .to_string())
    }

    /// Counts for the health strip: total, readable, and unreadable items.
    #[wasm_bindgen(js_name = health)]
    pub fn health(&self) -> Result<String, JsError> {
        let (rows, failed) = self.store.list_logins(&self.account);
        Ok(json!({
            "total": self.store.items.len(),
            "readable": rows.len(),
            "unreadable": failed.len(),
        })
        .to_string())
    }
}
