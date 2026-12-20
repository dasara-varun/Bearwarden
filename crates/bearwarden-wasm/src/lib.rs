// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! WebAssembly bindings for the Bearwarden browser client.
//!
//! The JavaScript boundary is deliberately small and string-based: vault
//! documents are the same JSON the CLI writes, and every secret crosses the
//! boundary only when the UI explicitly asks for it.

use bearwarden_api::{CipherBlob, RegistrationKeys, RemoteCipher, decode_account_key};
use bearwarden_core::generator::{generate_passphrase, generate_password};
use bearwarden_core::{IdentityPublic, KdfParams, TotpConfig};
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

/// Create an encrypted emergency-access grant for a contact's public identity.
/// `created_at` is Unix seconds; the waiting period is `delay_hours`.
#[wasm_bindgen(js_name = createEmergencyGrant)]
pub fn create_emergency_grant_js(
    store_json: &str,
    password: &str,
    contact_public_json: &str,
    delay_hours: u32,
    created_at: u32,
) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    let contact = parse_member_identity(contact_public_json)?;
    let grant = bearwarden_core::EmergencyGrant::create(
        &account,
        &store.account,
        &contact,
        delay_hours,
        u64::from(created_at),
    )
    .map_err(js_err)?;
    let bytes = grant.to_json().map_err(js_err)?;
    String::from_utf8(bytes).map_err(|err| JsError::new(&err.to_string()))
}

/// Claim an emergency grant using the contact's own vault and password.
/// `now` is Unix seconds; claiming before `created_at + delay_hours` fails.
#[wasm_bindgen(js_name = claimEmergencyGrant)]
pub fn claim_emergency_grant_js(
    grant_json: &str,
    contact_store_json: &str,
    contact_password: &str,
    now: u32,
) -> Result<String, JsError> {
    let grant =
        bearwarden_core::EmergencyGrant::from_json(grant_json.as_bytes()).map_err(js_err)?;
    let store = Store::from_json_str(contact_store_json).map_err(js_err)?;
    let contact = store.unlock(contact_password).map_err(js_err)?;
    let payload = grant.claim(&contact, u64::from(now)).map_err(js_err)?;
    let bytes = serde_json::to_vec(&payload).map_err(js_err)?;
    String::from_utf8(bytes).map_err(|err| JsError::new(&err.to_string()))
}

fn list_org_keys_json(store: &Store) -> Result<String, JsError> {
    let org_keys: Vec<_> = store
        .org_keys
        .iter()
        .map(|envelope| {
            let members: Vec<_> = envelope
                .members
                .iter()
                .map(|member| &member.identity_public)
                .collect();
            serde_json::json!({
                "id": envelope.id,
                "memberCount": envelope.members.len(),
                "members": members,
            })
        })
        .collect();
    serde_json::to_string(&org_keys).map_err(js_err)
}

fn list_shared_items_json(store: &Store) -> Result<String, JsError> {
    let items: Vec<_> = store
        .shared_items
        .iter()
        .map(|item| {
            serde_json::json!({
                "id": item.id,
                "orgKeyId": item.org_key_id,
                "itemId": item.envelope.item_id,
            })
        })
        .collect();
    serde_json::to_string(&items).map_err(js_err)
}

fn parse_member_identity(json: &str) -> Result<IdentityPublic, JsError> {
    IdentityPublic::from_json(json.as_bytes())
        .map_err(|e| JsError::new(&format!("invalid member identity JSON: {e}")))
}

fn parse_member_identity_list(json: &str) -> Result<Vec<IdentityPublic>, JsError> {
    let values: Vec<serde_json::Value> = serde_json::from_str(json)
        .map_err(|e| JsError::new(&format!("invalid member public keys: {e}")))?;
    values
        .iter()
        .map(|value| parse_member_identity(&value.to_string()))
        .collect()
}

/// The public hybrid identity keys for this vault (safe to share so others can
/// wrap org keys to you).
#[wasm_bindgen(js_name = publicIdentity)]
pub fn public_identity_js(store_json: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    store.identity_public_json().map_err(js_err)
}

/// Create a new org key. Wraps the org key under the account key (derived from
/// `password`) and to each member's hybrid identity. Returns
/// `{ "storeJson": ..., "orgKeyId": ... }`.
#[wasm_bindgen(js_name = createOrgKey)]
pub fn create_org_key_js(
    store_json: &str,
    password: &str,
    member_public_keys_json: &str,
) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    let members = parse_member_identity_list(member_public_keys_json)?;
    let org_key_id = store.create_org_key(&account, &members).map_err(js_err)?;
    let result = json!({
        "storeJson": store.to_json_compact().map_err(js_err)?,
        "orgKeyId": org_key_id,
    });
    Ok(result.to_string())
}

/// List org keys as JSON array of `{id, memberCount}`.
#[wasm_bindgen(js_name = listOrgKeys)]
pub fn list_org_keys_js(store_json: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    list_org_keys_json(&store)
}

/// Add a member identity to an org key. Returns the updated store JSON.
#[wasm_bindgen(js_name = addOrgMember)]
pub fn add_org_member_js(
    store_json: &str,
    password: &str,
    org_key_id: &str,
    member_identity_json: &str,
) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    let member = parse_member_identity(member_identity_json)?;
    store
        .add_org_member(&account, org_key_id, &member)
        .map_err(js_err)?;
    store.to_json_compact().map_err(js_err)
}

/// Remove a member identity from an org key. Returns the updated store JSON.
#[wasm_bindgen(js_name = removeOrgMember)]
pub fn remove_org_member_js(
    store_json: &str,
    org_key_id: &str,
    member_identity_json: &str,
) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    let member = parse_member_identity(member_identity_json)?;
    store
        .remove_org_member(org_key_id, &member)
        .map_err(js_err)?;
    store.to_json_compact().map_err(js_err)
}

/// Share an item under an org key. Returns
/// `{ "storeJson": ..., "sharedId": ... }`.
#[wasm_bindgen(js_name = shareItem)]
pub fn share_item_js(
    store_json: &str,
    password: &str,
    item_id: &str,
    org_key_id: &str,
) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    let account = store.unlock(password).map_err(js_err)?;
    let shared_id = store
        .share_item(&account, item_id, org_key_id)
        .map_err(js_err)?;
    let result = json!({
        "storeJson": store.to_json_compact().map_err(js_err)?,
        "sharedId": shared_id,
    });
    Ok(result.to_string())
}

/// List shared items as JSON array of `{id, orgKeyId, itemId}`.
#[wasm_bindgen(js_name = listSharedItems)]
pub fn list_shared_items_js(store_json: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    list_shared_items_json(&store)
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
    let value = store
        .decrypt_shared_item(&account, shared_id)
        .map_err(js_err)?;
    serde_json::to_string(&value).map_err(js_err)
}

/// Stop sharing an item. Returns the updated store JSON.
#[wasm_bindgen(js_name = unshareItem)]
pub fn unshare_item_js(store_json: &str, shared_id: &str) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    store.unshare_item(shared_id).map_err(js_err)?;
    store.to_json_compact().map_err(js_err)
}

/// Export an encrypted share bundle for one shared item.
#[wasm_bindgen(js_name = exportShareBundle)]
pub fn export_share_bundle_js(store_json: &str, shared_id: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    store.export_share_bundle(shared_id).map_err(js_err)
}

/// Export every shared item under an org key as an encrypted bundle.
#[wasm_bindgen(js_name = exportOrgBundle)]
pub fn export_org_bundle_js(store_json: &str, org_key_id: &str) -> Result<String, JsError> {
    let store = Store::from_json_str(store_json).map_err(js_err)?;
    store.export_org_bundle(org_key_id).map_err(js_err)
}

/// Import an encrypted share bundle. Returns the updated store JSON.
#[wasm_bindgen(js_name = importShareBundle)]
pub fn import_share_bundle_js(store_json: &str, bundle_json: &str) -> Result<String, JsError> {
    let mut store = Store::from_json_str(store_json).map_err(js_err)?;
    store.import_share_bundle(bundle_json).map_err(js_err)?;
    store.to_json_compact().map_err(js_err)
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

    fn import_inner(
        &mut self,
        format: &str,
        bytes: &[u8],
        skip_existing: bool,
    ) -> Result<String, JsError> {
        let format = ImportFormat::parse(format).ok_or_else(|| {
            JsError::new("format must be bearwarden, bitwarden, csv, keepass-xml, or 1pux")
        })?;
        let report = bearwarden_vault::parse(format, bytes).map_err(js_err)?;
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

    /// Import logins from text. Returns `{added, skipped}` as JSON.
    #[wasm_bindgen(js_name = import)]
    pub fn import(
        &mut self,
        format: &str,
        text: &str,
        skip_existing: bool,
    ) -> Result<String, JsError> {
        self.import_inner(format, text.as_bytes(), skip_existing)
    }

    /// Import logins from raw bytes (for binary formats such as 1PUX ZIP
    /// archives). Returns `{added, skipped}` as JSON.
    #[wasm_bindgen(js_name = importBytes)]
    pub fn import_bytes(
        &mut self,
        format: &str,
        bytes: &[u8],
        skip_existing: bool,
    ) -> Result<String, JsError> {
        self.import_inner(format, bytes, skip_existing)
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

    /// Public hybrid identity keys only, for sharing with other members.
    #[wasm_bindgen(js_name = identityPublic)]
    pub fn identity_public(&self) -> Result<String, JsError> {
        self.store.identity_public_json().map_err(js_err)
    }

    /// List org keys as JSON array of `{id, memberCount}`.
    #[wasm_bindgen(js_name = listOrgKeys)]
    pub fn list_org_keys(&self) -> Result<String, JsError> {
        list_org_keys_json(&self.store)
    }

    /// Create a new org key and return its id.
    #[wasm_bindgen(js_name = createOrgKey)]
    pub fn create_org_key(&mut self, member_public_keys_json: &str) -> Result<String, JsError> {
        let members = parse_member_identity_list(member_public_keys_json)?;
        self.store
            .create_org_key(&self.account, &members)
            .map_err(js_err)
    }

    /// Add a member identity to an org key. Returns the updated store JSON.
    #[wasm_bindgen(js_name = addOrgMember)]
    pub fn add_org_member(
        &mut self,
        org_key_id: &str,
        member_identity_json: &str,
    ) -> Result<String, JsError> {
        let member = parse_member_identity(member_identity_json)?;
        self.store
            .add_org_member(&self.account, org_key_id, &member)
            .map_err(js_err)?;
        self.store.to_json_compact().map_err(js_err)
    }

    /// Remove a member identity from an org key. Returns the updated store JSON.
    #[wasm_bindgen(js_name = removeOrgMember)]
    pub fn remove_org_member(
        &mut self,
        org_key_id: &str,
        member_identity_json: &str,
    ) -> Result<String, JsError> {
        let member = parse_member_identity(member_identity_json)?;
        self.store
            .remove_org_member(org_key_id, &member)
            .map_err(js_err)?;
        self.store.to_json_compact().map_err(js_err)
    }

    /// Share a login under an org key and return the share id.
    #[wasm_bindgen(js_name = shareItem)]
    pub fn share_item(&mut self, item_id: &str, org_key_id: &str) -> Result<String, JsError> {
        self.store
            .share_item(&self.account, item_id, org_key_id)
            .map_err(js_err)
    }

    /// List shared items as JSON array of `{id, orgKeyId, itemId}`.
    #[wasm_bindgen(js_name = listSharedItems)]
    pub fn list_shared_items(&self) -> Result<String, JsError> {
        list_shared_items_json(&self.store)
    }

    /// Decrypt a shared item, returning the login JSON.
    #[wasm_bindgen(js_name = decryptSharedItem)]
    pub fn decrypt_shared_item(&self, shared_id: &str) -> Result<String, JsError> {
        let value = self
            .store
            .decrypt_shared_item(&self.account, shared_id)
            .map_err(js_err)?;
        serde_json::to_string(&value).map_err(js_err)
    }

    /// Stop sharing an item.
    #[wasm_bindgen(js_name = unshareItem)]
    pub fn unshare_item(&mut self, shared_id: &str) -> Result<(), JsError> {
        self.store.unshare_item(shared_id).map_err(js_err)
    }

    /// Export an encrypted share bundle for one shared item.
    #[wasm_bindgen(js_name = exportShareBundle)]
    pub fn export_share_bundle(&self, shared_id: &str) -> Result<String, JsError> {
        self.store.export_share_bundle(shared_id).map_err(js_err)
    }

    /// Export every shared item under an org key as an encrypted bundle.
    #[wasm_bindgen(js_name = exportOrgBundle)]
    pub fn export_org_bundle(&self, org_key_id: &str) -> Result<String, JsError> {
        self.store.export_org_bundle(org_key_id).map_err(js_err)
    }

    /// Import an encrypted share bundle. Returns the number of shares merged.
    #[wasm_bindgen(js_name = importShareBundle)]
    pub fn import_share_bundle(&mut self, bundle_json: &str) -> Result<u32, JsError> {
        let count = self
            .store
            .import_share_bundle(bundle_json)
            .map_err(js_err)?;
        Ok(count as u32)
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
