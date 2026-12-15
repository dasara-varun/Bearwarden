// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Server sync commands: register, push, and pull.
//!
//! Every command re-authenticates and keeps the access token in memory only.
//! The small `sync.json` file records the server URL, the account email, and
//! the mapping from local item ids to server cipher ids. It contains no keys or
//! secrets, but is written with `0600` like the vault.

use std::collections::BTreeMap;
use std::fs;

use anyhow::{Context, Result, bail};
use bearwarden_api::{
    CipherBlob, Client, RegistrationKeys, decode_account_key, decrypt_sync, normalize_email,
};
use bearwarden_vault::Store;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Settings, home_dir, load_store, read_password, save_store, write_private_file};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SyncState {
    pub server: String,
    pub email: String,
    /// Local item id -> server cipher id.
    #[serde(default)]
    pub items: BTreeMap<String, String>,
}

fn state_path(settings: &Settings) -> std::path::PathBuf {
    home_dir(settings).join("sync.json")
}

fn load_state(settings: &Settings) -> Result<SyncState> {
    let path = state_path(settings);
    let bytes = fs::read(&path).with_context(|| {
        format!(
            "not connected to a server; run `bearwarden register --server URL --email YOU` first (looked for {})",
            path.display()
        )
    })?;
    serde_json::from_slice(&bytes).context("parsing sync.json")
}

fn save_state(settings: &Settings, state: &SyncState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state)?;
    write_private_file(&state_path(settings), &bytes)
}

fn connect(settings: &Settings, state: &SyncState) -> Result<(Client, Zeroizing<String>)> {
    let password = read_password(settings, "Master password: ", false)?;
    let mut client = Client::new(&state.server);
    client
        .login(&state.email, &password)
        .with_context(|| format!("signing in to {}", state.server))?;
    Ok((client, password))
}

/// Create the local vault (if needed), register on the server, and push any
/// local items. The account's owner id becomes the server profile id.
pub fn cmd_register(settings: &Settings, server: &str, email: &str) -> Result<()> {
    let server = server.trim().trim_end_matches('/').to_owned();
    if server.is_empty() {
        bail!("--server must be an http(s) URL");
    }
    let email = email.trim().to_owned();
    if !email.contains('@') || email.len() < 5 {
        bail!("--email must look like an email address");
    }

    let path = crate::store_path(settings);
    let (mut store, account, password) = if path.exists() {
        let store = load_store(settings)?;
        let password = read_password(settings, "Master password: ", false)?;
        let account = store.unlock(&password).context("unlocking local vault")?;
        (store, account, password)
    } else {
        let password = read_password(settings, "Choose a master password: ", true)?;
        let (store, account) = Store::create(&password, bearwarden_core::KdfParams::generate()?)
            .context("creating local vault")?;
        (store, account, password)
    };

    let keys = RegistrationKeys::from_store(&store)?;
    let mut client = Client::new(&server);
    // Fail early with a clear message if the URL is wrong.
    client
        .prelogin(&email)
        .with_context(|| format!("connecting to {server}"))?;
    client
        .register(&email, "Bearwarden user", &password, &keys)
        .with_context(|| format!("registering {email} on {server}"))?;
    client
        .login(&email, &password)
        .with_context(|| format!("signing in to {server}"))?;

    let sync = client.sync()?;
    store
        .rebind_owner(&account, &sync.profile.id)
        .context("binding the vault to the server profile")?;

    let mut state = SyncState {
        server: server.clone(),
        email: email.clone(),
        items: BTreeMap::new(),
    };
    let mut pushed = 0usize;
    for item in &store.items {
        let server_id = client.create_blob(&CipherBlob::new(item))?;
        state.items.insert(item.id.clone(), server_id);
        pushed += 1;
    }
    save_store(settings, &store)?;
    save_state(settings, &state)?;

    println!("Registered {email} on {server}");
    println!("Local items: {} (uploaded {pushed})", store.items.len());
    println!("Next: bearwarden push   # upload changes");
    println!("      bearwarden pull   # fetch items from another device");
    Ok(())
}

/// Join an existing Bearwarden account on a fresh device.
///
/// The server's opaque `key` field carries the full v2 account envelope (KDF
/// parameters/salt, wrapped account key, hybrid identity). Signing in fetches
/// it, the master password unlocks it locally, and every readable v2 cipher is
/// downloaded into a new `vault.json` bound to the server profile id.
pub fn cmd_join(settings: &Settings, server: &str, email: &str) -> Result<()> {
    let server = server.trim().trim_end_matches('/').to_owned();
    if server.is_empty() {
        bail!("--server must be an http(s) URL");
    }
    let email = normalize_email(email);
    if !email.contains('@') || email.len() < 5 {
        bail!("--email must look like an email address");
    }
    let path = crate::store_path(settings);
    if path.exists() {
        bail!(
            "a local vault already exists at {}; use `bearwarden pull` for a vault already bound to this account, or pass a fresh --home",
            path.display()
        );
    }

    let password = read_password(settings, "Master password: ", false)?;
    let mut client = Client::new(&server);
    client
        .prelogin(&email)
        .with_context(|| format!("connecting to {server}"))?;
    let tokens = client
        .login(&email, &password)
        .with_context(|| format!("signing in to {server} as {email}"))?;
    let sync = client.sync()?;
    let key = sync
        .profile
        .key
        .as_deref()
        .or(tokens.key.as_deref())
        .ok_or_else(|| anyhow::anyhow!("the server did not return this account's key envelope"))?;
    let envelope =
        decode_account_key(key).context("this server account is not a Bearwarden v2 account")?;
    let mut store = Store::from_account(&sync.profile.id, envelope)
        .context("bootstrapping a vault from the account envelope")?;
    let account = store
        .unlock(&password)
        .context("unlocking the account envelope with the master password")?;

    let (logins, failed) = decrypt_sync(&account, &sync);
    let mut state = SyncState {
        server: server.clone(),
        email: email.clone(),
        items: BTreeMap::new(),
    };
    let failed_count = failed.len();
    for remote in logins {
        state
            .items
            .insert(remote.item.id.clone(), remote.server_id.clone());
        store
            .insert_item(&account, remote.item)
            .context("inserting a decrypted server item")?;
    }
    let pulled = store.items.len();
    save_store(settings, &store)?;
    save_state(settings, &state)?;

    println!("Joined {email} on {server}");
    println!("Pulled {pulled} item(s) into {}", path.display());
    for (server_id, error) in failed {
        eprintln!("warning: could not decrypt cipher {server_id}: {error}");
    }
    if failed_count > 0 {
        eprintln!("warning: {failed_count} remote cipher(s) were skipped as unreadable");
    }
    println!("Next: bearwarden push   # upload changes");
    Ok(())
}

/// Upload new items and refresh changed ones. Never deletes remote items.
pub fn cmd_push(settings: &Settings) -> Result<()> {
    let mut state = load_state(settings)?;
    let store = load_store(settings)?;
    let (client, _password) = connect(settings, &state)?;
    let sync = client.sync()?;
    if store.owner_id != sync.profile.id {
        bail!(
            "local vault is not bound to this server profile; register this vault or pull into a fresh one"
        );
    }
    let mut created = 0usize;
    let mut updated = 0usize;
    for item in &store.items {
        let blob = CipherBlob::new(item);
        match state.items.get(&item.id) {
            Some(server_id) => {
                client.update_blob(server_id, &blob)?;
                updated += 1;
            }
            None => {
                let server_id = client.create_blob(&blob)?;
                state.items.insert(item.id.clone(), server_id);
                created += 1;
            }
        }
    }
    save_state(settings, &state)?;
    println!(
        "Pushed {} item(s): {created} new, {updated} updated",
        store.items.len()
    );
    Ok(())
}

/// Download and decrypt every v2 item this account can read. Local items win on
/// id conflicts; the command reports what it added and what it skipped.
pub fn cmd_pull(settings: &Settings) -> Result<()> {
    let mut state = load_state(settings)?;
    let mut store = load_store(settings)?;
    let (client, password) = connect(settings, &state)?;
    let sync = client.sync()?;
    if store.owner_id != sync.profile.id {
        bail!("local vault is not bound to this server profile; pull into a fresh vault instead");
    }
    let account = store.unlock(&password)?;

    let (logins, failed) = decrypt_sync(&account, &sync);
    let mut added = 0usize;
    let mut present = 0usize;
    for remote in logins {
        state
            .items
            .insert(remote.item.id.clone(), remote.server_id.clone());
        if store.items.iter().any(|item| item.id == remote.item.id) {
            present += 1;
            continue;
        }
        store
            .insert_item(&account, remote.item)
            .context("inserting a decrypted server item")?;
        added += 1;
    }
    save_store(settings, &store)?;
    save_state(settings, &state)?;

    println!(
        "Pulled {} item(s): {added} new, {present} already local",
        added + present
    );
    for (server_id, error) in failed {
        eprintln!("warning: could not decrypt cipher {server_id}: {error}");
    }
    Ok(())
}

/// Print the account profile and item counts from the server.
pub fn cmd_status(settings: &Settings) -> Result<()> {
    let state = load_state(settings)?;
    let (client, _password) = connect(settings, &state)?;
    let sync = client.sync()?;
    let blobs = sync
        .ciphers
        .iter()
        .filter(|cipher| {
            cipher
                .data
                .as_deref()
                .is_some_and(bearwarden_api::is_v2_blob)
        })
        .count();
    println!("Server: {}", state.server);
    println!("Email:  {}", sync.profile.email);
    println!("Owner:  {}", sync.profile.id);
    println!(
        "Remote: {} cipher(s), {blobs} Bearwarden v2 blob(s)",
        sync.ciphers.len()
    );
    let store = load_store(settings)?;
    println!("Local:  {} item(s)", store.items.len());
    if store.owner_id != sync.profile.id {
        println!("Status: local vault is not bound to this profile");
    }
    Ok(())
}
