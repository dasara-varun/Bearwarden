// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! End-to-end test against a running, unmodified Vaultwarden server.
//!
//! Run with:
//!
//! ```text
//! BEARWARDEN_TEST_URL=http://127.0.0.1:8080 cargo test -p bearwarden-api --test live_vaultwarden -- --nocapture
//! ```
//!
//! When `BEARWARDEN_TEST_URL` is not set the test returns immediately so the
//! normal suite stays offline. The server must allow signups and return the
//! verification token from the registration endpoint (Vaultwarden's default
//! when SMTP is not configured). A unique throwaway account is created on each
//! run.

use std::time::{SystemTime, UNIX_EPOCH};

use bearwarden_api::{CipherBlob, Client, RegistrationKeys, decode_account_key, decrypt_sync};
use bearwarden_core::KdfParams;
use bearwarden_vault::{Login, Store};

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
fn round_trip_against_live_vaultwarden() {
    let Ok(url) = std::env::var("BEARWARDEN_TEST_URL") else {
        eprintln!("skipping live Vaultwarden test: BEARWARDEN_TEST_URL is not set");
        return;
    };

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let email = format!("bearwarden+{stamp}-{}@example.com", std::process::id());
    let password = "correct horse battery staple";
    let name = "Live Test";

    // A fresh local vault. Registration publishes only its public identity and
    // wrapped keys; the master password never reaches the server.
    let (mut store, account) = Store::create(password, cheap_kdf()).unwrap();
    let mut client = Client::new(&url);
    client.prelogin(&email).unwrap();
    let keys = RegistrationKeys::from_store(&store).unwrap();
    client.register(&email, name, password, &keys).unwrap();
    let tokens = client.login(&email, password).unwrap();
    assert!(!tokens.access_token.is_empty());
    let mut sync = client.sync().unwrap();
    assert_eq!(sync.profile.email, email);
    assert!(sync.ciphers.is_empty());

    // A fresh device bootstraps solely from the opaque account key the server
    // returns on login/sync, then unlocks it locally with the same password.
    let server_key = sync
        .profile
        .key
        .as_deref()
        .or(tokens.key.as_deref())
        .expect("server returns the account key envelope");
    let joined_envelope = decode_account_key(server_key).unwrap();
    let joined_store = Store::from_account(&sync.profile.id, joined_envelope).unwrap();
    let joined_account = joined_store.unlock(password).unwrap();
    assert_eq!(joined_account.account_key(), account.account_key());
    assert!(joined_store.unlock("wrong password long enough").is_err());

    // Bind the local vault to the server profile id, which is the AAD owner.
    let owner_id = sync.profile.id.clone();
    store.rebind_owner(&account, &owner_id).unwrap();

    // Push an item as an opaque v2 blob.
    let login = Login {
        name: "GitHub".to_owned(),
        username: "octocat".to_owned(),
        password: "hunter2-very-long".to_owned(),
        url: "https://github.com".to_owned(),
        notes: "note".to_owned(),
        totp: "JBSWY3DPEHPK3PXP".to_owned(),
    };
    let item_id = store.add_login(&account, login.clone()).unwrap();
    let item = store.items.iter().find(|i| i.id == item_id).unwrap();
    let server_id = client.create_blob(&CipherBlob::new(item)).unwrap();
    assert!(!server_id.is_empty());

    // The server must not have received any plaintext login field.
    sync = client.sync().unwrap();
    assert_eq!(sync.ciphers.len(), 1);
    let remote = &sync.ciphers[0];
    assert_eq!(remote.id, server_id);
    assert_eq!(remote.r#type, 1);
    assert!(remote.name.is_none(), "name must stay inside the blob");
    let raw = remote.data.clone().unwrap();
    assert!(bearwarden_api::is_v2_blob(&raw));
    assert!(!raw.contains("GitHub"));
    assert!(!raw.contains("octocat"));
    assert!(!raw.contains("hunter2"));
    let raw = raw.as_str();

    // Decrypt locally and check every field survived the round trip.
    let (logins, failed) = decrypt_sync(&account, &sync);
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].server_id, server_id);
    assert_eq!(logins[0].item.id, item_id);
    assert_eq!(logins[0].login, login);

    // The device that joined from the account key can decrypt the uploaded
    // cipher using only what the server returned.
    let (joined_logins, joined_failed) = decrypt_sync(&joined_account, &sync);
    assert!(joined_failed.is_empty(), "{joined_failed:?}");
    assert_eq!(joined_logins.len(), 1);
    assert_eq!(joined_logins[0].login, login);

    // Update in place.
    let mut edited = login.clone();
    edited.password = "rotated-password-123".to_owned();
    store
        .update_login(&account, &item_id, edited.clone())
        .unwrap();
    let item = store.items.iter().find(|i| i.id == item_id).unwrap();
    client
        .update_blob(&server_id, &CipherBlob::new(item))
        .unwrap();
    sync = client.sync().unwrap();
    let (logins, failed) = decrypt_sync(&account, &sync);
    assert!(failed.is_empty());
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].login.password, "rotated-password-123");

    // The same ciphertext cannot be decrypted under a different owner id.
    let other_id = stand_in_owner();
    assert!(
        CipherBlob::decode(raw)
            .unwrap()
            .decrypt(&account, &other_id)
            .is_err()
    );

    // Add a second item, then trash the first one.
    let second_id = store
        .add_login(
            &account,
            Login {
                name: "Mail".to_owned(),
                username: "me@example.com".to_owned(),
                ..Login::default()
            },
        )
        .unwrap();
    let second_item = store.items.iter().find(|i| i.id == second_id).unwrap();
    let second_server_id = client.create_blob(&CipherBlob::new(second_item)).unwrap();
    client.delete_cipher(&server_id).unwrap();

    sync = client.sync().unwrap();
    let (logins, failed) = decrypt_sync(&account, &sync);
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].server_id, second_server_id);
    assert_eq!(logins[0].login.name, "Mail");

    client.logout();
    assert!(client.token().is_none());
    assert!(client.sync().is_err(), "unauthenticated sync must fail");

    eprintln!("live Vaultwarden round trip passed for {email}");
}

fn stand_in_owner() -> String {
    "00000000-0000-4000-8000-000000000000".to_owned()
}
