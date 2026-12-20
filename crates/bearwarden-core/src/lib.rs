// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! # Bearwarden core
//!
//! The cryptographic and protocol core shared by every Bearwarden client.
//!
//! Design rules:
//!
//! - The server is zero-knowledge: it only ever stores opaque envelopes.
//! - Passwords are stretched with Argon2id and a random per-account salt.
//! - Vault items use per-item AES-256-GCM data keys wrapped by the account key.
//! - Sharing uses a hybrid X25519 + ML-KEM-768 KEM.
//! - Identity bundles carry both Ed25519 and ML-DSA-65 signatures and require
//!   both to verify in v2 mode.
//! - Every ciphertext is bound to its context with length-prefixed AAD.
//!
//! This crate intentionally has no network or storage dependencies. Compile it
//! to WASM for web/extension clients, link it through UniFFI for mobile, or use
//! it natively in the CLI and desktop apps.

#![forbid(unsafe_code)]
#![warn(clippy::all)]

pub mod aead;
pub mod emergency;
pub mod error;
pub mod generator;
pub mod hybrid;
pub mod identity;
pub mod kdf;
pub mod totp;
pub mod util;
pub mod vault;

pub use aead::{Sealed, WrappedKey, open, seal, unwrap_key, wrap_key};
pub use emergency::{
    EMERGENCY_LABEL, EMERGENCY_VERSION, EmergencyGrant, EmergencyPayload, MAX_DELAY_HOURS,
};
pub use error::{Error, Result};
pub use hybrid::{HybridKemCiphertext, unwrap_key as hybrid_unwrap, wrap_key as hybrid_wrap};
pub use identity::{
    IdentityBundle, IdentityPublic, IdentitySecret, ML_DSA_65_PUBLIC_LEN, ML_KEM_768_PUBLIC_LEN,
};
pub use kdf::{KdfParams, MIN_MASTER_PASSWORD_CHARS, validate_master_password};
pub use totp::{TotpAlgorithm, TotpConfig};
pub use vault::{
    ACCOUNT_KEY_LABEL, ACCOUNT_VERSION, AccountEnvelope, IDENTITY_LABEL, ITEM_KEY_VERSION,
    ITEM_VERSION, ItemContext, ItemEnvelope, ItemEnvelopeRef, MemberWrap, NewAccount,
    OrgKeyEnvelope, ShareContext, ShareEnvelope, UnlockedAccount, add_org_member, create_account,
    create_account_with_params, create_org_key, decrypt_item, decrypt_shared_item, encrypt_item,
    encrypt_shared_item, remove_org_member, rotate_account_key, rotate_master_key, unlock_account,
    unwrap_org_key,
};

/// The current Bearwarden vault format version.
pub const VAULT_FORMAT_VERSION: u8 = 2;

/// User agent suffix used by clients when talking to a Bearwarden server.
pub const CLIENT_NAME: &str = "bearwarden-core";
