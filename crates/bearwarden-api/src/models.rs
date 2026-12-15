// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Wire shapes shared by the native client and the WebAssembly bindings.

use serde::Deserialize;

use crate::auth::DEFAULT_KDF_ITERATIONS;

/// Advertised to servers that require a client version header.
pub const CLIENT_VERSION: &str = "2026.12.0";

/// Result of `POST /identity/accounts/prelogin`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Prelogin {
    #[serde(default)]
    pub kdf: u8,
    #[serde(default = "default_iterations", alias = "KdfIterations")]
    pub kdf_iterations: u32,
}

fn default_iterations() -> u32 {
    DEFAULT_KDF_ITERATIONS
}

/// Tokens and profile hints returned by a successful password login.
#[derive(Clone, Debug, Deserialize)]
pub struct LoginTokens {
    #[serde(alias = "AccessToken", alias = "accessToken")]
    pub access_token: String,
    #[serde(default, alias = "RefreshToken", alias = "refreshToken")]
    pub refresh_token: Option<String>,
    #[serde(default, rename = "Kdf", alias = "kdf")]
    pub kdf: Option<u8>,
    #[serde(default, rename = "KdfIterations", alias = "kdfIterations")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, rename = "Key", alias = "key")]
    pub key: Option<String>,
}

/// One cipher as returned by `/api/sync`.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteCipher {
    pub id: String,
    pub r#type: i32,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub deleted_date: Option<String>,
}

/// The parts of `/api/sync` Bearwarden uses.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    pub profile: Profile,
    #[serde(default)]
    pub ciphers: Vec<RemoteCipher>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    /// Opaque account key published at registration (a `bw2.` envelope for
    /// Bearwarden accounts; classic Bitwarden accounts return their akey).
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
}
