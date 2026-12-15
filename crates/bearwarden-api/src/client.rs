// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! A small, blocking client for the Vaultwarden/Bitwarden HTTP API.
//!
//! It implements the pieces Bearwarden needs and nothing else: account
//! registration, password login, sync, and cipher create/update/delete. Cipher
//! payloads are opaque v2 blobs; the server never receives a login object.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bearwarden_vault::Store;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::auth::{DEFAULT_KDF_ITERATIONS, master_password_hash, normalize_email};
use crate::blob::CipherBlob;
use crate::{Error, Result};

/// Advertised to servers that require a client version header.
pub const CLIENT_VERSION: &str = "2026.12.0";
const CLIENT_NAME: &str = "Bearwarden CLI";
const USER_AGENT: &str = concat!("Bearwarden/", env!("CARGO_PKG_VERSION"));

/// Keys a new account publishes to the server. They are opaque to Vaultwarden:
/// the public hybrid identity bundle and the encrypted identity key.
#[derive(Clone, Debug)]
pub struct RegistrationKeys {
    pub public_key: String,
    pub wrapped_private_key: String,
    /// A CipherString-shaped value for the legacy `key` field.
    pub key: String,
}

impl RegistrationKeys {
    pub fn from_store(store: &Store) -> Result<Self> {
        let public = serde_json::to_vec(&store.account.identity)?;
        let wrapped = serde_json::to_vec(&store.account.wrapped_identity)?;
        let sealed = &store.account.wrapped_account_key;
        Ok(Self {
            public_key: B64.encode(public),
            wrapped_private_key: B64.encode(wrapped),
            key: format!("2.{}|{}|", sealed.nonce, sealed.ciphertext),
        })
    }
}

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
}

/// A blocking Vaultwarden client holding one bearer token.
pub struct Client {
    base: String,
    agent: ureq::Agent,
    token: Option<String>,
    device_id: String,
}

impl Client {
    pub fn new(base_url: impl Into<String>) -> Self {
        let base = base_url.into().trim_end_matches('/').to_owned();
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .build();
        Self {
            base,
            agent: ureq::Agent::new_with_config(config),
            token: None,
            device_id: Uuid::new_v4().to_string(),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    /// Drop the bearer token; the client can log in again.
    pub fn logout(&mut self) {
        self.token = None;
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn authed<B>(&self, request: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
        let request = request
            .header("User-Agent", USER_AGENT)
            .header("Bitwarden-Client-Version", CLIENT_VERSION);
        match &self.token {
            Some(token) => request.header("Authorization", &format!("Bearer {token}")),
            None => request,
        }
    }

    fn finish(response: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<String> {
        let mut response = response.map_err(|error| Error::Transport(error.to_string()))?;
        let status = response.status().as_u16();
        let text = response
            .body_mut()
            .with_config()
            .limit(8 * 1024 * 1024)
            .read_to_string()
            .map_err(|error| Error::Transport(error.to_string()))?;
        if (200..300).contains(&status) {
            Ok(text)
        } else {
            Err(Error::Http {
                status,
                message: error_message(&text),
            })
        }
    }

    /// Fetch the server's KDF profile for an email.
    pub fn prelogin(&self, email: &str) -> Result<Prelogin> {
        let body = json!({ "email": normalize_email(email) });
        let text = Self::finish(
            self.agent
                .post(self.url("/identity/accounts/prelogin"))
                .header("User-Agent", USER_AGENT)
                .header("Bitwarden-Client-Version", CLIENT_VERSION)
                .header("Accept", "application/json")
                .send_json(&body),
        )?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Create a new account. The vault must already exist locally so its public
    /// identity can be published.
    pub fn register(
        &self,
        email: &str,
        name: &str,
        password: &str,
        keys: &RegistrationKeys,
    ) -> Result<()> {
        let email = normalize_email(email);
        let token = self.registration_token(&email, name)?;
        let hash = master_password_hash(password, &email, DEFAULT_KDF_ITERATIONS);
        let body = json!({
            "email": email,
            "name": name,
            "masterPasswordHash": hash,
            "masterPasswordHint": Value::Null,
            "kdf": 0,
            "kdfIterations": DEFAULT_KDF_ITERATIONS,
            "key": keys.key,
            "keys": {
                "encryptedPrivateKey": keys.wrapped_private_key,
                "publicKey": keys.public_key,
            },
            "emailVerificationToken": token,
        });
        let text = Self::finish(
            self.agent
                .post(self.url("/identity/accounts/register/finish"))
                .header("User-Agent", USER_AGENT)
                .header("Bitwarden-Client-Version", CLIENT_VERSION)
                .header("Accept", "application/json")
                .send_json(&body),
        )?;
        // `{"object":"registerFinish"}` on success.
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if value.get("object").and_then(Value::as_str) != Some("registerFinish") {
            return Err(Error::Api(format!(
                "unexpected registration response: {}",
                text.chars().take(200).collect::<String>()
            )));
        }
        Ok(())
    }

    fn registration_token(&self, email: &str, name: &str) -> Result<String> {
        let body = json!({ "email": email, "name": name });
        let text = Self::finish(
            self.agent
                .post(self.url("/identity/accounts/register/send-verification-email"))
                .header("User-Agent", USER_AGENT)
                .header("Bitwarden-Client-Version", CLIENT_VERSION)
                .header("Accept", "application/json")
                .send_json(&body),
        )?;
        let text = text.trim();
        let token = if text.starts_with('"') {
            serde_json::from_str::<String>(text)?
        } else {
            text.to_owned()
        };
        if token.is_empty() {
            return Err(Error::Api(
                "registration needs email verification (set up mail on the server)".to_owned(),
            ));
        }
        Ok(token)
    }

    /// Log in and keep the bearer token. The password is the *Bitwarden* master
    /// password hash, not the raw password.
    pub fn login(&mut self, email: &str, password: &str) -> Result<LoginTokens> {
        let email = normalize_email(email);
        let iterations = match self.prelogin(&email) {
            Ok(prelogin) if prelogin.kdf == 0 && prelogin.kdf_iterations > 0 => {
                prelogin.kdf_iterations
            }
            Ok(prelogin) => {
                return Err(Error::Api(format!(
                    "server account uses KDF {}; Bearwarden accounts use PBKDF2",
                    prelogin.kdf
                )));
            }
            Err(_) => DEFAULT_KDF_ITERATIONS,
        };
        let hash = Zeroizing::new(master_password_hash(password, &email, iterations));
        let form = [
            ("grant_type", "password"),
            ("username", email.as_str()),
            ("password", hash.as_str()),
            ("scope", "api offline_access"),
            ("client_id", "cli"),
            ("deviceType", "8"),
            ("deviceIdentifier", self.device_id.as_str()),
            ("deviceName", CLIENT_NAME),
        ];
        let text = Self::finish(
            self.agent
                .post(self.url("/identity/connect/token"))
                .header("User-Agent", USER_AGENT)
                .header("Bitwarden-Client-Version", CLIENT_VERSION)
                .header("Accept", "application/json")
                .send_form(form),
        )?;
        let tokens: LoginTokens = serde_json::from_str(&text)?;
        self.token = Some(tokens.access_token.clone());
        Ok(tokens)
    }

    /// Fetch the vault profile and every cipher.
    pub fn sync(&self) -> Result<SyncResponse> {
        let text = Self::finish(
            self.authed(self.agent.get(self.url("/api/sync")))
                .header("Accept", "application/json")
                .call(),
        )?;
        Ok(serde_json::from_str(&text)?)
    }

    /// Create a cipher from a v2 blob and return the server cipher id.
    pub fn create_blob(&self, blob: &CipherBlob) -> Result<String> {
        let data = blob.encode()?;
        let body = json!({
            "type": 1,
            "name": Value::Null,
            "notes": Value::Null,
            "favorite": false,
            "data": data,
        });
        let text = Self::finish(
            self.authed(self.agent.post(self.url("/api/ciphers")))
                .header("Content-Type", "application/json")
                .send_json(&body),
        )?;
        let value: Value = serde_json::from_str(&text)?;
        value
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| Error::Api("server did not return a cipher id".to_owned()))
    }

    /// Replace the blob of an existing cipher.
    pub fn update_blob(&self, server_id: &str, blob: &CipherBlob) -> Result<()> {
        let data = blob.encode()?;
        let body = json!({
            "type": 1,
            "name": Value::Null,
            "notes": Value::Null,
            "favorite": false,
            "data": data,
        });
        Self::finish(
            self.authed(
                self.agent
                    .put(self.url(&format!("/api/ciphers/{server_id}"))),
            )
            .header("Content-Type", "application/json")
            .send_json(&body),
        )?;
        Ok(())
    }

    /// Move a cipher to the trash.
    pub fn delete_cipher(&self, server_id: &str) -> Result<()> {
        Self::finish(
            self.authed(
                self.agent
                    .post(self.url(&format!("/api/ciphers/{server_id}/delete"))),
            )
            .header("Content-Type", "application/json")
            .send_json(json!({})),
        )?;
        Ok(())
    }
}

fn error_message(body: &str) -> String {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return body.chars().take(300).collect();
    };
    for pointer in [
        "/ErrorModel/Message",
        "/error_description",
        "/message",
        "/error",
    ] {
        if let Some(message) = value.pointer(pointer).and_then(Value::as_str)
            && !message.trim().is_empty()
        {
            return message.to_owned();
        }
    }
    body.chars().take(300).collect()
}
