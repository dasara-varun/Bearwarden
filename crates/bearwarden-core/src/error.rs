// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use thiserror::Error;

/// Errors returned by the Bearwarden core.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid parameter: {0}")]
    InvalidParameter(&'static str),

    #[error("invalid encoding: {0}")]
    Encoding(String),

    #[error("authentication failed")]
    AuthenticationFailed,

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("unsupported format version {0}")]
    UnsupportedVersion(u8),

    #[error("secure random generator failed")]
    Random,

    #[error("cryptographic operation failed")]
    Crypto,

    #[error("key material is invalid")]
    InvalidKey,

    #[error("invalid vault data: {0}")]
    InvalidData(String),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
