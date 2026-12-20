// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Local vault storage, import, and export shared by every Bearwarden client.
//!
//! This crate knows how to hold a collection of encrypted items and how to move
//! plaintext in and out of common password-manager formats. It performs no
//! network I/O and never persists plaintext.

pub mod export;
pub mod import;
pub mod store;

pub use export::{ExportFormat, export};
pub use import::{ImportFormat, ImportReport, parse};
pub use store::{
    ITEM_KIND_LOGIN, Login, Result, STORE_VERSION, ShareBundle, SharedItem, Store, StoredItem,
    VaultError,
};
