// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Bitwarden-compatible authentication hashing.
//!
//! Bearwarden's own vault KDF is Argon2id with a random per-account salt. A
//! stock Vaultwarden server still authenticates clients with Bitwarden's
//! PBKDF2 scheme (email as salt, then one more PBKDF2 pass over the master
//! key). This module implements exactly that derivation so a Bearwarden client
//! can create and sign in to an unmodified server. It is only used for server
//! authentication; it never touches vault data.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Vaultwarden's default PBKDF2 iteration count (Bitwarden's current default).
pub const DEFAULT_KDF_ITERATIONS: u32 = 600_000;

/// Normalized email, as Bitwarden uses it for the KDF salt.
pub fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// PBKDF2-HMAC-SHA256 (RFC 8018).
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    assert!(iterations > 0, "PBKDF2 needs at least one iteration");
    for (index, chunk) in out.chunks_mut(32).enumerate() {
        let counter = (index as u32 + 1).to_be_bytes();
        let mut u = prf(password, &[salt, &counter]);
        let mut block = u;
        for _ in 1..iterations {
            u = prf(password, &[&u]);
            for (target, byte) in block.iter_mut().zip(u.iter()) {
                *target ^= byte;
            }
        }
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
}

fn prf(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// Bitwarden master key: `PBKDF2(password, normalized_email, iterations)`.
pub fn master_key(password: &str, email: &str, iterations: u32) -> Zeroizing<[u8; 32]> {
    let salt = normalize_email(email);
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2_sha256(
        password.as_bytes(),
        salt.as_bytes(),
        iterations.max(1),
        key.as_mut(),
    );
    key
}

/// The `masterPasswordHash` sent to the server: one PBKDF2 pass over the key,
/// then base64. The server never sees the master key or the password.
pub fn master_password_hash(password: &str, email: &str, iterations: u32) -> String {
    let key = master_key(password, email, iterations);
    let mut hash = Zeroizing::new([0u8; 32]);
    pbkdf2_sha256(password.as_bytes(), key.as_ref(), 1, hash.as_mut());
    B64.encode(hash.as_ref())
}

#[cfg(test)]
mod tests {
    use super::{master_key, master_password_hash, normalize_email, pbkdf2_sha256};

    #[test]
    fn pbkdf2_matches_rfc_vectors() {
        // RFC 7914 section 11 test vectors use PBKDF2-HMAC-SHA256.
        let mut out = [0u8; 32];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out);
        assert_eq!(
            hex(&out),
            "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
        );
        pbkdf2_sha256(b"Password", b"NaCl", 80_000, &mut out);
        assert_eq!(
            hex(&out),
            "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
        );
    }

    #[test]
    fn been_here_before() {
        let mut out = [0u8; 32];
        pbkdf2_sha256(b"password", b"salt", 1, &mut out);
        assert_eq!(
            hex(&out),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        pbkdf2_sha256(b"password", b"salt", 2, &mut out);
        assert_eq!(
            hex(&out),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn emails_are_normalized_for_the_salt() {
        assert_eq!(normalize_email("  Alice@Example.COM "), "alice@example.com");
        assert_eq!(
            master_key("pw", "Alice@Example.com", 100).as_ref(),
            master_key("pw", "alice@example.com", 100).as_ref()
        );
    }

    #[test]
    fn hashes_are_stable_and_distinct() {
        let a = master_password_hash("correct horse battery staple", "a@example.com", 1000);
        let b = master_password_hash("correct horse battery staple", "a@example.com", 1000);
        let c = master_password_hash("correct horse battery staple", "b@example.com", 1000);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 44, "base64 of 32 bytes");
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
