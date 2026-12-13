// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use crate::error::{Error, Result};
use crate::kdf::KEY_LEN;
use crate::util::{b64_decode, b64_encode, random_array};
use aes_gcm::Aes256Gcm;
use aes_gcm::aead::array::Array;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// An AES-256-GCM ciphertext with its nonce.
///
/// Both fields are base64 strings so the value can be stored directly in
/// Vaultwarden's opaque ciphertext columns without any server changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    pub nonce: String,
    pub ciphertext: String,
}

impl Sealed {
    pub fn validate(&self) -> Result<()> {
        let nonce = b64_decode(&self.nonce)?;
        if nonce.len() != NONCE_LEN {
            return Err(Error::InvalidData("nonce must be 12 bytes".to_owned()));
        }
        let ciphertext = b64_decode(&self.ciphertext)?;
        if ciphertext.len() < TAG_LEN {
            return Err(Error::InvalidData("ciphertext is truncated".to_owned()));
        }
        Ok(())
    }

    fn nonce_bytes(&self) -> Result<[u8; NONCE_LEN]> {
        let bytes = b64_decode(&self.nonce)?;
        bytes
            .try_into()
            .map_err(|_| Error::InvalidData("nonce must be 12 bytes".to_owned()))
    }
}

/// A key wrapped under another key (for example, an account key wrapped by the
/// master key). Kept as a distinct alias so call sites read clearly.
pub type WrappedKey = Sealed;

/// Encrypt `plaintext` with a fresh 96-bit nonce and the supplied AAD.
pub fn seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Sealed> {
    let nonce = random_array::<NONCE_LEN>()?;
    seal_with_nonce(key, aad, plaintext, nonce)
}

fn seal_with_nonce(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
    nonce: [u8; NONCE_LEN],
) -> Result<Sealed> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    let nonce_array = Array(nonce);
    let ciphertext = cipher
        .encrypt(
            &nonce_array,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Crypto)?;
    Ok(Sealed {
        nonce: b64_encode(&nonce),
        ciphertext: b64_encode(&ciphertext),
    })
}

/// Decrypt and authenticate a sealed value.
pub fn open(key: &[u8; KEY_LEN], aad: &[u8], sealed: &Sealed) -> Result<Vec<u8>> {
    let nonce = sealed.nonce_bytes()?;
    let ciphertext = b64_decode(&sealed.ciphertext)?;
    if ciphertext.len() < TAG_LEN {
        return Err(Error::InvalidData("ciphertext is truncated".to_owned()));
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    let nonce_array = Array(nonce);
    cipher
        .decrypt(
            &nonce_array,
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| Error::AuthenticationFailed)
}

pub fn wrap_key(kek: &[u8; KEY_LEN], key: &[u8; KEY_LEN], aad: &[u8]) -> Result<WrappedKey> {
    seal(kek, aad, key)
}

pub fn unwrap_key(
    kek: &[u8; KEY_LEN],
    wrapped: &WrappedKey,
    aad: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut plaintext = open(kek, aad, wrapped)?;
    if plaintext.len() != KEY_LEN {
        plaintext.zeroize();
        return Err(Error::InvalidKey);
    }
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(Zeroizing::new(out))
}

#[cfg(test)]
mod tests {
    use super::{open, seal, unwrap_key, wrap_key};
    use crate::error::Error;
    use crate::util::random_array;

    #[test]
    fn round_trip() {
        let key = random_array::<32>().unwrap();
        let sealed = seal(&key, b"context", b"hello").unwrap();
        assert_eq!(open(&key, b"context", &sealed).unwrap(), b"hello");
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let key = random_array::<32>().unwrap();
        let mut sealed = seal(&key, b"context", b"hello").unwrap();
        let mut bytes = crate::util::b64_decode(&sealed.ciphertext).unwrap();
        bytes[0] ^= 1;
        sealed.ciphertext = crate::util::b64_encode(&bytes);
        assert!(matches!(
            open(&key, b"context", &sealed),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_wrong_aad() {
        let key = random_array::<32>().unwrap();
        let sealed = seal(&key, b"context-a", b"hello").unwrap();
        assert!(matches!(
            open(&key, b"context-b", &sealed),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn wraps_and_unwraps_keys() {
        let kek = random_array::<32>().unwrap();
        let key = random_array::<32>().unwrap();
        let wrapped = wrap_key(&kek, &key, b"key-context").unwrap();
        let unwrapped = unwrap_key(&kek, &wrapped, b"key-context").unwrap();
        assert_eq!(&key[..], &unwrapped[..]);
    }
}
