// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use crate::aead::{Sealed, open, seal};
use crate::error::{Error, Result};
use crate::identity::{IdentityPublic, IdentitySecret};
use crate::kdf::KEY_LEN;
use crate::util::{b64_decode, b64_encode, random_array};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, Encapsulate, MlKem768};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

pub const HYBRID_VERSION: u8 = 2;
const KEM_INFO: &[u8] = b"bearwarden/v2/hybrid-kem/x25519-ml-kem-768";

/// A hybrid X25519 + ML-KEM-768 encapsulation of a symmetric key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    pub v: u8,
    pub ephemeral_x25519: String,
    pub ml_kem_ciphertext: String,
    pub payload: Sealed,
}

impl HybridKemCiphertext {
    pub fn validate(&self) -> Result<()> {
        if self.v != HYBRID_VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        let eph = b64_decode(&self.ephemeral_x25519)?;
        if eph.len() != 32 {
            return Err(Error::InvalidData(
                "ephemeral X25519 key must be 32 bytes".to_owned(),
            ));
        }
        let ct = b64_decode(&self.ml_kem_ciphertext)?;
        if ct.len() != 1088 {
            return Err(Error::InvalidData(
                "ML-KEM-768 ciphertext must be 1088 bytes".to_owned(),
            ));
        }
        self.payload.validate()?;
        Ok(())
    }
}

/// Encapsulate a fresh hybrid shared secret and wrap `key` under it.
pub fn wrap_key(
    recipient: &IdentityPublic,
    key: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<HybridKemCiphertext> {
    recipient.validate()?;
    let ephemeral_secret = X25519Secret::from(random_array::<32>()?);
    let ephemeral_public = X25519PublicKey::from(&ephemeral_secret);
    let classical = ephemeral_secret.diffie_hellman(&recipient.x25519_key()?);
    let encapsulation_key = recipient.ml_kem_key()?;
    let (kem_ciphertext, post_quantum) = encapsulation_key.encapsulate();
    let ephemeral_bytes = ephemeral_public.as_bytes();
    let kem_bytes = &kem_ciphertext[..];
    let mut binding = Vec::with_capacity(ephemeral_bytes.len() + kem_bytes.len());
    binding.extend_from_slice(ephemeral_bytes);
    binding.extend_from_slice(kem_bytes);

    let mut combined = combine(classical.as_bytes(), post_quantum.as_ref(), &binding)?;
    let sealed = seal(&combined, aad, key)?;
    combined.zeroize();

    Ok(HybridKemCiphertext {
        v: HYBRID_VERSION,
        ephemeral_x25519: b64_encode(ephemeral_public.as_bytes()),
        ml_kem_ciphertext: b64_encode(kem_ciphertext.as_ref()),
        payload: sealed,
    })
}

/// Decapsulate and unwrap a key using the recipient's hybrid secret identity.
pub fn unwrap_key(
    recipient: &IdentitySecret,
    ciphertext: &HybridKemCiphertext,
    aad: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    ciphertext.validate()?;
    let ephemeral: [u8; 32] = b64_decode(&ciphertext.ephemeral_x25519)?
        .try_into()
        .map_err(|_| Error::InvalidKey)?;
    let classical = recipient
        .x25519_secret()?
        .diffie_hellman(&X25519PublicKey::from(ephemeral));

    let kem_ciphertext = b64_decode(&ciphertext.ml_kem_ciphertext)?;
    let kem_ciphertext = ml_kem::Ciphertext::<MlKem768>::try_from(kem_ciphertext.as_slice())
        .map_err(|_| Error::InvalidKey)?;
    let post_quantum = recipient
        .ml_kem_decapsulation_key()?
        .decapsulate(&kem_ciphertext);
    let mut binding = Vec::with_capacity(32 + kem_ciphertext.len());
    binding.extend_from_slice(&ephemeral);
    binding.extend_from_slice(kem_ciphertext.as_ref());

    let mut combined = combine(classical.as_bytes(), post_quantum.as_ref(), &binding)?;
    let mut plaintext = open(&combined, aad, &ciphertext.payload)?;
    combined.zeroize();

    if plaintext.len() != KEY_LEN {
        plaintext.zeroize();
        return Err(Error::InvalidKey);
    }
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&plaintext);
    plaintext.zeroize();
    Ok(Zeroizing::new(out))
}

fn combine(classical: &[u8; 32], post_quantum: &[u8], binding: &[u8]) -> Result<[u8; KEY_LEN]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + post_quantum.len()));
    ikm.extend_from_slice(classical);
    ikm.extend_from_slice(post_quantum);
    let mut info = Vec::with_capacity(KEM_INFO.len() + 4 + binding.len());
    info.extend_from_slice(KEM_INFO);
    info.extend_from_slice(&(binding.len() as u32).to_be_bytes());
    info.extend_from_slice(binding);
    let hkdf = Hkdf::<Sha256>::new(None, &ikm);
    let mut out = [0u8; KEY_LEN];
    hkdf.expand(&info, &mut out).map_err(|_| Error::Crypto)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{combine, unwrap_key, wrap_key};
    use crate::error::Error;
    use crate::identity::IdentitySecret;

    #[test]
    fn wraps_and_unwraps_for_recipient() {
        let alice = IdentitySecret::generate().unwrap();
        let bob = IdentitySecret::generate().unwrap();
        let key = [7u8; 32];
        let ct = wrap_key(&alice.public().unwrap(), &key, b"share").unwrap();
        let out = unwrap_key(&alice, &ct, b"share").unwrap();
        assert_eq!(&key[..], &out[..]);
        assert!(unwrap_key(&bob, &ct, b"share").is_err());
    }

    #[test]
    fn rejects_wrong_aad() {
        let alice = IdentitySecret::generate().unwrap();
        let ct = wrap_key(&alice.public().unwrap(), &[1u8; 32], b"share-a").unwrap();
        assert!(matches!(
            unwrap_key(&alice, &ct, b"share-b"),
            Err(Error::AuthenticationFailed)
        ));
    }

    #[test]
    fn combine_is_domain_separated() {
        let a = combine(&[1u8; 32], &[2u8; 32], b"binding").unwrap();
        let b = combine(&[2u8; 32], &[1u8; 32], b"binding").unwrap();
        let c = combine(&[1u8; 32], &[2u8; 32], b"other").unwrap();
        assert_ne!(a, b);
        assert_ne!(a, c);
    }
}
