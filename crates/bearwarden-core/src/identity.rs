// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use crate::error::{Error, Result};
use crate::util::{b64_decode, b64_encode, random_array};
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedVerifyingKey, KeyInit as _, Keypair, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, Verifier as _, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    DecapsulationKey, EncapsulationKey, FromSeed, KeyExport, MlKem768, Seed as MlKemSeed,
};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroize;

pub const IDENTITY_VERSION: u8 = 2;
pub const X25519_PUBLIC_LEN: usize = 32;
pub const ED25519_PUBLIC_LEN: usize = 32;
pub const ML_KEM_768_PUBLIC_LEN: usize = 1184;
pub const ML_DSA_65_PUBLIC_LEN: usize = 1952;
pub const ML_KEM_768_SEED_LEN: usize = 64;
pub const ML_DSA_65_SEED_LEN: usize = 32;

const IDENTITY_SIGNING_LABEL: &[u8] = b"bearwarden/v2/identity-bundle";

/// Public identity keys. This is the material a server may store and other
/// users need in order to wrap keys for this identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityPublic {
    pub v: u8,
    pub x25519: String,
    pub ml_kem: String,
    pub ed25519: String,
    pub ml_dsa: String,
}

impl IdentityPublic {
    /// Parse either a bare public identity or a signed identity bundle. Signed
    /// bundles must verify under both the Ed25519 and ML-DSA-65 keys.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        if value.get("public").is_some() {
            let bundle: IdentityBundle = serde_json::from_value(value)?;
            bundle.verify()?;
            Ok(bundle.public)
        } else {
            let public: IdentityPublic = serde_json::from_value(value)?;
            public.validate()?;
            Ok(public)
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != IDENTITY_VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        expect_len("x25519", &self.x25519, X25519_PUBLIC_LEN)?;
        expect_len("ml-kem-768", &self.ml_kem, ML_KEM_768_PUBLIC_LEN)?;
        expect_len("ed25519", &self.ed25519, ED25519_PUBLIC_LEN)?;
        expect_len("ml-dsa-65", &self.ml_dsa, ML_DSA_65_PUBLIC_LEN)?;
        Ok(())
    }

    /// Deterministic bytes covered by both signatures.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let x25519 = b64_decode(&self.x25519)?;
        let ml_kem = b64_decode(&self.ml_kem)?;
        let ed25519 = b64_decode(&self.ed25519)?;
        let ml_dsa = b64_decode(&self.ml_dsa)?;
        let fields: [&[u8]; 4] = [&x25519, &ml_kem, &ed25519, &ml_dsa];
        Ok(canonical_bundle(IDENTITY_SIGNING_LABEL, self.v, &fields))
    }

    pub(crate) fn x25519_key(&self) -> Result<X25519PublicKey> {
        let bytes: [u8; 32] = b64_decode(&self.x25519)?
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        Ok(X25519PublicKey::from(bytes))
    }

    pub(crate) fn ml_kem_key(&self) -> Result<EncapsulationKey<MlKem768>> {
        let bytes = b64_decode(&self.ml_kem)?;
        let array = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        EncapsulationKey::<MlKem768>::new(&array).map_err(|_| Error::InvalidKey)
    }

    pub(crate) fn ed25519_key(&self) -> Result<Ed25519VerifyingKey> {
        let bytes: [u8; 32] = b64_decode(&self.ed25519)?
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        Ed25519VerifyingKey::from_bytes(&bytes).map_err(|_| Error::InvalidKey)
    }

    pub(crate) fn ml_dsa_key(&self) -> Result<MlDsaVerifyingKey<MlDsa65>> {
        let bytes = b64_decode(&self.ml_dsa)?;
        let array = EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        Ok(MlDsaVerifyingKey::<MlDsa65>::new(&array))
    }
}

/// A public identity bundle with signatures by both the classical and
/// post-quantum identity keys. Both signatures must verify in v2 mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityBundle {
    pub public: IdentityPublic,
    pub ed25519_signature: String,
    pub ml_dsa_signature: String,
}

impl IdentityBundle {
    pub fn verify(&self) -> Result<()> {
        let message = self.public.canonical_bytes()?;
        let ed_sig = b64_decode(&self.ed25519_signature)?;
        let ed_sig = Ed25519Signature::from_slice(&ed_sig).map_err(|_| Error::SignatureInvalid)?;
        self.public
            .ed25519_key()?
            .verify_strict(&message, &ed_sig)
            .map_err(|_| Error::SignatureInvalid)?;

        let ml_sig = b64_decode(&self.ml_dsa_signature)?;
        let ml_sig = MlDsaSignature::<MlDsa65>::try_from(ml_sig.as_slice())
            .map_err(|_| Error::SignatureInvalid)?;
        self.public
            .ml_dsa_key()?
            .verify(&message, &ml_sig)
            .map_err(|_| Error::SignatureInvalid)?;

        Ok(())
    }
}

/// Secret identity material. Never leaves the client unencrypted.
#[derive(Serialize, Deserialize)]
pub struct IdentitySecret {
    v: u8,
    x25519: String,
    ml_kem_seed: String,
    ed25519: String,
    ml_dsa_seed: String,
}

impl std::fmt::Debug for IdentitySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentitySecret")
            .field("v", &self.v)
            .finish_non_exhaustive()
    }
}

impl Drop for IdentitySecret {
    fn drop(&mut self) {
        self.x25519.zeroize();
        self.ml_kem_seed.zeroize();
        self.ed25519.zeroize();
        self.ml_dsa_seed.zeroize();
    }
}

impl IdentitySecret {
    pub fn generate() -> Result<Self> {
        let x25519 = random_array::<32>()?;
        let ml_kem_seed = random_array::<ML_KEM_768_SEED_LEN>()?;
        let ed25519 = random_array::<32>()?;
        let ml_dsa_seed = random_array::<ML_DSA_65_SEED_LEN>()?;
        Ok(Self {
            v: IDENTITY_VERSION,
            x25519: b64_encode(&x25519),
            ml_kem_seed: b64_encode(&ml_kem_seed),
            ed25519: b64_encode(&ed25519),
            ml_dsa_seed: b64_encode(&ml_dsa_seed),
        })
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let secret: Self = serde_json::from_slice(bytes)?;
        secret.validate()?;
        Ok(secret)
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != IDENTITY_VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        expect_len("x25519", &self.x25519, 32)?;
        expect_len("ml-kem seed", &self.ml_kem_seed, ML_KEM_768_SEED_LEN)?;
        expect_len("ed25519", &self.ed25519, 32)?;
        expect_len("ml-dsa seed", &self.ml_dsa_seed, ML_DSA_65_SEED_LEN)?;
        Ok(())
    }

    pub fn public(&self) -> Result<IdentityPublic> {
        self.validate()?;
        let x_secret: [u8; 32] = b64_decode(&self.x25519)?
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        let x_public = X25519PublicKey::from(&X25519Secret::from(x_secret)).to_bytes();
        let ed_secret: [u8; 32] = b64_decode(&self.ed25519)?
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        let ed_public = Ed25519SigningKey::from_bytes(&ed_secret)
            .verifying_key()
            .to_bytes();
        let ml_kem_seed = MlKemSeed::try_from(b64_decode(&self.ml_kem_seed)?.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        let (_, ml_kem_public) = MlKem768::from_seed(&ml_kem_seed);
        let ml_kem_public = ml_kem_public.to_bytes();
        let ml_dsa_seed = ml_dsa::Seed::try_from(b64_decode(&self.ml_dsa_seed)?.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        let ml_dsa_public = MlDsaSigningKey::<MlDsa65>::from_seed(&ml_dsa_seed)
            .verifying_key()
            .encode();

        Ok(IdentityPublic {
            v: IDENTITY_VERSION,
            x25519: b64_encode(&x_public),
            ml_kem: b64_encode(&ml_kem_public),
            ed25519: b64_encode(&ed_public),
            ml_dsa: b64_encode(&ml_dsa_public),
        })
    }

    /// Sign the canonical public bundle with both identity keys.
    pub fn sign_bundle(&self) -> Result<IdentityBundle> {
        let public = self.public()?;
        let message = public.canonical_bytes()?;

        let ed_secret: [u8; 32] = b64_decode(&self.ed25519)?
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        let ed_signature = Ed25519SigningKey::from_bytes(&ed_secret).sign(&message);

        let ml_seed = ml_dsa::Seed::try_from(b64_decode(&self.ml_dsa_seed)?.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        let ml_signature = MlDsaSigningKey::<MlDsa65>::from_seed(&ml_seed).sign(&message);

        Ok(IdentityBundle {
            public,
            ed25519_signature: b64_encode(&ed_signature.to_bytes()),
            ml_dsa_signature: b64_encode(ml_signature.encode().as_ref()),
        })
    }

    pub(crate) fn x25519_secret(&self) -> Result<X25519Secret> {
        let bytes: [u8; 32] = b64_decode(&self.x25519)?
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        Ok(X25519Secret::from(bytes))
    }

    pub(crate) fn ml_kem_decapsulation_key(&self) -> Result<DecapsulationKey<MlKem768>> {
        let seed = MlKemSeed::try_from(b64_decode(&self.ml_kem_seed)?.as_slice())
            .map_err(|_| Error::InvalidKey)?;
        Ok(DecapsulationKey::<MlKem768>::from(seed))
    }
}

pub(crate) fn canonical_bundle(label: &[u8], version: u8, fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(label.len() as u32).to_be_bytes());
    out.extend_from_slice(label);
    out.push(version);
    for field in fields {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn expect_len(name: &str, value: &str, expected: usize) -> Result<()> {
    let decoded = b64_decode(value)?;
    if decoded.len() != expected {
        return Err(Error::InvalidKey);
    }
    let _ = name;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{IdentitySecret, canonical_bundle};
    use ed25519_dalek::Signer;
    use ml_dsa::{MlDsa65, SigningKey};

    #[test]
    fn identity_bundle_round_trip() {
        let secret = IdentitySecret::generate().unwrap();
        let bundle = secret.sign_bundle().unwrap();
        bundle.verify().unwrap();
        assert_eq!(bundle.public, secret.public().unwrap());
    }

    #[test]
    fn tampered_bundle_fails() {
        let secret = IdentitySecret::generate().unwrap();
        let mut bundle = secret.sign_bundle().unwrap();
        bundle.public.ml_dsa.replace_range(0..4, "AAAA");
        assert!(bundle.verify().is_err());
    }

    #[test]
    fn secret_json_round_trip() {
        let secret = IdentitySecret::generate().unwrap();
        let encoded = secret.to_json().unwrap();
        let decoded = IdentitySecret::from_json(&encoded).unwrap();
        assert_eq!(decoded.public().unwrap(), secret.public().unwrap());
    }

    #[test]
    fn canonical_bundle_is_unambiguous() {
        assert_ne!(
            canonical_bundle(b"x", 2, &[b"ab", b"c"]),
            canonical_bundle(b"x", 2, &[b"a", b"bc"])
        );
    }

    #[test]
    fn known_ed25519_vector() {
        // RFC 8032 test 1, exercised through the same signing key type used by
        // the identity bundle. This is a sanity check, not a PQC KAT.
        let seed = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&seed.try_into().unwrap());
        let signature = key.sign(b"");
        assert_eq!(
            hex::encode(signature.to_bytes()),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        let _ = std::marker::PhantomData::<SigningKey<MlDsa65>>;
    }
}
