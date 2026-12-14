// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use crate::error::{Error, Result};
use crate::util::{b64_decode, b64_encode, random_array};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const MIN_MASTER_PASSWORD_CHARS: usize = 12;
pub const MAX_MASTER_PASSWORD_CHARS: usize = 1024;

/// Argon2id parameters stored alongside the wrapped account key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Always `argon2id` for v2 vaults.
    pub algorithm: String,
    /// Memory cost in KiB.
    pub m_cost: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Parallelism.
    pub p_cost: u32,
    /// Base64-encoded 16-byte random salt.
    pub salt: String,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            algorithm: "argon2id".to_owned(),
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
            salt: String::new(),
        }
    }
}

impl KdfParams {
    /// Generate a fresh profile with a random salt.
    pub fn generate() -> Result<Self> {
        let salt = random_array::<SALT_LEN>()?;
        Ok(Self {
            salt: b64_encode(&salt),
            ..Self::default()
        })
    }

    /// A lower-memory profile for constrained mobile devices. It still exceeds
    /// the OWASP minimum and is stored per account so it can be audited.
    pub fn generate_mobile() -> Result<Self> {
        let salt = random_array::<SALT_LEN>()?;
        Ok(Self {
            m_cost: 19 * 1024,
            t_cost: 2,
            p_cost: 1,
            salt: b64_encode(&salt),
            ..Self::default()
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.algorithm != "argon2id" {
            return Err(Error::InvalidParameter("KDF must be argon2id"));
        }
        if self.m_cost < 8 * 1024 || self.m_cost > 1024 * 1024 {
            return Err(Error::InvalidParameter(
                "Argon2 memory cost is out of range",
            ));
        }
        if self.t_cost < 1 || self.t_cost > 16 {
            return Err(Error::InvalidParameter(
                "Argon2 iteration count is out of range",
            ));
        }
        if self.p_cost < 1 || self.p_cost > 32 {
            return Err(Error::InvalidParameter(
                "Argon2 parallelism is out of range",
            ));
        }
        let salt = b64_decode(&self.salt)?;
        if salt.len() != SALT_LEN {
            return Err(Error::InvalidParameter("KDF salt must be 16 bytes"));
        }
        Ok(())
    }

    fn salt_bytes(&self) -> Result<[u8; SALT_LEN]> {
        self.validate()?;
        let decoded = b64_decode(&self.salt)?;
        decoded
            .try_into()
            .map_err(|_| Error::InvalidParameter("KDF salt must be 16 bytes"))
    }

    /// Derive the 32-byte master key from the master password.
    ///
    /// The password is never stored, and the returned key is zeroized on drop.
    pub fn derive_master_key(&self, password: &str) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        validate_master_password(password)?;
        let salt = self.salt_bytes()?;
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|_| Error::InvalidParameter("invalid Argon2 parameters"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(password.as_bytes(), &salt, &mut out[..])
            .map_err(|_| Error::Crypto)?;
        Ok(out)
    }
}

pub fn validate_master_password(password: &str) -> Result<()> {
    let chars = password.chars().count();
    if chars < MIN_MASTER_PASSWORD_CHARS {
        return Err(Error::InvalidParameter(
            "master password must be at least 12 characters",
        ));
    }
    if chars > MAX_MASTER_PASSWORD_CHARS {
        return Err(Error::InvalidParameter("master password is too long"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{KdfParams, validate_master_password};

    const PASSWORD: &str = "correct horse battery staple";

    #[test]
    fn derives_same_key_for_same_inputs() {
        let params = KdfParams::generate().unwrap();
        let a = params.derive_master_key(PASSWORD).unwrap();
        let b = params.derive_master_key(PASSWORD).unwrap();
        assert_eq!(&a[..], &b[..]);
    }

    #[test]
    fn different_salts_produce_different_keys() {
        let a = KdfParams::generate().unwrap();
        let b = KdfParams::generate().unwrap();
        assert_ne!(a.salt, b.salt);
        assert_ne!(
            a.derive_master_key(PASSWORD).unwrap()[..],
            b.derive_master_key(PASSWORD).unwrap()[..]
        );
    }

    #[test]
    fn different_passwords_produce_different_keys() {
        let params = KdfParams::generate().unwrap();
        assert_ne!(
            params.derive_master_key(PASSWORD).unwrap()[..],
            params
                .derive_master_key("another correct horse staple")
                .unwrap()[..]
        );
    }

    #[test]
    fn rejects_short_passwords() {
        assert!(validate_master_password("short").is_err());
    }

    #[test]
    fn rejects_invalid_parameters() {
        let mut params = KdfParams::generate().unwrap();
        params.algorithm = "pbkdf2".to_owned();
        assert!(params.validate().is_err());
        params.algorithm = "argon2id".to_owned();
        params.salt = "AAAA".to_owned();
        assert!(params.validate().is_err());
    }
}
