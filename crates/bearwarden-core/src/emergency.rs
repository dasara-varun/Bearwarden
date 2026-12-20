// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Emergency access primitives.
//!
//! An owner can leave a trusted contact an encrypted recovery grant. The grant
//! wraps a one-time grant key to the contact's hybrid identity (X25519 +
//! ML-KEM-768) and seals the owner's account key and sealed identity under
//! that key. The contact can unwrap the grant with their own identity secret
//! and recover the owner's account key.
//!
//! The waiting period (`delay_hours`) is recorded and enforced by
//! [`EmergencyGrant::claim`] against a supplied timestamp. A purely offline
//! file cannot stop a holder from overriding their own clock; production
//! waiting-period enforcement belongs on the server that stores the grant (see
//! `docs/emergency-access.md`).

use crate::aead::{Sealed, open, seal};
use crate::error::{Error, Result};
use crate::hybrid::{HybridKemCiphertext, unwrap_key as hybrid_unwrap, wrap_key as hybrid_wrap};
use crate::identity::{IdentityPublic, IdentitySecret};
use crate::kdf::KEY_LEN;
use crate::util::{aad, b64_decode, b64_encode, random_array};
use crate::vault::{AccountEnvelope, UnlockedAccount};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const EMERGENCY_VERSION: u8 = 1;
pub const EMERGENCY_LABEL: &[u8] = b"bearwarden/v2/emergency-access";
/// Maximum delay (365 days) to keep accidental/unbounded grants out.
pub const MAX_DELAY_HOURS: u32 = 24 * 365;

/// A recovery grant addressed to one contact. Safe to store on a server: the
/// contact identity is public, the grant key is wrapped to that identity, and
/// the payload is sealed under the grant key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyGrant {
    pub v: u8,
    pub id: String,
    /// Unix timestamp (seconds) when the grant was created.
    pub created_at: u64,
    /// Waiting period before the contact may claim the grant.
    pub delay_hours: u32,
    /// The contact's hybrid public identity.
    pub contact: IdentityPublic,
    /// The random grant key wrapped to the contact's identity.
    pub wrapped_grant_key: HybridKemCiphertext,
    /// The sealed [`EmergencyPayload`].
    pub sealed_payload: Sealed,
}

/// Sensitive recovery material returned by [`EmergencyGrant::claim`].
#[derive(Serialize, Deserialize)]
pub struct EmergencyPayload {
    pub v: u8,
    pub id: String,
    pub created_at: u64,
    /// The owner's account envelope (needed to reconstruct the store).
    pub owner_envelope: AccountEnvelope,
    /// Base64 of the owner's 32-byte account key.
    pub account_key: String,
    /// Base64 of the owner's serialized identity secret JSON.
    pub identity_secret: String,
}

impl std::fmt::Debug for EmergencyPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmergencyPayload")
            .field("id", &self.id)
            .field("created_at", &self.created_at)
            .field("owner", &self.owner_envelope.identity.public)
            .finish_non_exhaustive()
    }
}

impl Drop for EmergencyPayload {
    fn drop(&mut self) {
        self.account_key.zeroize();
        self.identity_secret.zeroize();
    }
}

impl EmergencyPayload {
    /// The owner's 32-byte account key.
    pub fn account_key_bytes(&self) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        let bytes = b64_decode(&self.account_key)?;
        if bytes.len() != KEY_LEN {
            return Err(Error::InvalidKey);
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(&bytes);
        Ok(Zeroizing::new(out))
    }

    /// The owner's secret identity, needed to decrypt shared items.
    pub fn identity_secret_value(&self) -> Result<IdentitySecret> {
        let json = b64_decode(&self.identity_secret)?;
        IdentitySecret::from_json(&json)
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != EMERGENCY_VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        self.owner_envelope.validate()?;
        if self.account_key_bytes()?.len() != KEY_LEN {
            return Err(Error::InvalidKey);
        }
        let secret = self.identity_secret_value()?;
        if secret.public()? != self.owner_envelope.identity.public {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }
}

impl EmergencyGrant {
    /// Hours from creation until the grant becomes claimable.
    pub fn delay_hours(&self) -> u32 {
        self.delay_hours
    }

    /// Unix timestamp (seconds) when the grant becomes claimable.
    pub fn available_at(&self) -> u64 {
        self.created_at
            .saturating_add(u64::from(self.delay_hours).saturating_mul(3_600))
    }

    pub fn is_available(&self, now: u64) -> bool {
        now >= self.available_at()
    }

    pub fn validate(&self) -> Result<()> {
        if self.v != EMERGENCY_VERSION {
            return Err(Error::UnsupportedVersion(self.v));
        }
        if self.id.is_empty() || self.id.len() > 128 {
            return Err(Error::InvalidData("invalid emergency grant id".to_owned()));
        }
        if self.delay_hours > MAX_DELAY_HOURS {
            return Err(Error::InvalidData(
                "emergency access delay is too long".to_owned(),
            ));
        }
        self.contact.validate()?;
        self.wrapped_grant_key.validate()?;
        self.sealed_payload.validate()?;
        Ok(())
    }

    pub fn to_json(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let grant: Self = serde_json::from_slice(bytes)?;
        grant.validate()?;
        Ok(grant)
    }

    fn wrap_aad(&self) -> Result<Vec<u8>> {
        wrap_aad(&self.id, &self.contact, self.created_at, self.delay_hours)
    }

    fn payload_aad(&self) -> Result<Vec<u8>> {
        payload_aad(&self.id, &self.contact, self.created_at, self.delay_hours)
    }

    /// Create a grant for `contact`. The owner must be unlocked.
    pub fn create(
        owner: &UnlockedAccount,
        owner_envelope: &AccountEnvelope,
        contact: &IdentityPublic,
        delay_hours: u32,
        created_at: u64,
    ) -> Result<Self> {
        if delay_hours > MAX_DELAY_HOURS {
            return Err(Error::InvalidData(
                "emergency access delay is too long".to_owned(),
            ));
        }
        owner_envelope.validate()?;
        if &owner_envelope.identity.public != owner.identity_public() {
            return Err(Error::InvalidKey);
        }
        contact.validate()?;

        let id_bytes = random_array::<16>()?;
        let id = format!("{:032x}", u128::from_be_bytes(id_bytes));
        let grant_key = Zeroizing::new(random_array::<KEY_LEN>()?);

        let payload = EmergencyPayload {
            v: EMERGENCY_VERSION,
            id: id.clone(),
            created_at,
            owner_envelope: owner_envelope.clone(),
            account_key: b64_encode(owner.account_key()),
            identity_secret: b64_encode(&owner.identity_secret().to_json()?),
        };
        let payload_json = Zeroizing::new(serde_json::to_vec(&payload)?);
        let w_aad = wrap_aad(&id, contact, created_at, delay_hours)?;
        let p_aad = payload_aad(&id, contact, created_at, delay_hours)?;
        let grant = EmergencyGrant {
            v: EMERGENCY_VERSION,
            id,
            created_at,
            delay_hours,
            contact: contact.clone(),
            wrapped_grant_key: hybrid_wrap(contact, &grant_key, &w_aad)?,
            sealed_payload: seal(&grant_key, &p_aad, &payload_json)?,
        };
        grant.validate()?;
        Ok(grant)
    }

    /// Claim the grant using the contact's unlocked identity. Checks the
    /// waiting period against `now` (Unix seconds).
    pub fn claim(&self, contact: &UnlockedAccount, now: u64) -> Result<EmergencyPayload> {
        self.validate()?;
        if contact.identity_public() != &self.contact {
            return Err(Error::InvalidKey);
        }
        if !self.is_available(now) {
            return Err(Error::InvalidData(format!(
                "emergency access not available until {}",
                self.available_at()
            )));
        }
        let grant_key = hybrid_unwrap(
            contact.identity_secret(),
            &self.wrapped_grant_key,
            &self.wrap_aad()?,
        )?;
        let plaintext = open(&grant_key, &self.payload_aad()?, &self.sealed_payload)?;
        drop(grant_key);
        let payload: EmergencyPayload = serde_json::from_slice(&plaintext)?;
        payload.validate()?;
        if payload.id != self.id || payload.created_at != self.created_at {
            return Err(Error::InvalidData(
                "emergency payload does not match grant".to_owned(),
            ));
        }
        Ok(payload)
    }
}

fn wrap_aad(
    id: &str,
    contact: &IdentityPublic,
    created_at: u64,
    delay_hours: u32,
) -> Result<Vec<u8>> {
    let contact = contact.canonical_bytes()?;
    Ok(aad(
        EMERGENCY_LABEL,
        &[
            b"wrap",
            id.as_bytes(),
            &contact,
            &created_at.to_be_bytes(),
            &delay_hours.to_be_bytes(),
        ],
    ))
}

fn payload_aad(
    id: &str,
    contact: &IdentityPublic,
    created_at: u64,
    delay_hours: u32,
) -> Result<Vec<u8>> {
    let contact = contact.canonical_bytes()?;
    Ok(aad(
        EMERGENCY_LABEL,
        &[
            b"payload",
            id.as_bytes(),
            &contact,
            &created_at.to_be_bytes(),
            &delay_hours.to_be_bytes(),
        ],
    ))
}

#[cfg(test)]
mod tests {
    use super::{EmergencyGrant, MAX_DELAY_HOURS};
    use crate::error::Error;
    use crate::vault::create_account;
    use crate::vault::create_account_with_params;

    fn account(password: &str) -> (crate::AccountEnvelope, crate::UnlockedAccount) {
        let created = create_account(password).expect("create account");
        (created.envelope, created.unlocked)
    }

    #[test]
    fn emergency_grant_round_trip_after_delay() {
        let (owner_env, owner) = account("owner master password 1");
        let (_contact_env, contact) = account("contact master password 2");
        let grant = EmergencyGrant::create(
            &owner,
            &owner_env,
            contact.identity_public(),
            48,
            1_700_000_000,
        )
        .expect("create grant");
        assert_eq!(grant.id.len(), 32);
        assert_eq!(grant.available_at(), 1_700_000_000 + 48 * 3600);

        // Serialization round trip.
        let bytes = grant.to_json().expect("json");
        let parsed = EmergencyGrant::from_json(&bytes).expect("parse");
        assert_eq!(parsed, grant);

        // Too early fails closed.
        let early = grant
            .claim(&contact, 1_700_000_000 + 47 * 3600)
            .expect_err("must wait");
        match early {
            Error::InvalidData(message) => assert!(message.contains("not available")),
            other => panic!("unexpected error: {other:?}"),
        }

        let payload = grant.claim(&contact, grant.available_at()).expect("claim");
        assert_eq!(payload.id, grant.id);
        assert_eq!(
            payload.account_key_bytes().expect("key").as_ref(),
            owner.account_key()
        );
        assert_eq!(
            payload
                .identity_secret_value()
                .expect("secret")
                .public()
                .expect("pub"),
            *owner.identity_public()
        );
        assert_eq!(
            payload.owner_envelope.identity.public,
            *owner.identity_public()
        );
    }

    #[test]
    fn wrong_contact_cannot_claim() {
        let (owner_env, owner) = account("owner master password 2");
        let (_contact_env, contact) = account("contact master password 3");
        let (_other_env, other) = account("other master password 4");
        let grant = EmergencyGrant::create(
            &owner,
            &owner_env,
            contact.identity_public(),
            0,
            1_700_000_000,
        )
        .expect("create grant");
        let err = grant.claim(&other, u64::MAX).expect_err("wrong contact");
        assert!(matches!(err, Error::InvalidKey));
    }

    #[test]
    fn tampered_grant_or_payload_is_rejected() {
        let (owner_env, owner) = account("owner master password 3");
        let (_contact_env, contact) = account("contact master password 5");
        let mut grant = EmergencyGrant::create(
            &owner,
            &owner_env,
            contact.identity_public(),
            0,
            1_700_000_000,
        )
        .expect("create grant");

        // Changing the delay changes the AAD, so the wrapped key fails to open.
        let mut changed_delay = grant.clone();
        changed_delay.delay_hours = 1;
        let err = changed_delay
            .claim(&contact, u64::MAX)
            .expect_err("delay tamper");
        assert!(matches!(
            err,
            Error::Crypto | Error::InvalidKey | Error::AuthenticationFailed | Error::InvalidData(_)
        ));

        // Changing the id changes the AAD too.
        let mut changed_id = grant.clone();
        changed_id.id = "0".repeat(32);
        assert!(changed_id.claim(&contact, u64::MAX).is_err());

        // Corrupting the sealed payload is caught by AEAD authentication.
        let mut bad = grant.clone();
        let last = bad.sealed_payload.ciphertext.pop().expect("nonempty");
        let replacement = if last == 'A' { 'B' } else { 'A' };
        bad.sealed_payload.ciphertext.push(replacement);
        assert!(bad.claim(&contact, u64::MAX).is_err());

        // A delay above the cap is rejected at creation and validation.
        let too_long = EmergencyGrant::create(
            &owner,
            &owner_env,
            contact.identity_public(),
            MAX_DELAY_HOURS + 1,
            1_700_000_000,
        );
        assert!(too_long.is_err());
        grant.delay_hours = MAX_DELAY_HOURS + 1;
        assert!(grant.validate().is_err());
    }

    #[test]
    fn low_memory_profile_envelope_still_works() {
        // Emergency grants reuse the same envelope validation as account unlock.
        let params = crate::KdfParams::generate_mobile().expect("mobile params");
        let created =
            create_account_with_params("owner mobile password 9", params).expect("create");
        let (_contact_env, contact) = account("contact master password 6");
        let grant = EmergencyGrant::create(
            &created.unlocked,
            &created.envelope,
            contact.identity_public(),
            1,
            10,
        )
        .expect("grant");
        assert!(grant.claim(&contact, 3_610).is_ok());
    }
}
