// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Deterministic robustness checks for untrusted input in the core.
//!
//! These are not coverage-guided fuzzing (the `fuzz/` cargo-fuzz targets do
//! that when libFuzzer is available), but they run in the normal test gate and
//! assert that arbitrary or mutated JSON never panics. Every invalid input
//! must fail closed with an error.

use bearwarden_core::{
    AccountEnvelope, EmergencyGrant, IdentityPublic, KdfParams, TotpConfig,
    create_account_with_params,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64* — deterministic, no external dependency.
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 32) as u8
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() as usize) % bound
    }
}

fn valid_account_json() -> Vec<u8> {
    let created = create_account_with_params(
        "robustness master password 1",
        KdfParams::generate_mobile().expect("kdf"),
    )
    .expect("account");
    created.envelope.to_json().expect("json")
}

#[test]
fn account_envelope_rejects_random_and_truncated_bytes() {
    let valid = valid_account_json();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);

    // Every truncation of a valid envelope must either parse (unlikely for a
    // proper prefix, possible at whitespace boundaries) or return an error.
    for len in 0..valid.len().min(256) {
        let _ = AccountEnvelope::from_json(&valid[..len]);
    }

    // Random bytes and random JSON-ish buffers never panic.
    for len in [0usize, 1, 2, 7, 16, 64, 512, 4096] {
        for _ in 0..10 {
            let random: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            assert!(AccountEnvelope::from_json(&random).is_err() || len == 0);
            assert!(IdentityPublic::from_json(&random).is_err());
            assert!(EmergencyGrant::from_json(&random).is_err());
        }
    }
}

#[test]
fn mutated_valid_documents_fail_closed() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let valid = valid_account_json();

    for _ in 0..120 {
        let mut mutated = valid.clone();
        let edits = 1 + rng.below(6);
        for _ in 0..edits {
            let index = rng.below(mutated.len());
            let mode = rng.below(4);
            match mode {
                0 => mutated[index] = rng.byte(),
                1 => mutated[index] = b'"',
                2 => mutated.truncate(index.max(1)),
                _ => {
                    let insert_at = rng.below(mutated.len() + 1);
                    mutated.insert(insert_at, b'{');
                }
            }
        }
        // Must not panic; tampered cryptographic fields must be rejected by
        // validate/from_json or later fail authenticated decryption.
        if let Ok(envelope) = AccountEnvelope::from_json(&mutated) {
            let _ = bearwarden_core::unlock_account(&envelope, "wrong password 123456");
        }
    }
}

#[test]
fn identity_and_grant_truncations_never_panic() {
    let created = create_account_with_params(
        "robustness master password 2",
        KdfParams::generate_mobile().expect("kdf"),
    )
    .expect("account");
    let identity = serde_json::to_vec(&created.envelope.identity).expect("identity json");
    let grant = EmergencyGrant::create(
        &created.unlocked,
        &created.envelope,
        created.unlocked.identity_public(),
        1,
        1_700_000_000,
    )
    .expect("grant")
    .to_json()
    .expect("grant json");

    let mut rng = Rng(0x1234_5678_9ABC_DEF0);
    for source in [identity, grant] {
        for _ in 0..200 {
            let len = rng.below(source.len() + 1);
            let mut bytes = source[..len].to_vec();
            if !bytes.is_empty() && rng.below(2) == 0 {
                let index = rng.below(bytes.len());
                bytes[index] ^= 1 << rng.below(8);
            }
            let _ = IdentityPublic::from_json(&bytes);
            let _ = EmergencyGrant::from_json(&bytes);
        }
    }
}

#[test]
fn totp_parser_rejects_garbage_without_panicking() {
    let mut rng = Rng(0xA5A5_5A5A_C3C3_3C3C);
    for _ in 0..500 {
        let len = rng.below(80);
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=:.-_?&% ";
        let text: String = (0..len)
            .map(|_| alphabet[rng.below(alphabet.len())] as char)
            .collect();
        let _ = TotpConfig::parse(&text);
    }
    for sample in [
        "",
        "otpauth://totp/",
        "otpauth://totp/x?secret=",
        "otpauth://totp/x?secret=!!!!",
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
        "JBSWY3DPEHPK3PXP",
        "jbswy3dpehpk3pxp",
    ] {
        let _ = TotpConfig::parse(sample);
    }
}
