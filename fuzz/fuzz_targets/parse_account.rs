// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

#![no_main]

use bearwarden_core::{AccountEnvelope, EmergencyGrant, IdentityPublic};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Parsers validate structure, versions, key/ciphertext lengths, and
    // signatures; any outcome must be a clean Ok/Err, never a panic.
    let _ = AccountEnvelope::from_json(data);
    let _ = IdentityPublic::from_json(data);
    let _ = EmergencyGrant::from_json(data);
});
