// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

#![no_main]

use bearwarden_vault::Store;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Store parsing validates version, ids, envelopes, org keys, and shared
    // item references. It must fail closed on any malformed document.
    let _ = Store::from_json(data);
});
