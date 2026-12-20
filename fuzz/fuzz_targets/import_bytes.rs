// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

#![no_main]

use bearwarden_vault::{ImportFormat, parse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Importers consume untrusted files (CSV, JSON, KeePass XML, 1PUX ZIP with
    // inflate). Every format must return Ok/Err cleanly for arbitrary bytes.
    for format in [
        ImportFormat::Bearwarden,
        ImportFormat::Bitwarden,
        ImportFormat::OnePux,
        ImportFormat::KeePassXml,
        ImportFormat::Csv,
    ] {
        let _ = parse(format, data);
    }
    let _ = ImportFormat::detect(data);
});
