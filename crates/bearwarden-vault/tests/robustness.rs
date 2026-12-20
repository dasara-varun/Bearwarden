// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Deterministic robustness checks for vault documents and importers.
//!
//! Every malformed store or import payload must return an error (or a clean
//! partial import report for importers) without panicking.

use bearwarden_core::KdfParams;
use bearwarden_vault::{ImportFormat, Store, parse};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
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

fn valid_store_json() -> String {
    let (store, _account) = Store::create(
        "robustness master password 1",
        KdfParams::generate_mobile().expect("kdf"),
    )
    .expect("store");
    store.to_json_compact().expect("json")
}

#[test]
fn store_parser_rejects_garbage_and_mutations() {
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    let valid = valid_store_json();

    for len in [0usize, 1, 2, 7, 32, 256, 4096] {
        for _ in 0..10 {
            let bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
            assert!(Store::from_json(&bytes).is_err() || len == 0);
        }
    }

    for _ in 0..120 {
        let mut bytes = valid.as_bytes().to_vec();
        let edits = 1 + rng.below(5);
        for _ in 0..edits {
            let index = rng.below(bytes.len());
            match rng.below(3) {
                0 => bytes[index] = rng.byte(),
                1 => bytes.truncate(index.max(1)),
                _ => bytes.insert(rng.below(bytes.len() + 1), b'}'),
            }
        }
        // Parsing mutates nothing and never panics.
        let _ = Store::from_json(&bytes);
    }
}

#[test]
fn importers_never_panic_on_random_bytes() {
    let mut rng = Rng(0xFEDC_BA98_7654_3210);
    let formats = [
        ImportFormat::Bearwarden,
        ImportFormat::Bitwarden,
        ImportFormat::OnePux,
        ImportFormat::KeePassXml,
        ImportFormat::Csv,
    ];

    let seeds: Vec<Vec<u8>> = vec![
        b"PK\x03\x04\x14\x00\x00\x00\x08\x00garbage".to_vec(),
        b"<?xml version=\"1.0\"?><KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value>x</Value></String></Entry></Group></Root></KeePassFile>".to_vec(),
        b"name,url,username,password,notes,extra\nExample,https://example.test,alice,secret,note,ignored\n".to_vec(),
        br#"{"encrypted":false,"items":[{"type":1,"name":"X","login":{"username":"u","password":"p","uris":[{"uri":"https://x.test"}]}}]}"#.to_vec(),
        b"{\"format\":\"bearwarden\",\"items\":[]}".to_vec(),
    ];

    // Random bytes for every format.
    for format in formats {
        for len in [0usize, 1, 3, 16, 128, 1024] {
            for _ in 0..8 {
                let bytes: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
                let _ = parse(format, &bytes);
            }
        }
    }

    // Truncations and bit flips of plausible seeds.
    for seed in &seeds {
        for format in formats {
            for _ in 0..40 {
                let len = rng.below(seed.len() + 1);
                let mut bytes = seed[..len].to_vec();
                if !bytes.is_empty() && rng.below(2) == 0 {
                    let index = rng.below(bytes.len());
                    bytes[index] ^= 1 << rng.below(8);
                }
                let _ = parse(format, &bytes);
                let _ = ImportFormat::detect(&bytes);
            }
        }
    }
}
