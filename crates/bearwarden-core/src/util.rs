// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use crate::error::{Error, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

/// Fill a fixed-size buffer from the operating system CSPRNG.
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::Random)?;
    Ok(out)
}

pub(crate) fn b64_encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub(crate) fn b64_decode(value: &str) -> Result<Vec<u8>> {
    B64.decode(value)
        .map_err(|err| Error::Encoding(err.to_string()))
}

/// Build a domain-separated, length-prefixed AAD value.
///
/// Length prefixes prevent ambiguity when identifiers contain the separator
/// characters used by a naive `format!`-based construction.
pub(crate) fn aad(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(label.len() + 4 + parts.iter().map(|p| p.len() + 4).sum::<usize>());
    out.extend_from_slice(&(label.len() as u32).to_be_bytes());
    out.extend_from_slice(label);
    for part in parts {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{aad, b64_decode, b64_encode};

    #[test]
    fn base64_round_trip() {
        let data = b"bearwarden";
        assert_eq!(b64_decode(&b64_encode(data)).unwrap(), data);
    }

    #[test]
    fn aad_is_unambiguous() {
        assert_ne!(
            aad(b"item", &[b"ab", b"c"]),
            aad(b"item", &[b"a", b"bc"]),
            "length prefixes must make concatenation unambiguous"
        );
    }
}
