// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! TOTP (RFC 6238) and `otpauth://` parsing.
//!
//! Secrets are decoded and codes are computed entirely on the client. Both the
//! bare base32 secret and the full `otpauth://totp/...` URI are accepted.

use crate::error::{Error, Result};
use hmac::{KeyInit, Mac, SimpleHmac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_uppercase().as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(Error::InvalidParameter(
                "TOTP algorithm must be SHA1, SHA256, or SHA512",
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// A validated TOTP configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpConfig {
    secret: Vec<u8>,
    digits: u32,
    period: u64,
    algorithm: TotpAlgorithm,
}

impl TotpConfig {
    /// Parse a base32 secret or an `otpauth://totp/...` URI.
    pub fn parse(input: &str) -> Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(Error::InvalidParameter("TOTP secret is empty"));
        }
        if input.to_ascii_lowercase().starts_with("otpauth://") {
            Self::parse_uri(input)
        } else {
            Self::from_secret(input, 6, 30, TotpAlgorithm::Sha1)
        }
    }

    pub fn from_secret(
        secret: &str,
        digits: u32,
        period: u64,
        algorithm: TotpAlgorithm,
    ) -> Result<Self> {
        if !(6..=8).contains(&digits) {
            return Err(Error::InvalidParameter("TOTP digits must be 6 to 8"));
        }
        if !(1..=300).contains(&period) {
            return Err(Error::InvalidParameter("TOTP period is out of range"));
        }
        let cleaned = percent_decode(secret);
        let secret = base32_decode(&cleaned)?;
        if secret.is_empty() {
            return Err(Error::InvalidParameter("TOTP secret is empty"));
        }
        Ok(Self {
            secret,
            digits,
            period,
            algorithm,
        })
    }

    fn parse_uri(uri: &str) -> Result<Self> {
        let lower = uri.to_ascii_lowercase();
        if !lower.starts_with("otpauth://totp/") {
            return Err(Error::InvalidParameter(
                "only otpauth://totp URIs are supported",
            ));
        }
        let query = uri.split_once('?').map(|(_, query)| query).unwrap_or("");
        let mut secret = None;
        let mut digits = 6u32;
        let mut period = 30u64;
        let mut algorithm = TotpAlgorithm::Sha1;
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            match key.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(percent_decode(value)),
                "digits" => {
                    digits = value
                        .parse()
                        .map_err(|_| Error::InvalidParameter("invalid TOTP digits"))?
                }
                "period" => {
                    period = value
                        .parse()
                        .map_err(|_| Error::InvalidParameter("invalid TOTP period"))?
                }
                "algorithm" => algorithm = TotpAlgorithm::parse(value)?,
                _ => {}
            }
        }
        let secret = secret.ok_or(Error::InvalidParameter("otpauth URI has no secret"))?;
        Self::from_secret(&secret, digits, period, algorithm)
    }

    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    pub fn digits(&self) -> u32 {
        self.digits
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    pub fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    /// The code for a Unix timestamp.
    pub fn code(&self, unix_time: u64) -> String {
        let counter = unix_time / self.period;
        let value = self.hotp(counter);
        format!("{:0width$}", value, width = self.digits as usize)
    }

    /// Seconds until the current code changes, in `1..=period`.
    pub fn remaining(&self, unix_time: u64) -> u64 {
        self.period - (unix_time % self.period)
    }

    fn hotp(&self, counter: u64) -> u32 {
        let message = counter.to_be_bytes();
        let digest = match self.algorithm {
            TotpAlgorithm::Sha1 => hmac::<Sha1>(&self.secret, &message),
            TotpAlgorithm::Sha256 => hmac::<Sha256>(&self.secret, &message),
            TotpAlgorithm::Sha512 => hmac::<Sha512>(&self.secret, &message),
        };
        let offset = (digest[digest.len() - 1] & 0x0f) as usize;
        let binary = ((digest[offset] as u32 & 0x7f) << 24)
            | ((digest[offset + 1] as u32) << 16)
            | ((digest[offset + 2] as u32) << 8)
            | (digest[offset + 3] as u32);
        binary % 10u32.pow(self.digits)
    }
}

fn hmac<D>(key: &[u8], message: &[u8]) -> Vec<u8>
where
    D: sha2::digest::Digest + sha2::digest::common::BlockSizeUser + Clone,
{
    let mut mac = SimpleHmac::<D>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// Decode RFC 4648 base32, ignoring whitespace, hyphens, and padding.
pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            b' ' | b'-' | b'\t' | b'\r' | b'\n' | b'=' => continue,
            _ => return Err(Error::Encoding("invalid base32 character".to_owned())),
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            out.push(char::from(high * 16 + low));
            index += 3;
            continue;
        }
        out.push(char::from(bytes[index]));
        index += 1;
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{TotpAlgorithm, TotpConfig, base32_decode};

    // RFC 6238 Appendix B seeds, encoded for the parser.
    fn base32_encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let mut buffer: u32 = 0;
        let mut bits = 0;
        for byte in bytes {
            buffer = (buffer << 8) | u32::from(*byte);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(ALPHABET[((buffer >> bits) & 0x1f) as usize]));
            }
        }
        if bits > 0 {
            out.push(char::from(
                ALPHABET[((buffer << (5 - bits)) & 0x1f) as usize],
            ));
        }
        out
    }

    const SHA1_SEED: &[u8] = b"12345678901234567890";
    const SHA256_SEED: &[u8] = b"12345678901234567890123456789012";
    const SHA512_SEED: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn base32_decodes_the_rfc_seed() {
        assert_eq!(base32_decode(&base32_encode(SHA1_SEED)).unwrap(), SHA1_SEED);
        assert_eq!(base32_decode("MZXW6===").unwrap(), b"foo");
        assert_eq!(base32_decode("mzxw 6-").unwrap(), b"foo");
        assert!(base32_decode("MZXW6!").is_err());
    }

    #[test]
    fn rfc6238_sha1_vectors() {
        let config =
            TotpConfig::from_secret(&base32_encode(SHA1_SEED), 8, 30, TotpAlgorithm::Sha1).unwrap();
        for (time, expected) in [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(config.code(time), expected, "time {time}");
        }
    }

    #[test]
    fn rfc6238_sha256_and_sha512_vectors() {
        let sha256 =
            TotpConfig::from_secret(&base32_encode(SHA256_SEED), 8, 30, TotpAlgorithm::Sha256)
                .unwrap();
        assert_eq!(sha256.code(59), "46119246");
        assert_eq!(sha256.code(20000000000), "77737706");

        let sha512 =
            TotpConfig::from_secret(&base32_encode(SHA512_SEED), 8, 30, TotpAlgorithm::Sha512)
                .unwrap();
        assert_eq!(sha512.code(59), "90693936");
        assert_eq!(sha512.code(20000000000), "47863826");
    }

    #[test]
    fn parses_otpauth_uri() {
        let config = TotpConfig::parse(
            "otpauth://totp/Bearwarden:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bearwarden&digits=8&period=60&algorithm=SHA256",
        )
        .unwrap();
        assert_eq!(config.digits(), 8);
        assert_eq!(config.period(), 60);
        assert_eq!(config.algorithm(), TotpAlgorithm::Sha256);
        assert_eq!(config.remaining(120), 60);
        assert_eq!(config.remaining(0), 60);

        let plain = TotpConfig::parse(" GEZD GNBV-GY3TQOJQGEZDGNBVGY3TQOJQ ").unwrap();
        assert_eq!(plain.code(59), "287082");
    }

    #[test]
    fn rejects_bad_configs() {
        assert!(TotpConfig::parse("").is_err());
        assert!(TotpConfig::parse("not base32!").is_err());
        assert!(
            TotpConfig::parse("otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=4")
                .is_err()
        );
        assert!(TotpConfig::parse("otpauth://hotp/x?secret=GEZDGNBV").is_err());
        assert!(TotpConfig::parse("otpauth://totp/x").is_err());
    }

    #[test]
    fn code_changes_every_period() {
        let config = TotpConfig::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(config.remaining(0), 30);
        assert_eq!(config.remaining(29), 1);
        assert_eq!(config.remaining(30), 30);
        assert_ne!(config.code(29), config.code(30));
    }
}
