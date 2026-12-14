// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Importers for Bearwarden plaintext exports, Bitwarden JSON/CSV, and the
//! common CSV dialect used by 1Password, LastPass, Chrome, and KeePass.
//!
//! Import happens entirely in the client. Parsed logins are handed to
//! [`crate::Store::add_login`], which re-encrypts them into v2 envelopes.

use crate::store::{Login, Result, VaultError};
use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    Bearwarden,
    Bitwarden,
    Csv,
}

impl ImportFormat {
    pub fn name(self) -> &'static str {
        match self {
            Self::Bearwarden => "bearwarden",
            Self::Bitwarden => "bitwarden",
            Self::Csv => "csv",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "bearwarden" => Some(Self::Bearwarden),
            "bitwarden" => Some(Self::Bitwarden),
            "csv" | "1password" | "lastpass" | "chrome" | "keepass" => Some(Self::Csv),
            _ => None,
        }
    }

    /// Sniff a format from the first non-whitespace byte.
    pub fn detect(bytes: &[u8]) -> Self {
        match bytes.iter().find(|b| !b.is_ascii_whitespace()) {
            Some(b'{') | Some(b'[') => Self::Bitwarden,
            _ => Self::Csv,
        }
    }
}

/// Parsed logins and a count of entries that were skipped as non-login or empty.
#[derive(Clone, Debug, Default)]
pub struct ImportReport {
    pub items: Vec<Login>,
    pub skipped: usize,
}

pub fn parse(format: ImportFormat, bytes: &[u8]) -> Result<ImportReport> {
    match format {
        ImportFormat::Bearwarden => parse_bearwarden(bytes),
        ImportFormat::Bitwarden => parse_bitwarden(bytes),
        ImportFormat::Csv => parse_csv(bytes),
    }
}

#[derive(Deserialize)]
struct BearwardenExport {
    format: String,
    #[serde(default)]
    v: u8,
    items: Vec<Login>,
}

fn parse_bearwarden(bytes: &[u8]) -> Result<ImportReport> {
    let export: BearwardenExport = serde_json::from_slice(bytes)?;
    if export.format != "bearwarden-export" {
        return Err(VaultError::InvalidDocument(
            "not a bearwarden-export document",
        ));
    }
    if export.v != 1 {
        return Err(VaultError::InvalidDocument("unsupported export version"));
    }
    let mut report = ImportReport::default();
    for login in export.items {
        if login.name.trim().is_empty() {
            report.skipped += 1;
        } else {
            report.items.push(login);
        }
    }
    Ok(report)
}

#[derive(Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    encrypted: bool,
    items: Vec<Value>,
}

fn parse_bitwarden(bytes: &[u8]) -> Result<ImportReport> {
    let export: BitwardenExport = serde_json::from_slice(bytes)?;
    if export.encrypted {
        return Err(VaultError::InvalidDocument(
            "encrypted Bitwarden exports must be decrypted by Bitwarden first",
        ));
    }
    let mut report = ImportReport::default();
    for item in export.items {
        // Bitwarden item types: 1 login, 2 secure note, 3 card, 4 identity.
        if item.get("type").and_then(Value::as_u64) != Some(1) {
            report.skipped += 1;
            continue;
        }
        let name = string_at(&item, &["name"]);
        let login = item.get("login");
        let url = login
            .and_then(|login| login.get("uris"))
            .and_then(Value::as_array)
            .and_then(|uris| uris.first())
            .and_then(|uri| uri.get("uri"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let candidate = Login {
            name: name.trim().to_owned(),
            username: string_at(login.unwrap_or(&Value::Null), &["username"]),
            password: string_at(login.unwrap_or(&Value::Null), &["password"]),
            url,
            notes: string_at(&item, &["notes"]),
            totp: string_at(login.unwrap_or(&Value::Null), &["totp"]),
        };
        match candidate.normalize() {
            Ok(login) => report.items.push(login),
            Err(_) => report.skipped += 1,
        }
    }
    Ok(report)
}

fn string_at(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        if let Some(text) = value.get(*key).and_then(Value::as_str) {
            return text.to_owned();
        }
    }
    String::new()
}

/// Read rows with a small alias table so most password managers' CSV exports
/// work without a format-specific importer.
fn parse_csv(bytes: &[u8]) -> Result<ImportReport> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(bytes);

    let headers: Vec<String> = reader.headers()?.iter().map(normalize_header).collect();

    let index = |candidates: &[&str]| -> Option<usize> {
        candidates
            .iter()
            .find_map(|candidate| headers.iter().position(|header| header == candidate))
    };

    let name = index(&["name", "title", "item"]);
    let username = index(&["username", "login_username", "login username", "user"]);
    let password = index(&["password", "login_password", "login password"]);
    let url = index(&["url", "login_uri", "uri", "website", "web site"]);
    let notes = index(&["notes", "note", "extra", "comments", "login_notes"]);
    let totp = index(&["totp", "login_totp", "otpauth", "one-time password"]);
    let kind = index(&["type"]);

    if name.is_none() && url.is_none() && password.is_none() {
        return Err(VaultError::InvalidDocument(
            "CSV has no name, url, or password column",
        ));
    }

    let mut report = ImportReport::default();
    for record in reader.records() {
        let record = record?;
        let cell = |column: Option<usize>| -> String {
            column
                .and_then(|column| record.get(column))
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        if cell(kind) == "2" || cell(kind).eq_ignore_ascii_case("note") {
            report.skipped += 1;
            continue;
        }
        let mut login = Login {
            name: cell(name),
            username: cell(username),
            password: cell(password),
            url: cell(url),
            notes: cell(notes),
            totp: cell(totp),
        };
        if login.name.is_empty() {
            login.name = first_non_empty(&[&login.url, &login.username]).to_owned();
        }
        if login.name.is_empty() && login.password.is_empty() {
            report.skipped += 1;
            continue;
        }
        if login.name.is_empty() {
            login.name = "Imported item".to_owned();
        }
        match login.normalize() {
            Ok(login) => report.items.push(login),
            Err(_) => report.skipped += 1,
        }
    }
    Ok(report)
}

fn normalize_header(header: &str) -> String {
    header
        .trim_start_matches('\u{feff}')
        .trim()
        .to_ascii_lowercase()
        .replace([' ', '-'], "_")
}

fn first_non_empty<'a>(values: &[&'a str]) -> &'a str {
    values
        .iter()
        .copied()
        .find(|value| !value.trim().is_empty())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_bitwarden_json() {
        let json = br#"{
            "encrypted": false,
            "folders": [],
            "items": [
                {"type": 1, "name": "GitHub", "notes": "work",
                 "login": {"username": "octocat", "password": "hunter2",
                           "totp": "JBSWY3DPEHPK3PXP",
                           "uris": [{"match": null, "uri": "https://github.com"}]}},
                {"type": 2, "name": "A secure note", "notes": "skip me"},
                {"type": 1, "name": "No URL", "login": {"password": "pw"}}
            ]
        }"#;
        let report = parse(ImportFormat::Bitwarden, json).unwrap();
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.items[0].name, "GitHub");
        assert_eq!(report.items[0].url, "https://github.com");
        assert_eq!(report.items[0].totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(report.items[1].url, "");
    }

    #[test]
    fn rejects_encrypted_bitwarden_export() {
        let json = br#"{"encrypted": true, "items": []}"#;
        assert!(matches!(
            parse(ImportFormat::Bitwarden, json),
            Err(VaultError::InvalidDocument(_))
        ));
    }

    #[test]
    fn reads_generic_csv_with_quotes_and_crlf() {
        let csv = "name,url,username,password,notes\r\n\
                   \"Mail, work\",https://mail.example,alice,\"p,w\" ,\"line1\nline2\"\r\n\
                   ,https://bank.example,bob,secret,\r\n";
        let report = parse(ImportFormat::Csv, csv.as_bytes()).unwrap();
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.items[0].name, "Mail, work");
        assert_eq!(report.items[0].password, "p,w");
        assert_eq!(report.items[0].notes, "line1\nline2");
        // Missing name falls back to the URL.
        assert_eq!(report.items[1].name, "https://bank.example");
    }

    #[test]
    fn reads_bitwarden_csv_headers() {
        let csv = "folder,favorite,type,name,notes,login_uri,login_username,login_password,login_totp\n\
                   ,0,1,GitHub,,https://github.com,octocat,pw,\n";
        let report = parse(ImportFormat::Csv, csv.as_bytes()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].username, "octocat");
        assert_eq!(report.items[0].url, "https://github.com");
    }

    #[test]
    fn reads_bearwarden_export() {
        let json = br#"{"format":"bearwarden-export","v":1,"items":[
            {"name":"Mail","username":"a","password":"b","url":"","notes":"","totp":""}
        ]}"#;
        let report = parse(ImportFormat::Bearwarden, json).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].name, "Mail");
    }

    #[test]
    fn detects_format_from_first_byte() {
        assert_eq!(
            ImportFormat::detect(b"  { \"items\": [] }"),
            ImportFormat::Bitwarden
        );
        assert_eq!(ImportFormat::detect(b"name,url\n"), ImportFormat::Csv);
    }
}
