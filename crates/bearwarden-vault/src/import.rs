// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Importers for Bearwarden plaintext exports, Bitwarden JSON/CSV, and the
//! common CSV dialect used by 1Password, LastPass, Chrome, and KeePass.
//!
//! Import happens entirely in the client. Parsed logins are handed to
//! [`crate::Store::add_login`], which re-encrypts them into v2 envelopes.

use crate::store::{Login, Result, VaultError};
use flate2::read::DeflateDecoder;
use serde::Deserialize;
use serde_json::Value;
use std::io::Read;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    Bearwarden,
    Bitwarden,
    OnePux,
    KeePassXml,
    Csv,
}

impl ImportFormat {
    pub fn name(self) -> &'static str {
        match self {
            Self::Bearwarden => "bearwarden",
            Self::Bitwarden => "bitwarden",
            Self::OnePux => "1pux",
            Self::KeePassXml => "keepass-xml",
            Self::Csv => "csv",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "bearwarden" => Some(Self::Bearwarden),
            "bitwarden" => Some(Self::Bitwarden),
            "1pux" | "1password-1pux" | "onepux" => Some(Self::OnePux),
            "keepass-xml" | "keepassxml" | "keepass-xml-2" => Some(Self::KeePassXml),
            "csv" | "1password" | "lastpass" | "chrome" | "keepass" => Some(Self::Csv),
            _ => None,
        }
    }

    /// Sniff a format from the first non-whitespace bytes.
    pub fn detect(bytes: &[u8]) -> Self {
        let trimmed = bytes
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .map(|index| &bytes[index..])
            .unwrap_or_default();
        if trimmed.starts_with(b"PK\x03\x04") {
            Self::OnePux
        } else if trimmed.starts_with(b"<") {
            Self::KeePassXml
        } else if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
            Self::Bitwarden
        } else {
            Self::Csv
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
        ImportFormat::OnePux => parse_1pux(bytes),
        ImportFormat::KeePassXml => parse_keepass_xml(bytes),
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

    // Alias table covering Bitwarden, Chrome, 1Password, LastPass, KeePass,
    // Firefox, and common generic exports. Headers are normalized to lowercase
    // with spaces/hyphens as underscores.
    let name = index(&["name", "title", "item", "account"]);
    let username = index(&[
        "username",
        "login_username",
        "login_name",
        "user",
        "user_name",
    ]);
    let password = index(&["password", "login_password", "pass"]);
    let url = index(&[
        "url",
        "login_uri",
        "uri",
        "website",
        "web_site",
        "site",
        "hostname",
    ]);
    let notes = index(&[
        "notes",
        "note",
        "extra",
        "comments",
        "comment",
        "login_notes",
    ]);
    let totp = index(&[
        "totp",
        "login_totp",
        "otpauth",
        "otp",
        "one_time_password",
        "2fa",
    ]);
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
        let kind_cell = cell(kind);
        if kind.is_some() && !kind_cell.is_empty() && !is_login_type(&kind_cell) {
            report.skipped += 1;
            continue;
        }
        let raw_url = cell(url);
        // LastPass exports secure notes with a sentinel URL and no credentials.
        if raw_url.eq_ignore_ascii_case("http://sn") {
            report.skipped += 1;
            continue;
        }
        let mut login = Login {
            name: cell(name),
            username: cell(username),
            password: cell(password),
            url: raw_url,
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

/// Login-like values for the optional `type` column used by Bitwarden
/// (1=login, 2=note, 3=card, 4=identity) and 1Password ("Login", "Secure Note",
/// "Credit Card", "Identity", …). Empty means the export has no type column.
fn is_login_type(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "login" | "password" | "web login" | "web site" | "website"
    )
}

// ---------------------------------------------------------------------------
// 1Password 1PUX (.1pux ZIP with export.data JSON)
// ---------------------------------------------------------------------------

fn read_le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

/// Minimal ZIP reader for 1PUX archives: reads one named file from the central
/// directory, supporting stored and deflated entries.
fn read_zip_entry(bytes: &[u8], wanted: &str) -> Result<Vec<u8>> {
    let err = || VaultError::InvalidDocument("invalid 1PUX archive");
    if bytes.len() < 22 {
        return Err(err());
    }
    let search_start = bytes.len().saturating_sub(65_535 + 22);
    let eocd = (search_start..=bytes.len() - 4)
        .rev()
        .find(|&offset| read_le_u32(bytes, offset) == Some(0x0605_4b50))
        .ok_or_else(err)?;
    let entries = read_le_u16(bytes, eocd + 10).ok_or_else(err)? as usize;
    let mut cursor = read_le_u32(bytes, eocd + 16).ok_or_else(err)? as usize;
    for _ in 0..entries {
        if read_le_u32(bytes, cursor) != Some(0x0201_4b50) {
            return Err(err());
        }
        let method = read_le_u16(bytes, cursor + 10).ok_or_else(err)?;
        let compressed_size = read_le_u32(bytes, cursor + 20).ok_or_else(err)? as usize;
        let name_len = read_le_u16(bytes, cursor + 28).ok_or_else(err)? as usize;
        let extra_len = read_le_u16(bytes, cursor + 30).ok_or_else(err)? as usize;
        let comment_len = read_le_u16(bytes, cursor + 32).ok_or_else(err)? as usize;
        let local_offset = read_le_u32(bytes, cursor + 42).ok_or_else(err)? as usize;
        let name_bytes = bytes
            .get(cursor + 46..cursor + 46 + name_len)
            .ok_or_else(err)?;
        let name = String::from_utf8_lossy(name_bytes);
        if name == wanted || name.ends_with(&format!("/{wanted}")) {
            if read_le_u32(bytes, local_offset) != Some(0x0403_4b50) {
                return Err(err());
            }
            let local_name_len = read_le_u16(bytes, local_offset + 26).ok_or_else(err)? as usize;
            let local_extra_len = read_le_u16(bytes, local_offset + 28).ok_or_else(err)? as usize;
            let data_start = local_offset + 30 + local_name_len + local_extra_len;
            let compressed = bytes
                .get(data_start..data_start + compressed_size)
                .ok_or_else(err)?;
            return match method {
                0 => Ok(compressed.to_vec()),
                8 => {
                    let mut out = Vec::new();
                    DeflateDecoder::new(compressed)
                        .read_to_end(&mut out)
                        .map_err(|_| err())?;
                    Ok(out)
                }
                _ => Err(VaultError::InvalidDocument(
                    "unsupported 1PUX compression method",
                )),
            };
        }
        cursor += 46 + name_len + extra_len + comment_len;
    }
    Err(VaultError::InvalidDocument(
        "1PUX archive has no export.data",
    ))
}

fn parse_1pux(bytes: &[u8]) -> Result<ImportReport> {
    let data = read_zip_entry(bytes, "export.data")?;
    let export: Value = serde_json::from_slice(&data)?;
    let mut report = ImportReport::default();

    let Some(accounts) = export.get("accounts").and_then(Value::as_array) else {
        return Err(VaultError::InvalidDocument("1PUX export has no accounts"));
    };
    for account in accounts {
        let Some(vaults) = account.get("vaults").and_then(Value::as_array) else {
            continue;
        };
        for vault in vaults {
            let Some(items) = vault.get("items").and_then(Value::as_array) else {
                continue;
            };
            for item in items {
                let category = item
                    .get("category")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !category.is_empty() && !category.eq_ignore_ascii_case("login") {
                    report.skipped += 1;
                    continue;
                }
                let overview = item.get("overview").unwrap_or(&Value::Null);
                let details = item.get("details").unwrap_or(&Value::Null);
                let name = string_at(overview, &["title"]).trim().to_owned();
                if name.is_empty() {
                    report.skipped += 1;
                    continue;
                }
                let url = overview
                    .get("urls")
                    .and_then(Value::as_array)
                    .and_then(|urls| {
                        urls.iter()
                            .map(|entry| string_at(entry, &["url", "href"]))
                            .find(|value| !value.trim().is_empty())
                    })
                    .unwrap_or_else(|| string_at(overview, &["url"]));

                let mut username = String::new();
                let mut password = String::new();
                let mut totp = String::new();
                let login_fields = details
                    .get("loginFields")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for field in &login_fields {
                    let designation =
                        string_at(field, &["designation", "id", "name"]).to_lowercase();
                    let value = string_at(field, &["value"]);
                    match designation.as_str() {
                        "username" => username = value,
                        "password" => password = value,
                        "totp" | "otp" | "one-time password" | "one_time_password" => totp = value,
                        _ => {}
                    }
                }
                if totp.is_empty()
                    && let Some(sections) = details.get("sections").and_then(Value::as_array)
                {
                    for section in sections {
                        let fields = section
                            .get("fields")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        for field in fields {
                            let designation =
                                string_at(&field, &["designation", "id", "name"]).to_lowercase();
                            if designation.contains("totp")
                                || designation.contains("otp")
                                || designation == "one-time password"
                            {
                                totp = string_at(&field, &["value"]);
                            }
                        }
                    }
                }

                push_candidate(
                    &mut report,
                    Login {
                        name,
                        username,
                        password,
                        url,
                        notes: string_at(details, &["notesPlain", "notes"]),
                        totp,
                    },
                );
            }
        }
    }
    Ok(report)
}

fn push_candidate(report: &mut ImportReport, candidate: Login) {
    match candidate.normalize() {
        Ok(login) => report.items.push(login),
        Err(_) => report.skipped += 1,
    }
}

// ---------------------------------------------------------------------------
// KeePass 2 XML export (.xml)
// ---------------------------------------------------------------------------

fn unescape_xml(text: &str) -> String {
    if !text.contains('&') {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let after = &rest[index..];
        let Some(end) = after.find(';') else {
            out.push_str(after);
            return out;
        };
        let entity = &after[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => {
                entity[1..].parse::<u32>().ok().and_then(char::from_u32)
            }
            _ => None,
        };
        match decoded {
            Some(ch) => out.push(ch),
            None => out.push_str(&after[..=end]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn keepass_value(entry: &str, key: &str) -> Option<String> {
    let marker = format!("<Key>{key}</Key>");
    let key_pos = entry.find(&marker)?;
    let rest = &entry[key_pos + marker.len()..];
    let value_rel = rest.find("<Value")?;
    let tag = &rest[value_rel..];
    let tag_end = tag.find('>')?;
    if tag[..tag_end].ends_with('/') {
        return Some(String::new());
    }
    let content_start = value_rel + tag_end + 1;
    let content_end = rest[content_start..].find("</Value>")?;
    Some(unescape_xml(
        &rest[content_start..content_start + content_end],
    ))
}

fn parse_keepass_entry(entry: &str, report: &mut ImportReport) {
    let name = keepass_value(entry, "Title")
        .unwrap_or_default()
        .trim()
        .to_owned();
    if name.is_empty() {
        report.skipped += 1;
        return;
    }
    let totp = keepass_value(entry, "TOTP Seed")
        .or_else(|| keepass_value(entry, "TOTP"))
        .or_else(|| keepass_value(entry, "otpauth"))
        .unwrap_or_default();
    let candidate = Login {
        name,
        username: keepass_value(entry, "UserName")
            .or_else(|| keepass_value(entry, "Login Name"))
            .unwrap_or_default(),
        password: keepass_value(entry, "Password").unwrap_or_default(),
        url: keepass_value(entry, "URL")
            .or_else(|| keepass_value(entry, "Web Site"))
            .unwrap_or_default(),
        notes: keepass_value(entry, "Notes")
            .or_else(|| keepass_value(entry, "Comments"))
            .unwrap_or_default(),
        totp,
    };
    match candidate.normalize() {
        Ok(login) => report.items.push(login),
        Err(_) => report.skipped += 1,
    }
}

fn parse_keepass_xml(bytes: &[u8]) -> Result<ImportReport> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| VaultError::InvalidDocument("KeePass XML is not valid UTF-8"))?;
    if !text.contains("<KeePassFile") {
        return Err(VaultError::InvalidDocument("not a KeePass 2 XML export"));
    }
    let mut report = ImportReport::default();
    let mut pos = 0usize;
    let mut entry_start: Option<usize> = None;
    let mut entry_depth = 0usize;
    while let Some(rel) = text[pos..].find('<') {
        let start = pos + rel;
        let Some(end_rel) = text[start..].find('>') else {
            break;
        };
        let end = start + end_rel;
        let raw = &text[start + 1..end];
        let closing = raw.starts_with('/');
        let self_closing = raw.ends_with('/');
        let name = raw
            .trim_start_matches('/')
            .split(|ch: char| ch.is_whitespace() || ch == '/')
            .next()
            .unwrap_or_default();
        if name == "Entry" {
            if closing {
                if entry_depth > 0 {
                    entry_depth -= 1;
                    if entry_depth == 0
                        && let Some(begin) = entry_start.take()
                    {
                        parse_keepass_entry(&text[begin..start], &mut report);
                    }
                }
            } else if !self_closing {
                if entry_depth == 0 {
                    entry_start = Some(end + 1);
                }
                entry_depth += 1;
            }
        }
        pos = end + 1;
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
        assert_eq!(
            ImportFormat::detect(b"<?xml version=\"1.0\"?><KeePassFile/>"),
            ImportFormat::KeePassXml
        );
        assert_eq!(
            ImportFormat::detect(b"PK\x03\x04rest"),
            ImportFormat::OnePux
        );
    }

    #[test]
    fn reads_1password_csv_and_skips_non_logins() {
        let csv = "Title,Url,Username,Password,OTPAuth,Notes,Type\n\
                   GitHub,https://github.com,octocat,pw,otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP,work,Login\n\
                   Secret Note,,,,\"\",my note,Secure Note\n\
                   Card,,,,\"\",4111,Credit Card\n";
        let report = parse(ImportFormat::Csv, csv.as_bytes()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.skipped, 2);
        assert_eq!(report.items[0].name, "GitHub");
        assert_eq!(report.items[0].username, "octocat");
        assert!(report.items[0].totp.contains("otpauth://"));
        assert_eq!(report.items[0].notes, "work");
    }

    #[test]
    fn reads_lastpass_csv_and_skips_secure_notes() {
        let csv = "url,username,password,extra,name,grouping,fav\n\
                   https://mail.example,alice,pw,line one,mail,Work,0\n\
                   http://sn,,,\"secret note\",Note,Notes,0\n";
        let report = parse(ImportFormat::Csv, csv.as_bytes()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.skipped, 1);
        assert_eq!(report.items[0].url, "https://mail.example");
        assert_eq!(report.items[0].notes, "line one");
    }

    #[test]
    fn reads_chrome_csv_notes() {
        let csv = "name,url,username,password,note\n\
                   Example,https://example.com,bob,pw,a note\n";
        let report = parse(ImportFormat::Csv, csv.as_bytes()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].notes, "a note");
    }

    #[test]
    fn reads_keepass_1x_and_2x_csv_headers() {
        let old = "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n\
                   \"Bank\",\"alice\",\"pw\",\"https://bank.example\",\"memo\"\n";
        let report = parse(ImportFormat::Csv, old.as_bytes()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].name, "Bank");
        assert_eq!(report.items[0].username, "alice");
        assert_eq!(report.items[0].url, "https://bank.example");
        assert_eq!(report.items[0].notes, "memo");

        let new = "Group,Title,Username,Password,URL,Notes,TOTP\n\
                   Root,Mail,alice,pw,https://mail.example,notes,JBSWY3DPEHPK3PXP\n";
        let report = parse(ImportFormat::Csv, new.as_bytes()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].name, "Mail");
        assert_eq!(report.items[0].totp, "JBSWY3DPEHPK3PXP");
    }

    fn zip_archive(name: &str, data: &[u8], deflate: bool) -> Vec<u8> {
        use std::io::Write as _;
        let compressed = if deflate {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(data).unwrap();
            encoder.finish().unwrap()
        } else {
            data.to_vec()
        };
        let method: u16 = if deflate { 8 } else { 0 };
        let mut out = Vec::new();
        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&compressed);
        let central_offset = out.len() as u32;
        // Central directory header.
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        let central_size = out.len() as u32 - central_offset;
        // End of central directory.
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&central_size.to_le_bytes());
        out.extend_from_slice(&central_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_1pux_archive_with_login_and_skips_notes() {
        let export = r#"{
            "accounts": [{
                "vaults": [{
                    "items": [
                        {
                            "category": "Login",
                            "overview": {"title": "Mail", "urls": [{"label": "site", "url": "https://mail.example"}]},
                            "details": {
                                "loginFields": [
                                    {"designation": "username", "value": "alice"},
                                    {"designation": "password", "value": "s3cret"}
                                ],
                                "notesPlain": "personal",
                                "sections": [{"fields": [{"designation": "totp", "value": "JBSWY3DPEHPK3PXP"}]}]
                            }
                        },
                        {"category": "Secure Note", "overview": {"title": "Note"}, "details": {"notesPlain": "skip"}}
                    ]
                }]
            }]
        }"#;
        for deflate in [false, true] {
            let archive = zip_archive("export.data", export.as_bytes(), deflate);
            let report = parse(ImportFormat::OnePux, &archive).unwrap();
            assert_eq!(report.items.len(), 1);
            assert_eq!(report.skipped, 1);
            assert_eq!(report.items[0].name, "Mail");
            assert_eq!(report.items[0].username, "alice");
            assert_eq!(report.items[0].password, "s3cret");
            assert_eq!(report.items[0].url, "https://mail.example");
            assert_eq!(report.items[0].notes, "personal");
            assert_eq!(report.items[0].totp, "JBSWY3DPEHPK3PXP");
        }
        let bogus = b"not a zip archive at all";
        assert!(parse(ImportFormat::OnePux, bogus).is_err());
    }

    #[test]
    fn reads_keepass_xml_and_ignores_history() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<KeePassFile>
  <Meta><Generator>KeePass</Generator></Meta>
  <Root>
    <Group>
      <Name>Root</Name>
      <Entry>
        <String><Key>Title</Key><Value>Bank &amp; Co</Value></String>
        <String><Key>UserName</Key><Value>alice</Value></String>
        <String><Key>Password</Key><Value ProtectInMemory="True">p&lt;w</Value></String>
        <String><Key>URL</Key><Value>https://bank.example</Value></String>
        <String><Key>Notes</Key><Value>memo</Value></String>
        <String><Key>TOTP Seed</Key><Value>JBSWY3DPEHPK3PXP</Value></String>
        <History>
          <Entry>
            <String><Key>Title</Key><Value>Old title</Value></String>
            <String><Key>Password</Key><Value>old</Value></String>
          </Entry>
        </History>
      </Entry>
    </Group>
  </Root>
</KeePassFile>"#;
        let report = parse(ImportFormat::KeePassXml, xml.as_bytes()).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].name, "Bank & Co");
        assert_eq!(report.items[0].username, "alice");
        assert_eq!(report.items[0].password, "p<w");
        assert_eq!(report.items[0].url, "https://bank.example");
        assert_eq!(report.items[0].notes, "memo");
        assert_eq!(report.items[0].totp, "JBSWY3DPEHPK3PXP");
        assert!(parse(ImportFormat::KeePassXml, b"<NotKeePass/>").is_err());
    }
}
