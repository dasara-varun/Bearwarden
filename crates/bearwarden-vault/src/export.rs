// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! Plaintext exporters. Exporting is always an explicit, confirmed action and
//! writes to a `0600` file in the CLI. The format is chosen for portability, not
//! secrecy: the user is leaving the encrypted vault behind.

use crate::store::{Login, Result, Store};
use bearwarden_core::UnlockedAccount;
use serde::Serialize;
use serde_json::json;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    BearwardenJson,
    BitwardenJson,
    Csv,
    BitwardenCsv,
}

impl ExportFormat {
    pub fn name(self) -> &'static str {
        match self {
            Self::BearwardenJson => "bearwarden",
            Self::BitwardenJson => "bitwarden",
            Self::Csv => "csv",
            Self::BitwardenCsv => "bitwarden-csv",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "bearwarden" | "json" | "bearwarden-json" => Some(Self::BearwardenJson),
            "bitwarden" | "bitwarden-json" => Some(Self::BitwardenJson),
            "csv" => Some(Self::Csv),
            "bitwarden-csv" => Some(Self::BitwardenCsv),
            _ => None,
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::BearwardenJson | Self::BitwardenJson => "json",
            Self::Csv | Self::BitwardenCsv => "csv",
        }
    }
}

/// Decrypt every item and encode it in the requested portable format.
pub fn export(store: &Store, account: &UnlockedAccount, format: ExportFormat) -> Result<Vec<u8>> {
    let (rows, failed) = store.list_logins(account);
    if !failed.is_empty() {
        return Err(crate::store::VaultError::UnreadableItems(failed.len()));
    }
    let logins: Vec<Login> = rows.into_iter().map(|(_, login)| login).collect();

    match format {
        ExportFormat::BearwardenJson => export_bearwarden_json(&logins),
        ExportFormat::BitwardenJson => export_bitwarden_json(&logins),
        ExportFormat::Csv => export_csv(&logins, false),
        ExportFormat::BitwardenCsv => export_csv(&logins, true),
    }
}

#[derive(Serialize)]
struct BearwardenExport<'a> {
    format: &'static str,
    v: u8,
    exported_at: u64,
    items: &'a [Login],
}

fn export_bearwarden_json(logins: &[Login]) -> Result<Vec<u8>> {
    let exported_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    Ok(serde_json::to_vec_pretty(&BearwardenExport {
        format: "bearwarden-export",
        v: 1,
        exported_at,
        items: logins,
    })?)
}

fn export_bitwarden_json(logins: &[Login]) -> Result<Vec<u8>> {
    let items: Vec<_> = logins
        .iter()
        .map(|login| {
            json!({
                "type": 1,
                "name": login.name,
                "notes": login.notes,
                "favorite": false,
                "login": {
                    "uris": if login.url.is_empty() {
                        Vec::<serde_json::Value>::new()
                    } else {
                        vec![json!({"match": null, "uri": login.url})]
                    },
                    "username": login.username,
                    "password": login.password,
                    "totp": login.totp,
                }
            })
        })
        .collect();
    Ok(serde_json::to_vec_pretty(&json!({
        "encrypted": false,
        "folders": [],
        "items": items,
    }))?)
}

fn export_csv(logins: &[Login], bitwarden: bool) -> Result<Vec<u8>> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::Any(b'\n'))
        .from_writer(Vec::new());

    if bitwarden {
        writer.write_record([
            "folder",
            "favorite",
            "type",
            "name",
            "notes",
            "fields",
            "reprompt",
            "login_uri",
            "login_username",
            "login_password",
            "login_totp",
        ])?;
        for login in logins {
            writer.write_record([
                "",
                "0",
                "1",
                &login.name,
                &login.notes,
                "",
                "0",
                &login.url,
                &login.username,
                &login.password,
                &login.totp,
            ])?;
        }
    } else {
        writer.write_record(["name", "username", "password", "url", "notes", "totp"])?;
        for login in logins {
            writer.write_record([
                &login.name,
                &login.username,
                &login.password,
                &login.url,
                &login.notes,
                &login.totp,
            ])?;
        }
    }

    writer.flush()?;
    Ok(writer.into_inner().map_err(|err| err.into_error())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Login, Store};
    use bearwarden_core::KdfParams;

    const PASSWORD: &str = "correct horse battery staple";

    fn sample() -> (Store, UnlockedAccount) {
        let params = KdfParams {
            m_cost: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
            salt: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
            ..KdfParams::default()
        };
        let (mut store, account) = Store::create(PASSWORD, params).unwrap();
        store
            .add_login(
                &account,
                Login {
                    name: "Mail, work".into(),
                    username: "alice".into(),
                    password: "p,w".into(),
                    url: "https://mail.example".into(),
                    notes: "line1\nline2".into(),
                    totp: "JBSWY3DPEHPK3PXP".into(),
                },
            )
            .unwrap();
        (store, account)
    }

    #[test]
    fn bitwarden_json_round_trips_through_importer() {
        let (store, account) = sample();
        let bytes = export(&store, &account, ExportFormat::BitwardenJson).unwrap();
        let report = crate::import::parse(crate::import::ImportFormat::Bitwarden, &bytes).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].name, "Mail, work");
        assert_eq!(report.items[0].password, "p,w");
        assert_eq!(report.items[0].url, "https://mail.example");
    }

    #[test]
    fn bearwarden_json_round_trips() {
        let (store, account) = sample();
        let bytes = export(&store, &account, ExportFormat::BearwardenJson).unwrap();
        let json = std::str::from_utf8(&bytes).unwrap();
        assert!(json.contains("bearwarden-export"));
        let report = crate::import::parse(crate::import::ImportFormat::Bearwarden, &bytes).unwrap();
        assert_eq!(report.items, vec![sample_login()]);
    }

    fn sample_login() -> Login {
        Login {
            name: "Mail, work".into(),
            username: "alice".into(),
            password: "p,w".into(),
            url: "https://mail.example".into(),
            notes: "line1\nline2".into(),
            totp: "JBSWY3DPEHPK3PXP".into(),
        }
    }

    #[test]
    fn csv_round_trips() {
        let (store, account) = sample();
        let bytes = export(&store, &account, ExportFormat::Csv).unwrap();
        let report = crate::import::parse(crate::import::ImportFormat::Csv, &bytes).unwrap();
        assert_eq!(report.items, vec![sample_login()]);
    }

    #[test]
    fn bitwarden_csv_round_trips() {
        let (store, account) = sample();
        let bytes = export(&store, &account, ExportFormat::BitwardenCsv).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.starts_with("folder,favorite,type,name,notes,fields,reprompt"));
        let report = crate::import::parse(crate::import::ImportFormat::Csv, &bytes).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].totp, "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn export_carries_logins_only() {
        let (store, account) = sample();
        let bytes = export(&store, &account, ExportFormat::BitwardenJson).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["encrypted"], false);
        assert_eq!(value["items"][0]["type"], 1);
    }
}
