// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use anyhow::{Context, Result, bail};
use bearwarden_core::generator::{generate_passphrase, generate_password};
use bearwarden_core::{IdentityPublic, KdfParams, TotpConfig};
use bearwarden_vault::{ExportFormat, ImportFormat, Login, Store, export, parse};
use clap::{Parser, Subcommand};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use zeroize::Zeroizing;

mod sync;

#[derive(Parser, Debug)]
#[command(
    name = "bearwarden",
    version,
    about = "Bearwarden — a zero-knowledge, hybrid post-quantum password vault",
    long_about = None
)]
struct Cli {
    /// Override the Bearwarden data directory.
    #[arg(long, global = true, env = "BEARWARDEN_HOME")]
    home: Option<PathBuf>,

    /// Read the master password from stdin instead of prompting (for automation).
    #[arg(long, global = true)]
    password_stdin: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Clone)]
struct Settings {
    home: Option<PathBuf>,
    password_stdin: bool,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Create a new local vault.
    Init {
        /// Use the lower-memory mobile Argon2 profile.
        #[arg(long)]
        mobile: bool,
    },
    /// Show vault status.
    Status,
    /// Add a login item.
    Add {
        /// Item name. Prompted if omitted.
        name: Option<String>,
        /// Generate a password instead of prompting for one.
        #[arg(long)]
        generate: bool,
    },
    /// List items.
    List,
    /// Print a field from an item.
    Get {
        /// Item name (case-insensitive).
        name: String,
        /// Field to print: name, password, username, url, notes, or totp.
        #[arg(long, default_value = "password")]
        field: String,
    },
    /// Generate a password.
    Generate {
        /// Length in characters.
        #[arg(long, default_value_t = 20)]
        length: usize,
        /// Generate a passphrase instead.
        #[arg(long)]
        passphrase: bool,
        /// Number of words for a passphrase (minimum 10).
        #[arg(long, default_value_t = 10)]
        words: usize,
    },
    /// Remove an item.
    Remove {
        /// Item name (case-insensitive).
        name: String,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Show the public hybrid identity bundle (or just the public keys with --public).
    Identity {
        /// Print only the public keys accepted by other members for sharing.
        #[arg(long)]
        public: bool,
    },
    /// Print the current TOTP code for an item.
    Totp {
        /// Item name (case-insensitive).
        name: String,
    },
    /// Import logins from Bitwarden JSON/CSV or a Bearwarden export.
    Import {
        /// File to read, or `-` for stdin.
        file: PathBuf,
        /// Force a format: bearwarden, bitwarden, or csv. Detected by default.
        #[arg(long)]
        format: Option<String>,
        /// Skip items whose name and username already exist in the vault.
        #[arg(long)]
        skip_existing: bool,
    },
    /// Create an account on a Vaultwarden server and upload local items.
    Register {
        /// Server base URL, for example https://vault.example.com.
        #[arg(long)]
        server: String,
        /// Account email.
        #[arg(long)]
        email: String,
    },
    /// Join an existing server account on a fresh device (no local vault needed).
    Join {
        /// Server base URL, for example https://vault.example.com.
        #[arg(long)]
        server: String,
        /// Account email.
        #[arg(long)]
        email: String,
    },
    /// Upload new and changed items to the server.
    Push,
    /// Download items from the server into the local vault.
    Pull,
    /// Show the server profile and remote item counts.
    Server,
    /// Change the master password (re-wraps the account key; items untouched).
    ChangePassword,
    /// Rotate the account key (re-wraps every item DEK; payloads unchanged).
    RotateKey,
    /// Share items with other users through org keys.
    Share {
        #[command(subcommand)]
        command: ShareCommand,
    },
    /// Create or claim an encrypted emergency-access recovery grant.
    Emergency {
        #[command(subcommand)]
        command: EmergencyCommand,
    },
    /// Check the vault for weak or reused passwords (local only).
    Health,
    /// Run a command with credentials from one item in its environment.
    ///
    /// Sets BEARWARDEN_ITEM, BEARWARDEN_USERNAME, BEARWARDEN_PASSWORD,
    /// BEARWARDEN_URL, BEARWARDEN_NOTES, and BEARWARDEN_TOTP (current code).
    /// Add `--env NAME=field` to map extra variables. The item is never written
    /// to disk in plaintext and the child's exit code is returned.
    Run {
        /// Item name (case-insensitive).
        #[arg(long)]
        item: String,
        /// Extra variable mapping in NAME=field form (repeatable). Fields:
        /// name, username, password, url, notes, totp.
        #[arg(long = "env", value_name = "NAME=FIELD")]
        env: Vec<String>,
        /// Command and arguments to execute.
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Export logins as plaintext for migration. Requires --yes.
    Export {
        /// File to write, or `-` for stdout.
        file: PathBuf,
        /// Format: bearwarden, bitwarden, csv, or bitwarden-csv.
        #[arg(long, default_value = "bitwarden")]
        format: String,
        /// Confirm that you understand the output is unencrypted.
        #[arg(long)]
        yes: bool,
        /// Replace an existing file.
        #[arg(long)]
        force: bool,
    },
}

/// Create or claim encrypted emergency-access recovery grants.
#[derive(Subcommand, Debug)]
enum EmergencyCommand {
    /// Create an encrypted recovery grant for a contact's public identity.
    Create {
        /// File containing the contact's public identity JSON (`identity --public`).
        #[arg(long)]
        contact: PathBuf,
        /// Waiting period in hours before the contact can claim.
        #[arg(long, default_value_t = 48)]
        delay_hours: u32,
        /// File to write the grant JSON to.
        #[arg(long)]
        out: PathBuf,
    },
    /// Claim a recovery grant using the contact's own vault identity.
    Claim {
        /// Grant file created by the owner.
        grant: PathBuf,
        /// File to write recovered owner material to (mode 0600).
        #[arg(long)]
        out: PathBuf,
        /// Override the current time (Unix seconds) for drills/tests.
        #[arg(long)]
        at: Option<u64>,
    },
}

/// Share items with other users through org keys.
#[derive(Subcommand, Debug)]
enum ShareCommand {
    /// Create a new org key wrapped to member identities.
    Create {
        /// Path to a file containing member identity JSON (one per line).
        members: PathBuf,
    },
    /// List org keys and their member counts.
    ListOrgs,
    /// Add a member to an org key.
    AddMember {
        /// Org key id (from `share list-orgs`).
        #[arg(long)]
        org: String,
        /// Path to a file containing the member identity JSON.
        member: PathBuf,
    },
    /// Remove a member from an org key.
    RemoveMember {
        /// Org key id (from `share list-orgs`).
        #[arg(long)]
        org: String,
        /// Path to a file containing the member identity JSON.
        member: PathBuf,
    },
    /// Share a login item under an org key.
    ShareItem {
        /// Item name (case-insensitive).
        item: String,
        /// Org key id (from `share list-orgs`).
        #[arg(long)]
        org: String,
    },
    /// List shared items.
    ListShares,
    /// Decrypt a shared item.
    DecryptShare {
        /// Shared item id.
        id: String,
    },
    /// Export an encrypted share bundle for another member.
    ExportShare {
        /// Shared item id.
        id: String,
        /// File to write (`-` for stdout).
        file: PathBuf,
    },
    /// Export every shared item under one org key as a bundle.
    ExportOrg {
        /// Org key id.
        org: String,
        /// File to write (`-` for stdout).
        file: PathBuf,
    },
    /// Import an encrypted share bundle from another member.
    ImportShare {
        /// Bundle file, or `-` for stdin.
        file: PathBuf,
    },
    /// Stop sharing an item.
    Unshare {
        /// Shared item id.
        id: String,
    },
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("error: {err:#}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    let settings = Settings {
        home: cli.home,
        password_stdin: cli.password_stdin,
    };
    let result = match cli.command {
        Command::Init { mobile } => cmd_init(&settings, mobile),
        Command::Status => cmd_status(&settings),
        Command::Add { name, generate } => cmd_add(&settings, name, generate),
        Command::List => cmd_list(&settings),
        Command::Get { name, field } => cmd_get(&settings, &name, &field),
        Command::Generate {
            length,
            passphrase,
            words,
        } => {
            if passphrase {
                println!("{}", generate_passphrase(words));
            } else {
                println!("{}", generate_password(length));
            }
            Ok(())
        }
        Command::Remove { name, yes } => cmd_remove(&settings, &name, yes),
        Command::Identity { public } => cmd_identity(&settings, public),
        Command::Totp { name } => cmd_totp(&settings, &name),
        Command::Import {
            file,
            format,
            skip_existing,
        } => cmd_import(&settings, &file, format.as_deref(), skip_existing),
        Command::Register { server, email } => sync::cmd_register(&settings, &server, &email),
        Command::Join { server, email } => sync::cmd_join(&settings, &server, &email),
        Command::Push => sync::cmd_push(&settings),
        Command::Pull => sync::cmd_pull(&settings),
        Command::Server => sync::cmd_status(&settings),
        Command::ChangePassword => cmd_change_password(&settings),
        Command::RotateKey => cmd_rotate_key(&settings),
        Command::Share { command } => cmd_share(&settings, command),
        Command::Emergency { command } => cmd_emergency(&settings, command),
        Command::Health => cmd_health(&settings),
        Command::Run { item, env, command } => return cmd_run(&settings, &item, &env, &command),
        Command::Export {
            file,
            format,
            yes,
            force,
        } => cmd_export(&settings, &file, &format, yes, force),
    };
    result.map(|()| 0)
}

fn home_dir(settings: &Settings) -> PathBuf {
    settings
        .home
        .clone()
        .or_else(|| {
            std::env::var_os("XDG_CONFIG_HOME").map(|p| PathBuf::from(p).join("bearwarden"))
        })
        .or_else(|| {
            std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config").join("bearwarden"))
        })
        .unwrap_or_else(|| PathBuf::from(".bearwarden"))
}

fn store_path(settings: &Settings) -> PathBuf {
    home_dir(settings).join("vault.json")
}

fn cmd_init(settings: &Settings, mobile: bool) -> Result<()> {
    let path = store_path(settings);
    if path.exists() {
        bail!("a vault already exists at {}", path.display());
    }
    let password = read_password(settings, "Choose a master password: ", true)?;
    let kdf = if mobile {
        KdfParams::generate_mobile()?
    } else {
        KdfParams::generate()?
    };
    let (store, _account) = Store::create(&password, kdf).context("creating vault")?;
    save_store(settings, &store)?;
    println!("Vault created at {}", path.display());
    println!("Items are encrypted locally. The master password cannot be recovered.");
    println!("Next: bearwarden add \"GitHub\"");
    Ok(())
}

fn cmd_status(settings: &Settings) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    println!("Vault:    {}", store_path(settings).display());
    println!("Items:    {}", store.items.len());
    println!("Format:   v{}", store.v);
    println!(
        "Identity: {}",
        short_fingerprint(account.identity_public().canonical_bytes()?.as_slice())
    );
    println!("Status:   unlocked");
    Ok(())
}

/// Change the master password. The account key is unchanged; only the KDF
/// parameters and wrapped account key are rotated. Items are untouched.
fn cmd_change_password(settings: &Settings) -> Result<()> {
    let mut store = load_store(settings)?;
    let old_password = read_password(settings, "Current master password: ", false)?;
    let new_password = read_password(settings, "New master password: ", true)?;
    let new_kdf = KdfParams::generate()?;
    let _unlocked = store.change_master_password(&old_password, &new_password, new_kdf)?;
    save_store(settings, &store)?;
    println!("Master password changed.");
    println!("The vault now uses a new Argon2id salt and master-key wrapping.");
    Ok(())
}

/// Rotate the account key. Every item DEK is re-wrapped under a fresh account
/// key; item payloads are unchanged. The same master password continues to work.
fn cmd_rotate_key(settings: &Settings) -> Result<()> {
    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let _unlocked = store.rotate_account_key(&password)?;
    save_store(settings, &store)?;
    println!("Account key rotated.");
    println!("Every item DEK was re-wrapped under a fresh account key; payloads are unchanged.");
    Ok(())
}

/// Share command handler.
fn cmd_share(settings: &Settings, command: ShareCommand) -> Result<()> {
    match command {
        ShareCommand::Create { members } => cmd_share_create(settings, &members),
        ShareCommand::ListOrgs => cmd_share_list_orgs(settings),
        ShareCommand::AddMember { org, member } => cmd_share_add_member(settings, &org, &member),
        ShareCommand::RemoveMember { org, member } => {
            cmd_share_remove_member(settings, &org, &member)
        }
        ShareCommand::ShareItem { item, org } => cmd_share_share_item(settings, &item, &org),
        ShareCommand::ListShares => cmd_share_list_shares(settings),
        ShareCommand::DecryptShare { id } => cmd_share_decrypt(settings, &id),
        ShareCommand::ExportShare { id, file } => cmd_share_export_share(settings, &id, &file),
        ShareCommand::ExportOrg { org, file } => cmd_share_export_org(settings, &org, &file),
        ShareCommand::ImportShare { file } => cmd_share_import(settings, &file),
        ShareCommand::Unshare { id } => cmd_share_unshare(settings, &id),
    }
}

fn read_identity_public(path: &Path) -> Result<IdentityPublic> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    IdentityPublic::from_json(&bytes)
        .with_context(|| format!("parsing {} as identity JSON", path.display()))
}

fn read_identity_text(text: &str, source: &str) -> Result<IdentityPublic> {
    IdentityPublic::from_json(text.as_bytes())
        .with_context(|| format!("parsing {source} as identity JSON"))
}

/// Each non-empty line may be either inline identity JSON or a path to a file
/// containing identity JSON.
fn read_member_list(path: &Path) -> Result<Vec<IdentityPublic>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut members = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('{') {
            members.push(read_identity_text(line, "inline identity")?);
        } else {
            members.push(read_identity_public(Path::new(line))?);
        }
    }
    Ok(members)
}

fn cmd_share_create(settings: &Settings, members_path: &Path) -> Result<()> {
    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let member_publics = read_member_list(members_path)?;

    let org_key_id = store.create_org_key(&account, &member_publics)?;
    save_store(settings, &store)?;
    println!(
        "Org key {org_key_id} created with {} member(s).",
        member_publics.len()
    );
    Ok(())
}

fn cmd_share_list_orgs(settings: &Settings) -> Result<()> {
    let store = load_store(settings)?;
    if store.org_keys.is_empty() {
        println!("No org keys yet.");
        return Ok(());
    }
    for org_key in &store.org_keys {
        println!("{}: {} member(s)", org_key.id, org_key.members.len());
    }
    Ok(())
}

fn cmd_share_add_member(settings: &Settings, org_key_id: &str, member_path: &Path) -> Result<()> {
    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;

    let member = read_identity_public(member_path)?;
    store.add_org_member(&account, org_key_id, &member)?;
    save_store(settings, &store)?;
    println!("Member added to org key {org_key_id}.");
    Ok(())
}

fn cmd_share_remove_member(
    settings: &Settings,
    org_key_id: &str,
    member_path: &Path,
) -> Result<()> {
    let mut store = load_store(settings)?;
    let member = read_identity_public(member_path)?;
    store.remove_org_member(org_key_id, &member)?;
    save_store(settings, &store)?;
    println!("Member removed from org key {org_key_id}.");
    Ok(())
}

fn cmd_share_share_item(settings: &Settings, item_name: &str, org_key_id: &str) -> Result<()> {
    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;

    // Find item by name.
    let (item_id, _) = store.find_login(&account, item_name)?;
    let shared_id = store.share_item(&account, &item_id, org_key_id)?;
    save_store(settings, &store)?;
    println!("Item '{item_name}' shared as {shared_id}.");
    Ok(())
}

fn cmd_share_list_shares(settings: &Settings) -> Result<()> {
    let store = load_store(settings)?;
    let shares = store.list_shared_items();
    if shares.is_empty() {
        println!("No shared items.");
        return Ok(());
    }
    for (id, org_key_id) in shares {
        println!("{id} (org key: {org_key_id})");
    }
    Ok(())
}

fn cmd_share_decrypt(settings: &Settings, shared_id: &str) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let value = store.decrypt_shared_item(&account, shared_id)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn write_share_output(file: &Path, contents: &str) -> Result<()> {
    if file == Path::new("-") {
        println!("{contents}");
    } else {
        fs::write(file, contents).with_context(|| format!("writing {}", file.display()))?;
        println!("Wrote {}", file.display());
    }
    Ok(())
}

fn cmd_share_export_share(settings: &Settings, shared_id: &str, file: &Path) -> Result<()> {
    let store = load_store(settings)?;
    let bundle = store.export_share_bundle(shared_id)?;
    write_share_output(file, &bundle)
}

fn cmd_share_export_org(settings: &Settings, org_key_id: &str, file: &Path) -> Result<()> {
    let store = load_store(settings)?;
    let bundle = store.export_org_bundle(org_key_id)?;
    write_share_output(file, &bundle)
}

fn cmd_share_import(settings: &Settings, file: &Path) -> Result<()> {
    let mut store = load_store(settings)?;
    let text = if file == Path::new("-") {
        let mut buffer = String::new();
        io::Read::read_to_string(&mut io::stdin(), &mut buffer)?;
        buffer
    } else {
        fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?
    };
    let count = store.import_share_bundle(&text)?;
    save_store(settings, &store)?;
    println!("Imported {count} shared item reference(s).");
    Ok(())
}

fn cmd_share_unshare(settings: &Settings, shared_id: &str) -> Result<()> {
    let mut store = load_store(settings)?;
    store.unshare_item(shared_id)?;
    save_store(settings, &store)?;
    println!("Item {shared_id} unshared.");
    Ok(())
}

fn cmd_add(settings: &Settings, name: Option<String>, generate: bool) -> Result<()> {
    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;

    let name = match name {
        Some(name) if !name.trim().is_empty() => name.trim().to_owned(),
        _ => prompt_line("Name: ")?,
    };
    if name.is_empty() {
        bail!("item name is required");
    }
    let username = prompt_line("Username or email: ")?;
    let password = if generate {
        generate_password(20)
    } else {
        let entered = read_hidden(settings, "Password (leave empty to generate): ")?;
        if entered.is_empty() {
            generate_password(20)
        } else {
            entered
        }
    };
    let url = prompt_line("URL (optional): ")?;
    let notes = prompt_line("Notes (optional): ")?;
    let totp = prompt_line("TOTP secret or otpauth URI (optional): ")?;

    let login = Login {
        name,
        username,
        password,
        url,
        notes,
        totp,
    };
    let name = login.name.clone();
    store
        .add_login(&account, login)
        .context("encrypting item")?;
    save_store(settings, &store)?;
    println!("Added {name}");
    Ok(())
}

fn cmd_list(settings: &Settings) -> Result<()> {
    let store = load_store(settings)?;
    if store.items.is_empty() {
        println!("No items yet. Run: bearwarden add \"GitHub\"");
        return Ok(());
    }
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let (rows, failed) = store.list_logins(&account);
    let mut rows: Vec<Login> = rows.into_iter().map(|(_, login)| login).collect();
    for (id, _) in failed {
        rows.push(Login {
            name: format!("<unreadable: {id}>"),
            ..Login::default()
        });
    }
    rows.sort_by_key(|login| login.name.to_lowercase());
    let width = rows
        .iter()
        .map(|login| login.name.chars().count())
        .max()
        .unwrap_or(4);
    for login in rows {
        println!("{:<width$}  {}", login.name, login.username, width = width);
    }
    Ok(())
}

fn cmd_emergency(settings: &Settings, command: EmergencyCommand) -> Result<()> {
    match command {
        EmergencyCommand::Create {
            contact,
            delay_hours,
            out,
        } => {
            let store = load_store(settings)?;
            let password = read_password(settings, "Master password: ", false)?;
            let account = store.unlock(&password)?;
            let contact = read_identity_public(&contact)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or_default();
            let grant = bearwarden_core::EmergencyGrant::create(
                &account,
                &store.account,
                &contact,
                delay_hours,
                now,
            )?;
            let bytes = grant.to_json()?;
            write_private_output(&out, &bytes)?;
            println!("Emergency grant {} written to {}", grant.id, out.display());
            println!(
                "The contact can claim it after {} hour(s) (at Unix time {}).",
                grant.delay_hours(),
                grant.available_at()
            );
            Ok(())
        }
        EmergencyCommand::Claim { grant, out, at } => {
            let bytes = fs::read(&grant).with_context(|| format!("reading {}", grant.display()))?;
            let grant = bearwarden_core::EmergencyGrant::from_json(&bytes)?;
            let store = load_store(settings)?;
            let password = read_password(settings, "Contact master password: ", false)?;
            let contact = store.unlock(&password)?;
            let now = at.unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or_default()
            });
            let payload = grant.claim(&contact, now)?;
            let json = serde_json::to_vec_pretty(&payload)?;
            write_private_output(&out, &json)?;
            println!(
                "Recovered owner material for grant {} (written with mode 0600 to {}).",
                grant.id,
                out.display()
            );
            Ok(())
        }
    }
}

fn write_private_output(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = open_private(path).with_context(|| format!("writing {}", path.display()))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .with_context(|| format!("writing {}", path.display()))?;
    restrict_file(path)?;
    Ok(())
}

fn cmd_health(settings: &Settings) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let (rows, failed) = store.list_logins(&account);
    let total = rows.len();
    let mut weak = 0usize;
    for (_, login) in &rows {
        let reasons = weak_reasons(&login.password);
        if !reasons.is_empty() {
            weak += 1;
            println!("weak   {} — {}", login.name, reasons.join("; "));
        }
    }
    let mut by_password: std::collections::BTreeMap<&str, Vec<&str>> =
        std::collections::BTreeMap::new();
    for (_, login) in &rows {
        if !login.password.is_empty() {
            by_password
                .entry(login.password.as_str())
                .or_default()
                .push(login.name.as_str());
        }
    }
    let mut reused_groups = 0usize;
    for names in by_password.values().filter(|names| names.len() > 1) {
        reused_groups += 1;
        println!("reused {} — {}", names.len(), names.join(", "));
    }
    if !failed.is_empty() {
        println!("unreadable: {}", failed.len());
    }
    println!("Checked {total} login(s): {weak} weak, {reused_groups} reused group(s).");
    Ok(())
}

/// Local, heuristic password-strength checks shared with the web client rules.
fn weak_reasons(password: &str) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if password.is_empty() {
        reasons.push("no password saved");
        return reasons;
    }
    if password.len() < 12 {
        reasons.push(if password.len() < 8 {
            "very short (under 8 characters)"
        } else {
            "short (under 12 characters)"
        });
    }
    let lower = password.to_ascii_lowercase();
    const COMMON: &[&str] = &[
        "password",
        "passw0rd",
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "qwerty",
        "qwertyuiop",
        "letmein",
        "admin",
        "welcome",
        "iloveyou",
        "monkey",
        "dragon",
        "abc123",
        "football",
        "master",
        "sunshine",
        "princess",
        "shadow",
        "superman",
        "trustno1",
        "baseball",
        "whatever",
        "freedom",
        "hello",
        "login",
    ];
    if COMMON.iter().any(|prefix| lower.starts_with(prefix)) {
        reasons.push("starts with a common or guessable password");
    }
    const SEQUENCES: &[&str] = &[
        "0123456789",
        "1234567890",
        "abcdefghijklmnopqrstuvwxyz",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
        "1q2w3e4r",
        "q1w2e3r4",
    ];
    if SEQUENCES.iter().any(|prefix| lower.starts_with(prefix)) {
        reasons.push("predictable keyboard or alphabet sequence");
    }
    let unique: std::collections::BTreeSet<char> = password.chars().collect();
    if password.len() >= 4 && unique.len() <= std::cmp::max(2, password.len() / 4) {
        reasons.push("very few unique characters");
    }
    if password.len() > 1 && unique.len() == 1 {
        reasons.push("single repeated character");
    }
    reasons
}

fn cmd_run(
    settings: &Settings,
    item_name: &str,
    mappings: &[String],
    command: &[String],
) -> Result<i32> {
    if command.is_empty() {
        bail!("no command given; use: bearwarden run --item NAME -- <command>");
    }
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let (_, login) = store.find_login(&account, item_name)?;

    let mut env: Vec<(String, String)> = vec![
        ("BEARWARDEN_ITEM".into(), login.name.clone()),
        ("BEARWARDEN_USERNAME".into(), login.username.clone()),
        ("BEARWARDEN_PASSWORD".into(), login.password.clone()),
        ("BEARWARDEN_URL".into(), login.url.clone()),
        ("BEARWARDEN_NOTES".into(), login.notes.clone()),
    ];
    if !login.totp.trim().is_empty() {
        let config = TotpConfig::parse(&login.totp).context("invalid TOTP secret")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or_default();
        env.push(("BEARWARDEN_TOTP".into(), config.code(now)));
    }
    for mapping in mappings {
        let (name, field) = mapping
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("expected NAME=field, got {mapping:?}"))?;
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            || name.starts_with(|c: char| c.is_ascii_digit())
        {
            bail!("invalid environment variable name {name:?}; use UPPER_SNAKE_CASE");
        }
        let value = login.field(field).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown field {field:?}; use name, username, password, url, notes, or totp"
            )
        })?;
        env.push((name.to_owned(), value.to_owned()));
    }

    let status = ProcessCommand::new(&command[0])
        .args(&command[1..])
        .envs(
            env.iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        )
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("spawning {}", command[0]))?;
    // Drop secrets before returning.
    drop(env);
    drop(login);
    drop(account);
    drop(password);
    if let Some(code) = status.code() {
        Ok(code)
    } else {
        bail!("{} terminated by signal", command[0]);
    }
}

fn cmd_get(settings: &Settings, name: &str, field: &str) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let (_, login) = store.find_login(&account, name)?;
    let value = login.field(field).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown field {field:?}; use name, password, username, url, notes, or totp"
        )
    })?;
    println!("{value}");
    Ok(())
}

fn cmd_remove(settings: &Settings, name: &str, yes: bool) -> Result<()> {
    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let (id, login) = store.find_login(&account, name)?;
    if !yes {
        let answer = prompt_line(&format!("Remove {}? [y/N] ", login.name))?;
        if !matches!(answer.to_lowercase().as_str(), "y" | "yes") {
            println!("Cancelled");
            return Ok(());
        }
    }
    store.remove_login(&id)?;
    save_store(settings, &store)?;
    println!("Removed {}", login.name);
    Ok(())
}

fn cmd_identity(settings: &Settings, public_only: bool) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let _account = store.unlock(&password)?;
    if public_only {
        println!("{}", store.identity_public_json()?);
    } else {
        println!("{}", store.identity_json()?);
    }
    Ok(())
}

fn cmd_totp(settings: &Settings, name: &str) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let (_, login) = store.find_login(&account, name)?;
    if login.totp.trim().is_empty() {
        bail!("{} has no TOTP secret", login.name);
    }
    let config = TotpConfig::parse(&login.totp).context("invalid TOTP secret")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default();
    println!(
        "{}  ({}s remaining)",
        config.code(now),
        config.remaining(now)
    );
    Ok(())
}

fn cmd_import(
    settings: &Settings,
    file: &Path,
    format: Option<&str>,
    skip_existing: bool,
) -> Result<()> {
    let bytes = read_input(file)?;
    let format = match format {
        Some(name) => ImportFormat::parse(name).ok_or_else(|| {
            anyhow::anyhow!("unknown format {name:?}; use bearwarden, bitwarden, or csv")
        })?,
        None => ImportFormat::detect(&bytes),
    };
    let report = parse(format, &bytes)
        .with_context(|| format!("parsing {} as {}", display_input(file), format.name()))?;

    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;

    let existing: Vec<(String, String)> = if skip_existing {
        store
            .list_logins(&account)
            .0
            .into_iter()
            .map(|(_, login)| (login.name.to_lowercase(), login.username.to_lowercase()))
            .collect()
    } else {
        Vec::new()
    };

    let mut added = 0usize;
    let mut skipped = report.skipped;
    for login in report.items {
        if skip_existing
            && existing.iter().any(|(name, username)| {
                *name == login.name.to_lowercase() && *username == login.username.to_lowercase()
            })
        {
            skipped += 1;
            continue;
        }
        store.add_login(&account, login)?;
        added += 1;
    }
    save_store(settings, &store)?;
    println!("Imported {added} login(s) from {}", display_input(file));
    if skipped > 0 {
        println!("Skipped {skipped} item(s) that were empty, non-login, or already present");
    }
    Ok(())
}

fn cmd_export(
    settings: &Settings,
    file: &Path,
    format: &str,
    yes: bool,
    force: bool,
) -> Result<()> {
    if !yes {
        bail!("export writes unencrypted secrets; re-run with --yes to confirm");
    }
    let format = ExportFormat::parse(format).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown format {format:?}; use bearwarden, bitwarden, csv, or bitwarden-csv"
        )
    })?;
    if file.as_os_str() != "-" && file.exists() && !force {
        bail!("{} exists; pass --force to replace it", file.display());
    }

    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = store.unlock(&password)?;
    let bytes = export(&store, &account, format)?;

    if file.as_os_str() == "-" {
        io::stdout().write_all(&bytes)?;
        io::stdout().flush()?;
        eprintln!("warning: unencrypted secrets were written to stdout");
    } else {
        write_private_file(file, &bytes)?;
        println!(
            "Exported {} item(s) as {} to {}",
            store.items.len(),
            format.name(),
            file.display()
        );
        println!("warning: this file is not encrypted; delete it after migrating");
    }
    Ok(())
}

fn read_input(file: &Path) -> Result<Vec<u8>> {
    if file.as_os_str() == "-" {
        let mut bytes = Vec::new();
        io::Read::read_to_end(&mut io::stdin(), &mut bytes)?;
        Ok(bytes)
    } else {
        fs::read(file).with_context(|| format!("reading {}", file.display()))
    }
}

fn display_input(file: &Path) -> String {
    if file.as_os_str() == "-" {
        "stdin".to_owned()
    } else {
        file.display().to_string()
    }
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("invalid output path"))?
        .to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let result = (|| -> Result<()> {
        let mut file = open_private(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        restrict_file(path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.with_context(|| format!("writing {}", path.display()))
}

fn load_store(settings: &Settings) -> Result<Store> {
    let path = store_path(settings);
    let bytes = fs::read(&path)
        .with_context(|| format!("no vault at {}; run `bearwarden init`", path.display()))?;
    Store::from_json(&bytes).context("parsing vault file")
}

fn save_store(settings: &Settings, store: &Store) -> Result<()> {
    let dir = home_dir(settings);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    restrict_dir(&dir)?;
    let path = dir.join("vault.json");
    let tmp = dir.join(".vault.json.tmp");
    let bytes = store.to_json()?;

    let mut file = open_private(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    if let Err(err) = file.write_all(&bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("writing {}", tmp.display()));
    }
    drop(file);

    // Rename is atomic on the same filesystem, so a crash leaves either the
    // previous vault or the new one, never a truncated file.
    if let Err(err) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("replacing {}", path.display()));
    }
    restrict_file(&path)?;
    Ok(())
}

fn open_private(path: &Path) -> Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn restrict_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn restrict_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn read_password(settings: &Settings, prompt: &str, confirm: bool) -> Result<Zeroizing<String>> {
    if settings.password_stdin {
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .context("reading password from stdin")?;
        if line.ends_with('\n') {
            line.pop();
        }
        if line.ends_with('\r') {
            line.pop();
        }
        return Ok(Zeroizing::new(line));
    }
    let password = rpassword::prompt_password(prompt).context("reading password")?;
    if confirm {
        let again = rpassword::prompt_password("Confirm master password: ")
            .context("reading password confirmation")?;
        if password != again {
            bail!("passwords do not match");
        }
    }
    Ok(Zeroizing::new(password))
}

fn read_hidden(settings: &Settings, prompt: &str) -> Result<String> {
    if settings.password_stdin {
        let mut line = String::new();
        io::stdin()
            .read_line(&mut line)
            .context("reading secret input from stdin")?;
        if line.ends_with('\n') {
            line.pop();
        }
        if line.ends_with('\r') {
            line.pop();
        }
        return Ok(line);
    }
    rpassword::prompt_password(prompt).context("reading secret input")
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if line.ends_with('\n') {
        line.pop();
    }
    if line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

fn short_fingerprint(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    digest[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
