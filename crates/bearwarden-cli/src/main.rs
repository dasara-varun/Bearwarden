// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

use anyhow::{Context, Result, bail};
use bearwarden_core::{
    AccountEnvelope, ItemContext, ItemEnvelope, KdfParams, create_account_with_params,
    unlock_account,
};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

const STORE_VERSION: u8 = 1;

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
        /// Field to print: password, username, url, notes, totp.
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
    /// Show the public hybrid identity bundle.
    Identity,
}

#[derive(Serialize, Deserialize)]
struct Store {
    v: u8,
    owner_id: String,
    account: AccountEnvelope,
    items: Vec<StoredItem>,
}

#[derive(Serialize, Deserialize)]
struct StoredItem {
    id: String,
    kind: String,
    envelope: ItemEnvelope,
}

#[derive(Serialize, Deserialize)]
struct Login {
    name: String,
    username: String,
    password: String,
    url: String,
    notes: String,
    totp: String,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let settings = Settings {
        home: cli.home,
        password_stdin: cli.password_stdin,
    };
    match cli.command {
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
        Command::Identity => cmd_identity(&settings),
    }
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
    if password.chars().count() < 12 {
        bail!("master password must be at least 12 characters");
    }
    let kdf = if mobile {
        KdfParams::generate_mobile()?
    } else {
        KdfParams::generate()?
    };
    let account = create_account_with_params(&password, kdf)?;
    let store = Store {
        v: STORE_VERSION,
        owner_id: Uuid::new_v4().to_string(),
        account: account.envelope,
        items: Vec::new(),
    };
    save_store(settings, &store)?;
    println!("Vault created at {}", path.display());
    println!("Items are encrypted locally. The master password cannot be recovered.");
    println!("Next: bearwarden add \"GitHub\"");
    Ok(())
}

fn cmd_status(settings: &Settings) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = unlock_account(&store.account, &password)?;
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

fn cmd_add(settings: &Settings, name: Option<String>, generate: bool) -> Result<()> {
    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = unlock_account(&store.account, &password)?;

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
        name: name.clone(),
        username,
        password,
        url,
        notes,
        totp,
    };
    let id = Uuid::new_v4().to_string();
    let kind = "login".to_owned();
    let ctx = ItemContext {
        owner_id: &store.owner_id,
        item_id: &id,
        item_type: &kind,
    };
    let envelope = account
        .encrypt_json(&ctx, &login)
        .context("encrypting item")?;
    store.items.push(StoredItem { id, kind, envelope });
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
    let account = unlock_account(&store.account, &password)?;
    let mut rows = Vec::new();
    for item in &store.items {
        let ctx = ItemContext {
            owner_id: &store.owner_id,
            item_id: &item.id,
            item_type: &item.kind,
        };
        match account.decrypt_json::<Login>(&ctx, &item.envelope) {
            Ok(login) => rows.push(login),
            Err(_) => rows.push(Login {
                name: format!("<unreadable: {}>", item.id),
                username: String::new(),
                password: String::new(),
                url: String::new(),
                notes: String::new(),
                totp: String::new(),
            }),
        }
    }
    rows.sort_by_key(|a| a.name.to_lowercase());
    let width = rows
        .iter()
        .map(|r| r.name.chars().count())
        .max()
        .unwrap_or(4);
    for login in rows {
        println!("{:<width$}  {}", login.name, login.username, width = width);
    }
    Ok(())
}

fn cmd_get(settings: &Settings, name: &str, field: &str) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = unlock_account(&store.account, &password)?;
    let login = find_login(&store, &account, name)?;
    let value = match field {
        "password" => login.password,
        "username" => login.username,
        "url" => login.url,
        "notes" => login.notes,
        "totp" => login.totp,
        other => bail!("unknown field {other:?}; use password, username, url, notes, or totp"),
    };
    println!("{value}");
    Ok(())
}

fn cmd_remove(settings: &Settings, name: &str, yes: bool) -> Result<()> {
    let mut store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = unlock_account(&store.account, &password)?;
    let login = find_login(&store, &account, name)?;
    if !yes {
        let answer = prompt_line(&format!("Remove {}? [y/N] ", login.name))?;
        if !matches!(answer.to_lowercase().as_str(), "y" | "yes") {
            println!("Cancelled");
            return Ok(());
        }
    }
    let before = store.items.len();
    store.items.retain(|item| {
        let ctx = ItemContext {
            owner_id: &store.owner_id,
            item_id: &item.id,
            item_type: &item.kind,
        };
        match account.decrypt_json::<Login>(&ctx, &item.envelope) {
            Ok(candidate) => !candidate.name.eq_ignore_ascii_case(&login.name),
            Err(_) => true,
        }
    });
    if store.items.len() == before {
        bail!("item was not removed");
    }
    save_store(settings, &store)?;
    println!("Removed {}", login.name);
    Ok(())
}

fn cmd_identity(settings: &Settings) -> Result<()> {
    let store = load_store(settings)?;
    let password = read_password(settings, "Master password: ", false)?;
    let account = unlock_account(&store.account, &password)?;
    println!(
        "{}",
        serde_json::to_string_pretty(account.identity_bundle())?
    );
    Ok(())
}

fn find_login(
    store: &Store,
    account: &bearwarden_core::UnlockedAccount,
    name: &str,
) -> Result<Login> {
    let mut matches = Vec::new();
    for item in &store.items {
        let ctx = ItemContext {
            owner_id: &store.owner_id,
            item_id: &item.id,
            item_type: &item.kind,
        };
        if let Ok(login) = account.decrypt_json::<Login>(&ctx, &item.envelope)
            && login.name.eq_ignore_ascii_case(name)
        {
            matches.push(login);
        }
    }
    match matches.len() {
        0 => bail!("no item named {name:?}"),
        1 => Ok(matches.remove(0)),
        _ => bail!("multiple items named {name:?}; rename one first"),
    }
}

fn load_store(settings: &Settings) -> Result<Store> {
    let path = store_path(settings);
    let bytes = fs::read(&path)
        .with_context(|| format!("no vault at {}; run `bearwarden init`", path.display()))?;
    let store: Store = serde_json::from_slice(&bytes).context("parsing vault file")?;
    if store.v != STORE_VERSION {
        bail!("unsupported vault file version {}", store.v);
    }
    store.account.validate()?;
    Ok(store)
}

fn save_store(settings: &Settings, store: &Store) -> Result<()> {
    let dir = home_dir(settings);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    restrict_dir(&dir)?;
    let path = dir.join("vault.json");
    let tmp = dir.join(".vault.json.tmp");
    let bytes = serde_json::to_vec_pretty(store)?;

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

fn generate_password(length: usize) -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.?/";
    const ALL: &[u8] =
        b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*()-_=+[]{};:,.?/";

    let length = length.clamp(12, 128);
    let mut out = String::with_capacity(length);
    // Guarantee one character from each class, then fill from the full set.
    for set in [UPPER, LOWER, DIGITS, SYMBOLS] {
        out.push(char::from(random_choice(set)));
    }
    while out.len() < length {
        out.push(char::from(random_choice(ALL)));
    }
    let mut chars: Vec<char> = out.chars().collect();
    shuffle(&mut chars);
    chars.into_iter().collect()
}

fn generate_passphrase(words: usize) -> String {
    // A fixed 256-word list gives exactly 8 bits per word. The default
    // 10 words is ~80 bits; use more words for higher-value accounts.
    const WORDLIST: &[&str] = &[
        "acorn", "amber", "anchor", "apple", "arrow", "aspen", "atlas", "aurora", "badger",
        "bamboo", "beacon", "beetle", "birch", "bison", "blossom", "breeze", "brook", "cactus",
        "canyon", "cedar", "cinder", "citrus", "clover", "comet", "coral", "cosmos", "cotton",
        "crimson", "crystal", "cypress", "dahlia", "dawn", "delta", "desert", "dolphin", "dune",
        "eagle", "echo", "ember", "emerald", "falcon", "fern", "fjord", "flame", "flint", "forest",
        "fossil", "frost", "galaxy", "garden", "gecko", "glacier", "glade", "granite", "grove",
        "harbor", "hawk", "hazel", "heron", "hickory", "hill", "hollow", "horizon", "iceberg",
        "indigo", "island", "ivory", "jade", "jasper", "jungle", "juniper", "kestrel", "keystone",
        "lagoon", "lantern", "lark", "lava", "leaf", "lichen", "lilac", "lily", "lunar", "lynx",
        "magnet", "mango", "maple", "marble", "meadow", "mesa", "meteor", "mint", "mist", "moon",
        "moss", "mountain", "myrtle", "nectar", "night", "north", "oak", "oasis", "ocean", "olive",
        "onyx", "opal", "orchid", "otter", "owl", "panda", "pebble", "pelican", "pepper", "petal",
        "pine", "plum", "polar", "pond", "poppy", "prairie", "prism", "quartz", "quill", "rain",
        "raven", "reef", "ridge", "river", "robin", "rock", "rose", "ruby", "sage", "sand",
        "sapphire", "sequoia", "shadow", "shell", "silver", "sky", "slate", "snow", "solar",
        "sparrow", "spruce", "star", "stone", "storm", "stream", "summit", "sun", "swan", "tide",
        "tiger", "timber", "topaz", "trail", "tulip", "tundra", "turtle", "twilight", "valley",
        "vapor", "velvet", "vine", "violet", "vista", "void", "willow", "wind", "wolf", "wren",
        "yarrow", "zenith", "almond", "alpine", "antler", "apricot", "arbor", "arch", "arctic",
        "aster", "autumn", "basalt", "bay", "beach", "bell", "berry", "bloom", "blue", "bolt",
        "boulder", "bramble", "brick", "bridge", "bright", "bronze", "bubble", "bud", "butter",
        "cabin", "cairn", "calm", "candle", "canoe", "cape", "castle", "cave", "chalk", "cherry",
        "chestnut", "clay", "cliff", "cloud", "coast", "cobalt", "copper", "cove", "crane",
        "creek", "crest", "crow", "crown", "daisy", "dale", "deer", "dew", "dove", "dragon",
        "drum", "dusk", "earth", "east", "elm", "estuary", "fable", "feather", "field", "finch",
        "fire", "fish", "flax", "flower", "fog", "fox", "fruit", "gale", "gem", "glow", "goose",
        "gorge", "grape", "grass", "green", "gull", "hail", "hare",
    ];
    let count = words.clamp(10, 24);
    (0..count)
        .map(|_| WORDLIST[random_choice_index(WORDLIST.len())])
        .collect::<Vec<_>>()
        .join("-")
}

fn random_choice(set: &[u8]) -> u8 {
    set[random_choice_index(set.len())]
}

fn random_choice_index(len: usize) -> usize {
    // Rejection sampling avoids modulo bias.
    let limit = 256 - (256 % len);
    loop {
        let mut byte = [0u8; 1];
        if getrandom::fill(&mut byte).is_err() {
            panic!("secure random generator failed");
        }
        if (byte[0] as usize) < limit {
            return (byte[0] as usize) % len;
        }
    }
}

fn shuffle<T>(items: &mut [T]) {
    for i in (1..items.len()).rev() {
        let j = random_choice_index(i + 1);
        items.swap(i, j);
    }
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
