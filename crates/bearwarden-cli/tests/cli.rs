// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) Bearwarden Contributors

//! End-to-end tests for the local CLI.
//!
//! These exercise the real binary through stdin/stdout so they cover argument
//! parsing, password prompting, the on-disk store format, and file permissions.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_bearwarden");
const MASTER: &str = "correct horse battery staple 42";

fn run(home: &Path, args: &[&str], input: &str) -> Output {
    let mut child = Command::new(BIN)
        .arg("--home")
        .arg(home)
        .arg("--password-stdin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bearwarden");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        // A child that exits early closes the pipe; let wait() surface its stderr
        // instead of failing here with a bare EPIPE.
        let _ = stdin.write_all(input.as_bytes());
    }
    child.wait_with_output().expect("wait for bearwarden")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn init(home: &Path) {
    let output = run(home, &["init"], &format!("{MASTER}\n"));
    assert!(output.status.success(), "init failed: {}", stderr(&output));
}

fn add(home: &Path, name: &str, username: &str, url: &str) -> Output {
    let input = format!("{MASTER}\n{username}\n{url}\nnotes for {name}\n\n");
    run(home, &["add", "--generate", name], &input)
}

/// Create an item and return the generated password so tests can retrieve it.
fn add_generated(home: &Path, name: &str, username: &str, url: &str) -> String {
    let output = add(home, name, username, url);
    assert!(output.status.success(), "add failed: {}", stderr(&output));
    let password = run(
        home,
        &["get", name, "--field", "password"],
        &format!("{MASTER}\n"),
    );
    assert!(
        password.status.success(),
        "get failed: {}",
        stderr(&password)
    );
    stdout(&password).trim().to_owned()
}

#[test]
fn init_creates_a_private_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);

    assert!(home.join("vault.json").is_file());

    let status = run(&home, &["status"], &format!("{MASTER}\n"));
    assert!(
        status.status.success(),
        "status failed: {}",
        stderr(&status)
    );
    let out = stdout(&status);
    assert!(out.contains("Status:   unlocked"), "{out}");
    assert!(out.contains("Items:    0"), "{out}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file = std::fs::metadata(home.join("vault.json")).expect("metadata");
        assert_eq!(file.permissions().mode() & 0o777, 0o600);
        let dir_meta = std::fs::metadata(&home).expect("dir metadata");
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);
    }
}

#[test]
fn add_list_and_get_round_trip() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);

    let password = add_generated(&home, "GitHub", "alice@example.com", "github.com");
    assert_eq!(password.chars().count(), 20);
    assert!(password.chars().any(|c| c.is_ascii_uppercase()));
    assert!(password.chars().any(|c| c.is_ascii_lowercase()));
    assert!(password.chars().any(|c| c.is_ascii_digit()));

    let list = run(&home, &["list"], &format!("{MASTER}\n"));
    assert!(list.status.success(), "list failed: {}", stderr(&list));
    assert!(stdout(&list).contains("GitHub"));
    assert!(stdout(&list).contains("alice@example.com"));

    let username = run(
        &home,
        &["get", "github", "--field", "username"],
        &format!("{MASTER}\n"),
    );
    assert!(
        username.status.success(),
        "get failed: {}",
        stderr(&username)
    );
    assert_eq!(stdout(&username).trim(), "alice@example.com");

    let url = run(
        &home,
        &["get", "GitHub", "--field", "url"],
        &format!("{MASTER}\n"),
    );
    assert_eq!(stdout(&url).trim(), "github.com");

    let bad_field = run(
        &home,
        &["get", "GitHub", "--field", "nope"],
        &format!("{MASTER}\n"),
    );
    assert!(!bad_field.status.success());
    assert!(stderr(&bad_field).contains("unknown field"));
}

#[test]
fn vault_file_contains_no_plaintext_secrets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);
    add_generated(&home, "Bank", "alice@example.com", "bank.example");

    let raw = std::fs::read_to_string(home.join("vault.json")).expect("vault file");
    assert!(!raw.contains("alice@example.com"));
    assert!(!raw.contains("Bank"));
    assert!(!raw.contains(MASTER));
    assert!(raw.contains("wrapped_account_key"));
}

#[test]
fn wrong_master_password_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);
    add_generated(&home, "GitHub", "alice@example.com", "github.com");

    let status = run(&home, &["status"], "this is the wrong password\n");
    assert!(!status.status.success());
    assert!(stderr(&status).starts_with("error:"));
    assert!(!stdout(&status).contains("unlocked"));

    let get = run(&home, &["get", "GitHub"], "this is the wrong password\n");
    assert!(!get.status.success());
    assert!(stderr(&get).starts_with("error:"));
}

#[test]
fn remove_deletes_the_item() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);
    add_generated(&home, "GitHub", "alice@example.com", "github.com");
    add_generated(&home, "Bank", "alice", "bank.example");

    let removed = run(
        &home,
        &["remove", "--yes", "GitHub"],
        &format!("{MASTER}\n"),
    );
    assert!(
        removed.status.success(),
        "remove failed: {}",
        stderr(&removed)
    );

    let list = run(&home, &["list"], &format!("{MASTER}\n"));
    let out = stdout(&list);
    assert!(!out.contains("GitHub"));
    assert!(out.contains("Bank"));

    let missing = run(&home, &["get", "GitHub"], &format!("{MASTER}\n"));
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("no item named"));
}

#[test]
fn duplicate_names_are_refused_on_lookup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);
    add_generated(&home, "GitHub", "one@example.com", "github.com");
    let second = add(&home, "GitHub", "two@example.com", "github.com");
    assert!(second.status.success(), "add failed: {}", stderr(&second));

    let get = run(&home, &["get", "GitHub"], &format!("{MASTER}\n"));
    assert!(!get.status.success());
    assert!(stderr(&get).contains("multiple items"));
}

#[test]
fn generate_works_without_a_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("empty");

    let password = run(&home, &["generate", "--length", "32"], "");
    assert!(
        password.status.success(),
        "generate failed: {}",
        stderr(&password)
    );
    assert_eq!(stdout(&password).trim().chars().count(), 32);

    let phrase = run(&home, &["generate", "--passphrase"], "");
    assert!(phrase.status.success());
    assert_eq!(stdout(&phrase).trim().split('-').count(), 10);
}

#[test]
fn init_refuses_a_short_master_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");

    let output = run(&home, &["init"], "short\n");
    assert!(!output.status.success());
    assert!(stderr(&output).contains("at least 12 characters"));
    assert!(!home.join("vault.json").exists());
}

#[test]
fn saving_is_atomic_and_leaves_no_temp_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);
    add_generated(&home, "GitHub", "alice@example.com", "github.com");

    assert!(!home.join(".vault.json.tmp").exists());
    let status = run(&home, &["status"], &format!("{MASTER}\n"));
    assert!(
        status.status.success(),
        "status failed: {}",
        stderr(&status)
    );
}

#[test]
fn init_refuses_to_overwrite_an_existing_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);

    let again = run(&home, &["init"], &format!("{MASTER}\n"));
    assert!(!again.status.success());
    assert!(stderr(&again).contains("already exists"));
}

#[test]
fn imports_bitwarden_json() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);

    let file = dir.path().join("bitwarden.json");
    std::fs::write(
        &file,
        r#"{
            "encrypted": false,
            "items": [
                {"type": 1, "name": "Bank", "notes": "imported",
                 "login": {"username": "alice", "password": "s3cret-value",
                           "uris": [{"uri": "https://bank.example"}]}},
                {"type": 2, "name": "A note"}
            ]
        }"#,
    )
    .unwrap();

    let import = run(
        &home,
        &["import", file.to_str().unwrap()],
        &format!("{MASTER}\n"),
    );
    assert!(
        import.status.success(),
        "import failed: {}",
        stderr(&import)
    );
    assert!(
        stdout(&import).contains("Imported 1 login(s)"),
        "{}",
        stdout(&import)
    );
    assert!(stdout(&import).contains("Skipped 1"), "{}", stdout(&import));

    let password = run(
        &home,
        &["get", "Bank", "--field", "password"],
        &format!("{MASTER}\n"),
    );
    assert!(
        password.status.success(),
        "get failed: {}",
        stderr(&password)
    );
    assert_eq!(stdout(&password).trim(), "s3cret-value");

    let username = run(
        &home,
        &["get", "bank", "--field", "username"],
        &format!("{MASTER}\n"),
    );
    assert_eq!(stdout(&username).trim(), "alice");
}

#[test]
fn import_skip_existing_is_idempotent() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);

    let file = dir.path().join("logins.csv");
    std::fs::write(
        &file,
        "name,url,username,password\nBank,https://bank.example,alice,s3cret-value\n",
    )
    .unwrap();

    let first = run(
        &home,
        &["import", file.to_str().unwrap(), "--skip-existing"],
        &format!("{MASTER}\n"),
    );
    assert!(first.status.success(), "import failed: {}", stderr(&first));

    let second = run(
        &home,
        &["import", file.to_str().unwrap(), "--skip-existing"],
        &format!("{MASTER}\n"),
    );
    assert!(second.status.success());
    assert!(
        stdout(&second).contains("Imported 0 login(s)"),
        "{}",
        stdout(&second)
    );
    assert!(stdout(&second).contains("Skipped 1"), "{}", stdout(&second));

    let list = run(&home, &["list"], &format!("{MASTER}\n"));
    assert_eq!(
        stdout(&list).matches("Bank").count(),
        1,
        "{}",
        stdout(&list)
    );
}

#[test]
fn export_requires_confirmation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);
    add_generated(&home, "Bank", "alice", "bank.example");

    let file = dir.path().join("export.json");
    let refused = run(
        &home,
        &["export", file.to_str().unwrap()],
        &format!("{MASTER}\n"),
    );
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("--yes"));
    assert!(!file.exists());

    let exported = run(
        &home,
        &["export", file.to_str().unwrap(), "--yes"],
        &format!("{MASTER}\n"),
    );
    assert!(
        exported.status.success(),
        "export failed: {}",
        stderr(&exported)
    );
    assert!(file.exists());
    let contents = std::fs::read_to_string(&file).unwrap();
    assert!(contents.contains("Bank"));
    assert!(contents.contains("\"encrypted\": false"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "export file must be private");
    }

    let overwrite = run(
        &home,
        &["export", file.to_str().unwrap(), "--yes"],
        &format!("{MASTER}\n"),
    );
    assert!(!overwrite.status.success());
    assert!(stderr(&overwrite).contains("--force"));
}

#[test]
fn export_then_import_into_a_new_vault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let first = dir.path().join("first");
    init(&first);
    let password = add_generated(&first, "Mail", "alice@example.com", "mail.example");

    let export = dir.path().join("vault.csv");
    let exported = run(
        &first,
        &[
            "export",
            export.to_str().unwrap(),
            "--format",
            "csv",
            "--yes",
        ],
        &format!("{MASTER}\n"),
    );
    assert!(
        exported.status.success(),
        "export failed: {}",
        stderr(&exported)
    );

    let second = dir.path().join("second");
    init(&second);
    let imported = run(
        &second,
        &["import", export.to_str().unwrap(), "--format", "csv"],
        &format!("{MASTER}\n"),
    );
    assert!(
        imported.status.success(),
        "import failed: {}",
        stderr(&imported)
    );

    let restored = run(
        &second,
        &["get", "Mail", "--field", "password"],
        &format!("{MASTER}\n"),
    );
    assert!(
        restored.status.success(),
        "get failed: {}",
        stderr(&restored)
    );
    assert_eq!(stdout(&restored).trim(), password);
}

#[test]
fn totp_codes_are_generated_locally() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);

    let input =
        format!("{MASTER}\nalice\nhttps://mail.example\n\nGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\n");
    let added = run(&home, &["add", "--generate", "Mail"], &input);
    assert!(added.status.success(), "add failed: {}", stderr(&added));

    let code = run(&home, &["totp", "Mail"], &format!("{MASTER}\n"));
    assert!(code.status.success(), "totp failed: {}", stderr(&code));
    let out = stdout(&code);
    let value = out.split_whitespace().next().unwrap_or_default();
    assert_eq!(value.len(), 6, "{out}");
    assert!(value.chars().all(|c| c.is_ascii_digit()), "{out}");
    assert!(out.contains("s remaining"), "{out}");

    let missing = run(&home, &["totp", "Nope"], &format!("{MASTER}\n"));
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("no item named"));
}

#[test]
fn share_bundle_round_trip_between_two_cli_vaults() {
    let dir = tempfile::tempdir().expect("tempdir");
    let alice = dir.path().join("alice");
    let bob = dir.path().join("bob");
    init(&alice);
    init(&bob);
    let password = add_generated(&alice, "Bank", "alice@example.com", "bank.example");

    let bob_identity = run(&bob, &["identity", "--public"], &format!("{MASTER}\n"));
    assert!(
        bob_identity.status.success(),
        "identity failed: {}",
        stderr(&bob_identity)
    );
    let bob_identity_file = dir.path().join("bob-identity.json");
    std::fs::write(&bob_identity_file, stdout(&bob_identity)).unwrap();
    let members_file = dir.path().join("members.txt");
    std::fs::write(&members_file, bob_identity_file.to_str().unwrap()).unwrap();

    let created = run(
        &alice,
        &["share", "create", members_file.to_str().unwrap()],
        &format!("{MASTER}\n"),
    );
    assert!(
        created.status.success(),
        "create failed: {}",
        stderr(&created)
    );
    let created_out = stdout(&created);
    let org_id = created_out
        .split_whitespace()
        .find(|word| word.len() == 32 && word.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or_else(|| panic!("no org id in {created_out}"));

    let shared = run(
        &alice,
        &["share", "share-item", "Bank", "--org", org_id],
        &format!("{MASTER}\n"),
    );
    assert!(shared.status.success(), "share failed: {}", stderr(&shared));
    let shares = run(&alice, &["share", "list-shares"], &format!("{MASTER}\n"));
    assert!(shares.status.success());
    let shared_id = stdout(&shares)
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();
    assert!(!shared_id.is_empty());

    let bundle = dir.path().join("bank.share.json");
    let exported = run(
        &alice,
        &[
            "share",
            "export-share",
            &shared_id,
            bundle.to_str().unwrap(),
        ],
        &format!("{MASTER}\n"),
    );
    assert!(
        exported.status.success(),
        "export failed: {}",
        stderr(&exported)
    );
    let bundle_text = std::fs::read_to_string(&bundle).unwrap();
    assert!(!bundle_text.contains("alice@example.com"));
    assert!(!bundle_text.contains(&password));

    let imported = run(
        &bob,
        &["share", "import-share", bundle.to_str().unwrap()],
        &format!("{MASTER}\n"),
    );
    assert!(
        imported.status.success(),
        "import failed: {}",
        stderr(&imported)
    );

    let decrypted = run(
        &bob,
        &["share", "decrypt-share", &shared_id],
        &format!("{MASTER}\n"),
    );
    assert!(
        decrypted.status.success(),
        "decrypt failed: {}",
        stderr(&decrypted)
    );
    let value: serde_json::Value = serde_json::from_str(&stdout(&decrypted)).unwrap();
    assert_eq!(value["name"], "Bank");
    assert_eq!(value["username"], "alice@example.com");
    assert_eq!(value["password"], password);
}

#[test]
fn run_injects_item_credentials_and_maps_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);
    let password = add_generated(&home, "GitHub", "alice@example.com", "github.com");

    let output = run(
        &home,
        &[
            "run",
            "--item",
            "GitHub",
            "--env",
            "GH_USER=username",
            "--",
            "sh",
            "-c",
            "printf '%s|%s|%s|%s' \"$BEARWARDEN_ITEM\" \"$BEARWARDEN_PASSWORD\" \"$GH_USER\" \"$BEARWARDEN_URL\"",
        ],
        &format!("{MASTER}\n"),
    );
    assert!(output.status.success(), "run failed: {}", stderr(&output));
    assert_eq!(
        stdout(&output),
        format!("GitHub|{password}|alice@example.com|github.com")
    );

    let exit = run(
        &home,
        &["run", "--item", "GitHub", "--", "sh", "-c", "exit 7"],
        &format!("{MASTER}\n"),
    );
    assert_eq!(exit.status.code(), Some(7));

    let missing = run(
        &home,
        &["run", "--item", "Nope", "--", "true"],
        &format!("{MASTER}\n"),
    );
    assert!(!missing.status.success());
    assert!(stderr(&missing).contains("no item named"));

    let bad_env = run(
        &home,
        &[
            "run",
            "--item",
            "GitHub",
            "--env",
            "lower=password",
            "--",
            "true",
        ],
        &format!("{MASTER}\n"),
    );
    assert!(!bad_env.status.success());
    assert!(stderr(&bad_env).contains("UPPER_SNAKE_CASE"));
}

#[test]
fn health_reports_weak_and_reused_passwords() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    init(&home);
    // Two items with the same weak password and one strong item.
    let weak = run(
        &home,
        &["add", "Bank"],
        &format!("{MASTER}\nalice\npassword123\nbank.example\n\n\n"),
    );
    assert!(weak.status.success(), "add failed: {}", stderr(&weak));
    let weak2 = run(
        &home,
        &["add", "Store"],
        &format!("{MASTER}\nalice\npassword123\nstore.example\n\n\n"),
    );
    assert!(weak2.status.success(), "add failed: {}", stderr(&weak2));
    add_generated(&home, "GitHub", "alice@example.com", "github.com");

    let health = run(&home, &["health"], &format!("{MASTER}\n"));
    assert!(
        health.status.success(),
        "health failed: {}",
        stderr(&health)
    );
    let out = stdout(&health);
    assert!(out.contains("weak   Bank"), "{out}");
    assert!(out.contains("reused 2 — Bank, Store"), "{out}");
    assert!(
        out.contains("Checked 3 login(s): 2 weak, 1 reused group(s)."),
        "{out}"
    );
}

#[test]
fn emergency_grant_create_and_claim() {
    let dir = tempfile::tempdir().expect("tempdir");
    let owner_home = dir.path().join("owner");
    let contact_home = dir.path().join("contact");
    init(&owner_home);
    init(&contact_home);
    add_generated(&owner_home, "Bank", "alice@example.com", "bank.example");

    let contact_master = MASTER;
    let identity = run(
        &contact_home,
        &["identity", "--public"],
        &format!("{contact_master}\n"),
    );
    assert!(
        identity.status.success(),
        "identity failed: {}",
        stderr(&identity)
    );
    let identity_file = dir.path().join("contact.json");
    std::fs::write(&identity_file, stdout(&identity)).unwrap();

    let grant_file = dir.path().join("grant.json");
    let created = run(
        &owner_home,
        &[
            "emergency",
            "create",
            "--contact",
            identity_file.to_str().unwrap(),
            "--delay-hours",
            "1",
            "--out",
            grant_file.to_str().unwrap(),
        ],
        &format!("{MASTER}\n"),
    );
    assert!(
        created.status.success(),
        "create failed: {}",
        stderr(&created)
    );
    let grant_json = std::fs::read_to_string(&grant_file).unwrap();
    assert!(grant_json.contains("wrapped_grant_key"));
    assert!(!grant_json.contains("account_key"));

    // Too early: at=0 is before the grant was created.
    let early_out = dir.path().join("early.json");
    let early = run(
        &contact_home,
        &[
            "emergency",
            "claim",
            grant_file.to_str().unwrap(),
            "--out",
            early_out.to_str().unwrap(),
            "--at",
            "0",
        ],
        &format!("{contact_master}\n"),
    );
    assert!(!early.status.success());
    assert!(stderr(&early).contains("not available until"));
    assert!(!early_out.exists());

    // After the waiting period the contact recovers the owner's material.
    let recovered = dir.path().join("recovered.json");
    let claimed = run(
        &contact_home,
        &[
            "emergency",
            "claim",
            grant_file.to_str().unwrap(),
            "--out",
            recovered.to_str().unwrap(),
            "--at",
            "4102444800",
        ],
        &format!("{contact_master}\n"),
    );
    assert!(
        claimed.status.success(),
        "claim failed: {}",
        stderr(&claimed)
    );
    let payload: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&recovered).unwrap()).unwrap();
    assert!(payload["account_key"].is_string());
    assert!(payload["owner_envelope"].is_object());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&recovered).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // The wrong contact vault cannot claim it.
    let other_home = dir.path().join("other");
    init(&other_home);
    let wrong = run(
        &other_home,
        &[
            "emergency",
            "claim",
            grant_file.to_str().unwrap(),
            "--out",
            dir.path().join("wrong.json").to_str().unwrap(),
            "--at",
            "4102444800",
        ],
        &format!("{MASTER}\n"),
    );
    assert!(!wrong.status.success());
}
