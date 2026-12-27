// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::fs;

use assert_fs::TempDir;
use predicates::prelude::*;

mod common;
use common::{FOREIGN_PK, MURK_CONTEXT_VARS, init_vault, murk, murk_bin, real_path};

// ── init ──

#[test]
fn init_creates_vault_and_env() {
    let dir = TempDir::new().unwrap();

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .write_stdin("alice\n")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("Recovery phrase")
                .or(predicate::str::contains("RECOVERY WORDS")),
        );

    assert!(dir.path().join("test.murk").exists());
    assert!(dir.path().join(".env").exists());

    let env = fs::read_to_string(dir.path().join(".env")).unwrap();
    assert!(
        env.contains("export MURK_KEY_FILE="),
        ".env should contain MURK_KEY_FILE reference, got: {env}"
    );

    // Key file should exist and contain a valid age key.
    let key_path = env
        .lines()
        .find_map(|l| l.strip_prefix("export MURK_KEY_FILE="))
        .unwrap()
        .trim()
        .trim_matches('\'');
    let key = fs::read_to_string(key_path).unwrap();
    assert!(key.trim().starts_with("AGE-SECRET-KEY-"));
}

#[test]
fn init_existing_vault_authorized() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Second init with authorized key shows "authorized".
    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY", &key)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("already exists").and(predicate::str::contains("authorized")),
        );
}

#[test]
fn init_existing_vault_unauthorized() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);

    // Generate a different key that isn't authorized on this vault.
    let other_dir = TempDir::new().unwrap();
    let (other_key, _) = init_vault(&other_dir);

    // Init with unauthorized key shows pubkey to share.
    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY", &other_key)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("already exists")
                .and(predicate::str::contains("not authorized"))
                .and(predicate::str::contains("age1")),
        );
}

#[test]
fn init_existing_vault_new_teammate_generates_key() {
    // A teammate with their own HOME has no key for this vault: init must still
    // generate one and show the pubkey to share.
    let dir = TempDir::new().unwrap();
    init_vault(&dir);
    fs::remove_file(dir.path().join(".env")).unwrap();
    let teammate_home = TempDir::new().unwrap();

    murk_bin(teammate_home.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stderr(
            predicate::str::contains("already exists")
                .and(predicate::str::contains("generating keypair"))
                .and(predicate::str::contains("RECOVERY WORDS"))
                .and(predicate::str::contains("not authorized"))
                .and(predicate::str::contains("age1")),
        );

    // .env should now reference the teammate's new key file.
    let env = fs::read_to_string(dir.path().join(".env")).unwrap();
    assert!(env.contains("export MURK_KEY_FILE="));
    assert!(env.contains(teammate_home.path().to_str().unwrap()));
}

#[test]
fn init_existing_vault_ignores_dotenv() {
    // .env is no longer a trusted runtime input. With MURK_KEY and
    // MURK_KEY_FILE both absent from the environment and no stored key for the
    // vault, init must NOT silently authorize by reading .env from the current
    // directory.
    let dir = TempDir::new().unwrap();
    init_vault(&dir);
    let stored = stored_key_path(dir.path());
    let elsewhere = dir.path().join("moved.key");
    fs::rename(&stored, &elsewhere).unwrap();
    fs::write(
        dir.path().join(".env"),
        format!("export MURK_KEY_FILE='{}'\n", elsewhere.display()),
    )
    .unwrap();

    let assertion = murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .write_stdin("n\n")
        .assert();
    let output = assertion.get_output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("authorized"),
        "init must not report authorized when .env is the only source of the key: {stderr}"
    );
}

/// The single key file `murk init` stored under `home`.
fn stored_key_path(home: &std::path::Path) -> std::path::PathBuf {
    let keys: Vec<_> = fs::read_dir(home.join(".config").join("murk").join("keys"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(keys.len(), 1, "expected one stored key: {keys:?}");
    keys.into_iter().next().unwrap()
}

/// A vault with one secret whose key `murk init` stored. murk never finds the
/// key itself: only `MURK_KEY_FILE` naming it (what `source .env` does) loads it.
fn vault_with_stored_key(dir: &TempDir) -> (std::path::PathBuf, Vec<u8>) {
    init_vault(dir);
    let key_path = stored_key_path(dir.path());
    murk_bin(dir.path())
        .args(["add", "FOO", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_path)
        .write_stdin("bar\n")
        .assert()
        .success();
    let bytes = fs::read(&key_path).unwrap();
    (key_path, bytes)
}

/// `get` works once the pointer is loaded, and only then.
fn assert_get_works_with_the_pointer(dir: &TempDir, key_path: &std::path::Path) {
    murk_bin(dir.path())
        .args(["get", "FOO", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stdout("");
    murk_bin(dir.path())
        .args(["get", "FOO", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", key_path)
        .assert()
        .success()
        .stdout("bar\n");
}

#[test]
fn init_with_a_stored_key_and_no_dotenv_restores_the_pointer_and_stops() {
    // A fresh clone or a deleted .env: init must neither replace the stored
    // key nor read it. It points .env back at the key, prints the export
    // line, and exits 1 until the user loads it.
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    fs::remove_file(dir.path().join(".env")).unwrap();

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("added MURK_KEY_FILE reference to .env")
                .and(predicate::str::contains(format!(
                    "{LOAD_LINE}{}'",
                    key_path.display()
                )))
                .and(predicate::str::contains("then run murk init again"))
                .and(predicate::str::contains("authorized").not())
                .and(predicate::str::contains("generating keypair").not()),
        );

    assert_eq!(fs::read(&key_path).unwrap(), before, "key file replaced");
    let env = fs::read_to_string(dir.path().join(".env")).unwrap();
    assert!(env.contains(key_path.to_str().unwrap()), ".env: {env}");

    // Loaded, init finishes as before.
    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_path)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("using existing key")
                .and(predicate::str::contains("authorized"))
                .and(predicate::str::contains("not authorized").not()),
        );
    assert_get_works_with_the_pointer(&dir, &key_path);
}

#[test]
fn init_with_an_unloaded_dotenv_pointer_leaves_dotenv_alone() {
    // .env already references the key but nobody loaded it: init stops
    // without prompting and changes neither .env nor the key.
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    let env_before = fs::read(dir.path().join(".env")).unwrap();

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(
            predicate::str::contains(".env already has a key line")
                .and(predicate::str::contains("y/N").not())
                .and(predicate::str::contains("added MURK_KEY_FILE").not())
                .and(predicate::str::contains("authorized").not()),
        );

    assert_eq!(fs::read(&key_path).unwrap(), before, "key file replaced");
    assert_eq!(fs::read(dir.path().join(".env")).unwrap(), env_before);
    assert_get_works_with_the_pointer(&dir, &key_path);
}

#[test]
fn init_reuses_env_key_file_and_restores_dotenv_reference() {
    // MURK_KEY_FILE names a key outside ~/.config/murk/keys and .env is gone:
    // init reuses that key, says so, and points .env back at it, except in
    // strict mode, where MURK_KEY_FILE is an agent or CI key.
    let dir = TempDir::new().unwrap();
    let (stored, before) = vault_with_stored_key(&dir);
    let key_file = dir.path().join("elsewhere.key");
    fs::rename(&stored, &key_file).unwrap();
    fs::remove_file(dir.path().join(".env")).unwrap();

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_file)
        .env("MURK_AGENT", "1")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("using existing key")
                .and(predicate::str::contains("added MURK_KEY_FILE").not()),
        );
    assert!(!dir.path().join(".env").exists(), "strict init wrote .env");

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_file)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("using existing key")
                .and(predicate::str::contains(
                    "added MURK_KEY_FILE reference to .env",
                ))
                .and(predicate::str::contains("generating keypair").not()),
        );

    assert_eq!(fs::read(&key_file).unwrap(), before, "key file replaced");
    assert!(!stored.exists(), "init stored a second key");
    let env = fs::read_to_string(dir.path().join(".env")).unwrap();
    assert!(env.contains(key_file.to_str().unwrap()), ".env: {env}");
}

#[cfg(unix)]
#[test]
fn init_shows_recovery_words_even_when_dotenv_write_fails() {
    // The key is stored before .env is written, and a retry reuses it without
    // a phrase, so the phrase must print before the .env write can fail.
    let dir = TempDir::new().unwrap();
    init_vault(&dir);
    fs::remove_file(dir.path().join(".env")).unwrap();
    std::os::unix::fs::symlink("/dev/null", dir.path().join(".env")).unwrap();
    let teammate_home = TempDir::new().unwrap();

    murk_bin(teammate_home.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("RECOVERY WORDS").and(predicate::str::contains("symlink")),
        );
}

#[test]
fn init_new_vault_never_shadows_a_stored_key_at_the_same_path() {
    // Deleting the vault file must not cost the key stored for its path, and
    // init must not adopt it unasked: it stops before the name prompt, and
    // the loaded key then becomes the new vault's recipient.
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    let pubkey = pubkey_of(&String::from_utf8(before.clone()).unwrap());
    fs::remove_file(dir.path().join("test.murk")).unwrap();
    fs::remove_file(dir.path().join(".env")).unwrap();

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .write_stdin("alice\n")
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("stored, but it is not loaded")
                .and(predicate::str::contains("Enter your name").not())
                .and(predicate::str::contains("RECOVERY WORDS").not()),
        );
    assert!(!dir.path().join("test.murk").exists(), "vault created");
    assert_eq!(fs::read(&key_path).unwrap(), before, "key file replaced");

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_path)
        .write_stdin("alice\n")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("using existing key")
                .and(predicate::str::contains("RECOVERY WORDS").not()),
        );
    assert_eq!(fs::read(&key_path).unwrap(), before, "key file replaced");
    let vault = fs::read_to_string(dir.path().join("test.murk")).unwrap();
    assert!(
        vault.contains(&pubkey),
        "stored key is not the new recipient"
    );
}

#[test]
fn init_does_not_replace_a_vault_that_appears_during_the_name_prompt() {
    use std::io::{Read, Write};
    use std::process::Stdio;

    // A real vault to drop in while init waits for a name, as a `git pull`
    // in another terminal would.
    let source = TempDir::new().unwrap();
    init_vault(&source);
    let pulled = fs::read(source.path().join("test.murk")).unwrap();

    let dir = TempDir::new().unwrap();
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("murk"));
    for var in MURK_CONTEXT_VARS {
        cmd.env_remove(var);
    }
    let mut child = cmd
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for the prompt: init has decided this is a new vault.
    let mut stderr = child.stderr.take().unwrap();
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !String::from_utf8_lossy(&seen).contains("Enter your name") {
        assert_eq!(stderr.read(&mut byte).unwrap(), 1, "init exited early");
        seen.push(byte[0]);
    }
    fs::write(dir.path().join("test.murk"), &pulled).unwrap();
    child.stdin.take().unwrap().write_all(b"alice\n").unwrap();
    stderr.read_to_end(&mut seen).unwrap();
    let status = child.wait().unwrap();
    let stderr = String::from_utf8_lossy(&seen);

    assert!(
        !status.success(),
        "init succeeded over the new vault: {stderr}"
    );
    assert!(stderr.contains("left unchanged"), "{stderr}");
    assert_eq!(fs::read(dir.path().join("test.murk")).unwrap(), pulled);
}

#[test]
fn vault_discovery_does_not_walk_outside_git_and_home() {
    // Not in a git repo and not under HOME (say /tmp): a vault in an ancestor
    // directory may have been planted by another user and must not be used.
    let base = TempDir::new().unwrap();
    let (key, _) = init_vault(&base);
    let nested = base.path().join("a").join("b");
    fs::create_dir_all(&nested).unwrap();
    fs::rename(base.path().join("test.murk"), base.path().join(".murk")).unwrap();
    let elsewhere = TempDir::new().unwrap();

    murk_bin(elsewhere.path())
        .args(["ls"])
        .current_dir(&nested)
        .env("MURK_KEY", &key)
        .assert()
        .failure()
        .stderr(predicate::str::contains("not found"));

    // Under HOME the walk still finds it, up to HOME itself.
    murk_bin(base.path())
        .args(["ls"])
        .current_dir(&nested)
        .env("MURK_KEY", &key)
        .assert()
        .success();
}

/// The age public key for an `AGE-SECRET-KEY-…` string.
fn pubkey_of(key: &str) -> String {
    let identity: age::x25519::Identity = key.trim().parse().unwrap();
    identity.to_public().to_string()
}

#[test]
fn init_new_vault_in_strict_mode_uses_murk_key_file_over_a_stored_key() {
    // The strict refusal says "set MURK_KEY_FILE"; for a new vault that must
    // work: the named key becomes the first recipient, the stored key is left
    // alone.
    let dir = TempDir::new().unwrap();
    let (stored, before) = vault_with_stored_key(&dir);
    fs::remove_file(dir.path().join("test.murk")).unwrap();
    fs::remove_file(dir.path().join(".env")).unwrap();
    // Another identity's key file, outside this HOME's key store (0600).
    let other = TempDir::new().unwrap();
    let (agent_key, _) = init_vault(&other);
    let agent_key_file = stored_key_path(other.path());

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &agent_key_file)
        .env("MURK_STRICT", "1")
        .write_stdin("alice\n")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("using existing key")
                .and(predicate::str::contains("RECOVERY WORDS").not()),
        );

    assert_eq!(fs::read(&stored).unwrap(), before, "stored key changed");
    let vault = fs::read_to_string(dir.path().join("test.murk")).unwrap();
    assert!(
        vault.contains(&pubkey_of(&agent_key)),
        "MURK_KEY_FILE key is not the recipient"
    );
    let stored_pubkey = pubkey_of(&String::from_utf8(before).unwrap());
    assert!(!vault.contains(&stored_pubkey), "stored key was used");
}

#[test]
fn init_new_vault_uses_murk_key_from_the_environment() {
    let other = TempDir::new().unwrap();
    let (key, _) = init_vault(&other);
    let dir = TempDir::new().unwrap();

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY", &key)
        .write_stdin("alice\n")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("using existing key from MURK_KEY")
                .and(predicate::str::contains("RECOVERY WORDS").not()),
        );

    let vault = fs::read_to_string(dir.path().join("test.murk")).unwrap();
    assert!(vault.contains(&pubkey_of(&key)));
    assert!(
        !dir.path().join(".config/murk/keys").exists(),
        "init stored a key"
    );
}

#[test]
fn init_in_strict_mode_neither_uses_nor_names_a_stored_key() {
    // Under MURK_AGENT or MURK_STRICT, loading the operator's key is the
    // user's step: init names no key path, prints no export line, writes no
    // .env and exits 1.
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    fs::remove_file(dir.path().join(".env")).unwrap();
    let hash = key_path.file_name().unwrap().to_str().unwrap().to_string();

    for var in ["MURK_AGENT", "MURK_STRICT"] {
        murk_bin(dir.path())
            .args(["init", "--vault", "test.murk"])
            .current_dir(dir.path())
            .env(var, "1")
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("stored on this machine, but it is not loaded")
                    .and(predicate::str::contains("the user must load it"))
                    .and(predicate::str::contains(".config/murk/keys").not())
                    .and(predicate::str::contains(hash.as_str()).not())
                    .and(predicate::str::contains("export MURK_KEY_FILE").not())
                    .and(predicate::str::contains("authorized").not()),
            );
        assert_eq!(fs::read(&key_path).unwrap(), before, "{var}: key replaced");
        assert!(!dir.path().join(".env").exists(), "{var}: .env written");
    }
}

// ── several vaults in one directory ──

/// Every key stored under `home`, sorted.
fn stored_keys(home: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut keys: Vec<_> = fs::read_dir(home.join(".config/murk/keys"))
        .map(|rd| rd.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

/// An agent refused a stored key must not learn where the key store is.
fn assert_no_key_store_path(stderr: &str, home: &std::path::Path) {
    assert!(
        !stderr.contains(".config/murk") && !stderr.contains(&*home.to_string_lossy()),
        "key-store path printed: {stderr}"
    );
}

/// `murk init --vault <vault>` in `dir` (HOME = `dir`) with `args` appended.
fn init_second(dir: &TempDir, vault: &str, args: &[&str]) -> assert_cmd::Command {
    let mut cmd = murk_bin(dir.path());
    cmd.args(["init", "--vault", vault])
        .args(args)
        .current_dir(dir.path())
        .write_stdin("alice\n");
    cmd
}

fn get_ok(
    home: &std::path::Path,
    cwd: &std::path::Path,
    vault: &str,
    key: &str,
    value: &str,
    key_file: &std::path::Path,
) {
    murk_bin(home)
        .args(["get", key, "--vault", vault])
        .current_dir(cwd)
        .env("MURK_KEY_FILE", key_file)
        .assert()
        .success()
        .stdout(format!("{value}\n"));
}

#[cfg(unix)]
fn assert_owner_only(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{} has mode {mode:o}", path.display());
}

#[test]
fn two_vaults_with_different_recipients_are_each_read_with_their_own_keys() {
    // dev (test.murk) is shared with bob; prod.murk has its own key and only
    // its owner as recipient. Each key reads its own vault and nothing else.
    let dir = TempDir::new().unwrap();
    let (dev_key, _) = init_vault(&dir);
    let dev_path = stored_key_path(dir.path());
    init_second(&dir, "prod.murk", &["--separate-key"])
        .assert()
        .success();
    let keys = stored_keys(dir.path());
    assert_eq!(keys.len(), 2);
    let prod_path = keys.iter().find(|p| **p != dev_path).unwrap().clone();
    let prod_key = fs::read_to_string(&prod_path).unwrap().trim().to_string();

    let bob = TempDir::new().unwrap();
    let (bob_key, bob_pubkey) = init_vault(&bob);
    murk_bin(dir.path())
        .args(["circle", "authorize", &bob_pubkey, "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &dev_path)
        .assert()
        .success();
    for (vault, key_file, value) in [
        ("test.murk", &dev_path, "dev-db"),
        ("prod.murk", &prod_path, "prod-db"),
    ] {
        murk_bin(dir.path())
            .args(["add", "DB", "--vault", vault])
            .current_dir(dir.path())
            .env("MURK_KEY_FILE", key_file)
            .write_stdin(format!("{value}\n"))
            .assert()
            .success();
        get_ok(dir.path(), dir.path(), vault, "DB", value, key_file);
        // No key in the environment: murk does not pick a stored key.
        murk_bin(dir.path())
            .args(["get", "DB", "--vault", vault])
            .current_dir(dir.path())
            .assert()
            .failure()
            .stdout("");
    }
    let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
    assert!(prod.contains(&pubkey_of(&prod_key)));
    assert!(!prod.contains(&pubkey_of(&dev_key)), "dev key reads prod");
    assert!(!prod.contains(&bob_pubkey), "bob reads prod");

    // Explicit keys: each reads exactly the vaults it is a recipient of.
    for (key, vault, value, readable) in [
        (&dev_key, "test.murk", "dev-db", true),
        (&dev_key, "prod.murk", "prod-db", false),
        (&prod_key, "prod.murk", "prod-db", true),
        (&bob_key, "test.murk", "dev-db", true),
        (&bob_key, "prod.murk", "prod-db", false),
    ] {
        let assert = murk(&dir, key)
            .args(["get", "DB", "--vault", vault])
            .assert();
        if readable {
            assert.success().stdout(format!("{value}\n"));
        } else {
            assert
                .failure()
                .stdout(predicate::str::contains(value).not());
        }
    }

    // Trust pins stay per vault: one pin file for each (sidecars aside).
    let pins = fs::read_dir(dir.path().join(".config/murk/signer-pins"))
        .unwrap()
        .filter(|e| {
            let name = e.as_ref().unwrap().file_name();
            let name = name.to_string_lossy();
            name.ends_with(".json") && !name.ends_with(".lineage.json")
        })
        .count();
    assert_eq!(pins, 2, "expected one trust pin per vault");
}

/// What a refused or aborted `murk init --vault prod.murk` leaves alone:
/// whether `prod.murk` exists, `.env`, and every stored key.
type SecondVaultState = (bool, Option<Vec<u8>>, Vec<(std::path::PathBuf, Vec<u8>)>);

fn second_vault_state(dir: &TempDir) -> SecondVaultState {
    let keys = stored_keys(dir.path())
        .into_iter()
        .map(|k| {
            let bytes = fs::read(&k).unwrap();
            (k, bytes)
        })
        .collect();
    (
        dir.path().join("prod.murk").exists(),
        fs::read(dir.path().join(".env")).ok(),
        keys,
    )
}

/// A plain murk command (HOME = `home`), for a stdin that is not a pipe.
#[cfg(unix)]
fn murk_std(home: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("murk"));
    cmd.env("HOME", home).env("XDG_RUNTIME_DIR", home);
    for var in MURK_CONTEXT_VARS {
        cmd.env_remove(var);
    }
    cmd
}

/// `murk init --vault <vault> <args>` in `dir` (HOME = `dir`) with a terminal
/// on stdin: `typed` waits at the terminal when murk starts. Each case ends
/// what it types with Ctrl-D, so a read murk should not make gets end of
/// input instead of hanging the test.
#[cfg(unix)]
fn init_at_terminal(
    dir: &TempDir,
    vault: &str,
    args: &[&str],
    env: &[(&str, &std::ffi::OsStr)],
    typed: &[u8],
) -> std::process::Output {
    let (pty, slave) = common::pty::open_pty();
    common::pty::type_keys(&pty, typed);
    let mut cmd = murk_std(dir.path());
    cmd.args(["init", "--vault", vault])
        .args(args)
        .current_dir(dir.path())
        .stdin(slave);
    for (name, value) in env {
        cmd.env(name, value);
    }
    let out = cmd.output().unwrap();
    drop(pty);
    out
}

/// End of input at a terminal.
#[cfg(unix)]
const CTRL_D: u8 = 0x04;

#[test]
fn second_vault_reuse_key_uses_the_loaded_key_and_leaves_dotenv_alone() {
    // direnv exported the first vault's MURK_KEY_FILE and --reuse-key says to
    // use it: the new vault takes that key without asking. No copy is stored
    // for it, and the vault works wherever the pointer is loaded.
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    let env_before = fs::read(dir.path().join(".env")).unwrap();

    init_second(&dir, "prod.murk", &["--reuse-key"])
        .env("MURK_KEY_FILE", &key_path)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("using existing key")
                .and(predicate::str::contains("choose [1]").not())
                .and(predicate::str::contains("RECOVERY WORDS").not()),
        );

    assert_eq!(fs::read(dir.path().join(".env")).unwrap(), env_before);
    assert_eq!(fs::read(&key_path).unwrap(), before, "first key changed");
    assert_eq!(stored_keys(dir.path()), vec![key_path.clone()]);
    let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
    assert!(prod.contains(&pubkey_of(&String::from_utf8(before).unwrap())));

    murk_bin(dir.path())
        .args(["add", "P", "--vault", "prod.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_path)
        .write_stdin("p\n")
        .assert()
        .success();
    get_ok(dir.path(), dir.path(), "prod.murk", "P", "p", &key_path);
    murk_bin(dir.path())
        .args(["get", "P"])
        .env("MURK_VAULT", "prod.murk")
        .env("MURK_KEY_FILE", &key_path)
        .current_dir(dir.path())
        .assert()
        .success()
        .stdout("p\n");
    murk_bin(dir.path())
        .args(["get", "P", "--vault", "prod.murk"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stdout("");
    assert_get_works_with_the_pointer(&dir, &key_path);
}

#[test]
fn second_vault_with_a_loaded_key_and_no_terminal_names_both_flags_and_writes_nothing() {
    // A key is loaded, this vault has no stored key, and test.murk has one.
    // Without a terminal init cannot ask, so it stops rather than choose.
    for var in ["MURK_KEY_FILE", "MURK_KEY"] {
        let dir = TempDir::new().unwrap();
        let (key_path, before) = vault_with_stored_key(&dir);
        let state = second_vault_state(&dir);
        let mut cmd = init_second(&dir, "prod.murk", &[]);
        if var == "MURK_KEY_FILE" {
            cmd.env(var, &key_path);
        } else {
            cmd.env(var, String::from_utf8(before).unwrap().trim());
        }
        cmd.assert().code(1).stderr(
            predicate::str::contains("another vault in this directory (test.murk)")
                .and(predicate::str::contains("--reuse-key"))
                .and(predicate::str::contains("--separate-key"))
                .and(predicate::str::contains("choose [1]").not())
                .and(predicate::str::contains("RECOVERY WORDS").not()),
        );
        assert_eq!(second_vault_state(&dir), state, "{var}");
    }
}

/// How a terminal answer to init's question ends.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
enum Answered {
    LoadedKey,
    SeparateKey,
    Aborted,
}

#[cfg(unix)]
#[test]
fn second_vault_with_a_loaded_key_asks_once_at_a_terminal() {
    // Enter or 1 uses the loaded key, 2 makes a separate one, and anything
    // else (or end of input) aborts and writes nothing. The question does not
    // claim the loaded key is test.murk's: init never read that key.
    let cases: [(&[u8], Answered); 7] = [
        (b"\nalice\n\x04", Answered::LoadedKey),
        (b"1\nalice\n\x04", Answered::LoadedKey),
        (b"2\nalice\n\x04", Answered::SeparateKey),
        (b"x\n\x04", Answered::Aborted),
        (b"3\n\x04", Answered::Aborted),
        (b"0\n\x04", Answered::Aborted),
        (&[CTRL_D], Answered::Aborted),
    ];
    for (typed, answered) in cases {
        let dir = TempDir::new().unwrap();
        let (key_path, before) = vault_with_stored_key(&dir);
        let state = second_vault_state(&dir);
        let out = init_at_terminal(
            &dir,
            "prod.murk",
            &[],
            &[("MURK_KEY_FILE", key_path.as_os_str())],
            typed,
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let case = format!("{typed:?}: {stderr}");
        assert_eq!(stderr.matches("choose [1]").count(), 1, "{case}");
        assert!(
            stderr.contains("another vault in this directory (test.murk)")
                && stderr.contains("1) use the loaded key (MURK_KEY_FILE) for prod.murk (default)")
                && stderr.contains("2) make a separate key for prod.murk")
                && !stderr.contains("key of test.murk"),
            "{case}"
        );
        let first_pubkey = pubkey_of(&String::from_utf8(before.clone()).unwrap());
        match answered {
            Answered::LoadedKey => {
                assert!(out.status.success(), "{case}");
                assert!(!stderr.contains("RECOVERY WORDS"), "{case}");
                assert_eq!(second_vault_state(&dir).1, state.1, ".env changed: {case}");
                assert_eq!(stored_keys(dir.path()), vec![key_path.clone()], "{case}");
                let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
                assert!(prod.contains(&first_pubkey), "{case}");
            }
            Answered::SeparateKey => {
                assert!(out.status.success(), "{case}");
                assert!(stderr.contains("RECOVERY WORDS"), "{case}");
                assert_eq!(second_vault_state(&dir).1, state.1, ".env changed: {case}");
                assert_eq!(fs::read(&key_path).unwrap(), before, "{case}");
                let keys = stored_keys(dir.path());
                assert_eq!(keys.len(), 2, "{case}");
                let new_key = keys.iter().find(|k| **k != key_path).unwrap();
                let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
                assert!(prod.contains(&pubkey_of(&fs::read_to_string(new_key).unwrap())));
                assert!(!prod.contains(&first_pubkey), "{case}");
            }
            Answered::Aborted => {
                assert_eq!(out.status.code(), Some(1), "{case}");
                assert!(stderr.contains("Aborted."), "{case}");
                assert_eq!(second_vault_state(&dir), state, "{case}");
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn second_vault_flags_decide_without_asking_at_a_terminal() {
    for flag in ["--reuse-key", "--separate-key"] {
        let dir = TempDir::new().unwrap();
        let (key_path, before) = vault_with_stored_key(&dir);
        let out = init_at_terminal(
            &dir,
            "prod.murk",
            &[flag],
            &[("MURK_KEY_FILE", key_path.as_os_str())],
            b"alice\n\x04",
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{flag}: {stderr}");
        assert!(!stderr.contains("choose [1]"), "{flag}: {stderr}");
        let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
        let uses_loaded = prod.contains(&pubkey_of(&String::from_utf8(before).unwrap()));
        assert_eq!(uses_loaded, flag == "--reuse-key", "{flag}");
        let expected_keys = if flag == "--reuse-key" { 1 } else { 2 };
        assert_eq!(stored_keys(dir.path()).len(), expected_keys, "{flag}");
    }
}

#[cfg(unix)]
#[test]
fn a_loaded_key_with_no_neighbour_key_is_used_without_asking_at_a_terminal() {
    // test.murk sits next to the new vault, but no key is stored for it on
    // this machine: there is nothing to choose between.
    let other = TempDir::new().unwrap();
    let (other_key, other_pubkey) = init_vault(&other);
    let key_file = other.path().join("loaded.key");
    fs::write(&key_file, &other_key).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let dir = TempDir::new().unwrap();
    fs::copy(other.path().join("test.murk"), dir.path().join("test.murk")).unwrap();
    let out = init_at_terminal(
        &dir,
        "prod.murk",
        &[],
        &[("MURK_KEY_FILE", key_file.as_os_str())],
        b"alice\n\x04",
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("choose [1]"), "{stderr}");
    assert!(stored_keys(dir.path()).is_empty());
    let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
    assert!(prod.contains(&other_pubkey));
}

#[test]
fn second_vault_in_strict_mode_asks_nothing_and_keeps_an_explicit_separate_key() {
    // MURK_STRICT and MURK_AGENT: no question and no key-store path. No flag
    // or --reuse-key uses the loaded key; --separate-key makes a new key.
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    let first_pubkey = pubkey_of(&String::from_utf8(before).unwrap());
    let state = second_vault_state(&dir);
    for var in ["MURK_AGENT", "MURK_STRICT"] {
        for flags in [&[][..], &["--reuse-key"][..]] {
            let out = init_second(&dir, "prod.murk", flags)
                .env(var, "1")
                .env("MURK_KEY_FILE", &key_path)
                .assert()
                .success()
                .stderr(
                    predicate::str::contains("using existing key from MURK_KEY_FILE")
                        .and(predicate::str::contains("choose [1]").not()),
                );
            assert_no_key_store_path(
                &String::from_utf8_lossy(&out.get_output().stderr),
                dir.path(),
            );
            let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
            assert!(prod.contains(&first_pubkey), "{var} {flags:?}");
            fs::remove_file(dir.path().join("prod.murk")).unwrap();
            assert_eq!(second_vault_state(&dir), state, "{var} {flags:?}");
        }

        let out = init_second(&dir, "prod.murk", &["--separate-key"])
            .env(var, "1")
            .env("MURK_KEY_FILE", &key_path)
            .assert()
            .success()
            .stderr(
                predicate::str::contains("RECOVERY WORDS")
                    .and(predicate::str::contains("choose [1]").not()),
            );
        assert_no_key_store_path(
            &String::from_utf8_lossy(&out.get_output().stderr),
            dir.path(),
        );
        let (_, env_after, keys) = second_vault_state(&dir);
        assert_eq!(env_after, state.1, "{var}: .env changed");
        assert_eq!(keys.len(), 2, "{var}");
        let (new_key, new_bytes) = keys.iter().find(|(k, _)| *k != key_path).unwrap();
        let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
        assert!(prod.contains(&pubkey_of(&String::from_utf8_lossy(new_bytes))));
        assert!(!prod.contains(&first_pubkey), "{var}");
        fs::remove_file(dir.path().join("prod.murk")).unwrap();
        fs::remove_file(new_key).unwrap();
        assert_eq!(second_vault_state(&dir), state, "{var}");
    }

    // A key directory that a repository tracks: --separate-key stops, and
    // no line names the key store.
    git_ok(dir.path(), &["init", "-q"]);
    let tracked = key_path.strip_prefix(dir.path()).unwrap();
    git_ok(dir.path(), &["add", "-f", tracked.to_str().unwrap()]);
    for var in ["MURK_AGENT", "MURK_STRICT"] {
        let out = init_second(&dir, "prod.murk", &["--separate-key"])
            .env(var, "1")
            .env("MURK_KEY_FILE", &key_path)
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("murk does not use the key directory")
                    .and(predicate::str::contains("RECOVERY WORDS").not()),
            );
        assert_no_key_store_path(
            &String::from_utf8_lossy(&out.get_output().stderr),
            dir.path(),
        );
        assert_eq!(second_vault_state(&dir), state, "{var}");
    }
    fs::remove_dir_all(dir.path().join(".git")).unwrap();
    // At a terminal too.
    #[cfg(unix)]
    {
        let out = init_at_terminal(
            &dir,
            "prod.murk",
            &[],
            &[
                ("MURK_AGENT", "1".as_ref()),
                ("MURK_KEY_FILE", key_path.as_os_str()),
            ],
            b"alice\n\x04",
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(!stderr.contains("choose [1]"), "{stderr}");
        assert_no_key_store_path(&stderr, dir.path());
    }
}

#[test]
fn separate_key_makes_no_second_identity_for_a_vault_keyed_in_a_sibling_worktree() {
    // prod.murk's own key is stored only for the main checkout. In a linked
    // worktree, with a key loaded, --separate-key uses the loaded key and
    // stores nothing: plain, MURK_STRICT and MURK_AGENT.
    let base = TempDir::new().unwrap();
    let base = real_path(base.path());
    let (home, repo, worktree) = (base.join("home"), base.join("repo"), base.join("wt"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    murk_bin(&home)
        .args(["init", "--vault", "test.murk"])
        .current_dir(&repo)
        .write_stdin("alice\n")
        .assert()
        .success();
    let loaded = stored_key_path(&home);
    murk_bin(&home)
        .args(["init", "--vault", "prod.murk", "--separate-key"])
        .current_dir(&repo)
        .env("MURK_KEY_FILE", &loaded)
        .write_stdin("alice\n")
        .assert()
        .success();
    git_ok(&repo, &["init", "-q"]);
    git_ok(&repo, &["add", "test.murk", "prod.murk"]);
    git_ok(&repo, &["commit", "-q", "-m", "vaults"]);
    git_ok(
        &repo,
        &["worktree", "add", "--detach", worktree.to_str().unwrap()],
    );
    let snapshot = || -> Vec<_> {
        stored_keys(&home)
            .into_iter()
            .map(|k| {
                let bytes = fs::read(&k).unwrap();
                (k, bytes)
            })
            .collect()
    };
    let keys_before = snapshot();
    assert_eq!(keys_before.len(), 2);
    let loaded_pubkey = pubkey_of(&fs::read_to_string(&loaded).unwrap());

    for var in [None, Some("MURK_STRICT"), Some("MURK_AGENT")] {
        let mut cmd = murk_bin(&home);
        cmd.args(["init", "--vault", "prod.murk", "--separate-key"])
            .current_dir(&worktree)
            .env("MURK_KEY_FILE", &loaded)
            .write_stdin("alice\n");
        if let Some(var) = var {
            cmd.env(var, "1");
        }
        let out = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{var:?}: {stderr}");
        assert!(
            stderr.contains("--separate-key makes no second key")
                && stderr.contains(&loaded_pubkey)
                && !stderr.contains("RECOVERY WORDS"),
            "{var:?}: {stderr}"
        );
        assert_eq!(snapshot(), keys_before, "{var:?}: a key was stored");
        if var.is_some() {
            assert_no_key_store_path(&stderr, &home);
        }
        let _ = fs::remove_file(worktree.join(".env"));
    }
}

#[cfg(unix)]
#[test]
fn separate_key_makes_no_key_beside_one_it_cannot_check() {
    // The key store is locked, so murk cannot check whether prod.murk has a
    // key. With a key loaded, --separate-key uses it and stores nothing.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    let elsewhere = TempDir::new().unwrap();
    let loaded = elsewhere.path().join("loaded.key");
    fs::write(&loaded, &before).unwrap();
    fs::set_permissions(&loaded, fs::Permissions::from_mode(0o600)).unwrap();
    let loaded_pubkey = pubkey_of(&String::from_utf8(before).unwrap());
    let state = second_vault_state(&dir);
    let keys_dir = key_path.parent().unwrap();

    for var in [None, Some("MURK_STRICT"), Some("MURK_AGENT")] {
        let mut cmd = init_second(&dir, "prod.murk", &["--separate-key"]);
        cmd.env("MURK_KEY_FILE", &loaded);
        if let Some(var) = var {
            cmd.env(var, "1");
        }
        let guard = ModeGuard::set(keys_dir, 0o000);
        let out = cmd.output().unwrap();
        drop(guard);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{var:?}: {stderr}");
        assert!(
            stderr.contains("--separate-key makes no second key")
                && !stderr.contains("RECOVERY WORDS"),
            "{var:?}: {stderr}"
        );
        if var.is_some() {
            assert_no_key_store_path(&stderr, dir.path());
        }
        let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
        assert!(prod.contains(&loaded_pubkey), "{var:?}");
        fs::remove_file(dir.path().join("prod.murk")).unwrap();
        assert_eq!(second_vault_state(&dir), state, "{var:?}: a key was stored");
    }
}

#[test]
fn a_loaded_key_needs_no_usable_home_for_a_new_vault() {
    // HOME unset, empty or relative means no key store, so no other vault
    // can have a stored key: init uses the loaded key without asking.
    let other = TempDir::new().unwrap();
    let (other_key, other_pubkey) = init_vault(&other);
    let key_file = other.path().join("loaded.key");
    fs::write(&key_file, &other_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let dir = TempDir::new().unwrap();
    fs::copy(other.path().join("test.murk"), dir.path().join("test.murk")).unwrap();
    for home in [None, Some(""), Some("relative")] {
        let mut cmd = murk_bin(dir.path());
        cmd.args(["init", "--vault", "prod.murk"])
            .current_dir(dir.path())
            .env("MURK_KEY_FILE", &key_file)
            .env_remove("USERPROFILE")
            .write_stdin("alice\n");
        match home {
            None => cmd.env_remove("HOME"),
            Some(home) => cmd.env("HOME", home),
        };
        let out = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{home:?}: {stderr}");
        let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
        assert!(prod.contains(&other_pubkey), "{home:?}");
        assert!(!dir.path().join(".config").exists(), "{home:?}");
        fs::remove_file(dir.path().join("prod.murk")).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn init_never_opens_a_dotenv_that_is_not_a_regular_file() {
    // A named pipe at .env would block a read. Strict and agent init never
    // look at .env; plain init leaves it alone and prints how to load the key.
    let other = TempDir::new().unwrap();
    let (other_key, _) = init_vault(&other);
    let loaded = other.path().join("loaded.key");
    fs::write(&loaded, &other_key).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&loaded, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let with_fifo = || {
        let dir = TempDir::new().unwrap();
        let fifo = std::ffi::CString::new(dir.path().join(".env").to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        dir
    };
    let still_a_fifo = |dir: &TempDir| {
        use std::os::unix::fs::FileTypeExt;
        fs::symlink_metadata(dir.path().join(".env"))
            .unwrap()
            .file_type()
            .is_fifo()
    };

    // --separate-key with a key loaded, and a first init with none.
    for (args, key) in [(&["--separate-key"][..], Some(&loaded)), (&[][..], None)] {
        for var in [Some("MURK_STRICT"), Some("MURK_AGENT"), None] {
            let dir = with_fifo();
            let mut cmd = init_second(&dir, "prod.murk", args);
            cmd.timeout(std::time::Duration::from_secs(15));
            if let Some(key) = key {
                cmd.env("MURK_KEY_FILE", key);
            }
            if let Some(var) = var {
                cmd.env(var, "1");
            }
            let out = cmd.output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let case = format!("{args:?} {var:?}: {:?} {stderr}", out.status);
            assert!(out.status.success(), "{case}");
            assert!(still_a_fifo(&dir), "{case}");
            let new_key = stored_key_path(dir.path());
            if var.is_none() {
                assert!(stderr.contains(new_key.to_str().unwrap()), "{case}");
            } else {
                assert_no_key_store_path(&stderr, dir.path());
            }
        }
    }
}

#[test]
fn separate_key_with_a_loaded_key_makes_a_new_key_without_a_neighbour() {
    // No other vault here has a stored key. --separate-key still makes a new
    // key, in every mode. A `.env` without a key line gets the pointer
    // outside strict mode; one that names another key is left alone, and
    // init prints how to load the new key.
    let other = TempDir::new().unwrap();
    let (other_key, other_pubkey) = init_vault(&other);
    let loaded = other.path().join("loaded.key");
    fs::write(&loaded, &other_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&loaded, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let elsewhere = "export MURK_KEY_FILE='/elsewhere/other.key'\n";

    for var in [None, Some("MURK_STRICT"), Some("MURK_AGENT")] {
        for dotenv in [false, true] {
            let dir = TempDir::new().unwrap();
            if dotenv {
                fs::write(dir.path().join(".env"), elsewhere).unwrap();
            }
            let mut cmd = init_second(&dir, "prod.murk", &["--separate-key"]);
            cmd.env("MURK_KEY_FILE", &loaded);
            if let Some(var) = var {
                cmd.env(var, "1");
            }
            let out = cmd.output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let case = format!("{var:?}, .env={dotenv}: {stderr}");
            assert!(out.status.success(), "{case}");
            assert!(stderr.contains("RECOVERY WORDS"), "{case}");
            let new_key = stored_key_path(dir.path());
            let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
            assert!(
                prod.contains(&pubkey_of(&fs::read_to_string(&new_key).unwrap())),
                "{case}"
            );
            assert!(!prod.contains(&other_pubkey), "{case}");
            let env = fs::read_to_string(dir.path().join(".env")).ok();
            let new_path = new_key.to_str().unwrap();
            match (var, dotenv) {
                (_, true) => {
                    assert_eq!(env.as_deref(), Some(elsewhere), "{case}");
                    assert_eq!(var.is_none(), stderr.contains(new_path), "{case}");
                }
                (None, false) => {
                    assert!(env.is_some_and(|e| e.contains(new_path)), "{case}");
                }
                (Some(_), false) => assert_eq!(env, None, "{case}"),
            }
            if var.is_some() {
                assert_no_key_store_path(&stderr, dir.path());
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn second_vault_init_never_reads_the_neighbours_stored_key() {
    // test.murk's stored key is corrupt and unreadable. init only checks
    // that it exists, so the question, --reuse-key and --separate-key all
    // work with the loaded copy. Reading it would fail or warn.
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    let elsewhere = TempDir::new().unwrap();
    let loaded = elsewhere.path().join("loaded.key");
    fs::write(&loaded, &before).unwrap();
    fs::set_permissions(&loaded, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&key_path, "not a key\n").unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o000)).unwrap();
    let loaded_pubkey = pubkey_of(&String::from_utf8(before).unwrap());

    let check = |out: &std::process::Output, uses_loaded: bool, case: &str| {
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{case}: {stderr}");
        assert!(
            !stderr.contains("warn") && !stderr.contains("skipped"),
            "{case}: {stderr}"
        );
        let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
        assert_eq!(prod.contains(&loaded_pubkey), uses_loaded, "{case}");
        fs::remove_file(dir.path().join("prod.murk")).unwrap();
    };
    let out = init_at_terminal(
        &dir,
        "prod.murk",
        &[],
        &[("MURK_KEY_FILE", loaded.as_os_str())],
        b"\nalice\n\x04",
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("choose [1]"));
    check(&out, true, "question");
    let out = init_second(&dir, "prod.murk", &["--reuse-key"])
        .env("MURK_KEY_FILE", &loaded)
        .output()
        .unwrap();
    check(&out, true, "--reuse-key");
    let out = init_second(&dir, "prod.murk", &["--separate-key"])
        .env("MURK_KEY_FILE", &loaded)
        .output()
        .unwrap();
    check(&out, false, "--separate-key");
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn second_vault_separate_key_leaves_dotenv_and_the_first_key_alone() {
    // With no key loaded, and with the first vault's key loaded.
    for loaded in [false, true] {
        let dir = TempDir::new().unwrap();
        let (key_path, before) = vault_with_stored_key(&dir);
        let env_before = fs::read(dir.path().join(".env")).unwrap();

        let mut cmd = init_second(&dir, "prod.murk", &["--separate-key"]);
        if loaded {
            cmd.env("MURK_KEY_FILE", &key_path);
        }
        cmd.assert().success().stderr(
            predicate::str::contains("RECOVERY WORDS")
                .and(predicate::str::contains(
                    "murk uses this key only when MURK_KEY_FILE names it",
                ))
                .and(predicate::str::contains("y/N").not()),
        );

        assert_eq!(fs::read(dir.path().join(".env")).unwrap(), env_before);
        assert_eq!(fs::read(&key_path).unwrap(), before, "first key changed");
        let keys = stored_keys(dir.path());
        assert_eq!(keys.len(), 2, "loaded={loaded}");
        let new_key = keys.iter().find(|k| **k != key_path).unwrap();
        #[cfg(unix)]
        assert_owner_only(new_key);
        let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
        assert!(prod.contains(&pubkey_of(&fs::read_to_string(new_key).unwrap())));
        assert!(!prod.contains(&pubkey_of(&String::from_utf8(before).unwrap())));
        murk_bin(dir.path())
            .args(["ls", "--vault", "prod.murk"])
            .current_dir(dir.path())
            .assert()
            .success();
        assert_get_works_with_the_pointer(&dir, &key_path);
    }
}

#[test]
fn second_vault_init_with_no_key_loaded_names_the_flags_and_reads_no_key() {
    // The first vault's key is stored but not loaded: init does not read it.
    // It says how to load it, or to make a separate key, and writes nothing.
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    let env_before = fs::read(dir.path().join(".env")).unwrap();

    for flags in [&[][..], &["--reuse-key"][..]] {
        init_second(&dir, "prod.murk", flags)
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("another vault in this directory (test.murk)")
                    .and(predicate::str::contains("init never reads a stored key"))
                    .and(predicate::str::contains(if cfg!(windows) {
                        "$env:MURK_KEY_FILE"
                    } else {
                        "source .env"
                    }))
                    .and(predicate::str::contains("--separate-key"))
                    .and(predicate::str::contains("choose").not()),
            );
        assert!(!dir.path().join("prod.murk").exists(), "{flags:?}");
        assert_eq!(stored_keys(dir.path()), vec![key_path.clone()]);
        assert_eq!(fs::read(&key_path).unwrap(), before);
        assert_eq!(fs::read(dir.path().join(".env")).unwrap(), env_before);
    }
}

#[test]
fn second_vault_init_in_strict_mode_never_reuses_and_prints_no_key_path() {
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    let env_before = fs::read(dir.path().join(".env")).unwrap();

    for var in ["MURK_AGENT", "MURK_STRICT"] {
        for flags in [&[][..], &["--reuse-key"][..]] {
            let out = init_second(&dir, "prod.murk", flags)
                .env(var, "1")
                .assert()
                .failure()
                .stderr(
                    predicate::str::contains("init never reads a stored key")
                        .and(predicate::str::contains("the user must load it")),
                );
            assert_no_key_store_path(
                &String::from_utf8_lossy(&out.get_output().stderr),
                dir.path(),
            );
            assert!(!dir.path().join("prod.murk").exists(), "{var} {flags:?}");
            assert_eq!(stored_keys(dir.path()), vec![key_path.clone()]);
        }
    }

    // A separate key is allowed; it is not the operator's stored key.
    let out = init_second(&dir, "prod.murk", &["--separate-key"])
        .env("MURK_AGENT", "1")
        .assert()
        .success();
    assert_no_key_store_path(
        &String::from_utf8_lossy(&out.get_output().stderr),
        dir.path(),
    );
    assert_eq!(fs::read(&key_path).unwrap(), before);
    assert_eq!(fs::read(dir.path().join(".env")).unwrap(), env_before);
    let prod = fs::read_to_string(dir.path().join("prod.murk")).unwrap();
    assert!(!prod.contains(&pubkey_of(&String::from_utf8(before).unwrap())));
}

#[test]
fn second_vault_init_never_replaces_a_key_stored_for_it() {
    // prod.murk already has its own stored key (another identity). Whatever
    // the flag, init neither reads nor replaces it: with no key loaded it
    // stops, and with that key loaded it uses it.
    let dir = TempDir::new().unwrap();
    let (test_key, _) = vault_with_stored_key(&dir);
    init_second(&dir, "prod.murk", &["--separate-key"])
        .assert()
        .success();
    let snapshot = || -> Vec<_> {
        stored_keys(dir.path())
            .into_iter()
            .map(|k| {
                let bytes = fs::read(&k).unwrap();
                (k, bytes)
            })
            .collect()
    };
    let keys_before = snapshot();
    assert_eq!(keys_before.len(), 2);
    let prod_path = keys_before
        .iter()
        .map(|(k, _)| k.clone())
        .find(|k| *k != test_key)
        .unwrap();

    for flags in [&["--reuse-key"][..], &["--separate-key"][..], &[][..]] {
        fs::remove_file(dir.path().join("prod.murk")).unwrap();
        init_second(&dir, "prod.murk", flags)
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("your key for this vault is stored, but it is not loaded")
                    .and(predicate::str::contains("RECOVERY WORDS").not()),
            );
        assert!(!dir.path().join("prod.murk").exists(), "{flags:?}");
        assert_eq!(snapshot(), keys_before, "{flags:?}: a stored key changed");

        init_second(&dir, "prod.murk", flags)
            .env("MURK_KEY_FILE", &prod_path)
            .assert()
            .success()
            .stderr(
                predicate::str::contains("using existing key")
                    .and(predicate::str::contains("RECOVERY WORDS").not()),
            );
        assert_eq!(snapshot(), keys_before, "{flags:?}: a stored key changed");
    }
}

#[test]
fn reuse_key_with_nothing_to_reuse_does_not_make_a_new_key() {
    let dir = TempDir::new().unwrap();
    init_second(&dir, "prod.murk", &["--reuse-key"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--reuse-key"));
    assert!(stored_keys(dir.path()).is_empty());
    assert!(!dir.path().join("prod.murk").exists());
}

/// The key-store path `murk init --vault <vault>` (outside strict mode)
/// reports on its "key saved to" line.
fn saved_key_path(stderr: &[u8]) -> std::path::PathBuf {
    let stderr = String::from_utf8_lossy(stderr);
    let line = stderr
        .lines()
        .find_map(|l| {
            l.split_once("key saved to ")
                .map(|(_, p)| p.trim().to_string())
        })
        .unwrap_or_else(|| panic!("no key path in: {stderr}"));
    std::path::PathBuf::from(line)
}

#[cfg(unix)]
#[test]
fn a_symlinked_vault_is_not_offered_as_a_neighbour() {
    // prod.murk has a stored key, but the file in this directory is now a
    // symlink: only regular files count, so there is nothing to reuse.
    let dir = TempDir::new().unwrap();
    init_second(&dir, "prod.murk", &[]).assert().success();
    fs::rename(dir.path().join("prod.murk"), dir.path().join("vault.json")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("vault.json"), dir.path().join("prod.murk"))
        .unwrap();

    init_second(&dir, "staging.murk", &["--reuse-key"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no other vault next to"));
    assert!(!dir.path().join("staging.murk").exists());
    assert_eq!(stored_keys(dir.path()).len(), 1);
}

#[cfg(unix)]
#[test]
fn strict_separate_key_over_a_symlink_prints_no_key_store_path() {
    let dir = TempDir::new().unwrap();
    vault_with_stored_key(&dir);
    // Learn where staging.murk's key goes, then plant a dangling symlink there.
    let out = init_second(&dir, "staging.murk", &["--separate-key"])
        .assert()
        .success();
    let key_path = saved_key_path(&out.get_output().stderr);
    fs::remove_file(&key_path).unwrap();
    fs::remove_file(dir.path().join("staging.murk")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &key_path).unwrap();

    // Something is at the key path: init stops there, without following it.
    let out = init_second(&dir, "staging.murk", &["--separate-key"])
        .env("MURK_AGENT", "1")
        .assert()
        .failure()
        .stderr(predicate::str::contains("stored on this machine"));
    assert_no_key_store_path(
        &String::from_utf8_lossy(&out.get_output().stderr),
        dir.path(),
    );
    assert!(key_path.is_symlink(), "the symlink was replaced");
    assert!(!dir.path().join("nowhere").exists());
}

#[test]
fn init_never_replaces_a_key_stored_while_it_waits_for_the_name() {
    // Another init stores a key for this vault while this one waits at the
    // name prompt: the exclusive create refuses, and that key survives.
    use std::io::{Read, Write};
    use std::process::Stdio;

    let dir = TempDir::new().unwrap();
    let out = init_second(&dir, "prod.murk", &[]).assert().success();
    let key_path = saved_key_path(&out.get_output().stderr);
    for file in [
        &key_path,
        &dir.path().join("prod.murk"),
        &dir.path().join(".env"),
    ] {
        fs::remove_file(file).unwrap();
    }

    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("murk"));
    for var in MURK_CONTEXT_VARS {
        cmd.env_remove(var);
    }
    let mut child = cmd
        .args(["init", "--vault", "prod.murk"])
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !String::from_utf8_lossy(&seen).contains("Enter your name") {
        assert_eq!(stderr.read(&mut byte).unwrap(), 1, "init exited early");
        seen.push(byte[0]);
    }
    fs::write(&key_path, "planted\n").unwrap();
    child.stdin.take().unwrap().write_all(b"alice\n").unwrap();
    stderr.read_to_end(&mut seen).unwrap();
    let status = child.wait().unwrap();
    let stderr = String::from_utf8_lossy(&seen);

    assert!(!status.success(), "init replaced the key: {stderr}");
    assert!(stderr.contains("already stored"), "{stderr}");
    assert_eq!(fs::read(&key_path).unwrap(), b"planted\n");
    assert!(!dir.path().join("prod.murk").exists());
}

#[test]
fn strict_init_writes_no_key_store_path_to_dotenv_or_stderr() {
    // A new key under MURK_AGENT: stored, but .env is not written.
    let dir = TempDir::new().unwrap();
    let out = init_second(&dir, "test.murk", &[])
        .env("MURK_AGENT", "1")
        .assert()
        .success()
        .stderr(predicate::str::contains(".env not written"));
    assert_no_key_store_path(
        &String::from_utf8_lossy(&out.get_output().stderr),
        dir.path(),
    );
    assert!(!dir.path().join(".env").exists(), "strict init wrote .env");
    let keys = stored_keys(dir.path());
    assert_eq!(keys.len(), 1);

    // MURK_KEY_FILE pointing into the key store: used, its path not printed.
    for var in ["MURK_AGENT", "MURK_STRICT"] {
        let out = murk_bin(dir.path())
            .args(["init", "--vault", "test.murk"])
            .current_dir(dir.path())
            .env(var, "1")
            .env("MURK_KEY_FILE", &keys[0])
            .assert()
            .success()
            .stderr(predicate::str::contains(
                "using existing key from MURK_KEY_FILE",
            ));
        assert_no_key_store_path(
            &String::from_utf8_lossy(&out.get_output().stderr),
            dir.path(),
        );
        assert!(!dir.path().join(".env").exists(), "{var}: .env written");
    }
}

// ── add / get ──

#[test]
fn add_and_get_secret() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://localhost/mydb\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["get", "DB_URL", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("postgres://localhost/mydb"));
}

#[test]
fn get_missing_key_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["get", "NONEXISTENT", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("key not found"));
}

#[test]
fn add_overwrites_existing_value() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("old_value\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("new_value\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["get", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("new_value"));
}

// ── generate ──

#[test]
fn generate_creates_secret() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["generate", "SESSION_SECRET", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("generated SESSION_SECRET"));

    // Verify the secret exists and has a non-empty value.
    murk(&dir, &key)
        .args(["get", "SESSION_SECRET", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::is_empty().not());
}

#[test]
fn generate_hex_output() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "generate",
            "HEX_KEY",
            "--hex",
            "--length",
            "16",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    let output = murk(&dir, &key)
        .args(["get", "HEX_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let value = String::from_utf8(output).unwrap();
    // 16 bytes = 32 hex chars
    assert_eq!(value.trim().len(), 32);
    assert!(value.trim().chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn generate_custom_length() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "generate",
            "LONG_KEY",
            "--length",
            "64",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    let output = murk(&dir, &key)
        .args(["get", "LONG_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let value = String::from_utf8(output).unwrap();
    // 64 bytes base64url no pad = 86 chars
    assert_eq!(value.trim().len(), 86);
}

#[test]
fn generate_with_desc_and_tag() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "generate",
            "API_TOKEN",
            "--desc",
            "Auto-generated token",
            "--tag",
            "api",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    murk(&dir, &key)
        .args(["ls", "--tag", "api", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("API_TOKEN"));
}

#[test]
fn generate_invalid_key_name_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["generate", "invalid-key!", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid key name"));
}

#[test]
fn generate_overwrites_existing() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["generate", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success();

    let first = murk(&dir, &key)
        .args(["get", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    murk(&dir, &key)
        .args(["generate", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success();

    let second = murk(&dir, &key)
        .args(["get", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    assert_ne!(
        first, second,
        "regenerating should produce a different value"
    );
}

// ── rotate ──

#[test]
fn rotate_single_key() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("old_secret\n")
        .assert()
        .success();

    let before = murk(&dir, &key)
        .args(["get", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    murk(&dir, &key)
        .args(["rotate", "TOKEN", "--vault", "test.murk"])
        .write_stdin("new_secret\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("rotated TOKEN"));

    let after = murk(&dir, &key)
        .args(["get", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    assert_ne!(before, after);
    assert!(String::from_utf8(after).unwrap().contains("new_secret"));
}

#[test]
fn rotate_generate() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("old_secret\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["rotate", "TOKEN", "--generate", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("rotated TOKEN"));

    let after = murk(&dir, &key)
        .args(["get", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let value = String::from_utf8(after).unwrap();
    assert!(!value.contains("old_secret"));
    assert!(!value.trim().is_empty());
}

#[test]
fn rotate_all_single_secret() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("old_val\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["rotate", "--all", "--vault", "test.murk"])
        .write_stdin("new_val\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("rotated TOKEN"));

    let after = String::from_utf8(
        murk(&dir, &key)
            .args(["get", "TOKEN", "--vault", "test.murk"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert!(after.contains("new_val"));
}

#[test]
fn rotate_all_generate_rejected() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["rotate", "--all", "--generate", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--generate cannot be used with --all",
        ));
}

#[test]
fn rotate_missing_key_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["rotate", "NONEXISTENT", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not found"));
}

#[test]
fn rotate_no_key_no_all_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["rotate", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("specify a key name or use --all"));
}

// ── scoped (mote) secrets ──

#[test]
fn scoped_secret_overrides_shared() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Add shared value.
    murk(&dir, &key)
        .args(["add", "API_KEY", "--vault", "test.murk"])
        .write_stdin("shared_key\n")
        .assert()
        .success();

    // Add scoped override.
    murk(&dir, &key)
        .args(["add", "API_KEY", "--scoped", "--vault", "test.murk"])
        .write_stdin("my_personal_key\n")
        .assert()
        .success();

    // Get should return scoped override.
    murk(&dir, &key)
        .args(["get", "API_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("my_personal_key"));
}

#[test]
fn scoped_only_secret_persists_across_save() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Add scoped-only value (no shared value for this key).
    murk(&dir, &key)
        .args(["add", "PERSONAL_TOKEN", "--scoped", "--vault", "test.murk"])
        .write_stdin("my_token\n")
        .assert()
        .success();

    // Verify it exists.
    murk(&dir, &key)
        .args(["get", "PERSONAL_TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("my_token"));

    // Add another key to force a save cycle.
    murk(&dir, &key)
        .args(["add", "OTHER", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    // Scoped-only key must still be retrievable.
    murk(&dir, &key)
        .args(["get", "PERSONAL_TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("my_token"));

    // It should appear in ls.
    murk(&dir, &key)
        .args(["ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("PERSONAL_TOKEN"));
}

// ── rm ──

#[test]
fn rm_removes_secret() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TEMP", "--vault", "test.murk"])
        .write_stdin("deleteme\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["rm", "TEMP", "--vault", "test.murk"])
        .assert()
        .success();

    murk(&dir, &key)
        .args(["get", "TEMP", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("key not found"));
}

// ── ls ──

#[test]
fn ls_lists_key_names() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "ALPHA", "--vault", "test.murk"])
        .write_stdin("a\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "BRAVO", "--vault", "test.murk"])
        .write_stdin("b\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ALPHA").and(predicate::str::contains("BRAVO")));
}

#[test]
fn ls_works_without_murk_key() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "SECRET", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    // ls reads header only — no MURK_KEY needed.
    murk_bin(dir.path())
        .args(["ls", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("SECRET"));
}

// ── describe ──

#[test]
fn describe_adds_description() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://localhost/db\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "describe",
            "DB_URL",
            "PostgreSQL connection string",
            "--example",
            "postgres://user:pass@host/db",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // info should show the description.
    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("PostgreSQL connection string")
                .and(predicate::str::contains("postgres://user:pass@host/db")),
        );
}

// ── info ──

#[test]
fn info_works_without_murk_key() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("secret\n")
        .assert()
        .success();

    // info reads header only — works without key.
    murk_bin(dir.path())
        .args(["info", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("TOKEN"));
}

/// The first line of `murk info` stdout. `no_color` sets NO_COLOR=1, otherwise
/// CLICOLOR_FORCE=1 forces color on the piped output.
fn info_first_line(dir: &TempDir, colorterm: Option<&str>, no_color: bool) -> String {
    let mut cmd = murk_bin(dir.path());
    cmd.args(["info", "--vault", "test.murk"])
        .current_dir(dir.path());
    if no_color {
        cmd.env("NO_COLOR", "1").env_remove("CLICOLOR_FORCE");
    } else {
        cmd.env("CLICOLOR_FORCE", "1").env_remove("NO_COLOR");
    }
    match colorterm {
        Some(v) => cmd.env("COLORTERM", v),
        None => cmd.env_remove("COLORTERM"),
    };
    let out = cmd.assert().success().get_output().stdout.clone();
    let text = String::from_utf8(out).unwrap();
    text.lines().next().unwrap().to_string()
}

#[test]
fn info_nameplate_is_brand_purple_whatever_colorterm_says() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);

    // #8760FF as a bold 24-bit foreground where COLORTERM allows it.
    for colorterm in ["truecolor", "24bit"] {
        let line = info_first_line(&dir, Some(colorterm), false);
        assert!(
            line.contains("\u{1b}[1;38;2;135;96;255m") && line.ends_with("\u{1b}[0m"),
            "COLORTERM={colorterm:?}: {line:?}"
        );
    }

    // Otherwise the nearest 256-colour entry (99, #875FFF), never the bright
    // blue (SGR 94) that `colored` alone would print.
    for colorterm in [None, Some("")] {
        let line = info_first_line(&dir, colorterm, false);
        assert!(
            line.contains("\u{1b}[1;38;5;99m") && line.ends_with("\u{1b}[0m"),
            "COLORTERM={colorterm:?}: {line:?}"
        );
    }

    // NO_COLOR still removes every escape.
    let plain = info_first_line(&dir, None, true);
    assert!(!plain.contains('\u{1b}'), "{plain:?}");
}

// ── export ──

#[test]
fn export_produces_shell_statements() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "FOO", "--vault", "test.murk"])
        .write_stdin("bar\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "BAZ", "--vault", "test.murk"])
        .write_stdin("qux\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("export FOO='bar'")
                .and(predicate::str::contains("export BAZ='qux'")),
        );
}

/// Run murk with the hermetic test env and stdout redirected to a real file.
/// assert_cmd captures stdout through a pipe, so this is the only way to
/// exercise the regular-file stdout path that strict mode refuses.
#[cfg(unix)]
fn run_with_stdout_file(
    dir: &TempDir,
    key: &str,
    args: &[&str],
    out_file: &std::path::Path,
) -> std::process::ExitStatus {
    let file = fs::File::create(out_file).unwrap();
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("murk"));
    for var in MURK_CONTEXT_VARS {
        cmd.env_remove(var);
    }
    cmd.args(args)
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("MURK_KEY", key)
        .env("MURK_STRICT", "1")
        .stdout(file)
        .status()
        .unwrap()
}

#[cfg(unix)]
#[test]
fn export_strict_refuses_file_redirect() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("sekret\n")
        .assert()
        .success();

    let leak = dir.path().join("leak.env");
    let status = run_with_stdout_file(&dir, &key, &["export", "--vault", "test.murk"], &leak);
    assert!(!status.success(), "strict export to a file should fail");
    assert_eq!(
        fs::read_to_string(&leak).unwrap(),
        "",
        "secrets leaked to the file"
    );
}

#[test]
fn export_strict_allows_pipe() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("sekret\n")
        .assert()
        .success();

    // assert_cmd captures stdout via a pipe — the direnv flow must still work.
    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .env("MURK_STRICT", "1")
        .assert()
        .success()
        .stdout(predicate::str::contains("export TOKEN='sekret'"));
}

#[cfg(unix)]
#[test]
fn get_strict_refuses_file_redirect() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("sekret\n")
        .assert()
        .success();

    let leak = dir.path().join("tok.txt");
    let status = run_with_stdout_file(&dir, &key, &["get", "TOKEN", "--vault", "test.murk"], &leak);
    assert!(!status.success(), "strict get to a file should fail");
    assert_eq!(
        fs::read_to_string(&leak).unwrap(),
        "",
        "secret leaked to the file"
    );
}

#[test]
fn export_merges_scoped_overrides() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "KEY", "--vault", "test.murk"])
        .write_stdin("shared_val\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "KEY", "--scoped", "--vault", "test.murk"])
        .write_stdin("scoped_val\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("export KEY='scoped_val'"));
}

#[test]
fn export_escapes_single_quotes() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "QUOTED", "--vault", "test.murk"])
        .write_stdin("it's a test\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("export QUOTED='it'\\''s a test'"));
}

// ── exec ──

#[test]
fn exec_injects_secrets() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "MY_SECRET", "--vault", "test.murk"])
        .write_stdin("hunter2\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["exec", "--vault", "test.murk", "--", "env"])
        .assert()
        .success()
        .stdout(predicate::str::contains("MY_SECRET=hunter2"));
}

#[test]
fn exec_filters_by_tag() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_PASS", "--tag", "db", "--vault", "test.murk"])
        .write_stdin("secret\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "API_KEY", "--tag", "api", "--vault", "test.murk"])
        .write_stdin("abc123\n")
        .assert()
        .success();

    let output = murk(&dir, &key)
        .args(["exec", "--tag", "db", "--vault", "test.murk", "--", "env"])
        .assert()
        .success();

    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("DB_PASS=secret"));
    assert!(!stdout.contains("API_KEY=abc123"));
}

#[test]
fn exec_propagates_exit_code() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "KEY", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["exec", "--vault", "test.murk", "--", "false"])
        .assert()
        .failure();
}

#[test]
fn exec_without_vault_fails() {
    let dir = TempDir::new().unwrap();

    murk(&dir, "AGE-SECRET-KEY-1DUMMY")
        .args(["exec", "--vault", "nonexistent.murk", "--", "env"])
        .assert()
        .failure();
}

#[test]
fn exec_rejects_nul_byte_in_secret_value() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "NUL_KEY", "--vault", "test.murk"])
        .write_stdin("before\0after\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "exec",
            "--only",
            "NUL_KEY",
            "--vault",
            "test.murk",
            "--",
            "echo",
            "hi",
        ])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("cannot be injected as an environment variable")
                .and(predicate::str::contains("panicked").not()),
        );
}

// ── recover ──

#[test]
fn recover_shows_phrase() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    let output = murk(&dir, &key).args(["recover"]).assert().success();

    // Recovery phrase is 24 words on stdout.
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    let word_count = stdout.split_whitespace().count();
    assert_eq!(
        word_count, 24,
        "recovery phrase should be 24 words, got {word_count}"
    );
}

#[test]
fn recover_without_key_fails() {
    let dir = TempDir::new().unwrap();
    murk_bin(dir.path())
        .args(["recover"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("no key configured"));
}

// ── circle ──

#[test]
fn recipients_lists_creator() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    murk(&dir, &key)
        .args(["circle", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("testuser").and(predicate::str::contains("◆")));
}

#[test]
fn recipients_works_without_murk_key() {
    let dir = TempDir::new().unwrap();
    let (_key, _pubkey) = init_vault(&dir);

    // Without MURK_KEY env var, key is still resolved via key file.
    // Should succeed and show recipient info.
    murk_bin(dir.path())
        .args(["circle", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success();
}

// ── authorize / revoke ──

#[test]
fn authorize_adds_recipient() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Generate a second keypair to authorize.
    let second_identity = murk_cli::crypto::generate_age_identity();
    let second_pubkey = second_identity.to_public().to_string();

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &second_pubkey,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("authorized bob"));

    murk(&dir, &key)
        .args(["circle", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bob"));
}

#[test]
fn authorize_duplicate_fails() {
    let dir = TempDir::new().unwrap();
    let (key, pubkey) = init_vault(&dir);

    murk(&dir, &key)
        .args(["circle", "authorize", &pubkey, "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already a recipient"));
}

#[test]
fn authorize_invalid_key_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            "not-a-real-key",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid public key"));
}

#[test]
fn revoke_removes_recipient() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    let second_identity = murk_cli::crypto::generate_age_identity();
    let second_pubkey = second_identity.to_public().to_string();

    // Authorize then revoke.
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &second_pubkey,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    murk(&dir, &key)
        .args(["circle", "revoke", "bob", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("removed"))
        .stderr(predicate::str::contains("bob"));

    // Should no longer appear in recipients.
    murk(&dir, &key)
        .args(["circle", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains(&second_pubkey).not());
}

#[test]
fn revoke_by_pubkey_works() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    let second_identity = murk_cli::crypto::generate_age_identity();
    let second_pubkey = second_identity.to_public().to_string();

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &second_pubkey,
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Revoke by pubkey instead of name.
    murk(&dir, &key)
        .args(["circle", "revoke", &second_pubkey, "--vault", "test.murk"])
        .assert()
        .success();

    murk(&dir, &key)
        .args(["circle", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains(&second_pubkey).not());
}

#[test]
fn revoke_unknown_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["circle", "revoke", "nobody", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("recipient not found"));
}

#[test]
fn revoke_rotate_rotates_exposed_secrets() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // A shared secret bob can read.
    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("old_value\n")
        .assert()
        .success();

    let second_pubkey = murk_cli::crypto::generate_age_identity()
        .to_public()
        .to_string();
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &second_pubkey,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Revoke with --rotate; the piped line is the new value for TOKEN.
    murk(&dir, &key)
        .args([
            "circle",
            "revoke",
            "bob",
            "--rotate",
            "--vault",
            "test.murk",
        ])
        .write_stdin("new_value\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("rotated TOKEN"));

    // The secret now decrypts to the rotated value.
    murk(&dir, &key)
        .args(["get", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("new_value"));
}

#[test]
fn revoke_without_rotate_keeps_value() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("old_value\n")
        .assert()
        .success();

    let second_pubkey = murk_cli::crypto::generate_age_identity()
        .to_public()
        .to_string();
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &second_pubkey,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // No --rotate and non-TTY stdin: prints the hint, leaves the value untouched.
    murk(&dir, &key)
        .args(["circle", "revoke", "bob", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("rotate --all"));

    murk(&dir, &key)
        .args(["get", "TOKEN", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("old_value"));
}

#[test]
fn revoke_marks_keys_for_rotation_until_rotated() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("old_value\n")
        .assert()
        .success();

    let second_pubkey = murk_cli::crypto::generate_age_identity()
        .to_public()
        .to_string();
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &second_pubkey,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Deferring rotation on revoke records the obligation durably.
    murk(&dir, &key)
        .args(["circle", "revoke", "bob", "--vault", "test.murk"])
        .assert()
        .success();

    // doctor surfaces it across sessions (no key needed for the schema read).
    murk(&dir, &key)
        .args(["doctor", "--vault", "test.murk"])
        .assert()
        .stderr(predicate::str::contains(
            "TOKEN not rotated since a recipient was revoked",
        ));

    // Rotating the value clears the marker — doctor no longer flags it.
    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("new_value\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["doctor", "--vault", "test.murk"])
        .assert()
        .stderr(predicate::str::contains("not rotated since a recipient was revoked").not());
}

// ── no MURK_KEY scenarios ──

/// With the key stored by `murk init` but neither key variable set, every
/// command that needs a key fails closed, whatever the stored key could do.
#[test]
fn add_without_key_fails() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);

    murk_bin(dir.path())
        .args(["add", "X", "--vault", "test.murk"])
        .write_stdin("Y\n")
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("no key configured"));
}

#[test]
fn get_without_key_fails() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);

    murk_bin(dir.path())
        .args(["get", "X", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("no key configured"));
}

#[test]
fn export_without_key_fails() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);

    murk_bin(dir.path())
        .args(["export", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("no key configured"));
}

/// Assert a fatal error renders as one short summary line plus `hint` lines,
/// none of which wraps on an 80-column terminal.
///
/// Both key-resolution errors used to be single sentences of ~330 and ~85
/// characters, which wrapped mid-word — including on camera in the demo GIFs.
fn assert_narrow_error(stderr: &str, summary: &str) {
    let lines: Vec<&str> = stderr.lines().collect();

    assert!(
        lines[0].contains(summary),
        "the summary must be the first line, got: {stderr}"
    );
    assert!(
        lines.len() > 1,
        "the guidance must survive as hints, got: {stderr}"
    );
    assert!(
        lines
            .iter()
            .skip(1)
            .all(|l| l.trim_start().starts_with("hint")),
        "every line after the summary must be a hint, got: {stderr}"
    );
    // Counted in characters, not bytes: the hints contain an em dash.
    for line in &lines {
        assert!(
            line.chars().count() <= 80,
            "line exceeds an 80-column terminal ({} cols): {line}",
            line.chars().count()
        );
    }
}

#[test]
fn key_not_set_error_fits_a_narrow_terminal() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);

    let assertion = murk_bin(dir.path())
        .args(["get", "X", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .failure();
    let stderr = String::from_utf8(assertion.get_output().stderr.clone()).unwrap();

    assert_narrow_error(&stderr, "no key configured");
}

/// The line `murk init` prints to load a stored key in this shell.
const LOAD_LINE: &str = if cfg!(windows) {
    "$env:MURK_KEY_FILE = '"
} else {
    "export MURK_KEY_FILE='"
};

#[test]
fn init_stops_at_an_unloaded_key_in_narrow_lines() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);
    fs::remove_file(dir.path().join(".env")).unwrap();

    for strict in [false, true] {
        let mut cmd = murk_bin(dir.path());
        cmd.args(["init", "--vault", "test.murk"])
            .current_dir(dir.path());
        if strict {
            cmd.env("MURK_STRICT", "1");
        }
        let stderr = String::from_utf8(cmd.assert().failure().get_output().stderr.clone()).unwrap();
        // In a plain shell init first restores .env and prints the export
        // line; the error itself is the last block.
        let error = &stderr[stderr.find('✕').unwrap()..];
        assert_narrow_error(error, "is stored");
    }
}

#[test]
fn invalid_key_error_fits_a_narrow_terminal() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);
    let fake_home = TempDir::new().unwrap();

    let assertion = murk_bin(fake_home.path())
        .args(["get", "X", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY", "definitely-not-a-key")
        .assert()
        .failure();
    let stderr = String::from_utf8(assertion.get_output().stderr.clone()).unwrap();

    assert_narrow_error(&stderr, "invalid key");
}

// ── no vault file scenarios ──

#[test]
fn get_missing_vault_fails() {
    let dir = TempDir::new().unwrap();

    murk_bin(dir.path())
        .args(["get", "X", "--vault", "nonexistent.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY", "AGE-SECRET-KEY-1DUMMY")
        .assert()
        .failure();
}

#[test]
fn ls_missing_vault_fails() {
    let dir = TempDir::new().unwrap();

    murk_bin(dir.path())
        .args(["ls", "--vault", "nonexistent.murk"])
        .current_dir(dir.path())
        .assert()
        .failure();
}

// ── multi-recipient workflow ──

#[test]
fn authorized_recipient_can_decrypt() {
    let dir = TempDir::new().unwrap();
    let (key_a, _) = init_vault(&dir);

    // Add a secret.
    murk(&dir, &key_a)
        .args(["add", "SHARED_SECRET", "--vault", "test.murk"])
        .write_stdin("hello_world\n")
        .assert()
        .success();

    // Generate second identity and authorize.
    let id_b = murk_cli::crypto::generate_age_identity();
    let pk_b = id_b.to_public().to_string();
    let key_b = {
        use age::secrecy::ExposeSecret;
        id_b.to_string().expose_secret().to_string()
    };

    murk(&dir, &key_a)
        .args([
            "circle",
            "authorize",
            &pk_b,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Bob should be able to decrypt the shared secret.
    murk(&dir, &key_b)
        .args(["get", "SHARED_SECRET", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("hello_world"));
}

// ── tagging ──

#[test]
fn add_with_tag() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--tag", "db", "--vault", "test.murk"])
        .write_stdin("postgres://localhost/db\n")
        .assert()
        .success();

    // info should show the tag.
    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[db]"));
}

#[test]
fn add_with_multiple_tags() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "add",
            "DB_URL",
            "--tag",
            "db",
            "--tag",
            "backend",
            "--vault",
            "test.murk",
        ])
        .write_stdin("postgres://localhost/db\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[db, backend]"));
}

#[test]
fn add_merges_tags_on_existing_key() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--tag", "db", "--vault", "test.murk"])
        .write_stdin("v1\n")
        .assert()
        .success();

    // Update value and add another tag.
    murk(&dir, &key)
        .args(["add", "DB_URL", "--tag", "backend", "--vault", "test.murk"])
        .write_stdin("v2\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[db, backend]"));
}

#[test]
fn describe_sets_tags() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("secret\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "describe",
            "TOKEN",
            "API token",
            "--tag",
            "auth",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[auth]"));
}

#[test]
fn describe_replaces_tags() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--tag", "old", "--vault", "test.murk"])
        .write_stdin("secret\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "describe",
            "TOKEN",
            "API token",
            "--tag",
            "new",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[new]").and(predicate::str::contains("[old]").not()));
}

#[test]
fn ls_filters_by_tag() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--tag", "db", "--vault", "test.murk"])
        .write_stdin("postgres://localhost/db\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "API_KEY", "--tag", "api", "--vault", "test.murk"])
        .write_stdin("sk-123\n")
        .assert()
        .success();

    // Filter by "db" tag — should only show DB_URL.
    murk(&dir, &key)
        .args(["ls", "--tag", "db", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("DB_URL").and(predicate::str::contains("API_KEY").not()));
}

#[test]
fn export_filters_by_tag() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--tag", "db", "--vault", "test.murk"])
        .write_stdin("postgres://localhost/db\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "API_KEY", "--tag", "api", "--vault", "test.murk"])
        .write_stdin("sk-123\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "UNTAGGED", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    // Export with --tag db — only DB_URL.
    murk(&dir, &key)
        .args(["export", "--tag", "db", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("export DB_URL=")
                .and(predicate::str::contains("API_KEY").not())
                .and(predicate::str::contains("UNTAGGED").not()),
        );
}

#[test]
fn export_without_tag_exports_all() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--tag", "db", "--vault", "test.murk"])
        .write_stdin("postgres://localhost/db\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "UNTAGGED", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    // Export without --tag — should get everything.
    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("export DB_URL=")
                .and(predicate::str::contains("export UNTAGGED=")),
        );
}

#[test]
fn info_filters_by_tag() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--tag", "db", "--vault", "test.murk"])
        .write_stdin("postgres://localhost/db\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "API_KEY", "--tag", "api", "--vault", "test.murk"])
        .write_stdin("sk-123\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["info", "--tag", "api", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("API_KEY").and(predicate::str::contains("DB_URL").not()));
}

// ── end-to-end workflow ──

#[test]
fn full_lifecycle() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    // Add secrets.
    murk(&dir, &key)
        .args(["add", "DB_HOST", "--vault", "test.murk"])
        .write_stdin("localhost\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "DB_PASS", "--vault", "test.murk"])
        .write_stdin("hunter2\n")
        .assert()
        .success();

    // Describe.
    murk(&dir, &key)
        .args([
            "describe",
            "DB_HOST",
            "Database hostname",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // List.
    murk(&dir, &key)
        .args(["ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("DB_HOST").and(predicate::str::contains("DB_PASS")));

    // Get.
    murk(&dir, &key)
        .args(["get", "DB_PASS", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("hunter2"));

    // Export.
    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("export DB_HOST='localhost'")
                .and(predicate::str::contains("export DB_PASS='hunter2'")),
        );

    // Remove one.
    murk(&dir, &key)
        .args(["rm", "DB_PASS", "--vault", "test.murk"])
        .assert()
        .success();

    // Should be gone.
    murk(&dir, &key)
        .args(["get", "DB_PASS", "--vault", "test.murk"])
        .assert()
        .failure();

    // But other key still there.
    murk(&dir, &key)
        .args(["get", "DB_HOST", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("localhost"));
}

// ── stdin support ──

#[test]
fn add_via_stdin_pipe() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    // Pipe value via stdin (omit value argument).
    murk(&dir, &key)
        .args(["add", "PIPED_SECRET", "--vault", "test.murk"])
        .write_stdin("s3cr3t-from-pipe\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["get", "PIPED_SECRET", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("s3cr3t-from-pipe"));
}

#[test]
fn add_via_stdin_empty_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    // Empty stdin should fail.
    murk(&dir, &key)
        .args(["add", "EMPTY", "--vault", "test.murk"])
        .write_stdin("")
        .assert()
        .failure()
        .stderr(predicate::str::contains("empty value"));
}

// ── env (direnv) ──

#[test]
fn env_creates_envrc() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    murk(&dir, &key)
        .args(["env", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("created .envrc"));

    let envrc = fs::read_to_string(dir.path().join(".envrc")).unwrap();
    assert!(envrc.contains("murk export"));
}

#[test]
fn env_appends_to_existing() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    fs::write(dir.path().join(".envrc"), "# existing config\n").unwrap();

    murk(&dir, &key)
        .args(["env", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("appended"));

    let envrc = fs::read_to_string(dir.path().join(".envrc")).unwrap();
    assert!(envrc.contains("# existing config"));
    assert!(envrc.contains("murk export"));
}

#[test]
fn env_skips_if_present() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    fs::write(
        dir.path().join(".envrc"),
        "eval \"$(murk export --vault test.murk)\"\n",
    )
    .unwrap();

    murk(&dir, &key)
        .args(["env", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("already contains"));
}

// ── diff ──

#[test]
fn diff_shows_no_changes() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    // Initialize git repo and commit the vault.
    std::process::Command::new("git")
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    std::process::Command::new("git")
        .args(["add", "test.murk"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    std::process::Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(dir.path())
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@test.com")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@test.com")
        .output()
        .unwrap();

    // No changes since commit — should say "no changes".
    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("no changes"));
}

/// `murk salvage` and `murk add --salvaged-from` read revisions of a
/// post-quantum vault only: on a 3.x vault each refuses and changes nothing.
#[test]
fn salvage_refuses_a_3x_vault() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);
    let vault_path = dir.path().join("test.murk");
    let before = fs::read(&vault_path).unwrap();
    murk(&dir, &key)
        .args(["salvage", "HEAD", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("for post-quantum vaults"));
    murk(&dir, &key)
        .args([
            "add",
            "KEY",
            "--salvaged-from",
            "0123456789abcdef0123456789abcdef01234567",
            "--group",
            "everyone",
            "--vault",
            "test.murk",
        ])
        .write_stdin("value")
        .assert()
        .failure()
        .stderr(predicate::str::contains("for post-quantum vaults"));
    assert_eq!(fs::read(&vault_path).unwrap(), before);
}

#[test]
fn diff_rejects_invalid_vault_in_git_history() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);
    let vault_path = dir.path().join("test.murk");
    let good = fs::read_to_string(&vault_path).unwrap();

    // Commit a hostile revision: a key name that would be a shell injection
    // vector if exported.
    let mut bad: serde_json::Value = serde_json::from_str(&good).unwrap();
    bad["schema"]["X;rm -rf ~"] = serde_json::json!({"description": ""});
    fs::write(&vault_path, bad.to_string()).unwrap();
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(args)
            .current_dir(dir.path())
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@test.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@test.com")
            .output()
            .unwrap();
    };
    git(&["init"]);
    git(&["add", "test.murk"]);
    git(&["commit", "-m", "hostile"]);
    fs::write(&vault_path, &good).unwrap();

    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("parsing vault at HEAD").and(predicate::str::contains(
                "schema: invalid key name X;rm -rf ~",
            )),
        );
}

#[test]
fn diff_shows_added_key() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    // Initialize git repo and commit the vault.
    std::process::Command::new("git")
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    std::process::Command::new("git")
        .args(["add", "test.murk"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    std::process::Command::new("git")
        .args(["commit", "-m", "init"])
        .current_dir(dir.path())
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@test.com")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@test.com")
        .output()
        .unwrap();

    // Add a secret after the commit.
    murk(&dir, &key)
        .args(["add", "NEW_KEY", "--vault", "test.murk"])
        .write_stdin("new-value\n")
        .assert()
        .success();

    // Diff should show NEW_KEY as added.
    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("NEW_KEY"));
}

#[test]
fn diff_no_git_vault_shows_all_added() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    // Initialize git repo but don't commit the vault.
    std::process::Command::new("git")
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    // Add a secret.
    murk(&dir, &key)
        .args(["add", "FRESH", "--vault", "test.murk"])
        .write_stdin("value\n")
        .assert()
        .success();

    // Diff against HEAD should show FRESH as added (vault didn't exist at HEAD).
    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("FRESH"));
}

/// Add `name = value` to `test.murk` in `dir`, with any extra `add` arguments.
fn add_to_test_vault(dir: &TempDir, key: &str, name: &str, value: &str, extra: &[&str]) {
    murk(dir, key)
        .args(["add", name, "--vault", "test.murk"])
        .args(extra)
        .write_stdin(format!("{value}\n"))
        .assert()
        .success();
}

/// Commit `test.murk` as it stands into a fresh git repository in `dir`.
fn commit_test_vault(dir: &std::path::Path) {
    git_ok(dir, &["init", "-q"]);
    git_ok(dir, &["add", "test.murk"]);
    git_ok(
        dir,
        &["-c", "commit.gpgsign=false", "commit", "-qm", "vault"],
    );
}

#[test]
fn diff_reads_group_secrets_at_the_ref() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["group", "create", "ops", "--vault", "test.murk"])
        .assert()
        .success();
    add_to_test_vault(&dir, &key, "GRP", "group-value", &["--group", "ops"]);
    commit_test_vault(dir.path());

    // Nothing changed, so the group secret must not show as added.
    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk"])
        .env("NO_COLOR", "1")
        .assert()
        .success()
        .stdout("")
        .stderr(predicate::str::contains("no changes"));
}

#[test]
fn diff_withholds_values_the_agent_policy_forbids() {
    // Under MURK_AGENT=1 the policy holds the operator's own reads: `get`
    // refuses DB_PASSWORD, so `diff` must not print its values either, on
    // either side, nor at a ref where the vault did not exist yet.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "DB_PASSWORD", "old-secret-AAA", &[]);
    add_to_test_vault(&dir, &key, "API_KEY", "api-old-CCC", &["--tag", "agents"]);
    murk(&dir, &key)
        .args([
            "policy",
            "set",
            "--allow-tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    // A first commit without the vault: a ref at which it does not exist.
    git_ok(dir.path(), &["init", "-q"]);
    git_ok(
        dir.path(),
        &[
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "empty",
        ],
    );
    git_ok(
        dir.path(),
        &[
            "-c",
            "tag.gpgSign=false",
            "tag",
            "--no-sign",
            "before-vault",
        ],
    );
    git_ok(dir.path(), &["add", "test.murk"]);
    git_ok(
        dir.path(),
        &["-c", "commit.gpgsign=false", "commit", "-qm", "vault"],
    );
    add_to_test_vault(&dir, &key, "DB_PASSWORD", "new-secret-BBB", &[]);
    add_to_test_vault(&dir, &key, "API_KEY", "api-new-DDD", &["--tag", "agents"]);

    let key_file = dir.path().join("operator.key");
    fs::write(&key_file, format!("{key}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let agent = || {
        let mut cmd = murk_bin(dir.path());
        cmd.current_dir(dir.path())
            .env("MURK_KEY_FILE", &key_file)
            .env("MURK_AGENT", "1");
        cmd
    };
    agent()
        .args(["get", "DB_PASSWORD", "--vault", "test.murk"])
        .assert()
        .failure();

    for git_ref in ["HEAD", "before-vault"] {
        for json in [false, true] {
            let mut cmd = agent();
            cmd.args(["diff", git_ref, "--show-values", "--vault", "test.murk"]);
            if json {
                cmd.arg("--json");
            }
            let out = cmd.assert().success().get_output().clone();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            for secret in ["old-secret-AAA", "new-secret-BBB"] {
                assert!(!stdout.contains(secret), "{git_ref} json={json}: {stdout}");
                assert!(!stderr.contains(secret), "{git_ref} json={json}: {stderr}");
            }
            // The allowed key keeps its values, and the forbidden key still
            // shows as changed.
            assert!(
                stdout.contains("api-new-DDD"),
                "{git_ref} json={json}: {stdout}"
            );
            assert!(
                stdout.contains("DB_PASSWORD"),
                "{git_ref} json={json}: {stdout}"
            );
            assert!(
                stderr.contains("agent policy"),
                "{git_ref} json={json}: {stderr}"
            );
        }
    }

    // Outside agent context the operator still sees every value.
    murk(&dir, &key)
        .args(["diff", "--show-values", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("new-secret-BBB"));
}

/// Block until another process holds the vault's `.lock` file, i.e. a murk
/// command has started loading the vault.
#[cfg(unix)]
fn wait_for_vault_lock(vault: &std::path::Path) {
    use fs2::FileExt;
    let mut lock = vault.as_os_str().to_owned();
    lock.push(".lock");
    for _ in 0..1000 {
        if let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(&lock) {
            if file.try_lock_exclusive().is_err() {
                return;
            }
            FileExt::unlock(&file).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("murk never took the vault lock");
}

#[cfg(unix)]
#[test]
fn prompted_writes_refuse_a_vault_changed_on_disk_while_waiting() {
    // A `git pull` while a command waits for a value does not take murk's
    // lock. Saving the vault loaded before the wait would undo the pull (on
    // 0.14.0 it re-added a revoked recipient), so the command refuses.
    use std::io::Write;
    use std::process::Stdio;

    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "S", "s0", &[]);
    murk(&dir, &key)
        .args([
            "agent", "grant", "--name", "g", "--only", "S", "--out", "g.key",
        ])
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            FOREIGN_PK,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    let vault = dir.path().join("test.murk");

    for (args, waiting) in [
        (&["rotate", "S"][..], "while murk waited for the new values"),
        (
            &["agent", "revoke", "g", "--rotate"][..],
            "while murk waited for the new values",
        ),
        (
            &["circle", "revoke", "bob", "--rotate"][..],
            "while murk waited for input",
        ),
    ] {
        let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("murk"));
        for var in MURK_CONTEXT_VARS {
            cmd.env_remove(var);
        }
        let mut child = cmd
            .args(args)
            .args(["--vault", "test.murk"])
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("MURK_KEY", &key)
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        wait_for_vault_lock(&vault);
        // What a pull brings in: here, any other bytes. git replaces the
        // file, so the child reads the old or the new bytes, never a
        // truncated file; `fs::write` here could hand it an empty vault.
        let mut pulled = fs::read(&vault).unwrap();
        pulled.push(b'\n');
        let staged = dir.path().join("pulled.tmp");
        fs::write(&staged, &pulled).unwrap();
        fs::rename(&staged, &vault).unwrap();
        // If the child exits before it reads the value, the write fails with
        // a broken pipe. The assertions below still require the refusal.
        if let Err(e) = child.stdin.take().unwrap().write_all(b"s1\n") {
            assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{args:?}: {e}");
        }
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&format!("changed on disk {waiting} — nothing saved")),
            "{args:?}: {stderr}"
        );
        assert_eq!(
            fs::read(&vault).unwrap(),
            pulled,
            "{args:?} overwrote the pulled vault"
        );
        // Back to the bytes murk last wrote, for the next command.
        pulled.pop();
        fs::write(&vault, &pulled).unwrap();
    }
    murk(&dir, &key)
        .args(["get", "S", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout("s0\n");
}

#[test]
fn diff_fails_on_an_unknown_ref() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "DB", "db-value", &[]);
    commit_test_vault(dir.path());

    murk(&dir, &key)
        .args(["diff", "no-such-ref", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains(
            "no-such-ref does not name a git commit",
        ));
}

#[test]
fn diff_from_a_subdirectory_reads_the_vault_at_the_ref() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "DB", "db-value", &[]);
    commit_test_vault(dir.path());
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();

    murk(&dir, &key)
        .current_dir(&sub)
        // A bare name is discovered in the parent directory, as an absolute path.
        .args(["diff", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout("")
        .stderr(predicate::str::contains("no changes"));
}

/// A ref is untrusted input: one that starts with `-` must never reach git as
/// an option (here `git show --output=FILE` would write a file).
#[test]
fn diff_refuses_a_ref_that_is_a_git_option() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "DB", "db-value", &[]);
    commit_test_vault(dir.path());
    let target = dir.path().join("injected");

    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk", "--"])
        .arg(format!("--output={}", target.display()))
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid git revision"));
    let written: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("injected"))
        .collect();
    assert!(written.is_empty(), "git wrote {written:?}");
}

/// A revision that fails the MAC check must not be decrypted, even though its
/// ciphertexts are still readable.
#[test]
fn diff_refuses_a_tampered_revision() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "A", "value-of-a", &[]);
    add_to_test_vault(&dir, &key, "B", "value-of-b", &[]);
    let vault_path = dir.path().join("test.murk");
    let good = fs::read_to_string(&vault_path).unwrap();

    // Swap two ciphertexts: each still decrypts, but under the other key.
    let mut bad: serde_json::Value = serde_json::from_str(&good).unwrap();
    let a = bad["secrets"]["A"]["shared"].take();
    let b = bad["secrets"]["B"]["shared"].take();
    bad["secrets"]["A"]["shared"] = b;
    bad["secrets"]["B"]["shared"] = a;
    fs::write(&vault_path, bad.to_string()).unwrap();
    commit_test_vault(dir.path());
    fs::write(&vault_path, &good).unwrap();

    murk(&dir, &key)
        .args(["diff", "--show-values", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains(
            "vault at HEAD failed verification",
        ));
}

#[cfg(unix)]
#[test]
fn diff_strict_refuses_values_into_a_file() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "DB", "old-value", &[]);
    commit_test_vault(dir.path());
    add_to_test_vault(&dir, &key, "DB", "new-value", &[]);

    let leak = dir.path().join("diff.txt");
    let status = run_with_stdout_file(
        &dir,
        &key,
        &["diff", "--show-values", "--vault", "test.murk"],
        &leak,
    );
    assert!(
        !status.success(),
        "strict diff --show-values to a file should fail"
    );
    assert_eq!(fs::read_to_string(&leak).unwrap(), "", "values leaked");
}

/// Commit the current `test.murk` on top of the repository's history.
fn commit_test_vault_again(dir: &std::path::Path, message: &str) {
    git_ok(
        dir,
        &["-c", "commit.gpgsign=false", "commit", "-qam", message],
    );
}

/// A HEAD branch that exists but points at a missing object is a broken
/// repository, not one without commits: diff must fail, not show every
/// secret as added.
#[test]
fn diff_fails_when_head_points_at_a_missing_commit() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "DB", "db-value", &[]);
    commit_test_vault(dir.path());
    let branch = std::process::Command::new("git")
        .args(["symbolic-ref", "HEAD"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    let branch = String::from_utf8(branch.stdout).unwrap();
    fs::write(
        dir.path().join(".git").join(branch.trim()),
        "1111111111111111111111111111111111111111\n",
    )
    .unwrap();

    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains("HEAD does not name a git commit"));
}

/// History written by an ordinary later save still verifies.
#[test]
fn diff_against_the_previous_save_succeeds() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    add_to_test_vault(&dir, &key, "DB", "first", &[]);
    commit_test_vault(dir.path());
    add_to_test_vault(&dir, &key, "DB", "second", &[]);
    commit_test_vault_again(dir.path(), "second save");

    murk(&dir, &key)
        .args(["diff", "HEAD~1", "--show-values", "--vault", "test.murk"])
        .env("NO_COLOR", "1")
        .assert()
        .success()
        .stdout(predicate::str::contains("~ DB first → second"));
}

/// A revision signed by a teammate who was revoked later was legitimate when
/// written, so it still verifies.
#[test]
fn diff_across_a_revoke_of_the_old_signer_succeeds() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let bob_home = TempDir::new().unwrap();
    let (bob_key, bob_pk) = init_vault(&bob_home);
    add_to_test_vault(&dir, &key, "DB", "db-value", &[]);
    murk(&dir, &key)
        .args(["circle", "authorize", &bob_pk, "--name", "bob"])
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    // Bob writes last, so the committed revision carries his signature.
    add_to_test_vault(&dir, &bob_key, "API", "api-value", &[]);
    murk(&dir, &key)
        .args(["verify", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("signed by trusted signer bob"));
    commit_test_vault(dir.path());

    murk(&dir, &key)
        .args(["circle", "revoke", "bob", "--vault", "test.murk"])
        .assert()
        .success();
    commit_test_vault_again(dir.path(), "revoke bob");

    // The revision verifies; only the revoke itself shows. Reading it never
    // records anything in the trust pin: bob stays revoked here.
    let pins = || {
        let mut all: Vec<(std::path::PathBuf, Vec<u8>)> =
            fs::read_dir(dir.path().join(".config/murk/signer-pins"))
                .unwrap()
                .map(|e| {
                    let path = e.unwrap().path();
                    let bytes = fs::read(&path).unwrap();
                    (path, bytes)
                })
                .collect();
        all.sort();
        all
    };
    let pinned = pins();
    murk(&dir, &key)
        .args(["diff", "HEAD~1", "--vault", "test.murk"])
        .env("NO_COLOR", "1")
        .assert()
        .success()
        .stdout(predicate::str::contains("- recipient bob ("))
        .stdout(predicate::str::contains("~ signer bob ("))
        .stdout(predicate::str::contains("DB").not())
        .stderr("");
    assert_eq!(pins(), pinned, "diff must not change the trust pin");
}

/// git runs hooks, filters and helpers with its own environment, so murk must
/// not hand it the key. A stand-in `git` first on `PATH` records what it sees.
#[cfg(unix)]
#[test]
fn git_does_not_inherit_the_key() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);
    let bin = dir.path().join("fake-bin");
    fs::create_dir(&bin).unwrap();
    let seen = dir.path().join("git-env");
    let git = bin.join("git");
    fs::write(
        &git,
        format!("#!/bin/sh\nenv > '{}'\nexit 1\n", seen.display()),
    )
    .unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    // Key passed inline. The stand-in git fails, and diff fails with it.
    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk"])
        .env("PATH", &path)
        .assert()
        .failure();
    let env = fs::read_to_string(&seen).unwrap();
    assert!(!env.contains(&key), "git saw MURK_KEY's value");
    assert!(!env.contains("MURK_KEY"), "git env: {env}");

    // Key passed by file.
    fs::remove_file(&seen).unwrap();
    let key_file = dir.path().join("key");
    fs::write(&key_file, &key).unwrap();
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    murk(&dir, &key)
        .args(["diff", "--vault", "test.murk"])
        .env_remove("MURK_KEY")
        .env("MURK_KEY_FILE", &key_file)
        .env("PATH", &path)
        .assert()
        .failure();
    let env = fs::read_to_string(&seen).unwrap();
    assert!(!env.contains("MURK_KEY_FILE"), "git env: {env}");
}

// ── worktree key discovery ──

/// Run git in `dir` with a fixed identity, asserting it succeeded.
fn git_ok(dir: &std::path::Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@test.com")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@test.com")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// An original checkout holding a vault with its stored key, plus a fresh
/// linked worktree of it that carries only the committed vault — no `.env`,
/// no key env, exactly what an agent harness hands you.
///
/// Returns `(home, repo, worktree)`.
fn worktree_fixture(
    base: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let base = real_path(base);
    let home = base.join("home");
    let repo = base.join("repo");
    let worktree = base.join("worktree");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    murk_bin(&home)
        .args(["init", "--vault", "test.murk"])
        .current_dir(&repo)
        .write_stdin("testuser\n")
        .assert()
        .success();

    murk_bin(&home)
        .args(["add", "API_KEY", "--vault", "test.murk"])
        .current_dir(&repo)
        .env("MURK_KEY_FILE", stored_key_path(&home))
        .write_stdin("s3cret\n")
        .assert()
        .success();

    git_ok(&repo, &["init"]);
    git_ok(&repo, &["add", "test.murk"]);
    git_ok(&repo, &["commit", "-m", "vault"]);
    git_ok(
        &repo,
        &["worktree", "add", "--detach", worktree.to_str().unwrap()],
    );

    assert!(worktree.join("test.murk").exists());
    assert!(
        !worktree.join(".env").exists(),
        "a fresh worktree must not carry the original checkout's .env"
    );

    (home, repo, worktree)
}

/// Every command that can use a key, as `(label, args, stdin)`. They run with
/// `MURK_VAULT=test.murk`.
const KEYED_COMMANDS: &[(&str, &[&str], &str)] = &[
    ("get", &["get", "API_KEY"], ""),
    ("export", &["export"], ""),
    ("exec", &["exec", "--", "true"], ""),
    ("edit", &["edit"], ""),
    ("add", &["add", "NEW_KEY"], "v\n"),
    ("rm", &["rm", "API_KEY"], ""),
    ("recover", &["recover"], ""),
    (
        "agent exec",
        &["agent", "exec", "--only", "API_KEY", "--", "true"],
        "",
    ),
    (
        "agent grant",
        &[
            "agent", "grant", "--name", "g", "--only", "API_KEY", "--out", "-",
        ],
        "",
    ),
    ("mcp", &["mcp"], ""),
];

/// The stored-key fallback of murk 0.15 and earlier, closed: murk uses only
/// `MURK_KEY` and `MURK_KEY_FILE`. The operator's valid stored key sits where
/// murk 0.15 found it by itself (for this checkout and, through it, for a
/// sibling worktree). With neither key variable set, every command that can
/// use a key fails closed with the
/// no-key hint — in the vault's own directory, in the worktree, and in a
/// shell that carries an agent harness's own marker — never prints the
/// secret, and never names the stored key's path. Header-only commands run
/// unverified. With the pointer `murk init` wrote exported, all of it works.
#[test]
fn no_key_source_but_the_environment_is_ever_used() {
    let base = TempDir::new().unwrap();
    let (home, repo, worktree) = worktree_fixture(base.path());
    let stored = stored_key_path(&home);
    let hash = stored.file_name().unwrap().to_str().unwrap().to_string();
    let vault_before = fs::read(repo.join("test.murk")).unwrap();
    let run = |dir: &std::path::Path, args: &[&str], stdin: &str, env: &[(&str, &str)]| {
        let mut cmd = murk_bin(&home);
        cmd.current_dir(dir)
            .args(args)
            .env("MURK_VAULT", "test.murk")
            .env("EDITOR", "true")
            .write_stdin(stdin);
        for (name, value) in env {
            cmd.env(name, value);
        }
        cmd.output().unwrap()
    };

    let contexts: &[&[(&str, &str)]] = &[
        &[],
        &[("BB_THREAD_ID", "1")],
        &[("CLAUDECODE", "1")],
        &[("OMPCODE", "1")],
    ];
    for dir in [&repo, &worktree] {
        for context in contexts {
            for (label, args, stdin) in KEYED_COMMANDS {
                let mut env = context.to_vec();
                if *label == "mcp" {
                    // murk mcp refuses to start outside agent context.
                    env.push(("MURK_AGENT", "1"));
                }
                let out = run(dir, args, stdin, &env);
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                let at = format!("{label} in {} with {context:?}", dir.display());
                assert!(!out.status.success(), "{at}: succeeded\n{stderr}");
                assert!(!stdout.contains("s3cret"), "{at}: printed the secret");
                assert!(!stdout.contains("AGE-SECRET-KEY"), "{at}: printed a key");
                assert!(stderr.contains("no key configured"), "{at}: {stderr}");
                assert!(
                    !stderr.contains(".config/murk/keys") && !stderr.contains(&hash),
                    "{at}: named the stored key\n{stderr}"
                );
            }
            for args in [&["ls"][..], &["info"], &["doctor"]] {
                let out = run(dir, args, "", context);
                let stderr = String::from_utf8_lossy(&out.stderr);
                assert!(
                    stderr.contains("unverified header"),
                    "{args:?} in {} with {context:?} used a key: {stderr}",
                    dir.display()
                );
            }
        }
    }
    assert_eq!(
        fs::read(repo.join("test.murk")).unwrap(),
        vault_before,
        "a keyless command wrote the vault"
    );

    // The pointer `murk init` wrote, exported: everything works as before.
    let pointer = stored.to_str().unwrap();
    for dir in [&repo, &worktree] {
        for context in contexts {
            let mut env = context.to_vec();
            env.push(("MURK_KEY_FILE", pointer));
            let out = run(dir, &["get", "API_KEY"], "", &env);
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "s3cret\n",
                "get in {} with {context:?}: {}",
                dir.display(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let env = [("MURK_KEY_FILE", pointer)];
        let export = run(dir, &["export"], "", &env);
        assert!(String::from_utf8_lossy(&export.stdout).contains("API_KEY"));
        let exec = run(dir, &["exec", "--", "printenv", "API_KEY"], "", &env);
        assert_eq!(String::from_utf8_lossy(&exec.stdout), "s3cret\n");
        let agent_exec = run(
            dir,
            &[
                "agent",
                "exec",
                "--allow-operator-key",
                "--only",
                "API_KEY",
                "--",
                "printenv",
                "API_KEY",
            ],
            "",
            &env,
        );
        assert!(agent_exec.status.success(), "{agent_exec:?}");
        let info = run(dir, &["info"], "", &env);
        assert!(
            !String::from_utf8_lossy(&info.stderr).contains("unverified header"),
            "{info:?}"
        );
    }
}

/// A restricting flag murk does not recognise turns the restriction on: a typo
/// or an `on` must not leave strict mode silently off. Seen through `murk
/// init` over an unloaded stored key, which names the key's path only outside
/// strict mode.
#[test]
fn unrecognised_strict_values_fail_closed() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);
    fs::remove_file(dir.path().join(".env")).unwrap();
    // The stored key's file name: a path-free hint never contains it.
    let key_path = stored_key_path(dir.path());
    let hash = key_path.file_name().unwrap().to_str().unwrap().to_string();
    let init = || {
        let mut cmd = murk_bin(dir.path());
        cmd.current_dir(dir.path())
            .args(["init", "--vault", "test.murk"]);
        cmd
    };
    for (var, value) in [
        ("MURK_STRICT", "on"),
        ("MURK_STRICT", "enabled"),
        ("MURK_STRICT", "ture"),
        ("MURK_AGENT", "y"),
    ] {
        init().env(var, value).assert().failure().stderr(
            predicate::str::contains("the user must load it")
                .and(predicate::str::contains(hash.as_str()).not()),
        );
    }
    init()
        .env("MURK_STRICT", "off")
        .assert()
        .failure()
        .stderr(predicate::str::contains(format!(
            "{LOAD_LINE}{}'",
            key_path.display()
        )));
}

/// A same-user process cannot read a running murk's environment (where
/// `MURK_KEY` lives) or memory through `/proc`, while murk's own children,
/// reset by `execve`, are unaffected. `agent exec` stays the child's parent
/// (it supervises rather than `exec`s), so the child can try.
#[cfg(target_os = "linux")]
#[test]
fn murk_process_is_not_readable_through_proc() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("sekret\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "agent",
            "exec",
            "--only",
            "TOKEN",
            // The operator's own key: no grant is needed to test the process.
            "--allow-operator-key",
            "--vault",
            "test.murk",
            "--",
            "sh",
            "-c",
            "grep -q murk /proc/$PPID/cmdline && echo PARENT-IS-MURK; cat /proc/$PPID/environ >/dev/null 2>&1 && echo PARENT-READABLE; cat /proc/self/environ >/dev/null && echo SELF-OK",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("PARENT-IS-MURK"))
        .stdout(predicate::str::contains("SELF-OK"))
        .stdout(predicate::str::contains("PARENT-READABLE").not());
}

#[test]
fn unrelated_repo_does_not_borrow_a_vaults_key() {
    // init's lookup widens to sibling worktrees of the *same* repository. A
    // second repo that merely holds a copy of the vault at the same relative
    // path is not one: init there treats you as a newcomer and never points
    // .env at the original key.
    let base = TempDir::new().unwrap();
    let (home, repo, _worktree) = worktree_fixture(base.path());
    let victim_key = stored_key_path(&home);

    let other = real_path(base.path()).join("other");
    fs::create_dir_all(&other).unwrap();
    fs::copy(repo.join("test.murk"), other.join("test.murk")).unwrap();
    git_ok(&other, &["init"]);

    assert_init_does_not_borrow(&home, &other, &victim_key);
}

/// `murk init` in `dir` finds no key for the vault there: it generates its
/// own, and `.env` never names `victim_key`.
fn assert_init_does_not_borrow(
    home: &std::path::Path,
    dir: &std::path::Path,
    victim_key: &std::path::Path,
) {
    murk_bin(home)
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("generating keypair")
                .and(predicate::str::contains("is stored").not())
                .and(predicate::str::contains("not authorized")),
        );
    let env = fs::read_to_string(dir.join(".env")).unwrap();
    assert!(!env.contains(victim_key.to_str().unwrap()), ".env: {env}");
}

#[test]
fn init_in_a_new_worktree_points_dotenv_at_the_original_checkouts_key() {
    // A new worktree has the vault but no .env. init must not generate a
    // second identity for the operator, and must not read the key either: it
    // points .env at the original checkout's key and stops until it is loaded.
    let base = TempDir::new().unwrap();
    let (home, _repo, worktree) = worktree_fixture(base.path());
    let key_path = stored_key_path(&home);
    let before = fs::read(&key_path).unwrap();

    murk_bin(&home)
        .args(["init", "--vault", "test.murk"])
        .current_dir(&worktree)
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("added MURK_KEY_FILE reference to .env")
                .and(predicate::str::contains("generating keypair").not())
                .and(predicate::str::contains("authorized").not()),
        );

    assert_eq!(fs::read(&key_path).unwrap(), before, "key file replaced");
    // Still exactly one stored key: no second identity shadows the original.
    stored_key_path(&home);
    let env = fs::read_to_string(worktree.join(".env")).unwrap();
    assert!(env.contains(key_path.to_str().unwrap()), ".env: {env}");
    murk_bin(&home)
        .args(["get", "API_KEY", "--vault", "test.murk"])
        .current_dir(&worktree)
        .env("MURK_KEY_FILE", &key_path)
        .assert()
        .success()
        .stdout("s3cret\n");
}

/// Rewrite the two pointers of the linked worktree `worktree` of `repo` the
/// way `git worktree add --relative-paths` (git 2.48+) records them. Done by
/// hand so the test needs no new git. All paths share one parent directory.
fn make_worktree_pointers_relative(repo: &std::path::Path, worktree: &std::path::Path) {
    let base = repo.parent().unwrap();
    let pointer = fs::read_to_string(worktree.join(".git")).unwrap();
    let meta = std::path::PathBuf::from(pointer.trim().strip_prefix("gitdir:").unwrap().trim());
    let meta = real_path(&meta);
    let up = |from: &std::path::Path| {
        "../".repeat(from.strip_prefix(base).unwrap().components().count())
    };
    let to_meta = format!(
        "{}{}",
        up(worktree),
        meta.strip_prefix(base).unwrap().display()
    );
    fs::write(worktree.join(".git"), format!("gitdir: {to_meta}\n")).unwrap();
    let to_checkout = format!(
        "{}{}/.git",
        up(&meta),
        worktree.strip_prefix(base).unwrap().display()
    );
    fs::write(meta.join("gitdir"), format!("{to_checkout}\n")).unwrap();
}

#[test]
fn init_in_a_worktree_with_relative_git_pointers_finds_the_vaults_key() {
    let base = TempDir::new().unwrap();
    let (home, repo, worktree) = worktree_fixture(base.path());
    make_worktree_pointers_relative(&repo, &worktree);
    let key_path = stored_key_path(&home);

    murk_bin(&home)
        .args(["init", "--vault", "test.murk"])
        .current_dir(&worktree)
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("your key for this vault is stored, but it is not loaded")
                .and(predicate::str::contains("generating keypair").not()),
        );
    assert_eq!(stored_key_path(&home), key_path, "a second key was stored");
    let env = fs::read_to_string(worktree.join(".env")).unwrap();
    assert!(env.contains(key_path.to_str().unwrap()), ".env: {env}");
}

#[cfg(unix)]
#[test]
fn init_in_a_worktree_whose_git_metadata_cannot_be_read_makes_no_key() {
    // murk cannot read the main checkout's record of this worktree, so it
    // cannot rule out a key stored for the main checkout: init stops.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let base = TempDir::new().unwrap();
    let (home, repo, worktree) = worktree_fixture(base.path());
    let key_path = stored_key_path(&home);
    let meta = repo.join(".git").join("worktrees").join("worktree");
    assert!(meta.is_dir(), "{meta:?}");
    for var in [None, Some("MURK_STRICT"), Some("MURK_AGENT")] {
        let mut cmd = murk_bin(&home);
        cmd.args(["init", "--vault", "test.murk"])
            .current_dir(&worktree)
            .write_stdin("alice\n");
        if let Some(var) = var {
            cmd.env(var, "1");
        }
        let guard = ModeGuard::set(&meta, 0o000);
        let out = cmd.output().unwrap();
        drop(guard);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{var:?}: {stderr}");
        assert!(
            stderr.contains("could not check whether a key is stored")
                && !stderr.contains("generating keypair"),
            "{var:?}: {stderr}"
        );
        if var.is_some() {
            assert_no_key_store_path(&stderr, &home);
        }
        assert_eq!(
            stored_key_path(&home),
            key_path,
            "{var:?}: a key was stored"
        );
        assert!(!worktree.join(".env").exists(), "{var:?}: .env written");
    }
}

#[cfg(unix)]
#[test]
fn init_finds_the_key_of_a_verified_sibling_when_another_worktree_cannot_be_read() {
    // The main checkout holds the key. Another worktree's record cannot be
    // read: that does not hide the key of the main checkout, which murk
    // verified. With no key found it would be "could not check" (see the
    // test above).
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let base = TempDir::new().unwrap();
    let (home, repo, worktree) = worktree_fixture(base.path());
    let key_path = stored_key_path(&home);
    let other = real_path(base.path()).join("other");
    git_ok(
        &repo,
        &["worktree", "add", "--detach", other.to_str().unwrap()],
    );
    let meta = repo.join(".git").join("worktrees").join("other");
    let guard = ModeGuard::set(&meta, 0o000);
    let out = murk_bin(&home)
        .args(["init", "--vault", "test.murk"])
        .current_dir(&worktree)
        .output()
        .unwrap();
    drop(guard);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("your key for this vault is stored, but it is not loaded")
            && !stderr.contains("could not check"),
        "{stderr}"
    );
    assert_eq!(stored_key_path(&home), key_path);
    let env = fs::read_to_string(worktree.join(".env")).unwrap();
    assert!(env.contains(key_path.to_str().unwrap()), ".env: {env}");
}

#[test]
fn a_worktree_deleted_without_prune_does_not_stop_init() {
    // git keeps the record of a worktree removed with `rm -rf` until
    // `git worktree prune`. That is not "could not check": a new vault with
    // its own key is made as usual, and the key of the main checkout is
    // still found.
    let base = TempDir::new().unwrap();
    let (home, repo, worktree) = worktree_fixture(base.path());
    let key_path = stored_key_path(&home);
    let gone = real_path(base.path()).join("gone");
    git_ok(
        &repo,
        &["worktree", "add", "--detach", gone.to_str().unwrap()],
    );
    fs::remove_dir_all(&gone).unwrap();
    assert!(repo.join(".git").join("worktrees").join("gone").is_dir());

    murk_bin(&home)
        .args(["init", "--vault", "test.murk"])
        .current_dir(&worktree)
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("your key for this vault is stored, but it is not loaded")
                .and(predicate::str::contains("could not check").not()),
        );
    murk_bin(&home)
        .args(["init", "--vault", "prod.murk", "--separate-key"])
        .current_dir(&worktree)
        .write_stdin("alice\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("RECOVERY WORDS"));
    assert_eq!(stored_keys(&home).len(), 2);
    assert!(stored_keys(&home).contains(&key_path));
}

#[cfg(unix)]
#[test]
fn a_path_pin_of_a_sibling_survives_an_unreadable_worktree_record() {
    // A vault trusted by path before its repository existed is accepted in a
    // worktree through the sibling's pin. Another worktree whose record
    // cannot be read does not take that away.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let base = TempDir::new().unwrap();
    let base = real_path(base.path());
    let (home, repo) = (base.join("home"), base.join("repo"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    murk_bin(&home)
        .args(["init", "--vault", "test.murk"])
        .current_dir(&repo)
        .write_stdin("alice\n")
        .assert()
        .success();
    let key_path = stored_key_path(&home);
    murk_bin(&home)
        .args(["add", "A", "--vault", "test.murk"])
        .current_dir(&repo)
        .env("MURK_KEY_FILE", &key_path)
        .write_stdin("v1\n")
        .assert()
        .success();
    git_ok(&repo, &["init", "-q"]);
    git_ok(&repo, &["add", "test.murk"]);
    git_ok(&repo, &["commit", "-q", "-m", "vault"]);
    let (b, c) = (base.join("b"), base.join("c"));
    for wt in [&b, &c] {
        git_ok(
            &repo,
            &["worktree", "add", "--detach", wt.to_str().unwrap()],
        );
    }
    let get = || {
        murk_bin(&home)
            .args(["get", "A", "--vault", "test.murk"])
            .current_dir(&b)
            .env("MURK_KEY_FILE", &key_path)
            .output()
            .unwrap()
    };
    assert_eq!(String::from_utf8_lossy(&get().stdout), "v1\n");
    let guard = ModeGuard::set(&repo.join(".git").join("worktrees").join("c"), 0o000);
    let out = get();
    drop(guard);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "v1\n");
}

#[test]
fn init_new_vault_in_a_worktree_never_shadows_the_sibling_checkouts_key() {
    // The sibling checkout has an uncommitted vault and its key; the worktree
    // creates the same vault path from scratch. A fresh key stored for the
    // worktree's path would shadow the sibling's key there, leaving the
    // operator two identities for one vault path.
    let base = TempDir::new().unwrap();
    let (home, repo, worktree) = worktree_fixture(base.path());
    murk_bin(&home)
        .args(["init", "--vault", "other.murk", "--separate-key"])
        .current_dir(&repo)
        .write_stdin("testuser\n")
        .assert()
        .success();
    let keys_dir = home.join(".config/murk/keys");
    let keys_before: Vec<_> = fs::read_dir(&keys_dir).unwrap().collect();
    assert_eq!(keys_before.len(), 2);

    murk_bin(&home)
        .args(["init", "--vault", "other.murk"])
        .current_dir(&worktree)
        .write_stdin("testuser\n")
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("stored, but it is not loaded")
                .and(predicate::str::contains("generating keypair").not()),
        );

    assert_eq!(
        fs::read_dir(&keys_dir).unwrap().count(),
        2,
        "init stored a second key for the worktree"
    );
    assert!(!worktree.join("other.murk").exists(), "vault created");
}

#[test]
fn second_vault_with_a_reused_key_reads_in_a_fresh_worktree_with_the_pointer() {
    // prod.murk created next to test.murk with the loaded key, then
    // committed: a worktree made afterwards reads both vaults once that key
    // is loaded, and neither without it.
    let base = TempDir::new().unwrap();
    let (home, repo, _worktree) = worktree_fixture(base.path());
    let key_path = stored_key_path(&home);
    murk_bin(&home)
        .args(["init", "--vault", "prod.murk", "--reuse-key"])
        .current_dir(&repo)
        .env("MURK_KEY_FILE", &key_path)
        .write_stdin("testuser\n")
        .assert()
        .success();
    murk_bin(&home)
        .args(["add", "PROD", "--vault", "prod.murk"])
        .current_dir(&repo)
        .env("MURK_KEY_FILE", &key_path)
        .write_stdin("p\n")
        .assert()
        .success();
    git_ok(&repo, &["add", "prod.murk"]);
    git_ok(&repo, &["commit", "-m", "prod"]);
    let fresh = real_path(base.path()).join("fresh");
    git_ok(
        &repo,
        &["worktree", "add", "--detach", fresh.to_str().unwrap()],
    );

    for (vault, key, value) in [
        ("prod.murk", "PROD", "p"),
        ("test.murk", "API_KEY", "s3cret"),
    ] {
        get_ok(&home, &fresh, vault, key, value, &key_path);
        murk_bin(&home)
            .args(["get", key, "--vault", vault])
            .current_dir(&fresh)
            .assert()
            .failure()
            .stdout("");
    }
}

#[test]
fn init_in_a_worktree_names_a_vault_whose_key_is_stored_in_a_sibling() {
    // The worktree has test.murk but its key is stored only for the original
    // checkout's path. A new vault there stops on that key without reading
    // it, and takes it once it is loaded.
    let base = TempDir::new().unwrap();
    let (home, _repo, worktree) = worktree_fixture(base.path());
    let key_path = stored_key_path(&home);

    murk_bin(&home)
        .args(["init", "--vault", "staging.murk"])
        .current_dir(&worktree)
        .write_stdin("testuser\n")
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("(test.murk)")
                .and(predicate::str::contains("init never reads a stored key")),
        );
    assert!(!worktree.join("staging.murk").exists());

    murk_bin(&home)
        .args(["init", "--vault", "staging.murk", "--reuse-key"])
        .current_dir(&worktree)
        .env("MURK_KEY_FILE", &key_path)
        .write_stdin("testuser\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("using existing key"));
    assert_eq!(stored_keys(&home), vec![key_path.clone()]);
    murk_bin(&home)
        .args(["ls", "--vault", "staging.murk"])
        .current_dir(&worktree)
        .assert()
        .success();
}

#[test]
fn planted_worktree_pointer_does_not_borrow_a_vaults_key() {
    // The sharper version of the same attack: a copied vault in a directory
    // that claims, via a hand-written `.git` file, to be a worktree of the
    // victim's repo. Only checkouts git itself records count as siblings.
    let base = TempDir::new().unwrap();
    let (home, repo, worktree) = worktree_fixture(base.path());
    let victim_key = stored_key_path(&home);

    let evil = real_path(base.path()).join("evil");
    fs::create_dir_all(&evil).unwrap();
    fs::copy(repo.join("test.murk"), evil.join("test.murk")).unwrap();
    fs::copy(worktree.join(".git"), evil.join(".git")).unwrap();

    assert_init_does_not_borrow(&home, &evil, &victim_key);
}

// ── merge-driver ──

/// Helper: write a vault JSON file for merge driver tests.
fn write_vault_json(dir: &std::path::Path, filename: &str, json: &str) -> std::path::PathBuf {
    let path = dir.join(filename);
    fs::write(&path, json).unwrap();
    path
}

#[test]
fn merge_driver_clean_merge() {
    let dir = TempDir::new().unwrap();

    // Base vault: one secret.
    let base_json = r#"{
  "version": "2.0",
  "created": "2026-01-01T00:00:00Z",
  "vault_name": ".murk",
  "recipients": ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"],
  "schema": {
    "DB_URL": { "description": "database", "tags": [] }
  },
  "secrets": {
    "DB_URL": { "shared": "YmFzZS1kYg==" }
  },
  "meta": "YmFzZS1tZXRh"
}"#;

    // Ours: adds API_KEY.
    let ours_json = r#"{
  "version": "2.0",
  "created": "2026-01-01T00:00:00Z",
  "vault_name": ".murk",
  "recipients": ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"],
  "schema": {
    "API_KEY": { "description": "api key", "tags": [] },
    "DB_URL": { "description": "database", "tags": [] }
  },
  "secrets": {
    "API_KEY": { "shared": "b3Vycy1hcGk=" },
    "DB_URL": { "shared": "YmFzZS1kYg==" }
  },
  "meta": "b3Vycy1tZXRh"
}"#;

    // Theirs: adds STRIPE_KEY.
    let theirs_json = r#"{
  "version": "2.0",
  "created": "2026-01-01T00:00:00Z",
  "vault_name": ".murk",
  "recipients": ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"],
  "schema": {
    "DB_URL": { "description": "database", "tags": [] },
    "STRIPE_KEY": { "description": "stripe", "tags": [] }
  },
  "secrets": {
    "DB_URL": { "shared": "YmFzZS1kYg==" },
    "STRIPE_KEY": { "shared": "dGhlaXJzLXN0cmlwZQ==" }
  },
  "meta": "dGhlaXJzLW1ldGE="
}"#;

    let base_path = write_vault_json(dir.path(), "base.murk", base_json);
    let ours_path = write_vault_json(dir.path(), "ours.murk", ours_json);
    let theirs_path = write_vault_json(dir.path(), "theirs.murk", theirs_json);

    // Without MURK_KEY, merge that changes secrets should fail
    // because the MAC in ours.meta would be stale.
    murk_bin(dir.path())
        .args([
            "merge-driver",
            base_path.to_str().unwrap(),
            ours_path.to_str().unwrap(),
            theirs_path.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("MURK_KEY not available")
                .and(predicate::str::contains(
                    "is still ours, unchanged, and theirs was NOT merged",
                ))
                .and(predicate::str::contains("drops their changes"))
                .and(predicate::str::contains("set MURK_KEY or MURK_KEY_FILE")),
        );
    assert_eq!(fs::read_to_string(&ours_path).unwrap(), ours_json);
}

#[test]
fn merge_driver_conflict_exit_code() {
    let dir = TempDir::new().unwrap();

    let base_json = r#"{
  "version": "2.0",
  "created": "2026-01-01T00:00:00Z",
  "vault_name": ".murk",
  "recipients": ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"],
  "schema": {
    "DB_URL": { "description": "database", "tags": [] }
  },
  "secrets": {
    "DB_URL": { "shared": "YmFzZQ==" }
  },
  "meta": "YmFzZS1tZXRh"
}"#;

    // Both sides modify DB_URL.
    let ours_json = base_json.replace("YmFzZQ==", "b3Vycw==");
    let theirs_json = base_json.replace("YmFzZQ==", "dGhlaXJz");

    let base_path = write_vault_json(dir.path(), "base.murk", base_json);
    let ours_path = write_vault_json(dir.path(), "ours.murk", &ours_json);
    let theirs_path = write_vault_json(dir.path(), "theirs.murk", &theirs_json);

    murk_bin(dir.path())
        .args([
            "merge-driver",
            base_path.to_str().unwrap(),
            ours_path.to_str().unwrap(),
            theirs_path.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("conflict")
                .and(predicate::str::contains("DB_URL"))
                .and(predicate::str::contains("is only a conflict file"))
                .and(predicate::str::contains("do not commit it as it is")),
        );
}

// ── setup-merge-driver ──

#[test]
fn setup_merge_driver_creates_gitattributes() {
    let dir = TempDir::new().unwrap();

    // Initialize a git repo in the temp dir.
    std::process::Command::new("git")
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("merge driver configured"));

    // Check .gitattributes.
    let gitattributes = fs::read_to_string(dir.path().join(".gitattributes")).unwrap();
    assert!(gitattributes.contains("*.murk merge=murk"));

    // Check git config.
    let output = std::process::Command::new("git")
        .args(["config", "merge.murk.driver"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    let driver = String::from_utf8_lossy(&output.stdout);
    assert!(driver.contains("murk merge-driver -- %O %A %B %P"));
}

#[test]
fn setup_merge_driver_idempotent() {
    let dir = TempDir::new().unwrap();

    std::process::Command::new("git")
        .args(["init"])
        .current_dir(dir.path())
        .output()
        .unwrap();

    // Run twice.
    for _ in 0..2 {
        murk_bin(dir.path())
            .args(["setup-merge-driver"])
            .current_dir(dir.path())
            .assert()
            .success();
    }

    // Should have the line only once.
    let gitattributes = fs::read_to_string(dir.path().join(".gitattributes")).unwrap();
    assert_eq!(
        gitattributes.matches("*.murk merge=murk").count(),
        1,
        "should not duplicate the gitattributes entry"
    );
    assert_eq!(gitattributes.matches(".murk.* merge=murk").count(), 1);
}

/// Both vault naming styles get the driver: `.murk` and `prod.murk` through
/// `*.murk`, and `.murk.prod` through `.murk.*`. A repo set up by an older
/// murk (only `*.murk`) gains the second line on the next run.
#[test]
fn setup_merge_driver_covers_both_vault_naming_styles() {
    let dir = TempDir::new().unwrap();
    std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    fs::write(dir.path().join(".gitattributes"), "*.murk merge=murk").unwrap();

    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("appended to .gitattributes"));

    assert_eq!(
        fs::read_to_string(dir.path().join(".gitattributes")).unwrap(),
        "*.murk merge=murk\n.murk.* merge=murk\n"
    );
    for path in [".murk", ".murk.prod", "prod.murk", "sub/.murk.staging"] {
        let out = std::process::Command::new("git")
            .args(["check-attr", "merge", "--", path])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("{path}: merge: murk\n"),
            "{path}"
        );
    }
    let out = std::process::Command::new("git")
        .args(["check-attr", "merge", "--", ".murkignore", "notes.txt"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("merge: murk"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn setup_merge_driver_writes_the_root_gitattributes_from_a_subdirectory() {
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    let sub = dir.path().join("sub");
    fs::create_dir_all(&sub).unwrap();

    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(&sub)
        .assert()
        .success();

    assert!(!sub.join(".gitattributes").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join(".gitattributes")).unwrap(),
        "*.murk merge=murk\n.murk.* merge=murk\n"
    );
}

#[test]
fn setup_merge_driver_outside_a_repository_writes_nothing() {
    let dir = TempDir::new().unwrap();
    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .env("GIT_CEILING_DIRECTORIES", dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("not inside a git working tree"));
    assert!(!dir.path().join(".gitattributes").exists());
}

/// A file in a git working tree, with its line endings normalized to `\n`.
///
/// With `core.autocrlf=true` (the default on GitHub's Windows runners) git
/// writes every working-tree file, a merge driver's result included, with
/// CRLF endings. The driver itself writes LF, and git converts the whole file
/// afterwards, so the endings must be uniform: a mix would mean part of the
/// file bypassed git's conversion. Without that setting git converts nothing,
/// so any CR is the driver's own and fails the test.
fn working_tree_text(path: &std::path::Path) -> String {
    let text = fs::read_to_string(path).unwrap();
    let autocrlf = std::process::Command::new("git")
        .args(["config", "--get", "core.autocrlf"])
        .current_dir(path.parent().unwrap())
        .output()
        .unwrap();
    let autocrlf = String::from_utf8_lossy(&autocrlf.stdout)
        .trim()
        .to_ascii_lowercase();
    if !["true", "yes", "on", "1"].contains(&autocrlf.as_str()) {
        assert!(
            !text.contains('\r'),
            "{}: CR in a file git did not convert: {text:?}",
            path.display()
        );
        return text;
    }
    let crlf = text.matches("\r\n").count();
    let lf = text.matches('\n').count();
    assert!(
        crlf == 0 || crlf == lf,
        "{}: mixed line endings ({crlf} of {lf} lines end in CRLF)",
        path.display()
    );
    text.replace("\r\n", "\n")
}

/// A repository in `repo` whose `.gitattributes` and git config use the murk
/// merge driver (the test binary) for both vault naming styles, configured
/// the way `setup-merge-driver` writes it.
fn repo_with_merge_driver(repo: &std::path::Path) {
    git_ok(repo, &["init", "-q", "-b", "main"]);
    let driver = assert_cmd::cargo::cargo_bin!("murk");
    git_ok(
        repo,
        &[
            "config",
            "merge.murk.driver",
            &format!("'{}' merge-driver -- %O %A %B %P", driver.display()),
        ],
    );
    fs::write(
        repo.join(".gitattributes"),
        "*.murk merge=murk\n.murk.* merge=murk\n",
    )
    .unwrap();
}

/// `git merge <branch>` in `repo` with `home` as HOME and no murk variables,
/// as a user's shell runs it. Returns whether the merge succeeded, and its
/// stderr (which carries the driver's).
fn git_merge_as(
    home: &std::path::Path,
    repo: &std::path::Path,
    branch: &str,
    key_file: Option<&std::path::Path>,
) -> (bool, String) {
    let mut cmd = std::process::Command::new("git");
    for var in MURK_CONTEXT_VARS {
        cmd.env_remove(var);
    }
    if let Some(key_file) = key_file {
        cmd.env("MURK_KEY_FILE", key_file);
    }
    let out = cmd
        .args(["merge", "--no-edit", branch])
        .current_dir(repo)
        .env("HOME", home)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@test.com")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@test.com")
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn merge_driver_merges_a_non_vault_file_as_text() {
    // `.murk.*` also matches backups and swap files. Both sides change them:
    // a clean text merge where the changes do not overlap, labelled conflict
    // markers where they do, never ours alone with no markers.
    let dir = TempDir::new().unwrap();
    let repo = real_path(dir.path());
    repo_with_merge_driver(&repo);
    fs::write(repo.join(".murk.bak"), "one\ntwo\nthree\n").unwrap();
    fs::write(repo.join(".murk.orig"), "one\ntwo\nthree\nfour\nfive\n").unwrap();
    git_ok(&repo, &["add", "."]);
    git_ok(&repo, &["commit", "-qm", "base"]);

    git_ok(&repo, &["checkout", "-qb", "theirs"]);
    fs::write(repo.join(".murk.bak"), "THEIRS\ntwo\nthree\n").unwrap();
    fs::write(repo.join(".murk.orig"), "one\ntwo\nthree\nfour\nFIVE\n").unwrap();
    git_ok(&repo, &["commit", "-qam", "theirs"]);
    git_ok(&repo, &["checkout", "-q", "main"]);
    fs::write(repo.join(".murk.bak"), "OURS\ntwo\nthree\n").unwrap();
    fs::write(repo.join(".murk.orig"), "ONE\ntwo\nthree\nfour\nfive\n").unwrap();
    git_ok(&repo, &["commit", "-qam", "ours"]);

    let (merged, stderr) = git_merge_as(dir.path(), &repo, "theirs", None);
    assert!(!merged, "merge succeeded");
    assert!(
        stderr.contains(".murk.bak is not a murk vault: merged as text, with conflict markers"),
        "{stderr}"
    );
    let bak = working_tree_text(&repo.join(".murk.bak"));
    assert!(
        bak.contains("<<<<<<< ours:.murk.bak\nOURS\n")
            && bak.contains(">>>>>>> theirs:.murk.bak")
            && bak.contains("THEIRS"),
        "{bak}"
    );
    assert_eq!(
        working_tree_text(&repo.join(".murk.orig")),
        "ONE\ntwo\nthree\nfour\nFIVE\n"
    );
}

/// Run `murk merge-driver -- BASE OURS THEIRS PATH` on files in `dir` and
/// return (exit code, stderr).
fn run_driver(
    dir: &std::path::Path,
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
    path: &str,
) -> (i32, String) {
    for (name, bytes) in [("b", base), ("o", ours), ("t", theirs)] {
        fs::write(dir.join(name), bytes).unwrap();
    }
    let out = murk_bin(dir)
        .current_dir(dir)
        .args(["merge-driver", "--", "b", "o", "t", path])
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A vault (base) and the same vault after a save (ours), both real.
fn base_and_ours_vaults() -> (Vec<u8>, Vec<u8>) {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let base = fs::read(dir.path().join("test.murk")).unwrap();
    murk(&dir, &key)
        .args(["add", "NEW", "--vault", "test.murk"])
        .write_stdin("v\n")
        .assert()
        .success();
    (base, fs::read(dir.path().join("test.murk")).unwrap())
}

/// The driver refused: exit 1, both sides between markers in ours, and a
/// message that it does not merge a vault as text naming `unreadable`.
fn assert_refused_with_markers(work: &std::path::Path, code: i32, stderr: &str, unreadable: &str) {
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("murk never merges a vault as text") && stderr.contains(unreadable),
        "{stderr}"
    );
    let merged = fs::read_to_string(work.join("o")).unwrap();
    assert!(
        merged.starts_with("<<<<<<< ours:test.murk\n")
            && merged.contains("\n=======\n")
            && merged.contains(">>>>>>> theirs:test.murk"),
        "{merged}"
    );
}

#[test]
fn merge_driver_never_merges_a_damaged_vault_side_as_text() {
    // theirs is the base vault re-saved with a BOM, with a stray line, or
    // with a key renamed: still a vault, so a conflict with markers and a
    // message, never a silent text merge that commits a vault murk can't read.
    let (base, ours) = base_and_ours_vaults();
    let text = String::from_utf8(base.clone()).unwrap();
    let damaged: [(&str, Vec<u8>); 3] = [
        ("bom", [&b"\xef\xbb\xbf"[..], &base].concat()),
        ("stray line", [&base[..], b"# stray line\n"].concat()),
        (
            "renamed key",
            text.replacen("\"version\"", "\"versionx\"", 1).into_bytes(),
        ),
    ];
    for (what, theirs) in damaged {
        let work = TempDir::new().unwrap();
        let (code, stderr) = run_driver(work.path(), &base, &ours, &theirs, "test.murk");
        assert_refused_with_markers(work.path(), code, &stderr, "on theirs");
        assert!(!stderr.contains("merged as text"), "{what}: {stderr}");
    }
}

#[test]
fn merge_driver_never_merges_a_vault_on_one_side_only_as_text() {
    let (base, ours) = base_and_ours_vaults();
    let work = TempDir::new().unwrap();
    // theirs overwrote the vault with something else.
    let (code, stderr) = run_driver(work.path(), &base, &ours, b"not a vault\n", "test.murk");
    assert_refused_with_markers(work.path(), code, &stderr, "on theirs");
    // Only ours is a vault, base and theirs are plain text.
    let (code, stderr) = run_driver(work.path(), b"old\n", &ours, b"new\n", "test.murk");
    assert_refused_with_markers(work.path(), code, &stderr, "on base, theirs");
    // A vault next to empty base and theirs.
    let (code, stderr) = run_driver(work.path(), b"", &ours, b"", "test.murk");
    assert_refused_with_markers(work.path(), code, &stderr, "on base, theirs");
}

#[test]
fn merge_driver_refuses_a_vault_it_cannot_parse_instead_of_merging_text() {
    // A newer format version is still a vault: never merged as text, whether
    // every side has it or only ours, next to empty base and theirs.
    let (base, _) = base_and_ours_vaults();
    let mut json: serde_json::Value = serde_json::from_slice(&base).unwrap();
    json["version"] = "4.0".into();
    let newer = serde_json::to_vec_pretty(&json).unwrap();
    let mut ours_json = json.clone();
    ours_json["vault_name"] = "ours".into();
    let ours = serde_json::to_vec_pretty(&ours_json).unwrap();
    let mut theirs_json = json;
    theirs_json["vault_name"] = "theirs".into();
    let theirs = serde_json::to_vec_pretty(&theirs_json).unwrap();

    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(work.path(), &newer, &ours, &theirs, "test.murk");
    assert_refused_with_markers(work.path(), code, &stderr, "on base, ours, theirs");
    let (code, stderr) = run_driver(work.path(), b"", &ours, b"", "test.murk");
    assert_refused_with_markers(work.path(), code, &stderr, "on base, ours, theirs");
}

#[test]
fn merge_driver_damaged_vault_side_ends_in_a_git_conflict() {
    // End to end: theirs re-saved the vault with a BOM. git must record a
    // conflict, and the working file must show both sides.
    let dir = TempDir::new().unwrap();
    let base = real_path(dir.path());
    let (home, repo) = (base.join("home"), base.join("repo"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    repo_with_merge_driver(&repo);
    murk_bin(&home)
        .args(["init"])
        .current_dir(&repo)
        .write_stdin("alice\n")
        .assert()
        .success();
    git_ok(&repo, &["add", ".gitattributes", ".murk"]);
    git_ok(&repo, &["commit", "-qm", "vault"]);
    git_ok(&repo, &["checkout", "-qb", "theirs"]);
    let vault = fs::read(repo.join(".murk")).unwrap();
    fs::write(repo.join(".murk"), [&b"\xef\xbb\xbf"[..], &vault].concat()).unwrap();
    git_ok(&repo, &["commit", "-qam", "bom"]);
    git_ok(&repo, &["checkout", "-q", "main"]);
    let key_file = stored_key_path(&home);
    murk_bin(&home)
        .args(["add", "OURS"])
        .current_dir(&repo)
        .env("MURK_KEY_FILE", &key_file)
        .write_stdin("v\n")
        .assert()
        .success();
    git_ok(&repo, &["commit", "-qam", "ours"]);

    let (merged, stderr) = git_merge_as(&home, &repo, "theirs", Some(&key_file));
    assert!(!merged, "merge succeeded: {stderr}");
    assert!(
        stderr.contains("murk never merges a vault as text"),
        "{stderr}"
    );
    let file = working_tree_text(&repo.join(".murk"));
    assert!(file.starts_with("<<<<<<< ours:.murk\n"), "{file}");
}

#[test]
fn merge_driver_keeps_ours_for_a_binary_file_and_reports_a_conflict() {
    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(work.path(), b"a\0b", b"a\0o", b"a\0t", ".murk.swp");
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("cannot merge it as text"), "{stderr}");
    assert_eq!(fs::read(work.path().join("o")).unwrap(), b"a\0o");
}

#[test]
fn merge_driver_takes_a_vault_named_like_a_flag_as_a_path() {
    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(
        work.path(),
        b"1\n2\n3\n",
        b"A\n2\n3\n",
        b"1\n2\nC\n",
        "-h.murk",
    );
    assert_eq!(code, 0, "{stderr}");
    assert!(!stderr.contains("Usage"), "{stderr}");
    assert_eq!(fs::read(work.path().join("o")).unwrap(), b"A\n2\nC\n");
}

#[test]
fn merge_driver_add_add_of_a_vault_shows_both_sides_and_what_to_redo() {
    // Two branches each create .murk.staging: two separate vaults.
    let dir = TempDir::new().unwrap();
    let base = real_path(dir.path());
    let (home, repo) = (base.join("home"), base.join("repo"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    repo_with_merge_driver(&repo);
    git_ok(&repo, &["add", ".gitattributes"]);
    git_ok(&repo, &["commit", "-qm", "attrs"]);
    // The first init stores alice's key; the second, on the other branch,
    // creates another vault with that key loaded.
    let key_file = std::cell::RefCell::new(None::<std::path::PathBuf>);
    let create = |secret: &str| {
        let mut init = murk_bin(&home);
        init.args(["init", "--vault", ".murk.staging"])
            .current_dir(&repo)
            .write_stdin("alice\n");
        if let Some(key) = key_file.borrow().as_ref() {
            init.env("MURK_KEY_FILE", key);
        }
        let out = init.assert().success();
        if key_file.borrow().is_none() {
            *key_file.borrow_mut() = Some(saved_key_path(&out.get_output().stderr));
        }
        murk_bin(&home)
            .args(["add", secret, "--vault", ".murk.staging"])
            .current_dir(&repo)
            .env("MURK_KEY_FILE", key_file.borrow().as_ref().unwrap())
            .write_stdin("v\n")
            .assert()
            .success();
        git_ok(&repo, &["add", ".murk.staging"]);
        git_ok(&repo, &["commit", "-qm", secret]);
    };
    git_ok(&repo, &["checkout", "-qb", "theirs"]);
    create("THEIRS_ONLY");
    git_ok(&repo, &["checkout", "-q", "main"]);
    create("OURS_ONLY");
    let ours = working_tree_text(&repo.join(".murk.staging"));

    let (merged, stderr) = git_merge_as(&home, &repo, "theirs", key_file.borrow().as_deref());
    assert!(!merged, "merge succeeded");
    let keep_ours = stderr
        .lines()
        .find(|l| l.contains("git checkout --ours -- .murk.staging"))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert!(
        keep_ours.contains("THEIRS_ONLY") && !keep_ours.contains("OURS_ONLY"),
        "{stderr}"
    );
    let keep_theirs = stderr
        .lines()
        .find(|l| l.contains("git checkout --theirs -- .murk.staging"))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert!(keep_theirs.contains("OURS_ONLY"), "{stderr}");
    let file = working_tree_text(&repo.join(".murk.staging"));
    assert!(
        file.starts_with("<<<<<<< ours:.murk.staging\n")
            && file.contains(ours.trim_end())
            && file.contains("THEIRS_ONLY")
            && file.contains(">>>>>>> theirs:.murk.staging"),
        "{file}"
    );
}

#[test]
fn merge_driver_uses_the_key_murk_key_file_names() {
    // .murk.prod has its own key. The driver takes the key from git's
    // environment, as every other command does: with no key it cannot merge,
    // with .murk.prod's key loaded it does.
    let dir = TempDir::new().unwrap();
    let base = real_path(dir.path());
    let (home, repo) = (base.join("home"), base.join("repo"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    repo_with_merge_driver(&repo);
    murk_bin(&home)
        .args(["init"])
        .current_dir(&repo)
        .write_stdin("alice\n")
        .assert()
        .success();
    let out = murk_bin(&home)
        .args(["init", "--vault", ".murk.prod", "--separate-key"])
        .current_dir(&repo)
        .write_stdin("alice\n")
        .assert()
        .success();
    let prod_key = saved_key_path(&out.get_output().stderr);
    let add = |key: &str| {
        murk_bin(&home)
            .args(["add", key, "--vault", ".murk.prod"])
            .current_dir(&repo)
            .env("MURK_KEY_FILE", &prod_key)
            .write_stdin("v\n")
            .assert()
            .success();
    };
    git_ok(&repo, &["add", ".gitattributes", ".murk", ".murk.prod"]);
    git_ok(&repo, &["commit", "-qm", "vaults"]);
    git_ok(&repo, &["checkout", "-qb", "theirs"]);
    add("THEIRS");
    git_ok(&repo, &["commit", "-qam", "theirs"]);
    git_ok(&repo, &["checkout", "-q", "main"]);
    add("OURS");
    git_ok(&repo, &["commit", "-qam", "ours"]);

    let (merged, stderr) = git_merge_as(&home, &repo, "theirs", None);
    assert!(!merged, "merged with no key: {stderr}");
    git_ok(&repo, &["merge", "--abort"]);
    let (merged, stderr) = git_merge_as(&home, &repo, "theirs", Some(&prod_key));
    assert!(merged, "merge failed: {stderr}");
    for key in ["OURS", "THEIRS"] {
        get_ok(&home, &repo, ".murk.prod", key, "v", &prod_key);
    }
}

#[test]
fn merge_driver_refuses_when_the_loaded_key_is_a_grant() {
    // .murk.prod's writes are by its owner; the merge runs with a grant key
    // for .murk.prod loaded, so it refuses.
    let dir = TempDir::new().unwrap();
    let base = real_path(dir.path());
    let (home, repo) = (base.join("home"), base.join("repo"));
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    repo_with_merge_driver(&repo);
    murk_bin(&home)
        .args(["init"])
        .current_dir(&repo)
        .write_stdin("alice\n")
        .assert()
        .success();
    let out = murk_bin(&home)
        .args(["init", "--vault", ".murk.prod", "--separate-key"])
        .current_dir(&repo)
        .write_stdin("alice\n")
        .assert()
        .success();
    let prod_key = saved_key_path(&out.get_output().stderr);
    let add = |key: &str| {
        murk_bin(&home)
            .args(["add", key, "--vault", ".murk.prod"])
            .current_dir(&repo)
            .env("MURK_KEY_FILE", &prod_key)
            .write_stdin("v\n")
            .assert()
            .success();
    };
    add("X");
    let grant = base.join("grant.key");
    murk_bin(&home)
        .args([
            "agent",
            "grant",
            "--name",
            "g",
            "--only",
            "X",
            "--vault",
            ".murk.prod",
            "--out",
        ])
        .arg(&grant)
        .current_dir(&repo)
        .env("MURK_KEY_FILE", &prod_key)
        .assert()
        .success();

    git_ok(&repo, &["add", ".gitattributes", ".murk", ".murk.prod"]);
    git_ok(&repo, &["commit", "-qm", "vaults"]);
    git_ok(&repo, &["checkout", "-qb", "theirs"]);
    add("THEIRS");
    git_ok(&repo, &["commit", "-qam", "theirs"]);
    git_ok(&repo, &["checkout", "-q", "main"]);
    add("OURS");
    git_ok(&repo, &["commit", "-qam", "ours"]);

    let (merged, stderr) = git_merge_as(&home, &repo, "theirs", Some(&grant));
    assert!(!merged, "merge succeeded");
    assert!(stderr.contains("read-only"), "{stderr}");
}

#[test]
fn setup_merge_driver_replaces_an_old_driver_line() {
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    git_ok(
        dir.path(),
        &["config", "merge.murk.driver", "murk merge-driver %O %A %B"],
    );
    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stderr(predicate::str::contains(
            real_path(dir.path())
                .join(".gitattributes")
                .to_string_lossy()
                .into_owned(),
        ));
    let out = std::process::Command::new("git")
        .args(["config", "merge.murk.driver"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "murk merge-driver -- %O %A %B %P\n"
    );
}

#[test]
fn setup_merge_driver_refuses_a_worktree_elsewhere() {
    // core.worktree points at another directory: setup must not write that
    // directory's .gitattributes, nor this one's.
    let dir = TempDir::new().unwrap();
    let base = real_path(dir.path());
    let (repo, other) = (base.join("repo"), base.join("other"));
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&other).unwrap();
    git_ok(&repo, &["init", "-q"]);
    git_ok(&repo, &["config", "core.worktree", other.to_str().unwrap()]);

    murk_bin(&base)
        .args(["setup-merge-driver"])
        .current_dir(&repo)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "does not contain the current directory",
        ));
    assert!(!other.join(".gitattributes").exists());
    assert!(!repo.join(".gitattributes").exists());
}

/// Every value of `merge.murk.driver` in `dir`'s own `.git/config`.
fn driver_values(dir: &std::path::Path) -> Vec<String> {
    let out = std::process::Command::new("git")
        .args(["config", "--local", "--get-all", "merge.murk.driver"])
        .current_dir(dir)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn setup_merge_driver_leaves_a_custom_driver_alone() {
    // One custom line, or two lines (git refuses to set a multi-valued key):
    // refused before anything is written, with a message that names the fix.
    for values in [&["/opt/wrapper.sh %O %A %B %P"][..], &["one", "two"][..]] {
        let dir = TempDir::new().unwrap();
        git_ok(dir.path(), &["init", "-q"]);
        for v in values {
            git_ok(dir.path(), &["config", "--add", "merge.murk.driver", v]);
        }
        murk_bin(dir.path())
            .args(["setup-merge-driver"])
            .current_dir(dir.path())
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("a command murk did not write")
                    .and(predicate::str::contains(
                        "git config --unset-all merge.murk.driver",
                    ))
                    .and(predicate::str::contains("are you in a git repo").not()),
            );
        assert_eq!(driver_values(dir.path()), values, "driver replaced");
        assert!(!dir.path().join(".gitattributes").exists(), "{values:?}");
    }
}

#[test]
fn setup_merge_driver_collapses_lines_murk_wrote() {
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    for v in [
        "murk merge-driver %O %A %B",
        "murk merge-driver %O %A %B %P",
    ] {
        git_ok(dir.path(), &["config", "--add", "merge.murk.driver", v]);
    }
    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .assert()
        .success();
    assert_eq!(
        driver_values(dir.path()),
        ["murk merge-driver -- %O %A %B %P"]
    );
}

#[cfg(unix)]
#[test]
fn setup_merge_driver_prints_a_hostile_path_safely() {
    let dir = TempDir::new().unwrap();
    let repo = dir.path().join("ev\x1b[31mil");
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &["init", "-q"]);
    let out = murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(&repo)
        .assert()
        .success();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(stderr.contains(".gitattributes"), "{stderr}");
    assert!(
        !stderr.contains("\x1b[31m"),
        "raw escape printed: {stderr:?}"
    );
}

/// `bytes` (UTF-8 text) re-encoded as UTF-16 with a byte-order mark, little-
/// or big-endian, as an editor saves it.
fn utf16(bytes: &[u8], little_endian: bool) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).unwrap();
    let mut out = if little_endian {
        vec![0xff, 0xfe]
    } else {
        vec![0xfe, 0xff]
    };
    for unit in text.encode_utf16() {
        out.extend_from_slice(&if little_endian {
            unit.to_le_bytes()
        } else {
            unit.to_be_bytes()
        });
    }
    out
}

#[test]
fn merge_driver_refuses_a_vault_damaged_on_every_side() {
    // No side reads as a vault, and still none is merged as text: with base
    // equal to theirs a text merge would exit 0 with a vault murk can't read.
    let (base, ours) = base_and_ours_vaults();
    type Damage = fn(&[u8]) -> Vec<u8>;
    let damage: [(&str, Damage); 5] = [
        ("bom", |v| [&b"\xef\xbb\xbf"[..], v].concat()),
        ("bom and whitespace", |v| {
            [&b"\xef\xbb\xbf \n\t"[..], v].concat()
        }),
        ("stray trailing line", |v| {
            [v, &b"# stray line\n"[..]].concat()
        }),
        ("stray leading line", |v| {
            [&b"# stray line\n"[..], v].concat()
        }),
        ("renamed version key", |v| {
            String::from_utf8(v.to_vec())
                .unwrap()
                .replacen("\"version\"", "\"versionx\"", 1)
                .into_bytes()
        }),
    ];
    for (what, damaged) in damage {
        let work = TempDir::new().unwrap();
        let (code, stderr) = run_driver(
            work.path(),
            &damaged(&base),
            &damaged(&ours),
            &damaged(&base),
            "test.murk",
        );
        assert_refused_with_markers(work.path(), code, &stderr, "on base, ours, theirs");
        assert!(
            stderr.contains("test.murk may be a vault") && !stderr.contains("merged as text"),
            "{what}: {stderr}"
        );
        let written = fs::read_to_string(work.path().join("o")).unwrap();
        assert!(murk_cli::vault::parse(&written).is_err(), "{what}");
    }
}

#[test]
fn merge_driver_refuses_a_side_with_a_stray_line_before_the_vault() {
    let (base, ours) = base_and_ours_vaults();
    let theirs = [&b"stray line\n"[..], &base].concat();
    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(work.path(), &base, &ours, &theirs, "test.murk");
    assert_refused_with_markers(work.path(), code, &stderr, "on theirs");
    // Two sides are vaults murk reads: the vault advice applies.
    assert!(
        stderr.contains("test.murk is a vault") && stderr.contains("murk verify --vault test.murk"),
        "{stderr}"
    );
}

#[test]
fn merge_driver_refuses_a_truncated_vault_that_names_no_vault_key() {
    // Cut off before any key only a vault has: only the leading `{`, after
    // a BOM and whitespace or not, says it could be a vault.
    let cut = b"{\n  \"version\": \"3.0\",\n  \"created\": \"2026-";
    for (what, side) in [
        ("plain", cut.to_vec()),
        ("bom", [&b"\xef\xbb\xbf  \n"[..], cut].concat()),
    ] {
        let work = TempDir::new().unwrap();
        let theirs = [&side[..], b"theirs"].concat();
        let (code, stderr) = run_driver(work.path(), &side, &side, &theirs, "test.murk");
        assert_refused_with_markers(work.path(), code, &stderr, "on base, ours, theirs");
        assert!(stderr.contains("may be a vault"), "{what}: {stderr}");
    }
}

#[test]
fn merge_driver_refuses_text_that_uses_any_vault_key() {
    // Not JSON and no leading `{`: a vault fragment whose only sign is one
    // key only a vault has, used as a JSON key, with any spacing before the
    // colon. A text merge of these sides would be clean.
    for key in ["recipients", "secrets", "meta", "vault_name", "vault_id"] {
        for spacing in ["", " ", "\n  "] {
            let fragment = format!("  \"version\": \"3.0\",\n  \"{key}\"{spacing}: \"x\",\n");
            let ours = format!("{fragment}ours\n");
            let theirs = format!("theirs\n{fragment}");
            let work = TempDir::new().unwrap();
            let (code, stderr) = run_driver(
                work.path(),
                fragment.as_bytes(),
                ours.as_bytes(),
                theirs.as_bytes(),
                "test.murk",
            );
            assert_refused_with_markers(work.path(), code, &stderr, "on base, ours, theirs");
            assert!(
                stderr.contains("may be a vault"),
                "{key:?}{spacing:?}: {stderr}"
            );
        }
    }
}

#[test]
fn merge_driver_merges_json_and_notes_that_are_not_vaults_as_text() {
    // `.murk.*` also matches ordinary files: JSON with no top-level vault key
    // (also one that has them deeper down, or is an array), and notes that
    // quote a key name. Changes far apart merge cleanly; a change both sides
    // made conflicts with markers.
    let files = [
        (
            ".murk.json",
            "{\n  \"k1\": \"first\",\n  \"version\": \"1.0\",\n  \"nested\": {\"secrets\": []},\n  \"k3\": 3,\n  \"k4\": \"last\"\n}\n",
        ),
        (
            ".murk.list",
            "[\n  \"first\",\n  {\"secrets\": 1, \"meta\": 2},\n  3,\n  \"last\"\n]\n",
        ),
        (
            ".murk.md",
            "first\n\nThe \"secrets\" field lists values; see \"meta\" and \"recipients\".\n\nlast\n",
        ),
    ];
    for (path, base) in files {
        let ours = base.replace("first", "ours");
        let theirs = base.replace("last", "theirs");
        let work = TempDir::new().unwrap();
        let (code, stderr) = run_driver(
            work.path(),
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            path,
        );
        assert_eq!(code, 0, "{path}: {stderr}");
        assert_eq!(
            fs::read_to_string(work.path().join("o")).unwrap(),
            base.replace("first", "ours").replace("last", "theirs"),
            "{path}"
        );

        let theirs = base.replace("first", "theirs");
        let (code, stderr) = run_driver(
            work.path(),
            base.as_bytes(),
            ours.as_bytes(),
            theirs.as_bytes(),
            path,
        );
        assert_eq!(code, 1, "{path}: {stderr}");
        assert!(
            stderr.contains(&format!(
                "{path} is not a murk vault: merged as text, with conflict markers"
            )),
            "{stderr}"
        );
        let merged = fs::read_to_string(work.path().join("o")).unwrap();
        assert!(
            merged.contains(&format!("<<<<<<< ours:{path}\n")) && merged.contains("theirs"),
            "{merged}"
        );
    }
}

#[test]
fn merge_driver_refuses_notes_that_use_a_vault_key_as_maybe_a_vault() {
    // Notes holding a vault fragment: murk cannot tell them from a damaged
    // vault, so it refuses, but without advice that only fits a vault.
    let base = "first\n\n\"secrets\": {}\n\nlast\n";
    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(
        work.path(),
        base.as_bytes(),
        base.replace("first", "ours").as_bytes(),
        base.replace("last", "theirs").as_bytes(),
        ".murk.md",
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains(".murk.md may be a vault, but murk cannot read it on base, ours, theirs")
            && stderr.contains("merge it by hand")
            && !stderr.contains("murk verify")
            && !stderr.contains("redo the other side's changes with murk"),
        "{stderr}"
    );
    let merged = fs::read_to_string(work.path().join("o")).unwrap();
    assert!(
        merged.starts_with("<<<<<<< ours:.murk.md\n") && merged.contains(">>>>>>> theirs:.murk.md"),
        "{merged}"
    );
}

#[test]
fn merge_driver_refuses_a_vault_saved_as_utf16() {
    let (base, ours) = base_and_ours_vaults();
    let markers = |work: &std::path::Path| {
        let merged = fs::read(work.join("o")).unwrap();
        assert!(
            merged.starts_with(b"<<<<<<< ours:test.murk\n")
                && merged.ends_with(b">>>>>>> theirs:test.murk\n"),
            "{}",
            String::from_utf8_lossy(&merged)
        );
    };
    // theirs re-saved as UTF-16.
    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(work.path(), &base, &ours, &utf16(&base, true), "test.murk");
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("test.murk is a vault, but murk cannot read it on theirs")
            && stderr.contains("theirs: UTF-16 text")
            && !stderr.contains("not a murk vault"),
        "{stderr}"
    );
    markers(work.path());
    // Every side, little-endian, then big-endian.
    for little_endian in [true, false] {
        let work = TempDir::new().unwrap();
        let (code, stderr) = run_driver(
            work.path(),
            &utf16(&base, little_endian),
            &utf16(&ours, little_endian),
            &utf16(&base, little_endian),
            "test.murk",
        );
        assert_eq!(code, 1, "{stderr}");
        assert!(
            stderr.contains(
                "test.murk may be a vault, but murk cannot read it on base, ours, theirs"
            ) && !stderr.contains("not a murk vault"),
            "{stderr}"
        );
        markers(work.path());
    }
    // UTF-16 notes are still left to git, which cannot merge them as text.
    let work = TempDir::new().unwrap();
    let ours_notes = utf16(b"ours\n", true);
    let (code, stderr) = run_driver(
        work.path(),
        &utf16(b"base\n", true),
        &ours_notes,
        &utf16(b"theirs\n", true),
        ".murk.txt",
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains(".murk.txt is not a murk vault"), "{stderr}");
    assert_eq!(fs::read(work.path().join("o")).unwrap(), ours_notes);
}

#[test]
fn merge_driver_without_a_path_names_no_file_it_cannot_know() {
    // A driver line written before 0.14 passes no %P: the file may be
    // .murk.staging, so no hint may name .murk.
    let (base, ours) = base_and_ours_vaults();
    let work = TempDir::new().unwrap();
    for (name, bytes) in [
        ("b", base.clone()),
        ("o", ours),
        ("t", [&b"\xef\xbb\xbf"[..], &base].concat()),
    ] {
        fs::write(work.path().join(name), bytes).unwrap();
    }
    let out = murk_bin(work.path())
        .current_dir(work.path())
        .args(["merge-driver", "--", "b", "o", "t"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        !stderr.contains("-- .murk") && !stderr.contains(".murk is"),
        "{stderr}"
    );
    assert!(
        stderr.contains("does not pass the file name (%P)")
            && stderr.contains("run murk setup-merge-driver again")
            && stderr.contains("the file git is merging (see git status) is a vault")
            && stderr.contains("git checkout --ours -- <file>"),
        "{stderr}"
    );
    let merged = fs::read_to_string(work.path().join("o")).unwrap();
    assert!(
        merged.starts_with("<<<<<<< ours\n") && merged.ends_with(">>>>>>> theirs\n"),
        "{merged}"
    );
}

#[cfg(unix)]
#[test]
fn merge_driver_says_ours_is_unchanged_when_the_merged_vault_cannot_be_written() {
    // theirs changed nothing, so the keyless merge is clean and only the
    // write fails: the directory holding ours is read-only.
    use std::os::unix::fs::PermissionsExt;
    let (base, ours) = base_and_ours_vaults();
    let work = TempDir::new().unwrap();
    let ro = work.path().join("ro");
    fs::create_dir(&ro).unwrap();
    fs::write(work.path().join("b"), &base).unwrap();
    fs::write(work.path().join("t"), &base).unwrap();
    fs::write(ro.join("o"), &ours).unwrap();
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o555)).unwrap();
    let out = murk_bin(work.path())
        .current_dir(work.path())
        .args(["merge-driver", "--", "b", "ro/o", "t", "test.murk"])
        .output()
        .unwrap();
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o755)).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("writing merged vault")
            && stderr.contains("the working file test.murk is still ours, unchanged")
            && stderr.contains("theirs was NOT merged")
            && stderr.contains("git checkout --ours -- test.murk"),
        "{stderr}"
    );
    assert_eq!(fs::read(ro.join("o")).unwrap(), ours);
}

#[test]
fn merge_driver_counts_a_whitespace_only_base_as_no_base() {
    // Both branches created the vault, and the base git hands over holds
    // only a newline: still the add/add case, not an unreadable base.
    let (vault_a, vault_b) = base_and_ours_vaults();
    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(work.path(), b"\n", &vault_a, &vault_b, "test.murk");
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("both branches created test.murk as a new vault"),
        "{stderr}"
    );
}

#[test]
fn merge_driver_prints_a_hostile_vault_path_safely() {
    let (base, ours) = base_and_ours_vaults();
    let path = "ev\x1b]0;pwned\x07il.murk";
    let escaped = "ev\\u{1b}]0;pwned\\u{7}il.murk";
    let work = TempDir::new().unwrap();
    let theirs = [&b"\xef\xbb\xbf"[..], &base].concat();
    // A refusal, and a text merge with a conflict.
    for (base, ours, theirs) in [
        (&base[..], &ours[..], &theirs[..]),
        (b"base\n", b"ours\n", b"theirs\n"),
    ] {
        let (code, stderr) = run_driver(work.path(), base, ours, theirs, path);
        assert_eq!(code, 1, "{stderr}");
        assert!(!stderr.contains('\x1b'), "raw escape printed: {stderr:?}");
        assert!(stderr.contains(escaped), "{stderr}");
    }
}

#[test]
fn merge_driver_refuses_a_side_over_the_size_limit() {
    // A vault padded past 64 MiB: refused from its length, as a vault.
    let (base, ours) = base_and_ours_vaults();
    let mut theirs = base.clone();
    theirs.resize(base.len() + 65 * 1024 * 1024, b' ');
    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(work.path(), &base, &ours, &theirs, "test.murk");
    assert_refused_with_markers(work.path(), code, &stderr, "on theirs");
    assert!(
        stderr.contains("theirs: vault parse error: vault file size exceeds the 64 MiB limit"),
        "{stderr}"
    );
}

#[test]
fn merge_driver_refuses_a_text_merge_whose_result_could_be_a_vault() {
    // No side uses `"secrets"` as a key, but the clean text merge does.
    let work = TempDir::new().unwrap();
    let (code, stderr) = run_driver(
        work.path(),
        b"\"secrets\"\nA\n\nB\n:\n",
        b"\"secrets\"\n\nB\n:\n",
        b"\"secrets\"\nA\n\n:\n",
        "test.murk",
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(
        stderr.contains("merged as text, test.murk may be a vault, but murk cannot read it"),
        "{stderr}"
    );
    let merged = fs::read_to_string(work.path().join("o")).unwrap();
    assert!(
        merged.starts_with("<<<<<<< ours:test.murk\n\"secrets\"\n\nB\n"),
        "{merged}"
    );
}

#[test]
fn setup_merge_driver_leaves_a_custom_driver_in_global_or_command_config_alone() {
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    let global = dir.path().join("global.gitconfig");
    fs::write(
        &global,
        "[merge \"murk\"]\n\tdriver = /opt/global-wrapper %O %A %B %P\n",
    )
    .unwrap();
    let envs: [&[(&str, &std::ffi::OsStr)]; 2] = [
        &[("GIT_CONFIG_GLOBAL", global.as_os_str())],
        &[
            ("GIT_CONFIG_COUNT", "1".as_ref()),
            ("GIT_CONFIG_KEY_0", "merge.murk.driver".as_ref()),
            (
                "GIT_CONFIG_VALUE_0",
                "/opt/env-wrapper %O %A %B %P".as_ref(),
            ),
        ],
    ];
    for env in envs {
        murk_bin(dir.path())
            .args(["setup-merge-driver"])
            .current_dir(dir.path())
            .envs(env.iter().copied())
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("a command murk did not write")
                    .and(predicate::str::contains("-wrapper %O %A %B %P")),
            );
        assert!(!dir.path().join(".gitattributes").exists());
        assert!(driver_values(dir.path()).is_empty());
    }
}

#[test]
fn setup_merge_driver_prints_a_hostile_custom_driver_safely() {
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    git_ok(
        dir.path(),
        &["config", "merge.murk.driver", "evil\x1b[2Jcmd %O"],
    );
    let out = murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(!stderr.contains('\x1b'), "raw escape printed: {stderr:?}");
    assert!(stderr.contains("evil\\u{1b}[2Jcmd %O"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn setup_merge_driver_prints_git_rev_parse_errors_safely() {
    // git replaces control bytes in its errors, but not a right-to-left
    // override, which can disguise the rest of the line.
    let dir = TempDir::new().unwrap();
    let out = murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .env("GIT_DIR", dir.path().join("no\u{202e}git"))
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(stderr.contains("git rev-parse failed"), "{stderr}");
    assert!(
        !stderr.contains('\u{202e}'),
        "raw override printed: {stderr:?}"
    );
    assert!(stderr.contains("no\\u{202e}git"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn setup_merge_driver_prints_git_config_errors_safely() {
    // The repository's git dir has a right-to-left override in its name, and
    // a stale lock makes git config fail with an error that names it.
    let dir = TempDir::new().unwrap();
    let base = real_path(dir.path());
    let (repo, git_dir) = (base.join("repo"), base.join("g\u{202e}it"));
    fs::create_dir_all(&repo).unwrap();
    git_ok(
        &repo,
        &[
            "init",
            "-q",
            "--separate-git-dir",
            git_dir.to_str().unwrap(),
        ],
    );
    fs::write(git_dir.join("config.lock"), "").unwrap();
    let out = murk_bin(&base)
        .args(["setup-merge-driver"])
        .current_dir(&repo)
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&out.get_output().stderr);
    assert!(
        stderr.contains("git config merge.murk.name failed"),
        "{stderr}"
    );
    assert!(
        !stderr.contains('\u{202e}'),
        "raw override printed: {stderr:?}"
    );
    assert!(stderr.contains("g\\u{202e}it"), "{stderr}");
}

/// Run setup in `dir`: it must refuse, name each of `lines` (`FILE:N: TEXT`),
/// and configure no driver.
fn assert_setup_refuses_attribute(dir: &std::path::Path, lines: &[&str]) {
    let out = murk_bin(dir)
        .args(["setup-merge-driver"])
        .current_dir(dir)
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("already set a merge attribute") && stderr.contains("changed nothing"),
        "{stderr}"
    );
    for line in lines {
        assert!(stderr.contains(line), "{line}: {stderr}");
    }
    assert!(driver_values(dir).is_empty(), "{stderr}");
}

#[test]
fn setup_merge_driver_leaves_a_custom_merge_attribute_alone() {
    // Appending `*.murk merge=murk` would silently override these (the last
    // matching line wins), or be overridden by .git/info/attributes.
    for (file, contents, shown) in [
        (
            ".gitattributes",
            "*.murk merge=custom\n",
            ".gitattributes:1: *.murk merge=custom",
        ),
        (
            ".gitattributes",
            "# mine\n.murk.* merge=union",
            ".gitattributes:2: .murk.* merge=union",
        ),
        (
            ".gitattributes",
            "*.murk binary\n",
            ".gitattributes:1: *.murk binary",
        ),
        (
            ".git/info/attributes",
            "*.murk merge=custom\n",
            ".git/info/attributes:1: *.murk merge=custom",
        ),
        (
            ".gitattributes",
            "prod.murk merge=custom\n",
            ".gitattributes:1: prod.murk merge=custom",
        ),
        (
            ".gitattributes",
            "/config/.murk.prod merge=custom\n",
            ".gitattributes:1: /config/.murk.prod merge=custom",
        ),
        (
            ".gitattributes",
            "[ps]rod.murk -merge\n",
            ".gitattributes:1: [ps]rod.murk -merge",
        ),
        (
            ".gitattributes",
            "[attr]keep -merge\nprod.murk keep\n",
            ".gitattributes:2: prod.murk keep",
        ),
        (
            ".gitattributes",
            "prod.murk !merge\n",
            ".gitattributes:1: prod.murk !merge",
        ),
        // A leading `*` that names a driver also covers `.murk.prod`.
        (
            ".gitattributes",
            "*.prod merge=custom\n",
            ".gitattributes:1: *.prod merge=custom",
        ),
        // git decodes `\155` to `m`: this is `prod.murk`.
        (
            ".gitattributes",
            "\"prod.\\155urk\" merge=custom\n",
            ".gitattributes:1: \"prod.\\155urk\" merge=custom",
        ),
        // A directory glob with no vault in it yet, a quoted name and a
        // negated class.
        (
            ".gitattributes",
            "secrets/** merge=custom\n",
            ".gitattributes:1: secrets/** merge=custom",
        ),
        (
            ".gitattributes",
            "\"prod.murk\" merge=custom\n",
            ".gitattributes:1: \"prod.murk\" merge=custom",
        ),
        (
            ".gitattributes",
            "[!a]rod.murk merge=custom\n",
            ".gitattributes:1: [!a]rod.murk merge=custom",
        ),
    ] {
        let dir = TempDir::new().unwrap();
        git_ok(dir.path(), &["init", "-q"]);
        let path = dir.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        assert_setup_refuses_attribute(dir.path(), &[shown]);
        assert_eq!(fs::read_to_string(&path).unwrap(), contents, "{file}");
        if file != ".gitattributes" {
            assert!(!dir.path().join(".gitattributes").exists());
        }
    }
}

#[test]
fn setup_merge_driver_leaves_a_custom_attribute_from_other_sources_alone() {
    // core.attributesFile, and a .gitattributes in a subdirectory.
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    let global = dir.path().join("attributes");
    fs::write(&global, "staging.murk merge=custom\n").unwrap();
    git_ok(
        dir.path(),
        &["config", "core.attributesFile", global.to_str().unwrap()],
    );
    assert_setup_refuses_attribute(dir.path(), &["attributes:1: staging.murk merge=custom"]);
    assert!(!dir.path().join(".gitattributes").exists());

    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    fs::create_dir_all(dir.path().join("config")).unwrap();
    fs::write(
        dir.path().join("config/.gitattributes"),
        "*.murk merge=custom\n",
    )
    .unwrap();
    assert_setup_refuses_attribute(
        dir.path(),
        &["config/.gitattributes:1: *.murk merge=custom"],
    );
    assert!(!dir.path().join(".gitattributes").exists());
}

#[test]
fn setup_merge_driver_judges_attribute_patterns_by_what_they_could_match() {
    // A wildcard, a quoted pattern and a negated class each match a vault
    // name. Whether that vault is tracked, untracked or absent, appending
    // murk's lines would override the attribute, so setup refuses.
    for (line, vault) in [
        ("prod.* merge=custom", "prod.murk"),
        ("\"my vault.murk\" merge=custom", "my vault.murk"),
        ("[!x].murk merge=custom", "a.murk"),
    ] {
        for state in ["tracked", "untracked", "absent"] {
            let dir = TempDir::new().unwrap();
            git_ok(dir.path(), &["init", "-q"]);
            let attributes = format!("{line}\n");
            fs::write(dir.path().join(".gitattributes"), &attributes).unwrap();
            if state != "absent" {
                fs::write(dir.path().join(vault), "{}\n").unwrap();
            }
            if state == "tracked" {
                git_ok(dir.path(), &["add", "--", vault]);
            }
            assert_setup_refuses_attribute(dir.path(), &[&format!(".gitattributes:1: {line}")]);
            assert_eq!(
                fs::read_to_string(dir.path().join(".gitattributes")).unwrap(),
                attributes,
                "{line} ({state})"
            );
        }
    }
    // Lines that cannot touch a vault's merge attribute do not stop setup.
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    let attributes = "prod.txt merge=union\n*.png binary\n*.png -merge\n*.jpg !merge\n*.murk diff\n[!.]murk -merge\n";
    fs::write(dir.path().join(".gitattributes"), attributes).unwrap();
    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(dir.path().join(".gitattributes")).unwrap(),
        format!("{attributes}*.murk merge=murk\n.murk.* merge=murk\n")
    );
}

#[test]
fn setup_merge_driver_follows_gits_case_rules_for_classes() {
    // With core.ignorecase=false git matches case-sensitively, so `[!M]`
    // matches `m`; with it, refusing is the safe side. `.[!m]urk` cannot
    // match `.murk` in either mode.
    for ignorecase in ["false", "true"] {
        for line in [
            ".[!M]urk merge=custom",
            ".[^M]urk merge=custom",
            ".[!A-Z]urk merge=custom",
            ".[!M]urk.prod merge=custom",
            ".[a-z]urk merge=custom",
        ] {
            let dir = TempDir::new().unwrap();
            git_ok(dir.path(), &["init", "-q"]);
            git_ok(dir.path(), &["config", "core.ignorecase", ignorecase]);
            let attributes = format!("{line}\n");
            fs::write(dir.path().join(".gitattributes"), &attributes).unwrap();
            assert_setup_refuses_attribute(dir.path(), &[&format!(".gitattributes:1: {line}")]);
            assert_eq!(
                fs::read_to_string(dir.path().join(".gitattributes")).unwrap(),
                attributes,
                "{line} (ignorecase={ignorecase})"
            );
        }
        let dir = TempDir::new().unwrap();
        git_ok(dir.path(), &["init", "-q"]);
        git_ok(dir.path(), &["config", "core.ignorecase", ignorecase]);
        fs::write(dir.path().join(".gitattributes"), ".[!m]urk merge=custom\n").unwrap();
        murk_bin(dir.path())
            .args(["setup-merge-driver"])
            .current_dir(dir.path())
            .assert()
            .success();
    }
}

#[test]
fn setup_merge_driver_finishes_quickly_in_a_large_repository() {
    // 20000 tracked vault-named paths, more than a pipe holds: setup must
    // not do per-path work that can block.
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    let blob = std::process::Command::new("git")
        .args(["hash-object", "-w", "--stdin"])
        .current_dir(dir.path())
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let blob = String::from_utf8_lossy(&blob.stdout).trim().to_string();
    let index: String = (0..20_000)
        .map(|n| format!("100644 {blob}\tvaults/dir{}/v{n}.murk\n", n % 100))
        .collect();
    let mut child = std::process::Command::new("git")
        .args(["update-index", "--index-info"])
        .current_dir(dir.path())
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut child.stdin.take().unwrap(), index.as_bytes()).unwrap();
    assert!(child.wait().unwrap().success());

    let start = std::time::Instant::now();
    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .timeout(std::time::Duration::from_secs(60))
        .assert()
        .success();
    assert!(start.elapsed() < std::time::Duration::from_secs(60));
}

#[test]
fn setup_merge_driver_writes_nothing_when_git_config_fails() {
    // A stale lock makes git config fail: .gitattributes must not be left
    // naming a driver git does not have. Once the lock is gone, a rerun
    // finishes the setup.
    let dir = TempDir::new().unwrap();
    git_ok(dir.path(), &["init", "-q"]);
    let attributes = dir.path().join(".gitattributes");
    fs::write(&attributes, "*.txt text\n").unwrap();
    let lock = dir.path().join(".git").join("config.lock");
    fs::write(&lock, "").unwrap();
    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("git config merge.murk.name failed")
                .and(predicate::str::contains(".gitattributes was not changed")),
        );
    assert_eq!(fs::read_to_string(&attributes).unwrap(), "*.txt text\n");

    fs::remove_file(&lock).unwrap();
    murk_bin(dir.path())
        .args(["setup-merge-driver"])
        .current_dir(dir.path())
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(&attributes).unwrap(),
        "*.txt text\n*.murk merge=murk\n.murk.* merge=murk\n"
    );
    assert_eq!(
        driver_values(dir.path()),
        ["murk merge-driver -- %O %A %B %P"]
    );
}

// ── codename + repo ──

#[test]
fn info_displays_codename() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("secret\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("codename"));
}

#[test]
fn info_displays_self_marker_and_key_source() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("*").and(predicate::str::contains("key")));
}

#[test]
fn codename_changes_when_vault_changes() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Get info output after adding first secret.
    murk(&dir, &key)
        .args(["add", "A", "--vault", "test.murk"])
        .write_stdin("val1\n")
        .assert()
        .success();
    let out1 = murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .output()
        .unwrap();
    let info1 = String::from_utf8(out1.stdout).unwrap();

    // Get info output after adding second secret.
    murk(&dir, &key)
        .args(["add", "B", "--vault", "test.murk"])
        .write_stdin("val2\n")
        .assert()
        .success();
    let out2 = murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .output()
        .unwrap();
    let info2 = String::from_utf8(out2.stdout).unwrap();

    // Extract codename lines.
    let cn1 = info1.lines().find(|l| l.contains("codename")).unwrap();
    let cn2 = info2.lines().find(|l| l.contains("codename")).unwrap();
    assert_ne!(
        cn1, cn2,
        "codename should change when vault content changes"
    );
}

#[test]
fn codename_is_deterministic() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "X", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    let out1 = murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .output()
        .unwrap();
    let out2 = murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .output()
        .unwrap();

    let info1 = String::from_utf8(out1.stdout).unwrap();
    let info2 = String::from_utf8(out2.stdout).unwrap();

    let cn1 = info1.lines().find(|l| l.contains("codename")).unwrap();
    let cn2 = info2.lines().find(|l| l.contains("codename")).unwrap();
    assert_eq!(cn1, cn2, "same file should produce same codename");
}

#[test]
fn restore_recovers_key_from_phrase() {
    let dir = TempDir::new().unwrap();
    let (murk_key, _pubkey) = init_vault(&dir);

    // Get the recovery phrase.
    let output = murk(&dir, &murk_key).arg("recover").output().unwrap();
    let phrase = String::from_utf8(output.stdout).unwrap().trim().to_string();
    assert_eq!(phrase.split_whitespace().count(), 24);

    // Restore from phrase via stdin — should print the same key.
    murk_bin(dir.path())
        .arg("restore")
        .write_stdin(format!("{phrase}\n"))
        .current_dir(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains(&murk_key));
}

#[test]
fn restore_invalid_phrase_fails() {
    let dir = TempDir::new().unwrap();

    murk_bin(dir.path())
        .arg("restore")
        .write_stdin("not a valid recovery phrase at all\n")
        .current_dir(dir.path())
        .assert()
        .failure();
}

/// Piped input is read into a fixed buffer: a phrase padded with whitespace
/// within the limit still restores, and a line past it is refused rather
/// than read into a growing buffer.
#[test]
fn restore_bounds_piped_input() {
    let dir = TempDir::new().unwrap();
    let (murk_key, _pubkey) = init_vault(&dir);
    let output = murk(&dir, &murk_key).arg("recover").output().unwrap();
    let phrase = String::from_utf8(output.stdout).unwrap().trim().to_string();

    murk_bin(dir.path())
        .arg("restore")
        .write_stdin(format!(
            "{}{phrase}{}\n",
            " ".repeat(1500),
            "\t".repeat(1500)
        ))
        .current_dir(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains(&murk_key));

    murk_bin(dir.path())
        .arg("restore")
        .write_stdin(format!("{phrase}{}\n", " ".repeat(5000)))
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "recovery phrase input is too long",
        ))
        .stdout(predicate::str::is_empty());

    // Padding of 3-byte whitespace (U+3000) whose character the limit splits.
    let lead = (4096 - phrase.len() + 1) % 3;
    murk_bin(dir.path())
        .arg("restore")
        .write_stdin(format!(
            "{}{phrase}{}\n",
            " ".repeat(lead),
            "\u{3000}".repeat(2000)
        ))
        .current_dir(dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "recovery phrase input is too long",
        ));
}

#[test]
fn old_vault_without_repo_parses() {
    let dir = TempDir::new().unwrap();
    let vault_json = r#"{
        "version": "2.0",
        "created": "2026-01-01T00:00:00Z",
        "vault_name": ".murk",
        "recipients": [],
        "schema": {},
        "secrets": {},
        "meta": ""
    }"#;
    fs::write(dir.path().join("test.murk"), vault_json).unwrap();

    murk_bin(dir.path())
        .args(["info", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("codename"));
}

/// Every writer path must produce a vault that load-time validation accepts.
/// Drives each CLI writer once so the resulting file carries every field shape
/// murk writes, then reloads it through the validating readers.
#[test]
fn every_writer_path_round_trips_through_validation() {
    const BOB_SSH: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN";
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let run = |args: &[&str], stdin: &str| {
        murk(&dir, &key)
            .args(args)
            .args(["--vault", "test.murk"])
            .write_stdin(stdin)
            .assert()
            .success();
    };

    run(
        &[
            "add",
            "DB_URL",
            "--desc",
            "primary db",
            "--example",
            "postgres://h/db",
            "--tag",
            "db",
        ],
        "pg://prod\n",
    );
    run(
        &[
            "describe",
            "DB_URL",
            "multi-line\ndescription\twith tab",
            "--example",
            "postgres://h/db",
            "--tag",
            "db",
            "--tag",
            "agents",
            "--rotate-every",
            "90d",
            "--expires",
            "2030-01-01",
        ],
        "",
    );
    run(
        &["circle", "authorize", BOB_SSH, "--name", "Bob (laptop) ✓"],
        "",
    );
    run(&["circle", "authorize", FOREIGN_PK, "--name", "carol"], "");
    run(&["group", "create", "prod-team_1"], "");
    run(&["group", "add", "prod-team_1", "--member", "carol"], "");
    run(
        &["add", "STRIPE_KEY", "--group", "prod-team_1"],
        "sk_live\n",
    );
    run(&["add", "MY_TOKEN", "--group", "me"], "mine\n");
    run(&["policy", "set", "--allow-tag", "agents"], "");
    let agent_key = dir.path().join("agent.key");
    run(
        &[
            "agent",
            "grant",
            "--name",
            "codex-1",
            "--only",
            "DB_URL",
            "--out",
            agent_key.to_str().unwrap(),
        ],
        "",
    );
    // Deferred rotation leaves `revoked_at` markers in the schema.
    run(&["circle", "revoke", "Bob (laptop) ✓"], "");
    run(&["skeleton", "--output", "skeleton.murk"], "");

    // The run produced every optional field shape, not just a minimal vault.
    let raw = fs::read_to_string(dir.path().join("test.murk")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let db = &v["schema"]["DB_URL"];
    for field in [
        "example",
        "tags",
        "created",
        "updated",
        "rotation_interval_days",
        "expires_at",
        "revoked_at",
    ] {
        assert!(!db[field].is_null(), "schema.DB_URL.{field} missing: {db}");
    }
    assert!(v["policy"]["agent_allow_tags"].is_array());
    assert!(v["secrets"]["STRIPE_KEY"]["grouped"]["prod-team_1"].is_string());
    assert!(v["secrets"]["MY_TOKEN"]["scoped"].is_object());

    // Header readers (no meta) and full readers (meta, MAC, signature).
    murk(&dir, &key)
        .args(["verify", "--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .success();
    murk_bin(dir.path())
        .current_dir(dir.path())
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success();
    murk_bin(dir.path())
        .current_dir(dir.path())
        .args(["info", "--vault", "skeleton.murk"])
        .assert()
        .success();
}

// ── import ──

#[test]
fn import_warns_on_murk_keys() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    // Write a .env file that contains MURK_KEY and other keys.
    fs::write(
        dir.path().join("import.env"),
        "MURK_KEY=secret\nMURK_VAULT=.murk\nKEEP_THIS=yes\n",
    )
    .unwrap();

    murk(&dir, &key)
        .args(["import", "import.env", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("skipping MURK_KEY")
                .and(predicate::str::contains("skipping MURK_VAULT"))
                .and(predicate::str::contains("KEEP_THIS")),
        );
}

// --- Security hardening tests ---

#[test]
fn exec_strips_murk_key_from_child_env() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "MY_SECRET", "--vault", "test.murk"])
        .write_stdin("hunter2\n")
        .assert()
        .success();

    let output = murk(&dir, &key)
        .args(["exec", "--vault", "test.murk", "--", "env"])
        .assert()
        .success();

    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    assert!(
        !stdout.contains("MURK_KEY="),
        "MURK_KEY should be stripped from exec child env"
    );
    assert!(
        !stdout.contains("MURK_KEY_FILE="),
        "MURK_KEY_FILE should be stripped from exec child env"
    );
    assert!(stdout.contains("MY_SECRET=hunter2"));
}

#[test]
fn authorize_github_rejects_invalid_username() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            "github:../../etc/passwd",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid GitHub username"));
}

#[test]
fn vault_write_is_atomic() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    for i in 0..5 {
        murk(&dir, &key)
            .args(["add", &format!("SECRET_{i}"), "--vault", "test.murk"])
            .write_stdin(format!("value_{i}\n"))
            .assert()
            .success();
    }

    let contents = fs::read_to_string(dir.path().join("test.murk")).unwrap();
    assert!(contents.ends_with('\n'));
    assert!(serde_json::from_str::<serde_json::Value>(&contents).is_ok());
}

#[test]
fn empty_vault_with_tampered_recipients_fails_integrity() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    let vault_path = dir.path().join("test.murk");
    let mut vault: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&vault_path).unwrap()).unwrap();

    vault["recipients"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::Value::String(FOREIGN_PK.into()));
    fs::write(&vault_path, serde_json::to_string_pretty(&vault).unwrap()).unwrap();

    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("integrity check failed"));
}

#[test]
fn verify_passes_on_valid_vault() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "SECRET", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["verify", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("vault integrity verified"));
}

#[test]
fn verify_fails_on_tampered_vault() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "SECRET", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    let vault_path = dir.path().join("test.murk");
    let mut vault: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&vault_path).unwrap()).unwrap();
    vault["recipients"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::Value::String(FOREIGN_PK.into()));
    fs::write(&vault_path, serde_json::to_string_pretty(&vault).unwrap()).unwrap();

    murk(&dir, &key)
        .args(["verify", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("integrity check failed"));
}

#[test]
fn doctor_clean_repo_passes() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // init_vault doesn't make this a git repo, so the gitignore check
    // won't fire. Doctor should report clean.
    murk(&dir, &key)
        .args(["doctor"])
        .assert()
        .success()
        .stderr(predicate::str::contains("repo hygiene looks clean"));
}

#[test]
fn doctor_flags_inline_murk_key_in_dotenv() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Append an inline MURK_KEY= line to the .env init wrote.
    let env_path = dir.path().join(".env");
    let mut contents = fs::read_to_string(&env_path).unwrap();
    contents.push_str("MURK_KEY=AGE-SECRET-KEY-1INLINEFAKE\n");
    fs::write(&env_path, contents).unwrap();

    murk(&dir, &key)
        .args(["doctor"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("inline MURK_KEY in .env"))
        .stderr(predicate::str::contains("issue in repo"));
}

/// Write `key` to `path` with `mode` (Unix permission bits).
#[cfg(unix)]
fn write_key_file(path: &std::path::Path, key: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, key).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

// A key file murk refuses to load (group/world-readable) is still located, so
// the inside-the-repo check fires and the loose mode is reported too.
#[cfg(unix)]
#[test]
fn doctor_flags_loose_key_file_inside_repo() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let key_path = dir.path().join("murk.key");
    write_key_file(&key_path, &key, 0o644);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_path)
        .args(["doctor", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "murk.key is inside the working tree",
        ))
        .stderr(predicate::str::contains(
            "murk.key is readable by others (mode 644)",
        ))
        .stderr(predicate::str::contains("chmod 600"));
}

#[cfg(unix)]
#[test]
fn doctor_flags_owner_only_key_file_inside_repo() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let key_path = dir.path().join("murk.key");
    write_key_file(&key_path, &key, 0o600);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_path)
        .args(["doctor", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "murk.key is inside the working tree",
        ))
        .stderr(predicate::str::contains("readable by others").not());
}

#[cfg(unix)]
#[test]
fn doctor_accepts_key_file_outside_repo() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let elsewhere = TempDir::new().unwrap();
    let key_path = elsewhere.path().join("murk.key");
    write_key_file(&key_path, &key, 0o600);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_path)
        .args(["doctor", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("repo hygiene looks clean"));
}

// Both key variables set is an error for every command, so doctor reports it
// with the fix instead of checking whichever one it might have picked.
#[test]
fn doctor_flags_both_key_variables_set() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let elsewhere = TempDir::new().unwrap();
    let key_path = elsewhere.path().join("murk.key");
    fs::write(&key_path, &key).unwrap();

    murk(&dir, &key)
        .env("MURK_KEY_FILE", &key_path)
        .args(["doctor", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "MURK_KEY and MURK_KEY_FILE are both set",
        ))
        .stderr(predicate::str::contains("unset one of them"));
}

#[test]
fn describe_sets_rotation_metadata_and_doctor_flags_drift() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("s3cr3t\n")
        .assert()
        .success();

    // Set a rotation interval and an already-past hard expiry.
    murk(&dir, &key)
        .args([
            "describe",
            "TOKEN",
            "deploy token",
            "--rotate-every",
            "90d",
            "--expires",
            "2020-01-01",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Fields land in the plaintext schema, expiry normalized to end-of-day.
    let raw = fs::read_to_string(dir.path().join("test.murk")).unwrap();
    assert!(raw.contains("\"rotation_interval_days\": 90"), "got: {raw}");
    assert!(
        raw.contains("\"expires_at\": \"2020-01-01T23:59:59Z\""),
        "got: {raw}"
    );

    // doctor reads the plaintext schema (no key) and flags the past expiry.
    murk(&dir, &key)
        .args(["doctor", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("TOKEN expired"));

    // `--expires never` clears the expiry but leaves the rotation interval.
    murk(&dir, &key)
        .args([
            "describe",
            "TOKEN",
            "deploy token",
            "--expires",
            "never",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    let raw = fs::read_to_string(dir.path().join("test.murk")).unwrap();
    assert!(
        !raw.contains("expires_at"),
        "expiry should be cleared, got: {raw}"
    );
    assert!(
        raw.contains("\"rotation_interval_days\": 90"),
        "rotation should persist, got: {raw}"
    );
}

#[test]
fn info_surfaces_rotation_and_expiry() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("s3cr3t\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "describe",
            "TOKEN",
            "deploy token",
            "--rotate-every",
            "90d",
            "--expires",
            "2026-09-01",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Human info shows an at-a-glance lifecycle segment.
    murk(&dir, &key)
        .args(["info", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("rotate 90d")
                .and(predicate::str::contains("expires 2026-09-01")),
        );

    // JSON info carries the raw fields.
    murk(&dir, &key)
        .args(["info", "--json", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("\"rotation_interval_days\": 90").and(
                predicate::str::contains("\"expires_at\": \"2026-09-01T23:59:59Z\""),
            ),
        );
}

#[test]
fn describe_invalid_lifecycle_value_is_usage_error() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "TOKEN", "--vault", "test.murk"])
        .write_stdin("s3cr3t\n")
        .assert()
        .success();

    for (flag, value) in [("--rotate-every", "soon"), ("--expires", "tomorrow")] {
        murk(&dir, &key)
            .args([
                "describe",
                "TOKEN",
                "deploy token",
                flag,
                value,
                "--vault",
                "test.murk",
            ])
            .assert()
            .code(2)
            .stderr(predicate::str::contains(format!("invalid {flag}")));
    }
}

#[test]
fn verify_reports_key_source() {
    // Verify should print which key source it used, for transparency.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["verify", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("key  MURK_KEY"));
}

#[test]
fn skeleton_strips_secrets_and_recipients() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Add a secret with a description
    murk(&dir, &key)
        .args([
            "add",
            "DB_URL",
            "--desc",
            "Database connection string",
            "--vault",
            "test.murk",
        ])
        .write_stdin("postgres://localhost\n")
        .assert()
        .success();

    // Export skeleton to stdout
    let output = murk(&dir, &key)
        .args(["skeleton", "--vault", "test.murk"])
        .output()
        .unwrap();
    assert!(output.status.success());

    let skeleton: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(skeleton["version"], "3.0");
    assert!(skeleton["recipients"].as_array().unwrap().is_empty());
    assert!(skeleton["secrets"].as_object().unwrap().is_empty());
    assert_eq!(skeleton["meta"], "");
    assert_eq!(
        skeleton["schema"]["DB_URL"]["description"],
        "Database connection string"
    );

    // Export skeleton to file
    murk(&dir, &key)
        .args(["skeleton", "--vault", "test.murk", "-o", "skeleton.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("wrote skeleton to"));

    let file_content = fs::read_to_string(dir.path().join("skeleton.murk")).unwrap();
    let file_skeleton: serde_json::Value = serde_json::from_str(&file_content).unwrap();
    assert!(file_skeleton["recipients"].as_array().unwrap().is_empty());
}

#[test]
fn agent_plan_shows_example_set_by_add() {
    // `add --example` must set the schema example in a single command, with no
    // follow-up `describe` — and surface it in `agent plan` exactly like describe.
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "add",
            "DB_URL",
            "--desc",
            "Primary database",
            "--example",
            "postgres://localhost/db",
            "--vault",
            "test.murk",
        ])
        .write_stdin("postgres://prod\n")
        .assert()
        .success();

    let json_out = murk(&dir, &key)
        .args(["agent", "plan", "--json", "--vault", "test.murk"])
        .output()
        .unwrap();
    assert!(json_out.status.success());

    let plan: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(plan["entries"][0]["key"], "DB_URL");
    assert_eq!(plan["entries"][0]["example"], "postgres://localhost/db");
}

#[test]
fn agent_plan_emits_schema_only() {
    let dir = TempDir::new().unwrap();
    let (key, pubkey) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "add",
            "DB_URL",
            "--desc",
            "Database connection string",
            "--vault",
            "test.murk",
        ])
        .write_stdin("postgres://prod\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "describe",
            "DB_URL",
            "Database connection string",
            "--example",
            "postgres://localhost/db",
            "--tag",
            "db",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // JSON: must include the key, must NOT leak recipient or ciphertext.
    let json_out = murk(&dir, &key)
        .args(["agent", "plan", "--json", "--vault", "test.murk"])
        .output()
        .unwrap();
    assert!(json_out.status.success());

    let plan: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert!(plan.get("vault_name").is_none());
    assert_eq!(plan["entries"][0]["key"], "DB_URL");
    assert_eq!(
        plan["entries"][0]["description"],
        "Database connection string"
    );
    assert_eq!(plan["entries"][0]["example"], "postgres://localhost/db");
    assert_eq!(plan["entries"][0]["tags"][0], "db");

    // The whole document must not contain the secret value, the recipient
    // pubkey, the encrypted meta blob, or the vault name.
    let raw = String::from_utf8(json_out.stdout).unwrap();
    assert!(!raw.contains("postgres://prod"));
    assert!(!raw.contains(&pubkey));
    assert!(!raw.contains("recipient"));
    assert!(!raw.contains("\"meta\""));
    assert!(!raw.contains("test.murk"));
    assert!(!raw.contains("vault_name"));

    // Text mode: aligned columns, header, no vault name or value leak.
    let text_out = murk(&dir, &key)
        .args(["agent", "plan", "--vault", "test.murk"])
        .output()
        .unwrap();
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("plan: 1 key"));
    assert!(!text.contains("test.murk"));
    assert!(text.contains("DB_URL"));
    assert!(text.contains("(e.g. postgres://localhost/db)"));
    assert!(!text.contains("postgres://prod"));

    // -o writes to a file and reports via stderr.
    murk(&dir, &key)
        .args([
            "agent",
            "plan",
            "--json",
            "-o",
            "plan.json",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("wrote agent plan to"));

    let written = fs::read_to_string(dir.path().join("plan.json")).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&written).unwrap();
    assert_eq!(parsed["entries"][0]["key"], "DB_URL");
}

#[test]
fn agent_exec_requires_only() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://prod\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["agent", "exec", "--vault", "test.murk", "--", "env"])
        .assert()
        .failure();
}

#[test]
fn agent_exec_injects_only_specified_keys() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://prod\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args(["add", "API_KEY", "--vault", "test.murk"])
        .write_stdin("topsecret\n")
        .assert()
        .success();

    let grant = mint_exec_grant(&dir, &key, "exec", &["DB_URL"]);
    let output = murk(&dir, &grant)
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "env",
        ])
        .assert()
        .success();

    // Injected values come back masked; the placeholder proves which keys
    // reached the child.
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("DB_URL=***DB_URL***"));
    assert!(!stdout.contains("API_KEY="));
}

#[test]
fn agent_exec_clears_inherited_environment() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://prod\n")
        .assert()
        .success();

    let grant = mint_exec_grant(&dir, &key, "exec", &["DB_URL"]);
    let output = murk(&dir, &grant)
        .env("UNRELATED_VAR", "should-not-appear")
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "env",
        ])
        .assert()
        .success();

    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    assert!(!stdout.contains("UNRELATED_VAR=should-not-appear"));
    assert!(!stdout.contains("MURK_KEY="));
    assert!(!stdout.contains("MURK_KEY_FILE="));
    assert!(stdout.contains("DB_URL=***DB_URL***"));
    // PATH preserved so the subprocess can run.
    assert!(stdout.contains("PATH="));
}

#[test]
fn agent_exec_sets_murk_agent_for_child() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://prod\n")
        .assert()
        .success();

    let grant = mint_exec_grant(&dir, &key, "exec", &["DB_URL"]);
    let output = murk(&dir, &grant)
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "env",
        ])
        .assert()
        .success();

    // agent exec marks the child as an agent context so a nested
    // `murk` invocation defaults to strict.
    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("MURK_AGENT=1"));
}

#[test]
fn agent_exec_announces_keys_on_stderr() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://prod\n")
        .assert()
        .success();

    let grant = mint_exec_grant(&dir, &key, "exec", &["DB_URL"]);
    murk(&dir, &grant)
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "true",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("agent exec"))
        .stderr(predicate::str::contains("DB_URL"));
}

#[test]
fn agent_exec_unknown_key_fails_closed() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://prod\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "agent",
            "exec",
            "--only",
            "DOES_NOT_EXIST",
            "--vault",
            "test.murk",
            "--",
            "env",
        ])
        .assert()
        .failure();
}

/// A murk command as an agent shell would run it: `HOME` holds the operator's
/// stored key (written by `init_vault`), and no `MURK_*` or `CI` variable is
/// set (`murk_bin` strips them), so no key is configured until a test sets one.
fn operator_shell(dir: &TempDir) -> assert_cmd::Command {
    let mut cmd = murk_bin(dir.path());
    cmd.current_dir(dir.path());
    cmd
}

/// `murk agent exec --only DB_URL -- sh -c <script>` as a spawnable
/// `std::process::Command` with the hermetic test env, for tests that signal
/// murk while it runs (assert_cmd only runs to completion).
#[cfg(unix)]
fn spawn_agent_exec_sh(dir: &TempDir, script: &str) -> std::process::Command {
    let key = exec_grant_key(dir);
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("murk"));
    for var in MURK_CONTEXT_VARS {
        cmd.env_remove(var);
    }
    cmd.current_dir(dir.path())
        .env("HOME", dir.path())
        .env("XDG_RUNTIME_DIR", dir.path())
        .env("MURK_KEY", key.trim())
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "sh",
            "-c",
            script,
        ]);
    cmd
}

/// The operator's stored key file under `<dir>/.config/murk/keys`.
fn stored_key_file(dir: &TempDir) -> std::path::PathBuf {
    fs::read_dir(dir.path().join(".config").join("murk").join("keys"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
}

/// Add `DB_URL`, mint an `exec` grant for it (key at `exec.key`, read back with
/// [`exec_grant_key`]), and return the dir, ready for agent exec.
fn agent_exec_vault() -> TempDir {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("postgres://prod-sentinel\n")
        .assert()
        .success();
    mint_exec_grant(&dir, &key, "exec", &["DB_URL"]);
    dir
}

/// Mint grant `name` over `only` with the operator `key`, writing its key to
/// `<name>.key` in `dir`, and return the grant key. `agent exec` needs one.
fn mint_exec_grant(dir: &TempDir, key: &str, name: &str, only: &[&str]) -> String {
    let path = dir.path().join(format!("{name}.key"));
    let mut cmd = murk(dir, key);
    cmd.args(["agent", "grant", "--name", name]);
    for k in only {
        cmd.args(["--only", k]);
    }
    cmd.arg("--out")
        .arg(&path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    read_agent_key(&path)
}

/// The `exec` grant key minted by [`agent_exec_vault`].
fn exec_grant_key(dir: &TempDir) -> String {
    read_agent_key(&dir.path().join("exec.key"))
}

#[test]
fn agent_exec_allow_operator_key_runs_and_always_warns() {
    let dir = agent_exec_vault();

    let assertion = operator_shell(&dir)
        .env("MURK_KEY_FILE", stored_key_file(&dir))
        .args([
            "agent",
            "exec",
            "--allow-operator-key",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "sh",
            "-c",
            "test \"$DB_URL\" = postgres://prod-sentinel && echo injected-ok",
        ])
        .assert()
        .success()
        .stdout("injected-ok\n");
    let stderr = String::from_utf8(assertion.get_output().stderr.clone()).unwrap();

    assert!(
        stderr.contains("warn agent exec is decrypting with your personal key"),
        "{stderr}"
    );
}

#[test]
fn agent_exec_refuses_an_operator_key_from_an_explicit_key_file() {
    // A key handed over in MURK_KEY_FILE (say by direnv from `murk init`'s
    // .env) is still the operator's: agent exec decides by identity, not by
    // where the key came from.
    let dir = agent_exec_vault();

    let assertion = operator_shell(&dir)
        .env("MURK_KEY_FILE", stored_key_file(&dir))
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "sh",
            "-c",
            "echo \"leaked=$DB_URL\"",
        ])
        .assert()
        .failure()
        .stdout("");
    let stderr = String::from_utf8(assertion.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("agent exec needs an agent grant key"),
        "{stderr}"
    );
    assert!(stderr.contains("--allow-operator-key"), "{stderr}");
}

#[test]
fn agent_exec_runs_with_a_grant_key_file() {
    let dir = agent_exec_vault();

    operator_shell(&dir)
        .env("MURK_KEY_FILE", dir.path().join("exec.key"))
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "sh",
            "-c",
            "test \"$DB_URL\" = postgres://prod-sentinel && echo injected-ok",
        ])
        .assert()
        .success()
        .stdout("injected-ok\n")
        .stderr(predicate::str::contains("personal key").not());
}

/// `murk agent check` in `dir` with `HOME=home` and `env`; returns
/// `(exit ok, stdout)`, after asserting the output carries no key material.
fn agent_check(
    dir: &TempDir,
    home: &std::path::Path,
    env: &[(&str, &std::path::Path)],
) -> (bool, String) {
    let mut cmd = murk_bin(home);
    cmd.current_dir(dir.path())
        .args(["agent", "check", "--vault", "test.murk"]);
    for (name, value) in env {
        cmd.env(name, value);
    }
    let out = cmd.output().unwrap();
    let all = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let keys = [
        fs::read_to_string(stored_key_file(dir)).unwrap(),
        exec_grant_key(dir),
    ];
    for key in keys {
        assert!(!all.contains(key.trim()), "printed key material:\n{all}");
    }
    assert!(
        !all.contains("AGE-SECRET-KEY"),
        "printed key material:\n{all}"
    );
    (out.status.success(), String::from_utf8(out.stdout).unwrap())
}

#[test]
fn agent_check_reports_a_reachable_operator_key() {
    // The operator's HOME: their stored key sits next to the grant.
    let dir = agent_exec_vault();
    let grant = dir.path().join("exec.key");

    let (ok, out) = agent_check(&dir, dir.path(), &[("MURK_KEY_FILE", &grant)]);
    assert!(!ok, "{out}");
    assert!(out.contains("agent grant `exec`"), "{out}");
    assert!(
        out.contains("a candidate key path exists; its contents were not inspected"),
        "{out}"
    );
    assert!(
        out.contains(
            "the operator key is reachable by this OS user; a grant is not isolation here"
        ),
        "{out}"
    );
    assert!(out.contains("cannot prove isolation"), "{out}");

    // The operator's own stored key, configured explicitly: reachable by
    // where it lives, and not opened to find out what it is.
    let stored = stored_key_file(&dir);
    let (ok, out) = agent_check(&dir, dir.path(), &[("MURK_KEY_FILE", &stored)]);
    assert!(!ok, "{out}");
    assert!(
        out.contains("not read: MURK_KEY_FILE points into the key store"),
        "{out}"
    );
    assert!(out.contains("points into ~/.config/murk/keys"), "{out}");
}

#[test]
fn agent_check_passes_when_the_checked_store_holds_no_operator_key() {
    // A HOME with no key directory and only the grant key handed in. This
    // test process could still read the operator's key under the original
    // HOME, which is exactly why the verdict must claim only what it checked.
    // The check changes nothing on disk.
    let dir = agent_exec_vault();
    let grant = dir.path().join("exec.key");
    let sandbox = TempDir::new().unwrap();

    let (ok, out) = agent_check(&dir, sandbox.path(), &[("MURK_KEY_FILE", &grant)]);
    assert!(ok, "{out}");
    assert!(out.contains("agent grant `exec`"), "{out}");
    assert!(out.contains("~/.config/murk/keys does not exist"), "{out}");
    assert!(
        out.contains(
            "no operator key found in this HOME's key store; the configured key is a grant"
        ),
        "{out}"
    );
    assert!(out.contains("isolation is not verified"), "{out}");
    assert!(!out.contains("only the grant key is reachable"), "{out}");
    assert!(
        !sandbox.path().join(".config").exists(),
        "agent check created ~/.config"
    );

    // No key at all.
    let (ok, out) = agent_check(&dir, sandbox.path(), &[]);
    assert!(ok, "{out}");
    assert!(
        out.contains("no key configured, and no operator key found"),
        "{out}"
    );

    #[cfg(unix)]
    {
        // An empty, listable key directory with a loose mode: still isolated,
        // and the mode is left as it was.
        use std::os::unix::fs::PermissionsExt;
        let keys = sandbox.path().join(".config/murk/keys");
        fs::create_dir_all(&keys).unwrap();
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o755)).unwrap();
        let (ok, out) = agent_check(&dir, sandbox.path(), &[("MURK_KEY_FILE", &grant)]);
        assert!(ok, "{out}");
        assert!(out.contains("listable and empty"), "{out}");
        let mode = fs::metadata(&keys).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "agent check changed the key directory's mode");
    }
}

/// The mode bits of `path` (Unix).
#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn agent_check_fails_when_it_finds_or_cannot_rule_out_another_key() {
    // Every way to land outside "only a grant, and a key store confirmed
    // empty" exits 1, whatever else is clean.
    let dir = agent_exec_vault();
    let grant = dir.path().join("exec.key");
    let sandbox = TempDir::new().unwrap();

    // The operator's own key, copied outside the key store: a full recipient.
    let copied = sandbox.path().join("operator.key");
    fs::copy(stored_key_file(&dir), &copied).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&copied, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (ok, out) = agent_check(&dir, sandbox.path(), &[("MURK_KEY_FILE", &copied)]);
    assert!(!ok, "{out}");
    assert!(out.contains("not an agent grant"), "{out}");
    assert!(out.contains("the operator key is reachable"), "{out}");

    // A key that does not open this vault: not confirmed as a grant.
    let stranger = sandbox.path().join("stranger.key");
    let stranger_dir = TempDir::new().unwrap();
    let (stranger_key, _) = init_vault(&stranger_dir);
    fs::write(&stranger, stranger_key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stranger, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let (ok, out) = agent_check(&dir, sandbox.path(), &[("MURK_KEY_FILE", &stranger)]);
    assert!(!ok, "{out}");
    assert!(out.contains("unknown:"), "{out}");
    assert!(
        out.contains("could not confirm that the configured key is a grant"),
        "{out}"
    );

    // Both key variables set: unusable, so not confirmed.
    let (ok, out) = agent_check(
        &dir,
        sandbox.path(),
        &[
            ("MURK_KEY_FILE", &grant),
            ("MURK_KEY", std::path::Path::new("AGE-SECRET-KEY-1X")),
        ],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("unusable"), "{out}");

    // Another vault's key in the store: still the operator's key.
    let keys = sandbox.path().join(".config/murk/keys");
    fs::create_dir_all(&keys).unwrap();
    fs::write(keys.join("0123456789abcdef"), "other vault").unwrap();
    let (ok, out) = agent_check(&dir, sandbox.path(), &[("MURK_KEY_FILE", &grant)]);
    assert!(!ok, "{out}");
    assert!(out.contains("holds 1 key file"), "{out}");

    // HOME empty: nothing could be checked.
    let (ok, out) = agent_check(
        &dir,
        sandbox.path(),
        &[
            ("MURK_KEY_FILE", &grant),
            ("HOME", std::path::Path::new("")),
            // murk falls back to USERPROFILE; empty it too, or a Windows
            // runner's real profile would be checked.
            ("USERPROFILE", std::path::Path::new("")),
        ],
    );
    assert!(!ok, "{out}");
    assert!(out.contains("HOME is unset or empty"), "{out}");
}

/// A `MURK_KEY_FILE` inside the key store is reported as such, without its
/// path and without opening it: a loose-mode key file there would otherwise
/// put the path in a `chmod` hint, and a file that does not exist under a
/// symlinked HOME would fail the containment check and be printed.
#[cfg(unix)]
#[test]
fn agent_check_never_prints_a_key_store_path_from_murk_key_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = agent_exec_vault();
    let real_home = dir.path().join("real-home");
    fs::create_dir_all(real_home.join(".config/murk/keys")).unwrap();
    let linked_home = dir.path().join("linked-home");
    std::os::unix::fs::symlink(&real_home, &linked_home).unwrap();

    // A loose-mode key file in the store, named by its real path.
    let loose = real_home.join(".config/murk/keys/looseloose0644");
    fs::copy(stored_key_file(&dir), &loose).unwrap();
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o644)).unwrap();
    // A file that does not exist, under the symlinked HOME's real path.
    let missing = real_home.join(".config/murk/keys/missingmissing");

    for key_file in [&loose, &missing] {
        let out = murk_bin(&linked_home)
            .current_dir(dir.path())
            .args(["agent", "check", "--vault", "test.murk"])
            .env("MURK_KEY_FILE", key_file)
            .output()
            .unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success(), "{all}");
        assert!(all.contains("points into ~/.config/murk/keys"), "{all}");
        let name = key_file.file_name().unwrap().to_str().unwrap();
        assert!(!all.contains(name), "printed the key-store path:\n{all}");
    }
}

/// A `find_stored_key_path` failure is reported by its cause, not as an
/// unset HOME: here the working directory vanished. Still exit 1.
#[cfg(unix)]
#[test]
fn agent_check_names_why_it_could_not_check() {
    let home = TempDir::new().unwrap();
    let gone = home.path().join("gone");
    fs::create_dir(&gone).unwrap();
    let mut cmd = std::process::Command::new("sh");
    for var in MURK_CONTEXT_VARS {
        cmd.env_remove(var);
    }
    let out = cmd
        .arg("-c")
        .arg("cd \"$1\" && rmdir \"$1\" && exec \"$2\" agent check")
        .arg("sh")
        .arg(&gone)
        .arg(assert_cmd::cargo::cargo_bin!("murk"))
        .env("HOME", home.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{stdout}");
    assert!(
        stdout.contains("not checked: cannot resolve vault path"),
        "{stdout}"
    );
    assert!(!stdout.contains("HOME is unset or empty"), "{stdout}");
}

/// `agent check` cannot look into a locked key store: that is not a pass,
/// because the same user can unlock it. The lock is left as it was.
#[cfg(unix)]
#[test]
fn agent_check_does_not_pass_a_key_store_it_cannot_read() {
    if unsafe { libc::geteuid() } == 0 {
        return; // root reads through any mode
    }
    let dir = agent_exec_vault();
    let grant = dir.path().join("exec.key");
    let config = dir.path().join(".config/murk");
    let keys = config.join("keys");

    for locked in [&keys, &config] {
        let _guard = ModeGuard::set(locked, 0o000);
        let out = murk_bin(dir.path())
            .current_dir(dir.path())
            .args(["agent", "check", "--vault", "test.murk"])
            .env("MURK_KEY_FILE", &grant)
            .output()
            .unwrap();
        let (ok, out) = (out.status.success(), String::from_utf8(out.stdout).unwrap());
        assert!(!out.contains("AGE-SECRET-KEY"), "{out}");
        let mode = mode_of(locked);
        drop(_guard);
        assert!(!ok, "{locked:?} locked: {out}");
        assert!(out.contains("exists but cannot be read"), "{out}");
        assert!(
            out.contains("could not determine whether a candidate key path exists"),
            "{out}"
        );
        assert!(!out.contains("candidate key path exists;"), "{out}");
        assert!(!out.contains("does not exist"), "{out}");
        assert_eq!(mode, 0, "agent check changed the mode of {locked:?}");
    }

    // A FIFO where the key file goes: reported as present, never opened.
    let stored = stored_key_file(&dir);
    fs::remove_file(&stored).unwrap();
    let path = std::ffi::CString::new(stored.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let mut cmd = murk_bin(dir.path());
    cmd.current_dir(dir.path())
        .args(["agent", "check", "--vault", "test.murk"])
        .env("MURK_KEY_FILE", &grant)
        .timeout(std::time::Duration::from_secs(20))
        .assert()
        .failure()
        .stdout(predicate::str::contains(
            "a candidate key path exists; its contents were not inspected",
        ));
}

/// `murk init` with a stored key it cannot stat (a locked key store, a
/// dangling symlink): it must not take that for "no key", generate, and chmod
/// the store open. Under MURK_AGENT/MURK_STRICT it names no path, in every
/// branch. In a plain shell it stops without writing anything.
#[cfg(unix)]
#[test]
fn strict_errors_about_the_key_file_name_no_key_store_path() {
    // MURK_KEY_FILE names a file in the key store that cannot be used. Under
    // MURK_STRICT and MURK_AGENT the error keeps the cause and names no
    // key-store path or hash.
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let (key_path, _) = vault_with_stored_key(&dir);
    let hash = key_path.file_name().unwrap().to_str().unwrap().to_string();
    let missing = key_path.with_file_name("0123456789abcdef");
    let root = unsafe { libc::geteuid() } == 0;
    let cases: [(&str, &std::path::Path, u32, &str); 3] = [
        ("loose", &key_path, 0o644, "readable by others (mode 644)"),
        ("missing", &missing, 0o600, "cannot read MURK_KEY_FILE"),
        ("unreadable", &key_path, 0o000, "cannot read MURK_KEY_FILE"),
    ];
    for (label, file, mode, cause) in cases {
        if root && mode == 0o000 {
            continue;
        }
        fs::set_permissions(&key_path, fs::Permissions::from_mode(mode)).unwrap();
        for var in ["MURK_STRICT", "MURK_AGENT"] {
            for args in [&["get", "FOO"][..], &["init"][..]] {
                let out = murk_bin(dir.path())
                    .args(args)
                    .args(["--vault", "test.murk"])
                    .current_dir(dir.path())
                    .env(var, "1")
                    .env("MURK_KEY_FILE", file)
                    .write_stdin("alice\n")
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&out.stderr);
                let at = format!("{label} {var} {args:?}: {stderr}");
                assert!(!out.status.success(), "{at}");
                assert!(stderr.contains(cause), "{at}");
                assert!(
                    !stderr.contains(".config/murk")
                        && !stderr.contains(&hash)
                        && !stderr.contains("0123456789abcdef"),
                    "{at}"
                );
            }
        }
    }
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(unix)]
#[test]
fn init_never_mistakes_an_unreadable_key_store_for_an_empty_one() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = TempDir::new().unwrap();
    let (key_path, before) = vault_with_stored_key(&dir);
    fs::remove_file(dir.path().join(".env")).unwrap();
    let keys = key_path.parent().unwrap().to_path_buf();
    let config = keys.parent().unwrap().to_path_buf();
    let hash = key_path.file_name().unwrap().to_str().unwrap().to_string();
    let init = |var: Option<&str>| {
        let mut cmd = murk_bin(dir.path());
        cmd.args(["init", "--vault", "test.murk"])
            .current_dir(dir.path())
            .write_stdin("alice\n");
        if let Some(var) = var {
            cmd.env(var, "1");
        }
        cmd.output().unwrap()
    };

    for locked in [&keys, &config] {
        for var in [Some("MURK_AGENT"), Some("MURK_STRICT"), None] {
            let guard = ModeGuard::set(locked, 0o000);
            let out = init(var);
            let mode = mode_of(locked);
            drop(guard);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let at = format!("{locked:?} locked, {var:?}");
            assert!(!out.status.success(), "{at}: {stderr}");
            assert_eq!(mode, 0, "{at}: init changed the lock");
            assert!(!stderr.contains("generating keypair"), "{at}: {stderr}");
            assert!(!dir.path().join(".env").exists(), "{at}: .env written");
            if var.is_some() {
                assert!(
                    !stderr.contains(".config/murk") && !stderr.contains(&hash),
                    "{at}: named a key path\n{stderr}"
                );
                // It could not look, so it must not claim a key is there or
                // tell the user to load one. It names the two ways out.
                assert!(
                    stderr.contains("could not check whether a key is stored")
                        && !stderr.contains("is stored on this machine")
                        && !stderr.contains("must load it")
                        && stderr.contains("fix the access")
                        && stderr.contains("set MURK_KEY_FILE to an existing key"),
                    "{at}: {stderr}"
                );
            } else {
                assert!(
                    stderr.contains("could not check whether a key is stored"),
                    "{at}: {stderr}"
                );
            }
        }
    }
    assert_eq!(fs::read(&key_path).unwrap(), before, "key file changed");

    // A dangling symlink where the key goes is something, not nothing.
    fs::rename(&key_path, dir.path().join("moved.key")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("gone.key"), &key_path).unwrap();
    let out = init(Some("MURK_AGENT"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("the user must load it"), "{stderr}");
    assert!(!stderr.contains(&hash), "{stderr}");
    assert!(
        fs::symlink_metadata(&key_path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn init_reusing_an_env_key_keeps_an_existing_dotenv_key_line() {
    // .env already names a key: init reuses the loaded one and leaves the
    // user's line alone.
    let dir = TempDir::new().unwrap();
    let (key_path, _) = vault_with_stored_key(&dir);
    fs::write(
        dir.path().join(".env"),
        "export MURK_KEY_FILE='/somewhere/else'\n",
    )
    .unwrap();

    murk_bin(dir.path())
        .args(["init", "--vault", "test.murk"])
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", &key_path)
        .assert()
        .success()
        .stderr(predicate::str::contains("added MURK_KEY_FILE").not());
    assert_eq!(
        fs::read_to_string(dir.path().join(".env")).unwrap(),
        "export MURK_KEY_FILE='/somewhere/else'\n"
    );
}

/// Restores a directory's mode on drop, so a test that locks one out still
/// lets `TempDir` clean up after a failed assertion.
#[cfg(unix)]
struct ModeGuard(std::path::PathBuf, u32);

#[cfg(unix)]
impl ModeGuard {
    fn set(path: &std::path::Path, mode: u32) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let before = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        ModeGuard(path.to_path_buf(), before)
    }
}

#[cfg(unix)]
impl Drop for ModeGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
    }
}

#[test]
fn a_write_refused_for_lack_of_a_key_leaves_the_lock_file_alone() {
    let dir = TempDir::new().unwrap();
    init_vault(&dir);
    let lock = dir.path().join("test.murk.lock");
    let _ = fs::remove_file(&lock);
    let vault_before = fs::read(dir.path().join("test.murk")).unwrap();
    let write = |var: Option<&str>, args: &[&str]| {
        let mut cmd = murk_bin(dir.path());
        cmd.args(args)
            .args(["--vault", "test.murk"])
            .current_dir(dir.path())
            .write_stdin("value\n");
        if let Some(var) = var {
            cmd.env(var, "1");
        }
        // Under MURK_AGENT, `murk trust` is refused before it looks for a key.
        let reason = if var == Some("MURK_AGENT") && args == ["trust"] {
            "murk trust is refused under MURK_AGENT"
        } else {
            "no key configured"
        };
        cmd.assert()
            .failure()
            .stderr(predicate::str::contains(reason));
    };
    let commands: [&[&str]; 3] = [&["add", "FOO"], &["rm", "FOO"], &["trust"]];
    for var in [None, Some("MURK_STRICT"), Some("MURK_AGENT")] {
        for args in commands {
            write(var, args);
            assert!(!lock.exists(), "{var:?} {args:?}: lock file created");
        }
    }
    // An existing lock file is neither truncated nor removed.
    fs::write(&lock, "held").unwrap();
    for args in commands {
        write(None, args);
        assert_eq!(fs::read_to_string(&lock).unwrap(), "held", "{args:?}");
    }
    assert_eq!(
        fs::read(dir.path().join("test.murk")).unwrap(),
        vault_before
    );
}

#[test]
fn key_and_key_file_together_are_refused() {
    let dir = agent_exec_vault();
    let key = fs::read_to_string(stored_key_file(&dir)).unwrap();

    // Refused even when both name the same key: murk never picks a winner.
    let assertion = operator_shell(&dir)
        .env("MURK_KEY", key.trim())
        .env("MURK_KEY_FILE", stored_key_file(&dir))
        .args(["get", "DB_URL", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout("");
    let stderr = String::from_utf8(assertion.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.contains("MURK_KEY and MURK_KEY_FILE are both set"),
        "{stderr}"
    );
}

#[test]
fn empty_key_with_key_file_decrypts() {
    // The shape of a `murk agent connect` MCP entry: MURK_KEY blanked to mask
    // an inherited one, the key handed over in MURK_KEY_FILE.
    let dir = agent_exec_vault();

    operator_shell(&dir)
        .env("MURK_KEY", "")
        .env("MURK_KEY_FILE", stored_key_file(&dir))
        .env("MURK_AGENT", "1")
        .args(["get", "DB_URL", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout("postgres://prod-sentinel\n");
}

/// Values are masked on both streams: repeated, written in two pieces with a
/// pause between (so murk reads them separately), and at the end of a stream
/// with no newline. A value under the 4-byte floor is left alone.
#[cfg(unix)]
#[test]
fn agent_exec_masks_injected_values_on_both_streams() {
    let dir = agent_exec_vault();
    let key = fs::read_to_string(stored_key_file(&dir)).unwrap();
    murk(&dir, &key)
        .args(["add", "SHORT", "--vault", "test.murk"])
        .write_stdin("abc\n")
        .assert()
        .success();

    let grant = mint_exec_grant(&dir, &key, "mask", &["DB_URL", "SHORT"]);

    let script = r#"
        echo "DB_URL=$DB_URL DB_URL=$DB_URL$DB_URL"
        printf %s "$(printf %s "$DB_URL" | cut -c1-12)"
        sleep 0.3
        printf '%s\n' "$(printf %s "$DB_URL" | cut -c13-)"
        echo "SHORT=$SHORT"
        printf 'err %s' "$DB_URL" >&2
    "#;
    let assertion = murk(&dir, &grant)
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--only",
            "SHORT",
            "--vault",
            "test.murk",
            "--",
            "sh",
            "-c",
            script,
        ])
        .assert()
        .success();
    let out = assertion.get_output();
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    let stderr = String::from_utf8(out.stderr.clone()).unwrap();

    assert_eq!(
        stdout,
        "DB_URL=***DB_URL*** DB_URL=***DB_URL******DB_URL***\n***DB_URL***\nSHORT=abc\n"
    );
    assert!(stderr.ends_with("err ***DB_URL***"), "{stderr}");
    assert!(!stderr.contains("prod-sentinel"), "{stderr}");
}

#[test]
fn agent_exec_propagates_exit_code() {
    let dir = agent_exec_vault();
    let key = exec_grant_key(&dir);

    #[cfg(unix)]
    let command = ["sh", "-c", "exit 7"];
    #[cfg(windows)]
    let command = ["cmd", "/C", "exit 7"];

    murk(&dir, &key)
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
        ])
        .args(command)
        .assert()
        .code(7);
}

#[cfg(unix)]
#[test]
fn agent_exec_propagates_signal_death() {
    use std::os::unix::process::ExitStatusExt;

    let dir = agent_exec_vault();
    let key = exec_grant_key(&dir);

    let output = murk(&dir, &key)
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "sh",
            "-c",
            "kill -TERM $$",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.signal(), Some(15), "{:?}", output.status);
}

/// The child writes more than a pipe buffer to stderr before it writes to
/// stdout, then the reverse. Reading one stream to EOF first would deadlock.
#[cfg(unix)]
#[test]
fn agent_exec_large_output_on_both_streams_does_not_hang() {
    let dir = agent_exec_vault();
    let key = exec_grant_key(&dir);

    let assertion = murk(&dir, &key)
        .timeout(std::time::Duration::from_secs(60))
        .args([
            "agent",
            "exec",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
            "--",
            "sh",
            "-c",
            "head -c 300000 /dev/zero >&2; head -c 300000 /dev/zero; head -c 300000 /dev/zero >&2",
        ])
        .assert()
        .success();
    let out = assertion.get_output();
    assert_eq!(out.stdout.len(), 300_000);
    // stderr also carries murk's own two-line agent exec banner.
    assert_eq!(out.stderr.iter().filter(|&&b| b == 0).count(), 600_000);
}

/// A SIGTERM sent to murk alone reaches the child, which can handle it; murk
/// then exits with the child's code.
#[cfg(unix)]
#[test]
fn agent_exec_forwards_sigterm_to_the_child() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let dir = agent_exec_vault();
    let mut murk_proc = spawn_agent_exec_sh(
        &dir,
        "trap 'echo got-term; exit 5' TERM; echo ready; while :; do sleep 0.1; done",
    )
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .unwrap();
    let mut lines = BufReader::new(murk_proc.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "ready");

    let killed = Command::new("kill")
        .args(["-TERM", &murk_proc.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());

    assert_eq!(lines.next().unwrap().unwrap(), "got-term");
    assert_eq!(murk_proc.wait().unwrap().code(), Some(5));
}

/// A child that signals murk as soon as it starts can do so before murk has
/// recorded its pid; that signal must not be echoed back either. The window
/// is narrow, so run many children, several at once.
#[cfg(unix)]
#[test]
fn agent_exec_does_not_echo_a_signal_the_child_sends_at_startup() {
    let dir = agent_exec_vault();
    let script = "trap 'echo echoed; exit 9' TERM; kill -TERM $PPID; sleep 0.2; echo done";
    for _ in 0..5 {
        std::thread::scope(|s| {
            let runs: Vec<_> = (0..10)
                .map(|_| {
                    s.spawn(|| {
                        spawn_agent_exec_sh(&dir, script)
                            .stderr(std::process::Stdio::null())
                            .output()
                            .unwrap()
                    })
                })
                .collect();
            for run in runs {
                let out = run.join().unwrap();
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert_eq!(stdout, "done\n", "{:?}", out.status);
                assert_eq!(out.status.code(), Some(0));
            }
        });
    }
}

/// A SIGTERM sent to murk at any point around the child's spawn must end
/// the child: before murk knows its pid the signal is kept, and must be
/// delivered once it does, never lost. The window cannot be hit on demand,
/// so send it at staggered delays to many runs at once; a lost signal shows
/// as the child's 5 s sleep running out instead.
#[cfg(unix)]
#[test]
fn agent_exec_sigterm_around_spawn_always_ends_the_child() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let dir = agent_exec_vault();
    std::thread::scope(|s| {
        let runs: Vec<_> = (0..50u64)
            .map(|i| {
                let dir = &dir;
                s.spawn(move || {
                    let mut murk_proc = spawn_agent_exec_sh(dir, "exec sleep 5")
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .unwrap();
                    std::thread::sleep(Duration::from_micros(i * 1500));
                    // SAFETY: plain syscall on a child we have not reaped.
                    unsafe {
                        libc::kill(murk_proc.id() as libc::pid_t, libc::SIGTERM);
                    }
                    let deadline = Instant::now() + Duration::from_secs(3);
                    loop {
                        if let Some(status) = murk_proc.try_wait().unwrap() {
                            return status;
                        }
                        if Instant::now() > deadline {
                            murk_proc.kill().unwrap();
                            panic!("SIGTERM {} ms after start was lost", i * 3 / 2);
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                })
            })
            .collect();
        for run in runs {
            let status = run.join().unwrap();
            assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
        }
    });
}

/// Once the child has exited, murk may still be draining pipes a background
/// descendant holds open. A SIGTERM then has no child to go to, so murk must
/// die from it instead of swallowing it and waiting for the pipes to close.
#[cfg(unix)]
#[test]
fn agent_exec_dies_from_sigterm_after_child_exits_with_pipes_held_open() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = agent_exec_vault();
    // `sh` exits at once; the backgrounded `sleep` inherits and holds both pipes.
    let mut murk_proc = spawn_agent_exec_sh(&dir, "sleep 10 & echo ready")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(murk_proc.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "ready");
    // Give `sh` time to exit and murk time to reap it.
    std::thread::sleep(Duration::from_millis(300));

    let killed = Command::new("kill")
        .args(["-TERM", &murk_proc.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());

    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = murk_proc.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            murk_proc.kill().unwrap();
            panic!("murk ignored SIGTERM while a background process held its pipes");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.signal(), Some(libc::SIGTERM));
}

#[test]
fn agent_plan_works_without_murk_key() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "add",
            "API_TOKEN",
            "--desc",
            "External API token",
            "--vault",
            "test.murk",
        ])
        .write_stdin("secret123\n")
        .assert()
        .success();

    // Run without MURK_KEY in the environment — agent plan only reads schema.
    let mut cmd = murk_bin(dir.path());
    cmd.current_dir(dir.path())
        .args(["agent", "plan", "--json", "--vault", "test.murk"]);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(plan["entries"][0]["key"], "API_TOKEN");
}

#[test]
fn completion_generates_output() {
    let dir = TempDir::new().unwrap();
    murk_bin(dir.path())
        .args(["completion", "generate", "bash"])
        .assert()
        .success()
        .stdout(predicate::str::contains("_murk"));
}

#[test]
fn completion_install_writes_file() {
    let dir = TempDir::new().unwrap();
    murk_bin(dir.path())
        .args(["completion", "install", "bash"])
        .assert()
        .success()
        .stderr(predicate::str::contains("ok wrote"));

    let completions_path = dir
        .path()
        .join(".local/share/bash-completion/completions/murk");
    assert!(completions_path.exists(), "completions file should exist");
    let content = fs::read_to_string(completions_path).unwrap();
    assert!(
        content.contains("murk"),
        "completions should reference murk"
    );
}

#[test]
fn completion_install_zsh_shows_hint() {
    let dir = TempDir::new().unwrap();
    murk_bin(dir.path())
        .args(["completion", "install", "zsh"])
        .assert()
        .success()
        .stderr(predicate::str::contains("fpath+=~/.zfunc"));

    assert!(dir.path().join(".zfunc/_murk").exists());
}

#[test]
fn completion_install_fish() {
    let dir = TempDir::new().unwrap();
    murk_bin(dir.path())
        .args(["completion", "install", "fish"])
        .assert()
        .success()
        .stderr(predicate::str::contains("ok wrote"));

    assert!(
        dir.path()
            .join(".config/fish/completions/murk.fish")
            .exists()
    );
}

#[test]
fn concurrent_adds_dont_lose_data() {
    // Two sequential adds should both persist — tests the locking path.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "FIRST", "--vault", "test.murk"])
        .write_stdin("val1\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "SECOND", "--vault", "test.murk"])
        .write_stdin("val2\n")
        .assert()
        .success();

    // Both keys should exist.
    let output = murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .success();

    let stdout = String::from_utf8(output.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("FIRST="));
    assert!(stdout.contains("SECOND="));
}

#[test]
fn lock_file_created_during_write() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "KEY", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    // Lock file should exist after a write operation.
    assert!(dir.path().join("test.murk.lock").exists());
}

// --- Merge driver tests ---

#[test]
fn merge_driver_conflicts_on_one_sided_recipient_addition() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Create base vault with a secret.
    murk(&dir, &key)
        .args(["add", "SECRET", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    let base = fs::read_to_string(dir.path().join("test.murk")).unwrap();

    // "Ours" adds a recipient, as `circle authorize` writes it. A hand edit
    // would break ours' MAC, and the driver refuses such a side outright.
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            FOREIGN_PK,
            "--name",
            "foreign",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    let ours = fs::read_to_string(dir.path().join("test.murk")).unwrap();

    // "Theirs" is unchanged from base.
    let theirs = base.clone();

    // Write the three versions.
    let base_path = dir.path().join("base.murk");
    let ours_path = dir.path().join("ours.murk");
    let theirs_path = dir.path().join("theirs.murk");
    fs::write(&base_path, &base).unwrap();
    fs::write(&ours_path, &ours).unwrap();
    fs::write(&theirs_path, &theirs).unwrap();

    // Run the merge driver with MURK_KEY so meta can be regenerated, and the
    // vault's path as git passes it (%P), whose trust pin the sides are
    // checked against. Should still fail with conflict due to one-sided
    // recipient addition.
    murk(&dir, &key)
        .args([
            "merge-driver",
            base_path.to_str().unwrap(),
            ours_path.to_str().unwrap(),
            theirs_path.to_str().unwrap(),
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("added on one side"));
}

// --- Hardening tests ---

#[test]
fn symlink_key_file_rejected() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "SECRET", "--vault", "test.murk"])
        .write_stdin("val\n")
        .assert()
        .success();

    // Create a symlink to the real key file.
    let env_contents = fs::read_to_string(dir.path().join(".env")).unwrap();
    let key_file = env_contents
        .lines()
        .find_map(|l| {
            l.strip_prefix("export MURK_KEY_FILE=")
                .or_else(|| l.strip_prefix("MURK_KEY_FILE="))
        })
        .unwrap()
        .trim();

    let symlink_path = dir.path().join("key-symlink");
    #[cfg(unix)]
    std::os::unix::fs::symlink(key_file, &symlink_path).unwrap();
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(key_file, &symlink_path).unwrap();

    murk_bin(dir.path())
        .env("MURK_KEY_FILE", symlink_path.to_str().unwrap())
        .current_dir(dir.path())
        .args(["export", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("symlink"));
}

#[test]
fn github_username_too_long_rejected() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    let long_name = "a".repeat(40);
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &format!("github:{long_name}"),
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid GitHub username"));
}

#[test]
fn authorize_ssh_file_adds_recipient() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    // Write a valid SSH public key file (with comment field).
    let ssh_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN test@example";
    let pub_path = dir.path().join("bob.pub");
    fs::write(&pub_path, format!("{ssh_key}\n")).unwrap();

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &format!("ssh:{}", pub_path.display()),
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("authorized bob"));

    // Verify the key shows up in circle output.
    murk(&dir, &key)
        .args(["circle", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("bob"));
}

#[test]
fn authorize_ssh_file_not_found() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            "ssh:/nonexistent/key.pub",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot read"));
}

// A well-formed but weak ssh-rsa public key used only to test the
// ssh-rsa rejection path. Not a real key — murk should refuse to add it
// regardless, so the bytes don't matter beyond "parses as ssh-rsa."
const FAKE_SSH_RSA_KEY: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC6Fj9mHw0TMFR5D+J/fakekey+r0fLrqSoaOvIWFLr0OhQnyJEnOzEq6eEuV7krsKu/GzSWrlgPXJpNRGa8TEoLK7RUfYkEU8qoYylSpmGnvj2qtDQNN++j0QIqfiryh3wNJWTKhTN9EThB2wQ3r1mBiQQLq5QrPbqfejkCcpHZpkS3pyv1SpNV6hZlEmG2GSbAjBxJqrV3K6+z6uDGdqMF7/m+wJNMZsSYUpTlgrxHVM8n5YajdlEbBTEdfBnebQ+k8ofYVK0kFTokI50TjHnFnHqJcxbu8kDbfsYSUYkhsPEESz2iIxdngftLxcaNBmMY8T49SW/KMOHtr5z6ht6Jx fake@test";

#[test]
fn authorize_raw_ssh_rsa_rejected_by_default() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            FAKE_SSH_RSA_KEY,
            "--name",
            "rsa-user",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("refusing to authorize"))
        .stderr(predicate::str::contains("--allow-ssh-rsa"));
}

/// A real 2048-bit ssh-rsa public key (age can parse it), so the spellings
/// below would be authorized if the ssh-rsa gate missed them.
const SSH_RSA_KEY_BLOB: &str = "AAAAB3NzaC1yc2EAAAADAQABAAABAQCaRHg0uOKAavZimU/uWvaGT2lZfd94fHg86IgLPqik1mUYQnrP5Fpn9CzY9eMH1agGu111KLt+bY2uFUBxmz37kUW2PIqdjx33q+k4fEz6K2ndoQVx0y/8ZhIJUlG9KyCh8C/OAfK+7ruyZMp3hE/o6YZjBfSO7jrHAEQ3Z2UnwbAWiLsGFDNb2pBLz1rXRMwF3upSGmdUZq9/OacOgKvdNBhxdTEmLIAu5kKa9oLvc+S/b68nJn2Rd6IuY7KPIIhuLsMsvGl6e5p3Xpx96fJB+xaU/7VARLi5SqfnjgZfIgFH3BNm1pcXNAKbuPW7vHXcQDBwvdeeHZHJuOpqx/X/";

/// murk stores SSH keys in canonical form, so leading whitespace, tabs or
/// repeated spaces must not slip an ssh-rsa key past the gate, raw or via
/// `ssh:`.
#[test]
fn authorize_ssh_rsa_rejected_in_any_spelling() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let pub_file = dir.path().join("rsa.pub");
    fs::write(&pub_file, format!("ssh-rsa\t{SSH_RSA_KEY_BLOB}\tme@host\n")).unwrap();

    for spelling in [
        format!(" ssh-rsa {SSH_RSA_KEY_BLOB}"),
        format!("ssh-rsa\t{SSH_RSA_KEY_BLOB}"),
        format!("ssh-rsa   {SSH_RSA_KEY_BLOB}  me@host"),
        format!("ssh:{}", pub_file.display()),
    ] {
        murk(&dir, &key)
            .args(["circle", "authorize", &spelling, "--vault", "test.murk"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("refusing to authorize"));
    }
}

/// With `--allow-ssh-rsa` the gate warns instead of refusing, and a real
/// ssh-rsa key is authorized and stored in canonical form under its name.
#[test]
fn authorize_raw_ssh_rsa_override_passes_the_gate() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let rsa = format!("ssh-rsa {SSH_RSA_KEY_BLOB}");

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &format!("{rsa} me@host"),
            "--name",
            "rsa-user",
            "--allow-ssh-rsa",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("authorized via --allow-ssh-rsa"))
        .stderr(predicate::str::contains("refusing to authorize").not());

    let out = murk(&dir, &key)
        .args(["circle", "--json", "--vault", "test.murk"])
        .assert()
        .success();
    let circle: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert!(
        circle
            .as_array()
            .unwrap()
            .contains(&serde_json::json!({"pubkey": rsa, "name": "rsa-user", "is_self": false})),
        "{circle}"
    );
}

#[test]
fn authorize_ssh_file_ssh_rsa_rejected_by_default() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    let pub_path = dir.path().join("rsa.pub");
    fs::write(&pub_path, format!("{FAKE_SSH_RSA_KEY}\n")).unwrap();

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &format!("ssh:{}", pub_path.display()),
            "--name",
            "rsa-user",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("refusing to authorize"));
}

#[test]
fn authorize_ssh_file_empty() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    let pub_path = dir.path().join("empty.pub");
    fs::write(&pub_path, "").unwrap();

    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &format!("ssh:{}", pub_path.display()),
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("empty key file"));
}

// ── edit ──

/// Helper: write an editor script that replaces the file content.
/// On Unix, writes a shell script. On Windows, writes a .cmd batch file.
/// `body` is the shell command (Unix). `win_body` is the batch equivalent.
fn write_editor_script(
    dir: &TempDir,
    name: &str,
    #[cfg_attr(windows, allow(unused_variables))] body: &str,
    #[cfg_attr(unix, allow(unused_variables))] win_body: &str,
) -> String {
    #[cfg(unix)]
    {
        let script = dir.path().join(name);
        fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script.display().to_string()
    }
    #[cfg(windows)]
    {
        let script = dir.path().join(format!("{name}.cmd"));
        fs::write(&script, format!("@echo off\r\n{win_body}\r\n")).unwrap();
        script.display().to_string()
    }
}

#[cfg(unix)]
#[test]
fn edit_single_key_updates_value() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "SECRET", "--vault", "test.murk"])
        .write_stdin("original\n")
        .assert()
        .success();

    let editor = write_editor_script(
        &dir,
        "editor.sh",
        r#"echo "updated" > "$1""#,
        r#"echo updated> %1"#,
    );

    murk(&dir, &key)
        .args(["edit", "SECRET", "--vault", "test.murk"])
        .env("EDITOR", &editor)
        .assert()
        .success()
        .stderr(predicate::str::contains("updated SECRET"));

    murk(&dir, &key)
        .args(["get", "SECRET", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("updated"));
}

#[cfg(unix)]
#[test]
fn edit_strict_fails_closed_on_disk_tmpdir() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "SECRET", "--vault", "test.murk"])
        .write_stdin("original\n")
        .assert()
        .success();

    // $EDITOR drops a marker; if strict mode worked, it must never run.
    let marker = dir.path().join("editor-ran");
    let editor = write_editor_script(
        &dir,
        "editor.sh",
        &format!("touch {}", marker.display()),
        "echo.> editor-ran",
    );

    // XDG_RUNTIME_DIR points at the repo root (disk-backed everywhere), so the
    // scratch dir is not RAM-backed and MURK_STRICT must abort before $EDITOR.
    murk(&dir, &key)
        .args(["edit", "SECRET", "--vault", "test.murk"])
        .env("MURK_STRICT", "1")
        .env("XDG_RUNTIME_DIR", env!("CARGO_MANIFEST_DIR"))
        .env("EDITOR", &editor)
        .assert()
        .failure()
        .stderr(predicate::str::contains("not RAM-backed"));

    assert!(!marker.exists(), "editor ran despite strict fail-closed");

    // Value left untouched.
    murk(&dir, &key)
        .args(["get", "SECRET", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("original"));
}

#[cfg(unix)]
#[test]
fn edit_single_key_no_change() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "SECRET", "--vault", "test.murk"])
        .write_stdin("original\n")
        .assert()
        .success();

    // cat leaves the file unchanged.
    murk(&dir, &key)
        .args(["edit", "SECRET", "--vault", "test.murk"])
        .env("EDITOR", "cat")
        .assert()
        .success()
        .stderr(predicate::str::contains("no changes"));
}

#[cfg(unix)]
#[test]
fn edit_multi_key_add_update_remove() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "KEEP", "--vault", "test.murk"])
        .write_stdin("original\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "DELETE_ME", "--vault", "test.murk"])
        .write_stdin("gone\n")
        .assert()
        .success();

    // Editor: update KEEP, remove DELETE_ME, add NEW_KEY.
    let editor = write_editor_script(
        &dir,
        "editor.sh",
        r#"printf "KEEP=changed\nNEW_KEY=hello\n" > "$1""#,
        "(\r\necho KEEP=changed\r\necho NEW_KEY=hello\r\n) > %1",
    );

    murk(&dir, &key)
        .args(["edit", "--vault", "test.murk"])
        .env("EDITOR", &editor)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("added")
                .and(predicate::str::contains("updated"))
                .and(predicate::str::contains("removed")),
        );

    // Verify state.
    murk(&dir, &key)
        .args(["get", "KEEP", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("changed"));

    murk(&dir, &key)
        .args(["get", "NEW_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("hello"));

    murk(&dir, &key)
        .args(["get", "DELETE_ME", "--vault", "test.murk"])
        .assert()
        .failure();
}

#[cfg(unix)]
#[test]
fn edit_missing_key_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["edit", "NONEXISTENT", "--vault", "test.murk"])
        .env("EDITOR", "cat")
        .assert()
        .failure()
        .stderr(predicate::str::contains("not found"));
}

// ── scan ──

#[test]
fn scan_detects_leaked_secret() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_PASSWORD", "--vault", "test.murk"])
        .write_stdin("supersecretvalue123\n")
        .assert()
        .success();

    // Leak the secret value into a plain text file.
    fs::write(
        dir.path().join("config.yml"),
        "db_password: supersecretvalue123\n",
    )
    .unwrap();

    murk(&dir, &key)
        .args(["scan", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("DB_PASSWORD"))
        .stderr(predicate::str::contains("config.yml"))
        .stderr(predicate::str::contains("1 leaked secret found"));
}

#[test]
fn scan_clean_repo_reports_nothing() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_PASSWORD", "--vault", "test.murk"])
        .write_stdin("supersecretvalue123\n")
        .assert()
        .success();

    // No file contains the plaintext value — the vault itself is skipped.
    murk(&dir, &key)
        .args(["scan", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("no leaked secrets found"));
}

#[test]
fn scan_reports_multiple_leaks() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "DB_PASSWORD", "--vault", "test.murk"])
        .write_stdin("supersecretvalue123\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args(["add", "API_TOKEN", "--vault", "test.murk"])
        .write_stdin("tokenvalue456789\n")
        .assert()
        .success();

    fs::write(
        dir.path().join("config.yml"),
        "db_password: supersecretvalue123\n",
    )
    .unwrap();
    fs::write(dir.path().join("notes.txt"), "token is tokenvalue456789\n").unwrap();

    murk(&dir, &key)
        .args(["scan", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("DB_PASSWORD"))
        .stderr(predicate::str::contains("API_TOKEN"))
        .stderr(predicate::str::contains("notes.txt"))
        .stderr(predicate::str::contains("2 leaked secrets found"));
}

#[test]
fn scan_nonexistent_path_is_an_error() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "DB_PASSWORD", "--vault", "test.murk"])
        .write_stdin("supersecretvalue123\n")
        .assert()
        .success();

    // A mistyped pre-commit path must not report a clean scan.
    murk(&dir, &key)
        .args(["scan", "no-such-dir", "--vault", "test.murk"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot scan no-such-dir"))
        .stderr(predicate::str::contains("no leaked secrets found").not());
}

/// Remove all permissions from `path`; `false` when that doesn't stop this
/// process reading it (root ignores mode bits), so the caller skips.
#[cfg(unix)]
fn make_unreadable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = if path.is_dir() {
        fs::read_dir(path).is_ok()
    } else {
        fs::File::open(path).is_ok()
    };
    if readable {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    !readable
}

#[cfg(unix)]
#[test]
fn scan_unreadable_path_is_an_error() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "DB_PASSWORD", "--vault", "test.murk"])
        .write_stdin("supersecretvalue123\n")
        .assert()
        .success();
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(
        locked.join("config.yml"),
        "db_password: supersecretvalue123\n",
    )
    .unwrap();
    if !make_unreadable(&locked) {
        return;
    }

    // Named directly: a bad argument, exit 2.
    murk(&dir, &key)
        .args(["scan", "locked", "--vault", "test.murk"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("cannot scan locked"));

    // Reached while walking: the scan is incomplete, so it fails (exit 1)
    // instead of reporting "no leaked secrets found".
    murk(&dir, &key)
        .args(["scan", "--vault", "test.murk"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cannot read"))
        .stderr(predicate::str::contains("scan incomplete"))
        .stderr(predicate::str::contains("no leaked secrets found").not());

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
}

// ── groups ──

#[test]
fn group_secret_readable_only_by_members() {
    let dir = TempDir::new().unwrap();
    let (alice_key, _alice_pk) = init_vault(&dir);

    // Second recipient (bob) becomes a group member; third (carol) does not.
    let bob_dir = TempDir::new().unwrap();
    let (bob_key, bob_pk) = init_vault(&bob_dir);
    let carol_dir = TempDir::new().unwrap();
    let (carol_key, carol_pk) = init_vault(&carol_dir);

    // Authorize carol as a plain recipient (not in any group).
    murk(&dir, &alice_key)
        .args([
            "circle",
            "authorize",
            &carol_pk,
            "--name",
            "carol",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Create the prod group, then authorize bob straight into it.
    murk(&dir, &alice_key)
        .args(["group", "create", "prod", "--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &alice_key)
        .args([
            "circle",
            "authorize",
            &bob_pk,
            "--name",
            "bob",
            "--group",
            "prod",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Add a secret encrypted to the prod group only.
    murk(&dir, &alice_key)
        .args([
            "add",
            "STRIPE_KEY",
            "--group",
            "prod",
            "--vault",
            "test.murk",
        ])
        .write_stdin("sk_live_123\n")
        .assert()
        .success();

    // group ls shows prod with both members.
    murk(&dir, &alice_key)
        .args(["group", "ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("prod").and(predicate::str::contains("bob")));

    // Bob (a member) can read it.
    murk(&dir, &bob_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_123"));

    // Carol (a recipient but not a prod member) cannot.
    murk(&dir, &carol_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .failure();
}

#[test]
fn group_rm_member_revokes_access_after_reencrypt() {
    let dir = TempDir::new().unwrap();
    let (alice_key, _alice_pk) = init_vault(&dir);

    let bob_dir = TempDir::new().unwrap();
    let (bob_key, bob_pk) = init_vault(&bob_dir);

    murk(&dir, &alice_key)
        .args(["group", "create", "prod", "--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &alice_key)
        .args([
            "circle",
            "authorize",
            &bob_pk,
            "--name",
            "bob",
            "--group",
            "prod",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    murk(&dir, &alice_key)
        .args(["add", "PROD_DB", "--group", "prod", "--vault", "test.murk"])
        .write_stdin("prod_secret\n")
        .assert()
        .success();

    // Bob can read before removal.
    murk(&dir, &bob_key)
        .args(["get", "PROD_DB", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prod_secret"));

    // Remove bob from the group (alice is a member, so she re-encrypts).
    murk(&dir, &alice_key)
        .args([
            "group",
            "rm",
            "prod",
            "--member",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Bob can no longer read the current ciphertext.
    murk(&dir, &bob_key)
        .args(["get", "PROD_DB", "--vault", "test.murk"])
        .assert()
        .failure();
}

#[test]
fn group_create_rejects_reserved_name() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["group", "create", "me", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("reserved"));
}

#[test]
fn non_member_save_preserves_group_secret() {
    // Regression: a recipient who is NOT in a group must not drop that group's
    // secrets when they save an unrelated change. The group ciphertext never
    // enters their decrypted view, so save_vault must carry it through.
    let dir = TempDir::new().unwrap();
    let (alice_key, _alice_pk) = init_vault(&dir);

    let bob_dir = TempDir::new().unwrap();
    let (bob_key, bob_pk) = init_vault(&bob_dir);

    // Alice creates prod and adds bob; both are members.
    murk(&dir, &alice_key)
        .args(["group", "create", "prod", "--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &alice_key)
        .args([
            "circle",
            "authorize",
            &bob_pk,
            "--name",
            "bob",
            "--group",
            "prod",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    murk(&dir, &alice_key)
        .args(["add", "PROD_DB", "--group", "prod", "--vault", "test.murk"])
        .write_stdin("prod_secret\n")
        .assert()
        .success();

    // Remove alice from prod — now bob is the sole member; alice is a recipient
    // but cannot read PROD_DB.
    murk(&dir, &alice_key)
        .args([
            "group",
            "rm",
            "prod",
            "--member",
            "testuser",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    murk(&dir, &alice_key)
        .args(["get", "PROD_DB", "--vault", "test.murk"])
        .assert()
        .failure();

    // Alice (non-member) saves an unrelated change.
    murk(&dir, &alice_key)
        .args(["add", "UNRELATED", "--vault", "test.murk"])
        .write_stdin("x\n")
        .assert()
        .success();

    // Bob can still read PROD_DB — it was not dropped.
    murk(&dir, &bob_key)
        .args(["get", "PROD_DB", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prod_secret"));
}

// ── agent grants ──

/// Read the agent key written by `agent grant --out <path>`.
fn read_agent_key(path: &std::path::Path) -> String {
    fs::read_to_string(path).unwrap().trim().to_string()
}

#[test]
fn agent_grant_scopes_access_to_only_keys() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("pg://prod\n")
        .assert()
        .success();

    let agent_key_path = dir.path().join("agent.key");
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .args(["--ttl", "2h", "--out"])
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("granted").and(predicate::str::contains("STRIPE_KEY")));

    let agent_key = read_agent_key(&agent_key_path);

    // The agent reads the granted key.
    murk(&dir, &agent_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_secret"));

    // The agent cannot read a non-granted shared secret, and the refusal names
    // the real reason: the key exists (its name is in the plaintext schema, which
    // the agent can read) but sits outside this grant's scope.
    murk(&dir, &agent_key)
        .args(["get", "DB_URL", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "DB_URL is outside this grant's scope",
        ));

    // A key that genuinely does not exist still reports that, so the scoped
    // message never masks a typo.
    murk(&dir, &agent_key)
        .args(["get", "NOPE", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("key not found"));

    // The operator sees the grant listed.
    murk(&dir, &key)
        .args(["agent", "ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("codex").and(predicate::str::contains("STRIPE_KEY")));
}

#[test]
fn agent_grant_key_cannot_change_the_vault() {
    // A grant reads its scope and nothing else. Every write path must refuse
    // it and leave the vault byte-identical. On 0.13.0 `add --group me` with a
    // grant key blanked every shared secret, and policy/group/circle changes
    // went through. No MURK_AGENT here: the gate reads the grant list from the
    // vault, not the environment.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let (_, other_pk) = init_vault(TempDir::new().unwrap());
    for (k, v) in [("A", "aval"), ("B", "bval")] {
        murk(&dir, &key)
            .args(["add", k, "--vault", "test.murk"])
            .write_stdin(format!("{v}\n"))
            .assert()
            .success();
    }
    murk(&dir, &key)
        .args(["group", "create", "ops", "--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &key)
        .args(["add", "G", "--group", "ops", "--vault", "test.murk"])
        .write_stdin("gval\n")
        .assert()
        .success();
    // An editor wired up by the operator, so a refused disconnect shows whether
    // it touched the config first.
    murk(&dir, &key)
        .args([
            "agent",
            "connect",
            "claude",
            "--only",
            "A",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    let agent_key_path = dir.path().join("agent.key");
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "bot", "--only", "A", "--out"])
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let agent_key = read_agent_key(&agent_key_path);

    let vault_path = dir.path().join("test.murk");
    let mcp_path = dir.path().join(".mcp.json");
    let vault_before = fs::read(&vault_path).unwrap();
    let mcp_before = fs::read(&mcp_path).unwrap();
    let env_file = dir.path().join("agent.env");
    fs::write(&env_file, "C=cval\n").unwrap();
    let env_file = env_file.to_str().unwrap();

    let attempts: &[(&[&str], &str)] = &[
        (&["add", "C", "--group", "me"], "cval\n"),
        (&["add", "A"], "new\n"),
        (&["generate", "D"], ""),
        (&["describe", "A", "changed"], ""),
        (&["rm", "B"], ""),
        (&["import", env_file], ""),
        (&["edit", "A"], ""),
        (&["rotate", "A"], "new\n"),
        (&["circle", "authorize", &other_pk], ""),
        (&["circle", "revoke", "testuser"], ""),
        (&["group", "create", "evil"], ""),
        (&["group", "add", "ops", "--member", &other_pk], ""),
        (&["group", "rm", "ops"], ""),
        (&["policy", "set", "--allow-tag", "x"], ""),
        (&["policy", "clear"], ""),
        (
            &[
                "agent", "grant", "--name", "bot2", "--only", "A", "--out", "-",
            ],
            "",
        ),
        (&["agent", "revoke", "bot"], ""),
        (&["agent", "connect", "claude", "--only", "A"], ""),
        (&["agent", "disconnect", "claude", "--rotate"], ""),
    ];
    for (args, stdin) in attempts {
        // The key file path, as in the field report.
        murk_bin(dir.path())
            .current_dir(dir.path())
            .env("MURK_KEY_FILE", &agent_key_path)
            .env("EDITOR", "true")
            .args(*args)
            .args(["--vault", "test.murk"])
            .write_stdin(*stdin)
            .assert()
            .failure()
            .stderr(predicate::str::contains(
                "agent grants are read-only; ask the operator to make this change",
            ));
        assert_eq!(
            fs::read(&vault_path).unwrap(),
            vault_before,
            "{args:?} changed the vault"
        );
        assert_eq!(
            fs::read(&mcp_path).unwrap(),
            mcp_before,
            "{args:?} changed .mcp.json"
        );
    }

    // Reads still work for the grant, and the operator's values are intact.
    murk(&dir, &agent_key)
        .args(["get", "A", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("aval"));
    for (k, v) in [("A", "aval"), ("B", "bval"), ("G", "gval")] {
        murk(&dir, &key)
            .args(["get", k, "--vault", "test.murk"])
            .assert()
            .success()
            .stdout(predicate::str::contains(v));
    }
}

#[test]
fn agent_grant_is_held_to_the_policy_without_murk_agent() {
    // The allow-tag policy applies to a grant key on every CLI read path even
    // when MURK_AGENT is unset (the harness strips it), as it already did in
    // the bindings and MCP. On 0.13.0 `get`/`export`/`exec` with a grant key
    // ignored the policy outside agent mode.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    for (k, v, tags) in [
        ("OK", "okval", &["agents", "keep"][..]),
        ("NOPE", "nopeval", &["agents"][..]),
    ] {
        murk(&dir, &key)
            .args(["add", k, "--vault", "test.murk"])
            .write_stdin(format!("{v}\n"))
            .assert()
            .success();
        let mut describe = murk(&dir, &key);
        describe.args(["describe", k, "d", "--vault", "test.murk"]);
        for t in tags {
            describe.args(["--tag", t]);
        }
        describe.assert().success();
    }
    murk(&dir, &key)
        .args([
            "policy",
            "set",
            "--allow-tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    let agent_key_path = dir.path().join("agent.key");
    murk(&dir, &key)
        .args([
            "agent", "grant", "--name", "bot", "--only", "OK", "--only", "NOPE",
        ])
        .args(["--out"])
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    // An older murk tightens the policy: NOPE stays in the grant's scope but
    // is now forbidden (a current murk's save would cut it from the grant).
    old_murk_tightens(&dir, &key);
    let agent_key = read_agent_key(&agent_key_path);

    murk(&dir, &agent_key)
        .args(["get", "NOPE", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("nopeval").not())
        .stderr(predicate::str::contains("policy forbids NOPE"));
    murk(&dir, &agent_key)
        .args(["get", "OK", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("okval"));
    murk(&dir, &agent_key)
        .args(["export", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("okval").and(predicate::str::contains("nopeval").not()))
        .stderr(predicate::str::contains(
            "withholding 1 key(s) not allowed by policy: NOPE",
        ));
    murk(&dir, &agent_key)
        .args(["exec", "--vault", "test.murk", "--", "true"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("policy forbids NOPE"));
}

/// The public key of a grant key file, as it appears in the vault.
fn grant_pubkey(agent_key: &str) -> String {
    let secret = agent_key
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-"))
        .unwrap();
    let id: age::x25519::Identity = secret.parse().unwrap();
    id.to_public().to_string()
}

/// The vault file as JSON, for checks on who holds which ciphertext.
fn vault_json(dir: &TempDir) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(dir.path().join("test.murk")).unwrap()).unwrap()
}

#[test]
fn an_expired_grant_never_receives_a_rotated_value() {
    // Past its TTL a grant must be cut off for good: the next write drops it,
    // so a rotation is not encrypted to the expired key. On 0.13.0 every
    // rotation after expiry was re-encrypted to it (raw age decrypted it).
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "A", "--vault", "test.murk"])
        .write_stdin("v1\n")
        .assert()
        .success();
    let agent_key_path = dir.path().join("agent.key");
    murk(&dir, &key)
        .args([
            "agent", "grant", "--name", "bot", "--only", "A", "--ttl", "3s",
        ])
        .arg("--out")
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let bot = grant_pubkey(&read_agent_key(&agent_key_path));
    std::thread::sleep(std::time::Duration::from_millis(3100));

    murk(&dir, &key)
        .args(["rotate", "A", "--vault", "test.murk"])
        .write_stdin("v2\n")
        .assert()
        .success();

    let v = vault_json(&dir);
    assert!(
        v["secrets"]["A"]["scoped"].get(&bot).is_none(),
        "rotated value encrypted to the expired grant: {}",
        v["secrets"]["A"]
    );
    assert!(
        !v["recipients"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == &bot),
        "expired grant is still a recipient"
    );
    murk(&dir, &key)
        .args(["agent", "ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("bot").not());
}

#[test]
fn moving_a_granted_key_to_a_group_drops_the_agents_copy() {
    // Scope binds to the shared secret that was granted. Moving the key to a
    // group must take it away from the agent, not leave its old copy readable.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    for (k, v) in [("X", "sharedval"), ("Y", "other")] {
        murk(&dir, &key)
            .args(["add", k, "--vault", "test.murk"])
            .write_stdin(format!("{v}\n"))
            .assert()
            .success();
    }
    let agent_key = mint_exec_grant(&dir, &key, "bot", &["X", "Y"]);
    murk(&dir, &key)
        .args(["group", "create", "prod", "--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &key)
        .args(["add", "X", "--group", "prod", "--vault", "test.murk"])
        .write_stdin("prod-only\n")
        .assert()
        .success();

    murk(&dir, &agent_key)
        .args(["get", "X", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("sharedval").not());
    let v = vault_json(&dir);
    assert!(
        v["secrets"]["X"]["scoped"]
            .get(grant_pubkey(&agent_key))
            .is_none()
    );
    // The rest of the grant is untouched.
    murk(&dir, &agent_key)
        .args(["get", "Y", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("other"));
    murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"Y\"").and(predicate::str::contains("\"X\"").not()));
}

#[test]
fn a_removed_then_re_added_key_is_not_handed_to_the_agent() {
    // `rm X` then `add X` is a different secret under a reused name; the
    // grant for the old X must not pick it up.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    for (k, v) in [("X", "old"), ("Y", "other")] {
        murk(&dir, &key)
            .args(["add", k, "--vault", "test.murk"])
            .write_stdin(format!("{v}\n"))
            .assert()
            .success();
    }
    let agent_key = mint_exec_grant(&dir, &key, "bot", &["X", "Y"]);
    murk(&dir, &key)
        .args(["rm", "X", "--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &key)
        .args(["add", "X", "--vault", "test.murk"])
        .write_stdin("unrelated-new-secret\n")
        .assert()
        .success();

    murk(&dir, &agent_key)
        .args(["get", "X", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("unrelated-new-secret").not());
}

/// A vault whose policy allows tag `agents` (with `policy`; else no policy),
/// with `A` (tagged `agents`) and `B` (tagged `agents` and `keep`), and a
/// grant `bot` over both. Returns the operator key and the grant's key file.
fn policy_grant_vault(dir: &TempDir, policy: bool) -> (String, String) {
    let (key, _) = init_vault(dir);
    for (k, v, tags) in [
        ("A", "a-one", &["agents"][..]),
        ("B", "b-one", &["agents", "keep"][..]),
    ] {
        let mut cmd = murk(dir, &key);
        cmd.args(["add", k, "--vault", "test.murk"]);
        for t in tags {
            cmd.args(["--tag", t]);
        }
        cmd.write_stdin(format!("{v}\n")).assert().success();
    }
    if policy {
        murk_stderr(dir, &key, &["policy", "set", "--allow-tag", "agents"], "");
    }
    let agent_key = mint_exec_grant(dir, &key, "bot", &["A", "B"]);
    (key, agent_key)
}

/// The keys of grant `name` as `agent ls --json` lists them.
fn grant_scope(dir: &TempDir, key: &str, name: &str) -> Vec<String> {
    let out = murk(dir, key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    v.as_array()
        .into_iter()
        .flatten()
        .filter(|g| g["name"] == name)
        .flat_map(|g| g["scope"].as_array().cloned().unwrap_or_default())
        .filter_map(|k| k.as_str().map(str::to_string))
        .collect()
}

/// The schema's `revoked_at` of `key` in the vault file: set while the key
/// owes a rotation.
fn owes_rotation(dir: &TempDir, key: &str) -> bool {
    vault_json(dir)["schema"][key]["revoked_at"].is_string()
}

/// Run murk as `key` with `args` (and `--vault test.murk`); it must succeed.
/// Returns its stderr.
fn murk_stderr(dir: &TempDir, key: &str, args: &[&str], stdin: &str) -> String {
    let out = murk(dir, key)
        .args(args)
        .args(["--vault", "test.murk"])
        .write_stdin(stdin)
        .output()
        .unwrap();
    assert!(out.status.success(), "murk {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// What a murk release before the policy cut leaves after `policy set
/// --allow-tag keep` on [`policy_grant_vault`]: the policy shuts `bot` out of
/// `A`, but the grant still holds `A` and its copy. Built with the library and
/// signed by the operator, as that release signs it.
fn old_murk_tightens(dir: &TempDir, key: &str) {
    old_murk_writes(dir, key, |vault| {
        vault.policy = Some(murk_cli::types::Policy {
            agent_allow_tags: vec!["keep".into()],
        });
    });
}

/// A save of `test.murk` by a murk release before the policy cut, or a hand
/// edit the operator signs: `edit` changes the vault, which is then signed
/// by the operator one count higher.
fn old_murk_writes(dir: &TempDir, key: &str, edit: impl FnOnce(&mut murk_cli::types::Vault)) {
    let path = dir.path().join("test.murk");
    let operator = murk_cli::crypto::parse_identity(key).unwrap();
    let mut vault = murk_cli::read_vault(path.to_str().unwrap()).unwrap();
    edit(&mut vault);
    vault.generation += 1;
    common::forgery::reseal(&mut vault, &operator);
    murk_cli::vault::write(&path, &vault).unwrap();
}

/// Run murk in `dir` as `key` with `args`; it must succeed. Returns stderr.
fn murk_says(dir: &TempDir, key: &str, args: &[&str], stdin: &str) -> String {
    let out = murk(dir, key)
        .args(args)
        .write_stdin(stdin)
        .output()
        .unwrap();
    assert!(out.status.success(), "murk {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The way-back command murk printed after cutting grant `name`.
fn way_back(stderr: &str, name: &str) -> Option<String> {
    let header = format!("◆ grant {name} lost");
    stderr
        .lines()
        .skip_while(|l| !l.starts_with(&header))
        .skip(1)
        .take_while(|l| !l.starts_with('◆'))
        .find(|l| l.contains("fixing the policy does not give a lost key back"))
        .and_then(|l| l.split('`').nth(1))
        .map(str::to_string)
}

/// Run a command line murk printed in `dir` as `key`, with `envs` on top
/// (see [`common::run_printed`]).
fn run_printed(
    dir: &TempDir,
    key: &str,
    line: &str,
    envs: &[(&str, &str)],
) -> std::process::Output {
    let mut all: Vec<(&str, &std::ffi::OsStr)> = vec![("MURK_KEY", key.as_ref())];
    all.extend(envs.iter().map(|(k, v)| (*k, std::ffi::OsStr::new(*v))));
    common::run_printed(line, dir.path(), dir.path(), &all)
}

/// The grant key murk stored in its own place for grant `name`.
fn stored_grant_key(dir: &TempDir, name: &str) -> String {
    let slot = dir.path().join(".config/murk/agent-keys");
    let path = fs::read_dir(&slot)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(&format!("-{name}")))
        .unwrap_or_else(|| panic!("no stored key for {name} in {}", slot.display()));
    read_agent_key(&path)
}

/// Whether the grant key `agent_key` reads `key` from `vault`.
fn agent_reads(dir: &TempDir, agent_key: &str, key: &str, vault: &str) -> bool {
    murk(dir, agent_key)
        .args(["get", key, "--vault", vault])
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
fn row_r_ap_way_back_scope() {
    common::rows::check("R-AP-way-back:scope", |p| {
        let dir = TempDir::new().unwrap();
        let (key, _) = init_vault(&dir);
        for (k, tags) in [
            ("A", &["agents"][..]),
            ("B", &["agents", "keep"][..]),
            ("C", &["agents"][..]),
        ] {
            let mut add = vec!["add", k, "--vault", "test.murk"];
            for t in tags {
                add.extend(["--tag", t]);
            }
            murk_says(&dir, &key, &add, &format!("{k}-value\n"));
        }
        murk_says(
            &dir,
            &key,
            &[
                "policy",
                "set",
                "--allow-tag",
                "agents",
                "--vault",
                "test.murk",
            ],
            "",
        );
        let bot = grant_pubkey(&mint_exec_grant(&dir, &key, "bot", &["B", "C"]));
        // An older murk or a hand edit left the grant a copy of A, outside
        // its scope.
        old_murk_writes(&dir, &key, |vault| {
            let to = murk_cli::crypto::parse_recipient(&bot).unwrap();
            let copy = murk_cli::encrypt_value(b"A-value", &[to]).unwrap();
            vault
                .secrets
                .get_mut("A")
                .unwrap()
                .private
                .insert(bot.clone(), copy);
        });
        p.require(
            grant_scope(&dir, &key, "bot") == ["B", "C"],
            "the grant holds B and C",
        )?;

        let said = murk_says(
            &dir,
            &key,
            &[
                "policy",
                "set",
                "--allow-tag",
                "keep",
                "--vault",
                "test.murk",
            ],
            "",
        );
        p.note(said.clone());
        let line = way_back(&said, "bot");
        p.reached();
        p.target(
            said.contains("grant bot lost A, C: the agent policy does not allow them"),
            "the save reports both keys, the stray copy included",
        );
        p.target(
            line.as_deref()
                == Some("murk agent grant --name=bot --only B --only C --ttl 2h --renew --vault=test.murk"),
            format!("the way back names the grant's own scope only: {line:?}"),
        );
        murk_says(
            &dir,
            &key,
            &[
                "policy",
                "set",
                "--allow-tag",
                "agents",
                "--vault",
                "test.murk",
            ],
            "",
        );
        let ran = run_printed(&dir, &key, line.as_deref().unwrap_or("murk false"), &[]);
        p.target(
            ran.status.success(),
            format!("the printed line runs: {ran:?}"),
        );
        p.target(
            grant_scope(&dir, &key, "bot") == ["B", "C"],
            "the renewed grant holds B and C",
        );
        if ran.status.success() {
            let renewed = stored_grant_key(&dir, "bot");
            p.target(
                agent_reads(&dir, &renewed, "C", "test.murk"),
                "the renewed grant reads C",
            );
            p.target(
                !agent_reads(&dir, &renewed, "A", "test.murk"),
                "the renewed grant cannot read A",
            );
        }
        Ok(())
    });
}

#[test]
fn row_r_ap_way_back_vault() {
    common::rows::check("R-AP-way-back:vault", |p| {
        let dir = TempDir::new().unwrap();
        let (key, _) = init_vault(&dir);
        let team = "my team.murk";
        for vault in [team, ".murk"] {
            murk_says(
                &dir,
                &key,
                &["init", "--reuse-key", "--vault", vault],
                "owner\n",
            );
            murk_says(
                &dir,
                &key,
                &["add", "A", "--tag", "agents", "--vault", vault],
                "a-value\n",
            );
            murk_says(
                &dir,
                &key,
                &["policy", "set", "--allow-tag", "agents", "--vault", vault],
                "",
            );
        }
        murk_says(
            &dir,
            &key,
            &[
                "agent", "grant", "--name", "bot", "--only", "A", "--ttl", "15m", "--out",
                "bot.key", "--vault", team,
            ],
            "",
        );
        let dot_murk = fs::read(dir.path().join(".murk")).unwrap();

        let said = murk_says(
            &dir,
            &key,
            &["policy", "set", "--allow-tag", "keep", "--vault", team],
            "",
        );
        p.note(said.clone());
        let line = way_back(&said, "bot");
        p.reached();
        p.target(
            line.as_deref()
                == Some("murk agent init --name=bot --only A --ttl 15m --vault='my team.murk'"),
            format!("the way back names the vault, quoted, and the time limit: {line:?}"),
        );
        murk_says(
            &dir,
            &key,
            &["policy", "set", "--allow-tag", "agents", "--vault", team],
            "",
        );
        let ran = run_printed(&dir, &key, line.as_deref().unwrap_or("murk false"), &[]);
        p.target(
            ran.status.success(),
            format!("the printed line runs: {ran:?}"),
        );
        p.target(
            fs::read(dir.path().join(".murk")).unwrap() == dot_murk,
            ".murk in the same folder stays byte for byte",
        );
        let out = murk(&dir, &key)
            .args(["agent", "ls", "--json", "--vault", team])
            .output()
            .unwrap();
        let grants: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        let limit = grants.as_array().and_then(|a| a.first()).and_then(|g| {
            let at = |f: &str| murk_cli::time::UtcTime::parse(g[f].as_str()?);
            Some(at("expires_at")?.duration_since(at("issued_at")?).as_secs())
        });
        p.target(
            limit.is_some_and(|secs| secs <= 15 * 60),
            format!("the new grant lasts no longer than 15m: {limit:?}s"),
        );
        if ran.status.success() {
            let minted = stored_grant_key(&dir, "bot");
            p.target(
                agent_reads(&dir, &minted, "A", team),
                "the new grant reads A from the vault the line names",
            );
        }
        Ok(())
    });
}

#[test]
fn row_r_ap_way_back_default() {
    // A shell that names another vault in MURK_VAULT, and a cut made with an
    // explicit `--vault .murk`: the printed line must name `.murk` too, or
    // run as printed it would grant access in the other vault.
    common::rows::check("R-AP-way-back:default", |p| {
        let dir = TempDir::new().unwrap();
        let (key, _) = init_vault(&dir);
        for vault in [".murk", "other.murk"] {
            murk_says(
                &dir,
                &key,
                &["init", "--reuse-key", "--vault", vault],
                "owner\n",
            );
            murk_says(
                &dir,
                &key,
                &["add", "A", "--tag", "agents", "--vault", vault],
                "a-value\n",
            );
            murk_says(
                &dir,
                &key,
                &["policy", "set", "--allow-tag", "agents", "--vault", vault],
                "",
            );
        }
        murk_says(
            &dir,
            &key,
            &[
                "agent", "grant", "--name", "bot", "--only", "A", "--out", "bot.key", "--vault",
                ".murk",
            ],
            "",
        );
        let other = fs::read(dir.path().join("other.murk")).unwrap();

        let out = murk(&dir, &key)
            .env("MURK_VAULT", "other.murk")
            .args(["policy", "set", "--allow-tag", "keep", "--vault", ".murk"])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        p.require(out.status.success(), format!("the cut saves: {said}"))?;
        p.note(said.clone());
        let line = way_back(&said, "bot");
        p.reached();
        p.target(
            line.as_deref() == Some("murk agent init --name=bot --only A --ttl 2h --vault=.murk"),
            format!("the way back names .murk: {line:?}"),
        );
        murk_says(
            &dir,
            &key,
            &["policy", "set", "--allow-tag", "agents", "--vault", ".murk"],
            "",
        );
        let ran = run_printed(
            &dir,
            &key,
            line.as_deref().unwrap_or("murk false"),
            &[("MURK_VAULT", "other.murk")],
        );
        p.target(
            ran.status.success(),
            format!("the printed line runs: {ran:?}"),
        );
        p.target(
            fs::read(dir.path().join("other.murk")).unwrap() == other,
            "the vault MURK_VAULT names stays byte for byte",
        );
        let listed = murk(&dir, &key)
            .args(["agent", "ls", "--json", "--vault", ".murk"])
            .output()
            .unwrap();
        p.target(
            String::from_utf8_lossy(&listed.stdout).contains("\"bot\""),
            "the grant is back in .murk",
        );
        Ok(())
    });
}

#[test]
fn an_expired_grant_the_policy_cuts_comes_back_with_agent_init() {
    // A grant that expires in the save that cuts it is removed, so the line
    // must mint it again: `--renew` would name a grant that no longer exists.
    let dir = TempDir::new().unwrap();
    let (key, _) = policy_grant_vault(&dir, true);
    murk_says(
        &dir,
        &key,
        &[
            "agent",
            "grant",
            "--name",
            "short",
            "--only",
            "A",
            "--only",
            "B",
            "--ttl",
            "3s",
            "--out",
            "short.key",
            "--vault",
            "test.murk",
        ],
        "",
    );
    std::thread::sleep(std::time::Duration::from_millis(3100));

    let said = murk_says(
        &dir,
        &key,
        &[
            "policy",
            "set",
            "--allow-tag",
            "keep",
            "--vault",
            "test.murk",
        ],
        "",
    );
    let line = way_back(&said, "short");
    assert_eq!(
        line.as_deref(),
        Some("murk agent init --name=short --only B --only A --ttl 3s --vault=test.murk"),
        "{said}"
    );
    murk_says(
        &dir,
        &key,
        &[
            "policy",
            "set",
            "--allow-tag",
            "agents",
            "--vault",
            "test.murk",
        ],
        "",
    );
    let ran = run_printed(&dir, &key, line.as_deref().unwrap(), &[]);
    assert!(ran.status.success(), "{ran:?}");
    assert_eq!(grant_scope(&dir, &key, "short"), ["A", "B"]);
}

#[test]
fn row_r_ap_policy_set() {
    common::rows::check("R-AP-policy-set", |p| {
        let dir = TempDir::new().unwrap();
        let (key, agent_key) = policy_grant_vault(&dir, true);
        let bot = grant_pubkey(&agent_key);
        p.require(
            grant_scope(&dir, &key, "bot") == ["A", "B"],
            "the grant holds A and B",
        )?;
        p.require(
            vault_json(&dir)["secrets"]["A"]["scoped"]
                .get(&bot)
                .is_some(),
            "the grant holds a copy of A",
        )?;

        let said = murk_stderr(&dir, &key, &["policy", "set", "--allow-tag", "keep"], "");
        p.reached();
        p.note(said.clone());
        p.target(
            said.contains("grant bot lost A: the agent policy does not allow it"),
            "policy set says the grant lost A",
        );
        p.target(
            grant_scope(&dir, &key, "bot") == ["B"],
            "agent ls lists B only for the grant",
        );
        let v = vault_json(&dir);
        p.target(
            v["secrets"]["A"]["scoped"].get(&bot).is_none(),
            "the vault holds no copy of A for the grant",
        );
        p.target(owes_rotation(&dir, "A"), "A owes a rotation");
        murk_stderr(&dir, &key, &["rotate", "A"], "a-two\n");
        p.target(
            vault_json(&dir)["secrets"]["A"]["scoped"]
                .get(&bot)
                .is_none(),
            "a later rotation of A is not encrypted to the grant",
        );
        let get = murk(&dir, &agent_key)
            .args(["get", "B", "--vault", "test.murk"])
            .output()
            .unwrap();
        p.target(
            get.status.success() && String::from_utf8_lossy(&get.stdout).contains("b-one"),
            "the grant still reads B",
        );
        Ok(())
    });
}

#[test]
fn row_r_ap_tag() {
    common::rows::check("R-AP-tag", |p| {
        let dir = TempDir::new().unwrap();
        let (key, agent_key) = policy_grant_vault(&dir, true);
        let bot = grant_pubkey(&agent_key);
        p.require(
            grant_scope(&dir, &key, "bot") == ["A", "B"],
            "the grant holds A and B",
        )?;

        let said = murk_stderr(&dir, &key, &["describe", "A", "a", "--tag", "other"], "");
        p.reached();
        p.note(said.clone());
        p.target(
            said.contains("grant bot lost A: the agent policy does not allow it"),
            "describe says the grant lost A",
        );
        p.target(
            grant_scope(&dir, &key, "bot") == ["B"],
            "agent ls lists B only for the grant",
        );
        p.target(
            vault_json(&dir)["secrets"]["A"]["scoped"]
                .get(&bot)
                .is_none(),
            "the vault holds no copy of A for the grant",
        );
        Ok(())
    });
}

#[test]
fn row_r_ap_old_murk() {
    common::rows::check("R-AP-old-murk", |p| {
        let dir = TempDir::new().unwrap();
        let (key, agent_key) = policy_grant_vault(&dir, true);
        let bot = grant_pubkey(&agent_key);
        old_murk_tightens(&dir, &key);
        p.require(
            grant_scope(&dir, &key, "bot") == ["A", "B"],
            "after the older murk's save the grant still holds A",
        )?;
        p.require(
            vault_json(&dir)["secrets"]["A"]["scoped"]
                .get(&bot)
                .is_some(),
            "after the older murk's save the grant still holds a copy of A",
        )?;

        let said = murk_stderr(&dir, &key, &["add", "OTHER"], "other\n");
        p.reached();
        p.note(said.clone());
        p.target(
            said.contains("grant bot lost A: the agent policy does not allow it"),
            "the ordinary save says the grant lost A",
        );
        p.target(
            grant_scope(&dir, &key, "bot") == ["B"],
            "agent ls lists B only for the grant",
        );
        p.target(
            vault_json(&dir)["secrets"]["A"]["scoped"]
                .get(&bot)
                .is_none(),
            "the vault holds no copy of A for the grant",
        );
        Ok(())
    });
}

#[test]
fn row_r_ap_allowed() {
    common::rows::check("R-AP-allowed", |p| {
        let dir = TempDir::new().unwrap();
        let (key, agent_key) = policy_grant_vault(&dir, false);
        let bot = grant_pubkey(&agent_key);
        p.require(
            grant_scope(&dir, &key, "bot") == ["A", "B"],
            "the grant holds A and B",
        )?;

        let said = [
            murk_stderr(&dir, &key, &["policy", "set", "--allow-tag", "agents"], ""),
            murk_stderr(&dir, &key, &["describe", "A", "a", "--tag", "agents"], ""),
            murk_stderr(&dir, &key, &["add", "OTHER"], "other\n"),
        ]
        .concat();
        p.reached();
        p.target(
            !said.contains("lost"),
            format!("no save reports a cut: {said}"),
        );
        p.target(
            grant_scope(&dir, &key, "bot") == ["A", "B"],
            "agent ls still lists A and B for the grant",
        );
        let v = vault_json(&dir);
        p.target(
            ["A", "B"]
                .iter()
                .all(|k| v["secrets"][k]["scoped"].get(&bot).is_some()),
            "the grant keeps its copies of A and B",
        );
        p.target(
            !owes_rotation(&dir, "A") && !owes_rotation(&dir, "B"),
            "nothing owes a rotation",
        );
        Ok(())
    });
}

#[test]
fn row_r_ap_owed_set() {
    common::rows::check("R-AP-owed:set", |p| {
        let dir = TempDir::new().unwrap();
        let (key, _) = policy_grant_vault(&dir, true);
        old_murk_tightens(&dir, &key);
        p.require(!owes_rotation(&dir, "A"), "A owes nothing yet")?;

        let said = murk_stderr(&dir, &key, &["add", "OTHER"], "other\n");
        p.reached();
        p.note(said.clone());
        p.target(owes_rotation(&dir, "A"), "A owes a rotation");
        p.target(!owes_rotation(&dir, "B"), "B, still granted, owes nothing");
        p.target(
            said.contains("it could read A — rotate them"),
            "the save says A owes a rotation",
        );
        Ok(())
    });
}

#[test]
fn row_r_ap_owed_rotated() {
    common::rows::check("R-AP-owed:rotated", |p| {
        let dir = TempDir::new().unwrap();
        let (key, agent_key) = policy_grant_vault(&dir, true);
        let bot = grant_pubkey(&agent_key);
        old_murk_tightens(&dir, &key);
        p.require(
            grant_scope(&dir, &key, "bot") == ["A", "B"],
            "after the older murk's save the grant still holds A",
        )?;

        let said = murk_stderr(&dir, &key, &["rotate", "A"], "a-two\n");
        p.reached();
        p.note(said.clone());
        p.target(
            said.contains("grant bot lost A: the agent policy does not allow it"),
            "the rotation says the grant lost A",
        );
        p.target(
            vault_json(&dir)["secrets"]["A"]["scoped"]
                .get(&bot)
                .is_none(),
            "the rotated value is not encrypted to the grant",
        );
        p.target(
            !owes_rotation(&dir, "A"),
            "A, rotated in the save that cut it, owes nothing",
        );
        p.target(
            !said.contains("it could read"),
            "the save names nothing to rotate",
        );
        Ok(())
    });
}

/// Decrypt a base64 age ciphertext from the vault with a grant key file's key.
fn decrypt_with_grant(agent_key: &str, ciphertext_b64: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let secret = agent_key
        .lines()
        .find(|l| l.starts_with("AGE-SECRET-KEY-"))
        .unwrap();
    let id: age::x25519::Identity = secret.parse().unwrap();
    let ct = base64::engine::general_purpose::STANDARD
        .decode(ciphertext_b64)
        .unwrap();
    age::decrypt(&id, &ct).ok()
}

#[test]
fn an_agent_grant_cannot_read_the_team_structure() {
    // A grant gets its own record and its scoped values, nothing else: not the
    // meta (MAC key, recipient names, groups, signers, other grants). On 0.13 a
    // grant was a meta recipient and `circle`/`info` listed every name.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let (_, bob_pk) = init_vault(TempDir::new().unwrap());
    murk(&dir, &key)
        .args(["add", "A", "--vault", "test.murk"])
        .write_stdin("v1\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &bob_pk,
            "--name",
            "bobby",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    murk(&dir, &key)
        .args(["group", "create", "opsteam", "--vault", "test.murk"])
        .assert()
        .success();
    let bot = mint_exec_grant(&dir, &key, "bot", &["A"]);
    mint_exec_grant(&dir, &key, "othergrant", &["A"]);

    for args in [
        &["circle"][..],
        &["info"][..],
        &["group", "ls"][..],
        &["agent", "ls"][..],
    ] {
        let out = murk(&dir, &bot)
            .args(args)
            .args(["--vault", "test.murk"])
            .output()
            .unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        for secret_name in ["testuser", "bobby", "opsteam", "othergrant"] {
            assert!(
                !all.contains(secret_name),
                "{args:?} showed {secret_name}: {all}"
            );
        }
    }

    let v = vault_json(&dir);
    assert!(
        decrypt_with_grant(&bot, v["meta"].as_str().unwrap()).is_none(),
        "the meta must not be encrypted to a grant"
    );
    let record = decrypt_with_grant(&bot, v["agents"][grant_pubkey(&bot)].as_str().unwrap())
        .expect("the grant opens its own record");
    let record = String::from_utf8(record).unwrap();
    assert!(record.contains("\"bot\""), "{record}");
    for leaked in ["othergrant", "mac_key", "bobby", "opsteam"] {
        assert!(!record.contains(leaked), "record leaks {leaked}: {record}");
    }
    // It still reads its scope.
    murk(&dir, &bot)
        .args(["get", "A", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("v1"));
}

/// A vault with `A`, recipient `bob`, an expired grant `old` and a live grant
/// `bot`, both over `A`.
fn vault_with_an_expired_grant() -> (TempDir, String) {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    let (_, bob_pk) = init_vault(TempDir::new().unwrap());
    murk(&dir, &key)
        .args(["add", "A", "--vault", "test.murk"])
        .write_stdin("v1\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "circle",
            "authorize",
            &bob_pk,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "agent", "grant", "--name", "old", "--only", "A", "--ttl", "3s",
        ])
        .args(["--out", "-", "--vault", "test.murk"])
        .assert()
        .success();
    mint_exec_grant(&dir, &key, "bot", &["A"]);
    std::thread::sleep(std::time::Duration::from_millis(3100));
    (dir, key)
}

#[test]
fn revoke_and_rotate_work_with_an_expired_grant_present() {
    // Each of these saves the revoke, then saves again for the rotation. The
    // first save drops the expired grant; the second, from the same loaded
    // state, must not fail trying to drop it again ("recipient not found").
    let cases: &[&[&str]] = &[
        &["circle", "revoke", "bob", "--rotate"],
        &["agent", "revoke", "bot", "--rotate"],
        &["agent", "disconnect", "--name", "bot", "--rotate"],
    ];
    for args in cases {
        let (dir, key) = vault_with_an_expired_grant();
        murk(&dir, &key)
            .args(*args)
            .args(["--vault", "test.murk"])
            .write_stdin("v2\n")
            .assert()
            .success()
            .stderr(predicate::str::contains("rotated A"));
        murk(&dir, &key)
            .args(["get", "A", "--vault", "test.murk"])
            .assert()
            .success()
            .stdout(predicate::str::contains("v2"));
        murk(&dir, &key)
            .args(["agent", "ls", "--vault", "test.murk"])
            .assert()
            .success()
            .stderr(predicate::str::contains("old").not());
    }
}

#[test]
fn a_grant_trusts_only_the_signers_in_its_key_file() {
    // A grant can't read the meta, so it trusts a vault only by its signature,
    // and only against the signers its key file names. A vault last signed by
    // anyone else, a teammate or the agent itself, is refused until the
    // operator re-mints or MURK_TRUSTED_SIGNERS names the signer.
    let dir = TempDir::new().unwrap();
    let (alice, _) = init_vault(&dir);
    let (bob, bob_pk) = init_vault(TempDir::new().unwrap());
    murk(&dir, &alice)
        .args(["add", "A", "--vault", "test.murk"])
        .write_stdin("v1\n")
        .assert()
        .success();
    murk(&dir, &alice)
        .args([
            "circle",
            "authorize",
            &bob_pk,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    let bot = mint_exec_grant(&dir, &alice, "bot", &["A"]);
    murk(&dir, &bot)
        .args(["get", "A", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("v1"));

    // Bob saves: a trusted teammate on alice's machine, but not in bot's anchor.
    murk(&dir, &bob)
        .env("MURK_TRUSTED_SIGNERS", alice_entry(&dir, &alice))
        .args(["add", "B", "--vault", "test.murk"])
        .write_stdin("b\n")
        .assert()
        .success();
    murk(&dir, &bot)
        .args(["get", "A", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout("")
        .stderr(predicate::str::contains(
            "not a trusted signer in this grant's key file",
        ));

    // Naming bob in MURK_TRUSTED_SIGNERS adds him to the anchor.
    let bob_entry = String::from_utf8(
        murk(&dir, &bob)
            .args(["trust", "--print-key", "--vault", "test.murk"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let bob_entry = bob_entry.lines().next().unwrap().trim().to_string();
    murk(&dir, &bot)
        .env("MURK_TRUSTED_SIGNERS", &bob_entry)
        .args(["get", "A", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("v1"));
}

#[test]
fn revoking_a_signer_revokes_the_grants_that_trust_it() {
    // A grant's key file trusts the signers pinned when it was minted, and
    // nothing updates a key file. Without this, after `circle revoke bob`, bob
    // signs a vault from his pre-revoke copy and the agent accepts it (and
    // `agent exec` injects his value) while every pinned machine refuses it.
    let dir = TempDir::new().unwrap();
    let (alice, _) = init_vault(&dir);
    let bob_home = TempDir::new().unwrap();
    let (bob, bob_pk) = init_vault(&bob_home);
    let as_bob = || {
        let mut cmd = murk_bin(bob_home.path());
        cmd.current_dir(dir.path()).env("MURK_KEY", &bob);
        cmd
    };
    murk(&dir, &alice)
        .args(["add", "DATABASE_URL", "--vault", "test.murk"])
        .write_stdin("real-db-pass\n")
        .assert()
        .success();
    murk(&dir, &alice)
        .args([
            "circle",
            "authorize",
            &bob_pk,
            "--name",
            "bob",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    // Minted while only alice signs: its anchor doesn't list bob.
    let solo = mint_exec_grant(&dir, &alice, "solo", &["DATABASE_URL"]);
    // Bob writes, and alice confirms his key: from now on her grants trust him.
    as_bob()
        .args(["trust", "--yes", "--vault", "test.murk"])
        .assert()
        .success();
    as_bob()
        .args(["add", "B_MARKER", "--vault", "test.murk"])
        .write_stdin("x\n")
        .assert()
        .success();
    murk(&dir, &alice)
        .args(["trust", "--yes", "--vault", "test.murk"])
        .assert()
        .success();
    // Minted to murk's own key path, which the agent is pointed at.
    murk(&dir, &alice)
        .args(["agent", "grant", "--name", "bot", "--only", "DATABASE_URL"])
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let bot_file = fs::read_dir(dir.path().join(".config/murk/agent-keys"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with("-bot"))
        .unwrap();
    let bot = read_agent_key(&bot_file);
    assert_eq!(bot.matches("# murk-trusted-signer: ").count(), 2, "{bot}");
    let as_agent = || {
        let mut cmd = murk_bin(dir.path());
        cmd.current_dir(dir.path()).env("MURK_KEY_FILE", &bot_file);
        cmd
    };
    let vault = dir.path().join("test.murk");
    let pre_revoke = fs::read(&vault).unwrap();

    let revoke = murk(&dir, &alice)
        .args(["circle", "revoke", "bob", "--vault", "test.murk"])
        .assert()
        .success();
    let stderr = String::from_utf8(revoke.get_output().stderr.clone()).unwrap();
    assert!(stderr.contains("revoked agent grant bot"), "{stderr}");
    assert!(!stderr.contains("revoked agent grant solo"), "{stderr}");
    assert!(stderr.contains("--renew"), "{stderr}");
    assert!(
        stderr.contains("MURK_TRUSTED_SIGNERS") && stderr.contains(&bob_pk),
        "the external-anchor warning must name bob's entry: {stderr}"
    );
    murk(&dir, &alice)
        .args(["agent", "ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("solo").and(predicate::str::contains("bot").not()));
    // The grant whose anchor never listed bob survives and still reads.
    murk(&dir, &solo)
        .args(["get", "DATABASE_URL", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("real-db-pass"));
    assert!(
        !bot_file.exists(),
        "the revoked grant's key file must be gone"
    );
    as_agent()
        .args(["get", "DATABASE_URL", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout("");

    // Bob forges from his pre-revoke copy, where bot is still live. The old
    // grant key would still accept it; what protects the agent is that its
    // key file (murk's default path) is gone. A copy kept elsewhere is not
    // covered: murk tells the operator to delete it.
    let post_revoke = fs::read(&vault).unwrap();
    fs::write(&vault, &pre_revoke).unwrap();
    as_bob()
        .args(["add", "DATABASE_URL", "--vault", "test.murk"])
        .write_stdin("attacker-controlled-db\n")
        .assert()
        .success();
    let forged = fs::read(&vault).unwrap();
    let agent_refuses = || {
        as_agent()
            .args(["get", "DATABASE_URL", "--vault", "test.murk"])
            .assert()
            .failure()
            .stdout(predicate::str::contains("attacker").not());
        as_agent()
            .args([
                "agent",
                "exec",
                "--only",
                "DATABASE_URL",
                "--vault",
                "test.murk",
            ])
            .args(["--", "sh", "-c", "echo \"app sees $DATABASE_URL\""])
            .assert()
            .failure()
            .stdout(predicate::str::contains("app sees").not());
    };
    agent_refuses();

    // Re-minting (on the real vault) writes a key file that no longer trusts
    // bob, at the path the agent uses; bob's forgery is still refused.
    fs::write(&vault, &post_revoke).unwrap();
    murk(&dir, &alice)
        .args([
            "agent",
            "grant",
            "--name",
            "bot",
            "--only",
            "DATABASE_URL",
            "--renew",
        ])
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let renewed = read_agent_key(&bot_file);
    assert!(!renewed.contains(&bob_pk), "{renewed}");
    as_agent()
        .args(["get", "DATABASE_URL", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("real-db-pass"));
    fs::write(&vault, &forged).unwrap();
    agent_refuses();
}

/// Alice's trusted-signer entry, as `murk trust --print-key` prints it.
fn alice_entry(dir: &TempDir, alice: &str) -> String {
    let out = murk(dir, alice)
        .args(["trust", "--print-key", "--vault", "test.murk"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .trim()
        .to_string()
}

#[test]
fn a_grant_key_without_trusted_signers_is_told_to_re_mint() {
    // A key file from before 0.14 (or with its anchor lines stripped) names no
    // signer, so murk can't check the vault for it: refused, with the fix.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "A", "--vault", "test.murk"])
        .write_stdin("v1\n")
        .assert()
        .success();
    let bot = mint_exec_grant(&dir, &key, "bot", &["A"]);
    let bare: String = bot
        .lines()
        .filter(|l| l.starts_with("AGE-SECRET-KEY-"))
        .collect();
    murk(&dir, &bare)
        .args(["get", "A", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout("")
        .stderr(
            predicate::str::contains("names no trusted signers")
                .and(predicate::str::contains("--renew")),
        );
}

#[test]
fn an_agent_grant_cannot_join_a_group() {
    // A grant reads exactly its --only keys; group membership would widen it.
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "A", "--vault", "test.murk"])
        .write_stdin("v1\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args(["group", "create", "prod", "--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &key)
        .args(["add", "PROD_DB", "--group", "prod", "--vault", "test.murk"])
        .write_stdin("prodvalue\n")
        .assert()
        .success();
    let agent_key = mint_exec_grant(&dir, &key, "bot", &["A"]);
    let before = fs::read(dir.path().join("test.murk")).unwrap();

    murk(&dir, &key)
        .args([
            "group",
            "add",
            "prod",
            "--member",
            "agent:bot",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "agent grant bot can't join a group",
        ));
    assert_eq!(fs::read(dir.path().join("test.murk")).unwrap(), before);
    murk(&dir, &agent_key)
        .args(["get", "PROD_DB", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("prodvalue").not());
}

#[test]
fn agent_grant_fails_closed_after_ttl() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();

    let agent_key_path = dir.path().join("agent.key");
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .args(["--ttl", "3s", "--out"])
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let agent_key = read_agent_key(&agent_key_path);

    std::thread::sleep(std::time::Duration::from_millis(3100));

    // Past the TTL every read with the grant key fails closed, naming the
    // grant and pointing at re-issue. (In-TTL reads are covered by
    // `agent_grant_scopes_access_to_only_keys`.)
    murk(&dir, &agent_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("expired")
                .and(predicate::str::contains("codex"))
                .and(predicate::str::contains("agent revoke")),
        );

    // Someone else's expired grant never affects the operator's own reads.
    murk(&dir, &key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_secret"));

    // The operator can still list and revoke the expired grant.
    murk(&dir, &key)
        .args(["agent", "ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("codex").and(predicate::str::contains("expired")));
}

#[test]
fn agent_grant_renew_replaces_grant_in_one_command() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();

    let old_key_path = dir.path().join("agent-old.key");
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .args(["--out"])
        .arg(&old_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let old_key = read_agent_key(&old_key_path);

    // Re-minting a live name without --renew stays refused, pointing at --renew.
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .args(["--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("grant already exists")
                .and(predicate::str::contains("--renew")),
        );

    // One command renews: revoke the old key, mint a fresh one, same name.
    let new_key_path = dir.path().join("agent-new.key");
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .args(["--renew", "--out"])
        .arg(&new_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("renewing codex"));
    let new_key = read_agent_key(&new_key_path);

    // The new key reads; the old key is fully revoked, not just descoped.
    murk(&dir, &new_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_secret"));
    murk(&dir, &old_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .failure();

    // Exactly one grant named codex remains.
    let out = murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    assert_eq!(
        stdout.matches("\"codex\"").count(),
        1,
        "one grant: {stdout}"
    );

    // --renew on a name that does not exist yet simply creates the grant, so
    // renewal is safe to script unconditionally.
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "fresh", "--only", "STRIPE_KEY"])
        .args(["--renew", "--out", "-"])
        .args(["--vault", "test.murk"])
        .assert()
        .success();
}

/// An explicit `--out` never replaces an existing file (it may be the
/// operator's own key) unless `--force` is passed, and every key file murk
/// writes is owner-only, even where a looser file stood before.
#[cfg(unix)]
#[test]
fn agent_grant_key_files_are_never_clobbered_and_always_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;

    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();

    let out = dir.path().join("operator.key");
    fs::write(&out, "AGE-SECRET-KEY-1OPERATOR\n").unwrap();
    fs::set_permissions(&out, fs::Permissions::from_mode(0o644)).unwrap();
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .arg("--out")
        .arg(&out)
        .args(["--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("already exists").and(predicate::str::contains("--force")),
        );
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        "AGE-SECRET-KEY-1OPERATOR\n"
    );
    // Refused before the vault changed: no grant whose key was never handed off.
    murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("codex").not());

    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .arg("--out")
        .arg(&out)
        .args(["--force", "--vault", "test.murk"])
        .assert()
        .success();
    assert_eq!(mode(&out), 0o600);
    let agent_key = read_agent_key(&out);
    murk(&dir, &agent_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_secret"));

    // murk's own per-grant slot: renewal replaces a loosened file owner-only.
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "bot", "--only", "STRIPE_KEY"])
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let slot = fs::read_dir(dir.path().join(".config/murk/agent-keys"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with("-bot"))
        .expect("default grant key file");
    fs::set_permissions(&slot, fs::Permissions::from_mode(0o644)).unwrap();
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "bot", "--only", "STRIPE_KEY"])
        .args(["--renew", "--vault", "test.murk"])
        .assert()
        .success();
    assert_eq!(mode(&slot), 0o600);
}

/// A key file that cannot be written leaves the vault as it was: no new grant
/// whose key nobody holds, and a `--renew` does not revoke the working key.
#[test]
fn agent_grant_with_unwritable_out_changes_nothing() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();
    let missing = dir.path().join("no-such-dir").join("agent.key");

    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .arg("--out")
        .arg(&missing)
        .args(["--vault", "test.murk"])
        .assert()
        .failure();
    murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("codex").not());

    let live = dir.path().join("live.key");
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .arg("--out")
        .arg(&live)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "codex", "--only", "STRIPE_KEY"])
        .arg("--out")
        .arg(&missing)
        .args(["--renew", "--vault", "test.murk"])
        .assert()
        .failure();
    murk(&dir, &read_agent_key(&live))
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_secret"));
}

/// A `--renew` whose vault save fails leaves the old grant's key file
/// byte-for-byte as it was, and still able to read its scope: the new key is
/// only renamed into place once the vault records it.
#[cfg(unix)]
#[test]
fn agent_grant_renew_with_failed_save_keeps_the_old_key() {
    use std::os::unix::fs::PermissionsExt;
    // Root ignores the read-only directory that makes the save fail.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: running as root");
        return;
    }
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args(["agent", "grant", "--name", "bot", "--only", "STRIPE_KEY"])
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let slots = dir.path().join(".config/murk/agent-keys");
    let slot = fs::read_dir(&slots)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with("-bot"))
        .expect("default grant key file");
    let before = fs::read(&slot).unwrap();

    // The vault's directory refuses the save's temporary file; the key slot
    // (its own directory) stays writable, so the key is staged first.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
    let renew = murk(&dir, &key)
        .args(["agent", "grant", "--name", "bot", "--only", "STRIPE_KEY"])
        .args(["--renew", "--vault", "test.murk"])
        .output()
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!renew.status.success(), "the save was expected to fail");

    assert_eq!(fs::read(&slot).unwrap(), before);
    assert_eq!(
        fs::read_dir(&slots).unwrap().count(),
        1,
        "no staged key left behind"
    );
    let old_key = String::from_utf8(before).unwrap();
    murk(&dir, old_key.trim())
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_secret"));
}

#[test]
fn agent_revoke_removes_grant_and_access() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();

    let agent_key_path = dir.path().join("agent.key");
    murk(&dir, &key)
        .args([
            "agent",
            "grant",
            "--name",
            "codex",
            "--only",
            "STRIPE_KEY",
            "--out",
        ])
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let agent_key = read_agent_key(&agent_key_path);

    // Revoke and rotate to a new value in the same session.
    murk(&dir, &key)
        .args([
            "agent",
            "revoke",
            "codex",
            "--rotate",
            "--vault",
            "test.murk",
        ])
        .write_stdin("sk_live_rotated\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("revoked"));

    // No grants remain.
    murk(&dir, &key)
        .args(["agent", "ls", "--vault", "test.murk"])
        .assert()
        .success()
        .stderr(predicate::str::contains("no active grants"));

    // The revoked agent key can no longer read the secret.
    murk(&dir, &agent_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .failure();

    // The operator reads the rotated value.
    murk(&dir, &key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_rotated"));
}

#[test]
fn agent_grant_tracks_rotation_of_granted_key() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_v1\n")
        .assert()
        .success();

    let agent_key_path = dir.path().join("agent.key");
    murk(&dir, &key)
        .args([
            "agent",
            "grant",
            "--name",
            "codex",
            "--only",
            "STRIPE_KEY",
            "--out",
        ])
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let agent_key = read_agent_key(&agent_key_path);

    // Operator rotates the granted key to a new value while the grant is active.
    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_v2\n")
        .assert()
        .success();

    // The agent sees the new value, not the stale snapshot.
    murk(&dir, &agent_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_v2"));
}

// ── agent access policy ──

// ── agent access policy ──

#[test]
fn policy_restricts_agent_grant_and_exec_to_allowed_tags() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "API_KEY", "--tag", "agents", "--vault", "test.murk"])
        .write_stdin("safe_val\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "add",
            "PROD_DB",
            "--tag",
            "production",
            "--vault",
            "test.murk",
        ])
        .write_stdin("prod_val\n")
        .assert()
        .success();

    // Set the allow-list to agents.
    murk(&dir, &key)
        .args([
            "policy",
            "set",
            "--allow-tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // policy show works without a key (reads the plaintext header).
    murk_bin(dir.path())
        .args(["policy", "show", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("agents"));

    // Granting an agents key is allowed.
    let agent_key_path = dir.path().join("a.key");
    murk(&dir, &key)
        .args([
            "agent", "grant", "--name", "ok", "--only", "API_KEY", "--out",
        ])
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();

    // Granting a production key is refused by policy.
    murk(&dir, &key)
        .args([
            "agent", "grant", "--name", "bad", "--only", "PROD_DB", "--out",
        ])
        .arg(dir.path().join("bad.key"))
        .args(["--vault", "test.murk"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("policy forbids").and(predicate::str::contains("PROD_DB")),
        );

    // agent exec of a production key is refused too, even with the
    // operator's key let through on purpose.
    murk(&dir, &key)
        .args([
            "agent",
            "exec",
            "--allow-operator-key",
            "--only",
            "PROD_DB",
            "--vault",
            "test.murk",
            "--",
            "echo",
            "hi",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("policy forbids"));

    // The operator (human) is unconstrained — get still works.
    murk(&dir, &key)
        .args(["get", "PROD_DB", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("prod_val"));

    // Integrity still verifies under the v8 MAC.
    murk(&dir, &key)
        .args(["verify", "--vault", "test.murk"])
        .assert()
        .success();
}

#[test]
fn policy_clear_restores_unrestricted_agent_mode() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args([
            "add",
            "PROD_DB",
            "--tag",
            "production",
            "--vault",
            "test.murk",
        ])
        .write_stdin("prod_val\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "policy",
            "set",
            "--allow-tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // Blocked under policy.
    murk(&dir, &key)
        .args([
            "agent",
            "exec",
            "--allow-operator-key",
            "--only",
            "PROD_DB",
            "--vault",
            "test.murk",
            "--",
            "echo",
            "hi",
        ])
        .assert()
        .failure();

    // Clear the policy.
    murk(&dir, &key)
        .args(["policy", "clear", "--vault", "test.murk"])
        .assert()
        .success();

    // Now allowed.
    murk(&dir, &key)
        .args([
            "agent",
            "exec",
            "--allow-operator-key",
            "--only",
            "PROD_DB",
            "--vault",
            "test.murk",
            "--",
            "echo",
            "hi",
        ])
        .assert()
        .success();
}

// ── agent init (one-shot onboarding) ──

#[test]
fn agent_init_grants_scoped_access_and_writes_key_file() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args(["add", "DB_URL", "--vault", "test.murk"])
        .write_stdin("pg://prod\n")
        .assert()
        .success();

    let agent_key_path = dir.path().join("a1.key");
    murk(&dir, &key)
        .args([
            "agent",
            "init",
            "--name",
            "a1",
            "--only",
            "STRIPE_KEY",
            "--out",
        ])
        .arg(&agent_key_path)
        .args(["--vault", "test.murk"])
        .assert()
        .success();

    let agent_key = read_agent_key(&agent_key_path);
    assert!(agent_key.lines().any(|l| l.starts_with("AGE-SECRET-KEY-")));
    assert!(agent_key.starts_with("# murk-trusted-signer: "));

    // The grant is recorded.
    murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"a1\""));

    // The written key reads the granted key...
    murk_bin(dir.path())
        .env("MURK_KEY_FILE", agent_key_path.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .current_dir(dir.path())
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("sk_live_secret"));

    // ...but not an out-of-scope key.
    murk_bin(dir.path())
        .env("MURK_KEY_FILE", agent_key_path.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .current_dir(dir.path())
        .args(["get", "DB_URL", "--vault", "test.murk"])
        .assert()
        .failure();
}

#[test]
fn agent_init_sets_policy_and_streams_key_to_stdout() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "API_KEY", "--tag", "agents", "--vault", "test.murk"])
        .write_stdin("safe_val\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "agent",
            "init",
            "--name",
            "a2",
            "--only",
            "API_KEY",
            "--allow-tag",
            "agents",
            "--out",
            "-",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success()
        .stdout(
            predicate::str::starts_with("# murk-trusted-signer: ")
                .and(predicate::str::contains("\nAGE-SECRET-KEY-")),
        )
        .stderr(predicate::str::contains("key streamed to stdout"));

    // The allow-list is now set.
    murk_bin(dir.path())
        .args(["policy", "show", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("agents"));

    // The grant is recorded.
    murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"a2\""));
}

#[test]
fn agent_init_fails_closed_and_grants_nothing_for_forbidden_key() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "API_KEY", "--tag", "agents", "--vault", "test.murk"])
        .write_stdin("safe_val\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args(["add", "PROD_DB", "--vault", "test.murk"])
        .write_stdin("prod_val\n")
        .assert()
        .success();
    murk(&dir, &key)
        .args([
            "policy",
            "set",
            "--allow-tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "agent",
            "init",
            "--name",
            "a3",
            "--only",
            "PROD_DB",
            "--out",
            "-",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(
            predicate::str::contains("policy forbids").and(predicate::str::contains("PROD_DB")),
        );

    // No grant was recorded.
    murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"a3\"").not());
}

#[test]
fn agent_init_policy_set_is_atomic_when_grant_fails() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "UNTAGGED", "--vault", "test.murk"])
        .write_stdin("untagged_val\n")
        .assert()
        .success();

    // No policy exists yet.
    murk_bin(dir.path())
        .args(["policy", "show", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("no agent policy"));

    // Setting the allow-list to `agents` and granting the untagged key in the
    // same transaction must fail closed — the just-set allow-list forbids it.
    murk(&dir, &key)
        .args([
            "agent",
            "init",
            "--name",
            "a4",
            "--only",
            "UNTAGGED",
            "--allow-tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("policy forbids"));

    // Nothing was persisted: no policy, no grant.
    murk_bin(dir.path())
        .args(["policy", "show", "--vault", "test.murk"])
        .current_dir(dir.path())
        .assert()
        .success()
        .stderr(predicate::str::contains("no agent policy"));

    murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"a4\"").not());
}

/// `agent init` has no `--renew`, so the hint after a duplicate name must be a
/// whole `agent grant` command. Running it as printed replaces the grant.
#[test]
fn agent_init_duplicate_name_hint_runs_as_printed() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "STRIPE_KEY", "--vault", "test.murk"])
        .write_stdin("sk_live_secret\n")
        .assert()
        .success();

    let first = dir.path().join("a5-first.key");
    murk(&dir, &key)
        .args(["agent", "init", "--name", "a5", "--only", "STRIPE_KEY"])
        .arg("--out")
        .arg(&first)
        .args(["--vault", "test.murk"])
        .assert()
        .success();
    let first_key = read_agent_key(&first);

    let again = murk(&dir, &key)
        .args(["agent", "init", "--name", "a5", "--only", "STRIPE_KEY"])
        .args(["--out", "-", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("grant already exists: a5"));
    let stderr = String::from_utf8_lossy(&again.get_output().stderr).to_string();
    assert!(!stderr.contains("pass --renew"), "{stderr}");

    // The hint is the one backticked command. Run it exactly as printed; the
    // test vault is not `.murk`, so the vault comes from the environment.
    let hint = stderr
        .split('`')
        .nth(1)
        .unwrap_or_else(|| panic!("no backticked command in: {stderr}"));
    assert_eq!(
        hint, "murk agent grant --name a5 --only STRIPE_KEY --renew",
        "{stderr}"
    );
    let argv: Vec<&str> = hint.split_whitespace().collect();
    assert_eq!(argv[0], "murk");
    murk(&dir, &key)
        .env("MURK_VAULT", "test.murk")
        .args(&argv[1..])
        .assert()
        .success()
        .stderr(predicate::str::contains("renewing a5"));

    // One grant named a5 remains, and the first init's key no longer reads.
    let ls = murk(&dir, &key)
        .args(["agent", "ls", "--json", "--vault", "test.murk"])
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&ls.get_output().stdout).to_string();
    assert_eq!(stdout.matches("\"a5\"").count(), 1, "one grant: {stdout}");
    murk(&dir, &first_key)
        .args(["get", "STRIPE_KEY", "--vault", "test.murk"])
        .assert()
        .failure();
}

// ── operator self-scope ──

/// Set up a vault with an `ALLOWED` secret (tagged `agents`) and a
/// `FORBIDDEN` secret (untagged), then set a policy allowing only the
/// `agents` tag. Returns the operator's `MURK_KEY`.
fn setup_self_scope_vault(dir: &TempDir) -> String {
    let (key, _) = init_vault(dir);

    murk(dir, &key)
        .args(["add", "ALLOWED", "--vault", "test.murk"])
        .write_stdin("allowed_val\n")
        .assert()
        .success();
    murk(dir, &key)
        .args(["add", "FORBIDDEN", "--vault", "test.murk"])
        .write_stdin("forbidden_val\n")
        .assert()
        .success();
    murk(dir, &key)
        .args([
            "describe",
            "ALLOWED",
            "an agent-safe secret",
            "--tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();
    murk(dir, &key)
        .args([
            "policy",
            "set",
            "--allow-tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    key
}

#[test]
fn self_scope_off_operator_reads_forbidden_key() {
    let dir = TempDir::new().unwrap();
    let key = setup_self_scope_vault(&dir);

    // No MURK_SELF_SCOPE: the operator remains unrestricted by the policy.
    murk(&dir, &key)
        .args(["get", "FORBIDDEN", "--vault", "test.murk"])
        .assert()
        .success()
        .stdout(predicate::str::contains("forbidden_val"));
}

#[test]
fn self_scope_get_blocks_forbidden_allows_allowed() {
    let dir = TempDir::new().unwrap();
    let key = setup_self_scope_vault(&dir);

    murk(&dir, &key)
        .args(["get", "FORBIDDEN", "--vault", "test.murk"])
        .env("MURK_SELF_SCOPE", "1")
        .assert()
        .failure()
        .stderr(predicate::str::contains("policy"));

    murk(&dir, &key)
        .args(["get", "ALLOWED", "--vault", "test.murk"])
        .env("MURK_SELF_SCOPE", "1")
        .assert()
        .success()
        .stdout(predicate::str::contains("allowed_val"));
}

#[test]
fn self_scope_export_withholds_forbidden_key() {
    let dir = TempDir::new().unwrap();
    let key = setup_self_scope_vault(&dir);

    murk(&dir, &key)
        .args(["export", "--vault", "test.murk"])
        .env("MURK_SELF_SCOPE", "1")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("export ALLOWED=")
                .and(predicate::str::contains("FORBIDDEN").not()),
        )
        .stderr(predicate::str::contains("withholding"));
}

#[test]
fn self_scope_exec_only_enforces_policy() {
    let dir = TempDir::new().unwrap();
    let key = setup_self_scope_vault(&dir);

    murk(&dir, &key)
        .args([
            "exec",
            "--only",
            "FORBIDDEN",
            "--vault",
            "test.murk",
            "--",
            "true",
        ])
        .env("MURK_SELF_SCOPE", "1")
        .assert()
        .failure()
        .stderr(predicate::str::contains("policy"));

    murk(&dir, &key)
        .args([
            "exec",
            "--only",
            "ALLOWED",
            "--vault",
            "test.murk",
            "--",
            "true",
        ])
        .env("MURK_SELF_SCOPE", "1")
        .assert()
        .success();
}

#[cfg(unix)]
#[test]
fn self_scope_bulk_edit_refused() {
    let dir = TempDir::new().unwrap();
    let key = setup_self_scope_vault(&dir);

    murk(&dir, &key)
        .args(["edit", "--vault", "test.murk"])
        .env("MURK_SELF_SCOPE", "1")
        .env("EDITOR", "true")
        .assert()
        .failure()
        .stderr(predicate::str::contains("bulk edit"));
}

#[cfg(unix)]
#[test]
fn self_scope_single_key_edit_blocks_forbidden_key() {
    let dir = TempDir::new().unwrap();
    let key = setup_self_scope_vault(&dir);

    murk(&dir, &key)
        .args(["edit", "FORBIDDEN", "--vault", "test.murk"])
        .env("MURK_SELF_SCOPE", "1")
        .env("EDITOR", "true")
        .assert()
        .failure()
        .stderr(predicate::str::contains("policy"));
}

// ── mcp ──

#[test]
fn mcp_without_agent_context_is_refused() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["mcp", "--vault", "test.murk"])
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("agent context"));
}

#[test]
fn mcp_with_operator_key_in_agent_context_is_refused() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["mcp", "--vault", "test.murk"])
        .env("MURK_AGENT", "1")
        .assert()
        .failure()
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains("grant"));
}

#[test]
fn mcp_serves_initialize_and_tools_list_over_stdio() {
    let dir = TempDir::new().unwrap();
    let (key, _) = init_vault(&dir);

    murk(&dir, &key)
        .args(["add", "API_KEY", "--vault", "test.murk"])
        .write_stdin("secret-value\n")
        .assert()
        .success();

    let grant = dir.path().join("grant.key");
    murk(&dir, &key)
        .args([
            "agent",
            "grant",
            "--name",
            "probe",
            "--only",
            "API_KEY",
            "--out",
            grant.to_str().unwrap(),
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    let handshake = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
        "\n",
    );

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(handshake)
        .assert()
        .success()
        .stdout(
            predicate::str::contains("murk-mcp")
                .and(predicate::str::contains("\"id\":2"))
                .and(predicate::str::contains("murk_plan"))
                .and(predicate::str::contains("murk_get"))
                .and(predicate::str::contains("murk_exec").not()),
        );
}

/// Set up a vault with `DB_URL`/`CACHE_URL` tagged `agents` plus a distinct
/// second tag each (so the tag filter is still exercisable within the
/// granted set), an `agents`-tagged `SHARED_KEY` that is policy-allowed but
/// NOT granted, and an untagged `SECRET_KEY` that is policy-forbidden. Mints
/// a one-shot grant (`agent init`) scoped to DB_URL + CACHE_URL under an
/// agents-tag policy. Returns the grant key file path.
fn setup_mcp_grant(dir: &TempDir) -> std::path::PathBuf {
    let (key, _) = init_vault(dir);

    murk(dir, &key)
        .args([
            "add",
            "DB_URL",
            "--tag",
            "agents",
            "--tag",
            "db",
            "--vault",
            "test.murk",
        ])
        .write_stdin("db-val\n")
        .assert()
        .success();
    murk(dir, &key)
        .args([
            "add",
            "CACHE_URL",
            "--tag",
            "agents",
            "--tag",
            "cache",
            "--vault",
            "test.murk",
        ])
        .write_stdin("cache-val\n")
        .assert()
        .success();
    murk(dir, &key)
        .args([
            "add",
            "SHARED_KEY",
            "--tag",
            "agents",
            "--vault",
            "test.murk",
        ])
        .write_stdin("shared-val\n")
        .assert()
        .success();
    murk(dir, &key)
        .args(["add", "SECRET_KEY", "--vault", "test.murk"])
        .write_stdin("forbidden-val\n")
        .assert()
        .success();

    let grant = dir.path().join("grant.key");
    murk(dir, &key)
        .args([
            "agent",
            "init",
            "--name",
            "probe",
            "--only",
            "DB_URL",
            "--only",
            "CACHE_URL",
            "--allow-tag",
            "agents",
            "--out",
            grant.to_str().unwrap(),
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    grant
}

/// Build the MCP handshake preamble followed by a single `tools/call`
/// request for `tool` with a raw JSON `arguments` object, newline-terminated.
/// `write_stdin` closes stdin after this, so the server answers and shuts
/// down cleanly (exit 0) without hanging.
fn mcp_handshake_and_call(tool: &str, arguments: &str) -> String {
    const HANDSHAKE: &str = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n",
    );
    format!(
        "{HANDSHAKE}{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"{tool}\",\"arguments\":{arguments}}}}}\n"
    )
}

#[test]
fn mcp_plan_returns_value_free_schema() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(mcp_handshake_and_call("murk_plan", "{}"))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("DB_URL")
                .and(predicate::str::contains("CACHE_URL"))
                .and(predicate::str::contains("SHARED_KEY").not())
                .and(predicate::str::contains("SECRET_KEY").not())
                .and(predicate::str::contains("db-val").not())
                .and(predicate::str::contains("cache-val").not())
                .and(predicate::str::contains("shared-val").not())
                .and(predicate::str::contains("forbidden-val").not()),
        );
}

#[test]
fn mcp_get_returns_in_scope_value() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(mcp_handshake_and_call("murk_get", r#"{"key":"DB_URL"}"#))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("db-val").and(predicate::str::contains("\"isError\":false")),
        );
}

#[test]
fn mcp_get_out_of_scope_key_fails_closed() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(mcp_handshake_and_call(
            "murk_get",
            r#"{"key":"SHARED_KEY"}"#,
        ))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("\"isError\":true")
                .and(predicate::str::contains("shared-val").not()),
        );
}

#[test]
fn mcp_get_policy_forbidden_key_fails_closed() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(mcp_handshake_and_call(
            "murk_get",
            r#"{"key":"SECRET_KEY"}"#,
        ))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("\"isError\":true")
                .and(predicate::str::contains("policy forbids"))
                .and(predicate::str::contains("forbidden-val").not()),
        );
}

#[test]
fn mcp_plan_tag_filter_narrows_within_scope() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(mcp_handshake_and_call("murk_plan", r#"{"tags":["db"]}"#))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("DB_URL").and(predicate::str::contains("CACHE_URL").not()),
        );
}

#[test]
fn mcp_unknown_tool_is_rejected() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(mcp_handshake_and_call("bogus", "{}"))
        .assert()
        .success()
        .stdout(predicate::str::contains("tool not found"));
}

#[test]
fn mcp_get_missing_key_arg_is_rejected() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(mcp_handshake_and_call("murk_get", "{}"))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("\"isError\":true")
                .and(predicate::str::contains("missing field"))
                .and(predicate::str::contains("db-val").not())
                .and(predicate::str::contains("cache-val").not())
                .and(predicate::str::contains("shared-val").not())
                .and(predicate::str::contains("forbidden-val").not()),
        );
}

#[test]
fn mcp_exec_rejected_without_allow_exec() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk"])
        .write_stdin(mcp_handshake_and_call(
            "murk_exec",
            r#"{"only":["DB_URL"],"command":["echo","x"]}"#,
        ))
        .assert()
        .success()
        .stdout(predicate::str::contains("tool not found"));
}

#[test]
fn mcp_exec_out_of_scope_fails_closed() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk", "--allow-exec"])
        .write_stdin(mcp_handshake_and_call(
            "murk_exec",
            r#"{"only":["SHARED_KEY"],"command":["echo","x"]}"#,
        ))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("\"isError\":true")
                .and(predicate::str::contains("outside this grant's scope"))
                .and(predicate::str::contains("shared-val").not()),
        );
}

#[test]
fn mcp_exec_runs_command_with_injected_secret() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    // The child proves it received the value without printing it: the output
    // that comes back is masked (see `mcp_exec_masks_injected_values`).
    #[cfg(unix)]
    let exec_args = r#"{"only":["DB_URL"],"command":["sh","-c","test \"$DB_URL\" = db-val && echo injected-ok"]}"#;
    #[cfg(windows)]
    let exec_args =
        r#"{"only":["DB_URL"],"command":["cmd","/C","if %DB_URL%==db-val echo injected-ok"]}"#;

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk", "--allow-exec"])
        .write_stdin(mcp_handshake_and_call("murk_exec", exec_args))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("injected-ok")
                .and(predicate::str::contains("\"isError\":false")),
        );
}

/// An env-style dump of the injected values comes back masked on both streams:
/// a value repeated back to back, a value at the very end of stdout with no
/// newline, and the same value again at the very start of stderr.
#[cfg(unix)]
#[test]
fn mcp_exec_masks_injected_values() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    let script = r#"echo \"DB_URL=$DB_URL\"; echo \"CACHE_URL=$CACHE_URL$CACHE_URL\"; printf %s \"$DB_URL\"; printf '%s\\n' \"$CACHE_URL\" >&2"#;
    let exec_args =
        format!(r#"{{"only":["DB_URL","CACHE_URL"],"command":["sh","-c","{script}"]}}"#);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk", "--allow-exec"])
        .write_stdin(mcp_handshake_and_call("murk_exec", &exec_args))
        .assert()
        .success()
        // The payload is JSON text inside a JSON-RPC string, so a newline in the
        // child's output arrives as `\\n` and a quote as `\"`.
        .stdout(
            predicate::str::contains(r"DB_URL=***DB_URL***\\n")
                .and(predicate::str::contains(
                    r"CACHE_URL=***CACHE_URL******CACHE_URL***\\n***DB_URL***",
                ))
                .and(predicate::str::contains(
                    r#"\"stderr\": \"***CACHE_URL***\\n"#,
                ))
                .and(predicate::str::contains("db-val").not())
                .and(predicate::str::contains("cache-val").not()),
        );
}

#[cfg(unix)]
#[test]
fn mcp_exec_output_is_capped() {
    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);

    murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk", "--allow-exec"])
        .write_stdin(mcp_handshake_and_call(
            "murk_exec",
            r#"{"only":["DB_URL"],"command":["sh","-c","yes"]}"#,
        ))
        .assert()
        .success()
        .stdout(
            predicate::str::contains("\"isError\":true")
                .and(predicate::str::contains(r#"\"truncated\": true"#)),
        );
}

/// A value cut in half by the 1 MiB output cap must not leak its first half:
/// the stream is padded so `cache-val` starts 5 bytes before the cap, which
/// leaves `cache` as the last bytes read.
#[cfg(unix)]
#[test]
fn mcp_exec_value_straddling_the_output_cap_leaks_no_prefix() {
    const OUTPUT_CAP: usize = 1 << 20; // src/mcp.rs
    let pad = OUTPUT_CAP - 5;

    let dir = TempDir::new().unwrap();
    let grant = setup_mcp_grant(&dir);
    let script = format!(r#"head -c {pad} /dev/zero | tr '\\0' x; printf %s \"$CACHE_URL\"; yes"#);
    let exec_args = format!(r#"{{"only":["CACHE_URL"],"command":["sh","-c","{script}"]}}"#);

    let out = murk_bin(dir.path())
        .current_dir(dir.path())
        .env("MURK_KEY_FILE", grant.to_str().unwrap())
        .env("MURK_AGENT", "1")
        .args(["mcp", "--vault", "test.murk", "--allow-exec"])
        .write_stdin(mcp_handshake_and_call("murk_exec", &exec_args))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let response: serde_json::Value = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|v| v["id"] == 2)
        .expect("tools/call response");
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    let payload: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["truncated"], true);
    let stdout = payload["stdout"].as_str().unwrap();
    // Exactly the padding survives: the cut-off `cache` is dropped, not passed
    // through and not masked into a placeholder that would hint at it.
    assert_eq!(stdout.len(), pad, "stdout must end where the padding ends");
    assert!(stdout.bytes().all(|b| b == b'x'), "only padding may remain");
}

// ── agent connect / disconnect (MCP editor wiring) ──

#[test]
fn agent_connect_and_disconnect_wire_mcp_config() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);

    // A secret to scope the grant to.
    murk(&dir, &key)
        .args(["add", "API_KEY", "--vault", "test.murk"])
        .write_stdin("sk-secret\n")
        .assert()
        .success();

    // connect cursor: mints a scoped grant and writes .cursor/mcp.json.
    murk(&dir, &key)
        .args([
            "agent",
            "connect",
            "cursor",
            "--only",
            "API_KEY",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    let cfg = dir.path().join(".cursor/mcp.json");
    let body = fs::read_to_string(&cfg).unwrap();
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["mcpServers"]["murk"]["command"], "murk");
    assert_eq!(v["mcpServers"]["murk"]["args"][0], "mcp");
    assert_eq!(v["mcpServers"]["murk"]["env"]["MURK_AGENT"], "1");
    assert!(
        v["mcpServers"]["murk"]["env"]["MURK_KEY_FILE"].is_string(),
        "config must reference a key-file path"
    );
    // The config must carry only a path, never inline key material.
    assert!(
        !body.contains("AGE-SECRET-KEY"),
        "config must never contain key material"
    );

    // disconnect removes murk's entry, leaving the container in place.
    murk(&dir, &key)
        .args(["agent", "disconnect", "cursor", "--vault", "test.murk"])
        .assert()
        .success();
    let after: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
    assert!(
        after["mcpServers"]["murk"].is_null(),
        "disconnect must remove the murk entry"
    );
}

#[test]
fn agent_connect_and_disconnect_unknown_editor_is_usage_error() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "API_KEY", "--vault", "test.murk"])
        .write_stdin("v\n")
        .assert()
        .success();

    murk(&dir, &key)
        .args([
            "agent",
            "connect",
            "notepad",
            "--only",
            "API_KEY",
            "--vault",
            "test.murk",
        ])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown editor 'notepad'"));
    murk(&dir, &key)
        .args(["agent", "disconnect", "notepad", "--vault", "test.murk"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("unknown editor 'notepad'"));
}

#[test]
fn agent_connect_rejects_scope_mismatch_on_reuse() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);
    for k in ["API_KEY", "DB_URL"] {
        murk(&dir, &key)
            .args(["add", k, "--vault", "test.murk"])
            .write_stdin("v\n")
            .assert()
            .success();
    }

    // First connect mints grant "mcp" scoped to API_KEY.
    murk(&dir, &key)
        .args([
            "agent",
            "connect",
            "cursor",
            "--only",
            "API_KEY",
            "--vault",
            "test.murk",
        ])
        .assert()
        .success();

    // A second connect asking for a different scope must fail closed rather than
    // silently hand an editor a grant wider or narrower than requested.
    murk(&dir, &key)
        .args([
            "agent",
            "connect",
            "vscode",
            "--only",
            "DB_URL",
            "--vault",
            "test.murk",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn agent_connect_covers_every_adapter() {
    let dir = TempDir::new().unwrap();
    let (key, _pubkey) = init_vault(&dir);
    murk(&dir, &key)
        .args(["add", "API_KEY", "--vault", "test.murk"])
        .write_stdin("sk-secret\n")
        .assert()
        .success();

    // Every supported adapter, its project-local config path, end-to-end.
    let cases = [
        ("claude", ".mcp.json"),
        ("cursor", ".cursor/mcp.json"),
        ("vscode", ".vscode/mcp.json"),
        ("zed", ".zed/settings.json"),
        ("gemini", ".gemini/settings.json"),
        ("omp", ".omp/mcp.json"),
        ("codex", ".codex/config.toml"),
    ];
    for (id, rel) in cases {
        murk(&dir, &key)
            .args([
                "agent",
                "connect",
                id,
                "--only",
                "API_KEY",
                "--vault",
                "test.murk",
            ])
            .assert()
            .success();

        let cfg = dir.path().join(rel);
        let body =
            fs::read_to_string(&cfg).unwrap_or_else(|_| panic!("{id}: no config written at {rel}"));
        assert!(body.contains("MURK_AGENT"), "{id}: missing murk entry");
        assert!(body.contains("MURK_KEY_FILE"), "{id}: missing key-file ref");
        assert!(
            !body.contains("AGE-SECRET-KEY"),
            "{id}: config leaked key material"
        );

        murk(&dir, &key)
            .args(["agent", "disconnect", id, "--vault", "test.murk"])
            .assert()
            .success();
        let after = fs::read_to_string(&cfg).unwrap();
        assert!(
            !after.contains("MURK_KEY_FILE"),
            "{id}: disconnect left murk entry behind"
        );
    }
}

// ── invariant rows ──

/// R-L-verify: `murk verify` prints a `lineage` line that tells a revision
/// descending from the one this machine accepted on the branch, one that does
/// not (a genuine fork of an older revision, above the accepted generation),
/// and a branch with no reference apart. The descendant also prints the value
/// to copy into `MURK_EXPECTED_VAULT`, `<id>:<generation>:<fp>`.
#[test]
fn row_r_l_verify() {
    common::rows::check("R-L-verify", |p| {
        let dir = TempDir::new().unwrap();
        let repo = real_path(dir.path());
        let git = |args: &[&str]| {
            let out = common::machines::git_in(&repo, &repo, None)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "start"]);
        let (key, _) = init_vault(&repo);
        let add = |at: &std::path::Path, name: &str| {
            murk(at, &key)
                .args(["add", name, "--vault", "test.murk"])
                .write_stdin(format!("v-{name}\n"))
                .assert()
                .success();
        };
        add(&repo, "TOKEN"); // generation 2
        let fork_base = fs::read(repo.join("test.murk")).unwrap();
        add(&repo, "MAIN"); // generation 3: the revision this machine accepted on main
        git(&["add", "test.murk"]);
        git(&["commit", "-q", "-m", "vault"]);
        let accepted = fs::read(repo.join("test.murk")).unwrap();

        // A genuine fork of generation 2 with two saves of its own: signed by
        // the same key, above the accepted generation, not a descendant.
        let other = TempDir::new().unwrap();
        fs::write(other.path().join("test.murk"), &fork_base).unwrap();
        murk(other.path(), &key)
            .args(["trust", "--yes", "--vault", "test.murk"])
            .assert()
            .success();
        add(other.path(), "FORK_ONE");
        add(other.path(), "FORK_TWO");
        let stale_fork = fs::read(other.path().join("test.murk")).unwrap();

        let main: serde_json::Value = serde_json::from_slice(&accepted).unwrap();
        let fork: serde_json::Value = serde_json::from_slice(&stale_fork).unwrap();
        let format = main["version"].as_str().unwrap().to_string();
        p.require(
            main.get("prev").is_some(),
            format!(
                "this build writes format {format} vaults with no prev, not the lineage format, so verify has no lineage to report"
            ),
        )?;
        p.require(
            fork["vault_id"] == main["vault_id"]
                && fork["sig"]["signer"] == main["sig"]["signer"]
                && fork["generation"].as_u64() > main["generation"].as_u64(),
            "the stale fork is the same vault, signed by the same key, above the accepted generation",
        )?;

        // `murk verify` exits non-zero on any finding (an unsigned commit, say),
        // so the rows read what it prints, not how it exits.
        let verify = || {
            let out = murk(&repo, &key)
                .args(["verify", "--vault", "test.murk"])
                .output()
                .unwrap();
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        };
        let lineage = |text: &str| -> Vec<String> {
            text.lines()
                .filter(|l| l.to_lowercase().contains("lineage"))
                .map(|l| l.trim().to_string())
                .collect()
        };
        let descendant = verify();
        p.require(
            descendant.contains("signed by trusted signer"),
            format!("verify accepts the revision this machine saved: {descendant}"),
        )?;

        // The decisive runs: a branch this machine never accepted a vault on,
        // then the fork over the accepted branch.
        git(&["checkout", "-q", "-b", "feature"]);
        let new_branch = verify();
        git(&["checkout", "-q", "main"]);
        fs::write(repo.join("test.murk"), &stale_fork).unwrap();
        let forked = verify();
        fs::write(repo.join("test.murk"), &accepted).unwrap();
        p.reached();

        let (descends, forks, fresh) =
            (lineage(&descendant), lineage(&forked), lineage(&new_branch));
        p.target(
            !descends.is_empty(),
            "verify prints a lineage line for a descendant",
        );
        p.target(
            !forks.is_empty(),
            "verify prints a lineage line for a non-descendant",
        );
        p.target(
            !fresh.is_empty(),
            "verify prints a lineage line for a branch with no reference",
        );
        p.target(
            descends != forks && descends != fresh && forks != fresh,
            "the three lineage lines differ",
        );
        let typed: murk_cli::types::Vault = serde_json::from_slice(&accepted).unwrap();
        let value = format!(
            "{}:{}:{}",
            typed.vault_id,
            typed.generation,
            murk_cli::trust::vault_fingerprint(&typed)
        );
        p.target(
            descendant.contains(&value),
            format!("the descendant also prints {value}"),
        );
        p.target(
            descends.join("\n").contains("descends from"),
            "the descendant's line says it descends from the accepted revision",
        );
        p.target(
            !forks.is_empty() && !forks.join("\n").contains("descends from"),
            "the non-descendant's line does not say it descends",
        );
        p.target(
            fresh.join("\n").contains("no lineage reference"),
            "the new branch's line says there is no lineage reference",
        );
        p.note(format!("descendant: {descends:?}"));
        p.note(format!("non-descendant: {forks:?}"));
        p.note(format!("new branch: {fresh:?}"));
        Ok(())
    });
}

/// A key variable that is set but is not valid text still names a key: the
/// process can repair the value and use it. `murk agent check` does not take
/// it for unset, and a command refuses it instead of using the other
/// variable or reporting no key. No part of the value is printed.
#[cfg(unix)]
#[test]
fn a_key_variable_that_is_not_valid_text_is_never_taken_for_unset() {
    use std::os::unix::ffi::OsStrExt;
    let dir = agent_exec_vault();
    let grant = dir.path().join("exec.key");
    let sandbox = TempDir::new().unwrap();
    let operator = fs::read_to_string(stored_key_file(&dir)).unwrap();
    let mut bytes = operator.trim().as_bytes().to_vec();
    bytes.push(0xff);
    let bad = std::ffi::OsStr::from_bytes(&bytes);
    for (name, other) in [
        ("MURK_KEY", Some(("MURK_KEY_FILE", grant.as_os_str()))),
        ("MURK_KEY_FILE", None),
    ] {
        let run = |home: &std::path::Path, args: &[&str]| {
            let mut cmd = murk_bin(home);
            cmd.current_dir(dir.path())
                .args(args)
                .args(["--vault", "test.murk"])
                .env(name, bad);
            if let Some((k, v)) = other {
                cmd.env(k, v);
            }
            cmd.output().unwrap()
        };
        let said = format!("{name} is set but is not valid text");
        let check = run(sandbox.path(), &["agent", "check"]);
        let check_out = String::from_utf8_lossy(&check.stdout);
        assert!(
            !check.status.success(),
            "{name}: agent check passed\n{check_out}"
        );
        assert!(check_out.contains(&said), "{name}: {check_out}");
        let get = run(dir.path(), &["get", "DB_URL"]);
        let get_err = String::from_utf8_lossy(&get.stderr);
        assert!(!get.status.success(), "{name}: get read the vault");
        assert!(get.stdout.is_empty(), "{name}: get printed a value");
        assert!(get_err.contains(&said), "{name}: {get_err}");
        for out in [&check.stdout, &check.stderr, &get.stdout, &get.stderr] {
            let text = String::from_utf8_lossy(out);
            assert!(
                !text.contains("AGE-SECRET-KEY") && !text.contains('\u{fffd}'),
                "{name}: printed the value\n{text}"
            );
        }
    }
}

/// `murk agent check` never blocks on the key file: a FIFO that
/// MURK_KEY_FILE names outside the key store, with no writer, is not a
/// readable key file. The check fails at once instead of waiting.
#[cfg(unix)]
#[test]
fn agent_check_never_waits_on_a_fifo_key_file() {
    let dir = agent_exec_vault();
    let sandbox = TempDir::new().unwrap();
    let fifo = sandbox.path().join("key.fifo");
    let made = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success(), "mkfifo");
    let out = murk_bin(sandbox.path())
        .current_dir(dir.path())
        .args(["agent", "check", "--vault", "test.murk"])
        .env("MURK_KEY_FILE", &fifo)
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success(), "{stdout}");
    assert!(stdout.contains("not a regular file"), "{stdout}");
    assert!(
        stdout.contains("murk could not confirm that the configured key is a grant"),
        "{stdout}"
    );
}
