// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Post-quantum exposure in `murk verify` and `doctor`: read from the stanza
//! tags of the ciphertexts the vault stores, shown as information that never
//! changes an exit code. `info` and `circle` stay quiet about it.

use std::fs;
use std::io::Write;
use std::path::Path;

use assert_fs::TempDir;
use base64::Engine;

mod common;
use common::{init_vault, murk, murk_bin};

const VAULT: &str = "test.murk";
const DOCS_URL: &str = "https://murk.interrupted.sh/concepts/post-quantum/";
const SSH_ED25519_PK: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN";

/// A vault with a shared value, a private value, an ssh-ed25519 recipient and
/// an agent grant. Returns the owner's key.
fn exposed_vault(dir: &Path) -> String {
    let (key, _) = init_vault(dir);
    murk(dir, &key)
        .args(["circle", "authorize", SSH_ED25519_PK, "--name", "bob"])
        .args(["--vault", VAULT])
        .assert()
        .success();
    for (name, group) in [("SHARED", None), ("MINE", Some("me"))] {
        let mut cmd = murk(dir, &key);
        cmd.args(["add", name, "--vault", VAULT]);
        if let Some(group) = group {
            cmd.args(["--group", group]);
        }
        cmd.write_stdin("v\n").assert().success();
    }
    murk(dir, &key)
        .args(["agent", "grant", "--name", "ci", "--only", "SHARED"])
        .args(["--out", dir.join("agent.key").to_str().unwrap()])
        .args(["--vault", VAULT])
        .assert()
        .success();
    key
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

/// Lines of `text` that mention post-quantum.
fn pq_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|l| l.contains("post-quantum"))
        .collect()
}

#[test]
fn verify_reports_exposure_per_path_and_still_passes() {
    let dir = TempDir::new().unwrap();
    let key = exposed_vault(dir.path());

    let out = murk(&dir, &key)
        .args(["verify", "--vault", VAULT])
        .output()
        .unwrap();
    let err = stderr(&out);
    assert!(out.status.success(), "{err}");
    assert_eq!(
        pq_lines(&err),
        vec![
            "note post-quantum  everyone: not post-quantum (X25519, ssh-ed25519)",
            "note post-quantum  private values: 1 of 1 not post-quantum (X25519)",
            "note post-quantum  agent grants: 1 of 1 not post-quantum (X25519)",
            &format!("      {DOCS_URL}"),
        ],
        "{err}"
    );
    assert!(err.contains("no safety issues found"), "{err}");
}

#[test]
fn verify_signature_only_leaves_exposure_to_the_full_check() {
    let dir = TempDir::new().unwrap();
    let key = exposed_vault(dir.path());
    let signer = murk(&dir, &key)
        .args(["trust", "--print-key", "--vault", VAULT])
        .output()
        .unwrap();
    let signer = stdout(&signer).trim().to_string();

    let home = TempDir::new().unwrap();
    let out = murk_bin(home.path())
        .current_dir(dir.path())
        .env("MURK_TRUSTED_SIGNERS", &signer)
        .args(["verify", "--signature-only", "--vault", VAULT])
        .output()
        .unwrap();
    let err = stderr(&out);
    assert!(out.status.success(), "{err}");
    assert!(pq_lines(&err).is_empty(), "{err}");
}

#[test]
fn doctor_prints_one_note_and_keeps_its_exit_code() {
    let dir = TempDir::new().unwrap();
    let key = exposed_vault(dir.path());

    let out = murk(&dir, &key)
        .args(["doctor", "--vault", VAULT])
        .output()
        .unwrap();
    let err = stderr(&out);
    assert!(out.status.success(), "{err}");
    assert_eq!(
        pq_lines(&err),
        vec![format!(
            "note post-quantum  this vault uses X25519 and SSH keys, which are not post-quantum. See {DOCS_URL}"
        )],
        "{err}"
    );
}

#[test]
fn info_and_circle_say_nothing_about_post_quantum() {
    let dir = TempDir::new().unwrap();
    let key = exposed_vault(dir.path());

    // With a key, and without one (circle then prints bare pubkeys).
    let keyless = TempDir::new().unwrap();
    for (command, shows) in [("info", "SHARED"), ("circle", "ssh-ed25519")] {
        for out in [
            murk(&dir, &key)
                .args([command, "--vault", VAULT])
                .output()
                .unwrap(),
            murk_bin(keyless.path())
                .current_dir(dir.path())
                .args([command, "--vault", VAULT])
                .output()
                .unwrap(),
        ] {
            let all = format!("{}{}", stdout(&out), stderr(&out));
            assert!(out.status.success(), "{command}: {all}");
            assert!(
                all.contains(shows) || all.contains("bob"),
                "{command}: {all}"
            );
            assert!(pq_lines(&all).is_empty(), "{command}: {all}");
        }
    }
}

/// Every stored ciphertext swapped for one encrypted to an age post-quantum
/// key: the recipient list still holds X25519 and SSH keys, but the stored
/// stanzas decide, so `doctor` (which reads headers without a key) says
/// nothing. `verify` cannot run on this vault: it decrypts the meta, which no
/// recipient's key opens any more.
#[test]
fn exposure_comes_from_the_stored_stanzas_not_the_recipient_list() {
    let dir = TempDir::new().unwrap();
    exposed_vault(dir.path());

    let pq = age::pq::Identity::generate().to_public();
    let encrypt = || {
        let enc = age::Encryptor::with_recipients(std::iter::once(&pq as _)).unwrap();
        let mut file = Vec::new();
        let mut w = enc.wrap_output(&mut file).unwrap();
        w.write_all(b"v").unwrap();
        w.finish().unwrap();
        base64::engine::general_purpose::STANDARD.encode(file)
    };
    let path = dir.path().join(VAULT);
    let mut vault: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    vault["meta"] = encrypt().into();
    for blob in vault["agents"].as_object_mut().unwrap().values_mut() {
        *blob = encrypt().into();
    }
    for entry in vault["secrets"].as_object_mut().unwrap().values_mut() {
        if entry["shared"].as_str().is_some_and(|s| !s.is_empty()) {
            entry["shared"] = encrypt().into();
        }
        if let Some(scoped) = entry.get_mut("scoped").and_then(|s| s.as_object_mut()) {
            for value in scoped.values_mut() {
                *value = encrypt().into();
            }
        }
    }
    fs::write(&path, serde_json::to_string_pretty(&vault).unwrap()).unwrap();

    let keyless = TempDir::new().unwrap();
    let doctor = |dir: &Path| {
        let out = murk_bin(keyless.path())
            .current_dir(dir)
            .args(["doctor", "--vault", VAULT])
            .output()
            .unwrap();
        stderr(&out)
    };
    let err = doctor(dir.path());
    // doctor read this vault: it warns that the header is unverified.
    assert!(err.contains("unverified"), "{err}");
    assert!(pq_lines(&err).is_empty(), "{err}");

    // The same keyless doctor on an unswapped vault prints the note.
    let plain = TempDir::new().unwrap();
    exposed_vault(plain.path());
    let err = doctor(plain.path());
    assert_eq!(pq_lines(&err).len(), 1, "{err}");
}

/// A ciphertext header with 50,000 distinct stanza tags, stored as bob's
/// private copy of a value and resealed with the owner's key so `verify`
/// accepts the vault. The note lines stay short: unknown tags are counted,
/// not listed.
#[test]
fn many_distinct_tags_print_short_lines() {
    let dir = TempDir::new().unwrap();
    let key = exposed_vault(dir.path());

    let mut header = b"age-encryption.org/v1\n".to_vec();
    for i in 0..50_000 {
        writeln!(header, "-> t{i}\n").unwrap();
    }
    header.extend_from_slice(b"--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\npayload");
    let crafted = base64::engine::general_purpose::STANDARD.encode(header);

    let path = dir.path().join(VAULT);
    let mut vault: murk_cli::types::Vault =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    vault
        .secrets
        .get_mut("SHARED")
        .unwrap()
        .private
        .insert(SSH_ED25519_PK.into(), crafted);
    // A new save number, so this machine's trust pin takes it as the next save.
    vault.generation += 1;
    let id = murk_cli::crypto::parse_identity(&key).unwrap();
    common::forgery::reseal(&mut vault, &id);
    fs::write(&path, serde_json::to_string_pretty(&vault).unwrap()).unwrap();

    let verify = murk(&dir, &key)
        .args(["verify", "--vault", VAULT])
        .output()
        .unwrap();
    let keyless = TempDir::new().unwrap();
    let doctor = murk_bin(keyless.path())
        .current_dir(dir.path())
        .args(["doctor", "--vault", VAULT])
        .output()
        .unwrap();
    let verify_err = stderr(&verify);
    assert!(verify.status.success(), "{verify_err}");
    assert!(
        verify_err.contains("private values: 2 of 2 not post-quantum (X25519, 50000 unknown tags)"),
        "{verify_err}"
    );
    for err in [verify_err, stderr(&doctor)] {
        let lines = pq_lines(&err);
        assert!(!lines.is_empty(), "{err}");
        for line in lines {
            assert!(
                line.len() < 200,
                "{} characters: {}",
                line.len(),
                &line[..200]
            );
        }
    }
}
