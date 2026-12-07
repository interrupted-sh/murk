// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A post-quantum (format 4.0) vault through the command line: `murk init
//! --pq`, a keyed reopen (load and save) with one member, the strict reader
//! on a load, and the recovery phrase of a post-quantum key.

use std::fs;
use std::path::Path;

use assert_fs::TempDir;
use murk_cli::pq::MemberSeed;
use murk_cli::vault4::format;

mod common;
use common::{murk, murk_bin};

const VAULT: &str = "pq.murk";

fn pq_key(byte: u8) -> String {
    MemberSeed::from_bytes([byte; 32])
        .identity_string()
        .to_string()
}

fn out(o: &std::process::Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// `murk init --pq` as `key` in `dir`, named alice.
fn init(dir: &Path, key: &str) -> std::process::Output {
    murk(dir, key)
        .args(["init", "--pq", "--vault", VAULT])
        .write_stdin("alice\n")
        .output()
        .unwrap()
}

fn add(dir: &Path, key: &str, name: &str, value: &str, group: Option<&str>) {
    let mut cmd = murk(dir, key);
    cmd.args(["add", name, "--vault", VAULT]);
    if let Some(g) = group {
        cmd.args(["--group", g]);
    }
    let o = cmd.write_stdin(format!("{value}\n")).output().unwrap();
    assert!(o.status.success(), "add {name}: {}", out(&o).1);
}

fn export(dir: &Path, key: &str) -> std::process::Output {
    murk(dir, key)
        .args(["export", "--json", "--vault", VAULT])
        .output()
        .unwrap()
}

fn values(o: &std::process::Output) -> serde_json::Value {
    assert!(o.status.success(), "export: {}", out(o).1);
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn init_pq_makes_a_signed_vault_that_reopens_and_saves() {
    let dir = TempDir::new().unwrap();
    let key = pq_key(1);
    let o = init(dir.path(), &key);
    let (stdout, stderr) = out(&o);
    assert!(o.status.success(), "{stderr}");
    assert!(stdout.starts_with("murk-bundle-pq1 "), "{stdout}");
    assert!(stderr.contains("recipient SHA256:") && stderr.contains("signer    SHA256:"));

    let bytes = fs::read(dir.path().join(VAULT)).unwrap();
    let v = format::parse(&bytes).expect("the strict reader reads what murk wrote");
    assert_eq!(v.body.version, "4.0");
    assert_eq!(v.body.generation, 1);
    assert_eq!(v.to_bytes(), bytes, "murk writes the canonical file");

    add(dir.path(), &key, "DB", "db-1", None);
    add(dir.path(), &key, "MINE", "mine-1", Some("me"));
    let got = values(&export(dir.path(), &key));
    assert_eq!(got["DB"], "db-1");
    assert_eq!(got["MINE"], "mine-1");

    // A save keeps the bytes of every value it did not change.
    let before = format::parse(&fs::read(dir.path().join(VAULT)).unwrap()).unwrap();
    let o = murk(dir.path(), &key)
        .args(["describe", "DB", "the database", "--vault", VAULT])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", out(&o).1);
    let after = format::parse(&fs::read(dir.path().join(VAULT)).unwrap()).unwrap();
    assert_eq!(after.body.secrets, before.body.secrets);
    assert_eq!(after.body.meta, before.body.meta);
    assert_eq!(after.body.envelopes, before.body.envelopes);
    assert_eq!(after.body.generation, before.body.generation + 1);
    assert_eq!(after.body.schema["DB"].description, "the database");

    let o = murk(dir.path(), &key)
        .args(["rm", "DB", "--vault", VAULT])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", out(&o).1);
    let got = values(&export(dir.path(), &key));
    assert!(got.get("DB").is_none());
    assert_eq!(got["MINE"], "mine-1");
    let o = murk(dir.path(), &key)
        .args(["get", "MINE", "--vault", VAULT])
        .output()
        .unwrap();
    assert_eq!(out(&o).0.trim(), "mine-1");
}

#[test]
fn init_pq_refuses_a_legacy_key_and_names_its_source() {
    let dir = TempDir::new().unwrap();
    let legacy = "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX";
    let o = init(dir.path(), legacy);
    assert!(!o.status.success());
    assert!(out(&o).1.contains("MURK_KEY"), "{}", out(&o).1);
    assert!(out(&o).1.contains("not post-quantum"), "{}", out(&o).1);
    assert!(!dir.path().join(VAULT).exists());
}

/// A key that is not a member gets the bundle from `murk init --pq` in a
/// directory that already has the vault.
#[test]
fn init_pq_prints_a_newcomer_s_bundle() {
    let dir = TempDir::new().unwrap();
    assert!(init(dir.path(), &pq_key(1)).status.success());
    let before = fs::read(dir.path().join(VAULT)).unwrap();
    let o = init(dir.path(), &pq_key(2));
    let (stdout, stderr) = out(&o);
    assert!(o.status.success(), "{stderr}");
    assert!(stdout.starts_with("murk-bundle-pq1 "));
    assert!(stderr.contains("not a member yet"), "{stderr}");
    assert_eq!(fs::read(dir.path().join(VAULT)).unwrap(), before);
}

/// Edits of the file, each refused by a load with the field or the rule
/// named, and the vault left as it was.
#[test]
fn a_load_reads_the_file_strictly() {
    let dir = TempDir::new().unwrap();
    let key = pq_key(1);
    assert!(init(dir.path(), &key).status.success());
    add(dir.path(), &key, "DB", "db-1", None);
    let good = fs::read_to_string(dir.path().join(VAULT)).unwrap();
    let gen_line = good
        .lines()
        .find(|l| l.contains("\"generation\""))
        .unwrap()
        .trim()
        .trim_end_matches(',')
        .to_string();
    let cases: Vec<(String, &str)> = vec![
        (
            good.replacen(
                "\"version\": \"4.0\"",
                "\"version\": \"4.0\", \"version\": \"4.0\"",
                1,
            ),
            "version",
        ),
        (
            good.replacen(&gen_line, "\"generation\": 1e3", 1),
            "generation",
        ),
        (
            good.replacen(&gen_line, "\"generation\": \"2\"", 1),
            "generation",
        ),
        (good.replacen("\"v\": 3,", "\"v\": 3, \"x\": 1,", 1), "x"),
        (
            good.replacen("\"version\": \"4.0\"", "\"version\": \"4.1\"", 1),
            "newer murk",
        ),
        (
            good.replacen("\"version\": \"4.0\"", "\"version\": \"5.0\"", 1),
            "newer murk",
        ),
        (
            good.replacen(
                "\"schema\": {",
                "\"schema\": {\"ZZ\": {\"description\": \"\\ud800\"},",
                1,
            ),
            "description",
        ),
        (
            good.replacen(
                "\"vault_name\": \"pq.murk\"",
                "\"vault_name\": \"pq.murk2\"",
                1,
            ),
            "signature does not verify",
        ),
    ];
    for (bytes, says) in cases {
        assert_ne!(bytes, good, "the edit for {says} applies");
        fs::write(dir.path().join(VAULT), &bytes).unwrap();
        let o = export(dir.path(), &key);
        assert!(!o.status.success(), "{says}: loaded");
        assert!(out(&o).1.contains(says), "{says}: {}", out(&o).1);
        assert_eq!(fs::read_to_string(dir.path().join(VAULT)).unwrap(), bytes);
    }

    // Unsigned and stripped.
    let mut v = format::parse(good.as_bytes()).unwrap();
    v.sig = None;
    fs::write(dir.path().join(VAULT), v.to_bytes()).unwrap();
    let o = export(dir.path(), &key);
    assert!(out(&o).1.contains("must be signed"), "{}", out(&o).1);

    // A legacy key on a post-quantum vault.
    fs::write(dir.path().join(VAULT), &good).unwrap();
    let legacy = "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX";
    let o = export(dir.path(), legacy);
    assert!(out(&o).1.contains("not post-quantum"), "{}", out(&o).1);
    assert!(values(&export(dir.path(), &key))["DB"] == "db-1");
}

/// SPEC.md, Recovery: `murk recover` prints the `pq` phrase of a
/// post-quantum key, and `murk restore` restores that key from it. Only
/// assertions about the phrase are shown, never the phrase.
#[test]
fn restore_reads_the_pq_phrase_recover_prints() {
    let dir = TempDir::new().unwrap();
    let key = pq_key(7);
    let o = murk(dir.path(), &key).arg("recover").output().unwrap();
    assert!(o.status.success(), "murk recover failed");
    let phrase = String::from_utf8(o.stdout).unwrap().trim().to_string();
    let words: Vec<&str> = phrase.split_whitespace().collect();
    assert!(
        words.len() == 25 && words[0] == "pq",
        "a pq phrase of 24 words"
    );

    let o = murk_bin(dir.path())
        .arg("restore")
        .current_dir(dir.path())
        .write_stdin(format!("{phrase}\n"))
        .output()
        .unwrap();
    assert!(o.status.success(), "murk restore refused the pq phrase");
    assert!(
        String::from_utf8_lossy(&o.stdout).trim() == key,
        "murk restore printed another key"
    );

    // The input bound still holds.
    let o = murk_bin(dir.path())
        .arg("restore")
        .current_dir(dir.path())
        .write_stdin(format!("{phrase}{}\n", " ".repeat(5000)))
        .output()
        .unwrap();
    assert!(!o.status.success() && o.stdout.is_empty());
    assert!(String::from_utf8_lossy(&o.stderr).contains("too long"));
}
