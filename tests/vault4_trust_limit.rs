// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The trust file's size limit and its test hook, `MURK_TEST_TRUST_FILE_LIMIT`
//! (SPEC.md, Trust in a 4.0 vault rule 14, The trust file's size; Test hook
//! for interrupted saves). Without the `test-hooks` feature the variable and
//! `MURK_TEST_STOP_AFTER` change nothing: `cargo test --test
//! vault4_trust_limit` runs that case, and a `test-hooks` build
//! (`--features test-hooks`) runs the others.

use std::fs;
use std::path::{Path, PathBuf};

use assert_fs::TempDir;
use murk_cli::pq::MemberSeed;

mod common;
use common::murk;

const VAULT: &str = "pq.murk";
const LIMIT: &str = "MURK_TEST_TRUST_FILE_LIMIT";

fn run(
    dir: &Path,
    key: &str,
    args: &[&str],
    env: &[(&str, &str)],
    stdin: &str,
) -> (Option<i32>, String, String) {
    let mut cmd = murk(dir, key);
    cmd.args(args).args(["--vault", VAULT]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let o = cmd.write_stdin(stdin.to_string()).output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// The one trust file of the vault `dir` holds, in its pin directory.
fn trust_file(dir: &Path) -> PathBuf {
    let pins = dir.join(".config/murk/signer-pins");
    let mut files: Vec<PathBuf> = fs::read_dir(&pins)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy();
            name.starts_with("pq-") && name.ends_with(".json")
        })
        .collect();
    assert_eq!(files.len(), 1, "one trust file in {}", pins.display());
    files.remove(0)
}

/// A vault with `DB = db-1`, and its owner's key.
fn vault(seed: u8) -> (TempDir, String) {
    let dir = TempDir::new().unwrap();
    let key = MemberSeed::from_bytes([seed; 32])
        .identity_string()
        .to_string();
    assert_eq!(
        run(dir.path(), &key, &["init", "--pq"], &[], "alice\n").0,
        Some(0)
    );
    assert_eq!(
        run(dir.path(), &key, &["add", "DB"], &[], "db-1\n").0,
        Some(0)
    );
    (dir, key)
}

/// A build without the feature reads neither hook: a save under a limit far
/// below the trust file's size, and under a stop point, completes as if the
/// variables were not set.
#[cfg(not(feature = "test-hooks"))]
#[test]
fn the_hooks_are_inert_without_the_feature() {
    let (dir, key) = vault(71);
    let dir = dir.path();
    let size = fs::metadata(trust_file(dir)).unwrap().len();
    assert!(size > 16, "control: the trust file has content");
    let env = [(LIMIT, "16"), ("MURK_TEST_STOP_AFTER", "before-rename")];
    let (code, _, err) = run(dir, &key, &["add", "DB"], &env, "db-2\n");
    assert_eq!(code, Some(0), "{err}");
    let (code, out, err) = run(dir, &key, &["get", "DB"], &env, "");
    assert_eq!(code, Some(0), "{err}");
    assert_eq!(out.trim(), "db-2");
}

/// With the hook, a trust file larger than the limit is refused at every
/// read with the size message, never taken for a lost one: nothing is kept
/// aside or rewritten, and the same read goes through at a limit that
/// holds it.
#[cfg(feature = "test-hooks")]
#[test]
fn an_oversized_trust_file_is_refused_at_every_read_and_never_treated_as_lost() {
    let (dir, key) = vault(72);
    let dir = dir.path();
    let file = trust_file(dir);
    let bytes = fs::read(&file).unwrap();
    let below = (bytes.len() - 1).to_string();
    let exact = bytes.len().to_string();

    for args in [&["get", "DB"][..], &["trust", "--yes"][..]] {
        let (code, out, err) = run(dir, &key, args, &[(LIMIT, &below)], "");
        assert_eq!(code, Some(1), "{args:?}: {err}");
        assert!(err.contains("larger than"), "{args:?}: {err}");
        assert!(
            !err.contains("missing or cannot be read"),
            "{args:?} is not the loss state: {err}"
        );
        assert!(!out.contains("db-1"), "{args:?} shows no value: {out}");
    }
    assert_eq!(fs::read(&file).unwrap(), bytes, "the file is untouched");
    let kept: Vec<_> = fs::read_dir(file.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".bad-"))
        .collect();
    assert!(kept.is_empty(), "nothing is kept aside: {kept:?}");

    let (code, out, err) = run(dir, &key, &["get", "DB"], &[(LIMIT, &exact)], "");
    assert_eq!(code, Some(0), "at a limit that holds the file: {err}");
    assert_eq!(out.trim(), "db-1");
}

/// A limit that is not a number of bytes is an error in a `test-hooks`
/// build, as an unknown stop point is.
#[cfg(feature = "test-hooks")]
#[test]
fn a_limit_that_is_not_a_number_is_an_error() {
    let (dir, key) = vault(73);
    let (code, _, err) = run(dir.path(), &key, &["get", "DB"], &[(LIMIT, "lots")], "");
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("not a number of bytes"), "{err}");
}
