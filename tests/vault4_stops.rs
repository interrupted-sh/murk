// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A post-quantum save stopped at each publish point (SPEC.md, Test hook for
//! interrupted saves) on a one-member vault, then the next load and save.
//! Needs a `test-hooks` build: `cargo test --features test-hooks --test
//! vault4_stops`.

#![cfg(feature = "test-hooks")]

use std::fs;
use std::path::Path;

use assert_fs::TempDir;
use murk_cli::pq::MemberSeed;

mod common;
use common::murk;

const VAULT: &str = "pq.murk";

fn run(
    dir: &Path,
    key: &str,
    args: &[&str],
    stop: Option<&str>,
    stdin: &str,
) -> (Option<i32>, String, String) {
    let mut cmd = murk(dir, key);
    cmd.args(args).args(["--vault", VAULT]);
    if let Some(point) = stop {
        cmd.env("MURK_TEST_STOP_AFTER", point);
    }
    let o = cmd.write_stdin(stdin.to_string()).output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn db(dir: &Path, key: &str) -> String {
    let (code, out, err) = run(dir, key, &["get", "DB"], None, "");
    assert_eq!(code, Some(0), "{err}");
    out.trim().to_string()
}

#[test]
fn a_save_stopped_at_each_point_leaves_a_vault_the_next_load_reads() {
    for (point, after) in [
        // The staged file never replaced the vault: the old value.
        ("before-rename", "db-1"),
        // The vault is in place; the trust file records it on a later write.
        ("rename", "db-2"),
        ("pq-json", "db-2"),
        ("pin", "db-2"),
    ] {
        let dir = TempDir::new().unwrap();
        let dir = dir.path();
        let key = MemberSeed::from_bytes([51; 32])
            .identity_string()
            .to_string();
        assert_eq!(
            run(dir, &key, &["init", "--pq"], None, "alice\n").0,
            Some(0)
        );
        assert_eq!(run(dir, &key, &["add", "DB"], None, "db-1\n").0, Some(0));
        let (code, _, err) = run(dir, &key, &["add", "DB"], Some(point), "db-2\n");
        assert_eq!(code, Some(86), "{point}: {err}");
        assert_eq!(db(dir, &key), after, "{point}");
        // The next save goes through, and the load after it reads it.
        let (code, _, err) = run(dir, &key, &["add", "DB"], None, "db-3\n");
        assert_eq!(code, Some(0), "{point}: {err}");
        assert_eq!(db(dir, &key), "db-3", "{point}");
    }
}

/// After a stop at `rename`, the vault file is the new one and the trust
/// file still names the older generation: putting the older vault back is
/// refused once a load has recorded the new one.
#[test]
fn after_a_stop_at_rename_the_old_vault_is_refused_once_the_new_one_loads() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let key = MemberSeed::from_bytes([52; 32])
        .identity_string()
        .to_string();
    assert_eq!(
        run(dir, &key, &["init", "--pq"], None, "alice\n").0,
        Some(0)
    );
    assert_eq!(run(dir, &key, &["add", "DB"], None, "db-1\n").0, Some(0));
    let old = fs::read(dir.join(VAULT)).unwrap();
    assert_eq!(
        run(dir, &key, &["add", "DB"], Some("rename"), "db-2\n").0,
        Some(86)
    );
    assert_eq!(db(dir, &key), "db-2");
    fs::write(dir.join(VAULT), &old).unwrap();
    let (code, _, err) = run(dir, &key, &["get", "DB"], None, "");
    assert_ne!(code, Some(0));
    assert!(err.contains("rolled back"), "{err}");
}
