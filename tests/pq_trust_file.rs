// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The post-quantum trust file is found wherever the pin of its vault is
//! found: a vault made before `git init` keeps its trust records, and the
//! loss rule still fires for them.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use murk_cli::pq::MemberSeed;

mod common;
use common::murk_bin;

const VAULT: &str = "pq.murk";

fn run(home: &Path, work: &Path, key: &str, args: &[&str], stdin: &str) -> Output {
    murk_bin(home)
        .current_dir(work)
        .env("MURK_KEY", key)
        .args(args)
        .write_stdin(stdin.to_string())
        .output()
        .unwrap()
}

fn trust_files(home: &Path) -> Vec<PathBuf> {
    fs::read_dir(home.join(".config/murk/signer-pins"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let n = p.to_string_lossy();
            let n = n.rsplit(['/', '\\']).next().unwrap_or_default();
            n.starts_with("pq-") && n.ends_with(".json")
        })
        .collect()
}

#[test]
fn trust_records_written_before_git_init_still_apply() {
    let home = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let (home, work) = (home.path(), work.path());
    let key = MemberSeed::from_bytes([41; 32])
        .identity_string()
        .to_string();

    let o = run(
        home,
        work,
        &key,
        &["init", "--pq", "--vault", VAULT],
        "alice\n",
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = run(
        home,
        work,
        &key,
        &["add", "DB", "--vault", VAULT],
        "secret\n",
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let trust = trust_files(home);
    assert_eq!(trust.len(), 1, "one trust file: {trust:?}");
    let trust = &trust[0];

    let git = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(work)
        .output()
        .unwrap();
    assert!(git.status.success());

    let export = || {
        let o = run(
            home,
            work,
            &key,
            &["export", "--json", "--vault", VAULT],
            "",
        );
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    let loss = |(ok, err): (bool, String)| !ok && err.contains("missing or cannot be read");

    // The records written before `git init` are the ones that apply: losing
    // them is the loss state, never a fresh machine.
    let good = fs::read(trust).unwrap();
    fs::write(trust, b"{\"v\":1,").unwrap();
    let out = export();
    assert!(
        loss(out.clone()),
        "a corrupt trust file after git init: {}",
        out.1
    );
    fs::remove_file(trust).unwrap();
    let out = export();
    assert!(
        loss(out.clone()),
        "a missing trust file after git init: {}",
        out.1
    );

    // With the file back the vault loads, and the next write keeps the
    // records in the same `pq-<vault id>.json`: the file is found by the
    // vault id, so git init moves nothing.
    fs::write(trust, &good).unwrap();
    let (ok, err) = export();
    assert!(ok, "the vault loads after git init: {err}");
    let o = run(home, work, &key, &["add", "API", "--vault", VAULT], "x\n");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let (ok, err) = export();
    assert!(ok, "{err}");
    assert_eq!(
        trust_files(home),
        vec![trust.clone()],
        "one trust file, the same one"
    );
    fs::write(trust, b"{\"v\":1,").unwrap();
    let out = export();
    assert!(loss(out.clone()), "the records still apply: {}", out.1);
}
