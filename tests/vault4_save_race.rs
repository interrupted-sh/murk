// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A post-quantum save makes its trust decisions again on the records it
//! holds under the pin lock, not only on the ones its load read: a revoke
//! recorded after the load, or after the save signed and before it took the
//! lock, stops the save, and nothing is written (SPEC.md, Publication and
//! locks; rule 7 under Trust in a 4.0 vault).
//!
//! One test in its own binary, because it points `HOME` (where the trust
//! records live) at a temporary directory for the whole process.

use std::fs;
use std::path::{Path, PathBuf};

use murk_cli::pq::MemberSeed;
use murk_cli::pqtrust;
use murk_cli::vault4::{self, Changes, Member, Opened};
use zeroize::Zeroizing;

/// A one-member vault at `dir/<sub>/pq.murk`.
fn vault(dir: &Path, sub: &str, seed: u8) -> (PathBuf, Member, String) {
    let d = dir.join(sub);
    fs::create_dir_all(&d).unwrap();
    let path = d.join("pq.murk");
    let me = Member::new(MemberSeed::from_bytes([seed; 32]));
    let v = vault4::create(&path, &me, "alice").unwrap();
    (path, me, v.body.vault_id)
}

fn set_db(o: &Opened, value: &str) -> Changes {
    let mut c = Changes::of(o);
    c.values.insert("DB".into(), Zeroizing::new(value.into()));
    c
}

/// Record the removal of `me` from the vault at `path`, as `murk circle
/// revoke` in another process would.
fn revoke(path: &Path, id: &str, me: &Member) {
    let fp = me.recipient_fp().to_string();
    pqtrust::update(
        &path.to_string_lossy(),
        id,
        "trust",
        pqtrust::At::Unlisted,
        |txn| {
            let at = txn.generation + 1;
            txn.record_removal(&fp, at);
            Ok(())
        },
    )
    .unwrap();
}

/// The files next to the vault: no staged file is left behind.
fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn a_revoke_recorded_after_the_load_stops_the_save() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    // SAFETY: the only test in this binary, so no other thread reads the
    // environment while it changes.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
        for var in [
            "MURK_KEY",
            "MURK_KEY_FILE",
            "MURK_AGENT",
            "MURK_NO_SIGNER_PIN",
        ] {
            std::env::remove_var(var);
        }
    }

    // Control: a load then a save, with nothing in between, publishes.
    let (path, me, id) = vault(dir.path(), "a", 21);
    let o = vault4::open(&path, &me).unwrap();
    vault4::save(&path, &o, &me, &set_db(&o, "db-1"))
        .unwrap()
        .report();

    // A revoke recorded between the load and the save.
    let o = vault4::open(&path, &me).unwrap();
    let before = fs::read(&path).unwrap();
    let listing = files_in(path.parent().unwrap());
    revoke(&path, &id, &me);
    let trust = pqtrust::read(&path.to_string_lossy(), &id)
        .unwrap()
        .unwrap();
    let err = vault4::save(&path, &o, &me, &set_db(&o, "db-2")).unwrap_err();
    assert!(err.contains("recorded as removed"), "{err}");
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "the vault file is unchanged"
    );
    let after = pqtrust::read(&path.to_string_lossy(), &id)
        .unwrap()
        .unwrap();
    assert_eq!(after, trust, "the trust records are unchanged");
    assert_eq!(files_in(path.parent().unwrap()), listing);

    // A revoke recorded after the save signed its new revision and before
    // it took the pin lock: the publish sees the changed records, starts
    // again, and the new attempt refuses. The staged file is deleted.
    let (path, me, id) = vault(dir.path(), "b", 22);
    let o = vault4::open(&path, &me).unwrap();
    let before = fs::read(&path).unwrap();
    let listing = files_in(path.parent().unwrap());
    let mut attempts = 0;
    let err = vault4::save_with(&path, &o, &me, &set_db(&o, "db-1"), || {
        attempts += 1;
        if attempts == 1 {
            revoke(&path, &id, &me);
        }
    })
    .unwrap_err();
    assert_eq!(attempts, 1, "the second attempt refuses before it signs");
    assert!(err.contains("recorded as removed"), "{err}");
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "the vault file is unchanged"
    );
    assert_eq!(files_in(path.parent().unwrap()), listing);
    let records = pqtrust::read(&path.to_string_lossy(), &id)
        .unwrap()
        .unwrap();
    assert!(records.is_removed(&me.recipient_fp().to_string()));
    assert_eq!(records.generation, 1, "nothing of the save was recorded");

    // A vault file changed since the load stops the save, and no attempt
    // overwrites it.
    let (path, me, _) = vault(dir.path(), "c", 23);
    let o = vault4::open(&path, &me).unwrap();
    let mut changed = vault4::format::parse(&fs::read(&path).unwrap()).unwrap();
    changed
        .body
        .schema
        .insert("X".into(), murk_cli::types::SchemaEntry::default());
    fs::write(&path, changed.to_bytes()).unwrap();
    let err = vault4::save(&path, &o, &me, &set_db(&o, "db-1")).unwrap_err();
    assert!(err.contains("changed on disk"), "{err}");
    assert_eq!(fs::read(&path).unwrap(), changed.to_bytes());

    // The same file changed after the save signed and before the lock.
    let (path, me, _) = vault(dir.path(), "d", 24);
    let o = vault4::open(&path, &me).unwrap();
    let err = vault4::save_with(&path, &o, &me, &set_db(&o, "db-1"), || {
        fs::write(&path, changed.to_bytes()).unwrap();
    })
    .unwrap_err();
    assert!(err.contains("changed on disk"), "{err}");
    assert_eq!(fs::read(&path).unwrap(), changed.to_bytes());

    // A commit that lands while the save stages, with the branch, the vault
    // bytes and the trust records unchanged: the checked-out commit is part
    // of the publish token, so the save starts again (SPEC.md, Publication
    // and locks, step 1) and publishes on the second attempt.
    let repo = dir.path().join("e");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    let (path, me, _) = vault(dir.path(), "e", 25);
    git(&repo, &["add", "pq.murk"]);
    git(&repo, &["commit", "-q", "-m", "vault"]);
    let o = vault4::open(&path, &me).unwrap();
    let mut attempts = 0;
    vault4::save_with(&path, &o, &me, &set_db(&o, "db-1"), || {
        attempts += 1;
        if attempts == 1 {
            git(&repo, &["commit", "-q", "--allow-empty", "-m", "elsewhere"]);
        }
    })
    .unwrap()
    .report();
    assert_eq!(attempts, 2, "the save started again after the commit moved");
}

fn git(dir: &Path, args: &[&str]) {
    let ok = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}
