// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A post-quantum load or save commits a trust decision only after it judges
//! the vault again on the records it holds under the pin lock (SPEC.md,
//! Publication and locks; rules 7 and 9 under Trust in a 4.0 vault). Another
//! worktree of the same repository can record a vault between the read and
//! the lock; a transition those records refuse is never recorded over it,
//! and a save of it is never published.
//!
//! One test in its own binary, because it points `HOME` (where the trust
//! records live) and the pause hook at temporary directories for the whole
//! process. Needs a `test-hooks` build: `cargo test --features test-hooks
//! --test vault4_load_race`.

#![cfg(feature = "test-hooks")]

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use murk_cli::pq::MemberSeed;
use murk_cli::pqtrust::{self, PqTrust};
use murk_cli::vault4::{self, Changes, Confirmation, Member};
use zeroize::Zeroizing;

mod common;

const ALICE: [u8; 32] = [61; 32];
const BOB: [u8; 32] = [62; 32];

/// A vault at `dir/<sub>/pq.murk` that alice founded, with bob added and
/// both in group `ops`: its path, id, and alice's and bob's recipient
/// fingerprints.
fn ops_vault(dir: &Path, sub: &str) -> (PathBuf, String, String, String) {
    let d = dir.join(sub);
    fs::create_dir_all(&d).unwrap();
    let path = d.join("pq.murk");
    let alice = Member::new(MemberSeed::from_bytes(ALICE));
    let bob = Member::new(MemberSeed::from_bytes(BOB));
    let id = vault4::create(&path, &alice, "alice")
        .unwrap()
        .body
        .vault_id;
    let (a, b) = (
        alice.recipient_fp().to_string(),
        bob.recipient_fp().to_string(),
    );
    let o = vault4::open(&path, &alice).unwrap();
    let mut c = Changes::of(&o);
    c.added.push((bob.recipient.clone(), "bob".into()));
    c.keys.insert(b.clone(), bob.verifying_key.clone());
    c.confirm.push(Confirmation {
        recipient: b.clone(),
        signer: bob.signer_fp().to_string(),
        verified: false,
    });
    c.groups
        .insert("ops".into(), BTreeSet::from([a.clone(), b.clone()]));
    c.values.insert("DB".into(), Zeroizing::new("db-0".into()));
    vault4::save(&path, &o, &alice, &c).unwrap();
    (path, id, a, b)
}

/// Run `step` on another thread until it waits before the pin lock, record
/// there what a sibling worktree accepted (a vault bob signed that took
/// alice out of `ops`), let `step` go on, and return its result with the
/// records the sibling left.
fn with_sibling_before_lock<T: Send + 'static>(
    hook: &Path,
    path: &Path,
    id: &str,
    bob_fp: &str,
    step: impl FnOnce() -> T + Send + 'static,
) -> (T, PqTrust) {
    let _ = fs::remove_file(hook.join("paused"));
    let _ = fs::remove_file(hook.join("resume"));
    // SAFETY: no other thread runs while the environment changes.
    unsafe { std::env::set_var("MURK_TEST_PAUSE_BEFORE_LOCK", hook) };
    let worker = std::thread::spawn(step);
    let start = Instant::now();
    while !hook.join("paused").exists() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the step never reached the pin lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let vault_path = path.to_string_lossy();
    pqtrust::update(&vault_path, id, "load", |t| {
        t.groups
            .insert("ops".into(), BTreeSet::from([bob_fp.to_string()]));
        Ok(())
    })
    .unwrap();
    let sibling = pqtrust::read(&vault_path, id).unwrap().unwrap();
    fs::write(hook.join("resume"), b"").unwrap();
    let result = worker.join().unwrap();
    // SAFETY: the worker has ended.
    unsafe { std::env::remove_var("MURK_TEST_PAUSE_BEFORE_LOCK") };
    (result, sibling)
}

#[test]
fn a_group_change_recorded_by_another_worktree_is_kept_by_a_load_and_a_save() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = dir.path().join("home");
    let hook = dir.path().join("hook");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&hook).unwrap();
    // SAFETY: the only test in this binary; no other thread runs yet.
    unsafe {
        std::env::set_var("HOME", &home);
        std::env::set_var("XDG_CONFIG_HOME", home.join(".config"));
        for var in [
            "MURK_KEY",
            "MURK_KEY_FILE",
            "MURK_AGENT",
            "MURK_NO_SIGNER_PIN",
            "MURK_TRUSTED_SIGNERS",
        ] {
            std::env::remove_var(var);
        }
    }

    // A load. This worktree last accepted the revision before the vault
    // file, so loading it is a current load. alice's `murk export` reads the
    // records, then waits before the pin lock while the sibling records that
    // alice left ops. On those records alice no longer changes ops' members:
    // the load fails as a refusal, as in 3.0, prints no value, and records
    // nothing over them.
    let (path, id, a, b) = ops_vault(dir.path(), "load");
    let vault_path = path.to_string_lossy().into_owned();
    pqtrust::update(&vault_path, &id, "load", |t| {
        t.generation -= 1;
        Ok(())
    })
    .unwrap();
    let before = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    assert_eq!(before.groups["ops"], BTreeSet::from([a.clone(), b.clone()]));
    let key = MemberSeed::from_bytes(ALICE).identity_string().to_string();
    let mut export = common::murk_bin(&home);
    export
        .current_dir(path.parent().unwrap())
        .env("MURK_KEY", &key)
        .args(["export", "--json", "--vault", "pq.murk"]);
    let (loaded, sibling) =
        with_sibling_before_lock(&hook, &path, &id, &b, move || export.output().unwrap());
    let stderr = String::from_utf8_lossy(&loaded.stderr);
    assert!(!loaded.status.success(), "the refused load succeeded");
    assert!(loaded.stdout.is_empty(), "the refused load printed values");
    assert!(stderr.contains("changes the members of group"), "{stderr}");
    let after = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    assert_eq!(
        after.groups["ops"],
        BTreeSet::from([b.clone()]),
        "the group change the other worktree recorded is kept"
    );
    assert_eq!(after, sibling, "the load recorded nothing over it");

    // A save. alice loaded the vault before the sibling recorded that she
    // left ops; her save of it, signed by her, must not publish ops with her
    // in it over those records.
    let (path, id, _, b) = ops_vault(dir.path(), "save");
    let vault_path = path.to_string_lossy().into_owned();
    let bytes = fs::read(&path).unwrap();
    let (saved, sibling) = with_sibling_before_lock(&hook, &path, &id, &b, {
        let path = path.clone();
        move || {
            let alice = Member::new(MemberSeed::from_bytes(ALICE));
            let o = vault4::open(&path, &alice)?;
            let mut c = Changes::of(&o);
            c.values.insert("DB".into(), Zeroizing::new("db-1".into()));
            vault4::save(&path, &o, &alice, &c)
        }
    });
    let err = saved.expect_err("the save is refused");
    assert!(err.contains("changes the members of group"), "{err}");
    assert_eq!(
        fs::read(&path).unwrap(),
        bytes,
        "the vault file is unchanged"
    );
    assert_eq!(
        pqtrust::read(&vault_path, &id).unwrap().unwrap(),
        sibling,
        "the save recorded nothing over the sibling's records"
    );
}
