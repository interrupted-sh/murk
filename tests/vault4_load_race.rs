// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A current post-quantum load records the vault it accepted only after it
//! judges the vault again on the records it holds under the pin lock, as a
//! save's publish step does (SPEC.md, Publication and locks; rules 7 and 9
//! under Trust in a 4.0 vault). Another worktree of the same repository can
//! record a vault between the load's read and its lock; a transition those
//! records refuse is never recorded over it.
//!
//! One test in its own binary, because it points `HOME` (where the trust
//! records live) and the pause hook at temporary directories for the whole
//! process. Needs a `test-hooks` build: `cargo test --features test-hooks
//! --test vault4_load_race`.

#![cfg(feature = "test-hooks")]

use std::collections::BTreeSet;
use std::fs;
use std::time::{Duration, Instant};

use murk_cli::pq::MemberSeed;
use murk_cli::pqtrust;
use murk_cli::vault4::{self, Changes, Confirmation, Member};

#[test]
fn a_group_change_recorded_by_another_worktree_during_a_load_is_kept() {
    let dir = tempfile::TempDir::new().unwrap();
    let home = dir.path().join("home");
    let hook = dir.path().join("hook");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&hook).unwrap();
    // SAFETY: the only test in this binary; the environment changes before
    // the loading thread starts and after it ends.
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

    // alice founds the vault and adds bob, with his pair, to group ops.
    let vault_dir = dir.path().join("repo");
    fs::create_dir_all(&vault_dir).unwrap();
    let path = vault_dir.join("pq.murk");
    let alice = Member::new(MemberSeed::from_bytes([61; 32]));
    let bob = Member::new(MemberSeed::from_bytes([62; 32]));
    let v = vault4::create(&path, &alice, "alice").unwrap();
    let id = v.body.vault_id;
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
    vault4::save(&path, &o, &alice, &c).unwrap();
    let vault_path = path.to_string_lossy().into_owned();

    // This worktree last accepted the revision before it: the vault file is
    // newer than its records, so loading it is a current load.
    pqtrust::update(&vault_path, &id, "load", |t| {
        t.generation -= 1;
        Ok(())
    })
    .unwrap();
    let saved = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    assert_eq!(saved.groups["ops"], BTreeSet::from([a.clone(), b.clone()]));

    // alice's load reads the records, then waits before the pin lock. A
    // sibling worktree records a vault bob signed that took alice out of
    // ops. On those records alice no longer changes ops' members, so the
    // load must not record its own ops over them.
    // SAFETY: no other thread runs yet.
    unsafe { std::env::set_var("MURK_TEST_PAUSE_BEFORE_LOCK", &hook) };
    let loader = {
        let path = path.clone();
        std::thread::spawn(move || {
            let alice = Member::new(MemberSeed::from_bytes([61; 32]));
            vault4::open(&path, &alice).map(|_| ())
        })
    };
    let start = Instant::now();
    while !hook.join("paused").exists() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the load never reached the pin lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    pqtrust::update(&vault_path, &id, "load", |t| {
        t.groups.insert("ops".into(), BTreeSet::from([b.clone()]));
        Ok(())
    })
    .unwrap();
    let sibling = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    fs::write(hook.join("resume"), b"").unwrap();
    loader
        .join()
        .unwrap()
        .expect("the load returns what it read");
    // SAFETY: the loading thread has ended.
    unsafe { std::env::remove_var("MURK_TEST_PAUSE_BEFORE_LOCK") };

    let after = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    assert_eq!(
        after.groups["ops"],
        BTreeSet::from([b.clone()]),
        "the group change the other worktree recorded is kept"
    );
    assert_eq!(after, sibling, "the load recorded nothing over it");
}
