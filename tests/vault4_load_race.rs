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
use murk_cli::pqtrust;
use murk_cli::vault4::{self, Changes, Confirmation, Member};
use zeroize::Zeroizing;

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

/// Run `step` on another thread until it waits before the pin lock, run
/// `sibling` there (what another worktree records meanwhile), let `step` go
/// on, and return its result.
fn with_sibling_before_lock<T: Send + 'static>(
    hook: &Path,
    step: impl FnOnce() -> T + Send + 'static,
    sibling: impl FnOnce(),
) -> T {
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
    sibling();
    fs::write(hook.join("resume"), b"").unwrap();
    let result = worker.join().unwrap();
    // SAFETY: the worker has ended.
    unsafe { std::env::remove_var("MURK_TEST_PAUSE_BEFORE_LOCK") };
    result
}

/// What the sibling worktree records: a vault bob signed that took alice
/// out of `ops`.
fn alice_leaves_ops(path: &Path, id: &str, bob_fp: &str) {
    pqtrust::update(
        &path.to_string_lossy(),
        id,
        "load",
        pqtrust::At::Unlisted,
        |t| {
            t.groups
                .insert("ops".into(), BTreeSet::from([bob_fp.to_string()]));
            Ok(())
        },
    )
    .unwrap();
}

/// `murk <args> --vault pq.murk` run by alice in the directory of the vault
/// at `path`, as a command.
fn alice_runs(home: &Path, path: &Path, args: &[&str]) -> std::process::Command {
    let key = MemberSeed::from_bytes(ALICE).identity_string().to_string();
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_murk"));
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("MURK_KEY", key)
        .env_remove("MURK_KEY_FILE")
        .env_remove("MURK_AGENT")
        .current_dir(path.parent().unwrap())
        .args(args)
        .args(["--vault", "pq.murk"]);
    cmd
}

/// `murk export --json` of the vault at `path` by alice, as a command.
fn export(home: &Path, path: &Path) -> std::process::Command {
    alice_runs(home, path, &["export", "--json"])
}

/// Delete the trust file of the vault at `path`, as a lost file; the pin's
/// marker stays.
fn lose_trust_file(home: &Path, path: &Path) {
    let id = vault_id(path);
    for file in fs::read_dir(home.join(".config/murk/signer-pins")).unwrap() {
        let file = file.unwrap().path();
        if {
            let n = file.to_string_lossy();
            let n = n.rsplit(['/', '\\']).next().unwrap_or_default();
            n.starts_with("pq-") && n.ends_with(".json")
        } && fs::read_to_string(&file).unwrap().contains(&id)
        {
            fs::remove_file(&file).unwrap();
        }
    }
}

/// Wait up to 30 s for `file` to appear.
fn wait_for(file: &Path) {
    let start = Instant::now();
    while !file.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{} never appeared",
            file.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A refused load: a non-zero exit, no value on stdout, and `why` on stderr.
#[track_caller]
fn assert_refused(out: &std::process::Output, why: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the refused load succeeded");
    assert!(out.stdout.is_empty(), "the refused load printed values");
    assert!(stderr.contains(why), "{stderr}");
}

#[test]
fn records_another_worktree_changed_before_the_pin_lock_refuse_a_load_and_a_save() {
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

    // A current load. This worktree last accepted the revision before the
    // vault file. alice's `murk export` reads the records, then waits before
    // the pin lock while the sibling records that alice left ops. On those
    // records alice no longer changes ops' members: the load is refused, as
    // in 3.0, prints no value, and records nothing over them.
    let (path, id, a, b) = ops_vault(dir.path(), "current");
    let vault_path = path.to_string_lossy().into_owned();
    pqtrust::update(&vault_path, &id, "load", pqtrust::At::Unlisted, |t| {
        t.generation -= 1;
        Ok(())
    })
    .unwrap();
    let before = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    assert_eq!(before.groups["ops"], BTreeSet::from([a.clone(), b.clone()]));
    let mut cmd = export(&home, &path);
    let out = with_sibling_before_lock(
        &hook,
        move || cmd.output().unwrap(),
        || {
            alice_leaves_ops(&path, &id, &b);
        },
    );
    assert_refused(&out, "changes the members of group");
    let after = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    assert_eq!(
        after.groups["ops"],
        BTreeSet::from([b.clone()]),
        "the group change the other worktree recorded is kept"
    );

    // A load that records nothing: the vault is the one this worktree
    // accepted last. It is judged under the lock all the same.
    let (path, id, _, b) = ops_vault(dir.path(), "same");
    let mut cmd = export(&home, &path);
    let out = with_sibling_before_lock(
        &hook,
        move || cmd.output().unwrap(),
        || {
            alice_leaves_ops(&path, &id, &b);
        },
    );
    assert_refused(&out, "changes the members of group");

    // A current load whose signer another worktree records as removed
    // meanwhile (rule 10), written straight into the records: only the
    // judgement of the signer under the lock refuses it. The load prints no
    // value and leaves the records as the sibling wrote them, and a load
    // after it refuses too. A real revoke in a sibling worktree follows at
    // the end.
    let (path, id, a, _) = ops_vault(dir.path(), "removed");
    let vault_path = path.to_string_lossy().into_owned();
    pqtrust::update(&vault_path, &id, "load", pqtrust::At::Unlisted, |t| {
        t.generation -= 1;
        Ok(())
    })
    .unwrap();
    let mut cmd = export(&home, &path);
    let mut sibling = None;
    let out = with_sibling_before_lock(
        &hook,
        move || cmd.output().unwrap(),
        || {
            pqtrust::update(&vault_path, &id, "trust", pqtrust::At::Unlisted, |t| {
                t.record_removal(&a, 1);
                Ok(())
            })
            .unwrap();
            sibling = pqtrust::read(&vault_path, &id).unwrap();
        },
    );
    assert_refused(&out, "recorded as removed");
    let after = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    assert!(
        after.is_removed(&a),
        "the removal the other worktree recorded is kept"
    );
    assert_eq!(Some(after), sibling, "the load recorded nothing over it");
    let again = export(&home, &path).output().unwrap();
    assert_refused(&again, "recorded as removed");

    // The trust file lost meanwhile, the pin's marker still in place: the
    // loss rule refuses the load.
    let (path, _, _, _) = ops_vault(dir.path(), "lost");
    let mut cmd = export(&home, &path);
    let out = with_sibling_before_lock(
        &hook,
        move || cmd.output().unwrap(),
        || lose_trust_file(&home, &path),
    );
    assert_refused(&out, "are missing or cannot be read");

    // The same loss, and `murk trust` recovering the records after the
    // load's update met the loss under the lock and released it, before the
    // load decides: the refusal it met stands, however the records read
    // afterwards.
    let (path, id, _, _) = ops_vault(dir.path(), "recovered");
    let (before_lock, after_unlock) = (dir.path().join("hook-a"), dir.path().join("hook-b"));
    fs::create_dir_all(&before_lock).unwrap();
    fs::create_dir_all(&after_unlock).unwrap();
    let loader = export(&home, &path)
        .env("MURK_TEST_PAUSE_BEFORE_LOCK", &before_lock)
        .env("MURK_TEST_PAUSE_AFTER_UNLOCK", &after_unlock)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&before_lock.join("paused"));
    lose_trust_file(&home, &path);
    fs::write(before_lock.join("resume"), b"").unwrap();
    wait_for(&after_unlock.join("paused"));
    let recovered = alice_runs(&home, &path, &["trust", "--yes"])
        .output()
        .unwrap();
    assert!(
        recovered.status.success(),
        "murk trust recovers: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(
        pqtrust::read(&path.to_string_lossy(), &id)
            .unwrap()
            .is_some(),
        "control: the records are back"
    );
    fs::write(after_unlock.join("resume"), b"").unwrap();
    let out = loader.wait_with_output().unwrap();
    assert_refused(&out, "are missing or cannot be read");

    // A save. alice loaded the vault before the sibling recorded that she
    // left ops; her save of it, signed by her, must not publish ops with her
    // in it over those records.
    let (path, id, _, b) = ops_vault(dir.path(), "save");
    let vault_path = path.to_string_lossy().into_owned();
    let bytes = fs::read(&path).unwrap();
    let alice = Member::new(MemberSeed::from_bytes(ALICE));
    let o = vault4::open(&path, &alice).unwrap();
    let saved = with_sibling_before_lock(
        &hook,
        {
            let path = path.clone();
            move || {
                let alice = Member::new(MemberSeed::from_bytes(ALICE));
                let mut c = Changes::of(&o);
                c.values.insert("DB".into(), Zeroizing::new("db-1".into()));
                vault4::save(&path, &o, &alice, &c)
            }
        },
        || alice_leaves_ops(&path, &id, &b),
    );
    let err = saved.expect_err("the save is refused");
    assert!(err.contains("changes the members of group"), "{err}");
    assert_eq!(
        fs::read(&path).unwrap(),
        bytes,
        "the vault file is unchanged"
    );
    let after = pqtrust::read(&vault_path, &id).unwrap().unwrap();
    assert_eq!(
        after.groups["ops"],
        BTreeSet::from([b.clone()]),
        "the save recorded nothing over the sibling's records"
    );

    // The trust file lost after the load read it, and the pin lock never
    // covering its candidates (they move at every one of the 16 attempts):
    // the load was not judged under the lock, so it is refused and prints
    // nothing, as a load that met the loss under the lock is.
    let (path, _, _, _) = ops_vault(dir.path(), "unlocked");
    let (pause, attempts) = (dir.path().join("hook-c"), dir.path().join("attempts"));
    fs::create_dir_all(&pause).unwrap();
    fs::create_dir_all(&attempts).unwrap();
    let loader = export(&home, &path)
        .env("MURK_TEST_PAUSE_BEFORE_LOCK", &pause)
        .env("MURK_TEST_CANDIDATES_MOVE", "1")
        .env("MURK_TEST_LOCK_ATTEMPTS", &attempts)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&pause.join("paused"));
    lose_trust_file(&home, &path);
    fs::write(pause.join("resume"), b"").unwrap();
    let out = loader.wait_with_output().unwrap();
    assert_eq!(
        fs::read_dir(&attempts).unwrap().count(),
        16,
        "the lock was tried 16 times"
    );
    assert_refused(&out, "moved each time");

    // The same lock failure with the records intact: a load, a save and
    // `murk trust` with writable records all fail, and nothing is written.
    let (path, id, _, _) = ops_vault(dir.path(), "unlocked-intact");
    let vault_path = path.to_string_lossy().into_owned();
    let (bytes, records) = (
        fs::read(&path).unwrap(),
        pqtrust::read(&vault_path, &id).unwrap(),
    );
    let moving = |args: &[&str], input: &str| {
        use std::io::Write;
        let mut child = alice_runs(&home, &path, args)
            .env("MURK_TEST_CANDIDATES_MOVE", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    assert_refused(&moving(&["export", "--json"], ""), "moved each time");
    let out = moving(&["add", "DB"], "db-2\n");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "the save succeeded unlocked");
    assert!(stderr.contains("moved each time"), "{stderr}");
    // `murk trust` writes only where it records something: on a fresh
    // machine, which takes the lock to record its first records.
    let fresh_home = dir.path().join("fresh-home");
    let fresh = dir.path().join("fresh").join("pq.murk");
    fs::create_dir_all(fresh.parent().unwrap()).unwrap();
    fs::create_dir_all(&fresh_home).unwrap();
    fs::copy(&path, &fresh).unwrap();
    let out = alice_runs(&fresh_home, &fresh, &["trust", "--yes"])
        .env("MURK_TEST_CANDIDATES_MOVE", "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "murk trust succeeded unlocked");
    assert!(stderr.contains("moved each time"), "{stderr}");
    let recorded = fs::read_dir(fresh_home.join(".config/murk/signer-pins"))
        .map(|d| {
            d.flatten().any(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with("pq-") && n.ends_with(".json")
            })
        })
        .unwrap_or(false);
    assert!(!recorded, "murk trust recorded nothing");
    assert_eq!(
        fs::read(&path).unwrap(),
        bytes,
        "the vault file is unchanged"
    );
    assert_eq!(
        pqtrust::read(&vault_path, &id).unwrap(),
        records,
        "the trust records are unchanged"
    );

    // Control: a current load judged under the lock whose trust-file write
    // then fails still loads, with a warning. The load pauses holding the
    // lock, after its coverage check, while its pin directory is made
    // read-only, so the write after the judgement fails without privilege.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let (path, id, _, _) = ops_vault(dir.path(), "unwritten");
        let vault_path = path.to_string_lossy().into_owned();
        pqtrust::update(&vault_path, &id, "load", pqtrust::At::Unlisted, |t| {
            t.generation -= 1;
            Ok(())
        })
        .unwrap();
        let pins = home.join(".config/murk/signer-pins");
        let checked = dir.path().join("hook-d");
        fs::create_dir_all(&checked).unwrap();
        let loader = export(&home, &path)
            .env("MURK_TEST_PAUSE_AFTER_CHECK", &checked)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        wait_for(&checked.join("paused"));
        fs::set_permissions(&pins, fs::Permissions::from_mode(0o555)).unwrap();
        fs::write(checked.join("resume"), b"").unwrap();
        let out = loader.wait_with_output().unwrap();
        fs::set_permissions(&pins, fs::Permissions::from_mode(0o700)).unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        assert!(!out.stdout.is_empty(), "the load printed its values");
        assert!(
            stderr.contains("could not record this load in the trust file"),
            "{stderr}"
        );
        assert_eq!(
            pqtrust::read(&vault_path, &id).unwrap().unwrap().generation,
            vault_generation(&path) - 1,
            "nothing was recorded"
        );
    }

    sibling_revoke_refuses_a_load_and_a_save(dir.path(), &home, &hook);
}

/// `git <args>` in `dir`, which must succeed.
fn git(dir: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .args(["-c", "user.email=t@example.com", "-c", "user.name=t"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A real `murk circle revoke` in a sibling worktree of the repository,
/// while alice's load, and then her save, of the vault in the main worktree
/// wait before the pin lock (rule 10, and SPEC.md, Publication and locks).
/// Both worktrees share the trust records, so the removal the sibling
/// records refuses the vault that still lists bob, on another branch: the
/// load prints nothing and the save writes nothing, so no save made after
/// the revoke encrypts to bob.
fn sibling_revoke_refuses_a_load_and_a_save(dir: &Path, home: &Path, hook: &Path) {
    let repo = dir.join("repo");
    let (path, id, _, b) = ops_vault(dir, "repo");
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "pq.murk"]);
    git(&repo, &["commit", "-q", "-m", "vault"]);
    // The records of the vault made outside git apply in the repository
    // too; alice's save on `main` writes them where every worktree reads
    // them.
    let alice = Member::new(MemberSeed::from_bytes(ALICE));
    let o = vault4::open(&path, &alice).unwrap();
    let mut c = Changes::of(&o);
    c.values
        .insert("DB".into(), Zeroizing::new("db-main".into()));
    vault4::save(&path, &o, &alice, &c).unwrap();
    git(&repo, &["commit", "-q", "-am", "a save on main"]);
    let sibling = dir.join("sibling");
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-q",
            "-b",
            "sib",
            &sibling.to_string_lossy(),
        ],
    );
    let revoke = || {
        let out = alice_runs(home, &sibling.join("pq.murk"), &["circle", "revoke", &b])
            .env_remove("MURK_TEST_PAUSE_BEFORE_LOCK")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "the sibling's revoke: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let vault_path = path.to_string_lossy().into_owned();
    let lists = |p: &Path, k: &str| {
        vault4::read(p)
            .unwrap()
            .1
            .recipients
            .iter()
            .any(|(_, f)| murk_cli::pq::Fingerprint::from_bytes(*f).to_string() == k)
    };

    // The load: alice's export read the records before the revoke.
    let mut cmd = export(home, &path);
    let out = with_sibling_before_lock(hook, move || cmd.output().unwrap(), revoke);
    assert_refused(
        &out,
        "which this machine recorded as removed from this vault. Merge the branch that removed",
    );
    assert!(
        pqtrust::read(&vault_path, &id)
            .unwrap()
            .unwrap()
            .is_removed(&b),
        "the sibling's revoke recorded bob's removal for both worktrees"
    );
    assert!(
        !lists(&sibling.join("pq.murk"), &b),
        "control: the sibling's vault drops bob"
    );

    // The save: a stale vault on `main` that alice opened before a second
    // revoke, of the same member on a fresh sibling branch. The re-add lifts
    // the first removal so that she can open it.
    let out = alice_runs(home, &path, &["trust", "--re-add", &b, "--yes"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let o = vault4::open(&path, &alice).unwrap();
    assert!(lists(&path, &b), "control: main's vault lists bob");
    git(&sibling, &["checkout", "-q", "-f", "main", "--detach"]);
    git(&sibling, &["checkout", "-q", "-b", "sib2"]);
    let bytes = fs::read(&path).unwrap();
    let saved = with_sibling_before_lock(
        hook,
        {
            let path = path.clone();
            move || {
                let alice = Member::new(MemberSeed::from_bytes(ALICE));
                let mut c = Changes::of(&o);
                c.values
                    .insert("NEW".into(), Zeroizing::new("for-bob?".into()));
                vault4::save(&path, &o, &alice, &c)
            }
        },
        revoke,
    );
    let err = saved.expect_err("the save is refused");
    assert!(err.contains("recorded as removed"), "{err}");
    assert_eq!(
        fs::read(&path).unwrap(),
        bytes,
        "the vault file is unchanged"
    );
    assert!(
        pqtrust::read(&vault_path, &id)
            .unwrap()
            .unwrap()
            .is_removed(&b),
        "the removal stands"
    );
}

/// The generation of the vault file at `path`.
#[cfg(unix)]
fn vault_generation(path: &Path) -> u64 {
    vault4::format::parse(&fs::read(path).unwrap())
        .unwrap()
        .body
        .generation
}

fn vault_id(path: &Path) -> String {
    vault4::format::parse(&fs::read(path).unwrap())
        .unwrap()
        .body
        .vault_id
}
