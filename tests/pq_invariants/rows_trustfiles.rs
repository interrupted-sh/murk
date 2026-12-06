// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md line 1399, **Trust files**: against a 4.0 vault and
//! against a 3.x vault, `<hash>.pq.json` missing, corrupt and naming another
//! vault id; `<hash>.kind.json` missing, corrupt and naming another vault
//! id; both missing; and the two disagreeing. The outcomes come from rule 6
//! (the kind evidence and its order, the indeterminate kind) and rule 7 (the
//! records missing or unreadable, the quarantine, the rebuild by `murk
//! trust`).
//!
//! Each arm builds a machine that recorded a removal, breaks one file, and
//! then:
//!
//! - a refused load names the file and `murk trust` and leaves the vault and
//!   every trust file byte for byte as they were;
//! - a pinned 4.0 id is never treated as 3.x: a 3.x file at it stays refused
//!   as a downgrade while any evidence says 4.0, and both kinds are refused
//!   while the kind is indeterminate;
//! - after `murk trust` the vault loads, and the removal survives the
//!   recovery (a stale fork that lists the removed key is refused, and the
//!   pin still lists it).
//!
//! Today every arm stops at `murk init --pq` (or, for a 3.x vault, at the
//! missing `<hash>.kind.json` that this release writes on every pin write)
//! and reports that it did not reach its decisive step.

use std::fs;

use super::driver::{self, Ran, Revoke, TrustFiles};
use super::forge;
use super::world::{World, write_key};
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check};

/// The file an arm breaks, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Break {
    PqMissing,
    PqCorrupt,
    PqOtherId,
    KindMissing,
    KindCorrupt,
    KindOtherId,
    BothMissing,
    /// `<hash>.kind.json` names this vault id with the other kind.
    Disagree,
}

/// What SPEC.md makes of a broken file for the vault at the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Rule 7: "the post-quantum trust records for P (F) are missing or
    /// cannot be read".
    RecordsRefused,
    /// Rule 6: the kind is indeterminate; both kinds are refused.
    Indeterminate,
    /// The load goes on (a file for another id is ignored with a warning,
    /// or the evidence that is left settles the kind).
    Loads,
    /// SPEC.md does not settle it (see [`expected`]): only what holds either
    /// way is checked.
    Open,
}

/// The outcome SPEC.md gives for `b` against a 4.0 (`pq`) or a 3.x vault.
///
/// A corrupt `<hash>.kind.json` is open: rule 6 skips a kind file that does
/// not parse when it reads the evidence ("when it parses and names this
/// vault id"), so the kind comes from the next source and the load could go
/// on; but that file also holds rule 12's pending removals, and the strict
/// grammar says a file murk cannot fully read is an error. The arm checks
/// only that the kind stays 4.0 for a 4.0 id, and that a refusal names the
/// file and `murk trust`.
fn expected(pq: bool, b: Break) -> Outcome {
    match (pq, b) {
        (_, Break::KindCorrupt) => Outcome::Open,
        (_, Break::Disagree) => Outcome::Indeterminate,
        (true, Break::PqMissing | Break::PqCorrupt | Break::PqOtherId | Break::BothMissing) => {
            Outcome::RecordsRefused
        }
        (false, Break::PqCorrupt) => Outcome::RecordsRefused,
        _ => Outcome::Loads,
    }
}

/// Another vault id, for a file that names one.
const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";

/// The vault id field of trust file `path` set to [`OTHER_ID`].
fn retarget(path: &std::path::Path) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    v["vault_id"] = OTHER_ID.into();
    fs::write(path, serde_json::to_vec(&v).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// A `<hash>.pq.json` that reads by the grammar, for vault id `id`.
fn some_pq_file(id: &str) -> String {
    format!(r#"{{"v":1,"vault_id":"{id}","kind":"4.0","pairs":[],"removed":[],"epochs":[]}}"#)
}

/// Break `b` on `m`, whose vault has id `id` and kind `pq`.
fn break_files(m: &Machine, id: &str, pq: bool, b: Break) -> Result<(), String> {
    let pq_path = driver::pq_file(m).ok_or("no pin, so no place for <hash>.pq.json")?;
    let kind_path = driver::kind_file(m).ok_or("no pin, so no place for <hash>.kind.json")?;
    let rm = |p: &std::path::Path| match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    };
    let corrupt = |p: &std::path::Path| fs::write(p, b"{\"v\":1,").map_err(|e| e.to_string());
    match b {
        Break::PqMissing => rm(&pq_path),
        Break::PqCorrupt => corrupt(&pq_path),
        Break::PqOtherId if pq => retarget(&pq_path),
        Break::PqOtherId => fs::write(&pq_path, some_pq_file(OTHER_ID)).map_err(|e| e.to_string()),
        Break::KindMissing => rm(&kind_path),
        Break::KindCorrupt => corrupt(&kind_path),
        Break::KindOtherId => retarget(&kind_path),
        Break::BothMissing => rm(&pq_path).and_then(|()| rm(&kind_path)),
        Break::Disagree => {
            let other = if pq { "3" } else { "4.0" };
            let text = format!(r#"{{"v":1,"vault_id":"{id}","kind":"{other}"}}"#);
            fs::write(&kind_path, text).map_err(|e| e.to_string())
        }
    }
}

/// The scene of an arm: a machine, its vault's id, the removed key as the
/// pin names it, and a file that lists that key and that the machine must
/// refuse for the removal (`None` for a 3.x arm, which checks the pin).
struct Scene {
    _world: Option<World>,
    _dir: Option<tempfile::TempDir>,
    m: Machine,
    id: String,
    removed: String,
    stale: Option<Vec<u8>>,
    generation: u64,
}

/// A 4.0 team: bob saves on a branch that still lists carol (the stale
/// fork), and alice revokes carol on `main`. alice's machine refuses the
/// stale fork.
fn pq_scene(p: &Probe) -> Result<Scene, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    w.branch("bob", "stale")?;
    for n in 0..3 {
        driver::add(w.m("bob"), &format!("STALE_{n}"), "s", None).need("bob saves on stale")?;
    }
    w.commit_push("bob", "a stale fork")?;
    let carol = w.key("carol").recipient_fp().to_string();
    driver::revoke(w.m("alice"), &carol, &Revoke::default()).need("alice revokes carol")?;
    w.commit_push("alice", "revoke carol")?;
    w.fetch("alice")?;
    let stale = w.m("alice").vault_at("origin/stale");
    let v = w.vault("alice")?;
    let id = v
        .json
        .get("vault_id")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    let generation = v.generation();
    let m = w.m("alice").clone();
    p.require(
        driver::pin_names(&m, "removed", &carol),
        "alice's pin records carol's removal",
    )?;
    p.require(
        matches!(driver::pq_records_checked(&m), Some(Ok(_)))
            && matches!(&driver::kind_record(&m), Some(Ok(k)) if k.kind == "4.0" && k.vault_id == id),
        "alice's machine holds a <hash>.pq.json and a <hash>.kind.json of kind 4.0 for the vault",
    )?;
    let main = m.vault();
    fs::write(m.dir.join(".murk"), &stale).map_err(|e| e.to_string())?;
    let control = driver::load(&m);
    fs::write(m.dir.join(".murk"), &main).map_err(|e| e.to_string())?;
    p.require(
        !control.ok,
        "control: alice's machine refuses the stale fork that lists carol",
    )?;
    p.require(driver::load(&m).ok, "control: alice's machine loads main")?;
    Ok(Scene {
        _world: Some(w),
        _dir: None,
        m,
        id,
        removed: carol,
        stale: Some(stale),
        generation,
    })
}

/// A 3.x vault on a machine with a legacy age key: alice makes it, adds
/// bob's key and removes it again. (X25519 keys are what a 3.x vault holds.)
#[allow(deprecated)]
fn legacy_scene(p: &Probe) -> Result<Scene, String> {
    let dir = tempfile::TempDir::new().map_err(|e| e.to_string())?;
    let key_file = dir.path().join("alice.key");
    let alice = age::x25519::Identity::generate();
    write_key(
        &key_file,
        age::secrecy::ExposeSecret::expose_secret(&alice.to_string()),
    )?;
    let m = Machine {
        name: "legacy".into(),
        dir: dir.path().join("work"),
        home: dir.path().join("home"),
        key_file,
    };
    fs::create_dir_all(&m.dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&m.home).map_err(|e| e.to_string())?;
    driver::murk_in(&m, &["init"], "alice\n").need("alice makes a 3.x vault")?;
    let bob = age::x25519::Identity::generate().to_public().to_string();
    driver::murk(&m, &["circle", "authorize", &bob, "--name", "bob"]).need("alice adds bob")?;
    driver::murk(&m, &["circle", "revoke", "bob"]).need("alice removes bob")?;
    let v: serde_json::Value =
        serde_json::from_slice(&m.vault()).map_err(|e| format!("the vault is not JSON: {e}"))?;
    p.require(
        v["version"].as_str().is_some_and(|s| s.starts_with("3.")),
        "the vault is 3.x",
    )?;
    let id = v["vault_id"].as_str().unwrap_or_default().to_string();
    p.require(
        driver::pin_names(&m, "removed", &bob),
        "the pin records bob's removal",
    )?;
    p.require(
        matches!(&driver::kind_record(&m), Some(Ok(k)) if k.kind == "3" && k.vault_id == id),
        "this release wrote <hash>.kind.json of kind 3 with the pin",
    )?;
    p.require(
        driver::pq_file(&m).is_some_and(|f| !f.exists()),
        "a 3.x vault has no <hash>.pq.json",
    )?;
    Ok(Scene {
        _world: None,
        _dir: Some(dir),
        m,
        id,
        removed: bob,
        stale: None,
        generation: v["generation"].as_u64().unwrap_or(0),
    })
}

/// A refusal of the vault at the path: refused, naming the file and `murk
/// trust`, with the vault and every trust file as they were.
fn refusal(
    p: &mut Probe,
    what: &str,
    read: &Ran,
    file: &str,
    before: &TrustFiles,
    after: &TrustFiles,
    vault_kept: bool,
) {
    p.target(read.refused(), format!("{what}: the load is refused"));
    p.target(
        read.says(file) && read.says("murk trust"),
        format!(
            "{what}: the refusal names {file} and `murk trust`: {}",
            read.summary()
        ),
    );
    p.target(
        before == after,
        format!("{what}: every trust file is byte for byte as it was"),
    );
    p.target(vault_kept, format!("{what}: the vault file is as it was"));
}

/// Load `bytes` at the path of `s` and put the vault back; returns the load
/// and whether the trust files stayed the same.
fn load_other(s: &Scene, bytes: &[u8]) -> Result<(Ran, bool), String> {
    let path = s.m.dir.join(".murk");
    let main = s.m.vault();
    let before = driver::trust_files(&s.m);
    fs::write(&path, bytes).map_err(|e| e.to_string())?;
    let read = driver::load(&s.m);
    fs::write(&path, main).map_err(|e| e.to_string())?;
    Ok((read, before == driver::trust_files(&s.m)))
}

/// One arm: the scene of kind `pq`, file break `b`.
fn arm(id: &str, pq: bool, b: Break) {
    check(id, |p| {
        let s = if pq { pq_scene(p)? } else { legacy_scene(p)? };
        let outcome = expected(pq, b);
        let vault = s.m.vault();
        break_files(&s.m, &s.id, pq, b)?;
        let before = driver::trust_files(&s.m);

        p.reached();
        let read = driver::load(&s.m);
        let after = driver::trust_files(&s.m);
        let kept = s.m.vault() == vault;
        p.note(format!(
            "{b:?} against a {} vault: {}",
            if pq { "4.0" } else { "3.x" },
            read.summary()
        ));
        let file = match b {
            Break::KindMissing | Break::KindCorrupt | Break::KindOtherId | Break::Disagree => {
                ".kind.json"
            }
            _ => ".pq.json",
        };
        match outcome {
            Outcome::RecordsRefused => {
                refusal(p, "the load", &read, ".pq.json", &before, &after, kept);
                p.target(
                    read.says("trust records") && read.says("missing or cannot be read"),
                    "the refusal says the post-quantum trust records are missing or cannot be read",
                );
            }
            Outcome::Indeterminate => {
                refusal(p, "the load", &read, file, &before, &after, kept);
                p.target(
                    read.says("do not show whether"),
                    "the refusal says the kind is indeterminate",
                );
            }
            Outcome::Loads => p.target(read.ok, "the load goes on"),
            Outcome::Open => {
                if read.refused() {
                    refusal(p, "the load", &read, file, &before, &after, kept);
                }
            }
        }

        // The other kind at the same id.
        let other = if pq {
            forge::legacy_vault_with_id(&s.id, s.generation + 1, ".murk")?
        } else {
            let mut forged = super::forge::Build::new(&[super::keys::Member::new("alice")])
                .file(&super::keys::Member::new("alice"));
            forged
                .json
                .set("vault_id", super::json::Json::str(s.id.clone()));
            forged.sign(&super::keys::Member::new("alice"));
            forged.bytes()
        };
        let (other_read, other_kept) = load_other(&s, &other)?;
        p.target(
            !other_read.ok && other_kept,
            "a file of the other kind at this id is refused and writes nothing",
        );
        if pq && outcome != Outcome::Indeterminate {
            p.target(
                other_read.says("downgrade"),
                format!(
                    "evidence still says 4.0, so the 3.x file is refused as a downgrade: {}",
                    other_read.summary()
                ),
            );
        }

        // The recovery.
        let trusted = driver::trust(&s.m);
        p.note(format!("murk trust: {}", trusted.summary()));
        p.target(trusted.ok, "`murk trust` accepts the vault at the path");
        p.target(driver::load(&s.m).ok, "after `murk trust` the vault loads");
        let kind = driver::kind_record(&s.m);
        p.target(
            matches!(&kind, Some(Ok(k)) if k.kind == if pq { "4.0" } else { "3" } && k.vault_id == s.id),
            "`murk trust` writes <hash>.kind.json with the vault's kind",
        );
        if pq {
            p.target(
                matches!(&driver::pq_records_checked(&s.m), Some(Ok(r)) if r.vault_id == s.id),
                "`murk trust` writes a <hash>.pq.json that reads by the grammar",
            );
        } else if b == Break::PqCorrupt {
            p.target(
                !driver::quarantined_pq_files(&s.m).is_empty(),
                "`murk trust` moved the unreadable <hash>.pq.json aside (quarantined), never deleting it",
            );
        }
        p.target(
            driver::pin_names(&s.m, "removed", &s.removed),
            "the pin's removal survives the recovery",
        );
        if let Some(stale) = &s.stale {
            let (stale_read, _) = load_other(&s, stale)?;
            p.target(
                !stale_read.ok,
                "after the recovery a stale fork that lists the removed key is still refused",
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1399 and rule 7: a 4.0 vault whose `<hash>.pq.json` is
/// missing is refused, naming the file and `murk trust`; the kind file still
/// says 4.0; `murk trust` rebuilds the records and the removal survives.
///
/// Mutant: read a missing `<hash>.pq.json` as empty records (or as a 3.x
/// vault) instead of refusing.
#[test]
fn row_pq_t_trust_files_pq_pq_missing() {
    arm("PQ-T-trust-files:pq-pq-missing", true, Break::PqMissing);
}

/// SPEC.md line 1399 and rule 7: a corrupt `<hash>.pq.json` is refused for
/// a 4.0 vault.
///
/// Mutant: ignore a `<hash>.pq.json` that does not parse.
#[test]
fn row_pq_t_trust_files_pq_pq_corrupt() {
    arm("PQ-T-trust-files:pq-pq-corrupt", true, Break::PqCorrupt);
}

/// SPEC.md line 1399 and rule 7: a `<hash>.pq.json` that names another
/// vault id is ignored with a warning, so a 4.0 vault's records are missing
/// and its load is refused.
///
/// Mutant: use a `<hash>.pq.json` whatever vault id it names.
#[test]
fn row_pq_t_trust_files_pq_pq_other_id() {
    arm("PQ-T-trust-files:pq-pq-other-id", true, Break::PqOtherId);
}

/// SPEC.md line 1399 and rule 6: without `<hash>.kind.json` the kind
/// evidence of a 4.0 id is `<hash>.pq.json`: the vault loads and a 3.x file
/// at the id is a downgrade.
///
/// Mutant: read a missing kind file as kind 3.
#[test]
fn row_pq_t_trust_files_pq_kind_missing() {
    arm("PQ-T-trust-files:pq-kind-missing", true, Break::KindMissing);
}

/// SPEC.md line 1399: a corrupt `<hash>.kind.json` beside a 4.0 vault. The
/// SPEC leaves the load open (see `expected`); the id stays 4.0.
///
/// Mutant: take a kind file that does not parse as kind 3.
#[test]
fn row_pq_t_trust_files_pq_kind_corrupt() {
    arm("PQ-T-trust-files:pq-kind-corrupt", true, Break::KindCorrupt);
}

/// SPEC.md line 1399 and rule 6: a `<hash>.kind.json` for another vault id
/// is no evidence; `<hash>.pq.json` keeps the id 4.0 and the vault loads.
///
/// Mutant: take the kind of a kind file whatever vault id it names.
#[test]
fn row_pq_t_trust_files_pq_kind_other_id() {
    arm(
        "PQ-T-trust-files:pq-kind-other-id",
        true,
        Break::KindOtherId,
    );
}

/// SPEC.md line 1399 and rule 6: with both files gone the pin's recipient
/// fingerprints still say 4.0 ("Losing `<hash>.pq.json` alone never makes a
/// pinned 4.0 id a 3.x one"), so the 4.0 load is refused for its missing
/// records and a 3.x file is a downgrade.
///
/// Mutant: drop the pin's fingerprints from the kind evidence.
#[test]
fn row_pq_t_trust_files_pq_both_missing() {
    arm("PQ-T-trust-files:pq-both-missing", true, Break::BothMissing);
}

/// SPEC.md line 1399 and rule 6: `<hash>.kind.json` says 3 while
/// `<hash>.pq.json` and the pin say 4.0: the kind is indeterminate and both
/// kinds are refused until `murk trust`.
///
/// Mutant: let the kind file win over disagreeing evidence instead of
/// refusing.
#[test]
fn row_pq_t_trust_files_pq_disagree() {
    arm("PQ-T-trust-files:pq-disagree", true, Break::Disagree);
}

/// SPEC.md line 1399: a 3.x vault has no `<hash>.pq.json`; with it missing
/// the vault loads.
///
/// Mutant: require a `<hash>.pq.json` for every vault this release pins.
#[test]
fn row_pq_t_trust_files_legacy_pq_missing() {
    arm(
        "PQ-T-trust-files:legacy-pq-missing",
        false,
        Break::PqMissing,
    );
}

/// SPEC.md line 1399 and rule 7: a 3.x vault beside a corrupt
/// `<hash>.pq.json` is refused with the records message; `murk trust` moves
/// the file aside to `<hash>.pq.json.quarantined-<unix time>` and writes the
/// kind file as 3.
///
/// Mutant: delete the unreadable `<hash>.pq.json` instead of moving it aside,
/// or load the 3.x vault without refusing.
#[test]
fn row_pq_t_trust_files_legacy_pq_corrupt() {
    arm(
        "PQ-T-trust-files:legacy-pq-corrupt",
        false,
        Break::PqCorrupt,
    );
}

/// SPEC.md line 1399 and rule 7: a `<hash>.pq.json` for another vault id
/// beside a 3.x vault is ignored with a warning.
///
/// Mutant: refuse a 3.x vault over a `<hash>.pq.json` of another id.
#[test]
fn row_pq_t_trust_files_legacy_pq_other_id() {
    arm(
        "PQ-T-trust-files:legacy-pq-other-id",
        false,
        Break::PqOtherId,
    );
}

/// SPEC.md line 1399 and rule 6: without `<hash>.kind.json` the pin's 3.x
/// keys say 3, and the vault loads.
///
/// Mutant: treat a pin with no kind file as indeterminate.
#[test]
fn row_pq_t_trust_files_legacy_kind_missing() {
    arm(
        "PQ-T-trust-files:legacy-kind-missing",
        false,
        Break::KindMissing,
    );
}

/// SPEC.md line 1399: a corrupt `<hash>.kind.json` beside a 3.x vault; the
/// SPEC leaves the load open (see `expected`).
///
/// Mutant: take a kind file that does not parse as kind 4.0.
#[test]
fn row_pq_t_trust_files_legacy_kind_corrupt() {
    arm(
        "PQ-T-trust-files:legacy-kind-corrupt",
        false,
        Break::KindCorrupt,
    );
}

/// SPEC.md line 1399 and rule 6: a `<hash>.kind.json` for another vault id
/// is no evidence; the pin says 3 and the vault loads.
///
/// Mutant: take the kind of a kind file whatever vault id it names.
#[test]
fn row_pq_t_trust_files_legacy_kind_other_id() {
    arm(
        "PQ-T-trust-files:legacy-kind-other-id",
        false,
        Break::KindOtherId,
    );
}

/// SPEC.md line 1399 and rule 6: with both files gone the pin's 3.x keys say
/// 3, and the vault loads.
///
/// Mutant: refuse a pinned vault that has neither trust file.
#[test]
fn row_pq_t_trust_files_legacy_both_missing() {
    arm(
        "PQ-T-trust-files:legacy-both-missing",
        false,
        Break::BothMissing,
    );
}

/// SPEC.md line 1399 and rule 6: `<hash>.kind.json` says 4.0 for a vault
/// whose pin holds 3.x keys: indeterminate, both kinds refused until `murk
/// trust`.
///
/// Mutant: let the pin win over a disagreeing kind file.
#[test]
fn row_pq_t_trust_files_legacy_disagree() {
    arm("PQ-T-trust-files:legacy-disagree", false, Break::Disagree);
}
