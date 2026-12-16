// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about what a machine
//! keeps and what survives: its own removals (rule 12, lines 1294-1305), grant
//! references, and the trust files after a refusal.
//!
//! Every row builds its world through the CLI ([`super::driver`]), so today
//! it stops at `murk init --pq` and reports that it did not reach its
//! decisive step. A removal's durable state is read from the one trust file,
//! `<hash>.pq.json`: its `removed` records and its `pending_removals` (see
//! [`super::driver::PqRecords`]). The pin is only a marker.
//!
//! The own-removal rows share one scene (see `own_scene`): alice's machine
//! removes carol on a branch, consents to carol on `main` with `murk trust
//! --re-add` (so carol is neither trusted nor removed there), and a stale
//! fork that bob signed, which still lists carol, waits to be committed on
//! `main`. A removal applies on every branch (rule 10, lines 1287-1292), so a
//! stale fork is refused on `main` and also on another branch, on a detached
//! HEAD and outside git ([`super::rows_branches::in_places`]).
//!
//! What a stop leaves in the trust file follows rule 12's steps (lines
//! 1295-1304): a pending record until step 3, the removal in `removed` after
//! it. Only the running save may discard its own pending removal, and only
//! when it sees its own rename fail while it is still running; one left by a
//! save that stopped before it saw the outcome of its rename counts, whether
//! or not the rename happened (line 1300). A pending record counts as a
//! committed removal on every read, whatever vault file is at the path, and
//! fails closed when the rename did not happen: the old vault that lists the
//! key is refused. A read never writes it (line 1506: "a read never completes
//! a pending removal, it applies it"). Only the next write that holds the pin
//! lock records the removal as committed, and `murk trust --re-add` clears
//! it (line 1300).

use std::fs;

use super::driver::{self, Revoke, StopAt, pending_removal, pin_names};
use super::forge;
use super::json::Json;
use super::keys::Member;
use super::oracles;
use super::rows_branches::{
    Cause, Spot, commit_in, in_places, refused_load, refused_read, refused_save, worktree_on,
};
use super::vault4::Vault4;
use super::world::World;
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check, not_applicable};

/// Why a row that stops a save at a publish point skips in a build without
/// the stop hook.
const NEEDS_HOOK: &str = "needs test-hooks (the stop hook, to stop a save at a publish point)";

/// carol's recipient fingerprint, the member every scene here removes.
fn carol_fp(w: &World) -> String {
    w.key("carol").recipient_fp().to_string()
}

// ── Targets the rows share ──

/// Whether the trust file of `m` holds a removal record for `fp`.
fn removed_in(m: &Machine, fp: &str) -> bool {
    driver::pq_records(m).is_some_and(|r| r.removed.iter().any(|k| k == fp))
}

/// The removal of `fp` counts on `m` (SPEC.md line 1300: "A pending removal
/// counts as a committed removal on every read"): the trust file holds a
/// removal record or a pending one.
fn target_counted(p: &mut Probe, m: &Machine, fp: &str, when: &str) {
    p.target(
        driver::pq_records(m).is_some_and(|r| r.counts_removed(fp)),
        format!("{when}: the trust file holds a removal or a pending removal of carol"),
    );
}

/// The removal of `fp` is committed on `m` (SPEC.md rule 12, step 3, line
/// 1297): the trust file's `removed` holds it and no pending record is left.
fn target_committed(p: &mut Probe, m: &Machine, fp: &str, when: &str) {
    p.target(
        removed_in(m, fp),
        format!("{when}: the trust file's `removed` holds carol"),
    );
    p.target(
        !pending_removal(m, fp),
        format!("{when}: the trust file holds no pending removal of carol"),
    );
}

// ── The own-removal scene ──

/// bob saves ten times on a branch cut from `main`: a genuine fork, signed by
/// a trusted member, that still lists carol and is numbered well above what
/// one revoke makes. Control: carol's machine, which holds no removal, loads
/// it.
fn stale_fork(p: &Probe, w: &World) -> Result<Vec<u8>, String> {
    let (bob, carol) = (w.m("bob"), w.m("carol"));
    let c = carol_fp(w);
    let base = Vault4::parse(&bob.vault())?.generation();
    w.branch("bob", "stale")?;
    for i in 1..=10 {
        driver::add(bob, &format!("F{i}"), "fork", None).need("bob saves on the stale branch")?;
    }
    w.commit("bob", "stale fork")?;
    let stale = bob.vault();
    let fork = Vault4::parse(&stale)?;
    let signed_by_bob = fork
        .sig()
        .is_some_and(|(signer, _, _)| signer == w.key("bob").recipient_fp().to_string());
    p.require(signed_by_bob, "bob signed the stale fork")?;
    p.require(
        fork.recipient_fps().contains(&c),
        "the stale fork still lists carol",
    )?;
    p.require(
        fork.generation() >= base + 10,
        "the stale fork is numbered well above one revoke",
    )?;
    w.put("carol", &stale)?;
    p.require(
        driver::load(carol).ok,
        "carol's machine, which holds no removal, loads the stale fork",
    )?;
    Ok(stale)
}

/// What the rows about this machine's own removals share (SPEC.md lines
/// 1287-1305 and 1472).
struct Own {
    w: World,
    /// carol's recipient fingerprint.
    c: String,
    /// The vault `main` holds before alice's revoke: what a restore brings
    /// back.
    old: Vec<u8>,
    /// bob's stale fork.
    stale: Vec<u8>,
}

impl Own {
    fn alice(&self) -> &Machine {
        self.w.m("alice")
    }

    /// A repo writer commits the stale fork on `main`, over whatever the
    /// working tree holds (and without the new vault a save stopped before its
    /// rename left staged beside the real one).
    fn plant(&self) -> Result<(), String> {
        drop_staged(self.alice());
        self.w.put("alice", &self.stale)?;
        self.w.commit("alice", "stale fork on main").map(|_| ())
    }
}

/// The publish points of rule 12 in the order a save reaches them, the stop
/// before the rename included (`StopAt::ALL` leaves it out: it leaves the same
/// trust file as a stop after step 1, and a staged new vault).
const STOPS: [StopAt; 5] = [
    StopAt::PendingRemoval,
    StopAt::BeforeRename,
    StopAt::Rename,
    StopAt::PqJson,
    StopAt::Pin,
];

/// Whether a save stopped after `at` had renamed the new vault into place
/// (step 2).
fn renamed_at(at: StopAt) -> bool {
    matches!(at, StopAt::Rename | StopAt::PqJson | StopAt::Pin)
}

/// Whether a save stopped after `at` left its pending record in the trust file
/// (written at step 1, replaced at step 3).
fn pending_at(at: StopAt) -> bool {
    matches!(
        at,
        StopAt::PendingRemoval | StopAt::BeforeRename | StopAt::Rename
    )
}

/// Remove the staged new vault (`.tmp…`) a save stopped before its rename
/// leaves beside the vault file, so that a later `git add -A` does not take it.
fn drop_staged(m: &Machine) {
    if let Ok(dir) = fs::read_dir(&m.dir) {
        for entry in dir.flatten() {
            if entry.file_name().to_string_lossy().starts_with(".tmp") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// alice's revoke of carol on the branch she has checked out, stopped after
/// `at` (the stop hook); a setup requirement that it stopped.
fn stop_revoke(p: &Probe, s: &Own, at: StopAt) -> Result<(), String> {
    let ran = driver::revoke_stopped(s.alice(), &s.c, at);
    p.require(
        ran.stopped(),
        format!("the revoke stopped after {}: {}", at.name(), ran.summary()),
    )
}

/// alice, bob and carol share a vault. alice's machine revokes carol on the
/// branch `revoke-c`, so it records the removal there. Back on `main`, whose
/// vault still lists carol, `murk trust --re-add` consents to carol: the
/// vault is not written and carol is neither trusted nor removed on alice's
/// machine, and none of her removals is pending (SPEC.md line 1472).
fn own_scene(p: &Probe) -> Result<Own, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let alice = w.m("alice");
    let c = carol_fp(&w);
    let old = alice.vault();
    let stale = stale_fork(p, &w)?;
    w.branch("alice", "revoke-c")?;
    driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol on revoke-c")?;
    w.commit("alice", "revoke carol")?;
    w.checkout("alice", "main")?;
    p.require(
        alice.vault() == old,
        "main's vault, which lists carol, is back in alice's tree",
    )?;
    p.require(
        removed_in(alice, &c),
        "alice's machine recorded the removal made on revoke-c in the trust file",
    )?;
    driver::trust_re_add(alice, &c).need("alice consents to carol on main")?;
    p.require(alice.vault() == old, "the consent writes no vault")?;
    p.require(
        !driver::pq_records(alice).is_some_and(|r| r.counts_removed(&c))
            && !pin_names(alice, "trusted", &c),
        "carol is neither trusted nor removed on alice's machine, and none of her removals is pending",
    )?;
    Ok(Own { w, c, old, stale })
}

/// SPEC.md line 1472, **Own removals**: "After a consent-only `murk trust
/// --re-add C` (the vault does not list `C`, so `C` is neither trusted nor
/// removed here), this machine's own `circle revoke C` records the removal,
/// and a stale fork signed by a trusted signer that still lists `C`, numbered
/// above the mark, is refused on every branch." Also rule 12, line 1294: "A
/// removal made by this machine's own save is recorded in `removed`, whether
/// or not the key was in the trusted set". Rule 10, line 1288: a vault that
/// lists the key "is refused on every branch, a detached HEAD and outside
/// git, whatever branch the removal was recorded on".
///
/// The scene is `own_scene`. alice then revokes carol again, this time on
/// `main`, and a repo writer commits bob's stale fork there. The decisive
/// step is the load of the stale fork on `main`, then on another branch cut
/// at the same commit, on a detached HEAD and outside git; a control shows
/// that carol's machine, which holds no removal, loads the same file. Each
/// refusal names `murk trust --re-add` and leaves the vault file and the
/// trust files as they were, and a save on `main` writes nothing.
///
/// Mutant: record an own removal only for a key this machine trusts (the 3.0
/// `dropped` computation in `replace_trusted`), or scope the removal to the
/// branch of the save.
#[test]
fn row_pq_t_own_removals() {
    check("PQ-T-own-removals", |p| {
        let s = own_scene(p)?;
        let alice = s.alice();
        driver::revoke(alice, &s.c, &Revoke::default()).need("alice revokes carol on main")?;
        s.w.commit("alice", "revoke carol on main")?;
        p.require(
            !s.w.vault("alice")?.recipient_fps().contains(&s.c),
            "main's vault no longer lists carol",
        )?;
        let recorded = removed_in(alice, &s.c) && !pending_removal(alice, &s.c);
        s.plant()?;

        p.reached();
        p.target(
            recorded,
            "alice's own revoke recorded carol's removal in the trust file's `removed`, with no pending record left",
        );
        refused_load(p, alice, "the stale fork on main", Cause::Listed);
        in_places(
            &s.w,
            "alice",
            &[Spot::OtherBranch, Spot::Detached, Spot::OutsideGit],
            |spot, view| {
                let what = format!("the stale fork {}", spot.label());
                refused_load(p, view, &what, Cause::Listed);
                Ok(())
            },
        )?;
        refused_save(p, alice, "the stale fork on main");
        Ok(())
    });
}

/// One arm of SPEC.md line 1472: the same scene as [`row_pq_t_own_removals`],
/// but alice's revoke on `main` is stopped after publish point `at` (the stop
/// hook), and a repo writer commits the stale fork after the first read. "The
/// same holds when the save stops after writing the pending removal, after
/// the vault rename, after the committed trust-file write and after the
/// marker write." Rule 12 (lines 1301-1304): after step 1 "a pending record
/// and the old vault file; every read applies the removal", after step 2 "the
/// new vault file and a pending record; every read applies the removal", after
/// step 3 "the removal is recorded".
///
/// The arm checks what the stop left in the trust file (a pending record until
/// step 3, the record in `removed` after it); that the first read, of the
/// vault the stop left at the path, refuses the old vault that lists carol
/// (the removal fails closed when the rename did not happen) and changes no
/// trust file, or loads the new one; that the stale fork is then refused on
/// `main`, on another branch, on a detached HEAD and outside git, with the
/// removal counted throughout; and that `murk trust --re-add` clears the
/// removal, so that the stale fork loads.
fn stop_arm(id: &str, at: StopAt) {
    if !cfg!(feature = "test-hooks") {
        not_applicable(id, NEEDS_HOOK);
        return;
    }
    check(id, |p| {
        let s = own_scene(p)?;
        let alice = s.alice();
        stop_revoke(p, &s, at)?;
        let renamed = renamed_at(at);
        let pending = pending_removal(alice, &s.c);
        let recorded = removed_in(alice, &s.c);
        p.require(
            (alice.vault() != s.old) == renamed,
            format!(
                "the stop after {} left the {} vault file at the path",
                at.name(),
                if renamed { "new" } else { "old" }
            ),
        )?;

        p.reached();
        p.target(
            pending == pending_at(at) && recorded == !pending_at(at),
            format!(
                "the stop after {} left carol's removal pending until step 3 and in `removed` after it",
                at.name()
            ),
        );
        // the first read, over the vault the stop left at the path
        let first = format!("the stop after {}: the vault at the path", at.name());
        if renamed {
            let read = driver::load(alice);
            p.note(format!("{first}: {}", read.summary()));
            p.target(
                read.ok,
                format!("{first}, the new vault that does not list carol, loads"),
            );
        } else {
            refused_load(
                p,
                alice,
                &format!(
                    "{first}, the old vault that lists carol (the rename did not happen, so the removal fails closed)"
                ),
                Cause::RolledBack,
            );
        }
        target_counted(p, alice, &s.c, "after the first read");
        s.plant()?;
        refused_load(p, alice, "the stale fork on main", Cause::Listed);
        target_counted(p, alice, &s.c, "after the stale fork's refusal");
        in_places(
            &s.w,
            "alice",
            &[Spot::OtherBranch, Spot::Detached, Spot::OutsideGit],
            |spot, view| {
                let what = format!("the stale fork {}", spot.label());
                refused_load(p, view, &what, Cause::Listed);
                Ok(())
            },
        )?;
        // a deliberate re-add clears the removal, pending or committed
        let re_add = driver::trust_re_add(alice, &s.c);
        p.note(format!("murk trust --re-add: {}", re_add.summary()));
        p.target(
            re_add.ok,
            format!(
                "after the stop after {}, `murk trust --re-add` of carol succeeds",
                at.name()
            ),
        );
        p.target(
            !driver::pq_records(alice).is_some_and(|r| r.counts_removed(&s.c)),
            "after `murk trust --re-add` the trust file holds neither a removal nor a pending removal of carol",
        );
        let read = driver::load(alice);
        p.note(format!(
            "the stale fork after the re-add: {}",
            read.summary()
        ));
        p.target(
            read.ok,
            "after `murk trust --re-add` the stale fork, which lists carol, loads",
        );
        Ok(())
    });
}

/// SPEC.md line 1300: "A pending removal left by a save that stopped before it
/// saw the outcome of its rename counts, whether or not the rename happened ...
/// Such a removal fails closed when the rename did not happen, and `murk trust
/// --re-add` clears it." The hook's `before-rename` point (the new vault staged
/// and not renamed) leaves the pending record and the old vault file, with the
/// staged vault beside it.
///
/// The first read is of the old vault at the path, which lists carol: it is
/// refused (the removal fails closed), counts the removal and changes no trust
/// file. Then a repo writer commits the stale fork on `main`, which is refused
/// on `main`, on another branch, on a detached HEAD and outside git; and `murk
/// trust --re-add` clears the removal, so that the stale fork loads.
///
/// Mutant: discard a pending removal on the next read when the old vault is at
/// the path and a staged vault sits beside it (take the stop for a rename that
/// failed in a running save), or let the removal fail open when the rename did
/// not happen.
#[test]
fn row_pq_t_own_removals_stop_before_rename() {
    stop_arm("PQ-T-own-removals:stop-before-rename", StopAt::BeforeRename);
}

/// SPEC.md line 1302: "after step 1, before step 2: a pending record and the
/// old vault file; every read applies the removal, and the next write records
/// it (it stands until `murk trust --re-add`)". The vault file is still the
/// old one, which lists carol, when a repo writer commits the stale fork over
/// it.
///
/// Mutant: in the read that judges a removal, skip a pending record whose
/// vault file at the path still lists the key (infer that the rename did not
/// happen).
#[test]
fn row_pq_t_own_removals_stop_pending_removal() {
    stop_arm(
        "PQ-T-own-removals:stop-pending-removal",
        StopAt::PendingRemoval,
    );
}

/// SPEC.md line 1303: "after step 2, before step 3: the new vault file and a
/// pending record; every read applies the removal, so a stale fork that lists
/// the key is refused on every branch from the first load on".
///
/// Mutant: count a pending removal only when the vault file at the path
/// carries the record's generation (so a stale fork at the path leaves it
/// uncounted).
#[test]
fn row_pq_t_own_removals_stop_rename() {
    stop_arm("PQ-T-own-removals:stop-rename", StopAt::Rename);
}

/// SPEC.md lines 1297 and 1304: step 3 writes the trust file "with the removal
/// committed (in `removed`, with the save's pairs, epochs and marks) and the
/// pending record gone, one atomic replace", and "after step 3: the removal
/// is recorded; a stale marker is rewritten by the next write". The save
/// stops before the marker: the removal is in `removed` and nothing is
/// pending.
///
/// Mutant: write the removal in step 3 and keep the pending record, or write
/// the step 3 trust file without the removal.
#[test]
fn row_pq_t_own_removals_stop_pq_json() {
    stop_arm("PQ-T-own-removals:stop-pq-json", StopAt::PqJson);
}

/// SPEC.md line 1472: the save "stops ... after the marker write"; every step
/// has run, the removal is in `removed` and nothing is pending.
///
/// Mutant: drop the trust file's removal record on the first read after the
/// marker is written (treat the marker as the end of the removal).
#[test]
fn row_pq_t_own_removals_stop_pin() {
    stop_arm("PQ-T-own-removals:stop-pin", StopAt::Pin);
}

/// SPEC.md line 1472: "when the next command runs in another worktree of the
/// repository, on the same branch or another", and property 9 (line 1535): the
/// removal "survives a stop at every point of the save, in this worktree and
/// in any other worktree that runs next". Two kinds of second worktree of
/// alice's repository, both sharing her `HOME` and so the trust files:
///
/// - on another branch: it has bob's stale fork checked out on its own branch;
///   a control shows that, before the revoke, the stale fork loads there (the
///   removal is not recorded yet);
/// - on the same branch: a worktree with `main` checked out too (`git worktree
///   add --force`), where a repo writer commits the stale fork after the stop.
///
/// alice's revoke on `main` is stopped after each publish point in turn, and
/// the next command, a load in the other worktree, finds the pending removal or
/// the record, counts it and refuses the stale fork, changing no trust file.
///
/// Mutant: key the pending removal by worktree (or read it only in the
/// worktree that wrote it).
#[test]
fn row_pq_t_own_removals_worktree() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-T-own-removals:worktree", NEEDS_HOOK);
        return;
    }
    check("PQ-T-own-removals:worktree", |p| {
        for at in STOPS {
            for same in [false, true] {
                let s = own_scene(p)?;
                let alice = s.alice();
                let place = if same {
                    "on the same branch"
                } else {
                    "on another branch"
                };
                let other = if same {
                    let tree = s.w.root.path().join("alice-wt-same");
                    worktree_on(&s.w, "alice", &tree, "main")?
                } else {
                    s.w.push("bob")?;
                    s.w.fetch("alice")?;
                    let tree = s.w.root.path().join("alice-wt-other");
                    let other = s.w.worktree("alice", &tree, "fork", "origin/stale")?;
                    p.require(
                        driver::load(&other).ok,
                        "before the revoke, the stale fork loads in alice's other worktree",
                    )?;
                    other
                };
                stop_revoke(p, &s, at)?;
                if same {
                    commit_in(&other, &s.stale, "stale fork on main")?;
                }

                p.reached();
                let what = format!(
                    "stop after {}: the stale fork in the other worktree, {place}",
                    at.name()
                );
                refused_load(p, &other, &what, Cause::Listed);
                target_counted(p, alice, &s.c, &what);
            }
        }
        Ok(())
    });
}

/// How the old vault bytes come back at the path after a stop.
#[derive(Clone, Copy)]
enum Back {
    /// `git restore .murk`.
    Restore,
    /// The user commits the new vault and checks out a revision whose vault
    /// equals the old bytes.
    Checkout,
}

/// The arms of SPEC.md line 1472: "It holds when, after a stop following the
/// rename, the old vault bytes are back at the path before the next read: by
/// `git restore`, and after the user commits the new vault and checks out a
/// revision whose vault equals the old bytes." Rule 12 (line 1300): "murk
/// never infers from the bytes at the path that a rename did not happen."
/// The loop is over the stops that follow the rename.
///
/// The decisive step is the first read, over the old bytes, which list carol
/// at a generation below the removal: it is refused as rolled back, counts the
/// removal and changes no trust file. Then a repo writer commits the stale
/// fork on `main`, and that is refused too.
fn back_arm(id: &str, back: Back) {
    if !cfg!(feature = "test-hooks") {
        not_applicable(id, NEEDS_HOOK);
        return;
    }
    check(id, |p| {
        for at in [StopAt::Rename, StopAt::PqJson, StopAt::Pin] {
            let s = own_scene(p)?;
            let alice = s.alice();
            let ran = driver::revoke_stopped(alice, &s.c, at);
            p.require(
                ran.stopped(),
                format!("the revoke stopped after {}: {}", at.name(), ran.summary()),
            )?;
            match back {
                Back::Restore => {
                    s.w.git("alice", &["restore", ".murk"])?;
                }
                Back::Checkout => {
                    s.w.commit("alice", "revoke carol: the new vault")?;
                    s.w.checkout("alice", "HEAD~1")?;
                }
            }
            p.require(
                alice.vault() == s.old,
                format!(
                    "after the stop after {}, the old vault bytes are back at the path",
                    at.name()
                ),
            )?;

            p.reached();
            let first = format!(
                "stop after {}: the first read, over the old vault bytes",
                at.name()
            );
            refused_load(p, alice, &first, Cause::RolledBack);
            target_counted(p, alice, &s.c, &first);
            if matches!(back, Back::Checkout) {
                s.w.checkout("alice", "main")?;
            }
            s.plant()?;
            refused_load(
                p,
                alice,
                &format!("stop after {}: the stale fork on main", at.name()),
                Cause::Listed,
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1472, the old bytes back by `git restore` after a stop that
/// followed the rename.
///
/// Mutant: when the next read finds a pending removal and the vault file at
/// the path equals the bytes the save started from, treat the rename as
/// failed and discard the record.
#[test]
fn row_pq_t_own_removals_restore() {
    back_arm("PQ-T-own-removals:restore", Back::Restore);
}

/// SPEC.md line 1472, the old bytes back because the user committed the new
/// vault and checked out a revision whose vault equals the old bytes.
///
/// Mutant: when the next read finds a pending removal and the vault at the
/// path is not the new vault, discard the record.
#[test]
fn row_pq_t_own_removals_checkout() {
    back_arm("PQ-T-own-removals:checkout", Back::Checkout);
}

/// Set the permission bits of `path` (a directory of alice's trust files).
#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
}

/// SPEC.md line 1300: "A pending removal counts as a committed removal on
/// every read: every load, merge, `murk trust` and `murk diff`, in any
/// worktree, under `MURK_NO_SIGNER_PIN`, with a read-only home or pin
/// directory, judges the key as recorded in `removed` ... Writing the record
/// as committed and clearing the pending entry is only cleanup, done by the
/// next write that holds the pin lock, from the record alone ... A read never
/// writes it and never refuses because it cannot." Line 1472: "A restored old
/// vault that lists a pending-removed key is refused on a read under
/// `MURK_NO_SIGNER_PIN` and on a read with a read-only home directory, which
/// leave the trust file unchanged; the next write with the lock records the
/// removal as committed." Line 1506: "a read never completes a pending
/// removal, it applies it".
///
/// The scene is `own_scene`, and alice's revoke on `main` is stopped after the
/// pending removal, before the rename and after the rename; the old vault
/// bytes are at the path (restored with `git restore` after the third). Each
/// read that follows lists carol and is refused: a plain load, a load under
/// `MURK_NO_SIGNER_PIN` and a load with the pin directory read-only. None
/// changes a trust file, and the pending record is still there after all of
/// them. Then alice saves on `revoke-c`, whose vault does not list carol: that
/// write holds the lock and records the removal as committed, with no pending
/// record left.
///
/// Mutant: let a read complete a pending removal (write `removed` and clear
/// the pending record), or stop applying it when the read cannot write (under
/// `MURK_NO_SIGNER_PIN` or with a read-only pin directory).
#[test]
fn row_pq_t_own_removals_read_applies() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-T-own-removals:read-applies", NEEDS_HOOK);
        return;
    }
    check("PQ-T-own-removals:read-applies", |p| {
        for at in [StopAt::PendingRemoval, StopAt::BeforeRename, StopAt::Rename] {
            let s = own_scene(p)?;
            let alice = s.alice();
            stop_revoke(p, &s, at)?;
            s.w.git("alice", &["restore", ".murk"])?;
            p.require(
                alice.vault() == s.old,
                "the old vault bytes are at the path",
            )?;
            p.require(
                pending_removal(alice, &s.c) && !removed_in(alice, &s.c),
                "the trust file holds carol's pending removal and no record in `removed`",
            )?;
            let stop = format!("stop after {}", at.name());

            p.reached();
            refused_load(
                p,
                alice,
                &format!("{stop}: a plain load of the old vault"),
                Cause::RolledBack,
            );
            refused_read(
                p,
                alice,
                &format!("{stop}: a load under MURK_NO_SIGNER_PIN"),
                Cause::RolledBack,
                || driver::murk_env(alice, &["export", "--json"], &[("MURK_NO_SIGNER_PIN", "1")]),
            );
            #[cfg(unix)]
            {
                let dir = driver::pin_dir(alice);
                set_mode(&dir, 0o555)?;
                refused_load(
                    p,
                    alice,
                    &format!("{stop}: a load with a read-only pin directory"),
                    Cause::RolledBack,
                );
                set_mode(&dir, 0o755)?;
            }
            p.target(
                pending_removal(alice, &s.c) && !removed_in(alice, &s.c),
                format!(
                    "{stop}: after the reads the pending record is as it was, a read never completes it"
                ),
            );
            s.w.git("alice", &["checkout", "-q", "-f", "revoke-c"])?;
            let save = driver::add(alice, "NEXT", "next", None);
            p.note(format!("{stop}: a save on revoke-c: {}", save.summary()));
            p.target(
                save.ok,
                format!("{stop}: a save on revoke-c, whose vault does not list carol, succeeds"),
            );
            target_committed(p, alice, &s.c, &format!("{stop}: after that write"));
        }
        Ok(())
    });
}

/// SPEC.md rule 12: "While the trust file holds a pending removal, a load is
/// judged under the lock as any load is and records nothing", and "only a
/// write that holds the lock" completes it. alice's revoke of carol on
/// `main` stops after its rename (step 2): the new vault, which no longer
/// lists carol and is numbered above every vault alice's machine accepted,
/// is at the path, and the trust file holds the pending removal. A load of
/// that vault is current, so without the pending record it would record its
/// marks, epochs and groups. It loads, and leaves every trust file byte for
/// byte as it was, the pending record included. Then a save on `main` holds
/// the lock and records the removal as committed.
///
/// Mutant: let a load record a current vault while the trust file holds a
/// pending removal.
#[test]
fn row_pq_t_own_removals_load_records_nothing() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-T-own-removals:load-records-nothing", NEEDS_HOOK);
        return;
    }
    check("PQ-T-own-removals:load-records-nothing", |p| {
        let s = own_scene(p)?;
        let alice = s.alice();
        stop_revoke(p, &s, StopAt::Rename)?;
        let new = Vault4::parse(&alice.vault())?;
        p.require(
            !new.recipient_fps().contains(&s.c),
            "the revoke's new vault, without carol, is at the path",
        )?;
        p.require(
            pending_removal(alice, &s.c) && !removed_in(alice, &s.c),
            "the trust file holds carol's pending removal and no record in `removed`",
        )?;
        let before = driver::trust_files(alice);

        p.reached();
        let load = driver::load(alice);
        p.note(format!("the load of the new vault: {}", load.summary()));
        p.target(load.ok, "the load of the revoke's new vault succeeds");
        let moved = oracles::p9_unchanged(&before, &driver::trust_files(alice), "the load");
        p.target(
            moved.is_empty(),
            format!("the load records nothing while the removal is pending: {moved:?}"),
        );
        let save = driver::add(alice, "NEXT", "next", None);
        p.note(format!("a save on main: {}", save.summary()));
        p.target(save.ok, "the next save on main succeeds");
        target_committed(p, alice, &s.c, "after that save");
        Ok(())
    });
}

/// SPEC.md line 1472: "A pending removal from a save that stopped before its
/// rename counts too, and `murk trust --re-add C` clears it." Rule 12 (line
/// 1300): "A pending removal left by a save that stopped before it saw the
/// outcome of its rename counts, whether or not the rename happened ... Such a
/// removal fails closed when the rename did not happen, and `murk trust
/// --re-add` clears it." The revoke stops after the pending removal, before
/// the rename and after it; the decisive step is `murk trust --re-add` as the
/// first read, which must clear the pending removal, so that the stale fork
/// loads again.
///
/// Mutant: `murk trust --re-add` clears only the committed `removed` record,
/// leaving the pending record to restore it.
#[test]
fn row_pq_t_own_removals_readd_clears_pending() {
    if !cfg!(feature = "test-hooks") {
        not_applicable("PQ-T-own-removals:readd-clears-pending", NEEDS_HOOK);
        return;
    }
    check("PQ-T-own-removals:readd-clears-pending", |p| {
        for at in [StopAt::PendingRemoval, StopAt::BeforeRename, StopAt::Rename] {
            let s = own_scene(p)?;
            let alice = s.alice();
            stop_revoke(p, &s, at)?;
            p.require(
                pending_removal(alice, &s.c),
                format!(
                    "the stop after {} left carol's pending removal in the trust file",
                    at.name()
                ),
            )?;
            let stop = format!("stop after {}", at.name());

            p.reached();
            let re_add = driver::trust_re_add(alice, &s.c);
            p.note(format!("{stop}: murk trust --re-add: {}", re_add.summary()));
            p.target(
                re_add.ok,
                format!("{stop}: murk trust --re-add of carol succeeds over a pending removal"),
            );
            p.target(
                !pending_removal(alice, &s.c),
                format!("{stop}: the trust file holds no pending removal of carol"),
            );
            p.target(
                !removed_in(alice, &s.c),
                format!("{stop}: the trust file no longer records carol as removed"),
            );
            let planted = s.plant();
            let read = driver::load(alice);
            p.note(format!(
                "{stop}: the stale fork after the re-add: {}",
                read.summary()
            ));
            p.target(
                planted.is_ok() && read.ok,
                format!(
                    "{stop}: the stale fork, which lists carol, loads once the removal is cleared"
                ),
            );
        }
        Ok(())
    });
}

// ── References: grants ──

/// alice and bob share a vault holding the shared value `DB`; alice mints the
/// grant `name` on it into its key file, commits and pushes, and bob pulls.
fn grant_scene(w: &World, name: &str) -> Result<Member, String> {
    let alice = w.m("alice");
    driver::grant(alice, name, &["DB"], &w.grant_file(name), false)
        .need(&format!("alice mints {name}"))?;
    w.commit_push("alice", &format!("grant {name}"))?;
    w.pull("bob")?;
    w.grant_key(name)
        .ok_or_else(|| format!("the key file of {name} holds a post-quantum key"))
}

/// SPEC.md line 1493, **References**: "`agent revoke`, `agent grant --renew`
/// and the reload after each succeed". Property 10 (line 1536): "A grant
/// revoke publishes and reloads". Historical references are checked by type
/// only (line 994): `revoked_grants` names a key that is no longer a
/// recipient, and a load must not read that as a dangling live reference.
///
/// alice mints `ci`, revokes it, then mints `ci2` and renews it. After each
/// step the vault passes `oracles::p10_references`, alice and bob reload it,
/// and the revoked and renewed keys are `revoked_grants` keys.
///
/// Mutant: validate the keys of `revoked_grants` as live references (a
/// current recipient) in load-time validation.
#[test]
fn row_pq_t_references() {
    check("PQ-T-references", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, bob, a_key) = (w.m("alice"), w.m("bob"), w.key("alice"));
        driver::add(alice, "DB", "db-shared", None).need("alice stores a shared value")?;
        let g1 = grant_scene(&w, "ci")?;
        let g1_fp = g1.recipient_fp().to_string();
        let live = w.vault("alice")?;
        let live_meta = live.meta(&a_key).ok_or("alice reads the meta")?;
        p.require(
            driver::grant_load(alice, &w.grant_file("ci"))
                .values()
                .contains_key("DB"),
            "ci loads its value",
        )?;
        p.require(
            driver::load(bob).ok,
            "bob loads the vault with a live grant",
        )?;
        p.require(
            oracles::p10_references(&live, &live_meta).is_empty(),
            "a vault with a live grant passes the reference rules",
        )?;

        p.reached();
        let revoke = driver::grant_revoke(alice, "ci");
        let reload = driver::load(alice);
        let revoked = w.vault("alice").ok();
        let meta = revoked.as_ref().and_then(|v| v.meta(&a_key));
        p.target(
            revoke.ok,
            format!("agent revoke succeeds: {}", revoke.summary()),
        );
        p.target(
            reload.ok,
            format!("the reload after the revoke succeeds: {}", reload.summary()),
        );
        p.target(
            meta.as_ref()
                .is_some_and(|m| m.revoked_grants.contains(&g1_fp)),
            "the revoked grant's key is a `revoked_grants` key",
        );
        p.target(
            revoked.as_ref().zip(meta.as_ref()).is_some_and(|(v, m)| {
                !v.recipient_fps().contains(&g1_fp) && oracles::p10_references(v, m).is_empty()
            }),
            "the revoked key is no longer a recipient, and the vault passes the reference rules",
        );
        let shared = w
            .commit_push("alice", "revoke ci")
            .and_then(|()| w.pull("bob"));
        p.target(
            shared.is_ok() && driver::load(bob).ok,
            "bob loads the vault that records the revocation",
        );

        let g2 = grant_scene(&w, "ci2")?;
        let g2_fp = g2.recipient_fp().to_string();
        let renewed_file = w.grant_file("ci2-renewed");
        let renew = driver::grant(alice, "ci2", &["DB"], &renewed_file, true);
        let reload = driver::load(alice);
        let renewed = w.vault("alice").ok();
        let meta = renewed.as_ref().and_then(|v| v.meta(&a_key));
        let g3_fp = w
            .grant_key("ci2-renewed")
            .map(|g| g.recipient_fp().to_string());
        p.target(
            renew.ok,
            format!("agent grant --renew succeeds: {}", renew.summary()),
        );
        p.target(
            reload.ok,
            format!(
                "the reload after the renewal succeeds: {}",
                reload.summary()
            ),
        );
        p.target(
            meta.as_ref().is_some_and(|m| {
                m.revoked_grants.contains(&g1_fp) && m.revoked_grants.contains(&g2_fp)
            }),
            "the old key of the renewal and the earlier revoked key are both `revoked_grants` keys",
        );
        p.target(
            renewed.as_ref().zip(meta.as_ref()).is_some_and(|(v, m)| {
                oracles::p10_references(v, m).is_empty()
                    && g3_fp.as_ref().is_some_and(|fp| *fp != g2_fp && v.recipient_fps().contains(fp))
            }),
            "the renewed grant has a new key that is a recipient, and the vault passes the reference rules",
        );
        p.target(
            driver::grant_load(alice, &renewed_file)
                .values()
                .contains_key("DB"),
            "the renewed grant loads its value",
        );
        let shared = w
            .commit_push("alice", "renew ci2")
            .and_then(|()| w.pull("bob"));
        p.target(
            shared.is_ok() && driver::load(bob).ok,
            "bob loads the vault that records the renewal",
        );
        Ok(())
    });
}

/// A member's own code puts the old grant back: `old`, the vault while the
/// grant was live, renumbered to `generation` (so it is no fork of anything
/// accepted) and signed by `forger`. With `tombstone`, the revocation ids are
/// back in the meta too; without it the vault carries no `revoked_grants` at
/// all, so only a machine's own record can refuse it.
fn forged_grant(
    old: &Vault4,
    forger: &Member,
    generation: u64,
    tombstone: Option<&serde_json::Value>,
) -> Result<Vec<u8>, String> {
    let mut v = old.clone();
    v.json.set("generation", Json::num(generation));
    match tombstone {
        Some(ids) => forge::edit_meta(&mut v, forger, |meta| meta["revoked_grants"] = ids.clone())?,
        None => v.sign(forger),
    }
    Ok(v.bytes())
}

/// SPEC.md line 1493: "the revoked grant's tombstone still refuses a vault
/// that lists it as a live grant". 3.0 rule 10 (line 498): "A vault that
/// holds a grant record (with its recipient entry) or an `agents` entry for a
/// tombstoned key is refused on a current load, by `murk trust`, …. Plain
/// `murk trust` does not accept them." A malicious trusted member (bob)
/// writes the old vault back, numbered above the revoke and signed with his
/// own key: once with the revocation ids in the meta, once with none (only
/// alice's machine remembers them). A control shows that bob's machine,
/// which never saw the revocation, loads the second one.
///
/// Mutant: judge a grant record against the vault's own `revoked_grants`
/// only, not the trust file's `revoked_grants_seen`.
#[test]
fn row_pq_t_references_tombstone() {
    check("PQ-T-references:tombstone", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        let (a_key, b_key) = (w.key("alice"), w.key("bob"));
        driver::add(alice, "DB", "db-shared", None).need("alice stores a shared value")?;
        let g = grant_scene(&w, "ci")?;
        let g_fp = g.recipient_fp().to_string();
        let old = w.vault("alice")?;
        driver::grant_revoke(alice, "ci").need("alice revokes ci")?;
        let post = w.vault("alice")?;
        let post_bytes = alice.vault();
        let meta = post.meta(&a_key).ok_or("alice reads the meta")?;
        p.require(
            meta.revoked_grants.contains(&g_fp),
            "the vault carries the tombstone",
        )?;
        let generation = post.generation() + 5;
        let with_ids = forged_grant(&old, &b_key, generation, Some(&meta.raw["revoked_grants"]))?;
        let without = forged_grant(&old, &b_key, generation, None)?;
        w.put("bob", &without)?;
        p.require(
            driver::load(bob).ok,
            "bob's machine, which never saw the revocation, loads the old grant put back",
        )?;
        w.put("alice", &post_bytes)?;

        p.reached();
        for (what, bytes) in [
            ("with the revocation ids kept", &with_ids),
            ("with no revocation ids", &without),
        ] {
            w.put("alice", bytes)?;
            let before = driver::trust_files(alice);
            let load = driver::load(alice);
            let trust = driver::trust(alice);
            let moved = oracles::p9_unchanged(&before, &driver::trust_files(alice), what);
            p.note(format!(
                "{what}: load: {} / trust: {}",
                load.summary(),
                trust.summary()
            ));
            p.target(
                load.refused() && load.says("revoked"),
                format!("a load refuses the old grant put back ({what}) as a revoked grant"),
            );
            p.target(
                trust.refused(),
                format!("`murk trust` does not accept it ({what})"),
            );
            p.target(
                moved.is_empty(),
                format!("the refusals leave the trust files byte for byte as they were ({what}): {moved:?}"),
            );
            p.target(
                alice.vault() == bytes.as_slice(),
                format!("the vault file is as it was ({what})"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1493: "`murk trust --re-add` of a revoked grant writes
/// nothing, and the next save drops only the re-admitted ids." Rule 11 (line
/// 1293): "`murk trust --re-add` of a revoked grant … records the re-admission
/// on this machine and re-signs nothing. The next save or keyed merge writes
/// `revoked_grants` without the re-admitted ids. It never clears another id
/// and never makes the key an operator." alice revokes `ci` and `ci2`,
/// re-adds `ci`'s key, and saves: the meta then has no `ci` key, the same ids
/// for `ci2`, and `ci`'s key is still no recipient and has no registry entry.
///
/// Mutant: re-sign the vault in `--re-add`, or clear every `revoked_grants`
/// entry (or the one for another key) in the next save.
#[test]
fn row_pq_t_references_re_add() {
    check("PQ-T-references:re-add", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, a_key) = (w.m("alice"), w.key("alice"));
        driver::add(alice, "DB", "db-shared", None).need("alice stores a shared value")?;
        let g1_fp = grant_scene(&w, "ci")?.recipient_fp().to_string();
        let g2_fp = grant_scene(&w, "ci2")?.recipient_fp().to_string();
        driver::grant_revoke(alice, "ci").need("alice revokes ci")?;
        driver::grant_revoke(alice, "ci2").need("alice revokes ci2")?;
        let before = w.vault("alice")?;
        let meta = before.meta(&a_key).ok_or("alice reads the meta")?;
        p.require(
            meta.revoked_grants.contains(&g1_fp) && meta.revoked_grants.contains(&g2_fp),
            "both revoked grants are tombstoned in the vault",
        )?;
        let bytes = alice.vault();
        let files = driver::trust_files(alice);

        p.reached();
        let re_add = driver::trust_re_add(alice, &g1_fp);
        let untouched = alice.vault() == bytes;
        let recorded = driver::trust_files(alice) != files;
        let save = driver::add(alice, "AFTER", "v", None);
        let after = w.vault("alice").ok();
        let now = after.as_ref().and_then(|v| v.meta(&a_key));
        p.note(format!("murk trust --re-add: {}", re_add.summary()));
        p.target(re_add.ok, "murk trust --re-add of a revoked grant succeeds");
        p.target(
            untouched,
            "it writes nothing: the vault bytes are unchanged",
        );
        p.target(recorded, "it records the re-admission on this machine");
        p.target(
            save.ok,
            format!("the next save succeeds: {}", save.summary()),
        );
        p.target(
            now.as_ref()
                .is_some_and(|m| !m.revoked_grants.contains(&g1_fp)),
            "the next save drops the re-admitted key from `revoked_grants`",
        );
        p.target(
            now.as_ref().is_some_and(|m| {
                m.revoked_grants.contains(&g2_fp)
                    && m.raw["revoked_grants"][&g2_fp] == meta.raw["revoked_grants"][&g2_fp]
            }),
            "it never clears another key's ids",
        );
        p.target(
            after.as_ref().zip(now.as_ref()).is_some_and(|(v, m)| {
                !v.recipient_fps().contains(&g1_fp)
                    && !v.bindings().contains_key(&g1_fp)
                    && oracles::p10_references(v, m).is_empty()
            }),
            "the re-admitted key is not made an operator: no recipient, no registry entry",
        );
        Ok(())
    });
}

/// SPEC.md line 702: "A later revocation of the key gets a new id, which
/// still counts", and rule 11: the next save "never clears another id".
/// bob's code puts a revoked grant back with its old ids; alice re-admits the
/// key on purpose with `murk trust --re-add`, then revokes the grant again.
/// The second revocation must leave a tombstone that counts: the vault it
/// writes holds a new id for the key that alice's machine did not re-admit,
/// and bob's code putting the grant back again, with no ids or with the old
/// ones, is refused on her load.
///
/// Mutant: a revocation reuses an id this machine re-admitted (the re-admitted
/// ids are taken out only after the save decides whether the key needs a new
/// id).
#[test]
fn row_pq_t_references_re_add_revoke() {
    check("PQ-T-references:re-add-revoke", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, a_key, b_key) = (w.m("alice"), w.key("alice"), w.key("bob"));
        driver::add(alice, "DB", "db-shared", None).need("alice stores a shared value")?;
        let g_fp = grant_scene(&w, "ci")?.recipient_fp().to_string();
        let old = w.vault("alice")?;
        driver::grant_revoke(alice, "ci").need("alice revokes ci")?;
        let post = w.vault("alice")?;
        let ids = post.meta(&a_key).ok_or("alice reads the meta")?.raw["revoked_grants"].clone();
        let put_back = forged_grant(&old, &b_key, post.generation() + 5, Some(&ids))?;
        w.put("alice", &put_back)?;
        p.require(
            driver::load(alice).refused(),
            "control: the grant put back with its old ids is refused",
        )?;
        driver::trust_re_add(alice, &g_fp).need("alice re-admits the key")?;
        p.require(
            driver::load(alice).ok,
            "control: after the re-admission the grant put back loads",
        )?;

        p.reached();
        let revoke = driver::grant_revoke(alice, "ci");
        p.target(
            revoke.ok,
            format!("the second revoke succeeds: {}", revoke.summary()),
        );
        let after = w.vault("alice")?;
        let now = after.meta(&a_key).ok_or("alice reads the meta")?;
        let new_ids: Vec<String> = now.raw["revoked_grants"][&g_fp]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        let old_ids: Vec<String> = ids[&g_fp]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect();
        p.target(
            !new_ids.is_empty() && new_ids.iter().all(|i| !old_ids.contains(i)),
            format!(
                "the second revocation writes a new id for the key: {new_ids:?}, old {old_ids:?}"
            ),
        );
        let after_bytes = after.bytes();
        for (what, tomb) in [("with no ids", None), ("with the old ids", Some(&ids))] {
            let again = forged_grant(&old, &b_key, after.generation() + 5, tomb)?;
            w.put("alice", &again)?;
            let load = driver::load(alice);
            p.target(
                load.refused() && load.says("revoked"),
                format!(
                    "the grant put back again {what} is refused: {}",
                    load.summary()
                ),
            );
            w.put("alice", &after_bytes)?;
        }
        Ok(())
    });
}

// ── Trust files ──

/// alice and bob share a vault; bob saves once more and alice pulls it and
/// loads it, so alice's machine holds the older vault `old`, bob's save and
/// 4.0 records for both.
fn two_members(p: &Probe) -> Result<(World, Vec<u8>), String> {
    let w = World::team(&["alice", "bob"])?;
    let old = w.m("alice").vault();
    driver::add(w.m("bob"), "R1", "one", None).need("bob saves a value")?;
    w.commit_push("bob", "bob saves")?;
    w.pull("alice")?;
    p.require(driver::load(w.m("alice")).ok, "alice loads bob's save")?;
    Ok((w, old))
}

/// SPEC.md line 1506: "after every refusal, the pin and the trust file are
/// byte for byte unchanged; a read never completes a pending removal, it
/// applies it." (The pending removal is the target of the own-removal rows.)
/// alice's machine is refused a vault rolled back below its mark, a copy of
/// bob's vault with each broken signature of `oracles::p8_variants`
/// (unsigned, stripped, wrong view, wrong context, a bundle signature), and
/// one edited after it was signed. After each refusal the trust files (the
/// pin and `<hash>.pq.json`) and the vault file are as they were.
///
/// Mutant: record the refused vault's counter or pairs before the checks
/// that refuse it.
#[test]
fn row_pq_t_trust_files() {
    check("PQ-T-trust-files", |p| {
        let (w, old) = two_members(p)?;
        let (alice, b_key) = (w.m("alice"), w.key("bob"));
        let good = alice.vault();
        let current = w.vault("alice")?;
        let mut tampered = current.clone();
        tampered
            .json
            .set("created", Json::str("1999-01-01T00:00:00Z"));
        let mut cases: Vec<(String, Vec<u8>)> = vec![
            ("rolled back".into(), old),
            ("edited after signing".into(), tampered.bytes()),
        ];
        cases.extend(
            oracles::p8_variants(&current, &b_key)
                .into_iter()
                .map(|(what, bytes)| (what.to_string(), bytes)),
        );
        p.require(
            !driver::trust_files(alice).is_empty(),
            "alice's machine holds trust files",
        )?;

        p.reached();
        for (what, bytes) in cases {
            w.put("alice", &bytes)?;
            let before = driver::trust_files(alice);
            let read = driver::load(alice);
            let moved = oracles::p9_unchanged(&before, &driver::trust_files(alice), &what);
            p.note(format!("{what}: {}", read.summary()));
            p.target(read.refused(), format!("a vault {what} is refused"));
            p.target(
                moved.is_empty(),
                format!("after the refusal of a vault {what}, the pin and <hash>.pq.json are unchanged: {moved:?}"),
            );
            p.target(
                alice.vault() == bytes,
                format!("after the refusal of a vault {what}, the vault file is unchanged"),
            );
            w.put("alice", &good)?;
        }
        Ok(())
    });
}

/// SPEC.md line 1489, **Kinds and versions**: "After a murk 0.15.3 rewrites
/// the pin in a shared home directory, the 4.0 records and the marker still
/// apply." Rule 7 (line 1274): every 4.0 trust fact is in the trust file
/// `<hash>.pq.json`, "which murk 0.15.x and earlier never open", so a pin
/// rewrite by an older murk sharing the home directory cannot drop them.
/// [`driver::rewrite_pin_as_0_15`] rewrites alice's pin as 0.15's pin type
/// keeps it (the format major the pin records for a 4.0 vault is dropped);
/// bob then saves and alice loads his vault with no `murk trust`: his pair is
/// still pinned, the kind is still 4.0, and no pair or epoch of
/// `<hash>.pq.json` is lost.
///
/// Mutant: keep the 4.0 kind or pairs in a field of the pin that the 0.15 pin
/// type drops.
#[test]
fn row_pq_t_trust_files_rewrite() {
    check("PQ-T-trust-files:rewrite", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        let before = driver::pq_records(alice).ok_or("alice's machine holds 4.0 records")?;
        driver::rewrite_pin_as_0_15(alice)?;
        driver::add(bob, "AFTER_REWRITE", "v", None).need("bob saves")?;
        w.commit_push("bob", "bob saves")?;
        w.pull("alice")?;

        p.reached();
        let read = driver::load(alice);
        p.note(format!("load after the rewrite: {}", read.summary()));
        p.target(
            read.ok && read.values().get("AFTER_REWRITE").is_some_and(|v| v == "v"),
            "alice loads bob's save after the rewrite, with no `murk trust`",
        );
        let now = driver::pq_records(alice);
        p.target(
            now.as_ref().is_some_and(|r| r.kind == "4.0"),
            "<hash>.pq.json still records the vault as 4.0",
        );
        p.target(
            now.as_ref().is_some_and(|r| {
                oracles::p4_pairs(&before, r).is_empty()
                    && before.epochs.iter().all(|e| r.epochs.contains(e))
            }),
            "no pair and no epoch of <hash>.pq.json is lost",
        );
        Ok(())
    });
}
