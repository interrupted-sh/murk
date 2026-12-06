// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about what a machine
//! keeps and what survives: its own removals (rule 12), grant references,
//! the three trust files, and rule 8's history walk by fingerprint.
//!
//! Every row builds its world through the CLI ([`super::driver`]), so today
//! it stops at `murk init --pq` and reports that it did not reach its
//! decisive step. A removal's durable state is read from the trust files
//! under the names SPEC.md gives them: the pin's `removed`, the sidecar's
//! `removals` and the pending removals of `<hash>.kind.json` (see
//! [`super::driver::KindRecord`]).
//!
//! The own-removal rows share one scene (see `own_scene`): alice's machine
//! removes carol on a branch, consents to carol on `main` with `murk trust
//! --re-add` (so carol is neither trusted nor removed there), and a stale
//! fork that bob signed, which still lists carol, waits to be committed on
//! `main`.

use std::fs;

use super::driver::{self, Ran, Revoke, StopAt, pending_removal, pin_names, sidecar_removed};
use super::forge;
use super::json::Json;
use super::keys::Member;
use super::oracles;
use super::vault4::{self, Aud, Vault4};
use super::world::World;
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check};

/// carol's recipient fingerprint, the member every scene here removes.
fn carol_fp(w: &World) -> String {
    w.key("carol").recipient_fp().to_string()
}

// ── Targets the rows share ──

/// A refusal of a vault that lists a removed key: the read failed, printed
/// nothing and named `murk trust --re-add` (SPEC.md line 463, the listing
/// rule, for a revision numbered above the removal).
fn target_refused(p: &mut Probe, read: &Ran, what: &str) {
    p.note(format!("{what}: {}", read.summary()));
    p.target(read.refused(), format!("{what} is refused"));
    p.target(
        read.stdout.trim().is_empty(),
        format!("{what}: nothing is printed on stdout"),
    );
    p.target(
        read.says("--re-add"),
        format!("{what}: the refusal names `murk trust --re-add`"),
    );
}

/// The removal of `fp` is committed on `m` (SPEC.md lines 1187 and 1190): the
/// sidecar's `removals` and the pin's `removed` hold it and `<hash>.pq.json`
/// no longer holds a pending record.
fn target_committed(p: &mut Probe, m: &Machine, fp: &str, when: &str) {
    p.target(
        sidecar_removed(m, fp),
        format!("{when}: the sidecar's `removals` hold carol"),
    );
    p.target(
        pin_names(m, "removed", fp),
        format!("{when}: the pin's `removed` holds carol"),
    );
    p.target(
        !pending_removal(m, fp),
        format!("{when}: <hash>.kind.json holds no pending removal of carol"),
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

/// What the rows about this machine's own removals share (SPEC.md lines 1157,
/// 1184-1194 and 1298).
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
    /// working tree holds.
    fn plant(&self) -> Result<(), String> {
        self.w.put("alice", &self.stale)?;
        self.w.commit("alice", "stale fork on main").map(|_| ())
    }
}

/// alice, bob and carol share a vault. alice's machine revokes carol on the
/// branch `revoke-c`, so it records the removal there. Back on `main`, whose
/// vault still lists carol, `murk trust --re-add` consents to carol: the
/// removal did not apply there, so the vault is not written and carol is
/// neither trusted nor removed on alice's machine (SPEC.md line 1298).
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
        pin_names(alice, "removed", &c),
        "alice's machine recorded the removal made on revoke-c",
    )?;
    driver::trust_re_add(alice, &c).need("alice consents to carol on main")?;
    p.require(alice.vault() == old, "the consent writes no vault")?;
    p.require(
        !pin_names(alice, "removed", &c)
            && !pin_names(alice, "trusted", &c)
            && !sidecar_removed(alice, &c),
        "carol is neither trusted nor removed on alice's machine, the sidecar's copy included",
    )?;
    Ok(Own { w, c, old, stale })
}

/// SPEC.md line 1298, **Own removals**: "After a consent-only `murk trust
/// --re-add` of `C` on a branch where the removal did not apply (so `C` is
/// neither trusted nor removed here), this machine's own `circle revoke C`
/// records the removal, and a stale fork signed by a trusted signer that
/// still lists `C`, numbered above the mark, is refused on that branch."
/// Also line 1157: "A removal made by this machine's own save is always
/// recorded (rule 8), whether or not the key was in the trusted set. In 3.0
/// … this machine's own later revoke of them records nothing, and a stale
/// fork that still lists them loads. 4.0 does not inherit that gap."
///
/// The scene is `own_scene`. alice then revokes carol again, this time on
/// `main`, and a repo writer commits bob's stale fork there. The decisive
/// step is the load of the stale fork; a control shows that carol's machine,
/// which holds no removal, loads the same file.
///
/// Mutant: record an own removal only for a key in the pin's `trusted` set
/// (the 3.0 `dropped` computation in `replace_trusted`).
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
        let recorded = pin_names(alice, "removed", &s.c) && sidecar_removed(alice, &s.c);
        s.plant()?;
        let before = driver::trust_files(alice);

        p.reached();
        let read = driver::load(alice);
        p.target(
            recorded,
            "alice's own revoke recorded carol's removal in the pin and the sidecar",
        );
        target_refused(p, &read, "the stale fork on main");
        p.target(
            alice.vault() == s.stale,
            "the refusal leaves the vault file as it was",
        );
        let moved = oracles::p9_unchanged(&before, &driver::trust_files(alice), "the refusal");
        p.target(
            moved.is_empty(),
            format!("the refusal leaves the pin, the sidecar and <hash>.pq.json byte for byte as they were: {moved:?}"),
        );
        let save = driver::add(alice, "AFTER", "x", None);
        p.target(
            save.refused() && alice.vault() == s.stale,
            "the next save on main writes nothing",
        );
        Ok(())
    });
}

/// One arm of SPEC.md line 1298: the same scene as [`row_pq_t_own_removals`],
/// but alice's revoke on `main` is stopped after publish point `at` (the stop
/// hook) and a repo writer commits the stale fork before the next read. "The
/// same holds when the save stops after writing the pending removal, after
/// the vault rename, after the `<hash>.pq.json` write, after the sidecar
/// write and after the pin write." Rule 12 (lines 1190-1194): "Every pending
/// removal that any later read of this vault's trust state finds … is
/// committed, under the pin lock and before any rule sees the pin, whatever
/// the vault file at its path holds now."
fn stop_arm(id: &str, at: StopAt) {
    check(id, |p| {
        let s = own_scene(p)?;
        let alice = s.alice();
        let ran = driver::revoke_stopped(alice, &s.c, at);
        p.require(
            ran.stopped(),
            format!("the revoke stopped after {}: {}", at.name(), ran.summary()),
        )?;
        let left = pending_removal(alice, &s.c);
        s.plant()?;

        p.reached();
        let read = driver::load(alice);
        p.target(
            left == (at != StopAt::PendingCleared),
            format!(
                "the stop after {} left carol's pending removal in <hash>.kind.json exactly when step 4 had not run",
                at.name()
            ),
        );
        target_refused(p, &read, "the stale fork on main");
        target_committed(p, alice, &s.c, "the first read");
        p.target(
            alice.vault() == s.stale,
            "the refusal leaves the vault file as it was",
        );
        Ok(())
    });
}

/// SPEC.md line 1192: "after step 1, before step 2: a pending record and the
/// old vault file; the next read commits it (the removal stands until `murk
/// trust --re-add`)". The vault file is still the old one, which lists
/// carol, when a repo writer commits the stale fork over it.
///
/// Mutant: in the read that commits pending removals, skip a record whose
/// vault file at the path still lists the key (infer that the rename did not
/// happen).
#[test]
fn row_pq_t_own_removals_stop_pending_removal() {
    stop_arm(
        "PQ-T-own-removals:stop-pending-removal",
        StopAt::PendingRemoval,
    );
}

/// SPEC.md line 1193: "after step 2, before the sidecar write in step 3: the
/// new vault file and a pending record; the next read commits it, so a stale
/// fork that lists the key is refused on this branch from the first load
/// on".
///
/// Mutant: commit a pending removal only when the vault file at the path
/// carries the record's generation (so a stale fork at the path leaves it
/// uncommitted).
#[test]
fn row_pq_t_own_removals_stop_rename() {
    stop_arm("PQ-T-own-removals:stop-rename", StopAt::Rename);
}

/// SPEC.md line 1298: the save "stops … after the `<hash>.pq.json` write".
/// The pairs and epochs are recorded and the pending record is still there.
///
/// Mutant: drop the pending record from `<hash>.kind.json` in step 3
/// (before the sidecar holds the removal).
#[test]
fn row_pq_t_own_removals_stop_pq_json() {
    stop_arm("PQ-T-own-removals:stop-pq-json", StopAt::PqJson);
}

/// SPEC.md line 1194: "after the sidecar write: the removal is recorded, and
/// the next read completes the pin and drops the pending record".
///
/// Mutant: complete the pin only from the vault file at the path, not from
/// the record and the sidecar.
#[test]
fn row_pq_t_own_removals_stop_sidecar() {
    stop_arm("PQ-T-own-removals:stop-sidecar", StopAt::Sidecar);
}

/// SPEC.md line 1298: the save "stops … after the pin write"; only step 4,
/// dropping the pending record, is left, and the next read drops it.
///
/// Mutant: treat the pin's `removed` as proof that the pending record is
/// void and skip the sidecar and `removed_on` completion.
#[test]
fn row_pq_t_own_removals_stop_pin() {
    stop_arm("PQ-T-own-removals:stop-pin", StopAt::Pin);
}

/// SPEC.md line 1384: the save "stops … after the pending record is
/// cleared" (the `pending-cleared` point of line 1415): every step ran, the
/// removal is recorded and the next read refuses the stale fork.
///
/// Mutant: clear the pending record in step 4 before the pin holds the
/// removal (write `<hash>.kind.json` without it in step 3).
#[test]
fn row_pq_t_own_removals_stop_pending_cleared() {
    stop_arm(
        "PQ-T-own-removals:stop-pending-cleared",
        StopAt::PendingCleared,
    );
}

/// SPEC.md line 1298: "and when the next command runs in another worktree of
/// the repository", and property 9 (line 1323): the removal "survives a stop
/// at every point of the save, in this worktree and in any other worktree
/// that runs next". alice's second worktree has bob's stale fork checked out
/// on its own branch; a control shows that, before the revoke, the stale fork
/// loads there (the removal is not recorded yet). Then alice's revoke on
/// `main` is stopped after each publish point in turn, and the next command,
/// a load in the other worktree, finds the pending removal (the worktrees
/// share `HOME`, so the trust files), commits it and refuses the stale fork.
///
/// Mutant: key the pending removal by worktree (or read it only in the
/// worktree that wrote it).
#[test]
fn row_pq_t_own_removals_worktree() {
    check("PQ-T-own-removals:worktree", |p| {
        for at in StopAt::ALL {
            let s = own_scene(p)?;
            let alice = s.alice();
            s.w.push("bob")?;
            s.w.fetch("alice")?;
            let tree = s.w.root.path().join("alice-wt");
            let other = s.w.worktree("alice", &tree, "fork", "origin/stale")?;
            p.require(
                driver::load(&other).ok,
                "before the revoke, the stale fork loads in alice's other worktree",
            )?;
            let ran = driver::revoke_stopped(alice, &s.c, at);
            p.require(
                ran.stopped(),
                format!("the revoke stopped after {}: {}", at.name(), ran.summary()),
            )?;

            p.reached();
            let read = driver::load(&other);
            let what = format!(
                "stop after {}: the stale fork in the other worktree",
                at.name()
            );
            p.note(format!("{what}: {}", read.summary()));
            p.target(read.refused(), format!("{what} is refused"));
            p.target(
                read.stdout.trim().is_empty(),
                format!("{what}: nothing is printed on stdout"),
            );
            p.target(
                other.vault() == s.stale,
                format!("{what}: the refusal leaves the vault file as it was"),
            );
            target_committed(
                p,
                alice,
                &s.c,
                &format!("stop after {}: the other worktree's read", at.name()),
            );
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

/// The arms of SPEC.md line 1298: "It holds when, after a stop following the
/// rename, the old vault bytes are back at the path before the next read: by
/// `git restore`, and after the user commits the new vault and checks out a
/// revision whose vault equals the old bytes. The next read commits the
/// removal and the stale fork is refused." Rule 12 (line 1190): "murk never
/// infers from the bytes at the path that a rename did not happen." The loop
/// is over the stops that follow the rename.
fn back_arm(id: &str, back: Back) {
    check(id, |p| {
        for at in [StopAt::Rename, StopAt::PqJson, StopAt::Sidecar, StopAt::Pin] {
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
            let first = driver::load(alice);
            p.note(format!(
                "stop after {}: first read over the old bytes: {}",
                at.name(),
                first.summary()
            ));
            target_committed(
                p,
                alice,
                &s.c,
                &format!(
                    "stop after {}: the first read with the old bytes at the path",
                    at.name()
                ),
            );
            if matches!(back, Back::Checkout) {
                s.w.checkout("alice", "main")?;
            }
            s.plant()?;
            let read = driver::load(alice);
            target_refused(
                p,
                &read,
                &format!("stop after {}: the stale fork on main", at.name()),
            );
            p.target(
                alice.vault() == s.stale,
                format!(
                    "stop after {}: the refusal leaves the vault file as it was",
                    at.name()
                ),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1298, the old bytes back by `git restore` after a stop that
/// followed the rename.
///
/// Mutant: when the next read finds a pending removal and the vault file at
/// the path equals the bytes the save started from, treat the rename as
/// failed and discard the record.
#[test]
fn row_pq_t_own_removals_restore() {
    back_arm("PQ-T-own-removals:restore", Back::Restore);
}

/// SPEC.md line 1298, the old bytes back because the user committed the new
/// vault and checked out a revision whose vault equals the old bytes.
///
/// Mutant: when the next read finds a pending removal and the vault at the
/// path is not the new vault, discard the record.
#[test]
fn row_pq_t_own_removals_checkout() {
    back_arm("PQ-T-own-removals:checkout", Back::Checkout);
}

/// SPEC.md line 1298: "A pending removal from a save that stopped before its
/// rename is committed too, and `murk trust --re-add C` clears it." Rule 12
/// (line 1190): "A removal committed for a save whose rename failed records a
/// key the user chose to revoke: it fails closed, and `murk trust --re-add`
/// clears it." The revoke stops after the pending removal; the decisive step
/// is `murk trust --re-add` as the first read, which must commit the pending
/// removal and then clear it, so that the stale fork loads again.
///
/// Mutant: `murk trust --re-add` clears only the pin's `removed`, leaving the
/// sidecar's `removals` or the pending record to restore it.
#[test]
fn row_pq_t_own_removals_readd_clears_pending() {
    check("PQ-T-own-removals:readd-clears-pending", |p| {
        let s = own_scene(p)?;
        let alice = s.alice();
        let ran = driver::revoke_stopped(alice, &s.c, StopAt::PendingRemoval);
        p.require(
            ran.stopped(),
            format!(
                "the revoke stopped after the pending removal: {}",
                ran.summary()
            ),
        )?;

        p.reached();
        let re_add = driver::trust_re_add(alice, &s.c);
        p.note(format!("murk trust --re-add: {}", re_add.summary()));
        p.target(
            re_add.ok,
            "murk trust --re-add of carol succeeds over a pending removal",
        );
        p.target(
            !pending_removal(alice, &s.c),
            "<hash>.kind.json holds no pending removal of carol",
        );
        p.target(
            !pin_names(alice, "removed", &s.c),
            "the pin no longer records carol as removed",
        );
        p.target(
            !sidecar_removed(alice, &s.c),
            "the sidecar no longer records carol as removed",
        );
        let planted = s.plant();
        let read = driver::load(alice);
        p.note(format!(
            "the stale fork after the re-add: {}",
            read.summary()
        ));
        p.target(
            planted.is_ok() && read.ok,
            "the stale fork, which lists carol, loads once the removal is cleared",
        );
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

/// SPEC.md line 1307, **References**: "`agent revoke`, `agent grant --renew`
/// and the reload after each succeed". Property 10 (line 1324): "A grant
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

/// SPEC.md line 1307: "the revoked grant's tombstone still refuses a vault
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
/// only, not the sidecar's `revoked_grants_seen`.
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

/// SPEC.md line 1307: "`murk trust --re-add` of a revoked grant writes
/// nothing, and the next save drops only the re-admitted ids." Rule 11 (line
/// 1183): "`murk trust --re-add` of a revoked grant … records the re-admission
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

/// SPEC.md line 1308: "After every refusal, the pin, the sidecar and
/// `<hash>.pq.json` are byte for byte unchanged." (The one exception, the
/// completion of a pending removal, is the target of the own-removal rows.)
/// alice's machine is refused a vault rolled back below its mark, a copy of
/// bob's vault with each broken signature of `oracles::p8_variants`
/// (unsigned, stripped, wrong view, wrong context, a bundle signature), and
/// one edited after it was signed. After each refusal the three trust files
/// and the vault file are as they were.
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
                format!("after the refusal of a vault {what}, the pin, the sidecar and <hash>.pq.json are unchanged: {moved:?}"),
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

/// SPEC.md line 1308: "An interrupted write of the three trust files". Rule
/// 7 (line 1179): `<hash>.pq.json` is "written under the pin lock before the
/// sidecar and the pin", and "a save writes its pairs and epochs only after
/// it renames the vault file into place". alice authorizes dave and the save
/// is stopped after the rename, after the `<hash>.pq.json` write, after the
/// sidecar write and after the pin write (the loop). Right after the stop,
/// the files written so far are exactly those up to the stop. The next load
/// of the vault alice saved succeeds and records dave's pair and the new
/// epoch from the published vault only, loses no earlier pair or epoch, and
/// alice can save again.
///
/// Mutant: write the pin before the sidecar, or `<hash>.pq.json` before the
/// rename, or let a load refuse a vault whose pairs and epochs a stopped save
/// already wrote.
#[test]
fn row_pq_t_trust_files_interrupted() {
    check("PQ-T-trust-files:interrupted", |p| {
        for at in [StopAt::Rename, StopAt::PqJson, StopAt::Sidecar, StopAt::Pin] {
            let mut w = World::team(&["alice", "bob"])?;
            w.machine("dave", "dave")?;
            let bundle = w.bundle_of("dave")?;
            let (alice, a_key, dave) = (w.m("alice"), w.key("alice"), w.key("dave"));
            let before_files = driver::trust_files(alice);
            let before = driver::pq_records(alice).ok_or("alice's machine holds 4.0 records")?;
            let ran = driver::authorize_stopped(alice, &bundle, "dave", at);
            p.require(
                ran.stopped(),
                format!(
                    "the authorize stopped after {}: {}",
                    at.name(),
                    ran.summary()
                ),
            )?;
            let after_stop = driver::trust_files(alice);
            let saved = w.vault("alice")?;
            let epoch = saved
                .envelope(&Aud::Shared)
                .map(|(e, _)| vault4::to_hex(&e));
            let mut published: Vec<Vault4> = alice
                .revisions()
                .iter()
                .filter_map(|rev| Vault4::parse(&alice.vault_at(rev)).ok())
                .collect();
            published.push(saved);

            p.reached();
            let when = format!("stop after {}", at.name());
            p.target(
                driver::trust_file_changed(&before_files, &after_stop, "pq")
                    == (at != StopAt::Rename),
                format!("{when}: <hash>.pq.json is written after the rename and not before"),
            );
            p.target(
                !driver::trust_file_changed(&before_files, &after_stop, "sidecar")
                    || matches!(at, StopAt::Sidecar | StopAt::Pin),
                format!("{when}: the sidecar is written only after <hash>.pq.json"),
            );
            p.target(
                driver::trust_file_changed(&before_files, &after_stop, "pin")
                    == (at == StopAt::Pin),
                format!("{when}: the pin is written last"),
            );
            let read = driver::load(alice);
            p.note(format!("{when}: next load: {}", read.summary()));
            p.target(
                read.ok,
                format!("{when}: alice's next load of the vault she saved succeeds"),
            );
            let now = driver::pq_records(alice);
            let dave_fp = dave.recipient_fp().to_string();
            p.target(
                now.as_ref()
                    .and_then(|r| r.pair_of(&dave_fp))
                    .is_some_and(|pair| {
                        pair.signer == dave.signer_fp().to_string()
                            && (at == StopAt::Rename || pair.independent)
                    }),
                format!(
                    "{when}: the records hold dave's pair (confirmed independently once step 3 ran)"
                ),
            );
            p.target(
                now.as_ref()
                    .zip(epoch.as_ref())
                    .is_some_and(|(r, hex)| r.epochs.iter().any(|rec| rec.epoch == *hex)),
                format!("{when}: the records hold the new `shared` epoch"),
            );
            p.target(
                now.as_ref().is_some_and(|r| {
                    oracles::p4_pairs(&before, r).is_empty()
                        && before.epochs.iter().all(|e| r.epochs.contains(e))
                        && oracles::p9_from_published(r, &published, &a_key).is_empty()
                        && driver::kind_record(alice)
                            .and_then(Result::ok)
                            .is_some_and(|k| k.pending_removals.is_empty())
                }),
                format!("{when}: no earlier pair or epoch is lost, and the records hold only what published vaults carry"),
            );
            p.target(
                driver::add(alice, "NEXT", "n", None).ok,
                format!("{when}: alice's next save succeeds"),
            );
        }
        Ok(())
    });
}

/// SPEC.md line 1308: "a murk 0.15.x rewrite of the pin". Rule 7 (line
/// 1179): `<hash>.pq.json` is a third file, "murk 0.15.3 and earlier never
/// open it, so a pin rewrite by an older murk sharing the home directory
/// cannot drop" the 4.0 records; line 1304: "After a murk 0.15.3 rewrites
/// the pin in a shared home directory, the 4.0 records still apply."
/// [`driver::rewrite_pin_as_0_15`] rewrites alice's pin as 0.15's pin type
/// keeps it (the format major the pin records for a 4.0 vault is dropped);
/// bob then saves and alice loads
/// his vault with no `murk trust`: his pair is still pinned, the kind is
/// still 4.0, and no pair or epoch of `<hash>.pq.json` is lost.
///
/// Mutant: keep the 4.0 kind or pairs in a field of the pin or sidecar that
/// the 0.15 pin type drops.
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

/// How a test breaks `<hash>.pq.json`, given its good bytes: each case is a
/// label and the new content (`None` deletes the file).
type Breaks = fn(&[u8]) -> Vec<(&'static str, Option<Vec<u8>>)>;

/// The two ways a trust file goes bad, and what must follow: SPEC.md line
/// 1308, "a missing `<hash>.pq.json` where the pin records major 4 (an
/// error), and a corrupt one (an error)", and line 1179: "A missing file
/// where the pin records major 4, or a file that does not parse, is an error,
/// never a 3.x vault." A load and a save are both errors, nothing is written
/// and nothing is accepted as 3.x: the pin, the sidecar, the (still missing
/// or still corrupt) file and the vault are byte for byte as they were.
fn broken_pq_file(p: &mut Probe, bad: Breaks) -> Result<(), String> {
    let w = World::team(&["alice", "bob"])?;
    let alice = w.m("alice");
    p.require(driver::load(alice).ok, "alice loads before the file breaks")?;
    let pq = driver::pq_file(alice).ok_or("alice's machine holds a pin")?;
    let good = fs::read(&pq).map_err(|e| format!("alice's machine holds <hash>.pq.json: {e}"))?;
    let vault = alice.vault();

    let mut reached = false;
    for (what, content) in bad(&good) {
        match content {
            Some(bytes) => fs::write(&pq, &bytes).map_err(|e| e.to_string())?,
            None => fs::remove_file(&pq).map_err(|e| e.to_string())?,
        }
        let before = driver::trust_files(alice);
        if !reached {
            p.reached();
            reached = true;
        }
        let load = driver::load(alice);
        let save = driver::add(alice, "X", "x", None);
        let moved = oracles::p9_unchanged(&before, &driver::trust_files(alice), what);
        p.note(format!(
            "{what}: load: {} / save: {}",
            load.summary(),
            save.summary()
        ));
        p.target(
            load.refused() && load.stdout.trim().is_empty(),
            format!("{what}: a load is an error"),
        );
        p.target(save.refused(), format!("{what}: a save is an error"));
        p.target(
            moved.is_empty(),
            format!("{what}: the pin, the sidecar and <hash>.pq.json are byte for byte as they were: {moved:?}"),
        );
        p.target(
            alice.vault() == vault,
            format!("{what}: the vault file is as it was"),
        );
        fs::write(&pq, &good).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// SPEC.md lines 1179 and 1308: `<hash>.pq.json` is gone while the pin
/// records major 4.
///
/// Mutant: count a pin whose `<hash>.pq.json` is missing as a 3.x vault.
#[test]
fn row_pq_t_trust_files_missing() {
    check("PQ-T-trust-files:missing", |p| {
        broken_pq_file(p, |_| vec![("<hash>.pq.json is missing", None)])
    });
}

/// SPEC.md lines 1179 and 1308: `<hash>.pq.json` does not parse, in three
/// ways: text that is not JSON, a file cut off in the middle (the interrupted
/// write of a murk that did not rename into place), and an empty file.
///
/// Mutant: read a `<hash>.pq.json` that does not parse as an empty record
/// (a 3.x vault) instead of failing.
#[test]
fn row_pq_t_trust_files_corrupt() {
    check("PQ-T-trust-files:corrupt", |p| {
        broken_pq_file(p, |good| {
            let cut = good.iter().take(good.len() / 2).copied().collect();
            vec![
                (
                    "<hash>.pq.json is not JSON",
                    Some(b"this is not json\n".to_vec()),
                ),
                ("<hash>.pq.json is cut off", Some(cut)),
                ("<hash>.pq.json is empty", Some(Vec::new())),
            ]
        })
    });
}

// ── Rule 8 by fingerprint ──

/// alice, bob and carol share a vault. On a branch cut from `main`, alice's
/// machine revokes carol (so it records the removal on that branch and its
/// recorded commit is the one the branch was cut from), and the machine goes
/// back to `main`.
fn removal_branch(p: &Probe, w: &World, branch: &str) -> Result<(), String> {
    let alice = w.m("alice");
    let c = carol_fp(w);
    w.branch("alice", branch)?;
    driver::revoke(alice, &c, &Revoke::default())
        .need(&format!("alice revokes carol on {branch}"))?;
    w.commit("alice", "revoke carol")?;
    w.checkout("alice", "main")?;
    p.require(
        pin_names(alice, "removed", &c),
        format!("alice's machine recorded the removal made on {branch}"),
    )
}

/// GitHub's squash merge of `branch` into the checked-out `main`: one new
/// commit, the branch deleted. No commit of the revoke is in `main`'s
/// history, and no branch tip holds it.
fn squash_merge(w: &World, branch: &str) -> Result<(), String> {
    w.git("alice", &["merge", "-q", "--squash", branch])?;
    w.commit("alice", "revoke carol (#1)")?;
    w.git("alice", &["branch", "-q", "-D", branch]).map(|_| ())
}

/// SPEC.md line 1309, **Rule 8 by fingerprint**: "The slow history walk finds
/// a removal after a squash merge". Rule 10 (line 1182): "The history walk of
/// rule 8 compares recipient fingerprints." alice's machine recorded the
/// removal of carol on `revoke-c`; the pull request is squash-merged into
/// `main` and the branch deleted; a repo writer then commits bob's stale fork
/// on `main`. alice's machine never loaded the squash commit, and no recorded
/// commit or branch tip reaches it, so only the walk over `main`'s revisions
/// sees that one dropped carol: the load is refused naming `murk trust
/// --re-add`, and the next save writes nothing.
///
/// Mutant: compare the raw recipient strings (or skip the walk) instead of
/// the fingerprints of the canonicalized keys.
#[test]
fn row_pq_t_rule8() {
    check("PQ-T-rule8", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        let c = carol_fp(&w);
        let stale = stale_fork(p, &w)?;
        removal_branch(p, &w, "revoke-c")?;
        squash_merge(&w, "revoke-c")?;
        p.require(
            !w.vault("alice")?.recipient_fps().contains(&c),
            "main's vault after the squash merge drops carol",
        )?;
        w.put("alice", &stale)?;
        w.commit("alice", "stale fork on main")?;

        p.reached();
        let read = driver::load(alice);
        target_refused(p, &read, "the stale fork committed after the squash merge");
        let save = driver::add(alice, "AFTER", "x", None);
        p.target(
            save.refused() && alice.vault() == stale,
            "the next save on main writes nothing",
        );
        Ok(())
    });
}

/// SPEC.md line 1309: the walk finds a removal "through a second parent".
/// alice's machine is marked on `topic` (her save there), cut before her
/// removal of carol. After the squash merge of the removal into `main`,
/// `topic` merges `main` with `-s ours`, so topic's vault still lists carol
/// while its history holds the drop only through the merge's second parent.
/// The control: `topic` loads before the merge. The load after it is refused
/// naming `murk trust --re-add`.
///
/// Mutant: follow only first parents in the history walk.
#[test]
fn row_pq_t_rule8_second_parent() {
    check("PQ-T-rule8:second-parent", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        let c = carol_fp(&w);
        w.branch("alice", "topic")?;
        driver::add(alice, "TOPIC_K", "topic-k", None).need("alice saves on topic")?;
        w.commit("alice", "topic: add TOPIC_K")?;
        w.checkout("alice", "main")?;
        removal_branch(p, &w, "revoke-c")?;
        squash_merge(&w, "revoke-c")?;
        w.checkout("alice", "topic")?;
        p.require(driver::load(alice).ok, "topic loads before the merge")?;
        w.git("alice", &["merge", "-q", "-s", "ours", "--no-edit", "main"])?;
        p.require(
            w.vault("alice")?.recipient_fps().contains(&c),
            "topic's vault still lists carol after the merge",
        )?;

        let merged = alice.vault();

        p.reached();
        let read = driver::load(alice);
        target_refused(
            p,
            &read,
            "topic, whose history holds the drop through a second parent",
        );
        p.target(
            alice.vault() == merged,
            "the refusal leaves the vault file as it was",
        );
        Ok(())
    });
}

/// `good` with carol's key replaced by a prefix of it: a string that still
/// starts with `age1pq1` and is no longer a key.
fn mangled(good: &[u8], who: &Member) -> Result<Vec<u8>, String> {
    let mut v = Vault4::parse(good)?;
    let key = who.recipient_str();
    let broken: String = key.chars().take(key.len().saturating_sub(7)).collect();
    if let Some(Json::Arr(items)) = v.json.get_mut("recipients") {
        for item in items
            .iter_mut()
            .filter(|i| i.as_str() == Some(key.as_str()))
        {
            *item = Json::str(broken.clone());
        }
    }
    Ok(v.bytes())
}

/// SPEC.md line 1309 and rule 10 (line 1182): "A revision whose recipients do
/// not parse is unreadable, not a revision that does not list the key." 3.0
/// rule 8 (line 475): "a vault revision that is not a vault, whose
/// recipients do not parse … fetching cannot fix it; review, then
/// `--re-add`". alice's machine is marked on `old` (her save there), cut
/// before her removal of carol, which never merges there, so `old`'s vault
/// still lists carol and loads. A repo writer commits a revision whose
/// recipients do not parse (carol's key cut short), then `old`'s own file
/// again. murk cannot read every revision, so it cannot rule out a drop: the
/// load is refused with the unreadable-revision refusal (not the removal's),
/// and nothing is printed.
///
/// Mutant: read a revision whose recipients do not parse as one that lists
/// nobody (a drop), or skip it.
#[test]
fn row_pq_t_rule8_unreadable() {
    check("PQ-T-rule8:unreadable", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        w.branch("alice", "old")?;
        driver::add(alice, "OLD_K", "old-k", None).need("alice saves on old")?;
        w.commit("alice", "old: add OLD_K")?;
        w.checkout("alice", "main")?;
        driver::revoke(alice, &carol_fp(&w), &Revoke::default())
            .need("alice revokes carol on main")?;
        w.commit("alice", "revoke carol")?;
        w.checkout("alice", "old")?;
        p.require(
            driver::load(alice).ok && w.vault("alice")?.recipient_fps().contains(&carol_fp(&w)),
            "old, which lists carol and never merged the removal, loads",
        )?;
        let good = alice.vault();
        w.put("alice", &mangled(&good, &w.key("carol"))?)?;
        w.commit("alice", "a revision whose recipients do not parse")?;
        w.put("alice", &good)?;
        w.commit("alice", "old again")?;

        p.reached();
        let read = driver::load(alice);
        p.note(format!("load on old: {}", read.summary()));
        p.target(read.refused(), "the load on old is refused");
        p.target(
            read.stdout.trim().is_empty(),
            "nothing is printed on stdout",
        );
        p.target(
            read.says("fetching cannot fix"),
            "the refusal says a revision cannot be read and that fetching cannot fix it",
        );
        p.target(
            read.says("--re-add"),
            "the refusal names `murk trust --re-add`",
        );
        p.target(
            alice.vault() == good,
            "the refusal leaves the vault file as it was",
        );
        Ok(())
    });
}
