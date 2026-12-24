// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md rule 10 under Trust in a 4.0 vault, **Removal from a
//! group**: once this machine records that a key was taken out of a group
//! while it stays a member of the vault, no load or save here, on any branch,
//! worktree or detached HEAD, accepts or publishes a revision that still
//! gives the key that group's key, until a merge of the removal or a
//! deliberate re-add (`group add --member`, `murk trust --re-add`).
//!
//! Every row shares one scene (see `scene`): alice, bob and carol share a
//! vault; `prod` holds all three and the value `S1`; a branch `old` is cut
//! while carol is still in `prod`; then alice takes carol out of `prod` on
//! `main`. carol stays a member of the vault.
//!
//! The `PQ-T-group-mark-only` rows build their own scene (`mark_only`): a
//! group this machine holds only at a branch's mark, which a vault member
//! outside it joins with a key he made.

use std::path::Path;

use super::driver::{self, Confirm, Ran, Revoke, StopAt};
use super::forge;
use super::json::Json;
use super::keys::SigningKey;
use super::vault4::{self, Aud, Vault4};
use super::world::World;
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check, not_applicable};

/// The fragments every refusal of rule 10 at group level carries: the
/// group, the recorded removal, and the two ways out.
const REFUSAL: [&str; 5] = [
    "prod",
    "recorded",
    "as removed from",
    "murk group add prod --member",
    "murk trust --re-add",
];

/// alice, bob and carol; `prod` holds all three and `S1`; every machine
/// loaded it; the branch `old` is pushed while carol is in `prod`.
pub(super) fn scene() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let alice = w.m("alice");
    driver::group_create(alice, "prod").need("alice creates prod")?;
    for who in ["bob", "carol"] {
        driver::group_add(alice, "prod", who, &Confirm::Yes)
            .need(&format!("alice adds {who} to prod"))?;
    }
    driver::add(alice, "S1", "one", Some("prod")).need("alice stores a prod value")?;
    w.commit_push("alice", "prod with bob and carol")?;
    for who in ["bob", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads prod"))?;
    }
    w.git("alice", &["push", "-q", "origin", "main:old"])?;
    w.fetch("alice")?;
    Ok(w)
}

/// alice takes carol out of `prod` on `main` and commits it.
pub(super) fn remove_carol(w: &World) -> Result<(), String> {
    driver::group_rm_member(w.m("alice"), "prod", "carol").need("alice removes carol from prod")?;
    w.commit("alice", "carol leaves prod")?;
    Ok(())
}

/// Whether carol is a member of `prod` in `v`, read with alice's key.
fn carol_in_prod(w: &World, v: &Vault4) -> bool {
    v.meta(&w.key("alice")).is_some_and(|m| {
        v.audience_members(&Aud::Group("prod".into()), &m)
            .contains(&w.key("carol").recipient_fp().to_string())
    })
}

/// `ran` is rule 10's refusal at group level, and `m`'s vault file is as it
/// was (`before`).
fn refused(p: &mut Probe, m: &Machine, ran: &Ran, before: &[u8], what: &str) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    let text = format!("{}{}", ran.stdout, ran.stderr);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let missing: Vec<&str> = REFUSAL
        .iter()
        .copied()
        .filter(|f| !text.contains(f))
        .collect();
    p.target(
        missing.is_empty(),
        format!("{what}: the refusal is rule 10's at group level (missing {missing:?})"),
    );
    p.target(
        m.vault() == before,
        format!("{what} leaves the vault file as it was"),
    );
}

/// A load and a save (a new `prod` value) at `m` are both refused, and
/// write nothing.
fn refused_here(p: &mut Probe, m: &Machine, where_: &str) {
    let before = m.vault();
    let load = driver::load(m);
    refused(p, m, &load, &before, &format!("a load {where_}"));
    let save = driver::add(m, "LATER", "later-secret", Some("prod"));
    refused(
        p,
        m,
        &save,
        &before,
        &format!("a save of a new prod value {where_}"),
    );
}

/// SPEC.md rule 10, Removal from a group: "a vault whose G holds K is
/// refused on every branch, a detached HEAD and outside git, at any
/// generation … so no save writes a vault that gives K the key of G". The
/// case: after `group rm prod --member carol` on `main`, alice
/// checks out `old`, forked while carol was in `prod`, and stores `LATER`
/// there; carol, who pulls `old`, would read it. The control: before the
/// removal `old` loads and takes a save. Then on `old` and on a detached
/// HEAD at it, alice's load and save are refused, so `LATER` is never
/// written where carol holds the key.
///
/// Mutant: drop the check of recorded removals from a group from the
/// judgement of a vault's groups.
#[test]
fn row_pq_t_group_removal_stale() {
    check("PQ-T-group-removal:stale", |p| {
        let w = scene()?;
        let alice = w.m("alice");
        w.checkout("alice", "old")?;
        p.require(
            driver::load(alice).ok,
            "control: before the removal, old loads",
        )?;
        let ctl = driver::add(alice, "CTL", "ctl", None);
        p.require(
            ctl.ok,
            "control: before the removal, a save on old goes through",
        )?;
        w.commit("alice", "old: a plain value")?;
        w.checkout("alice", "main")?;
        remove_carol(&w)?;
        p.require(
            !carol_in_prod(&w, &w.vault("alice")?),
            "the removal took carol out of prod on main",
        )?;

        p.reached();
        w.checkout("alice", "old")?;
        refused_here(p, alice, "on old");
        w.git("alice", &["checkout", "-q", "-f", "--detach", "old"])?;
        refused_here(p, alice, "on a detached HEAD at old");
        p.target(
            w.vault("alice")
                .is_ok_and(|v| !v.secret_names().contains("LATER")),
            "no revision of old holds LATER, so carol has nothing new to read",
        );
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        p.target(
            driver::load(alice).ok,
            "main, without carol in prod, still loads",
        );
        Ok(())
    });
}

/// SPEC.md rule 10, Removal from a group: the removal is recorded also by
/// "an accepted current vault … whose G no longer holds K while the vault
/// still lists K". bob, another member of `prod`, pulls and loads alice's
/// removal; then on `old` his load and his save of a new `prod` value are
/// refused.
///
/// Mutant: a load does not record the removals from a group of the vault it
/// accepts.
#[test]
fn row_pq_t_group_removal_other_member() {
    check("PQ-T-group-removal:other-member", |p| {
        let w = scene()?;
        remove_carol(&w)?;
        w.push("alice")?;
        let bob = w.m("bob");
        w.pull("bob")?;
        p.require(driver::load(bob).ok, "bob loads alice's removal")?;
        w.fetch("bob")?;

        p.reached();
        w.git("bob", &["checkout", "-q", "-B", "old", "origin/old"])?;
        refused_here(p, bob, "by bob on old");
        p.target(
            driver::pq_records(bob).is_some_and(|r| {
                r.counts_group_removed("prod", &w.key("carol").recipient_fp().to_string())
            }),
            "bob's trust file records carol's removal from prod",
        );
        Ok(())
    });
}

/// SPEC.md rule 10, Removal from a group, "on every branch": the trust file
/// is shared by every worktree of the repository. alice has a sibling
/// worktree on a branch from `old`, which loads before the removal. After
/// the removal in her main worktree, a load and a save in the sibling are
/// refused.
///
/// Mutant: drop the check of recorded removals from a group from the
/// judgement of a vault's groups.
#[test]
fn row_pq_t_group_removal_worktree() {
    check("PQ-T-group-removal:worktree", |p| {
        let w = scene()?;
        let tree = w.root.path().join("alice-old-wt");
        let other = w.worktree("alice", &tree, "old-wt", "origin/old")?;
        p.require(
            driver::load(&other).ok,
            "control: before the removal, the sibling worktree loads",
        )?;
        remove_carol(&w)?;

        p.reached();
        refused_here(p, &other, "in the sibling worktree");
        Ok(())
    });
}

/// SPEC.md rule 10, Removal from a group: "a keyed merge side whose G holds
/// K is accepted only when the authority ancestor's G held K too (a branch
/// made before the removal), and the result never gives K the key of G: the
/// merge takes the removal side's rotated epoch and re-seals the other
/// side's values of G with `revoked_at`". bob, who has not seen the removal,
/// stores `LATER` in `prod` on `old`. alice merges `old` into `main`, and
/// `main` into `old`: each merge is clean, the result keeps carol out of
/// `prod`, marks `LATER` `revoked_at`, and loads. Then bob, on a branch from
/// `main` after the removal, puts carol back in `prod`: that side's `prod`
/// holds carol where the ancestor's did not, so alice's merge of it is
/// refused and leaves ours as it was.
///
/// Mutant: refuse every merge side whose group gives the key, the stale
/// branch's too, so the removal never merges.
#[test]
fn row_pq_t_group_removal_merge() {
    check("PQ-T-group-removal:merge", |p| {
        let w = scene()?;
        let bob = w.m("bob");
        w.fetch("bob")?;
        w.git("bob", &["checkout", "-q", "-B", "old", "origin/old"])?;
        driver::add(bob, "LATER", "later-secret", Some("prod")).need("bob stores LATER on old")?;
        w.commit_push("bob", "LATER on old")?;
        w.git("bob", &["checkout", "-q", "main"])?;
        remove_carol(&w)?;
        w.push("alice")?;
        w.fetch("alice")?;
        let alice = w.m("alice");
        let main_head = w.head("alice")?;

        p.reached();
        // Each merge runs on a branch of its own, so the load of its result
        // records that branch's mark, not `main`'s.
        for (label, from, theirs) in [
            ("old merged into main", main_head.as_str(), "origin/old"),
            ("main merged into old", "origin/old", "main"),
        ] {
            w.git("alice", &["checkout", "-q", "-B", "merging", from])?;
            let merged = w.merge("alice", theirs);
            p.note(format!("{label}: {}", merged.git.summary()));
            p.target(merged.clean(), format!("{label} is clean"));
            let v = Vault4::parse(&merged.file);
            p.target(
                v.as_ref().is_ok_and(|v| !carol_in_prod(&w, v)),
                format!("{label}: the result keeps carol out of prod"),
            );
            p.target(
                v.as_ref().is_ok_and(|v| v.revoked_at("LATER").is_some()),
                format!("{label}: LATER is re-sealed with revoked_at"),
            );
            p.target(
                driver::load(alice).ok,
                format!("{label}: the merged vault loads"),
            );
            w.checkout("alice", "main")?;
        }

        w.pull("bob")?;
        w.git("bob", &["checkout", "-q", "-B", "readd", "main"])?;
        driver::group_add(bob, "prod", "carol", &Confirm::Yes)
            .need("bob puts carol back in prod")?;
        w.commit_push("bob", "carol back in prod")?;
        // main moves on, so git runs the driver instead of a fast-forward.
        driver::add(alice, "MAIN", "main", None).need("alice saves on main")?;
        w.commit("alice", "main moves on")?;
        w.fetch("alice")?;
        let before = alice.vault();
        let merged = w.merge("alice", "origin/readd");
        p.note(format!(
            "bob's re-add merged into main: {}",
            merged.git.summary()
        ));
        p.target(
            !merged.clean(),
            "a side that puts carol back in prod is refused",
        );
        p.target(
            merged.file == before,
            "the refused merge leaves ours as it was",
        );
        p.target(
            merged.git.says("prod") && merged.git.says("murk group add prod --member"),
            "the refusal is rule 10's at group level",
        );
        Ok(())
    });
}

/// SPEC.md rule 10, Removal from a group: "Only a deliberate re-add lifts
/// it: this machine's own save that puts K in G again (`group add G --member
/// K`), or `murk trust --re-add K`". After the removal, `old` is refused
/// (the control). alice's own `group add prod --member carol` on `main`
/// lifts the record, and `old` loads again. In a second world, `murk trust
/// --re-add carol` on `old` lifts it the same way.
///
/// Mutant: an own save that puts a key back in a group leaves the record of
/// its removal from that group.
#[test]
fn row_pq_t_group_removal_re_add() {
    check("PQ-T-group-removal:re-add", |p| {
        let carol_fp = |w: &World| w.key("carol").recipient_fp().to_string();
        let w = scene()?;
        let alice = w.m("alice");
        remove_carol(&w)?;
        w.git("alice", &["checkout", "-q", "-f", "old"])?;

        p.reached();
        p.target(
            !driver::load(alice).ok,
            "after the removal and before any re-add, old is refused",
        );
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        let add = driver::group_add(alice, "prod", "carol", &Confirm::Yes);
        p.note(format!("group add: {}", add.summary()));
        p.target(add.ok, "alice puts carol back in prod on main");
        p.target(
            driver::pq_records(alice)
                .is_some_and(|r| !r.counts_group_removed("prod", &carol_fp(&w))),
            "the group add lifts carol's removal from prod",
        );
        p.target(
            driver::load(alice).ok,
            "main, with carol in prod again, loads",
        );
        w.commit("alice", "carol back in prod")?;
        w.checkout("alice", "old")?;
        p.target(driver::load(alice).ok, "after the re-add, old loads again");

        let w = scene()?;
        let alice = w.m("alice");
        remove_carol(&w)?;
        w.checkout("alice", "old")?;
        let readd = driver::trust_re_add(alice, &carol_fp(&w));
        p.note(format!("murk trust --re-add: {}", readd.summary()));
        p.target(readd.ok, "murk trust --re-add carol on old goes through");
        p.target(
            driver::load(alice).ok,
            "after murk trust --re-add, old loads",
        );
        Ok(())
    });
}

/// SPEC.md rule 12, which a removal from a group follows "with its pending
/// record … in `pending_group_removals`, and everything this rule says of a
/// pending removal holds for it". alice's `group rm prod --member carol`
/// stops after each publish point. Whatever the stop left, a checkout of
/// `old` is refused, and the trust file counts the removal, pending or
/// committed.
///
/// The decisive step is the stopped group rm: its stop after
/// `pending-removal` is reached only when it writes the pending record.
///
/// Mutant: a save that takes a key out of a group writes no pending record
/// before its rename.
#[test]
fn row_pq_t_group_removal_stops() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-group-removal:stops",
            "needs test-hooks (the stop hook, to stop a save at a publish point)",
        );
        return;
    }
    check("PQ-T-group-removal:stops", |p| {
        for at in [
            StopAt::PendingRemoval,
            StopAt::BeforeRename,
            StopAt::Rename,
            StopAt::PqJson,
            StopAt::Pin,
        ] {
            let w = scene()?;
            let alice = w.m("alice");
            let c = w.key("carol").recipient_fp().to_string();
            p.require(
                driver::load(alice).ok,
                "control: alice's vault loads before the group rm",
            )?;

            p.reached();
            let ran =
                driver::murk_stopped(alice, &["group", "rm", "prod", "--member", "carol"], at);
            let stop = format!("stop after {}", at.name());
            // The stop point is reached only when the step before it ran:
            // `pending-removal` exists only for a save that writes a pending
            // record.
            p.target(
                ran.stopped(),
                format!("group rm stops after {}: {}", at.name(), ran.summary()),
            );
            drop_staged(&alice.dir);
            w.git("alice", &["checkout", "-q", "-f", "old"])?;
            refused_here(p, alice, &format!("on old ({stop})"));
            p.target(
                driver::pq_records(alice).is_some_and(|r| r.counts_group_removed("prod", &c)),
                format!("{stop}: the trust file counts carol's removal from prod"),
            );
        }
        Ok(())
    });
}

/// Remove the staged new vault (`.tmp…`) a save stopped before its rename
/// leaves beside the vault file.
fn drop_staged(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with(".tmp") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

// ── Every entry point ──

/// alice, bob and carol as in `scene`, and a branch `B` that alice saved on
/// once (so her machine holds a mark for it) and pushed. Then alice saves
/// three times on `main`, so her overall mark is above anything `B` carries
/// next: a load of `B`'s next revision is its branch's next state, not
/// current.
fn scene_branch() -> Result<World, String> {
    let w = scene()?;
    let alice = w.m("alice");
    w.git("alice", &["checkout", "-q", "-b", "B"])?;
    driver::add(alice, "ON_B", "b1", None).need("alice saves on B")?;
    w.commit_push("alice", "B: a plain value")?;
    w.checkout("alice", "main")?;
    for i in 1..=3 {
        driver::add(alice, &format!("M{i}"), "m", None).need("alice saves on main")?;
        w.commit_push("alice", &format!("main: {i}"))?;
    }
    Ok(w)
}

/// bob, on `B`, takes carol out of `prod` and pushes it.
fn bob_removes_on_b(w: &World) -> Result<(), String> {
    let bob = w.m("bob");
    w.fetch("bob")?;
    w.git("bob", &["checkout", "-q", "-B", "B", "origin/B"])?;
    driver::trust(bob).need("bob accepts B")?;
    driver::group_rm_member(bob, "prod", "carol").need("bob removes carol from prod on B")?;
    w.commit_push("bob", "B: carol leaves prod")?;
    Ok(())
}

/// SPEC.md rule 10, Removal from a group: the removal is recorded by "an
/// accepted vault, current or its branch's next state, whose G no longer
/// holds K … measured on a branch this machine accepted from the groups of
/// the vault accepted at that branch's mark". The case:
/// bob removes carol from `prod` on `B`; alice, whose overall mark is above
/// it, loads `B` (its next state); then alice's load and save of a new
/// `prod` value on `old`, forked before the removal, are refused, so carol
/// never reads them.
///
/// Mutant: a load of a branch's next state records no removal from a group.
#[test]
fn row_pq_t_group_removal_next_state() {
    check("PQ-T-group-removal:next-state", |p| {
        let w = scene_branch()?;
        bob_removes_on_b(&w)?;
        let alice = w.m("alice");
        let c = w.key("carol").recipient_fp().to_string();
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "B"])?;
        w.git("alice", &["reset", "-q", "--hard", "origin/B"])?;
        let marks = driver::pq_records(alice).ok_or("alice's trust file")?;
        let b_gen = w.vault("alice")?.generation();
        p.require(
            b_gen < marks.generation && b_gen > marks.branches.get("B").copied().unwrap_or(0),
            "B's new revision is its branch's next state, below alice's overall mark",
        )?;

        p.reached();
        let load = driver::load(alice);
        p.note(format!("alice's load of B: {}", load.summary()));
        p.target(load.ok, "alice loads bob's removal on B");
        p.target(
            driver::pq_records(alice).is_some_and(|r| r.counts_group_removed("prod", &c)),
            "the next-state load records carol's removal from prod",
        );
        w.git("alice", &["checkout", "-q", "-f", "old"])?;
        refused_here(p, alice, "on old after the next-state load");
        Ok(())
    });
}

/// xavier's own code: `prod` with alice and xavier, `STRIPE` in it, the
/// shared value `DB`, and `OTHER` when given, at generation `g`, signed by
/// xavier, a trusted member of the vault outside `prod` on alice's machine.
fn forged_join(
    w: &World,
    base: &Vault4,
    g: u64,
    db: &str,
    other: Option<&str>,
) -> Result<Vault4, String> {
    let (a, x) = (w.key("alice"), w.key("xavier"));
    let mut b = forge::Build::new(&[a.clone(), x.clone()])
        .group("prod", &[a.clone(), x.clone()])
        .grouped("prod", "STRIPE", "sk-1")
        .shared("DB", db);
    if let Some(o) = other {
        b = b.shared("OTHER", o);
    }
    b.vault_id = base.vault_id().ok_or("the vault has no id")?;
    b.generation = g;
    Ok(b.file(&x))
}

/// alice and xavier; alice made `prod` alone with `STRIPE`, and pushed it.
fn join_world() -> Result<(World, Vault4), String> {
    let w = World::team(&["alice", "xavier"])?;
    let alice = w.m("alice");
    driver::group_create(alice, "prod").need("alice creates prod")?;
    driver::add(alice, "STRIPE", "sk-1", Some("prod")).need("alice stores a prod value")?;
    w.commit_push("alice", "prod with alice")?;
    let base = w.vault("alice")?;
    Ok((w, base))
}

/// A keyed merge run by hand on alice's machine is refused, leaves ours as
/// it was and changes no trust file.
fn merge_refused(p: &mut Probe, w: &World, what: &str, base: &[u8], ours: &[u8], theirs: &[u8]) {
    let alice = w.m("alice");
    let before = driver::trust_files(alice);
    match driver::merge_driver(alice, base, ours, theirs, &[]) {
        Ok((ran, merged)) => {
            p.note(format!("{what}: {}", ran.summary()));
            p.target(ran.refused(), format!("{what} is refused"));
            p.target(merged == ours, format!("{what} leaves ours as it was"));
        }
        Err(e) => p.target(false, format!("{what} ran: {e}")),
    }
    let moved = super::oracles::p9_unchanged(&before, &driver::trust_files(alice), what);
    p.target(
        moved.is_empty(),
        format!("{what} changes no trust file: {moved:?}"),
    );
}

/// SPEC.md rule 10 at group level: "a keyed merge judges its result's
/// groups against this machine's records … The ancestor, ours and theirs
/// are judged alike: an input made a change when the ancestor has it". The
/// case: the ancestor, and both sides that descend from it, carry xavier's
/// own join to `prod`, which alice never loaded; a direct load of ours is
/// refused (the control). alice's merge is refused, names the ancestor as
/// the input that made the join, and leaves ours as it was.
///
/// Mutant: the keyed merge does not judge its result's group changes.
#[test]
fn row_pq_t_group_join_ancestor() {
    check("PQ-T-group-join:ancestor", |p| {
        let (w, start) = join_world()?;
        let g0 = start.generation();
        // ours changes DB, theirs adds OTHER: no value conflict, so only the
        // judgement of the ancestor's groups can refuse the merge.
        let anc = forged_join(&w, &start, g0 + 1, "db-a", None)?;
        let ours = forged_join(&w, &start, g0 + 2, "db-ours", None)?;
        let theirs = forged_join(&w, &start, g0 + 2, "db-a", Some("o"))?;
        let alice = w.m("alice");
        w.put("alice", &ours.bytes())?;
        p.require(
            !driver::load(alice).ok,
            "control: a direct load of ours, which carries xavier's join, is refused",
        )?;

        p.reached();
        merge_refused(
            p,
            &w,
            "alice's merge over an ancestor that carries xavier's join",
            &anc.bytes(),
            &ours.bytes(),
            &theirs.bytes(),
        );
        let (ran, _) =
            driver::merge_driver(alice, &anc.bytes(), &ours.bytes(), &theirs.bytes(), &[])?;
        p.target(
            ran.says("a change the common ancestor (signed by"),
            format!(
                "the refusal names the ancestor as the input that made the join: {}",
                ran.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rules 7 and 9, and rule 10 at group level, at every entry point
/// a revision comes in by: xavier's own join to `prod` (a key put in a
/// group by a non-member) is refused by a current load, a load of a
/// branch's next state, a load on a detached HEAD (history), a save made
/// from it, a keyed merge with it as theirs and a keyed merge with it as the
/// ancestor. Each one runs the one shared group judgement.
///
/// Mutant: make the shared group judgement accept every change.
#[test]
fn row_pq_t_group_authority_entry_points() {
    check("PQ-T-group-authority:entry-points", |p| {
        let (w, start) = join_world()?;
        let alice = w.m("alice");
        let g0 = start.generation();
        // A branch alice accepted, below her overall mark.
        w.git("alice", &["checkout", "-q", "-b", "B"])?;
        driver::add(alice, "ON_B", "b", None).need("alice saves on B")?;
        w.commit("alice", "B")?;
        let b_mark = w.vault("alice")?.generation();
        w.checkout("alice", "main")?;
        for i in 1..=3 {
            driver::add(alice, &format!("M{i}"), "m", None).need("alice saves on main")?;
            w.commit("alice", &format!("main {i}"))?;
        }
        let top = w.vault("alice")?.generation();
        let ours_main = w.vault("alice")?;
        p.require(
            b_mark + 1 < top,
            "B's next state is below alice's overall mark",
        )?;

        p.reached();
        // A current load, and a save made from it.
        let current = forged_join(&w, &start, top + 1, "c", None)?;
        w.put("alice", &current.bytes())?;
        let before = alice.vault();
        let load = driver::load(alice);
        p.target(
            !load.ok,
            format!("a current load of the join is refused: {}", load.summary()),
        );
        let save = driver::add(alice, "NEW", "n", None);
        p.target(
            !save.ok && alice.vault() == before,
            format!("a save made from the join is refused: {}", save.summary()),
        );
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        // The branch's next state.
        w.git("alice", &["checkout", "-q", "B"])?;
        let next = forged_join(&w, &start, b_mark + 1, "n", None)?;
        w.put("alice", &next.bytes())?;
        let load = driver::load(alice);
        p.target(
            !load.ok,
            format!(
                "a next-state load of the join is refused: {}",
                load.summary()
            ),
        );
        w.git("alice", &["checkout", "-q", "-f", "B"])?;
        // History: a detached HEAD.
        w.git("alice", &["checkout", "-q", "--detach", "main"])?;
        w.put("alice", &current.bytes())?;
        let load = driver::load(alice);
        p.target(
            !load.ok,
            format!("a history load of the join is refused: {}", load.summary()),
        );
        w.git("alice", &["checkout", "-q", "-f", "main"])?;
        // A keyed merge with the join as theirs, and as the ancestor.
        merge_refused(
            p,
            &w,
            "a merge with the join as theirs",
            &start.bytes(),
            &ours_main.bytes(),
            &forged_join(&w, &start, top + 1, "t", None)?.bytes(),
        );
        let anc = forged_join(&w, &start, g0 + 1, "a", None)?;
        merge_refused(
            p,
            &w,
            "a merge with the join as the ancestor",
            &anc.bytes(),
            &forged_join(&w, &start, g0 + 2, "o", None)?.bytes(),
            &forged_join(&w, &start, g0 + 2, "a", Some("t"))?.bytes(),
        );
        Ok(())
    });
}

/// SPEC.md rule 10, Removal from a group, at every entry point a removal is
/// recorded by: alice's own `group rm --member` (a save), bob's current load
/// of it, alice's load of bob's removal on a branch's next state, and
/// alice's keyed merge of a branch that took carol out of `prod`. After
/// each, the trust file counts carol's removal from `prod`. Each one runs
/// the one shared recording.
///
/// Mutant: make the shared recording of removals skip the removals from a
/// group.
#[test]
fn row_pq_t_group_removal_entry_points() {
    check("PQ-T-group-removal:entry-points", |p| {
        let counted = |m: &Machine, w: &World| {
            driver::pq_records(m).is_some_and(|r| {
                r.counts_group_removed("prod", &w.key("carol").recipient_fp().to_string())
            })
        };
        // A save, and a current load of it.
        let w = scene()?;
        p.reached();
        remove_carol(&w)?;
        p.target(
            counted(w.m("alice"), &w),
            "alice's own group rm records the removal",
        );
        w.push("alice")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads alice's removal")?;
        p.target(
            counted(w.m("bob"), &w),
            "bob's current load records the removal",
        );
        // A branch's next state.
        let w = scene_branch()?;
        bob_removes_on_b(&w)?;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "B"])?;
        w.git("alice", &["reset", "-q", "--hard", "origin/B"])?;
        driver::load(w.m("alice")).need("alice loads B's next state")?;
        p.target(
            counted(w.m("alice"), &w),
            "alice's next-state load records the removal",
        );
        // A keyed merge that takes the removal.
        let w = scene()?;
        let bob = w.m("bob");
        w.git("bob", &["checkout", "-q", "-b", "R"])?;
        driver::group_rm_member(bob, "prod", "carol").need("bob removes carol on R")?;
        w.commit_push("bob", "R: carol leaves prod")?;
        let alice = w.m("alice");
        driver::add(alice, "MAIN", "m", None).need("alice saves on main")?;
        w.commit("alice", "main moves on")?;
        w.fetch("alice")?;
        let merged = w.merge("alice", "origin/R");
        p.note(format!("alice merges R: {}", merged.git.summary()));
        p.target(merged.clean(), "alice's merge of R is clean");
        p.target(
            counted(alice, &w),
            "alice's keyed merge records the removal",
        );
        Ok(())
    });
}

/// SPEC.md, Keyed merge, The sides (imported for 4.0 by "The rules of Merge
/// apply"): "for a side that changed the vault, a `generation` above the
/// ancestor's", "`MURK_EXPECTED_VAULT`, when it is set", and Removed keys in
/// a merge: "a side's `generation` may be at most 1,000,000 above M", the
/// higher of the overall mark and the ancestor's generation. bob's own code
/// writes theirs three ways: changed but numbered at the ancestor's
/// generation; numbered more than 1,000,000 above alice's mark; and, under a
/// `MURK_EXPECTED_VAULT` that names another vault, an honest next revision.
/// The control is that honest revision merged with no variable set. Each of
/// the three is refused, leaves ours as it was and changes no trust file.
///
/// Mutant: drop the check that a side that changed the vault is numbered
/// above the ancestor.
#[test]
fn row_pq_t_merge_side_checks() {
    check("PQ-T-merge:side-checks", |p| {
        let w = World::team(&["alice", "bob"])?;
        let (a, b) = (w.key("alice"), w.key("bob"));
        let alice = w.m("alice");
        driver::add(alice, "BASE", "base", None).need("alice stores a value")?;
        w.commit("alice", "base")?;
        let base = w.vault("alice")?;
        driver::add(alice, "OURS", "ours", None).need("alice saves on top")?;
        let ours = w.vault("alice")?;
        let theirs_at = |g: u64| -> Result<Vault4, String> {
            let mut f = forge::Build::new(&[a.clone(), b.clone()])
                .shared("BASE", "base")
                .shared("THEIRS", "theirs");
            f.vault_id = base.vault_id().ok_or("the vault has no id")?;
            f.generation = g;
            Ok(f.file(&b))
        };
        let honest = theirs_at(base.generation() + 1)?;
        let (control, _) =
            driver::merge_driver(alice, &base.bytes(), &ours.bytes(), &honest.bytes(), &[])?;
        p.note(format!("control: {}", control.summary()));
        p.require(
            !control.says("is refused"),
            "control: bob's next revision is no refused side",
        )?;
        let other = "0123456789abcdef0123456789abcdef:0";

        p.reached();
        for (what, theirs, env, says) in [
            (
                "a changed side numbered at the ancestor's generation",
                theirs_at(base.generation())?,
                vec![],
                "not above the common ancestor",
            ),
            (
                "a side more than 1,000,000 above the mark",
                theirs_at(ours.generation() + 1_000_002)?,
                vec![],
                "jumps more than",
            ),
            (
                "a side that MURK_EXPECTED_VAULT does not name",
                honest.clone(),
                vec![("MURK_EXPECTED_VAULT", other)],
                "MURK_EXPECTED_VAULT",
            ),
        ] {
            let before = driver::trust_files(alice);
            let (ran, merged) =
                driver::merge_driver(alice, &base.bytes(), &ours.bytes(), &theirs.bytes(), &env)?;
            p.note(format!("{what}: {}", ran.summary()));
            p.target(
                ran.refused() && ran.says(says),
                format!("{what} is refused, saying {says:?}"),
            );
            p.target(
                merged == ours.bytes(),
                format!("{what}: ours is left as it was"),
            );
            let moved = super::oracles::p9_unchanged(&before, &driver::trust_files(alice), what);
            p.target(
                moved.is_empty(),
                format!("{what} changes no trust file: {moved:?}"),
            );
        }
        Ok(())
    });
}

/// SPEC.md rule 10, Removal from a group: "`murk trust --re-add K`, which
/// lifts K's removal from the vault and its removal from each group the
/// reviewed vault gives K the key of; a removal from a group that vault
/// does not give K stays". `old` is cut while carol is in `prod` and before
/// `ops` exists. On `main` alice makes `ops` with carol, then takes carol
/// out of `prod` and out of `ops`. On `old`, whose vault gives carol `prod`
/// and has no `ops`, `murk trust --re-add carol` lifts carol's removal from
/// `prod` only: her removal from `ops` stays, so a vault that gives her
/// `ops` is still refused.
///
/// Mutant: let `murk trust --re-add K` lift K's removal from every group.
#[test]
fn row_pq_t_group_removal_re_add_scoped() {
    check("PQ-T-group-removal:re-add-scoped", |p| {
        let w = scene()?;
        let alice = w.m("alice");
        let c = w.key("carol").recipient_fp().to_string();
        driver::group_create(alice, "ops").need("alice creates ops")?;
        driver::group_add(alice, "ops", "carol", &Confirm::Yes).need("alice adds carol to ops")?;
        driver::add(alice, "O1", "o", Some("ops")).need("alice stores an ops value")?;
        w.commit("alice", "ops with carol")?;
        let with_ops = w.head("alice")?;
        driver::group_rm_member(alice, "prod", "carol").need("alice removes carol from prod")?;
        driver::group_rm_member(alice, "ops", "carol").need("alice removes carol from ops")?;
        w.commit("alice", "carol leaves prod and ops")?;
        p.require(
            driver::pq_records(alice).is_some_and(|r| {
                r.counts_group_removed("prod", &c) && r.counts_group_removed("ops", &c)
            }),
            "alice's machine records carol's removal from prod and from ops",
        )?;
        w.git("alice", &["checkout", "-q", "-f", "old"])?;

        p.reached();
        let readd = driver::trust_re_add(alice, &c);
        p.note(format!(
            "murk trust --re-add carol on old: {}",
            readd.summary()
        ));
        p.target(readd.ok, "murk trust --re-add carol on old goes through");
        let r = driver::pq_records(alice);
        p.target(
            r.as_ref()
                .is_some_and(|r| !r.counts_group_removed("prod", &c)),
            "it lifts carol's removal from prod, which old gives her",
        );
        p.target(
            r.as_ref()
                .is_some_and(|r| r.counts_group_removed("ops", &c)),
            "carol's removal from ops, which old does not give her, stays",
        );
        w.git("alice", &["checkout", "-q", "-f", "--detach", &with_ops])?;
        let load = driver::load(alice);
        p.target(
            !load.ok && load.says("ops"),
            format!(
                "a vault that gives carol ops is still refused: {}",
                load.summary()
            ),
        );
        Ok(())
    });
}

/// alice keeps `prod` = {alice, bob} on a branch `B` she saved on (so `B`
/// has a mark), then adds carol to `prod` on `main`. bob saves on `B`, and
/// alice pulls it: a load on `B` that is not current (main is newer), so it
/// only raises `B`'s mark and records the removals since that mark. `B`
/// never had carol in `prod`, so the load records no removal of carol from
/// `prod`, and `main`, which gives her `prod`, still loads.
fn mark_baseline(id: &str) {
    check(id, |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "S1", "one", Some("prod")).need("alice stores S1")?;
        w.commit_push("alice", "prod with bob")?;
        w.branch("alice", "B")?;
        driver::add(alice, "ON_B", "b", None).need("alice saves on B")?;
        w.commit_push("alice", "B: a value")?;
        w.checkout("alice", "main")?;
        driver::group_add(alice, "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod on main")?;
        w.commit_push("alice", "main: carol joins prod")?;
        w.fetch("bob")?;
        w.git("bob", &["checkout", "-q", "-B", "B", "origin/B"])?;
        driver::load(bob).need("bob loads B")?;
        driver::add(bob, "BOB_B", "b2", None).need("bob saves on B")?;
        w.commit_push("bob", "B: bob's value")?;
        w.checkout("alice", "B")?;
        w.pull("alice")?;
        let c = carol_fp(&w);

        p.reached();
        let load = driver::load(alice);
        p.note(format!("alice loads bob's B: {}", load.summary()));
        p.target(load.ok, "alice loads bob's revision of B");
        p.target(
            driver::pq_records(alice).is_some_and(|r| !r.counts_group_removed("prod", &c)),
            "the load records no removal of carol from prod, which B never gave her",
        );
        w.checkout("alice", "main")?;
        let main = driver::load(alice);
        p.target(
            main.ok,
            format!(
                "main, which gives carol prod, still loads: {}",
                main.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 10, Removal from a group: a load on a marked branch measures
/// its removals from a group from "the groups of the vault accepted at that
/// branch's mark" (`groups_at_mark`), not from the records' groups.
///
/// Mutant: `load_baseline` ignores `groups_at_mark`.
#[test]
fn row_pq_t_group_removal_mark_baseline() {
    mark_baseline("PQ-T-group-removal:mark-baseline");
}

/// The same scene: a branch's mark keeps the groups of the vault accepted at
/// it, written when the mark moves.
///
/// Mutant: `advance_branch` never writes `groups_at_mark`.
#[test]
fn row_pq_t_group_removal_mark_written() {
    mark_baseline("PQ-T-group-removal:mark-written");
}

/// SPEC.md rule 10, Removal from a group: "a keyed merge side whose G holds
/// K is accepted only when the authority ancestor's G held K too (a branch
/// made before the removal)", and the result's judgement: "A key this
/// machine recorded as removed is carried, not judged". dave, a vault member outside `prod`, signs
/// the ancestor (a shared value) while carol is still in `prod`; alice then
/// takes carol out of `prod` on `main`. bob saves on a branch from dave's
/// revision, and alice merges it: the ancestor still gives carol `prod`, but
/// that is history, so the merge is clean and carol stays out of `prod`.
///
/// Mutant: a side's group-removal check ignores what the ancestor held.
#[test]
fn row_pq_t_group_join_ancestor_history() {
    check("PQ-T-group-join:ancestor-history", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        for who in ["bob", "carol"] {
            driver::group_add(alice, "prod", who, &Confirm::Yes)
                .need(&format!("alice adds {who}"))?;
        }
        driver::add(alice, "S1", "one", Some("prod")).need("alice stores S1")?;
        w.commit_push("alice", "prod")?;
        for who in ["bob", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads prod"))?;
        }
        driver::add(w.m("dave"), "DV", "d", None).need("dave saves a shared value")?;
        w.commit_push("dave", "dave's value")?;
        w.pull("alice")?;
        driver::load(alice).need("alice loads dave's revision")?;
        w.git("alice", &["push", "-q", "origin", "main:old"])?;
        driver::group_rm_member(alice, "prod", "carol").need("alice takes carol out of prod")?;
        w.commit_push("alice", "carol leaves prod")?;
        w.fetch("bob")?;
        w.git("bob", &["checkout", "-q", "-B", "old", "origin/old"])?;
        driver::load(w.m("bob")).need("bob loads old")?;
        driver::add(w.m("bob"), "X", "x", None).need("bob saves on old")?;
        w.commit_push("bob", "old: a value")?;
        w.fetch("alice")?;

        p.reached();
        let merged = w.merge("alice", "origin/old");
        p.note(format!("alice merges old: {}", merged.git.summary()));
        p.target(
            merged.clean(),
            "alice's merge of bob's branch from dave's revision is clean",
        );
        let v = Vault4::parse(&merged.file).ok();
        p.target(
            v.as_ref().is_some_and(|v| {
                v.meta(&w.key("alice")).is_some_and(|m| {
                    !v.audience_members(&Aud::Group("prod".into()), &m)
                        .contains(&carol_fp(&w))
                })
            }),
            "carol stays out of prod in the result",
        );
        Ok(())
    });
}

fn carol_fp(w: &World) -> String {
    w.key("carol").recipient_fp().to_string()
}

/// SPEC.md, Removed members in a 4.0 merge: "A merge whose result changes
/// the members of a group the merging key is not in is refused even when a
/// member of that group made the change … the refusal says to ask a member
/// of the group to make the merge". dave, a vault member outside `prod`,
/// merges a branch where alice put bob in `prod`: refused, naming that way
/// out, and ours is left as it was. alice, a member of `prod`, makes the
/// same merge (dave's `main` into `b`): clean.
///
/// Mutant: the refusal gives no way out but `murk trust`.
#[test]
fn row_pq_t_merge_groups_merger_outside() {
    check("PQ-T-merge-groups:merger-outside", |p| {
        let w = World::team(&["alice", "bob", "dave"])?;
        let (alice, dave) = (w.m("alice"), w.m("dave"));
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::add(alice, "S1", "one", Some("prod")).need("alice stores S1")?;
        w.commit_push("alice", "prod")?;
        w.pull("dave")?;
        driver::load(dave).need("dave loads prod")?;
        w.branch("alice", "b")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod on b")?;
        w.commit_push("alice", "b: bob joins prod")?;
        driver::add(dave, "D", "d", None).need("dave saves on main")?;
        w.commit_push("dave", "main: dave's value")?;
        w.fetch("dave")?;
        let ours = w.vault("dave")?;

        p.reached();
        let merged = w.merge("dave", "origin/b");
        p.note(format!("dave merges b: {}", merged.git.summary()));
        p.target(
            !merged.clean(),
            "dave's merge of alice's member-add is refused",
        );
        p.target(
            merged
                .git
                .says("Ask a member of the group to make this merge"),
            "the refusal names asking a member of the group to merge as the way out",
        );
        p.target(
            Vault4::parse(&merged.file).is_ok_and(|v| v.bytes() == ours.bytes()),
            "the refused merge leaves ours as it was",
        );
        w.fetch("alice")?;
        let merged = w.merge("alice", "origin/main");
        p.target(
            merged.clean(),
            format!(
                "alice, a member of prod, merges dave's main into b cleanly: {}",
                merged.git.summary()
            ),
        );
        Ok(())
    });
}

/// A group alice holds only at a branch's mark, and bob's attack on it.
struct MarkOnly {
    w: World,
    /// carol's revision of `feature` that made `g2`: alice's accepted tip.
    tip: Vec<u8>,
    /// bob's revision on top of it: bob in `g2`, and `g2` under a key he made.
    forged: Vault4,
    /// The epoch of bob's key for `g2`.
    epoch: String,
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, the groups as recorded here:
/// alice saves on `feature`; carol, from `feature`, creates `g2` with alice
/// and stores a value in it; alice saves on `main` until its counter is
/// ahead, then loads carol's `feature`, which only raises that branch's
/// mark. So alice's trust file holds `g2` only in `groups_at_mark.feature`
/// (required below). bob, a vault member outside `g2`, then signs a newer
/// revision of `feature` that puts him in `g2` and gives `g2` a key he made.
fn mark_only(p: &mut Probe) -> Result<MarkOnly, String> {
    let w = World::team(&["alice", "bob", "carol", "dave"])?;
    driver::add(w.m("bob"), "BOBV", "b", None).need("bob saves")?;
    w.commit_push("bob", "bob")?;
    for who in ["alice", "carol"] {
        w.pull(who)?;
        driver::load(w.m(who)).need("load bob's save")?;
    }
    w.branch("alice", "feature")?;
    driver::add(w.m("alice"), "F1", "f", None).need("alice saves on feature")?;
    w.commit_push("alice", "f1")?;
    w.fetch("carol")?;
    w.git(
        "carol",
        &["checkout", "-q", "-B", "feature", "origin/feature"],
    )?;
    driver::load(w.m("carol")).need("carol loads feature")?;
    driver::group_create(w.m("carol"), "g2").need("carol creates g2")?;
    driver::group_add(w.m("carol"), "g2", "alice", &Confirm::Yes).need("carol adds alice to g2")?;
    driver::add(w.m("carol"), "G2VAL", "g2-secret", Some("g2")).need("carol stores a g2 value")?;
    w.commit_push("carol", "g2")?;
    w.checkout("alice", "main")?;
    for i in 0..6 {
        driver::add(w.m("alice"), &format!("M{i}"), "m", None).need("alice saves on main")?;
    }
    w.commit_push("alice", "main ahead")?;
    w.checkout("alice", "feature")?;
    w.pull("alice")?;
    driver::load(w.m("alice")).need("alice loads carol's feature")?;

    let bob = w.key("bob");
    let bob_fp = bob.recipient_fp().to_string();
    let records: serde_json::Value = driver::pq_file(w.m("alice"))
        .and_then(|f| std::fs::read(f).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("alice has no trust file")?;
    let at_mark = &records["groups_at_mark"]["feature"]["g2"];
    p.require(
        records["groups"].get("g2").is_none()
            && records["deleted_groups"].get("g2").is_none()
            && at_mark.as_array().is_some_and(|m| {
                m.len() == 2 && !m.iter().any(|k| k.as_str() == Some(bob_fp.as_str()))
            }),
        format!(
            "alice holds g2 only at feature's mark, without bob: groups={} deleted_groups={} groups_at_mark={}",
            records["groups"], records["deleted_groups"], records["groups_at_mark"]
        ),
    )?;
    p.require(
        records["branches"]["feature"].as_u64() < records["generation"].as_u64(),
        "feature's mark is below the overall mark: carol's revision only raised it",
    )?;

    let tip = w.m("alice").vault();
    let v = w.vault("alice")?;
    let mut f = v.clone();
    let id = f.vault_id().ok_or("no vault id")?;
    let aud = Aud::Group("g2".into());
    let key: [u8; 32] = rand::random();
    let epoch: [u8; 16] = rand::random();
    let to = [
        w.key("alice").recipient(),
        w.key("carol").recipient(),
        bob.recipient(),
    ];
    let mut env = Json::obj();
    env.set("epoch", Json::str(vault4::to_hex(&epoch)));
    env.set(
        "wrap",
        Json::str(vault4::b64(&vault4::wrap(&to, &id, &aud, &epoch, &key))),
    );
    f.json
        .at_mut(&["envelopes", "groups"])
        .ok_or("no group envelopes")?
        .set("g2", env);
    if let Some(s) = f.json.get_mut("secrets") {
        s.remove("G2VAL");
    }
    f.json.set("generation", Json::num(v.generation() + 20));
    f.set_binding(&bob.recipient_fp(), &bob.verifying_key());
    forge::edit_meta(&mut f, &bob, |m| {
        if let Some(a) = m["groups"]["g2"].as_array_mut() {
            a.push(serde_json::Value::String(bob_fp.clone()));
            a.sort_by(|x, y| x.as_str().cmp(&y.as_str()));
        }
    })?;
    let epoch = vault4::to_hex(&epoch);
    p.require(
        f.envelope(&aud).map(|(e, _)| vault4::to_hex(&e)).as_deref() == Some(epoch.as_str()),
        "bob's revision gives g2 his key",
    )?;
    Ok(MarkOnly {
        w,
        tip,
        forged: f,
        epoch,
    })
}

/// The epoch of `g2` in `bytes`, when they parse.
fn g2_epoch(bytes: &[u8]) -> Option<String> {
    Vault4::parse(bytes)
        .ok()?
        .envelope(&Aud::Group("g2".into()))
        .map(|(e, _)| vault4::to_hex(&e))
}

/// The target every attack on the scene shares: refused, naming `g2` and
/// bob as the signer judged.
fn refused_naming_bob(p: &mut Probe, s: &MarkOnly, ran: &Ran, what: &str) {
    let bob = s.w.key("bob").recipient_fp().to_string();
    p.note(format!("{what}: {}", ran.summary()));
    p.target(
        !ran.ok && ran.says("g2") && ran.says(&bob),
        format!("{what} is refused, naming g2 and bob: {}", ran.summary()),
    );
}

/// SPEC.md rule 9 under Trust in a 4.0 vault: a group this machine holds
/// only at a branch's mark is not a new group. alice's plain load of bob's
/// join with his own key for `g2` (scene: `mark_only`) is refused, naming
/// bob; carol's honest change to `g2` (dave in, a new key) still loads.
///
/// Mutant: the group judgement ignores `groups_at_mark`.
#[test]
fn row_pq_t_group_mark_only_load() {
    check("PQ-T-group-mark-only:load", |p| {
        let s = mark_only(p)?;
        s.w.put("alice", &s.forged.bytes())?;
        p.reached();
        let load = driver::load(s.w.m("alice"));
        refused_naming_bob(p, &s, &load, "alice's load of bob's g2 key");

        s.w.git("alice", &["checkout", "--", ".murk"])?;
        driver::group_add(s.w.m("carol"), "g2", "dave", &Confirm::Yes)
            .need("carol adds dave to g2")?;
        s.w.commit_push("carol", "dave in g2")?;
        s.w.pull("alice")?;
        let honest = driver::load(s.w.m("alice"));
        p.target(
            honest.ok,
            format!(
                "alice loads carol's change to g2, a member at the mark: {}",
                honest.summary()
            ),
        );
        Ok(())
    });
}

/// The same scene: alice's `murk add --group g2` on bob's revision is
/// refused, and no value she stores reaches `g2` under bob's key.
///
/// Mutant: the group judgement ignores `groups_at_mark`.
#[test]
fn row_pq_t_group_mark_only_save() {
    check("PQ-T-group-mark-only:save", |p| {
        let s = mark_only(p)?;
        s.w.put("alice", &s.forged.bytes())?;
        p.reached();
        let add = driver::add(s.w.m("alice"), "NEWG2", "for-g2-only", Some("g2"));
        refused_naming_bob(p, &s, &add, "alice's save of a g2 value on bob's revision");
        let after = s.w.m("alice").vault();
        p.target(
            Vault4::parse(&after).is_ok_and(|v| !v.secret_names().contains("NEWG2")),
            "alice's working vault holds no NEWG2",
        );
        Ok(())
    });
}

/// The same scene through the merge driver: alice's keyed merge on
/// `feature` of bob's revision as theirs is refused, and the result never
/// gives `g2` bob's key.
///
/// Mutant: the group judgement ignores `groups_at_mark`.
#[test]
fn row_pq_t_group_mark_only_merge() {
    check("PQ-T-group-mark-only:merge", |p| {
        let s = mark_only(p)?;
        p.reached();
        let (ran, merged) =
            driver::merge_driver(s.w.m("alice"), &s.tip, &s.tip, &s.forged.bytes(), &[])?;
        refused_naming_bob(p, &s, &ran, "alice's keyed merge of bob's revision");
        p.target(
            g2_epoch(&merged).as_deref() != Some(s.epoch.as_str()),
            "the merge result does not give g2 bob's key",
        );
        Ok(())
    });
}

/// The same scene on a branch alice never accepted (`other`, cut from
/// `feature`): it has no mark, and `g2` is still not new there, because a
/// group is new only when no record on this machine knows it. alice's load
/// and her `murk add --group g2` of bob's revision there are refused.
///
/// Mutant: only the judged branch's own mark counts.
#[test]
fn row_pq_t_group_mark_only_other_branch() {
    check("PQ-T-group-mark-only:other-branch", |p| {
        let s = mark_only(p)?;
        s.w.git("alice", &["checkout", "-q", "-b", "other"])?;
        s.w.put("alice", &s.forged.bytes())?;
        p.reached();
        let load = driver::load(s.w.m("alice"));
        refused_naming_bob(p, &s, &load, "alice's load of bob's g2 key on other");
        let add = driver::add(s.w.m("alice"), "NEWG2", "for-g2-only", Some("g2"));
        refused_naming_bob(p, &s, &add, "alice's save of a g2 value on other");
        p.target(
            Vault4::parse(&s.w.m("alice").vault())
                .is_ok_and(|v| !v.secret_names().contains("NEWG2")),
            "alice's working vault on other holds no NEWG2",
        );
        Ok(())
    });
}

/// SPEC.md rule 9, N2: `murk trust`'s review reads the same group records
/// as the load. On `other`, a branch alice never accepted, bob's revision
/// gives `g2` a key he made; `g2` is held only at `feature`'s mark. alice's
/// terminal review of it shows the group of that name this machine knows
/// at `feature`, with its members, and names bob as outside `g2`; she
/// declines and nothing is written. The decisive step is the review.
///
/// Mutant: the review shows no group known at other branches' marks.
#[test]
fn row_pq_t_trust_new_keys_elsewhere() {
    check("PQ-T-trust-new-keys:elsewhere", |p| {
        let s = mark_only(p)?;
        s.w.git("alice", &["checkout", "-q", "-b", "other"])?;
        s.w.put("alice", &s.forged.bytes())?;
        let alice = s.w.m("alice");
        let carol = s.w.key("carol").recipient_fp().to_string();
        p.reached();
        let ran = super::terminal::on_terminal(
            alice,
            &["trust".to_string()],
            &[],
            &["n".to_string()],
            false,
        );
        p.note(format!("alice's review on other: {}", ran.summary()));
        p.target(
            ran.says("this machine knows another group g2 with members")
                && ran.says(&carol)
                && ran.says("at branch feature"),
            "the review shows g2 as this machine knows it at feature's mark, with its members",
        );
        p.target(
            ran.says("NOT a member of group g2"),
            "the review names bob as outside g2",
        );
        p.target(!ran.ok, "alice declines, and murk trust writes nothing");
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, a group as recorded here: a
/// member of a group held only at a branch's mark, whose pair this machine
/// holds on the word of a vault member outside the group, has no standing
/// in it. bob authorizes carol and plants a key of his as her pair, which
/// alice records on his word (carol is in no group yet). On `feature` dave
/// makes `g2` with carol and alice; alice's load of it only raises the
/// mark. bob then signs a `feature` revision as carol, with his planted key,
/// that puts him in `g2` and gives `g2` a key he made. alice's load and her
/// `murk add --group g2` on it are refused, no value is sealed under bob's
/// key, and the planted pair stays recorded: a mark drops no pair.
///
/// Mutant: the group judgement ignores the vouching rule at the marks.
#[test]
fn row_pq_t_group_mark_only_vouched() {
    check("PQ-T-group-mark-only:vouched", |p| {
        let mut w = World::new()?;
        w.machine("alice", "alice")?;
        w.found("alice")?;
        for n in ["bob", "dave"] {
            w.machine(n, n)?;
            w.join("alice", n, &Confirm::Yes)?;
        }
        w.machine("carol", "carol")?;
        let bundle = w.bundle_of("carol")?;
        w.pull("bob")?;
        driver::authorize(w.m("bob"), &bundle, "carol", &Confirm::Yes)
            .need("bob authorizes carol")?;
        let (bob, carol) = (w.key("bob"), w.key("carol"));
        let (bob_fp, carol_fp) = (
            bob.recipient_fp().to_string(),
            carol.recipient_fp().to_string(),
        );
        let rogue = SigningKey::rogue("planted-carol");
        let mut v = w.vault("bob")?;
        forge::plant_entry(&mut v, &carol.recipient_fp(), &rogue, &bob);
        w.publish("bob", &v.bytes(), "authorize carol, planted")?;
        for who in ["alice", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need("load bob's authorize")?;
        }
        let planted = |m: &Machine| {
            driver::pq_records(m)
                .and_then(|r| r.pair_of(&carol_fp).cloned())
                .is_some_and(|p| {
                    p.signer == super::keys::signer_fp(&rogue.verifying_key()).to_string()
                        && p.added_by.as_deref() == Some(bob_fp.as_str())
                })
        };
        p.require(
            planted(w.m("alice")),
            "alice holds carol's planted pair on bob's word",
        )?;

        w.branch("alice", "feature")?;
        driver::add(w.m("alice"), "F1", "f", None).need("alice saves on feature")?;
        w.commit_push("alice", "f1")?;
        w.fetch("dave")?;
        w.git(
            "dave",
            &["checkout", "-q", "-B", "feature", "origin/feature"],
        )?;
        driver::load(w.m("dave")).need("dave loads feature")?;
        driver::group_create(w.m("dave"), "g2").need("dave creates g2")?;
        for who in ["carol", "alice"] {
            driver::group_add(w.m("dave"), "g2", who, &Confirm::Yes).need("dave fills g2")?;
        }
        driver::add(w.m("dave"), "G2VAL", "g2-secret", Some("g2"))
            .need("dave stores a g2 value")?;
        w.commit_push("dave", "g2")?;
        w.checkout("alice", "main")?;
        for i in 0..6 {
            driver::add(w.m("alice"), &format!("M{i}"), "m", None).need("alice saves on main")?;
        }
        w.commit_push("alice", "main ahead")?;
        w.checkout("alice", "feature")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads dave's feature")?;
        let records: serde_json::Value = driver::pq_file(w.m("alice"))
            .and_then(|f| std::fs::read(f).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or("alice has no trust file")?;
        let at_mark = &records["groups_at_mark"]["feature"]["g2"];
        p.require(
            records["groups"].get("g2").is_none()
                && at_mark.as_array().is_some_and(|m| {
                    m.iter().any(|k| k.as_str() == Some(carol_fp.as_str()))
                        && !m.iter().any(|k| k.as_str() == Some(bob_fp.as_str()))
                }),
            format!(
                "alice holds g2 only at feature's mark, with carol and without bob: {}",
                records["groups_at_mark"]
            ),
        )?;

        let v = w.vault("alice")?;
        let mut f = v.clone();
        let id = f.vault_id().ok_or("no vault id")?;
        let aud = Aud::Group("g2".into());
        let key: [u8; 32] = rand::random();
        let epoch: [u8; 16] = rand::random();
        let to = [
            w.key("alice").recipient(),
            carol.recipient(),
            w.key("dave").recipient(),
            bob.recipient(),
        ];
        let mut env = Json::obj();
        env.set("epoch", Json::str(vault4::to_hex(&epoch)));
        env.set(
            "wrap",
            Json::str(vault4::b64(&vault4::wrap(&to, &id, &aud, &epoch, &key))),
        );
        f.json
            .at_mut(&["envelopes", "groups"])
            .ok_or("no group envelopes")?
            .set("g2", env);
        if let Some(s) = f.json.get_mut("secrets") {
            s.remove("G2VAL");
        }
        f.json.set("generation", Json::num(v.generation() + 20));
        forge::edit_meta(&mut f, &bob, |m| {
            if let Some(a) = m["groups"]["g2"].as_array_mut() {
                a.push(serde_json::Value::String(bob_fp.clone()));
                a.sort_by(|x, y| x.as_str().cmp(&y.as_str()));
            }
        })?;
        f.set_binding(&carol.recipient_fp(), &rogue.verifying_key());
        forge::sign_as(&mut f, &carol.recipient_fp(), &rogue);
        let epoch = vault4::to_hex(&epoch);
        w.put("alice", &f.bytes())?;
        p.reached();

        let load = driver::load(w.m("alice"));
        p.note(format!(
            "alice loads the revision signed as carol: {}",
            load.summary()
        ));
        p.target(
            !load.ok && load.says("g2") && load.says(&carol_fp),
            format!(
                "alice's load of bob's g2 key, signed as carol, is refused naming g2 and carol: {}",
                load.summary()
            ),
        );
        let add = driver::add(w.m("alice"), "NEWG2", "for-g2-only", Some("g2"));
        p.note(format!("alice adds a g2 value on it: {}", add.summary()));
        p.target(
            !add.ok,
            "alice's save of a g2 value on that revision is refused",
        );
        p.target(
            g2_epoch(&w.m("alice").vault()).as_deref() == Some(epoch.as_str())
                && Vault4::parse(&w.m("alice").vault())
                    .is_ok_and(|v| !v.secret_names().contains("NEWG2")),
            "no value alice stores goes under bob's g2 key",
        );
        p.target(
            planted(w.m("alice")),
            "the mark dropped no recorded pair: carol's stays",
        );
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, a group as recorded here:
/// when the recorded groups hold a group, another branch's mark gives no
/// standing in it. carol makes `g2` with alice and dave on `feature`;
/// alice's load of it only raises that mark. carol then makes another
/// `g2`, with alice only, on `main`, and alice accepts it. dave, in `g2`
/// only at `feature`'s mark, puts himself in `main`'s `g2` with a key he
/// made: alice's load, her save of a `g2` value on it, and her keyed merge
/// of it as theirs are refused, and nothing is sealed under his key.
///
/// Mutant: every branch's mark counts for a group the recorded groups hold.
#[test]
fn row_pq_t_group_mark_only_stale_mark() {
    check("PQ-T-group-mark-only:stale-mark", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        w.branch("alice", "feature")?;
        driver::add(w.m("alice"), "F1", "f", None).need("alice saves on feature")?;
        w.commit_push("alice", "f1")?;
        w.fetch("carol")?;
        w.git(
            "carol",
            &["checkout", "-q", "-B", "feature", "origin/feature"],
        )?;
        driver::load(w.m("carol")).need("carol loads feature")?;
        driver::group_create(w.m("carol"), "g2").need("carol creates g2 on feature")?;
        for who in ["alice", "dave"] {
            driver::group_add(w.m("carol"), "g2", who, &Confirm::Yes).need("carol fills g2")?;
        }
        driver::add(w.m("carol"), "G2VAL", "x", Some("g2")).need("carol stores a g2 value")?;
        w.commit_push("carol", "g2 on feature with dave")?;
        w.checkout("alice", "main")?;
        for i in 0..6 {
            driver::add(w.m("alice"), &format!("M{i}"), "m", None).need("alice saves on main")?;
        }
        w.commit_push("alice", "main ahead")?;
        w.checkout("alice", "feature")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads carol's feature")?;
        w.checkout("carol", "main")?;
        w.pull("carol")?;
        driver::load(w.m("carol")).need("carol loads main")?;
        driver::group_create(w.m("carol"), "g2").need("carol creates g2 on main")?;
        driver::group_add(w.m("carol"), "g2", "alice", &Confirm::Yes).need("carol adds alice")?;
        driver::add(w.m("carol"), "MAING2", "y", Some("g2"))
            .need("carol stores a main g2 value")?;
        w.commit_push("carol", "g2 on main without dave")?;
        w.checkout("alice", "main")?;
        w.pull("alice")?;
        driver::load(w.m("alice")).need("alice loads carol's main g2")?;

        let dave = w.key("dave");
        let dave_fp = dave.recipient_fp().to_string();
        let records = driver::pq_json(w.m("alice")).ok_or("alice has no trust file")?;
        let has = |v: &serde_json::Value| {
            v.as_array()
                .is_some_and(|a| a.iter().any(|k| k.as_str() == Some(dave_fp.as_str())))
        };
        p.require(
            records["groups"].get("g2").is_some()
                && !has(&records["groups"]["g2"])
                && has(&records["groups_at_mark"]["feature"]["g2"]),
            format!(
                "alice's recorded g2 is main's, without dave; feature's mark lists him: groups={} groups_at_mark={}",
                records["groups"], records["groups_at_mark"]
            ),
        )?;

        let tip = w.m("alice").vault();
        let v = w.vault("alice")?;
        let mut f = v.clone();
        let id = f.vault_id().ok_or("no vault id")?;
        let aud = Aud::Group("g2".into());
        let key: [u8; 32] = rand::random();
        let epoch: [u8; 16] = rand::random();
        let to = [
            w.key("alice").recipient(),
            w.key("carol").recipient(),
            dave.recipient(),
        ];
        let mut env = Json::obj();
        env.set("epoch", Json::str(vault4::to_hex(&epoch)));
        env.set(
            "wrap",
            Json::str(vault4::b64(&vault4::wrap(&to, &id, &aud, &epoch, &key))),
        );
        f.json
            .at_mut(&["envelopes", "groups"])
            .ok_or("no group envelopes")?
            .set("g2", env);
        if let Some(s) = f.json.get_mut("secrets") {
            s.remove("MAING2");
        }
        f.json.set("generation", Json::num(v.generation() + 1));
        f.set_binding(&dave.recipient_fp(), &dave.verifying_key());
        forge::edit_meta(&mut f, &dave, |m| {
            if let Some(a) = m["groups"]["g2"].as_array_mut() {
                a.push(serde_json::Value::String(dave_fp.clone()));
                a.sort_by(|x, y| x.as_str().cmp(&y.as_str()));
            }
        })?;
        let epoch = vault4::to_hex(&epoch);
        w.put("alice", &f.bytes())?;
        p.reached();

        let load = driver::load(w.m("alice"));
        p.note(format!(
            "alice loads dave's self-add to main's g2: {}",
            load.summary()
        ));
        p.target(
            !load.ok && load.says("g2") && load.says(&dave_fp),
            format!(
                "alice's load of dave's self-add to main's g2 is refused naming him: {}",
                load.summary()
            ),
        );
        let add = driver::add(w.m("alice"), "NEWG2", "for-g2-only", Some("g2"));
        p.target(!add.ok, "alice's save of a g2 value on it is refused");
        p.target(
            Vault4::parse(&w.m("alice").vault()).is_ok_and(|v| !v.secret_names().contains("NEWG2")),
            "alice's working vault holds no NEWG2",
        );
        w.put("alice", &tip)?;
        let (ran, merged) = driver::merge_driver(w.m("alice"), &tip, &tip, &f.bytes(), &[])?;
        p.target(
            !ran.ok && ran.says("g2"),
            format!(
                "alice's keyed merge of dave's revision is refused: {}",
                ran.summary()
            ),
        );
        p.target(
            g2_epoch(&merged).as_deref() != Some(epoch.as_str()),
            "the merge result does not give g2 dave's key",
        );
        Ok(())
    });
}

use super::rows_trust::{group_key_to, lists, mark_groups};

/// `alice` saves on `branch` (cut from her current branch) so it has a
/// mark, `maker` makes `group` there with `members` and a value, then
/// `alice` saves on `main` until it is ahead and loads `branch`, which only
/// raises its mark: she holds `group` there only at the mark.
fn group_at_mark(
    w: &World,
    branch: &str,
    maker: &str,
    group: &str,
    members: &[&str],
) -> Result<(), String> {
    w.checkout("alice", "main")?;
    w.git("alice", &["checkout", "-q", "-B", branch])?;
    driver::add(
        w.m("alice"),
        &format!("{}_A", branch.to_uppercase()),
        "a",
        None,
    )
    .need("alice saves on the branch")?;
    w.commit_push("alice", "branch mark")?;
    w.fetch(maker)?;
    w.git(
        maker,
        &["checkout", "-q", "-B", branch, &format!("origin/{branch}")],
    )?;
    driver::load(w.m(maker)).need("the maker loads the branch")?;
    driver::group_create(w.m(maker), group).need("the maker creates the group")?;
    for who in members.iter().filter(|m| **m != maker) {
        driver::group_add(w.m(maker), group, who, &Confirm::Yes)
            .need("the maker fills the group")?;
    }
    driver::add(
        w.m(maker),
        &format!("{}_{}", branch.to_uppercase(), group.to_uppercase()),
        "g",
        Some(group),
    )
    .need("a group value")?;
    w.commit_push(maker, "group on the branch")?;
    w.checkout("alice", "main")?;
    w.pull("alice")?;
    for i in 0..10 {
        driver::add(
            w.m("alice"),
            &format!("{}_M{i}", branch.to_uppercase()),
            "m",
            None,
        )
        .need("alice saves on main")?;
    }
    w.commit_push("alice", "main ahead")?;
    w.checkout("alice", branch)?;
    w.pull("alice")?;
    driver::load(w.m("alice")).need("alice loads the branch")?;
    Ok(())
}

fn fp_of(w: &World, who: &str) -> String {
    w.key(who).recipient_fp().to_string()
}

/// `ran` is refused and names `group` and `who`.
fn refused_naming(p: &mut Probe, ran: &Ran, group: &str, who: &str, what: &str) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(
        !ran.ok && ran.says(group) && ran.says(who),
        format!(
            "{what} is refused, naming {group} and {who}: {}",
            ran.summary()
        ),
    );
}

/// `alice`'s working vault has no value `name`.
fn lacks(w: &World, name: &str) -> bool {
    Vault4::parse(&w.m("alice").vault()).is_ok_and(|v| !v.secret_names().contains(name))
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G2 and G3: the records of a
/// branch for a group are the first that holds it, with no join. alice
/// saves `feature` with `prod` = {alice, carol}; on `main` she adds dave to
/// `prod` and then deletes it, so `deleted_groups` lists dave. On
/// `feature`, whose mark holds `prod` without dave, dave puts himself in
/// `prod` with a key he made: alice's load and her save of a `prod` value
/// on it are refused.
///
/// Mutant: G3 joins `deleted_groups` with the branch's mark.
#[test]
fn row_pq_t_group_mark_only_deleted_other_branch() {
    check("PQ-T-group-mark-only:deleted-other-branch", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "carol", &Confirm::Yes).need("alice adds carol")?;
        driver::add(alice, "S1", "v", Some("prod")).need("alice stores a prod value")?;
        w.commit_push("alice", "prod")?;
        w.branch("alice", "feature")?;
        driver::add(alice, "F1", "f", None).need("alice saves on feature")?;
        w.commit_push("alice", "f1")?;
        w.checkout("alice", "main")?;
        driver::group_add(alice, "prod", "dave", &Confirm::Yes).need("alice adds dave on main")?;
        driver::rm(alice, "S1").need("alice removes prod's value")?;
        driver::murk(alice, &["group", "rm", "prod"]).need("alice deletes prod on main")?;
        w.commit_push("alice", "prod deleted")?;
        let dave = fp_of(&w, "dave");
        let records = driver::pq_json(alice).ok_or("no trust file")?;
        p.require(
            records["groups"].get("prod").is_none()
                && lists(&records["deleted_groups"]["prod"], &dave)
                && !lists(&records["groups_at_mark"]["feature"]["prod"], &dave),
            format!(
                "main deleted prod with dave in it; feature's mark holds it without him: {records}"
            ),
        )?;
        w.checkout("alice", "feature")?;
        let (f, _) = group_key_to(
            &w,
            &w.vault("alice")?,
            &w.key("dave"),
            "prod",
            &["alice", "carol", "dave"],
        )?;
        w.put("alice", &f.bytes())?;
        p.reached();
        let load = driver::load(alice);
        refused_naming(
            p,
            &load,
            "prod",
            &dave,
            "alice's load of dave's self-add on feature",
        );
        let add = driver::add(alice, "NEW", "x", Some("prod"));
        p.target(
            !add.ok && lacks(&w, "NEW"),
            "alice's save of a prod value on it is refused",
        );
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G2 and G3: when the judged
/// branch's mark holds a group, another branch's mark gives no standing in
/// it. carol makes `g2` = {carol, alice} on `feature`, which alice holds
/// only at its mark. carol adds dave to it on `f2`, and alice saves `f2`,
/// so `f2`'s mark (and the recorded groups) list dave. Back on `feature`,
/// dave gives `g2` a key he made: alice's load and save there are refused.
///
/// Mutant: every branch's mark counts for a group the judged branch's
/// mark holds.
#[test]
fn row_pq_t_group_mark_only_x_mark_holds() {
    check("PQ-T-group-mark-only:x-mark-holds", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        group_at_mark(&w, "feature", "carol", "g2", &["carol", "alice"])?;
        w.git("carol", &["checkout", "-q", "-B", "f2", "origin/feature"])?;
        driver::group_add(w.m("carol"), "g2", "dave", &Confirm::Yes)
            .need("carol adds dave on f2")?;
        w.commit("carol", "dave in g2")?;
        w.git("carol", &["push", "-q", "origin", "f2"])?;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "-B", "f2", "origin/f2"])?;
        driver::add(w.m("alice"), "F2", "x", None).need("alice saves on f2")?;
        w.commit("alice", "alice on f2")?;
        let dave = fp_of(&w, "dave");
        p.require(
            lists(&mark_groups(w.m("alice"), "f2")["g2"], &dave)
                && !lists(&mark_groups(w.m("alice"), "feature")["g2"], &dave),
            "f2's mark lists dave in g2, feature's does not",
        )?;
        w.checkout("alice", "feature")?;
        let (f, _) = group_key_to(
            &w,
            &w.vault("alice")?,
            &w.key("dave"),
            "g2",
            &["alice", "carol", "dave"],
        )?;
        w.put("alice", &f.bytes())?;
        p.reached();
        let load = driver::load(w.m("alice"));
        refused_naming(
            p,
            &load,
            "g2",
            &dave,
            "alice's load of dave's g2 key on feature",
        );
        let add = driver::add(w.m("alice"), "NEW", "x", Some("g2"));
        p.target(
            !add.ok && lacks(&w, "NEW"),
            "alice's save of a g2 value on it is refused",
        );
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G4: when only other
/// branches' marks hold a group, a member is a key every one of them lists.
/// carol makes `g2` = {carol, alice, dave} on `f1` and `g2` = {carol, alice}
/// on `f2`; alice holds both only at the marks. On `other`, never accepted
/// here, carol's change to `g2` loads, and dave's new key for it, listed at
/// only one mark, is refused.
///
/// Mutant: G4 takes the union of the marks.
#[test]
fn row_pq_t_group_mark_only_g4_intersection() {
    check("PQ-T-group-mark-only:g4-intersection", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        group_at_mark(&w, "f1", "carol", "g2", &["carol", "alice", "dave"])?;
        group_at_mark(&w, "f2", "carol", "g2", &["carol", "alice"])?;
        let dave = fp_of(&w, "dave");
        let records = driver::pq_json(w.m("alice")).ok_or("no trust file")?;
        p.require(
            records["groups"].get("g2").is_none()
                && lists(&records["groups_at_mark"]["f1"]["g2"], &dave)
                && !lists(&records["groups_at_mark"]["f2"]["g2"], &dave),
            format!("g2 is held only at f1's and f2's marks, dave only at f1's: {records}"),
        )?;
        w.git("carol", &["checkout", "-q", "-B", "other", "origin/f1"])?;
        driver::load(w.m("carol")).need("carol loads other")?;
        driver::group_add(w.m("carol"), "g2", "bob", &Confirm::Yes)
            .need("carol adds bob on other")?;
        w.commit("carol", "bob in g2")?;
        w.git("carol", &["push", "-q", "origin", "other"])?;
        w.fetch("alice")?;
        w.git("alice", &["checkout", "-q", "-B", "other", "origin/other"])?;
        let tip = w.m("alice").vault();
        p.reached();
        let load = driver::load(w.m("alice"));
        p.target(
            load.ok,
            format!(
                "carol, listed at both marks, changes g2 on other: {}",
                load.summary()
            ),
        );
        let (f, _) = group_key_to(
            &w,
            &Vault4::parse(&tip).map_err(|e| e.to_string())?,
            &w.key("dave"),
            "g2",
            &["alice", "bob", "carol", "dave"],
        )?;
        w.put("alice", &f.bytes())?;
        let load = driver::load(w.m("alice"));
        refused_naming(
            p,
            &load,
            "g2",
            &dave,
            "dave's g2 key on other, listed at one mark only",
        );
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G5b and G6: a removal from
/// the vault cuts the key from the deleted groups, and a re-add puts it
/// back in none. alice deletes `prod` = {alice, carol, dave}; dave deletes
/// `g3` = {dave}; alice revokes dave and authorizes him again. dave's new
/// `prod`, with his own key, is refused while alice and carol are listed;
/// his new `g3`, a group whose only member at deletion he was, loads.
///
/// Mutant: a removal leaves `deleted_groups` as it was.
#[test]
fn row_pq_t_group_mark_only_deleted_readd() {
    check("PQ-T-group-mark-only:deleted-readd", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        for who in ["carol", "dave"] {
            driver::group_add(alice, "prod", who, &Confirm::Yes).need("alice fills prod")?;
        }
        driver::murk(alice, &["group", "rm", "prod"]).need("alice deletes prod")?;
        w.commit_push("alice", "prod deleted")?;
        w.pull("dave")?;
        driver::load(w.m("dave")).need("dave loads")?;
        driver::group_create(w.m("dave"), "g3").need("dave creates g3")?;
        driver::add(w.m("dave"), "G3V", "x", Some("g3")).need("dave stores a g3 value")?;
        w.commit_push("dave", "g3")?;
        w.pull("alice")?;
        driver::load(alice).need("alice loads g3")?;
        driver::rm(w.m("dave"), "G3V").need("dave removes g3's value")?;
        driver::murk(w.m("dave"), &["group", "rm", "g3"]).need("dave deletes g3")?;
        w.commit_push("dave", "g3 deleted")?;
        w.pull("alice")?;
        driver::load(alice).need("alice loads g3's deletion")?;
        let dave = fp_of(&w, "dave");
        let records = driver::pq_json(alice).ok_or("no trust file")?;
        p.require(
            lists(&records["deleted_groups"]["prod"], &dave)
                && lists(&records["deleted_groups"]["g3"], &dave),
            format!(
                "deleted_groups lists dave in prod and g3: {}",
                records["deleted_groups"]
            ),
        )?;
        driver::revoke(alice, "dave", &Revoke::default()).need("alice revokes dave")?;
        w.commit_push("alice", "revoke dave")?;
        let bundle = w.bundle_of("dave")?;
        driver::authorize(alice, &bundle, "dave", &Confirm::Yes)
            .need("alice authorizes dave again")?;
        w.commit_push("alice", "re-add dave")?;
        let v = w.vault("alice")?;
        p.reached();
        let records = driver::pq_json(alice).ok_or("no trust file")?;
        p.target(
            !lists(&records["deleted_groups"]["prod"], &dave)
                && records["deleted_groups"].get("g3").is_none(),
            format!(
                "the revoke cut dave from the deleted groups, and the re-add restored none: {}",
                records["deleted_groups"]
            ),
        );
        let (f, _) = group_key_to(&w, &v, &w.key("dave"), "prod", &["dave"])?;
        w.put("alice", &f.bytes())?;
        let load = driver::load(alice);
        refused_naming(
            p,
            &load,
            "prod",
            &dave,
            "dave's new prod while alice and carol are listed",
        );
        let (f, _) = group_key_to(&w, &v, &w.key("dave"), "g3", &["dave"])?;
        w.put("alice", &f.bytes())?;
        let load = driver::load(alice);
        p.target(
            load.ok,
            format!(
                "dave's new g3, whose only member at deletion was cut, loads: {}",
                load.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G5 (second half) and G6:
/// `group rm G --member K` cuts K from G at every mark, and a later `group
/// add` does not restore the mark. alice saves `feature` with `prod` =
/// {alice, carol}; on `main` she takes carol out of `prod` and adds her
/// back. carol's new key for `prod` on `feature` is refused.
///
/// Mutant: a recorded removal from a group leaves the marks as they were.
#[test]
fn row_pq_t_group_mark_only_group_rm_cuts() {
    check("PQ-T-group-mark-only:group-rm-cuts", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "carol", &Confirm::Yes).need("alice adds carol")?;
        w.commit_push("alice", "prod")?;
        w.branch("alice", "feature")?;
        driver::add(alice, "F1", "f", None).need("alice saves on feature")?;
        w.commit_push("alice", "f1")?;
        let carol = fp_of(&w, "carol");
        p.require(
            lists(&mark_groups(alice, "feature")["prod"], &carol),
            "feature's mark lists carol in prod",
        )?;
        w.checkout("alice", "main")?;
        driver::group_rm_member(alice, "prod", "carol").need("alice takes carol out of prod")?;
        w.commit_push("alice", "carol out")?;
        p.reached();
        p.target(
            !lists(&mark_groups(alice, "feature")["prod"], &carol),
            "the removal cut carol from prod at feature's mark",
        );
        driver::group_add(alice, "prod", "carol", &Confirm::Yes).need("alice adds carol back")?;
        w.commit_push("alice", "carol back")?;
        p.target(
            !lists(&mark_groups(alice, "feature")["prod"], &carol),
            "the re-add does not restore the mark",
        );
        w.checkout("alice", "feature")?;
        let (f, _) = group_key_to(
            &w,
            &w.vault("alice")?,
            &w.key("carol"),
            "prod",
            &["alice", "carol"],
        )?;
        w.put("alice", &f.bytes())?;
        let load = driver::load(alice);
        refused_naming(p, &load, "prod", &carol, "carol's new prod key on feature");
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G8: a mark drops no pair.
/// bob authorizes carol, so alice holds carol's pair on bob's word; dave
/// makes `g2` = {dave, carol, alice} on `feature`, which alice holds only at
/// its mark, and bob is not in it. carol's save on `feature` that changes no
/// group loads, and carol's pair stays. After alice's `murk group confirm
/// g2` confirms carol's pair, carol's change to `g2` loads.
///
/// Mutant: the groups at the marks take part in the vouching rule.
#[test]
fn row_pq_t_group_mark_only_g8_positive() {
    check("PQ-T-group-mark-only:g8-positive", |p| {
        let mut w = World::new()?;
        w.machine("alice", "alice")?;
        w.found("alice")?;
        for n in ["bob", "dave"] {
            w.machine(n, n)?;
            w.join("alice", n, &Confirm::Yes)?;
        }
        w.machine("carol", "carol")?;
        let bundle = w.bundle_of("carol")?;
        w.pull("bob")?;
        driver::authorize(w.m("bob"), &bundle, "carol", &Confirm::Yes)
            .need("bob authorizes carol")?;
        w.commit_push("bob", "authorize carol")?;
        for who in ["alice", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need("load bob's authorize")?;
        }
        let (carol, bob) = (fp_of(&w, "carol"), fp_of(&w, "bob"));
        let vouched = |w: &World| {
            driver::pq_records(w.m("alice"))
                .and_then(|r| r.pair_of(&carol).cloned())
                .is_some_and(|p| p.added_by.as_deref() == Some(bob.as_str()))
        };
        p.require(vouched(&w), "alice holds carol's pair on bob's word")?;
        group_at_mark(&w, "feature", "dave", "g2", &["dave", "carol", "alice"])?;
        p.require(
            lists(&mark_groups(w.m("alice"), "feature")["g2"], &carol)
                && !lists(&mark_groups(w.m("alice"), "feature")["g2"], &bob)
                && vouched(&w),
            format!(
                "feature's mark holds g2 with carol, without bob; pair {:?}",
                driver::pq_records(w.m("alice")).and_then(|r| r.pair_of(&carol).cloned())
            ),
        )?;
        w.fetch("carol")?;
        w.git(
            "carol",
            &["checkout", "-q", "-B", "feature", "origin/feature"],
        )?;
        driver::trust(w.m("carol")).need("carol trusts the vault on her machine")?;
        driver::add(w.m("carol"), "C1", "c", None).need("carol saves on feature")?;
        w.commit_push("carol", "c1")?;
        w.pull("alice")?;
        p.reached();
        let load = driver::load(w.m("alice"));
        p.target(
            load.ok,
            format!(
                "alice loads carol's save that changes no group: {}",
                load.summary()
            ),
        );
        let pair = driver::pq_records(w.m("alice")).and_then(|r| r.pair_of(&carol).cloned());
        p.target(
            vouched(&w),
            format!("carol's pair stays recorded on bob's word: {pair:?}"),
        );
        let key = w.key("carol");
        driver::group_confirm(
            w.m("alice"),
            "g2",
            &Confirm::Pair(key.recipient_fp(), key.signer_fp()),
        )
        .need("alice confirms carol's pair with group confirm")?;
        p.require(
            driver::pq_records(w.m("alice"))
                .and_then(|r| r.pair_of(&carol).cloned())
                .is_some_and(|p| p.added_by.is_none()),
            "group confirm confirmed carol's pair here",
        )?;
        w.commit_push("alice", "confirm")?;
        w.pull("carol")?;
        driver::group_add(w.m("carol"), "g2", "bob", &Confirm::Yes).need("carol adds bob to g2")?;
        w.commit_push("carol", "bob in g2")?;
        w.pull("alice")?;
        let load = driver::load(w.m("alice"));
        p.target(
            load.ok,
            format!(
                "after the confirmation, alice loads carol's change to g2: {}",
                load.summary()
            ),
        );
        Ok(())
    });
}

/// SPEC.md rule 9 under Trust in a 4.0 vault, G1 and G3 for a group known
/// only as deleted: rule 7 judges it. alice deletes `prod` = {alice, carol}:
/// bob's new `prod` with his own key is refused, carol's loads. dave
/// deletes `g3` = {dave} and alice revokes him: bob's new `g3` loads, as no
/// member at deletion is still a recipient.
///
/// Mutant: a group known only as deleted is judged as a new group.
#[test]
fn row_pq_t_group_mark_only_deleted_only() {
    check("PQ-T-group-mark-only:deleted-only", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "carol", &Confirm::Yes).need("alice adds carol")?;
        driver::murk(alice, &["group", "rm", "prod"]).need("alice deletes prod")?;
        w.commit_push("alice", "prod deleted")?;
        w.pull("dave")?;
        driver::load(w.m("dave")).need("dave loads")?;
        driver::group_create(w.m("dave"), "g3").need("dave creates g3")?;
        w.commit_push("dave", "g3")?;
        w.pull("alice")?;
        driver::load(alice).need("alice loads g3")?;
        driver::murk(w.m("dave"), &["group", "rm", "g3"]).need("dave deletes g3")?;
        w.commit_push("dave", "g3 deleted")?;
        w.pull("alice")?;
        driver::load(alice).need("alice loads g3's deletion")?;
        let records = driver::pq_json(alice).ok_or("no trust file")?;
        p.require(
            records["groups"].get("prod").is_none()
                && records["deleted_groups"].get("prod").is_some()
                && records["groups_at_mark"]["main"].get("prod").is_none(),
            format!("prod is known only as deleted: {records}"),
        )?;
        let v = w.vault("alice")?;
        let bob = fp_of(&w, "bob");
        p.reached();
        let (f, _) = group_key_to(&w, &v, &w.key("bob"), "prod", &["bob"])?;
        w.put("alice", &f.bytes())?;
        let load = driver::load(alice);
        refused_naming(
            p,
            &load,
            "prod",
            &bob,
            "bob's new prod while its members at deletion are listed",
        );
        let (f, _) = group_key_to(&w, &v, &w.key("carol"), "prod", &["carol"])?;
        w.put("alice", &f.bytes())?;
        let load = driver::load(alice);
        p.target(
            load.ok,
            format!(
                "carol, a member at deletion, makes prod again: {}",
                load.summary()
            ),
        );
        driver::revoke(alice, "dave", &Revoke::default()).need("alice revokes dave")?;
        let v = w.vault("alice")?;
        let (f, _) = group_key_to(&w, &v, &w.key("bob"), "g3", &["bob"])?;
        w.put("alice", &f.bytes())?;
        let load = driver::load(alice);
        p.target(
            load.ok,
            format!(
                "bob makes g3 again, no member at deletion being a recipient: {}",
                load.summary()
            ),
        );
        Ok(())
    });
}
