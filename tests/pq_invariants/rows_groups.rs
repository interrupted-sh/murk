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

use std::path::Path;

use super::driver::{self, Confirm, Ran, StopAt};
use super::vault4::{Aud, Vault4};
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
fn scene() -> Result<World, String> {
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
fn remove_carol(w: &World) -> Result<(), String> {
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
/// reviewers' repro: after `group rm prod --member carol` on `main`, alice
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
