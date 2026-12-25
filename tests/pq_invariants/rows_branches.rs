// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md rule 10 of "Trust in a 4.0 vault" (removals apply on every
//! branch, lines 1287-1292) and of the merge rules that go with it ("Merges in
//! a 4.0 vault", lines 1323-1365), as the tested refusals "Removals on every
//! branch", "Untouched group", "Next-state removal" and "Keyless kinds" state
//! them (lines 1473, 1479, 1480 and 1483).
//!
//! Every row builds its world through the CLI ([`super::driver`]), so today it
//! stops at `murk init --pq` and reports that it did not reach its decisive
//! step. The scenes:
//!
//! - **stale branch** (`stale_scene`): alice, bob and carol share a vault. bob
//!   cuts the branch `b` from `main` and saves ten times on it, so `b` is a
//!   genuine fork, signed by a trusted member, that still lists carol and is
//!   numbered above what one revoke makes. alice then revokes carol on
//!   `main`, which records the removal on her machine.
//! - **merge scene** (`merge_scene`): the same team with a group `ops`
//!   (alice, bob, carol), a shared value `DB` and an `ops` value `GV`. bob's
//!   branch `b` changes values only; alice revokes carol on `main` and saves a
//!   value there.
//!
//! What SPEC.md leaves open, and what these rows assume (each also noted where
//! it is used):
//!
//! - **The message.** Rule 10 gives the refusal of a vault that lists the
//!   removed key (SPEC.md line 1288): "P lists K, which this machine recorded
//!   as removed from this vault. Merge the branch that removed K (the merge
//!   driver removes K and re-encrypts), or re-add K on purpose with `murk
//!   circle authorize` or `murk trust --re-add K`. To read this revision's
//!   values, use `murk salvage`". Every refusal of such a vault must carry
//!   it, at any generation ([`rule10_missing`] reads its fragments, with the
//!   same K in each place); one at or below the removal's generation may say
//!   "rolled back" instead (3.0's wording), for SPEC.md does not order the
//!   two checks. A vault signed by the removed key has no text of its own: it
//!   is expected to say the key was "removed". A refused save is checked for
//!   its outcome only (refused, nothing written).
//! - **How a branch is accepted.** A load never gives a branch its first mark
//!   (SPEC.md rule 6, "Marks are per branch"), so a row that needs a
//!   branch "accepted before" makes a save on it.
//! - **A vault signed by `C` that does not list `C`.** No honest write makes
//!   one, so the row builds it: the vault that dropped `C`, with a `bindings`
//!   entry for `C` and `C`'s signature. The row checks the refusal says the key
//!   was removed, so that a refusal for the planted entry does not count.
//! - **The keyless kinds' conflict markers.** SPEC.md line 1356 gives them:
//!   `<<<<<<< ours (post-quantum vault, format 4.0)` and `>>>>>>> theirs
//!   (vault format 3.0)`, each with its side's `version`, and `||||||| base
//!   (vault format …)` that names the ancestor's kind. The rows build each
//!   label from the side's own `version` (a 4.x side reads "post-quantum
//!   vault, format V", any other "vault format V", as the two examples do),
//!   and read the ancestor's line for `format V` only: SPEC.md leaves the
//!   words around the version of a 4.0 ancestor open.
//! - **"Fresh keys" in a merge.** Line 1473 says the merged audiences have fresh
//!   keys, line 1350 that each takes the revoke side's already-rotated epoch.
//!   Both hold: the epoch is not the ancestor's (carol held that key) and is
//!   the revoke side's (no fresh key is made when one side rotated).

use std::fs;
use std::path::Path;

use super::driver::{self, Confirm, Ran, Revoke};
use super::forge;
use super::json::Json;
use super::keys::Member;
use super::oracles;
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::{Merged, World};
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check};

// ── What the rows share ──

/// carol's recipient fingerprint, the member every scene here removes.
fn carol_fp(w: &World) -> String {
    w.key("carol").recipient_fp().to_string()
}

/// One target from an oracle: the violations it found over one state. No
/// violation: the state holds.
fn judge(p: &mut Probe, what: impl std::fmt::Display, found: &[String]) {
    if found.is_empty() {
        p.target(true, what.to_string());
    } else {
        p.target(false, format!("{what}: {}", found.join("; ")));
    }
}

/// `bytes` as a 4.0 vault. A file that is not one is a failed target: murk
/// wrote something that is no 4.0 file where a state was expected.
fn parse4(p: &mut Probe, what: &str, bytes: &[u8]) -> Option<Vault4> {
    match Vault4::parse(bytes) {
        Ok(v) if v.is_pq() => Some(v),
        Ok(v) => {
            p.target(
                false,
                format!(
                    "{what}: the file is not a 4.0 vault (version {:?})",
                    v.version()
                ),
            );
            None
        }
        Err(e) => {
            p.target(false, format!("{what}: the file does not parse: {e}"));
            None
        }
    }
}

/// Whether the trust file of `m` records `fp` as removed, committed or
/// pending (every read counts a pending record, rule 12).
fn removal_recorded(m: &Machine, fp: &str) -> bool {
    driver::pq_records(m).is_some_and(|r| r.counts_removed(fp))
}

/// alice, bob and carol share a vault holding the shared value `DB`; every
/// machine is synced on `main`.
fn team_with_db() -> Result<World, String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), "DB", "db-0", None).need("alice stores the shared value DB")?;
    w.commit_push("alice", "DB")?;
    w.pull("bob")?;
    w.pull("carol")?;
    Ok(w)
}

fn back_to_main(w: &World, m: &str) -> Result<(), String> {
    w.git(m, &["checkout", "-q", "-f", "main"]).map(|_| ())
}

/// `who`, on the branch they have checked out, saves `n` shared values named
/// `{prefix}1` to `{prefix}{n}`, commits and pushes. Returns the file.
fn saves(w: &World, who: &str, prefix: &str, n: usize) -> Result<Vec<u8>, String> {
    for i in 1..=n {
        driver::add(w.m(who), &format!("{prefix}{i}"), "fork", None)
            .need(&format!("{who} saves {prefix}{i}"))?;
    }
    w.commit_push(who, &format!("{who} saves {n} values"))?;
    Ok(w.m(who).vault())
}

/// bob cuts `name` from `main`, saves `n` times on it, pushes it and goes back
/// to `main`. Returns the fork's file.
fn fork(w: &World, name: &str, n: usize) -> Result<Vec<u8>, String> {
    w.branch("bob", name)?;
    let file = saves(w, "bob", "F", n)?;
    w.checkout("bob", "main")?;
    Ok(file)
}

/// Control: `fork` is a genuine fork. bob signed it, it still lists carol (`c`)
/// and it is numbered at least `base + n`.
fn require_fork(
    p: &Probe,
    w: &World,
    file: &[u8],
    c: &str,
    base: u64,
    n: u64,
) -> Result<(), String> {
    let v = Vault4::parse(file)?;
    p.require(
        v.sig()
            .is_some_and(|(signer, _, _)| signer == w.key("bob").recipient_fp().to_string()),
        "bob signed the fork",
    )?;
    p.require(v.recipient_fps().contains(c), "the fork still lists carol")?;
    p.require(
        v.generation() >= base + n,
        "the fork is numbered well above one revoke",
    )
}

/// Control: `m` loads `rev` on a detached HEAD, which is a history load that
/// writes nothing, and goes back to `main`.
fn control_loads(p: &Probe, w: &World, m: &str, rev: &str, what: &str) -> Result<(), String> {
    w.fetch(m)?;
    w.git(m, &["checkout", "-q", "-f", "--detach", rev])?;
    let files = driver::trust_files(w.m(m));
    let read = driver::load(w.m(m));
    p.require(read.ok, format!("{what}: {}", read.summary()))?;
    p.require(
        oracles::p9_unchanged(&files, &driver::trust_files(w.m(m)), what).is_empty(),
        format!("{what} writes nothing"),
    )?;
    back_to_main(w, m)
}

/// alice revokes carol (`c`) on the branch she has checked out, commits and
/// pushes it. Control: the vault no longer lists carol, and alice's machine
/// records the removal. Returns the generation of the vault that removes her.
fn revoke_here(p: &Probe, w: &World, c: &str) -> Result<u64, String> {
    let alice = w.m("alice");
    driver::revoke(alice, c, &Revoke::default()).need("alice revokes carol")?;
    w.commit_push("alice", "revoke carol")?;
    let now = w.vault("alice")?;
    p.require(
        !now.recipient_fps().contains(c),
        "the vault no longer lists carol",
    )?;
    p.require(
        removal_recorded(alice, c),
        "alice's machine records carol's removal in its trust file",
    )?;
    Ok(now.generation())
}

/// The stale-branch scene: see the module doc.
struct Stale {
    w: World,
    /// carol's recipient fingerprint.
    c: String,
    /// The file of `b`.
    stale: Vec<u8>,
}

/// Build the stale-branch scene and leave alice on `b`, which she has not
/// loaded. Control: before the removal, alice loads `b` on a detached HEAD.
fn stale_scene(p: &Probe) -> Result<Stale, String> {
    let w = team_with_db()?;
    let c = carol_fp(&w);
    let base = w.vault("alice")?.generation();
    let stale = fork(&w, "b", 10)?;
    require_fork(p, &w, &stale, &c, base, 10)?;
    control_loads(
        p,
        &w,
        "alice",
        "origin/b",
        "before the removal, the fork loads",
    )?;
    let removal = revoke_here(p, &w, &c)?;
    p.require(
        Vault4::parse(&stale)?.generation() > removal,
        "the fork is numbered above the removal",
    )?;
    checkout_remote(&w, "alice", "b")?;
    p.require(
        w.m("alice").vault() == stale,
        "alice has the fork on branch b",
    )?;
    Ok(Stale { w, c, stale })
}

/// The places rows 1 to 3 read the stale fork in: its branch, a detached HEAD
/// and outside git (SPEC.md line 1473).
const STALE_PLACES: [Spot; 3] = [Spot::Branch, Spot::Detached, Spot::OutsideGit];

/// A load and a save of the stale fork are refused in each of `spots`, and
/// write nothing.
fn refused_in(
    p: &mut Probe,
    w: &World,
    spots: &[Spot],
    what: &str,
    cause: Cause,
) -> Result<(), String> {
    in_places(w, "alice", spots, |spot, view| {
        let here = format!("{what} {}", spot.label());
        refused_load(p, view, &here, cause);
        refused_save(p, view, &here);
        Ok(())
    })
}

// ── Removals on every branch ──

/// SPEC.md line 1288, rule 10: "a vault that lists the key is refused on every
/// branch, a detached HEAD and outside git, whatever branch the removal was
/// recorded on, at any generation, and whatever the branch's history or
/// marks". Line 1473: "With `C` recorded as removed from main, a branch `b`
/// made before the removal that still lists `C` is refused on load and on save,
/// on `b`, on a detached HEAD and outside git".
///
/// The scene is `stale_scene`: bob's fork `b` was cut before alice's revoke of
/// carol on `main`, and alice has not loaded it. The decisive step is the load
/// and the save of `b` on its branch, on a detached HEAD at it, and in a plain
/// directory with a copy of the file and the same `HOME`. Each is refused with
/// a message that names `murk trust --re-add` and writes nothing: the vault
/// file and the trust files are as they were. A control shows that, before the
/// removal, alice loads the same file on a detached HEAD.
///
/// Mutant: scope a recorded removal to the branch it was recorded on (3.0's
/// `removed_on` test) in the rule that refuses a vault that lists the key.
#[test]
fn row_pq_t_branches_stale() {
    check("PQ-T-branches:stale", |p| {
        let s = stale_scene(p)?;

        p.reached();
        refused_in(p, &s.w, &STALE_PLACES, "the fork b", Cause::Listed)
    });
}

/// SPEC.md line 1473: a stale `b` is refused "also when this machine accepted
/// `b` before". alice accepts `b` first: bob's fork has three saves on it, and
/// a save of alice's on `b` gives the branch a mark on her machine (a load
/// never gives a branch its first mark). bob then saves six times more on `b`,
/// which is the branch's next state, numbered above everything alice records.
/// alice revokes carol on `main`. The decisive step is the load and the save of
/// the next state on `b`, on a detached HEAD at it and outside git.
///
/// Mutant: let a branch with a mark in the trust file skip the removal check
/// (treat a next state of an accepted branch as current history).
#[test]
fn row_pq_t_branches_accepted() {
    check("PQ-T-branches:accepted", |p| {
        let w = team_with_db()?;
        let alice = w.m("alice");
        let c = carol_fp(&w);
        let base = w.vault("alice")?.generation();
        fork(&w, "b", 3)?;
        checkout_remote(&w, "alice", "b")?;
        driver::add(alice, "A1", "alice-on-b", None)
            .need("alice saves on b, which gives b a mark on her machine")?;
        w.commit_push("alice", "alice saves on b")?;
        p.require(
            driver::pq_records(alice).is_some_and(|r| r.branches.contains_key("b")),
            "alice's trust file holds a mark for b",
        )?;
        // bob continues on b: its next state
        w.checkout("bob", "b")?;
        w.pull("bob")?;
        let next = saves(&w, "bob", "G", 6)?;
        w.checkout("bob", "main")?;
        require_fork(p, &w, &next, &c, base, 10)?;
        control_loads(
            p,
            &w,
            "alice",
            "origin/b",
            "before the removal, the next state of b loads",
        )?;
        back_to_main(&w, "alice")?;
        let removal = revoke_here(p, &w, &c)?;
        p.require(
            Vault4::parse(&next)?.generation() > removal,
            "the next state of b is numbered above the removal",
        )?;
        checkout_remote(&w, "alice", "b")?;
        p.require(
            alice.vault() == next,
            "alice has the next state of b on branch b",
        )?;

        p.reached();
        refused_in(p, &w, &STALE_PLACES, "the next state of b", Cause::Listed)
    });
}

/// SPEC.md line 1288: a vault that lists the key is refused "whatever branch
/// the removal was recorded on", and line 1473 "when `b`'s history never held
/// the removal". alice records the removal on a branch `revoke-c` that nobody
/// merges, so neither `b` nor `main` has it in its history. The decisive step
/// is the load and the save of bob's fork `b` on its branch, on a detached HEAD
/// and outside git, and of `main`'s own vault, which still lists carol and
/// holds the generation alice accepted there. All are refused and write
/// nothing.
///
/// Mutant: judge a recorded removal only on the branch it was recorded on, or
/// on branches whose history holds the commit that recorded it (3.0's
/// `removed_at_commit` walk).
#[test]
fn row_pq_t_branches_other_branch() {
    check("PQ-T-branches:other-branch", |p| {
        let w = team_with_db()?;
        let alice = w.m("alice");
        let c = carol_fp(&w);
        let base = w.vault("alice")?.generation();
        let stale = fork(&w, "b", 10)?;
        require_fork(p, &w, &stale, &c, base, 10)?;
        control_loads(
            p,
            &w,
            "alice",
            "origin/b",
            "before the removal, the fork loads",
        )?;
        let main_file = alice.vault();
        w.branch("alice", "revoke-c")?;
        let removal = revoke_here(p, &w, &c)?;
        back_to_main(&w, "alice")?;
        p.require(
            alice.vault() == main_file,
            "main's vault, which lists carol, is back in alice's tree",
        )?;
        let not_ancestor = |tip: &str| {
            w.m("alice")
                .git(&["merge-base", "--is-ancestor", "revoke-c", tip])
                .status
                .code()
                == Some(1)
        };
        p.require(
            not_ancestor("origin/b") && not_ancestor("origin/main"),
            "neither b nor main holds the commit that records the removal",
        )?;
        p.require(
            Vault4::parse(&stale)?.generation() > removal,
            "the fork is numbered above the removal",
        )?;

        p.reached();
        refused_in(
            p,
            &w,
            &[Spot::Branch],
            "main's vault, which lists carol,",
            Cause::RolledBack,
        )?;
        checkout_remote(&w, "alice", "b")?;
        refused_in(p, &w, &STALE_PLACES, "the fork b", Cause::Listed)
    });
}

/// SPEC.md line 1289, rule 10: "a vault signed by the key is refused
/// everywhere". Line 1473: "a vault signed by `C` is refused everywhere".
/// carol saves three times on a branch `c` before alice revokes her on `main`.
/// Two files are read after the removal: carol's own file (a genuine vault she
/// signed, which lists her) and the vault that dropped her, with a `bindings`
/// entry for her and her signature, numbered above everything (which lists her
/// no more, so only the signer is at issue). Each is committed on a branch of
/// alice's machine and refused on that branch, on another branch, on a detached
/// HEAD, outside git and under `MURK_TRUSTED_SIGNERS` naming carol's pair, with
/// a message that says she was removed, and every refusal writes nothing. A
/// control shows that, before the removal, alice loads carol's file.
///
/// Mutant: exempt a vault the removed key signed when it is numbered at or
/// below the removal or read outside the removal's branch (3.0's exempt
/// places), or skip the signer check in `MURK_TRUSTED_SIGNERS` mode.
#[test]
fn row_pq_t_branches_signed_by_removed() {
    check("PQ-T-branches:signed-by-removed", |p| {
        let w = team_with_db()?;
        let alice = w.m("alice");
        let carol = w.key("carol");
        let c = carol_fp(&w);
        w.branch("carol", "c")?;
        let genuine = saves(&w, "carol", "C", 3)?;
        w.checkout("carol", "main")?;
        p.require(
            Vault4::parse(&genuine)?
                .sig()
                .is_some_and(|(signer, _, _)| signer == c),
            "carol signed the file on c",
        )?;
        control_loads(
            p,
            &w,
            "alice",
            "origin/c",
            "before the removal, carol's file loads",
        )?;
        let removal = revoke_here(p, &w, &c)?;
        p.require(
            Vault4::parse(&genuine)?.generation() > removal,
            "carol's file is numbered above the removal",
        )?;
        let mut forged = w.vault("alice")?;
        let beyond = forged.generation() + 20;
        forged.json.set("generation", Json::num(beyond));
        forged.set_binding(&carol.recipient_fp(), &carol.verifying_key());
        forged.sign(&carol);
        let files = [
            ("carol's file from before her removal", genuine),
            (
                "the vault that dropped carol, signed by carol",
                forged.bytes(),
            ),
        ];
        let entry = vec![carol.pair_entry()];

        p.reached();
        for (i, (what, bytes)) in files.iter().enumerate() {
            back_to_main(&w, "alice")?;
            w.branch("alice", &format!("signed-{i}"))?;
            w.put("alice", bytes)?;
            p.require(
                w.commit("alice", "a vault signed by carol")?,
                "the file is committed on its branch",
            )?;
            refused_in(p, &w, &Spot::ALL, what, Cause::Signed)?;
            refused_read(
                p,
                alice,
                &format!("{what}, under MURK_TRUSTED_SIGNERS naming carol"),
                Cause::Signed,
                || driver::load_trusting(alice, &entry),
            );
        }
        Ok(())
    });
}

// ── Merges with a branch from before the removal ──

/// The merge scene: see the module doc.
struct Merge {
    w: World,
    /// carol's recipient fingerprint.
    c: String,
    carol: Member,
    /// `main` before the revoke: what the two sides split from.
    anc: Vault4,
    /// Every audience key carol held before her removal.
    retained: Vec<[u8; 32]>,
    /// `main` after the revoke and a value: the revoke side.
    revoked: Vault4,
}

fn ops() -> Aud {
    Aud::Group("ops".into())
}

/// bob's value changes on a branch: a new shared value, an edit of the shared
/// value `DB` and of the `ops` value `GV`. None changes who is a member.
fn values_on_b(w: &World) -> Result<(), String> {
    let bob = w.m("bob");
    driver::add(bob, "B1", "b-1", None).need("bob adds the shared value B1")?;
    driver::add(bob, "DB", "db-b", None).need("bob edits the shared value DB")?;
    driver::add(bob, "GV", "gv-b", Some("ops")).need("bob edits the ops value GV")?;
    Ok(())
}

/// The merge scene. With `members` there is a second branch, `b-members`, that
/// makes the same changes of values and also authorizes dave.
fn merge_scene(p: &Probe, members: bool) -> Result<Merge, String> {
    let mut w = World::team(&["alice", "bob", "carol"])?;
    let dave = if members {
        w.machine("dave", "dave")?;
        Some(w.bundle_of("dave")?)
    } else {
        None
    };
    let alice = w.m("alice");
    let carol = w.key("carol");
    let c = carol_fp(&w);
    driver::group_create(alice, "ops").need("alice creates the group ops")?;
    for member in ["bob", "carol"] {
        driver::group_add(alice, "ops", member, &Confirm::Yes)
            .need(&format!("alice adds {member} to ops"))?;
    }
    driver::add(alice, "DB", "db-0", None).need("alice stores the shared value DB")?;
    driver::add(alice, "GV", "gv-0", Some("ops")).need("alice stores the ops value GV")?;
    w.commit_push("alice", "ops and two values")?;
    w.pull("bob")?;
    w.pull("carol")?;
    let anc = w.vault("alice")?;
    let retained = oracles::held_keys(&anc, &carol);
    p.require(
        !retained.is_empty() && anc.audience_key(&ops(), &carol).is_some(),
        "carol holds the shared and the ops key before her removal",
    )?;

    // bob's forks, cut before the removal
    w.branch("bob", "b")?;
    values_on_b(&w)?;
    w.commit_push("bob", "values on b")?;
    if let Some(bundle) = &dave {
        w.checkout("bob", "main")?;
        w.branch("bob", "b-members")?;
        values_on_b(&w)?;
        driver::authorize(w.m("bob"), bundle, "dave", &Confirm::Yes)
            .need("bob authorizes dave on b-members")?;
        w.commit_push("bob", "values and a member on b-members")?;
    }
    w.checkout("bob", "main")?;

    // alice's revoke, and a value after it
    revoke_here(p, &w, &c)?;
    driver::add(alice, "M1", "m-1", None).need("alice stores a shared value after the revoke")?;
    w.commit_push("alice", "a value after the revoke")?;
    w.fetch("alice")?;
    let revoked = w.vault("alice")?;
    for aud in [Aud::Shared, ops()] {
        p.require(
            anc.envelope(&aud).map(|e| e.0) != revoked.envelope(&aud).map(|e| e.0),
            format!("the revoke rotated {}", aud.label()),
        )?;
    }
    Ok(Merge {
        w,
        c,
        carol,
        anc,
        retained,
        revoked,
    })
}

/// One merge of `theirs` into the branch `ours` (both as origin has them),
/// made by `m` with its key.
struct Trial {
    merged: Merged,
    head: String,
    ours: Vec<u8>,
}

fn merge_in(w: &World, m: &str, ours: &str, theirs: &str) -> Result<Trial, String> {
    checkout_remote(w, m, ours)?;
    let head = w.head(m)?;
    let ours_file = w.m(m).vault();
    let merged = w.merge(m, &format!("origin/{theirs}"));
    Ok(Trial {
        merged,
        head,
        ours: ours_file,
    })
}

/// The epoch of an audience's envelope.
fn epoch(v: &Vault4, aud: &Aud) -> Option<[u8; 16]> {
    v.envelope(aud).map(|e| e.0)
}

/// What a clean keyed merge of a branch from before carol's removal with the
/// branch that holds it must show (SPEC.md line 1473 and lines 1350 and 1356):
/// clean, no carol, a fresh key and epoch for each audience that held her (the
/// revoke side's), nothing she opens, every value under its audience's epoch,
/// bob's values re-sealed with `revoked_at`, no value lost, and a load.
fn judge_clean(p: &mut Probe, s: &Merge, t: &Trial, what: &str) {
    let alice = s.w.m("alice");
    p.note(format!("{what}: {}", t.merged.git.summary()));
    p.target(
        t.merged.clean(),
        format!("{what}: the keyed merge is clean"),
    );
    let Some(v) = parse4(p, what, &t.merged.file) else {
        return;
    };
    p.target(
        !v.recipient_fps().contains(&s.c),
        format!("{what}: the result does not list carol"),
    );
    for aud in [Aud::Shared, ops()] {
        let got = epoch(&v, &aud);
        p.target(
            got.is_some() && got != epoch(&s.anc, &aud),
            format!(
                "{what}: {} has a fresh key, not the epoch carol held",
                aud.label()
            ),
        );
        p.target(
            got.is_some() && got == epoch(&s.revoked, &aud),
            format!(
                "{what}: {} takes the revoke side's already rotated epoch, no key is made",
                aud.label()
            ),
        );
    }
    judge(
        p,
        format!("{what}: nothing carol opens, by her identity or a key she held"),
        &oracles::p2_removal(&v, &s.carol, &s.retained, None),
    );
    judge(
        p,
        format!("{what}: every value is under its audience's epoch"),
        &oracles::p7_epochs(&v),
    );
    judge(
        p,
        format!("{what}: bob's values are re-sealed with revoked_at"),
        &oracles::p7_revoked_at(&v, &["B1", "DB", "GV"]),
    );
    let read = driver::load(alice);
    p.note(format!(
        "{what}: alice loads the result: {}",
        read.summary()
    ));
    p.target(read.ok, format!("{what}: the merged branch loads"));
    let values = read.values();
    let held = [("B1", "b-1"), ("DB", "db-b"), ("GV", "gv-b"), ("M1", "m-1")];
    p.target(
        held.iter()
            .all(|(k, want)| values.get(*k).is_some_and(|got| got == want)),
        format!("{what}: no value of either side is lost"),
    );
}

/// SPEC.md line 1473: "A keyed merge of main into `b` ... where `b` changed
/// values but not the member list, is clean: the result does not list `C`, its
/// audiences have fresh keys, `b`'s values are re-sealed with `revoked_at`, and
/// the merged `b` loads." Lines 1350 and 1347: a one-sided removal is taken, each
/// audience that held the key takes the revoke side's already rotated epoch, and
/// the other side's values are re-sealed under it with `revoked_at`.
///
/// The scene is `merge_scene`: bob's `b` edits `DB` and `GV` and adds `B1`
/// (shared and `ops` audiences, no member change) before alice's revoke of
/// carol on `main`, which then saves `M1`. The decisive step is alice's keyed
/// merge of `origin/main` into `b`, which alice's machine loads afterwards.
///
/// Mutant: make a keyed merge that takes a one-sided removal a conflict, as 3.0
/// does, or seal bob's values under a key carol held or without `revoked_at`.
#[test]
fn row_pq_t_branches_merge_main_into_b() {
    check("PQ-T-branches:merge-main-into-b", |p| {
        let s = merge_scene(p, false)?;
        checkout_remote(&s.w, "alice", "b")?;
        p.require(
            Vault4::parse(&s.w.m("alice").vault())?
                .recipient_fps()
                .contains(&s.c),
            "alice has b, which lists carol",
        )?;

        p.reached();
        let t = merge_in(&s.w, "alice", "b", "main")?;
        judge_clean(p, &s, &t, "alice merges main into b");
        Ok(())
    });
}

/// SPEC.md line 1473, the other direction: "A keyed merge ... (and of `b` into
/// main), where `b` changed values but not the member list, is clean". The
/// scene is `merge_scene`; the decisive step is alice's keyed merge of
/// `origin/b` into `main`, which alice's machine loads afterwards.
///
/// Mutant: the same as for `merge-main-into-b`, in the branch of the merge
/// that has the revoke as ours.
#[test]
fn row_pq_t_branches_merge_b_into_main() {
    check("PQ-T-branches:merge-b-into-main", |p| {
        let s = merge_scene(p, false)?;
        checkout_remote(&s.w, "alice", "main")?;

        p.reached();
        let t = merge_in(&s.w, "alice", "main", "b")?;
        judge_clean(p, &s, &t, "alice merges b into main");
        Ok(())
    });
}

/// SPEC.md line 1473: "Where `b` also changed the member list, the merge is a
/// conflict." Line 1350: "The merge is a conflict too when the stale branch
/// also added or removed a recipient". Line 1354: "A keyed merge with a
/// conflict makes no fresh key and signs nothing, and exits 1. Its file is ours
/// with the merged changes the conflict lets through: ours' envelopes ... and
/// ours' signature."
///
/// The scene is `merge_scene` with a second branch `b-members` that makes
/// bob's changes of values and also authorizes dave. A control shows that the
/// merge with `b`, which changes values only, is clean. The decisive step is
/// alice's keyed merge of `b-members` with `main`, in both directions: each is
/// a conflict that signs nothing, keeps ours' envelopes and ours' signature.
///
/// Mutant: let a keyed merge resolve a removal on one side together with a
/// recipient added on the other, or sign or re-key the result of a conflict.
#[test]
fn row_pq_t_branches_merge_members() {
    check("PQ-T-branches:merge-members", |p| {
        let s = merge_scene(p, true)?;
        let control = merge_in(&s.w, "alice", "b", "main")?;
        p.require(
            control.merged.clean(),
            format!(
                "control: the merge of main into b, which changed values only, is clean: {}",
                control.merged.git.summary()
            ),
        )?;
        s.w.reset_to("alice", &control.head)?;

        p.reached();
        for (ours, theirs) in [("b-members", "main"), ("main", "b-members")] {
            let what = format!("alice merges {theirs} into {ours}");
            let t = merge_in(&s.w, "alice", ours, theirs)?;
            p.note(format!("{what}: {}", t.merged.git.summary()));
            p.target(
                t.merged.conflicted && !t.merged.git.ok,
                format!("{what}: the keyed merge is a conflict"),
            );
            let before = Vault4::parse(&t.ours)?;
            if let Some(v) = parse4(p, &what, &t.merged.file) {
                p.target(
                    v.sig() == before.sig(),
                    format!("{what}: the file carries ours' signature, nothing is signed"),
                );
                p.target(
                    v.envelopes() == before.envelopes(),
                    format!("{what}: the file has ours' envelopes, no fresh key is made"),
                );
            }
            s.w.reset_to("alice", &t.head)?;
        }
        Ok(())
    });
}

// ── After a deliberate re-add ──

/// SPEC.md line 1292: "Only a deliberate re-add lifts it: this machine's own
/// `circle authorize` of the key, or `murk trust --re-add KEY`." Line 1473:
/// "After `murk trust --re-add C` ... `b` loads."
///
/// The scene is `stale_scene`. A control shows that alice's load of `b` is
/// refused. The decisive step is `murk trust --re-add` of carol on `main`,
/// whose vault does not list her (a consent only, nothing is written); after
/// it the trust file no longer records the removal and alice's load of `b`
/// succeeds.
///
/// Mutant: keep a removal in force on a branch the re-add was not made on, or
/// record the re-add per branch.
#[test]
fn row_pq_t_branches_re_add() {
    check("PQ-T-branches:re-add", |p| {
        let s = stale_scene(p)?;
        let alice = s.w.m("alice");
        p.require(
            driver::load(alice).refused(),
            "control: before the re-add, alice's load of b is refused",
        )?;
        back_to_main(&s.w, "alice")?;
        let main_file = alice.vault();

        p.reached();
        let re_add = driver::trust_re_add(alice, &s.c);
        p.note(format!("murk trust --re-add: {}", re_add.summary()));
        p.target(re_add.ok, "murk trust --re-add of carol succeeds on main");
        p.target(alice.vault() == main_file, "the consent writes no vault");
        p.target(
            !removal_recorded(alice, &s.c),
            "the trust file no longer records carol as removed",
        );
        checkout_remote(&s.w, "alice", "b")?;
        let read = driver::load(alice);
        p.note(format!(
            "alice loads b after the re-add: {}",
            read.summary()
        ));
        p.target(read.ok, "after the re-add, alice loads b");
        p.target(alice.vault() == s.stale, "the load leaves b as it was");
        Ok(())
    });
}

/// SPEC.md line 1290, rule 10: "no 4.0 save writes a vault that lists the key,
/// except this machine's own `circle authorize` of it, which re-adds it", and
/// line 1473: "or this machine's own `circle authorize` of `C`, `b` loads."
///
/// The scene is `stale_scene`; carol's bundle is the one `murk init --pq`
/// printed on her machine. A control shows that alice's load of `b` is refused.
/// The decisive step is alice's `circle authorize` of carol's bundle on `main`;
/// the vault then lists carol, the trust file no longer records her as removed
/// and alice's load of `b` succeeds.
///
/// Mutant: keep the removal in force after this machine's own `circle
/// authorize` of the key, or refuse that authorize as a save that lists the key.
#[test]
fn row_pq_t_branches_authorize() {
    check("PQ-T-branches:authorize", |p| {
        let s = stale_scene(p)?;
        let alice = s.w.m("alice");
        let bundle = s.w.bundle_of("carol")?;
        p.require(
            driver::load(alice).refused(),
            "control: before the authorize, alice's load of b is refused",
        )?;
        back_to_main(&s.w, "alice")?;

        p.reached();
        let authorize = driver::authorize(alice, &bundle, "carol", &Confirm::Yes);
        p.note(format!("circle authorize: {}", authorize.summary()));
        p.target(
            authorize.ok,
            "alice's own circle authorize of carol succeeds on main",
        );
        p.target(
            s.w.vault("alice")
                .is_ok_and(|v| v.recipient_fps().contains(&s.c)),
            "the vault lists carol again",
        );
        p.target(
            !removal_recorded(alice, &s.c),
            "the trust file no longer records carol as removed",
        );
        s.w.commit("alice", "authorize carol again")?;
        checkout_remote(&s.w, "alice", "b")?;
        let read = driver::load(alice);
        p.note(format!(
            "alice loads b after the authorize: {}",
            read.summary()
        ));
        p.target(read.ok, "after the authorize, alice loads b");
        Ok(())
    });
}

// ── A group the revoke rotated and the stale side did not touch ──

/// SPEC.md line 1479: "A merge of a branch from before a revoke, by a key that
/// is not a member of a group the revoke rotated and the stale side did not
/// touch, is clean: that group's epoch comes from the revoke side." Line 1350:
/// "So a merging key that is not in a group the revoke rotated, and that the
/// stale side did not touch, still merges cleanly: that group is carried from
/// the revoke side as it is."
///
/// alice makes the group `ops` with carol; bob is not in it. bob's branch `b`
/// adds a shared value and edits `DB` (the group is untouched). alice revokes
/// carol on `main`, which rotates `shared` and `ops`. The decisive step is
/// bob's keyed merge of `main` into `b` and of `b` into `main` (bob cannot open
/// `ops`): each is clean, the result does not list carol, and `ops` has the
/// revoke side's envelope and its `GV` ciphertext, byte for byte.
///
/// Mutant: make a fresh key for a group the revoke rotated, or call the
/// audience a conflict, when the merging key is not a member of it.
#[test]
fn row_pq_untouched_group() {
    check("PQ-T-untouched-group", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        let carol = w.key("carol");
        let c = carol_fp(&w);
        driver::group_create(alice, "ops").need("alice creates the group ops")?;
        driver::group_add(alice, "ops", "carol", &Confirm::Yes).need("alice adds carol to ops")?;
        driver::add(alice, "DB", "db-0", None).need("alice stores the shared value DB")?;
        driver::add(alice, "GV", "gv-0", Some("ops")).need("alice stores the ops value GV")?;
        w.commit_push("alice", "ops with carol")?;
        w.pull("bob")?;
        w.pull("carol")?;
        let anc = w.vault("alice")?;
        p.require(
            anc.audience_key(&ops(), &carol).is_some()
                && anc.audience_key(&ops(), &w.key("bob")).is_none(),
            "carol opens ops and bob does not, in the ancestor",
        )?;
        w.branch("bob", "b")?;
        driver::add(bob, "B1", "b-1", None).need("bob adds a shared value on b")?;
        driver::add(bob, "DB", "db-b", None).need("bob edits the shared value on b")?;
        w.commit_push("bob", "values on b")?;
        w.checkout("bob", "main")?;
        let stale = Vault4::parse(&w.m("bob").vault_at("origin/b"))?;
        p.require(
            epoch(&stale, &ops()) == epoch(&anc, &ops()),
            "the stale side did not touch ops",
        )?;
        revoke_here(p, &w, &c)?;
        let revoked = w.vault("alice")?;
        p.require(
            epoch(&revoked, &ops()) != epoch(&anc, &ops()) && !revoked.recipient_fps().contains(&c),
            "the revoke rotated ops and removed carol",
        )?;
        let gv = Place::Sealed(ops(), Slot::Secret("GV".into()));
        let carried = |v: &Vault4| v.ciphertexts().into_iter().find(|(at, _)| *at == gv);
        p.require(carried(&revoked).is_some(), "main holds the ops value GV")?;
        w.fetch("bob")?;

        p.reached();
        for (ours, theirs) in [("b", "main"), ("main", "b")] {
            let what = format!("bob merges {theirs} into {ours}");
            let t = merge_in(&w, "bob", ours, theirs)?;
            p.note(format!("{what}: {}", t.merged.git.summary()));
            p.target(
                t.merged.clean(),
                format!("{what}: the keyed merge is clean"),
            );
            if let Some(v) = parse4(p, &what, &t.merged.file) {
                p.target(
                    v.envelope(&ops()) == revoked.envelope(&ops()),
                    format!("{what}: the envelope of ops is the revoke side's, carried as it is"),
                );
                p.target(
                    carried(&v) == carried(&revoked),
                    format!("{what}: the ops value GV is the revoke side's, carried as it is"),
                );
                p.target(
                    !v.recipient_fps().contains(&c),
                    format!("{what}: the result does not list carol"),
                );
                judge(
                    p,
                    format!("{what}: carol opens nothing of the result"),
                    &oracles::p2_removal(&v, &carol, &oracles::held_keys(&anc, &carol), None),
                );
            }
            w.reset_to("bob", &t.head)?;
        }
        Ok(())
    });
}

// ── A removal recorded by a next-state load ──

/// SPEC.md line 1480: "A removal that a next-state load of a branch this
/// machine accepted before records ... is such a record too, so it then
/// applies on every branch, main included" (rule 10, line 1292).
///
/// bob cuts `feat` and saves once; alice accepts it with a save of her own,
/// which gives `feat` a mark on her machine (a load never does). A control
/// shows that alice loads `main`, which lists carol, and that no removal is
/// recorded. bob revokes carol on `feat`, on top of alice's save: that is
/// `feat`'s next state. The decisive step is alice's fast-forward to it and the
/// load, which records the removal; after it `main`'s vault, which lists carol,
/// is refused on `main` and writes nothing.
///
/// Mutant: record a removal of a next-state load only for the branch of that
/// load (3.0's `removed_on` scope).
#[test]
fn row_pq_t_next_state_removal() {
    check("PQ-T-next-state-removal", |p| {
        let w = team_with_db()?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        let c = carol_fp(&w);
        w.branch("bob", "feat")?;
        saves(&w, "bob", "F", 1)?;
        checkout_remote(&w, "alice", "feat")?;
        driver::add(alice, "A1", "alice-on-feat", None)
            .need("alice saves on feat, which gives feat a mark on her machine")?;
        w.commit_push("alice", "alice saves on feat")?;
        p.require(
            driver::pq_records(alice).is_some_and(|r| r.branches.contains_key("feat")),
            "alice's trust file holds a mark for feat",
        )?;
        back_to_main(&w, "alice")?;
        p.require(
            driver::load(alice).ok && !removal_recorded(alice, &c),
            "control: alice loads main, which lists carol, and records no removal",
        )?;
        w.pull("bob")?;
        driver::revoke(bob, &c, &Revoke::default()).need("bob revokes carol on feat")?;
        w.commit_push("bob", "revoke carol on feat")?;
        w.checkout("alice", "feat")?;
        w.pull("alice")?;
        p.require(
            !w.vault("alice")?.recipient_fps().contains(&c),
            "alice has the next state of feat, which no longer lists carol",
        )?;

        p.reached();
        let next = driver::load(alice);
        p.note(format!("the next-state load of feat: {}", next.summary()));
        p.target(next.ok, "alice's load of feat's next state succeeds");
        p.target(
            removal_recorded(alice, &c),
            "that load records carol's removal in the trust file",
        );
        back_to_main(&w, "alice")?;
        refused_load(
            p,
            alice,
            "main's vault, which lists carol,",
            Cause::RolledBack,
        );
        refused_save(p, alice, "main's vault, which lists carol,");
        Ok(())
    });
}

// ── Keyless merges across kinds ──

/// The marker lines of a conflicted file: those that start with `<<<<<<<`,
/// `|||||||` or `>>>>>>>`, one element each.
fn marker_lines(file: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(file)
        .lines()
        .filter(|l| {
            l.starts_with("<<<<<<<") || l.starts_with("|||||||") || l.starts_with(">>>>>>>")
        })
        .map(str::to_string)
        .collect()
}

/// How a keyless conflict marker names a side whose header says `version`
/// (SPEC.md line 1356: `(post-quantum vault, format 4.0)` for a 4.0 side and
/// `(vault format 3.0)` for a 3.x one, each with the side's `version`).
fn kind_label(version: &str) -> String {
    if version.starts_with("4.") {
        format!("post-quantum vault, format {version}")
    } else {
        format!("vault format {version}")
    }
}

/// What the conflict markers of `file` get wrong (SPEC.md line 1356): the
/// line `<<<<<<< ours (…)` and the line `>>>>>>> theirs (…)` must read exactly
/// as [`kind_label`] gives for the versions `ours` and `theirs` carry, and a
/// line `||||||| base (…)` must name the ancestor's kind (`format` and its
/// `base` version), the three in this order. Nothing wrong: empty.
fn marker_faults(file: &[u8], ours: &str, theirs: &str, base: &str) -> Vec<String> {
    let lines = marker_lines(file);
    let line_at = |want: &str| lines.iter().position(|l| l.as_str() == want);
    let want_ours = format!("<<<<<<< ours ({})", kind_label(ours));
    let want_theirs = format!(">>>>>>> theirs ({})", kind_label(theirs));
    let (o, t) = (line_at(&want_ours), line_at(&want_theirs));
    let b = lines.iter().position(|l| l.starts_with("||||||| base ("));
    let mut found = Vec::new();
    if o.is_none() {
        found.push(format!("no marker line `{want_ours}`"));
    }
    if t.is_none() {
        found.push(format!("no marker line `{want_theirs}`"));
    }
    match b.map(|i| lines[i].as_str()) {
        None => found.push("no marker line `||||||| base (…)` for the ancestor".to_string()),
        Some(line) if !(line.ends_with(')') && line.contains(&format!("format {base}"))) => {
            found.push(format!(
                "the marker `{line}` does not name the ancestor's kind (format {base})"
            ));
        }
        Some(_) => {}
    }
    if let (Some(o), Some(b), Some(t)) = (o, b, t)
        && !(o < b && b < t)
    {
        found.push("the marker lines are not in the order ours, base, theirs".to_string());
    }
    found
}

/// The `version` of the vault `m` has at `rev`.
fn version_at(m: &Machine, rev: &str) -> Result<String, String> {
    Vault4::parse(&m.vault_at(rev))?
        .version()
        .map(str::to_string)
        .ok_or_else(|| format!("{rev}: the vault has no version"))
}

/// SPEC.md line 1356 and line 1483: "The keyless driver judges kinds from the
/// headers only: an input set that mixes a 4.0 file with a 2.x or 3.x file
/// exits 1 with conflict markers that name both kinds: `<<<<<<< ours
/// (post-quantum vault, format 4.0)` and `>>>>>>> theirs (vault format 3.0)`,
/// each with the side's `version`, and `||||||| base (vault format …)` naming
/// the ancestor's kind, so a merge of two 3.x sides over a 4.0 ancestor names
/// it." And line 1325: "A side, ancestor or result of another kind than 4.0,
/// when another input is 4.0, is refused like an input of another vault."
///
/// alice's `main` holds a 4.0 vault. Branch `side-4` has it with a keyed save
/// of alice's; branches `side-3x` and `side-3x-b` hold two different 3.x vaults
/// written by murk itself and numbered to the same vault id. A control shows
/// that a keyless merge of a side whose signed view equals ours' exits 0. The
/// decisive step is alice's keyless merge of the 3.x file into the 4.0 one, of
/// the 4.0 file into the 3.x one, and of one 3.x file into the other (two 3.x
/// sides over the 4.0 ancestor `main`): each exits 1 with conflict markers,
/// `<<<<<<< ours (…)` and `>>>>>>> theirs (…)` reading exactly as the SPEC's
/// two examples do for each side's `version`, and a `||||||| base (…)` line
/// that names the ancestor's kind (4.0), in this order.
///
/// Mutant: judge a side's kind from its bytes' parse instead of its header, let
/// the keyless driver take a 3.x side and exit 0, or leave the ancestor out of
/// the markers (so that two 3.x sides over a 4.0 ancestor do not show it).
#[test]
fn row_pq_t_keyless_kinds() {
    check("PQ-T-keyless-kinds", |p| {
        let w = World::team(&["alice"])?;
        let alice = w.m("alice");
        driver::add(alice, "DB", "db-0", None).need("alice stores the shared value DB")?;
        w.commit_push("alice", "DB")?;
        let base = Vault4::parse(&alice.vault())?;
        let id = vault4::to_hex(&base.vault_id().ok_or("the vault has an id")?);
        let legacy = forge::legacy_vault_with_id(&id, 5000, ".murk")?;
        let legacy_b = forge::legacy_vault_with_id(&id, 5001, ".murk")?;
        for file in [&legacy, &legacy_b] {
            p.require(
                Vault4::parse(file).is_ok_and(|v| v.version().is_some_and(|v| v.starts_with("3."))),
                "the file written for the id is a 3.x vault",
            )?;
        }
        p.require(
            legacy != legacy_b,
            "the two 3.x files differ, so that git runs the driver on them",
        )?;
        w.branch("alice", "side-4")?;
        driver::add(alice, "OURS", "ours", None).need("alice saves on side-4")?;
        p.require(
            w.commit("alice", "a keyed save")?,
            "alice commits on side-4",
        )?;
        let side4 = alice.vault();
        let mut same = Vault4::parse(&side4)?;
        same.sign(&w.key("alice"));
        back_to_main(&w, "alice")?;
        w.branch("alice", "side-same")?;
        w.put("alice", &same.bytes())?;
        p.require(
            w.commit("alice", "ours, signed again")?,
            "alice commits side-same",
        )?;
        for (branch, file) in [("side-3x", &legacy), ("side-3x-b", &legacy_b)] {
            back_to_main(&w, "alice")?;
            w.branch("alice", branch)?;
            w.put("alice", file)?;
            p.require(
                w.commit("alice", "a 3.x vault")?,
                format!("alice commits {branch}"),
            )?;
        }

        w.checkout("alice", "side-4")?;
        let head = w.head("alice")?;
        let control = w.merge_keyless("alice", "side-same");
        p.require(
            control.clean(),
            format!(
                "control: a keyless merge of a side whose signed view equals ours' exits 0: {}",
                control.git.summary()
            ),
        )?;
        w.reset_to("alice", &head)?;
        let ancestor = version_at(alice, "main")?;

        p.reached();
        for (ours, theirs) in [
            ("side-4", "side-3x"),
            ("side-3x", "side-4"),
            ("side-3x", "side-3x-b"),
        ] {
            let what = format!("the keyless merge of {theirs} into {ours}");
            w.git("alice", &["checkout", "-q", "-f", ours])?;
            let head = w.head("alice")?;
            let (ours_version, theirs_version) =
                (version_at(alice, ours)?, version_at(alice, theirs)?);
            let merged = w.merge_keyless("alice", theirs);
            p.note(format!("{what}: {}", merged.git.summary()));
            p.target(
                merged.conflicted && merged.git.code == Some(1),
                format!("{what} exits 1"),
            );
            let text = String::from_utf8_lossy(&merged.file).into_owned();
            p.target(
                text.contains("<<<<<<<") && text.contains(">>>>>>>"),
                format!("{what} leaves conflict markers in the file"),
            );
            p.note(format!(
                "{what}: marker lines: {}",
                marker_lines(&merged.file).join(" / ")
            ));
            judge(
                p,
                format!(
                    "{what}: the markers name ours ({ours_version}), theirs ({theirs_version}) and the ancestor ({ancestor}) as the SPEC words them"
                ),
                &marker_faults(&merged.file, &ours_version, &theirs_version, &ancestor),
            );
            w.reset_to("alice", &head)?;
        }
        Ok(())
    });
}

/// The marker check reads the SPEC's labels exactly: it accepts the SPEC's
/// two examples with an ancestor, and refuses the vaguer markers an earlier
/// reading (a `4.0` and a `3.` anywhere on a marker line) let through, a
/// missing ancestor line, a wrong kind for the ancestor and a wrong order.
#[test]
fn keyless_marker_check_reads_the_spec_labels() {
    let file = |ours: &str, base: &str, theirs: &str| {
        format!(
            "{{\n<<<<<<< ours ({ours})\n{{\"a\":1}}\n{base}\n{{\"a\":0}}\n=======\n{{\"a\":2}}\n>>>>>>> theirs ({theirs})\n}}\n"
        )
        .into_bytes()
    };
    let exact = file(
        "post-quantum vault, format 4.0",
        "||||||| base (post-quantum vault, format 4.0)",
        "vault format 3.0",
    );
    assert_eq!(
        marker_faults(&exact, "4.0", "3.0", "4.0"),
        Vec::<String>::new()
    );
    // two 3.x sides over a 4.0 ancestor
    let two = file(
        "vault format 3.0",
        "||||||| base (vault format 4.0)",
        "vault format 3.0",
    );
    assert_eq!(
        marker_faults(&two, "3.0", "3.0", "4.0"),
        Vec::<String>::new()
    );
    // markers that only mention both versions
    let vague = file("4.0 vault", "||||||| base", "3.x vault");
    assert!(!marker_faults(&vague, "4.0", "3.0", "4.0").is_empty());
    // ours and theirs swapped
    assert!(!marker_faults(&exact, "3.0", "4.0", "4.0").is_empty());
    // the ancestor named as 3.x when it is 4.0
    let wrong_base = file(
        "vault format 3.0",
        "||||||| base (vault format 3.0)",
        "vault format 3.0",
    );
    assert!(!marker_faults(&wrong_base, "3.0", "3.0", "4.0").is_empty());
    // the ancestor line after theirs
    let late = b"<<<<<<< ours (vault format 3.0)\n=======\n>>>>>>> theirs (vault format 3.0)\n||||||| base (vault format 4.0)\n";
    assert!(!marker_faults(late, "3.0", "3.0", "4.0").is_empty());
}

// ── CLI surface to move into driver.rs ──
//
// The places a vault is read in, and what a refused read or save must leave.
// `rows_durability` uses them too.

/// A place a vault is read in (SPEC.md line 1288: "on every branch, a detached
/// HEAD and outside git").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spot {
    /// The branch checked out now.
    Branch,
    /// Another branch, cut at the same commit.
    OtherBranch,
    /// A detached HEAD at the same commit.
    Detached,
    /// A plain directory that holds a copy of the vault file, with the same
    /// `HOME`, and this machine's trust records for the vault (its pin and
    /// `<hash>.pq.json`) laid at that path: trust records belong to one vault
    /// path (SPEC.md rule 7 under Trust in a 4.0 vault, One path), so the
    /// facts this machine keeps apply outside git only where they are kept
    /// for the path it reads.
    OutsideGit,
}

impl Spot {
    pub const ALL: [Self; 4] = [
        Self::Branch,
        Self::OtherBranch,
        Self::Detached,
        Self::OutsideGit,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Branch => "on its branch",
            Self::OtherBranch => "on another branch",
            Self::Detached => "on a detached HEAD",
            Self::OutsideGit => "outside git",
        }
    }
}

/// A copy of `m`'s working vault in a plain directory, read by the same person
/// with the same `HOME`, and the trust records `m` keeps for its vault copied
/// to the plain path's pin (the first candidate murk looks for outside git:
/// the hash of the vault path with its directory resolved). Returns the copy
/// and the record files it laid, which the caller removes.
pub fn plain_copy(m: &Machine) -> Result<(Machine, Vec<std::path::PathBuf>), String> {
    use sha2::{Digest, Sha256};
    let dir = m.dir.with_file_name(format!("{}-plain", m.name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::copy(m.dir.join(".murk"), dir.join(".murk")).map_err(|e| e.to_string())?;
    let mut laid = Vec::new();
    if let (Some(pin), Some(pq)) = (driver::pin_file(m), driver::pq_file(m)) {
        // The plain form murk hashes (`git::real_dir`): on Windows
        // `fs::canonicalize` gives the verbatim `\\?\C:\…` spelling, which
        // hashes to a pin path murk never reads.
        let real = crate::common::real_path(&dir).join(".murk");
        let hash: String = Sha256::digest(real.to_string_lossy().as_bytes())
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect();
        let to = driver::pin_dir(m).join(format!("{hash}.json"));
        for (from, to) in [(pin, to.clone()), (pq, to.with_extension("pq.json"))] {
            if from.exists() {
                fs::copy(&from, &to).map_err(|e| e.to_string())?;
                laid.push(to);
            }
        }
    }
    Ok((Machine { dir, ..m.clone() }, laid))
}

/// Run `each` once for each of `spots`, with `m`'s vault file as it is in
/// each, and leave `m` on the branch (or the commit) it started on. The other
/// branch is `elsewhere`.
pub fn in_places(
    w: &World,
    m: &str,
    spots: &[Spot],
    mut each: impl FnMut(Spot, &Machine) -> Result<(), String>,
) -> Result<(), String> {
    let mach = w.m(m).clone();
    let branch = w.git(m, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    let home = if branch == "HEAD" { w.head(m)? } else { branch };
    for &spot in spots {
        let mut laid = Vec::new();
        let view = match spot {
            Spot::Branch => mach.clone(),
            Spot::OtherBranch => {
                w.git(m, &["checkout", "-q", "-f", "-B", "elsewhere"])?;
                mach.clone()
            }
            Spot::Detached => {
                w.git(m, &["checkout", "-q", "-f", "--detach"])?;
                mach.clone()
            }
            Spot::OutsideGit => {
                let (view, files) = plain_copy(&mach)?;
                laid = files;
                view
            }
        };
        let done = each(spot, &view);
        for f in laid {
            let _ = fs::remove_file(f);
        }
        done?;
        w.git(m, &["checkout", "-q", "-f", &home])?;
    }
    Ok(())
}

/// What a refusal of a vault that lists or was signed by a removed key must
/// say. A vault that lists the key carries rule 10's message (SPEC.md line
/// 1288, see [`rule10_missing`]); one signed by the key has no text in SPEC.md
/// (see the module doc).
#[derive(Clone, Copy, Debug)]
pub enum Cause {
    /// Numbered above the removal: rule 10's message.
    Listed,
    /// At or below the removal's generation: rule 10's message, or "rolled
    /// back" (SPEC.md does not order the two checks).
    RolledBack,
    /// Signed by the removed key: says it was removed.
    Signed,
}

/// The fragments of rule 10's refusal (SPEC.md line 1288) that `shown` lacks.
/// The message reads "P lists K, which this machine recorded as removed from
/// this vault (this holds at every place of the vault on this machine: Q…).
/// Merge the branch that removed K (the merge driver removes K and
/// re-encrypts), or re-add K on purpose with `murk circle authorize` or `murk
/// trust --re-add K`. To read this revision's values, use `murk salvage`".
/// `P` is a path and `K` the key, which must be the same in each place it
/// appears; line breaks and runs of spaces count as one space. Nothing
/// missing: empty.
pub fn rule10_missing(shown: &str) -> Vec<String> {
    const WHICH: &str = ", which this machine recorded as removed from this vault.";
    // The places clause (SPEC.md rule 10): "… from this vault (this holds
    // at every place of the vault on this machine: Q…)." names the places
    // before the period.
    const PLACES: &str = " (this holds at every place of the vault on this machine: ";
    let text = shown.split_whitespace().collect::<Vec<_>>().join(" ");
    let stem = &WHICH[..WHICH.len() - 1];
    let text = match text.find(&format!("{stem}{PLACES}")) {
        Some(at) => {
            let rest = &text[at + stem.len() + PLACES.len()..];
            match rest.find(").") {
                Some(close) => format!("{}{WHICH}{}", &text[..at], &rest[close + 2..]),
                None => text,
            }
        }
        None => text,
    };
    let key = text.find(WHICH).and_then(|end| {
        let head = &text[..end];
        let (path, key) = head.rsplit_once(" lists ")?;
        let path = path.rsplit(' ').next().unwrap_or_default();
        (!path.is_empty() && !key.is_empty() && !key.contains(' ')).then_some(key)
    });
    let Some(key) = key else {
        return vec![format!("`P lists K{WHICH}`")];
    };
    [
        format!(
            "Merge the branch that removed {key} (the merge driver removes {key} and re-encrypts)"
        ),
        format!(
            "or re-add {key} on purpose with `murk circle authorize` or `murk trust --re-add {key}`"
        ),
        "To read this revision's values, use `murk salvage`".to_string(),
    ]
    .into_iter()
    .filter(|fragment| !text.contains(fragment.as_str()))
    .collect()
}

fn says_cause(read: &Ran, cause: Cause) -> (bool, String) {
    let missing = rule10_missing(&format!("{}\n{}", read.stderr, read.stdout));
    let rule10 = format!("gives rule 10's message (missing: {missing:?})");
    match cause {
        Cause::Listed => (missing.is_empty(), rule10),
        Cause::RolledBack => (
            missing.is_empty() || read.says("rolled back"),
            format!("says it is rolled back or {rule10}"),
        ),
        Cause::Signed => (read.says("removed"), "says the key was removed".to_string()),
    }
}

/// The reader of rule 10's message follows the SPEC's text: it accepts the
/// message as written and as wrapped over lines, and refuses 3.0's wording, a
/// message without the way to read the revision, and one that names another
/// key where it re-adds. An earlier reading (any text naming `--re-add`) let
/// all of them through.
#[test]
fn rule10_reader_follows_the_spec_text() {
    let k = "SHA256:abc";
    let spec = format!(
        "error: .murk lists {k}, which this machine recorded as removed from this vault. Merge the branch that removed {k} (the merge driver removes {k} and re-encrypts), or re-add {k} on purpose with `murk circle authorize` or `murk trust --re-add {k}`. To read this revision's values, use `murk salvage`"
    );
    assert_eq!(rule10_missing(&spec), Vec::<String>::new());
    let wrapped = spec
        .replace(". Merge", ".\n  Merge")
        .replace("or re-add", "\nor re-add");
    assert_eq!(rule10_missing(&wrapped), Vec::<String>::new());
    let old = format!(
        ".murk lists {k}, whom this machine recorded as removed; the removal does not apply on this branch. Run `murk trust --re-add {k}`"
    );
    assert!(!rule10_missing(&old).is_empty());
    let no_salvage = spec.replace(" To read this revision's values, use `murk salvage`", "");
    assert_eq!(rule10_missing(&no_salvage).len(), 1);
    let other = spec.replace(
        "`murk trust --re-add SHA256:abc`",
        "`murk trust --re-add SHA256:xyz`",
    );
    assert_eq!(rule10_missing(&other).len(), 1);
}

/// A read of the vault at `m` (`read` runs it) is refused with the message of
/// `cause`, prints nothing on stdout and writes nothing: the vault file and the
/// trust files are as they were (SPEC.md line 1506: "after every refusal, the
/// pin and the trust file are byte for byte unchanged"; a read never completes
/// a pending removal, it applies it).
pub fn refused_read(
    p: &mut Probe,
    m: &Machine,
    what: &str,
    cause: Cause,
    read: impl FnOnce() -> Ran,
) -> Ran {
    let vault = m.vault();
    let files = driver::trust_files(m);
    let ran = read();
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what}: the read is refused"));
    p.target(
        ran.stdout.trim().is_empty(),
        format!("{what}: nothing is printed on stdout"),
    );
    let (ok, text) = says_cause(&ran, cause);
    p.target(ok, format!("{what}: the refusal {text}"));
    p.target(
        m.vault() == vault,
        format!("{what}: the refusal leaves the vault file as it was"),
    );
    let moved = oracles::p9_unchanged(&files, &driver::trust_files(m), what);
    p.target(
        moved.is_empty(),
        format!("{what}: the refusal leaves the trust files byte for byte as they were: {moved:?}"),
    );
    ran
}

/// [`refused_read`] of a keyed load, `murk export --json`.
pub fn refused_load(p: &mut Probe, m: &Machine, what: &str, cause: Cause) -> Ran {
    refused_read(p, m, what, cause, || driver::load(m))
}

/// A save at `m` is refused and writes nothing (SPEC.md line 1290: "no 4.0 save
/// writes a vault that lists the key").
pub fn refused_save(p: &mut Probe, m: &Machine, what: &str) {
    let vault = m.vault();
    let files = driver::trust_files(m);
    let save = driver::add(m, "AFTER", "x", None);
    p.note(format!("{what}: a save: {}", save.summary()));
    p.target(save.refused(), format!("{what}: a save is refused"));
    p.target(
        m.vault() == vault,
        format!("{what}: the refused save leaves the vault file as it was"),
    );
    let moved = oracles::p9_unchanged(&files, &driver::trust_files(m), what);
    p.target(
        moved.is_empty(),
        format!("{what}: the refused save leaves the trust files as they were: {moved:?}"),
    );
}

/// `branch` as origin has it, checked out in `m` as a local branch of the same
/// name, local changes discarded.
pub fn checkout_remote(w: &World, m: &str, branch: &str) -> Result<(), String> {
    w.fetch(m)?;
    w.git(
        m,
        &[
            "checkout",
            "-q",
            "-f",
            "-B",
            branch,
            &format!("origin/{branch}"),
        ],
    )
    .map(|_| ())
}

/// A second worktree of `m`'s repository at `path` that has `branch` checked
/// out, though the first one does too (`git worktree add --force`). It shares
/// `m`'s `HOME`, so it shares the trust files.
pub fn worktree_on(w: &World, m: &str, path: &Path, branch: &str) -> Result<Machine, String> {
    let dir = path.display().to_string();
    w.git(m, &["worktree", "add", "-q", "--force", &dir, branch])?;
    Ok(Machine {
        dir: path.to_path_buf(),
        ..w.m(m).clone()
    })
}

/// Put `bytes` over the vault of the worktree `view`, commit them on the
/// branch it has checked out: what a repo writer does there.
pub fn commit_in(view: &Machine, bytes: &[u8], msg: &str) -> Result<(), String> {
    fs::write(view.dir.join(".murk"), bytes).map_err(|e| e.to_string())?;
    let add = view.git(&["add", "-A", "."]);
    if !add.status.success() {
        return Err(format!(
            "git add in {}: {}",
            view.dir.display(),
            String::from_utf8_lossy(&add.stderr)
        ));
    }
    let commit = view.git(&["commit", "-q", "-m", msg]);
    if commit.status.success() {
        Ok(())
    } else {
        Err(format!(
            "git commit in {}: {}",
            view.dir.display(),
            String::from_utf8_lossy(&commit.stderr)
        ))
    }
}

// ── Keyed-merge refusals and conflicts ──
//
// One row per refusal and per conflict arm of the 4.0 keyed merge that no
// other row reaches. Each builds its situation with murk commands where one
// makes it, and forges a file only where no command can (said in the row).
// Every row checks the outcome the same way: [`judge_refused`] for a refusal,
// [`judge_conflict`] for a conflict. The value arms are in `rows_values.rs`.

/// What a keyed merge that must stop left behind.
pub struct Stopped {
    /// The merge: git's outcome for a merge through git, the driver's for
    /// one run by hand.
    pub ran: Ran,
    /// The working file before the merge.
    pub ours: Vec<u8>,
    /// The working file after it.
    pub left: Vec<u8>,
    /// What changed in the trust files and the pins.
    pub moved: Vec<String>,
}

/// The decisive step of a merge through git: `m` checks out origin's
/// `ours` and merges origin's `theirs` with its key.
pub fn merge_stops(
    p: &mut Probe,
    w: &World,
    m: &str,
    ours: &str,
    theirs: &str,
) -> Result<Stopped, String> {
    checkout_remote(w, m, ours)?;
    let mach = w.m(m);
    let before = mach.vault();
    let files = driver::trust_files(mach);
    p.reached();
    let merged = w.merge(m, &format!("origin/{theirs}"));
    Ok(Stopped {
        ran: merged.git,
        ours: before,
        left: merged.file,
        moved: oracles::p9_unchanged(&files, &driver::trust_files(mach), "the merge"),
    })
}

/// The decisive step of a merge run by hand: `m` runs the merge driver over
/// three files with `env`, as git would.
pub fn driver_stops(
    p: &mut Probe,
    m: &Machine,
    (base, ours, theirs): (&[u8], &[u8], &[u8]),
    env: &[(&str, &str)],
) -> Result<Stopped, String> {
    let files = driver::trust_files(m);
    p.reached();
    let (ran, left) = driver::merge_driver(m, base, ours, theirs, env)?;
    Ok(Stopped {
        ran,
        ours: ours.to_vec(),
        left,
        moved: oracles::p9_unchanged(&files, &driver::trust_files(m), "the merge"),
    })
}

/// The outcome every stopped keyed merge shares (SPEC.md line 865, A failed
/// input, and line 1523, Conflicted files): it exits 1, names `cause`, and
/// changes no trust file or pin.
fn judge_stopped(p: &mut Probe, what: &str, s: &Stopped, cause: &str) {
    p.note(format!("{what}: {}", s.ran.summary()));
    p.target(
        !s.ran.ok && s.ran.code == Some(1),
        format!("{what}: the merge exits 1"),
    );
    p.target(
        s.ran.says(cause),
        format!("{what}: the merge names the cause, {cause:?}"),
    );
    p.target(
        s.moved.is_empty(),
        format!(
            "{what}: the trust files and the pins are byte for byte as they were: {:?}",
            s.moved
        ),
    );
}

/// A refused keyed merge (SPEC.md line 865: "the driver writes nothing and
/// exits 1. The working file stays ours byte for byte ... Nothing is signed
/// and the pin is unchanged"; line 900).
pub fn judge_refused(p: &mut Probe, what: &str, s: &Stopped, cause: &str) {
    judge_stopped(p, what, s, cause);
    p.target(
        s.left == s.ours,
        format!("{what}: the working file is ours byte for byte"),
    );
}

/// A keyed merge with a conflict (SPEC.md line 1523: "makes no fresh key and
/// signs nothing, and exits 1. Its file is ours with the merged changes the
/// conflict lets through: ours' envelopes ... and ours' signature"; line
/// 1530: "Every dropped value is a named conflict").
pub fn judge_conflict(p: &mut Probe, what: &str, s: &Stopped, cause: &str) {
    judge_stopped(p, what, s, cause);
    let (Ok(ours), Ok(left)) = (Vault4::parse(&s.ours), Vault4::parse(&s.left)) else {
        p.target(false, format!("{what}: the working file parses as a vault"));
        return;
    };
    p.target(
        left.sig() == ours.sig(),
        format!("{what}: the file carries ours' signature, nothing is signed"),
    );
    p.target(
        left.envelopes() == ours.envelopes(),
        format!("{what}: the file has ours' envelopes, no fresh key is made"),
    );
}

/// alice, bob and carol share a vault with the shared value `DB`. bob cuts
/// `b1` and `b2` from `main` and saves a value on each; alice then revokes
/// carol on `main`. Both branches still list carol, and so does their common
/// ancestor.
fn two_stale_branches(p: &Probe) -> Result<(World, String), String> {
    let w = team_with_db()?;
    let c = carol_fp(&w);
    let bob = w.m("bob");
    for (branch, key) in [("b1", "X1"), ("b2", "X2")] {
        w.branch("bob", branch)?;
        driver::add(bob, key, "x", None).need(&format!("bob saves {key} on {branch}"))?;
        w.commit_push("bob", &format!("{key} on {branch}"))?;
        w.checkout("bob", "main")?;
    }
    revoke_here(p, &w, &c)?;
    w.fetch("alice")?;
    for branch in ["b1", "b2"] {
        let v = Vault4::parse(&w.m("alice").vault_at(&format!("origin/{branch}")))?;
        p.require(
            v.recipient_fps().contains(&c),
            format!("{branch} still lists carol"),
        )?;
    }
    Ok((w, c))
}

/// SPEC.md line 879, Removed keys in a merge: "A merged result that lists a
/// removed key where the removal applies is a conflict, whatever the sides'
/// generations"; line 877: a side that still lists the key only because the
/// ancestor did passes the side check. Rule 10 (line 1410) applies the
/// removal on every branch.
///
/// The scene is `two_stale_branches`: `b1` and `b2`, both cut before alice's
/// revoke of carol, both list her, and so does their ancestor, so neither
/// side is refused. The decisive step is alice's keyed merge of `b2` into
/// `b1`: a conflict that names carol as recorded removed, signs nothing and
/// changes no trust file.
///
/// Mutant: drop the conflict for a merged member list that holds a key this
/// machine recorded as removed.
#[test]
fn row_pq_t_merge_conflict_removed_listed_both() {
    check("PQ-T-merge-conflict:removed-listed-both", |p| {
        let (w, c) = two_stale_branches(p)?;
        let s = merge_stops(p, &w, "alice", "b1", "b2")?;
        judge_conflict(
            p,
            "alice merges b2 into b1",
            &s,
            &format!(
                "recipients: the merged vault would list {c}, which this machine recorded as removed from this vault"
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 1511: "A group that both sides created independently (absent
/// in the ancestor) is always a conflict."
///
/// alice and bob share a vault with no group. bob cuts `b`, creates `ops`,
/// adds alice and stores the `ops` value `GB`; alice, on `main`, creates
/// `ops`, adds bob and stores `GA`. Both groups have the same members, so
/// only the rule makes it a conflict. The decisive step is alice's keyed
/// merge of `b` into `main`.
///
/// Mutant: drop the conflict for a group both sides created.
#[test]
fn row_pq_t_merge_conflict_group_created_twice() {
    check("PQ-T-merge-conflict:group-created-twice", |p| {
        let w = World::team(&["alice", "bob"])?;
        for (who, other, branch, value) in
            [("bob", "alice", "b", "GB"), ("alice", "bob", "main", "GA")]
        {
            let m = w.m(who);
            if who == "bob" {
                w.branch("bob", branch)?;
            }
            driver::group_create(m, "ops").need(&format!("{who} creates ops on {branch}"))?;
            driver::group_add(m, "ops", other, &Confirm::Yes)
                .need(&format!("{who} adds {other} to ops"))?;
            driver::add(m, value, "v", Some("ops")).need(&format!("{who} stores {value}"))?;
            w.commit_push(who, &format!("ops on {branch}"))?;
        }
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        judge_conflict(
            p,
            "alice merges b into main",
            &s,
            "groups.ops: both sides created this group independently",
        );
        Ok(())
    });
}

/// SPEC.md line 1519: merging a branch made before a revoke with the branch
/// that holds it "is therefore clean when the stale branch did not change the
/// member list itself"; rule 10 (line 1410): no vault this machine writes
/// lists the removed key, and line 1529: "A merged epoch's members are the
/// merged members of the audience".
///
/// alice, bob and carol share a vault. bob cuts `b`, creates the group `dev`
/// and adds carol to it; alice revokes carol on `main`. The decisive step is
/// alice's keyed merge of `b` into `main`: the merged `dev` would hold a key
/// the merged vault no longer lists, so it is a conflict naming carol.
///
/// Mutant: drop the conflict for a merged group that holds a key the merged
/// vault removed.
#[test]
fn row_pq_t_merge_conflict_group_holds_removed() {
    check("PQ-T-merge-conflict:group-holds-removed", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let c = carol_fp(&w);
        let bob = w.m("bob");
        w.branch("bob", "b")?;
        driver::group_create(bob, "dev").need("bob creates dev on b")?;
        driver::group_add(bob, "dev", "carol", &Confirm::Yes).need("bob adds carol to dev")?;
        w.commit_push("bob", "dev on b")?;
        revoke_here(p, &w, &c)?;
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        judge_conflict(
            p,
            "alice merges b into main",
            &s,
            &format!(
                "groups.dev: one side changed this group while the other removed {c} from the vault"
            ),
        );
        Ok(())
    });
}

/// SPEC.md line 1521: "A keyed merge seals every value under the merged
/// membership of its audience"; lines 1507-1511: an audience neither side
/// rotated keeps the ancestor's epoch, and only a keyed merge of two rotated
/// sides makes a fresh key, so a merged membership that no standing epoch
/// was wrapped to is a conflict.
///
/// alice, bob and carol; `ops` is alice and bob with the value `GV`. Ours is
/// alice's save of a shared value. Theirs is forged, because no murk command
/// changes a group's members without a new epoch: bob, a member of `ops`,
/// wraps the same `ops` key at the same epoch to alice, bob and carol, adds
/// carol to `ops` in the meta and signs. The decisive step is alice's keyed
/// merge of the three files.
///
/// Mutant: drop the conflict for an audience whose standing epoch does not
/// match its merged members.
#[test]
fn row_pq_t_merge_conflict_audience_unrotated() {
    check("PQ-T-merge-conflict:audience-unrotated", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "ops").need("alice creates ops")?;
        driver::group_add(alice, "ops", "bob", &Confirm::Yes).need("alice adds bob to ops")?;
        driver::add(alice, "GV", "g0", Some("ops")).need("alice stores GV")?;
        w.commit_push("alice", "ops")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads ops")?;
        let base = alice.vault();
        driver::add(alice, "X", "x", None).need("alice saves X")?;
        let ours = alice.vault();

        let bob = w.key("bob");
        let ops = ops();
        let mut theirs = Vault4::parse(&base)?;
        let key = theirs
            .audience_key(&ops, &bob)
            .ok_or("bob opens the ops key")?;
        let (epoch, _) = theirs.envelope(&ops).ok_or("ops has an envelope")?;
        let id = theirs.vault_id().ok_or("the vault has an id")?;
        let to = ["alice", "bob", "carol"].map(|who| w.key(who).recipient());
        forge::set_place(
            &mut theirs,
            &Place::Wrap(ops.clone()),
            &vault4::wrap(&to, &id, &ops, &epoch, &key),
        )?;
        theirs
            .json
            .set("generation", Json::num(theirs.generation() + 1));
        let c = carol_fp(&w);
        forge::edit_meta(&mut theirs, &bob, |meta| {
            if let Some(g) = meta["groups"]["ops"].as_array_mut() {
                g.push(serde_json::Value::String(c.clone()));
                g.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
        })?;
        p.require(
            theirs.envelope(&ops).map(|e| e.0) == Some(epoch)
                && theirs.audience_key(&ops, &w.key("carol")) == Some(key),
            "theirs gives carol the ops key at the ancestor's epoch",
        )?;

        let s = driver_stops(p, alice, (&base, &ours, &theirs.bytes()), &[])?;
        judge_conflict(
            p,
            "alice merges bob's same-epoch change of ops",
            &s,
            "group:ops: the merged members of this audience differ from ours's",
        );
        Ok(())
    });
}

/// SPEC.md line 1505: "Direct seals (private values, grant copies and
/// records) have no epoch and merge by ciphertext, as in 3.0"; line 1530:
/// "Every dropped value is a named conflict".
///
/// alice and bob; alice stores `DB` and grants the agent `ci` access to it.
/// Each side re-encrypts the grant's `agents` record to the grant key, so
/// both changed it and differently. Both sides are forged, because no murk
/// command writes the record anew while leaving the grant as it is: alice's
/// side signed by alice, bob's by bob. The decisive step is alice's keyed
/// merge of the three files.
///
/// Mutant: drop the conflict for an agent record changed on both sides.
#[test]
fn row_pq_t_merge_conflict_agents() {
    check("PQ-T-merge-conflict:agents", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        driver::add(alice, "DB", "d", None).need("alice stores DB")?;
        driver::grant(alice, "ci", &["DB"], &w.grant_file("ci"), false).need("alice grants ci")?;
        w.commit_push("alice", "grant ci")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the grant")?;
        let base = alice.vault();
        let grant = w.grant_key("ci").ok_or("the grant key file")?;
        let g = grant.recipient_fp().to_string();
        let side = |who: &str| -> Result<Vec<u8>, String> {
            let mut v = Vault4::parse(&base)?;
            let blob = v
                .json
                .at(&["agents", &g])
                .and_then(Json::as_str)
                .and_then(vault4::unb64)
                .ok_or("the grant has an agents record")?;
            let plain = vault4::age_decrypt(&grant.identity(), &blob)
                .ok_or("the grant opens its record")?;
            let again = vault4::age_encrypt(std::slice::from_ref(&grant.recipient()), &plain);
            v.json
                .get_mut("agents")
                .ok_or("agents")?
                .set(&g, Json::str(vault4::b64(&again)));
            v.json.set("generation", Json::num(v.generation() + 1));
            v.sign(&w.key(who));
            Ok(v.bytes())
        };
        let (ours, theirs) = (side("alice")?, side("bob")?);
        let s = driver_stops(p, alice, (&base, &ours, &theirs), &[])?;
        judge_conflict(
            p,
            "alice merges two re-sealed agent records",
            &s,
            &format!("agents.{g}: changed on both sides"),
        );
        Ok(())
    });
}

/// SPEC.md line 900: "A merge with field conflicts exits 1 and says that the
/// file keeps ours for each conflict"; line 1530: no silent loss.
///
/// alice and bob; bob on `b` sets the agent policy to the tag `bobtag`,
/// alice on `main` to `alicetag`. The decisive step is alice's keyed merge of
/// `b` into `main`.
///
/// Mutant: drop the conflict for a policy changed on both sides.
#[test]
fn row_pq_t_merge_conflict_policy() {
    check("PQ-T-merge-conflict:policy", |p| {
        let w = World::team(&["alice", "bob"])?;
        w.branch("bob", "b")?;
        for (who, tag) in [("bob", "bobtag"), ("alice", "alicetag")] {
            driver::murk(w.m(who), &["policy", "set", "--allow-tag", tag])
                .need(&format!("{who} sets the policy"))?;
            w.commit_push(who, &format!("{who}'s policy"))?;
        }
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        judge_conflict(
            p,
            "alice merges b into main",
            &s,
            "policy: changed on both sides",
        );
        Ok(())
    });
}

/// SPEC.md line 1511: "A keyed merge makes a fresh key only when the merging
/// key is in the merged audience and can open the ancestor's epoch and both
/// sides' epochs. Otherwise the audience is a conflict." Line 1838: "A merging
/// key that cannot open the ancestor's epoch gets a conflict, not a fresh
/// key."
///
/// alice and bob share a vault holding `DB`. bob on `b` and alice on `main`
/// each authorize dave, so both sides list him and rotated `shared`, and
/// their common ancestor does not list him: dave's key opens neither its
/// `shared` envelope nor its meta, so the ancestor gives the judgement of
/// the sides no groups. The decisive step is dave's keyed merge of `b` into
/// `main`: a conflict for `shared`, nothing signed.
///
/// Mutant: let a merging key that cannot open the ancestor make the fresh
/// key.
#[test]
fn row_pq_t_merge_ancestor_unreadable() {
    check("PQ-T-merge-ancestor:unreadable", |p| {
        let mut w = team_with_db()?;
        w.machine("dave", "dave")?;
        let bundle = w.bundle_of("dave")?;
        w.branch("bob", "b")?;
        for (who, branch) in [("bob", "b"), ("alice", "main")] {
            driver::authorize(w.m(who), &bundle, "dave", &Confirm::Yes)
                .need(&format!("{who} authorizes dave on {branch}"))?;
            w.commit_push(who, &format!("dave on {branch}"))?;
        }
        w.pull("dave")?;
        driver::trust(w.m("dave")).need("dave accepts main")?;
        w.fetch("dave")?;
        let anc = w.git("dave", &["merge-base", "origin/main", "origin/b"])?;
        let d = w.key("dave");
        let anc = Vault4::parse(&w.m("dave").vault_at(&anc))?;
        p.require(
            !anc.recipient_fps().contains(&d.recipient_fp().to_string())
                && anc.audience_key(&Aud::Shared, &d).is_none(),
            "the common ancestor does not list dave, so his key cannot open it",
        )?;
        let s = merge_stops(p, &w, "dave", "main", "b")?;
        judge_conflict(
            p,
            "dave merges b into main",
            &s,
            "shared: both sides rotated this audience, and only a member of the merged audience who opens the ancestor's and both sides' epochs can give it a new key",
        );
        Ok(())
    });
}

/// SPEC.md line 865, A failed input: "When ... the sides are different
/// vaults, the driver writes nothing and exits 1. The working file stays ours
/// byte for byte".
///
/// alice's team vault, and a second vault alice made with the same key in
/// another repository (its own `murk init --pq`). The decisive step is the
/// merge driver on alice's machine with that vault as theirs.
///
/// Mutant: drop the refusal of merge inputs with different vault ids.
#[test]
fn row_pq_t_merge_refusal_other_vault() {
    check("PQ-T-merge-refusal:other-vault", |p| {
        let w = World::team(&["alice", "bob"])?;
        let other = World::team(&["alice"])?;
        let alice = w.m("alice");
        let ours = alice.vault();
        let theirs = other.m("alice").vault();
        let (o, t) = (Vault4::parse(&ours)?, Vault4::parse(&theirs)?);
        let a = w.key("alice").recipient_fp().to_string();
        p.require(
            o.vault_id() != t.vault_id(),
            "the two vaults have different ids",
        )?;
        p.require(
            t.sig().is_some_and(|(signer, _, _)| signer == a),
            "alice signed the other vault with her own key",
        )?;
        let s = driver_stops(p, alice, (&ours, &ours, &theirs), &[])?;
        judge_refused(p, "alice merges another vault", &s, "different vaults");
        Ok(())
    });
}

/// SPEC.md line 900: the refusals that write nothing include "an agent grant
/// key"; Agent grants: a grant is read-only.
///
/// alice and bob; alice stores `DB`, grants the agent `ci` access to it and
/// pushes; then alice and bob each save a value. A control shows that alice's
/// own key merges the three files cleanly. The decisive step is the same
/// merge with the grant's key (`MURK_KEY_FILE`).
///
/// Mutant: drop the refusal of a merging key that is an agent grant.
#[test]
fn row_pq_t_merge_refusal_grant_key() {
    check("PQ-T-merge-refusal:grant-key", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        driver::add(alice, "DB", "d", None).need("alice stores DB")?;
        let key_file = w.grant_file("ci");
        driver::grant(alice, "ci", &["DB"], &key_file, false).need("alice grants ci")?;
        w.commit_push("alice", "grant ci")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the grant")?;
        let base = alice.vault();
        driver::add(alice, "X", "x", None).need("alice saves X")?;
        driver::add(w.m("bob"), "Y", "y", None).need("bob saves Y")?;
        let (ours, theirs) = (alice.vault(), w.m("bob").vault());
        let (control, _) = driver::merge_driver(alice, &base, &ours, &theirs, &[])?;
        p.require(
            control.ok,
            format!(
                "control: alice's own key merges the three files: {}",
                control.summary()
            ),
        )?;
        let key = key_file.display().to_string();
        let s = driver_stops(
            p,
            alice,
            (&base, &ours, &theirs),
            &[("MURK_KEY_FILE", &key)],
        )?;
        judge_refused(
            p,
            "the grant ci merges",
            &s,
            "agent grants are read-only; ask the operator to make this change",
        );
        Ok(())
    });
}

/// alice, bob and carol. alice revokes carol on `main`, which her machine
/// records. bob loads it, cuts `b` and re-adds carol there with his own
/// `circle authorize` (checking her pair); alice then saves on `main`, so the
/// merge is no fast-forward. The common ancestor does not list carol.
fn readd_on_branch(p: &Probe) -> Result<(World, String), String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let c = carol_fp(&w);
    revoke_here(p, &w, &c)?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the revoke")?;
    let bundle = w.bundle_of("carol")?;
    let carol = w.key("carol");
    w.branch("bob", "b")?;
    driver::authorize(
        w.m("bob"),
        &bundle,
        "carol",
        &Confirm::Pair(carol.recipient_fp(), carol.signer_fp()),
    )
    .need("bob re-adds carol on b")?;
    w.commit_push("bob", "carol again on b")?;
    p.require(
        w.vault("bob")?.recipient_fps().contains(&c),
        "b lists carol again",
    )?;
    w.checkout("alice", "main")?;
    driver::add(w.m("alice"), "M1", "m", None).need("alice saves on main")?;
    w.commit_push("alice", "a value on main")?;
    p.require(
        removal_recorded(w.m("alice"), &c),
        "alice's machine records carol's removal",
    )?;
    Ok((w, c))
}

/// SPEC.md line 876, Removed keys in a merge: "A side that lists a removed
/// key that the authority ancestor does not list is refused, at any
/// generation"; line 865: nothing is written.
///
/// The scene is `readd_on_branch`. The decisive step is alice's keyed merge of
/// `b` into `main`: refused, naming theirs and carol, ours byte for byte.
///
/// Mutant: drop the refusal of a side that lists a key this machine recorded
/// as removed while the ancestor does not.
#[test]
fn row_pq_t_merge_refusal_removed_listed() {
    check("PQ-T-merge-refusal:removed-listed", |p| {
        let (w, c) = readd_on_branch(p)?;
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        judge_refused(
            p,
            "alice merges b into main",
            &s,
            &format!("theirs lists {c}, which this machine recorded as removed from this vault"),
        );
        Ok(())
    });
}

/// SPEC.md rule 10, line 1410: "a vault that lists the key is refused on every
/// branch ("P lists K, which this machine recorded as removed from this vault
/// ... Merge the branch that removed K ..., or re-add K on purpose with `murk
/// circle authorize` or `murk trust --re-add K`. To read this revision's
/// values, use `murk salvage`")"; line 876: above the removal's generation
/// "the message says that the side may re-add the key on purpose or be a
/// stale fork, and gives the two ways to accept a deliberate re-add".
///
/// The scene is `readd_on_branch`; theirs is numbered above the removal. The
/// decisive step is alice's keyed merge of `b` into `main`, whose refusal must
/// carry rule 10's message ([`rule10_missing`]). Today it says only that
/// theirs lists carol and the ancestor does not: no way to re-add her, merge
/// the removal or read the side.
#[test]
fn row_pq_t_merge_refusal_removed_listed_advice() {
    check("PQ-T-merge-refusal:removed-listed-advice", |p| {
        let (w, c) = readd_on_branch(p)?;
        let s = merge_stops(p, &w, "alice", "main", "b")?;
        let shown = format!("{}\n{}", s.ran.stderr, s.ran.stdout);
        let missing = rule10_missing(&shown);
        p.note(format!("alice merges b into main: {}", s.ran.summary()));
        p.target(
            !s.ran.ok && missing.is_empty(),
            format!("the refusal gives rule 10's message (missing: {missing:?})"),
        );
        p.today(
            !s.ran.ok && s.left == s.ours,
            "the merge is refused and writes nothing",
        );
        p.today(
            s.ran.says(&format!("theirs lists {c}")) && !missing.is_empty(),
            "the refusal names carol but gives none of rule 10's ways out",
        );
        Ok(())
    });
}

/// SPEC.md rule 4, line 440: "A different key for a signer whose key is
/// pinned is refused outright"; line 865: a side that fails authentication
/// is refused and nothing is written. The merging member's own key is always
/// pinned on their own machine (line 1306).
///
/// alice and bob; alice saves a value, and bob saves one. Theirs is bob's file
/// forged as alice's: an attacker sets alice's `bindings` entry to a signing
/// key of their own and signs as alice with it, so the signature verifies
/// under the file's own entry. No murk command signs with another key. The
/// decisive step is alice's keyed merge of the three files.
///
/// Mutant: drop the refusal of a vault signed as the loading key under a
/// signing key that is not its own.
#[test]
fn row_pq_t_merge_signed_as_me() {
    check("PQ-T-merge-signed-as-me", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        let base = alice.vault();
        driver::add(alice, "X", "x", None).need("alice saves X")?;
        driver::add(w.m("bob"), "Y", "y", None).need("bob saves Y")?;
        let ours = alice.vault();
        let mut theirs = Vault4::parse(&w.m("bob").vault())?;
        let a = w.key("alice").recipient_fp();
        let rogue = super::keys::SigningKey::rogue("mallory");
        theirs.set_binding(&a, &rogue.verifying_key());
        forge::sign_as(&mut theirs, &a, &rogue);
        p.require(
            theirs.signature_verifies(),
            "theirs verifies under its own bindings entry for alice",
        )?;
        let s = driver_stops(p, alice, (&base, &ours, &theirs.bytes()), &[])?;
        judge_refused(
            p,
            "alice merges a side signed as her under another key",
            &s,
            "theirs is refused: the vault is signed as your key under a signing key that is not yours",
        );
        Ok(())
    });
}

/// SPEC.md line 1603: "A 4.0 write whose file would be larger than 8 MiB
/// ... is refused before anything is written ... This covers ... a
/// conflicted file that the 4.0 driver writes"; Inputs (line 837): a merge
/// whose inputs mix kinds writes conflict markers that name them.
///
/// alice's 4.0 vault is ours; the base and theirs are a 3.x vault padded to
/// 4.5 MiB each, so the file of conflict markers would hold more than
/// 8 MiB. The decisive step is the merge driver with no key on alice's
/// machine: with no key it would write the markers, and here it refuses.
///
/// Mutant: drop the size check of the conflicted file a merge without a key
/// writes for mixed kinds.
#[test]
fn row_pq_t_merge_refusal_kinds_oversize() {
    check("PQ-T-merge-refusal:kinds-oversize", |p| {
        let w = World::team(&["alice"])?;
        let alice = w.m("alice");
        let ours = alice.vault();
        let legacy = format!(
            "{{\"version\":\"3.0\",\"pad\":\"{}\"}}\n",
            "x".repeat(9 << 19)
        );
        let path = |name: &str| alice.home.join(format!("merge-{name}.murk"));
        for (name, bytes) in [
            ("base", legacy.as_bytes()),
            ("ours", &ours[..]),
            ("theirs", legacy.as_bytes()),
        ] {
            fs::write(path(name), bytes).map_err(|e| e.to_string())?;
        }
        let [b, o, t] = ["base", "ours", "theirs"].map(|n| path(n).display().to_string());
        let before = driver::every_file(alice);
        p.reached();
        let ran = driver::murk_keyless(alice, &["merge-driver", "--", &b, &o, &t, ".murk"], &[]);
        p.note(format!("the merge without a key: {}", ran.summary()));
        p.target(
            !ran.ok && ran.code == Some(1),
            "the merge without a key exits 1",
        );
        p.target(
            ran.says("the merge inputs are of two vaults")
                && ran.says("the conflicted file would be larger than the 8 MiB that murk reads from git history, so it was not written"),
            "the refusal names the mixed kinds and the size of the conflicted file",
        );
        let moved = driver::changed_files(&before, &driver::every_file(alice));
        p.target(
            moved.is_empty(),
            format!("the refused merge writes nothing, ours included: {moved:?}"),
        );
        Ok(())
    });
}

/// SPEC.md line 865, A failed input: when a side fails, "the driver writes
/// nothing and exits 1. The working file stays ours byte for byte".
///
/// alice and bob are in `prod`, which holds `P`. Theirs is bob's file with
/// the wrap of `prod`'s envelope damaged after its header (its stanzas
/// still name both members), numbered one above and signed again by bob,
/// so it passes every check that needs no key. alice can open the shared
/// envelope and the meta of theirs, so the merge has a side to merge; only
/// the key of `prod` does not open. The decisive step is alice's keyed
/// merge: it refuses, naming the group's envelope as tampered, and writes
/// nothing.
///
/// Mutant: take a group envelope that fails to open as one the merging key
/// has no key in, so the merge goes on without that group's key.
#[test]
fn row_pq_t_merge_refusal_group_envelope() {
    check("PQ-T-merge-refusal:group-envelope", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob")?;
        driver::add(alice, "P", "p-1", Some("prod")).need("alice stores P in prod")?;
        w.commit_push("alice", "prod with bob and P")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads prod")?;
        let base = alice.vault();
        let mut v = Vault4::parse(&w.m("bob").vault())?;
        let wrap = v
            .json
            .at(&["envelopes", "groups", "prod", "wrap"])
            .and_then(Json::as_str)
            .and_then(vault4::unb64)
            .ok_or("theirs has an envelope for prod")?;
        let mut damaged = wrap.clone();
        let last = damaged.last_mut().ok_or("the wrap is empty")?;
        *last ^= 0x01;
        p.require(
            vault4::stanzas(&damaged) == vault4::stanzas(&wrap),
            "the damage leaves the envelope's stanzas as they were",
        )?;
        v.json
            .at_mut(&["envelopes", "groups", "prod"])
            .ok_or("envelopes.groups.prod")?
            .set("wrap", Json::str(vault4::b64(&damaged)));
        v.json.set("generation", Json::num(v.generation() + 1));
        v.sign(&w.key("bob"));
        let theirs = v.bytes();
        let path = |name: &str| alice.home.join(format!("merge-{name}.murk"));
        for (name, bytes) in [("base", &base), ("ours", &base), ("theirs", &theirs)] {
            fs::write(path(name), bytes).map_err(|e| e.to_string())?;
        }
        let [b, o, t] = ["base", "ours", "theirs"].map(|n| path(n).display().to_string());
        let before = driver::every_file(alice);
        p.reached();
        let ran = driver::murk(alice, &["merge-driver", "--", &b, &o, &t, ".murk"]);
        p.note(format!("alice's merge: {}", ran.summary()));
        p.target(!ran.ok && ran.code == Some(1), "alice's merge exits 1");
        p.target(
            ran.says("theirs: the envelope of group")
                && ran.says("prod")
                && ran.says("the vault may have been tampered with"),
            "the refusal names theirs' envelope of prod as tampered",
        );
        let moved = driver::changed_files(&before, &driver::every_file(alice));
        p.target(
            moved.is_empty(),
            format!("the refused merge writes nothing, ours included: {moved:?}"),
        );
        Ok(())
    });
}
