// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a keyed merge does with a move from 3.x (SPEC.md, M6 and M10): it
//! runs the migration judgement and records the move on a machine that has
//! 3.x records and no 4.0 ones. They are checks of the merge, with no row of
//! their own.

use super::*;

/// M6: a machine with 3.x records for the id that never loaded the switch
/// merges two 4.0 branches that carry it. The keyed merge judges the move as
/// a load would (it needs the legacy key for the comparison, M7), records it,
/// and merges.
#[test]
fn a_keyed_merge_judges_the_move_and_records_it() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob", "carol"])?;
    for round in ["hands over", "stages"] {
        for who in ["alice", "bob", "carol"] {
            t.hand_over_and_push(who).need(&format!("{who} {round}"))?;
        }
    }
    t.w.pull("alice")?;
    t.finish("alice", &[]).need("alice switches")?;
    t.w.commit_push("alice", "move to post-quantum keys")?;
    t.use_pq("alice");
    // Two 4.0 branches from the switch, each with a save of its own.
    t.w.git("alice", &["checkout", "-q", "-B", "x"])?;
    driver::add(t.m("alice"), "ON_X", "on x", None).need("alice saves on x")?;
    t.w.commit("alice", "a value on x")?;
    t.w.git("alice", &["push", "-q", "origin", "x"])?;
    t.w.git("alice", &["checkout", "-q", "main"])?;
    driver::add(t.m("alice"), "ON_MAIN", "on main", None).need("alice saves on main")?;
    t.w.commit("alice", "a value on main")?;
    t.w.git("alice", &["push", "-q", "origin", "main"])?;

    // carol's machine holds 3.x records only; her driver passes her legacy
    // key, as the first load of a move there needs it.
    t.use_pq("carol");
    t.w.fetch("carol")?;
    t.w.git("carol", &["checkout", "-q", "-B", "main", "origin/main"])?;
    let legacy = legacy_path(&t.w, "carol").display().to_string();
    t.w.git(
        "carol",
        &[
            "config",
            "merge.murk.driver",
            &format!(
                "murk --retiring-key {} merge-driver -- %O %A %B %P",
                terminal::sh_quote(&legacy)
            ),
        ],
    )?;
    assert!(!t.has_pq_records("carol"), "no 4.0 record yet");
    let merged = t.w.merge("carol", "origin/x");
    assert!(
        !merged.conflicted,
        "the keyed merge judges and records the move: {}",
        merged.git.summary()
    );
    assert!(t.has_pq_records("carol"), "the merge recorded the move");
    let ran = t.load("carol");
    assert!(
        ran.ok
            && ran.values().get("ON_X").map(String::as_str) == Some("on x")
            && ran.values().get("ON_MAIN").map(String::as_str) == Some("on main"),
        "the merged vault holds both sides: {}",
        ran.summary()
    );
    Ok(())
}

/// M10, Recovery: after `murk trust` at a terminal took the kept switch, the
/// trust file records it as the move, keeps dave's removal and the cut by
/// his legacy key, and loads the vault; a new `--finish` is still refused.
// It answers a pseudo-terminal, which this platform's harness has only on
// Unix.
#[cfg(unix)]
#[test]
fn a_recovered_move_is_the_recorded_move_and_keeps_its_cuts() -> Result<(), String> {
    let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
    let names = ["alice", "bob", "carol", "dave"];
    for round in ["hands over", "stages"] {
        for who in names {
            t.hand_over_and_push(who).need(&format!("{who} {round}"))?;
        }
    }
    t.w.pull("alice")?;
    t.w.pull("bob")?;
    // bob's switch of `other` is the move carol's machine records, and his
    // revoke of dave under it the removal it keeps.
    t.w.git("bob", &["checkout", "-q", "-B", "other"])?;
    t.finish("bob", &[]).need("bob switches other")?;
    t.w.commit("bob", "switch other")?;
    t.w.git("bob", &["push", "-q", "origin", "other"])?;
    t.use_pq("carol");
    t.take("carol", "other")?
        .need("carol records the switch of other")?;
    t.use_pq("bob");
    t.murk("bob", &["circle", "revoke", "dave"])
        .need("bob revokes dave on other")?;
    t.w.commit("bob", "revoke dave")?;
    t.w.git("bob", &["push", "-q", "origin", "other"])?;
    t.judge("carol", "other")?
        .0
        .need("carol records dave's removal")?;
    // The team keeps main, whose switch omits dave.
    driver::murk(t.m("alice"), &["circle", "revoke", "dave"]).need("alice revokes dave in 3.x")?;
    t.w.commit_push("alice", "revoke dave")?;
    t.w.pull("alice")?;
    t.finish("alice", &[]).need("alice switches main")?;
    t.w.commit("alice", "move to post-quantum keys")?;
    t.w.push("alice")?;
    t.checkout("carol", "main")?;
    let review = driver::trust_interactive(t.m("carol"), false);
    assert!(
        review.ok,
        "the terminal review takes it: {}",
        review.summary()
    );

    let records = driver::pq_json(t.m("carol")).ok_or("carol has a trust file")?;
    let fork = vault4::to_hex(&t.vault("carol")?.fork_fp());
    assert_eq!(
        records["migration"]["switch"].as_str(),
        Some(fork.as_str()),
        "the kept switch is the recorded move"
    );
    let dave_old = t.legacy["dave"].pubkey.clone();
    let cut = records["migration"]["legacy_cuts"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["legacy"] == dave_old.as_str() && c["scope"] == "vault");
    assert!(cut, "dave's cut by legacy identity is kept: {records}");
    let loaded = t.load("carol");
    assert!(loaded.ok, "the vault loads: {}", loaded.summary());
    let again = t.finish("carol", &[]);
    assert!(
        again.refused(),
        "a new switch is a second move: {}",
        again.summary()
    );
    Ok(())
}
