// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk trust --forget-branch B` (SPEC.md, Trust in a 4.0 vault, rule 14,
//! The trust file's size): what it asks, what it refuses, and that it drops
//! one branch's records and nothing else. These are not rows of
//! `tests/invariant_rows.tsv`: no invariant names the command's contract
//! beyond the size refusal it serves (row `PQ-E9-cap`).

use super::driver::{self, Ran};
use super::terminal;
use super::world::World;

/// The maps of the trust file that hold one entry for each branch.
const BRANCH_MAPS: [&str; 6] = [
    "branches",
    "branch_heads",
    "groups_at_mark",
    "epochs_at_mark",
    "members_at_mark",
    "values_at_mark",
];

/// `murk trust --forget-branch BRANCH` on carol's terminal, answering
/// `answers`.
fn forget(w: &World, branch: &str, answers: &[&str]) -> Ran {
    let args: Vec<String> = ["trust", "--forget-branch", branch]
        .iter()
        .map(ToString::to_string)
        .collect();
    let answers: Vec<String> = answers.iter().map(ToString::to_string).collect();
    terminal::on_terminal(w.m("carol"), &args, &[], &answers, false)
}

/// carol's machine with a mark for `main`, `old` and `keep`, checked out on
/// `main`.
fn marked() -> World {
    let w = World::team(&["alice", "carol"]).expect("a team");
    let carol = w.m("carol");
    driver::add(carol, "X", "x", None)
        .need("carol stores X")
        .expect("carol stores X");
    for branch in ["old", "keep"] {
        w.git("carol", &["checkout", "-q", "-B", branch])
            .expect("a branch");
        driver::murk(carol, &["describe", "X", branch])
            .need("a save on the branch")
            .expect("a save on the branch");
    }
    w.git("carol", &["checkout", "-q", "main"])
        .expect("back on main");
    w
}

/// It asks first, never forgets the checked-out branch or one the records
/// do not hold, and forgets nothing under `--yes` or without a terminal.
#[test]
fn forget_branch_asks_and_refuses_what_it_must() {
    let w = marked();
    let carol = w.m("carol");
    let before = driver::trust_files(carol);
    let records = driver::pq_json(carol).expect("carol's trust file");
    for b in ["main", "old", "keep"] {
        assert!(
            records["branches"].get(b).is_some(),
            "control: {b} has a mark: {records}"
        );
    }

    let ran = forget(&w, "main", &["y"]);
    assert!(
        ran.refused() && ran.says("checked out"),
        "the checked-out branch: {}",
        ran.summary()
    );
    let ran = forget(&w, "nowhere", &["y"]);
    assert!(
        ran.refused() && ran.says("holds nothing"),
        "a branch with no record: {}",
        ran.summary()
    );
    let ran = forget(&w, "old", &["n"]);
    assert!(
        ran.refused() && ran.says("old") && ran.says("not forgotten"),
        "the question names the branch, and no declines: {}",
        ran.summary()
    );
    let ran = driver::murk(carol, &["trust", "--forget-branch", "old", "--yes"]);
    assert!(
        ran.refused() && ran.says("--yes"),
        "--yes: {}",
        ran.summary()
    );
    let ran = driver::murk(carol, &["trust", "--forget-branch", "old"]);
    assert!(
        ran.refused() && ran.says("no terminal"),
        "no terminal: {}",
        ran.summary()
    );
    let mut agent = carol.murk();
    agent
        .args(["trust", "--forget-branch", "old"])
        .env("MURK_AGENT", "1");
    let ran = Ran::of(&agent.output().expect("murk runs"));
    assert!(
        ran.refused() && ran.says("murk trust is refused under MURK_AGENT"),
        "agent context: {}",
        ran.summary()
    );
    assert_eq!(
        driver::trust_files(carol),
        before,
        "a refused or declined command changes no trust file"
    );
}

/// It drops the branch's entries of the six maps and nothing else, and the
/// branch is judged afterwards as one with no mark.
#[test]
fn forget_branch_drops_one_branch_and_nothing_else() {
    let w = marked();
    let carol = w.m("carol");
    let before = driver::pq_json(carol).expect("carol's trust file");

    let ran = forget(&w, "old", &["y"]);
    assert!(ran.ok, "forgetting a branch: {}", ran.summary());
    assert!(
        ran.says("old") && ran.says("generation"),
        "the question names the branch and its mark: {}",
        ran.summary()
    );

    let after = driver::pq_json(carol).expect("carol's trust file");
    let mut expected = before.clone();
    for map in BRANCH_MAPS {
        if let Some(m) = expected[map].as_object_mut() {
            m.remove("old");
        }
    }
    assert_eq!(
        after, expected,
        "only the branch's entries are dropped, and no place or head is touched"
    );
    assert!(after["branches"].get("old").is_none());
    assert!(
        after["branches"].get("keep").is_some() && after["branches"].get("main").is_some(),
        "the other branches keep their marks: {after}"
    );

    // On the forgotten branch a save is judged as on a branch with no mark.
    w.git("carol", &["checkout", "-q", "old"])
        .expect("back on old");
    let ran = driver::murk(carol, &["describe", "X", "again"]);
    assert!(ran.ok, "a save on the forgotten branch: {}", ran.summary());
}
