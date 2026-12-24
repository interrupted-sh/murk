// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! What `murk trust` shows and asks before it records a move from 3.x
//! (SPEC.md, M6, M10 and M14): the confirmation of a judged move, and the
//! review of a recovery.

use super::*;

/// The scene of `PQ-M10-recover`: alice, bob, carol and dave hand over and
/// stage; bob switches on `other`, and carol's machine records that switch
/// and then bob's revoke of dave there. alice then revokes dave in 3.x and
/// switches `main`, which carol's machine has not seen. Returns dave's
/// recipient fingerprint.
pub(super) fn kept_switch(t: &mut Team) -> Result<String, String> {
    t.prepare_setup(&["alice", "bob", "carol", "dave"])?;
    t.w.pull("alice")?;
    t.w.pull("bob")?;
    t.w.git("bob", &["checkout", "-q", "-B", "other"])?;
    t.finish("bob", &[]).need("bob switches `other`")?;
    t.w.commit("bob", "switch other")?;
    t.w.git("bob", &["push", "-q", "origin", "other"])?;
    t.use_pq("carol");
    t.take("carol", "other")?
        .need("carol's machine records `other`'s switch")?;
    t.use_pq("bob");
    t.murk("bob", &["circle", "revoke", "dave"])
        .need("bob revokes dave on `other`")?;
    t.w.commit("bob", "revoke dave")?;
    t.w.git("bob", &["push", "-q", "origin", "other"])?;
    let (removal, _) = t.judge("carol", "other")?;
    removal.need("carol's machine records dave's removal")?;
    driver::murk(t.m("alice"), &["circle", "revoke", "dave"]).need("alice revokes dave in 3.x")?;
    t.w.commit_push("alice", "revoke dave")?;
    t.switch_setup("alice")?;
    t.w.push("alice")?;
    Ok(t.pq("dave").recipient_fp().to_string())
}

/// SPEC.md, Terminals: every question "reads its answer from the terminal
/// ..., never from stdin"; `murk trust` with no terminal and no `--yes`
/// needs confirmation, as in 3.0 ("murk trust needs confirmation").
///
/// alice and bob move their 3.x vault, and alice pushes the switch. bob's
/// machine, with its 3.x records and his legacy key for the comparison,
/// judges the switch as proven, with nothing taken on anyone's word. The
/// decisive step is bob's `murk trust` with no `--yes`, stdin a pipe full of
/// yes and no terminal: it stops with "needs confirmation" and records
/// nothing. `murk trust --yes` then records the move (the control).
///
/// Mutant: take the answer to a judged move's confirmation from stdin when
/// there is no terminal.
#[test]
fn row_pq_m6_confirm() {
    check("PQ-M6-confirm", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        t.move_setup(&["alice", "bob"], "alice")?;
        t.use_pq("bob");
        t.w.pull("bob")?;
        let legacy = legacy_path(&t.w, "bob").display().to_string();
        let env = [(RETIRING_VAR, legacy.as_str())];
        let before = driver::every_file(t.m("bob"));
        p.require(
            !t.has_pq_records("bob"),
            "bob's machine has not recorded the move",
        )?;

        p.reached();
        let asked = driver::murk_env_in(t.m("bob"), &["trust"], &env, "y\ny\ny\n");
        p.note(format!(
            "murk trust with stdin full of yes: {}",
            asked.summary()
        ));
        p.target(
            asked.says("proven on this machine, and current") && !asked.says("UNPROVEN"),
            "the review shows the move as proven on bob's machine",
        );
        p.target(
            asked.refused() && asked.says("murk trust needs confirmation"),
            "with no terminal and no --yes, murk trust stops and needs confirmation",
        );
        p.target(asked.says("rerun with --yes"), "the refusal names --yes");
        let moved = driver::changed_files(&before, &driver::every_file(t.m("bob")));
        p.target(
            moved.is_empty(),
            format!("it writes nothing in bob's home or checkout: {moved:?}"),
        );
        let yes = t.murk("bob", &["trust", "--yes"]);
        p.target(
            yes.ok && t.has_pq_records("bob"),
            format!("murk trust --yes then records the move: {}", yes.summary()),
        );
        Ok(())
    });
}

/// SPEC.md, M10, Recovery from a recorded losing switch: the review at a
/// terminal shows the move under review as a move's review does (M14): the
/// base, then each statement with the legacy key it hands over from, its
/// standing, the full recipient and signer fingerprints of the new key, and
/// whether it is proven on this machine.
///
/// The scene is `kept_switch`. The decisive step is carol's `murk trust` of
/// `main` at a terminal, answered yes: it takes the kept switch, and its
/// review shows every statement of it.
///
/// Mutant: drop the statements from the review of a recovery.
#[test]
fn row_pq_m10_recover_review() {
    check("PQ-M10-recover:review", |p| {
        let mut t = Team::new(&["alice", "bob", "carol", "dave"])?;
        kept_switch(&mut t)?;
        t.checkout("carol", "main")?;

        p.reached();
        let review = driver::trust_interactive(t.m("carol"), false);
        p.note(format!("murk trust at a terminal: {}", review.summary()));
        p.target(
            review.ok,
            format!(
                "murk trust at a terminal takes the kept switch: {}",
                review.summary()
            ),
        );
        let lines: Vec<&str> = review
            .stderr
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .collect();
        p.target(
            lines.contains(
                &"  the move under review: each statement hands a legacy key over to a post-quantum key",
            ),
            "the review shows the move under review",
        );
        // The base: the 3.x revision alice's switch replaced on `main`.
        let base = murk_cli::vault::parse(&t.w.git("carol", &["show", "main~1:.murk"])?)
            .map_err(|e| format!("the base on main~1: {e}"))?;
        let base_line = format!(
            "  base       found: the 3.x revision {} of generation {}",
            murk_cli::trust::vault_fingerprint(&base),
            base.generation
        );
        p.target(
            lines.contains(&base_line.as_str()),
            format!("the review shows the base line {base_line:?}"),
        );
        // Each statement's block: its name line (indented four), then its
        // fields (indented six), up to the next name line or the list's end.
        let list: &[&str] = match lines.iter().position(|l| *l == "  statements") {
            Some(at) => {
                let rest = &lines[at + 1..];
                &rest[..rest.iter().take_while(|l| l.starts_with("    ")).count()]
            }
            None => &[],
        };
        let blocks: Vec<&[&str]> = list
            .chunk_by(|_, next| next.starts_with("      "))
            .collect();
        p.target(
            blocks.len() == 3,
            format!("the review lists three statements: {blocks:?}"),
        );
        for who in ["alice", "bob", "carol"] {
            let k = t.pq(who);
            let want = [
                format!("      recipient {}", k.recipient_fp()),
                format!("      signer    {}", k.signer_fp()),
                "      proven on this machine, and current".to_string(),
            ];
            let mine: Vec<&[&str]> = blocks
                .iter()
                .copied()
                .filter(|b| b[0].trim() == who)
                .collect();
            p.target(
                mine.len() == 1 && want.iter().all(|w| mine[0].contains(&w.as_str())),
                format!("{who}'s own statement block shows {want:?}: {mine:?}"),
            );
        }
        Ok(())
    });
}
