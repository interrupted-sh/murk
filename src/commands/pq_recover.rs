// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk trust` of a switch at a vault id whose move this machine recorded
//! (SPEC.md, Moving a 3.x vault to 4.0, M10, Recovery from a recorded losing
//! switch): the review at a terminal that takes the kept move in place of the
//! one the team dropped.

use std::path::Path;

use colored::Colorize;
use murk_cli::migration::recover::{self, Standing};
use murk_cli::{pqtrust, vault4};

use super::*;

/// Why no one can answer the question of a recovery here: `--yes`, agent
/// context, `MURK_STRICT`, or no terminal on stdin.
fn cannot_ask(yes: bool) -> Option<&'static str> {
    if yes {
        Some("--yes")
    } else if murk_cli::hardening::agent_context() {
        Some("agent context (MURK_AGENT)")
    } else if murk_cli::hardening::strict_mode() {
        Some("MURK_STRICT")
    } else if !io::stdin().is_terminal() {
        Some("no terminal")
    } else {
        None
    }
}

/// Which of the kept 3.x pins judges this place: the only one, or the one the
/// person chooses from a list that shows each pin's counter, signers and
/// branch marks.
fn choose_anchor(id: &str, records: &murk_cli::pqtrust::PqTrust) -> usize {
    let legacy = try_or_die(recover::legacy_of(id, records));
    if legacy.pins.len() <= 1 {
        return 0;
    }
    eprintln!(
        "  this machine kept the 3.x records of {} places for vault {id}; choose the one that judges this path",
        legacy.pins.len()
    );
    for (i, lp) in legacy.pins.iter().enumerate() {
        eprintln!(
            "    {}",
            murk_cli::terminal_text(
                &recover::describe_pin(i, lp, legacy.anchor.as_deref()),
                false
            )
        );
    }
    let answer = prompt("pin number", None);
    match answer.parse::<usize>() {
        Ok(n) if (1..=legacy.pins.len()).contains(&n) => n - 1,
        _ => die(&"not a pin number. Nothing was changed", 1),
    }
}

/// The review and the acceptance of a recovery, when the vault at
/// `vault_path` is a move other than the one this machine recorded. Returns
/// whether it was one; a vault that is not goes on to the other paths of
/// `murk trust`.
pub(crate) fn trust_recovery(yes: bool, re_add: &[String], vault_path: &str) -> bool {
    let path = Path::new(vault_path);
    let Some((true, id)) = pqtrust::vault_header(path) else {
        return false;
    };
    // A vault whose id is not the id the pin at this path names is another
    // vault (SPEC.md, M11), reviewed as one, never as a recovery; the place
    // this machine's trust file lists for it is the exception.
    if super::pq::other_vault_at_path(vault_path, &id) {
        return false;
    }
    let Some(records) = pqtrust::records_of(vault_path, &id) else {
        return false;
    };
    let Some(recorded) = &records.migration else {
        return false;
    };
    let Ok((file, _)) = vault4::read(path) else {
        return false;
    };
    // A vault with no `migrated` at an id this machine moved is tampering
    // (SPEC.md, M10, Two switches), and no review takes it: only another
    // move is reviewed.
    if file.body.migrated.is_none() {
        die(&recover::twice_message(&id, path, recorded), 1);
    }
    match recover::standing(path, &file, &records, recorded) {
        Standing::Recorded => return false,
        Standing::Unjudged(why) => die(&recover::unjudged_message(&id, path, recorded, &why), 1),
        Standing::Another => {}
    }
    if let Some(cause) = cannot_ask(yes) {
        die(
            &format_args!(
                "{}\nthis machine accepts another move than the one it recorded only through `murk trust` at a terminal, never under {cause}. Nothing was changed",
                recover::twice_message(&id, path, recorded)
            ),
            1,
        );
    }
    let me = super::pq::member_of(vault_path);
    let _lock = super::pq::lock(vault_path);
    eprintln!("{} {vault_path}", "trust".bold());
    eprintln!("  vault id   {id}");
    // `--re-add` names a key by its full recipient fingerprint or by the
    // legacy key this machine's recorded move maps to it, never by a name
    // (the kept switch's names are its own word). Each key it lifts is shown,
    // by the argument given, the key and the name the kept switch gives it,
    // with what is lifted and the chain of the move.
    let names = try_or_die(vault4::recipient_names(path, &file, &me));
    let readd: Vec<(String, String)> = re_add
        .iter()
        .map(|arg| {
            (
                arg.clone(),
                try_or_die(recover::resolve_readd(&records, arg)),
            )
        })
        .collect();
    let lifts = try_or_die(recover::lifts(&records, &file, &names, &readd));
    eprintln!(
        "  {}",
        format!(
            "this vault is another move than the one this machine recorded: accepting it replaces the recorded move{}",
            if lifts.any {
                ""
            } else {
                ", and keeps every removal and cut"
            }
        )
        .yellow()
    );
    for line in &lifts.lines {
        eprintln!("  {}", murk_cli::terminal_text(line, false).yellow());
    }
    let anchor = choose_anchor(&id, &records);
    let re_add: Vec<String> = readd.into_iter().map(|(_, key)| key).collect();
    // A test-hooks point: a run stops here, after it showed what `--re-add`
    // lifts from the records it read, until the test lets it go
    // (`MURK_TEST_PAUSE_AFTER_REVIEW_READ`).
    #[cfg(feature = "test-hooks")]
    murk_cli::pqtrust::pause("MURK_TEST_PAUSE_AFTER_REVIEW_READ");
    // The records are read again under the lock, and must be those the review
    // read: the lift, the judgement and the final compare all use the second
    // read, so a change in between is refused, never lifted unshown.
    let kept = try_or_die(recover::kept(vault_path, &id, anchor, &re_add, &records));
    let retiring = try_or_die(murk_cli::retiring_identity());
    let judged = try_or_die(recover::review(path, &file, &me, retiring.as_ref(), &kept));
    let mapping: Vec<murk_cli::pqtrust::Mapped> = judged
        .seeded
        .migration
        .as_ref()
        .map(|m| m.mapping.clone())
        .unwrap_or_default();
    for line in recover::recorded_lines(&kept, &mapping) {
        eprintln!("  {}", murk_cli::terminal_text(&line, false));
    }
    eprintln!(
        "  the move under review: each statement hands a legacy key over to a post-quantum key"
    );
    eprintln!(
        "  base       {}",
        murk_cli::terminal_text(&judged.base_note, false)
    );
    eprintln!("  statements");
    for s in &judged.statements {
        eprintln!(
            "    {}\n      from      {}\n      standing  {}\n      recipient {}\n      signer    {}\n      {}",
            murk_cli::terminal_text(&s.name, false),
            murk_cli::terminal_text(&s.old, false),
            murk_cli::terminal_text(&s.standing, false),
            s.recipient,
            s.signer,
            if s.proven {
                "proven on this machine, and current"
            } else {
                "not proven on this machine, and current: it gets no standing here"
            }
        );
    }
    if !judged.makers.is_empty() {
        eprintln!("  new audience keys");
        for line in &judged.makers {
            eprintln!("    {}", murk_cli::terminal_text(line, false));
        }
    }
    for line in &judged.grants_dropped {
        eprintln!(
            "  {}",
            format!(
                "drops the agent grant {}: ask an operator for a new grant after the move",
                murk_cli::terminal_text(line, false)
            )
            .yellow()
        );
    }
    for line in &judged.unchecked {
        eprintln!("  {}", murk_cli::terminal_text(line, false).yellow());
    }
    for line in &judged.findings {
        eprintln!(
            "  {}",
            format!(
                "not accepted by the judgement: {}",
                murk_cli::terminal_text(line, false)
            )
            .yellow()
        );
    }
    let on_word = !judged.findings.is_empty() || !judged.unchecked.is_empty();
    // What accepting records on a person's word, and nothing else: a pair
    // this machine already holds keeps the standing it has.
    for line in &judged.on_word {
        eprintln!(
            "  {}",
            format!("accepting records {}", murk_cli::terminal_text(line, false)).yellow()
        );
    }
    if on_word {
        eprintln!(
            "  {}",
            "accepting rests on your word for each line above in yellow: what is shown as not compared or not accepted is taken as it is"
                .yellow()
        );
        // An unproven handover and an audience never compared are taken
        // only at a terminal outside CI (SPEC.md, M6, M7 and M14).
        if let Some(refusal) = murk_cli::migration::judge::ci_refusal(&judged) {
            die(&refusal, 1);
        }
    }
    let question = match (on_word, lifts.any) {
        (true, true) => {
            "Trust this vault despite what is shown above, and lift the removals and cuts listed above?"
        }
        (true, false) => "Trust this vault despite what is shown above?",
        (false, true) => "Trust this vault, and lift the removals and cuts listed above?",
        (false, false) => "Trust this vault?",
    };
    if !confirm(question) {
        die(&"not trusted; nothing was written", 1);
    }
    try_or_die(recover::accept(path, &judged, &kept));
    eprintln!(
        "{} trusted {vault_path}: the kept move replaces the one this machine recorded",
        "◆".magenta()
    );
    true
}
