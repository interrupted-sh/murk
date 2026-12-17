// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk circle migrate`: moving a 3.x vault to post-quantum keys (SPEC.md,
//! Moving a 3.x vault to 4.0). This release builds the stages before the
//! switch: each member's handover statement (M1 to M3), the stagings of the
//! groups and private values only some members can read (M4), and
//! `--status`; and the switch itself, `--finish` (M5, M13).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, IsTerminal};
use std::path::Path;

use colored::Colorize;
use murk_cli::handover::{self, Handover, Judge, Standing};
use murk_cli::migration::records::MoveRecords;
use murk_cli::migration::stage::{self, State};
use murk_cli::migration::switch::{self, FinishOptions};
use murk_cli::migration::{self, Report, publish};
use murk_cli::{types, vault4};

use super::*;

/// Refuse a vault that `murk circle migrate` cannot move (SPEC.md, M1): a
/// 4.0 vault, a 2.x vault, or a 3.x vault with no vault id a post-quantum
/// vault can keep. Read before any key is used. Returns the vault id.
fn refuse_other_kinds(vault_path: &str) -> String {
    let path = Path::new(vault_path);
    if vault4::is_pq_file(path) {
        die(
            &format_args!("{vault_path} is already a post-quantum vault"),
            1,
        );
    }
    let header = try_or_die(murk_cli::vault::read(path));
    if header.version.starts_with("2.") {
        die(
            &format_args!(
                "{vault_path} is a format 2.x vault. Save it once with this murk to make it 3.0, then run `murk circle migrate`"
            ),
            1,
        );
    }
    if !murk_cli::pqtrust::names_files(&header.vault_id) {
        die(
            &format_args!(
                "{vault_path} has no vault id that a post-quantum vault can keep. Save it once with this murk to give it one, then run `murk circle migrate`"
            ),
            1,
        );
    }
    header.vault_id
}

/// The gates of a command that binds an identity to a new key (SPEC.md,
/// M2): refused in agent context, and under `MURK_STRICT` or with no
/// terminal unless `yes`.
fn refuse_gates(yes: bool) {
    if murk_cli::hardening::agent_context() {
        die(
            &"moving to post-quantum keys binds your identity to a new key. Run `murk circle migrate` yourself, at a terminal or with --yes",
            1,
        );
    }
    let terminal = io::stdin().is_terminal() && io::stderr().is_terminal();
    if !yes && (murk_cli::hardening::strict_mode() || !terminal) {
        die(
            &"moving to post-quantum keys binds your identity to a new key, so under MURK_STRICT and without a terminal `murk circle migrate` needs --yes. Nothing was changed",
            1,
        );
    }
}

fn grant_refusal() -> ! {
    die(
        &"an agent grant key cannot hand over. Grants are minted again after the move",
        1,
    )
}

/// The display name of the canonical recipient `key` in `murk`.
fn name_of(murk: &types::Murk, key: &str) -> String {
    murk.recipients
        .iter()
        .find(|(k, _)| murk_cli::same_recipient(k, key))
        .map(|(_, n)| n.clone())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| murk_cli::truncate_pubkey(key))
}

/// `murk circle migrate --to-key FILE [--replace] [--pair R S…] [--yes]`: hand
/// over this member's legacy key to the post-quantum key in FILE, and stage
/// what this member can stage (SPEC.md, M2 to M4): the member's own private
/// values with the handover, and each group whose members all handed over
/// before this run, once the machine proves their statements. Run with
/// nothing to do, it writes nothing and says so.
pub(crate) fn cmd_migrate(
    file: &str,
    (replace, yes): (bool, bool),
    pairs: &[String],
    vault_path: &str,
) {
    refuse_gates(yes);
    refuse_other_kinds(vault_path);
    let _lock = try_or_die(
        murk_cli::vault::lock(Path::new(vault_path)).map_err(murk_cli::MurkError::Vault),
    );
    let (mut vault, murk, identity) = load_vault(vault_path);
    if murk.loaded_as_grant {
        grant_refusal();
    }
    let me =
        murk_cli::canonical_recipient(&identity.pubkey_string().unwrap_or_else(|e| die(&e, 1)))
            .into_owned();
    if !identity.is_signing_capable() {
        die(
            &format_args!(
                "your key ({}) cannot sign, so it cannot hand over. Ask a member to revoke it before the move, and to authorize your post-quantum key bundle (`murk init --pq` prints it) after it",
                murk_cli::truncate_pubkey(&me)
            ),
            1,
        );
    }
    try_or_die(murk_cli::ensure_writable(&murk));

    // The key in FILE, or a new one, made in memory until every refusal
    // has passed.
    let key_path = Path::new(file);
    let exists = std::fs::symlink_metadata(key_path).is_ok();
    let seed = if exists {
        let not_pq = || -> ! { die(&format_args!("{file} does not hold a post-quantum key"), 1) };
        let text = std::fs::read_to_string(key_path).unwrap_or_else(|_| not_pq());
        vault4::seed_from_key_text(&text).unwrap_or_else(|_| not_pq())
    } else {
        murk_cli::pq::MemberSeed::generate()
    };
    let recipient = seed.recipient();
    let new_fp = murk_cli::pq::recipient_fingerprint(&recipient);
    let signer_fp = seed.signing_key().verifying_key().fingerprint();

    let pairs = typed_pairs(pairs);
    let id = vault.vault_id.clone();
    let empty = BTreeMap::new();
    let stored = murk.migration.as_ref().map_or(&empty, |m| &m.handovers);
    let verified: Vec<(&String, Handover)> = stored
        .iter()
        .filter_map(|(k, s)| handover::verify(s, k, &id).ok().map(|h| (k, h)))
        .collect();
    let own = verified.iter().find(|(k, _)| **k == me).map(|(_, h)| h);
    let name = name_of(&murk, &me);

    // What this member does is decided, with every refusal, before anything
    // is written, from the 3.x records of every place on this machine. A
    // save of a staging publishes only while those records are as the
    // decision read them (M4, Which 3.x records judge a move); when one
    // changed in between, the run reads them and decides again, all of it,
    // with the pairs already compared kept, and asks nothing twice.
    let given = pairs.clone();
    let mut pairs = pairs;
    let mut asked: Option<String> = None;
    // Whether the key in FILE is there: it existed, or this run made it.
    let mut key_made = exists;
    for attempt in 1..=murk_cli::pins::PUBLISH_ATTEMPTS {
        if attempt > 1 {
            murk_cli::pins::backoff(attempt);
        }
        // The pins and the handover record's state come first, then the
        // judge: what the judge reads after them is at least as new, so a
        // recording in between, one that makes a statement stale, say, differs
        // from them at the publish, and the run decides again (M4, What a
        // stager proves: the statement is current when it is wrapped to).
        let records = MoveRecords::read(&id, vault_path);
        let judge = Judge::read(&id);
        // A test-hooks point: a run stops here, after it judged, until the
        // test lets it go (`MURK_TEST_PAUSE_AFTER_JUDGE`).
        #[cfg(feature = "test-hooks")]
        murk_cli::pqtrust::pause("MURK_TEST_PAUSE_AFTER_JUDGE");

        // Idempotent: a current statement of this member to this key is done
        // (`--replace` publishes it afresh); one to another key is replaced
        // only with --replace. A statement this machine never tied to the
        // member's legacy key, one someone else planted, say, blocks nothing.
        let handing_over =
            !own.is_some_and(|own| own.new_fp == new_fp && judge.currency(own).is_ok() && !replace);
        if let Some(own) = own
            && handing_over
            && own.new_fp != new_fp
            && !replace
            && judge.proven(own)
        {
            die(
                &format_args!(
                    "you already handed over to recipient {} at generation {}. Run with --replace to hand over to the key in {file} instead",
                    own.new_fp,
                    own.generation()
                ),
                1,
            );
        }

        // What murk refuses to publish (M3).
        for (key, h) in verified.iter().filter(|(k, _)| handing_over && **k != me) {
            let other = name_of(&murk, key);
            if h.new_fp == new_fp {
                die(
                    &format_args!(
                        "recipient {new_fp} is already {other}'s post-quantum key in this move. One post-quantum key takes over one legacy key. Nothing was changed"
                    ),
                    1,
                );
            }
            if h.signer_fp == signer_fp {
                die(
                    &format_args!(
                        "signer {signer_fp} is already {other}'s signer in this move. One signing key never speaks for two recipients. Nothing was changed"
                    ),
                    1,
                );
            }
        }
        let new_recipient = recipient.to_string();
        if handing_over
            && vault
                .recipients
                .iter()
                .any(|r| murk_cli::same_recipient(r, &new_recipient))
        {
            die(
                &format_args!(
                    "recipient {new_fp} is already a recipient of this vault. One post-quantum key takes over one legacy key. Nothing was changed"
                ),
                1,
            );
        }
        if handing_over && let Some(conflict) = handover::machine_pair_conflict(&new_fp, &signer_fp)
        {
            die(&format_args!("{conflict}. Nothing was changed"), 1);
        }

        // What this member can stage (M4). A run that hands over stages the
        // member's private values with the statement, in the same save,
        // bound to the statement it publishes; the member's statement then
        // is no one's yet, so every private value is staged anew. A group
        // waits for the next run: it is staged after every member has a
        // current statement in the meta, this member's included.
        let all = handover::standings(&vault, &murk, &judge);
        let wrap = migration::wrappable(&all);
        let private = private_jobs(
            (&vault, &murk),
            &me,
            (!handing_over).then_some(&wrap.statements),
        );
        let plan = if handing_over {
            GroupPlan::default()
        } else {
            group_jobs((&vault, &murk), &me, (&wrap, &records), (yes, &mut pairs))
        };
        let groups = &plan.jobs;
        if !handing_over && private.is_empty() && groups.is_empty() {
            if let Some(own) = own {
                eprintln!(
                    "{} you already handed over to recipient {} at generation {}. Nothing to do",
                    "◆".magenta(),
                    own.new_fp,
                    own.generation()
                );
            }
            report_progress(vault_path, &vault, &murk);
            return;
        }
        // Every staging, a group's or a private value's, is decided by the
        // 3.x records (M4, Which 3.x records judge a move), and its save
        // publishes only while they are as they were read. A record that does
        // not read refuses it, before anything is asked or written.
        let cover = (!handing_over).then(|| try_or_die(records.as_ref()).cover());
        let staging = describe_staging(groups, &private);
        // What the member is asked is what the run does; a run that decides
        // again to do something else asks again.
        let doing = format!("{handing_over}:{staging}");
        if asked.as_deref() != Some(&doing) {
            if handing_over {
                eprintln!(
                    "{} hand over {name} ({}) to the post-quantum key in {file}\n  recipient {new_fp}\n  signer    {signer_fp}",
                    "◆".magenta(),
                    murk_cli::truncate_pubkey(&me)
                );
            }
            if !staging.is_empty() {
                eprintln!("{} stage {staging}", "◆".magenta());
            }
            let question = match (handing_over, staging.is_empty()) {
                (true, true) => "sign the handover with your legacy key and this post-quantum key?",
                (true, false) => {
                    "sign the handover and the stagings with your legacy key and this post-quantum key?"
                }
                (false, _) => "sign the stagings with this post-quantum key?",
            };
            if !yes && !confirm(question) {
                die(&"aborted. Nothing was changed", 1);
            }
            asked = Some(doing);
        }
        if !key_made {
            // The recovery phrase is shown before the key file is written
            // (SPEC.md, M2): a stop after the file leaves a key whose phrase
            // the person already has.
            let phrase = try_or_die(murk_cli::recovery::pq_phrase(&seed));
            eprintln!(
                "{} {}",
                "⚠".yellow(),
                "RECOVERY WORDS — WRITE THESE DOWN AND STORE SAFELY:"
                    .yellow()
                    .bold()
            );
            eprintln!("  {}", phrase.as_str().bold());
            try_or_die(murk_cli::write_key_to_file(
                key_path,
                seed.identity_string().as_str(),
            ));
            eprintln!("{} wrote a new post-quantum key to {file}", "◆".magenta());
            key_made = true;
        }
        let original = murk.clone();
        let mut current = murk.clone();
        // A run that hands over stages the private values in the save, with
        // the statement the save signs (see `save_handover`).
        if !handing_over {
            try_or_die(make_stagings(
                &mut current,
                (&vault, &me, &seed),
                (groups, &private),
                wrap.statements.get(&me),
            ));
        }
        let saved = match &cover {
            None => {
                try_or_die(murk_cli::save_handover(
                    vault_path,
                    &mut vault,
                    &original,
                    &current,
                    (&seed, &private),
                ));
                true
            }
            Some(cover) => try_or_die(murk_cli::save_covering(
                vault_path, &mut vault, &original, &current, cover,
            )),
        };
        if !saved {
            eprintln!(
                "{} the 3.x trust records of vault {id} changed on this machine while murk was staging. Nothing was written. Reading them again",
                "◆".magenta()
            );
            continue;
        }
        for (r, s) in given.iter().filter(|p| !plan.used.contains(*p)) {
            eprintln!(
                "  {}",
                format!("--pair {r} {s} matched no handover that needed it").dimmed()
            );
        }
        if handing_over {
            eprintln!(
                "{} {name} handed over at generation {}. Commit and push {vault_path} so the other members see it",
                "◆".magenta(),
                vault.generation
            );
        }
        if !staging.is_empty() {
            eprintln!(
                "{} {name} staged {staging} at generation {}. Commit and push {vault_path} so the other members see it",
                "◆".magenta(),
                vault.generation
            );
        }
        let (vault, murk, _) = try_or_die(murk_cli::load_vault(vault_path));
        report_progress(vault_path, &vault, &murk);
        return;
    }
    die(
        &format_args!(
            "nothing was written: the 3.x trust records of vault {id} changed {} times while murk was staging, because other murk processes on this machine were recording at the same time. Running the command again is safe",
            murk_cli::pins::PUBLISH_ATTEMPTS
        ),
        1,
    );
}

/// `--pair R S`, each a recipient and a signer fingerprint (clap gives the
/// values of every occurrence in one list): two full fingerprints.
fn typed_pairs(pairs: &[String]) -> Vec<(String, String)> {
    let parse = |t: &str| {
        t.parse::<murk_cli::pq::Fingerprint>()
            .ok()
            .map(|f| f.to_string())
            .filter(|f| f == t)
            .unwrap_or_else(|| {
                die(
                    &format_args!(
                        "--pair takes a full recipient fingerprint and a full signer fingerprint (SHA256:…, 43 characters each), not {}",
                        terminal_text(&murk_cli::truncate_pubkey(t))
                    ),
                    1,
                )
            })
    };
    pairs
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[recipient, signer]| (parse(recipient), parse(signer)))
        .collect()
}

/// The member's own private values that need staging, whose plaintext this
/// key read: those whose staging is missing or stale as `statements` (the
/// statements that count) judges it. The member must have a statement among
/// them. With `None`, the run publishes the member's statement, so every
/// private value of the member is staged anew for it: a staging is bound to
/// the statement it was made for.
fn private_jobs(
    (vault, murk): (&types::Vault, &types::Murk),
    me: &str,
    statements: Option<&BTreeMap<String, Handover>>,
) -> Vec<String> {
    let Some(statements) = statements else {
        return vault
            .secrets
            .iter()
            .filter(|(_, e)| e.private.keys().any(|k| murk_cli::same_recipient(k, me)))
            .filter(|(name, _)| my_plaintext(murk, name, me).is_some())
            .map(|(name, _)| name.clone())
            .collect();
    };
    if !statements.contains_key(me) {
        return Vec::new();
    }
    migration::report(vault, murk, statements)
        .private
        .into_iter()
        .filter(|r| r.owner == me && !r.state.is_current())
        .filter(|r| my_plaintext(murk, &r.name, me).is_some())
        .map(|r| r.name)
        .collect()
}

/// The plaintext of this member's private value `name`, if this key read it.
fn my_plaintext<'a>(murk: &'a types::Murk, name: &str, me: &str) -> Option<&'a str> {
    murk.private
        .get(name)?
        .iter()
        .find(|(k, _)| murk_cli::same_recipient(k, me))
        .map(|(_, v)| v.as_str())
}

/// A group this member stages in this run, and the statement of each member
/// it wraps to (the old recipient → the statement that counts).
struct GroupJob {
    group: String,
    members: BTreeMap<String, Handover>,
}

/// Whether this key read every `grouped` value of `group`.
fn readable(vault: &types::Vault, murk: &types::Murk, group: &str) -> bool {
    vault
        .secrets
        .iter()
        .filter(|(_, e)| e.grouped.contains_key(group))
        .all(|(name, _)| {
            murk.grouped
                .get(name)
                .is_some_and(|g| g.contains_key(group))
        })
}

/// The groups this member stages now: a group the member belongs to whose
/// staging is missing or stale, whose members all have a statement that
/// counts, and whose values this key read. Before it wraps to any member's
/// new key the machine proves that member's statement (SPEC.md, M4, What a
/// stager proves): a statement it cannot prove is wrapped to only after its
/// full pair was compared at a terminal, or given with `--pair`, never under
/// `--yes` alone. A key this machine recorded as removed, or as leaving the
/// group, is never wrapped to. Every refusal is before anything is written.
/// A pair compared at a terminal is added to `pairs`, so a run that decides
/// again does not ask again. `wrap` was judged by a [`Judge`] read after
/// `records`, which only a read of the records in that order may give (see
/// [`MoveRecords::read`]); `records` is read whether or not anything is
/// staged, and a failure to read it is a refusal only when something is: here
/// when a group is, in the run when only private values are.
fn group_jobs(
    (vault, murk): (&types::Vault, &types::Murk),
    me: &str,
    (wrap, records): (&migration::Wrappable, &Result<MoveRecords, String>),
    (yes, pairs): (bool, &mut Vec<(String, String)>),
) -> GroupPlan {
    let counting = &wrap.statements;
    let report = migration::report(vault, murk, counting);
    let ready: Vec<_> = report
        .groups
        .iter()
        .filter(|g| g.members.contains(me) && !g.state.is_current())
        .filter(|g| g.waiting.is_empty() && readable(vault, murk, &g.group))
        .collect();
    if ready.is_empty() {
        return GroupPlan::default();
    }
    let members = handover::members(vault, murk);
    let groups = stage::group_members(&murk.groups, &members);
    let records = try_or_die(records.as_ref());
    for g in &ready {
        for m in &g.members {
            if let Some(refusal) = records.cut(&g.group, m, &label(murk, m)) {
                die(&refusal, 1);
            }
        }
    }
    // The pair of each key the group is wrapped to must not break rule 3
    // against a trust file of this machine (M6, step 3).
    for g in &ready {
        for m in g.members.iter().filter(|m| *m != me) {
            let h = &counting[m];
            if let Some(conflict) = handover::machine_pair_conflict(&h.new_fp, &h.signer_fp) {
                die(
                    &format_args!(
                        "the move hands {} over to recipient {}, but {conflict}. Nothing was changed",
                        label(murk, m),
                        h.new_fp
                    ),
                    1,
                );
            }
        }
    }
    let mut unproven: BTreeMap<&str, &Handover> = BTreeMap::new();
    for g in &ready {
        for m in g.members.iter().filter(|m| *m != me) {
            let h = &counting[m];
            if wrap.unrecorded.contains(m) || handover::prove(h, records, &groups).is_err() {
                unproven.insert(m, h);
            }
        }
    }
    let mut used = BTreeSet::new();
    for (key, h) in unproven {
        let (r, s) = (h.new_fp.to_string(), h.signer_fp.to_string());
        if pairs.iter().any(|(pr, ps)| *pr == r && *ps == s) {
            used.insert((r, s));
            continue;
        }
        let who = label(murk, key);
        let asked = if yes {
            None
        } else {
            super::pq_members::compare(&who, &r, &s)
        };
        match asked {
            Some(true) => {
                pairs.push((r.clone(), s.clone()));
                used.insert((r, s));
            }
            Some(false) => die(
                &format_args!(
                    "you did not confirm the pair of {who}, so their handover is not proven on this machine. Nothing was changed"
                ),
                1,
            ),
            None => die(
                &switch::unproven_text(&terminal_text(&name_of(murk, key)), h),
                1,
            ),
        }
    }
    let jobs = ready
        .iter()
        .map(|g| GroupJob {
            group: g.group.clone(),
            members: g
                .members
                .iter()
                .map(|m| (m.clone(), counting[m].clone()))
                .collect(),
        })
        .collect();
    GroupPlan { jobs, used }
}

/// The groups a run stages, and the pairs that proved the statements it
/// wraps to.
#[derive(Default)]
struct GroupPlan {
    jobs: Vec<GroupJob>,
    /// The pairs that proved a statement.
    used: BTreeSet<(String, String)>,
}

/// `name (age1abc…wxyz)` of a member, escaped for the terminal.
fn label(murk: &types::Murk, key: &str) -> String {
    murk_cli::trust::label(&murk.recipients, key)
}

/// What a run stages, for the line that announces it: "group prod, private
/// values K1, K2", or empty.
fn describe_staging(groups: &[GroupJob], private: &[String]) -> String {
    let mut parts = Vec::new();
    if !groups.is_empty() {
        let names: Vec<String> = groups.iter().map(|g| terminal_text(&g.group)).collect();
        parts.push(format!(
            "{} {}",
            if names.len() == 1 { "group" } else { "groups" },
            names.join(", ")
        ));
    }
    if !private.is_empty() {
        let names: Vec<String> = private.iter().map(|n| terminal_text(n)).collect();
        parts.push(format!(
            "private {} {}",
            if names.len() == 1 { "value" } else { "values" },
            names.join(", ")
        ));
    }
    parts.join(", ")
}

/// Make each staging of this run, in `current.migration`, for the save to
/// publish: a group's from the plaintext of its values, a private value's
/// from the member's own plaintext and `own`, the member's statement that
/// counts. (A run that hands over has no such statement: its save stages the
/// private values, see [`murk_cli::save_handover`].)
fn make_stagings(
    current: &mut types::Murk,
    (vault, me, seed): (&types::Vault, &str, &murk_cli::pq::MemberSeed),
    (groups, private): (&[GroupJob], &[String]),
    own: Option<&Handover>,
) -> Result<(), String> {
    if groups.is_empty() && private.is_empty() {
        return Ok(());
    }
    let mut made = types::Migration::default();
    for job in groups {
        let stored: BTreeMap<String, String> =
            stage::grouped_ciphertexts(&vault.secrets, &job.group);
        let values: BTreeMap<String, (&str, &str)> = stored
            .iter()
            .map(|(name, ct)| {
                let plain = current
                    .grouped
                    .get(name)
                    .and_then(|g| g.get(&job.group))
                    .map(|v| v.as_str())
                    .ok_or_else(|| {
                        format!(
                            "internal error: no plaintext of {name} in group {}",
                            job.group
                        )
                    })?;
                Ok((name.clone(), (ct.as_str(), plain)))
            })
            .collect::<Result<_, String>>()?;
        let staging = stage::make_group(&stage::GroupInput {
            vault_id: &vault.vault_id,
            group: &job.group,
            members: &job.members,
            stager: (me, seed),
            values: &values,
        })?;
        made.groups.insert(job.group.clone(), staging);
    }
    for name in private {
        let stored = vault
            .secrets
            .get(name)
            .and_then(|e| {
                e.private
                    .iter()
                    .find(|(k, _)| murk_cli::same_recipient(k, me))
            })
            .map(|(_, ct)| ct.as_str())
            .ok_or_else(|| format!("internal error: no private value {name} of the member"))?;
        let plain = my_plaintext(current, name, me)
            .ok_or_else(|| format!("internal error: no plaintext of private value {name}"))?;
        let own = own.ok_or("internal error: no statement of the member that counts")?;
        let staging = stage::make_private(&vault.vault_id, own, seed, (name, stored, plain))?;
        made.private
            .entry(me.to_string())
            .or_default()
            .insert(name.clone(), staging);
    }
    let m = current
        .migration
        .get_or_insert_with(types::Migration::default);
    m.groups.extend(made.groups);
    for (owner, values) in made.private {
        m.private.entry(owner).or_default().extend(values);
    }
    Ok(())
}

/// Where each group and each member's private values stand, one line each,
/// with who must act for what is not current (SPEC.md, M2, M4). Also whether
/// every staging is current.
fn staging_lines(
    vault: &types::Vault,
    murk: &types::Murk,
    wrap: &migration::Wrappable,
) -> (Vec<String>, bool) {
    let Report { groups, private } = migration::report(vault, murk, &wrap.statements);
    let name = |key: &str| terminal_text(&name_of(murk, key));
    let mut lines = Vec::new();
    let mut complete = true;
    for g in &groups {
        let group = terminal_text(&g.group);
        if g.state.is_current() {
            let by = g.by.as_deref().map(name).unwrap_or_default();
            lines.push(format!(
                "  {} group {group}: staged by {by}, current",
                "✓".green()
            ));
            continue;
        }
        complete = false;
        let (mark, said) = match &g.state {
            State::Stale(why) => (
                "✗".red(),
                format!("its staging is stale ({})", terminal_text(why)),
            ),
            _ => ("·".dimmed(), "not staged".to_string()),
        };
        let unproven: Vec<String> = g
            .members
            .iter()
            .filter(|m| wrap.unrecorded.contains(*m))
            .map(|m| name(m))
            .collect();
        let act = if g.waiting.is_empty() {
            let mut act = format!(
                "a member of {group} ({}) must run `murk circle migrate`",
                g.members
                    .iter()
                    .map(|m| name(m))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if !unproven.is_empty() {
                act.push_str(&format!(
                    ". This machine cannot prove the handover of {}: compare their new pair at a terminal, or pass --pair",
                    unproven.join(", ")
                ));
            }
            act
        } else {
            format!(
                "waiting for {} to hand over",
                g.waiting
                    .iter()
                    .map(|m| {
                        if handover::can_sign(m) {
                            name(m)
                        } else {
                            format!("{} (this key cannot sign: a member revokes it)", name(m))
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        lines.push(format!("  {mark} group {group}: {said}. {act}"));
    }
    let mut owners: BTreeMap<&str, Vec<&migration::PrivateReport>> = BTreeMap::new();
    for r in &private {
        owners.entry(&r.owner).or_default().push(r);
    }
    for (owner, items) in owners {
        let who = name(owner);
        let list = |keep: &dyn Fn(&State) -> bool| {
            items
                .iter()
                .filter(|r| keep(&r.state))
                .map(|r| terminal_text(&r.name))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let current = list(&State::is_current);
        let rest = list(&|s| !s.is_current());
        if !current.is_empty() {
            lines.push(format!(
                "  {} {who}'s private values staged and current: {current}",
                "✓".green()
            ));
        }
        if rest.is_empty() {
            continue;
        }
        complete = false;
        if !wrap.statements.contains_key(owner) {
            lines.push(format!(
                "  {} {who}'s private values {rest}: {who}'s handover does not count on this machine yet, so they are not judged. {who} must run `murk circle migrate`",
                "·".dimmed()
            ));
            continue;
        }
        let stale = list(&|s| matches!(s, State::Stale(_)));
        let missing = list(&|s| matches!(s, State::Missing));
        for (mark, said, names) in [
            ("✗".red(), "stale", stale),
            ("·".dimmed(), "not staged", missing),
        ] {
            if !names.is_empty() {
                lines.push(format!(
                    "  {mark} {who}'s private values {said}: {names}. {who} must run `murk circle migrate`"
                ));
            }
        }
    }
    (lines, complete)
}

/// After a run: how many members handed over, where the stagings stand,
/// and who must act.
fn report_progress(vault_path: &str, vault: &types::Vault, murk: &types::Murk) {
    let all = handover::standings(vault, murk, &Judge::read(&vault.vault_id));
    let done = all
        .iter()
        .filter(|(_, _, s)| matches!(s, Standing::HandedOver(_)))
        .count();
    eprintln!(
        "{} {done} of {} members have handed over",
        "◆".magenta(),
        all.len()
    );
    let waiting: Vec<String> = all
        .iter()
        .filter(|(_, _, s)| !matches!(s, Standing::HandedOver(_) | Standing::CannotSign))
        .map(|(_, n, _)| terminal_text(n))
        .collect();
    if !waiting.is_empty() {
        eprintln!(
            "  each of {} must run `murk circle migrate` (`murk circle migrate --status --vault {vault_path}` shows why)",
            waiting.join(", ")
        );
    }
    for (key, n, _) in all
        .iter()
        .filter(|(_, _, s)| matches!(s, Standing::CannotSign))
    {
        eprintln!(
            "  {} ({}) cannot sign, so cannot hand over: a member revokes them before the move",
            terminal_text(n),
            murk_cli::truncate_pubkey(key)
        );
    }
    if murk.migration.is_some() {
        let (lines, complete) = staging_lines(vault, murk, &migration::wrappable(&all));
        for line in &lines {
            eprintln!("{line}");
        }
        if complete && waiting.is_empty() && done == all.len() {
            eprintln!(
                "{} nothing is missing: every member handed over, and every group and private value is staged. Commit {vault_path}, then one member runs `murk circle migrate --finish --to-key FILE` to switch",
                "◆".magenta()
            );
        }
    }
}

fn terminal_text(s: &str) -> String {
    murk_cli::terminal_text(s, false).into_owned()
}

/// `murk circle migrate --status`: who has handed over and what is
/// missing, read with any member's key. Writes nothing.
pub(crate) fn cmd_migrate_status(vault_path: &str) {
    refuse_other_kinds(vault_path);
    let inspected = try_or_die(murk_cli::pins::read_only(|| {
        murk_cli::inspect_vault(vault_path)
    }));
    if let Some(msg) = inspected.refusal_message(vault_path) {
        die(&msg, 1);
    }
    if inspected.murk.loaded_as_grant {
        grant_refusal();
    }
    let (vault, murk) = (&inspected.vault, &inspected.murk);
    let id = &vault.vault_id;
    let judge = Judge::read(id);
    let all = handover::standings(vault, murk, &judge);
    let done = all
        .iter()
        .filter(|(_, _, s)| matches!(s, Standing::HandedOver(_)))
        .count();
    let members = handover::members(vault, murk);
    let lost = if murk.migration.is_none() {
        judge.accepted_for(&members, vault.generation)
    } else {
        Vec::new()
    };
    if !lost.is_empty() {
        println!(
            "vault {id}: the move's statements were dropped by a save at generation {}, signed by {}, probably by an older murk. Ask every member to update murk, then run `murk circle migrate` again",
            vault.generation,
            match &murk.signature {
                types::SignatureState::Signed { signer, .. } => terminal_text(&label(murk, signer)),
                types::SignatureState::Unsigned => "no one (the vault is unsigned)".to_string(),
            }
        );
    } else if murk.migration.is_none() {
        println!(
            "vault {id} is not moving to post-quantum keys yet. Each member starts with `murk circle migrate --to-key FILE`"
        );
    } else {
        println!(
            "vault {id} is moving to post-quantum keys: {done} of {} members have handed over",
            all.len()
        );
    }
    if let Some(problem) = judge.record_problem() {
        println!("  {} {}", "!".yellow(), terminal_text(&problem));
    }
    for (key, name, standing) in &all {
        let who = format!(
            "{} ({})",
            terminal_text(name),
            murk_cli::truncate_pubkey(key)
        );
        match standing {
            Standing::HandedOver(h) => println!(
                "  {} {who}: handed over at generation {}\n      recipient {}\n      signer    {}",
                "✓".green(),
                h.generation(),
                h.new_fp,
                h.signer_fp
            ),
            Standing::NotCurrent(h, why) => println!(
                "  {} {who}: {}",
                "✗".red(),
                terminal_text(&why.message(id, h, name))
            ),
            Standing::Invalid(e) => println!(
                "  {} {who}: the statement does not count: {}. Ask {} to hand over again with --replace",
                "✗".red(),
                terminal_text(e),
                terminal_text(name)
            ),
            Standing::Missing => println!(
                "  {} {who}: has not handed over. Ask {} to run `murk circle migrate`",
                "·".dimmed(),
                terminal_text(name)
            ),
            Standing::CannotSign => println!(
                "  {} {who}: this key cannot sign, so it cannot hand over. A member revokes it before the move (`murk circle revoke`), and authorizes the member's post-quantum key bundle after it",
                "·".dimmed()
            ),
        }
    }
    if murk.migration.is_some() {
        for line in staging_lines(vault, murk, &migration::wrappable(&all)).0 {
            println!("{line}");
        }
    }
}

/// What `murk circle migrate --finish` takes besides the vault path and the
/// key file.
pub(crate) struct Finish<'a> {
    pub delete_groups: &'a [String],
    pub drop_private: &'a [String],
    /// `--pair`, each recipient and signer fingerprint in one list.
    pub pairs: &'a [String],
    pub yes: bool,
    pub resume: bool,
}

/// A vault id this machine holds 4.0 records for (its trust file or its
/// witness) is a move this machine recorded: a new switch would be a second
/// move, so `--finish` without `--resume` is refused with the pointer of M10.
fn refuse_recorded_move(vault_path: &str, id: &str) {
    let held = |f: Option<std::path::PathBuf>| f.is_some_and(|f| f.exists());
    if !held(murk_cli::pqtrust::trust_file(id)) && !held(murk_cli::pqtrust::witness_file(id)) {
        return;
    }
    let at = murk_cli::pqtrust::records_of(vault_path, id)
        .and_then(|r| r.migration)
        .map(|m| format!(" at generation {}", m.generation))
        .unwrap_or_default();
    die(
        &format_args!(
            "this machine recorded vault {id} as moved to post-quantum keys{at}, so a new switch would be a second move. Run `murk circle migrate --finish --resume` to write the recorded switch back, or restore the revision of {vault_path} this machine accepted since the move (`git log -- {vault_path}`). Nothing was changed"
        ),
        1,
    );
}

/// The post-quantum key in FILE, which signs the switch: it must exist and
/// hold a post-quantum key.
fn switcher_key(file: &str) -> murk_cli::pq::MemberSeed {
    let key_path = Path::new(file);
    let not_pq = || -> ! { die(&format_args!("{file} does not hold a post-quantum key"), 1) };
    if std::fs::symlink_metadata(key_path).is_err() {
        die(
            &format_args!(
                "{file} does not exist. `murk circle migrate --finish` signs the switch with the key you handed over to: give the file of that key with --to-key. Nothing was changed"
            ),
            1,
        );
    }
    let text = std::fs::read_to_string(key_path).unwrap_or_else(|_| not_pq());
    vault4::seed_from_key_text(&text).unwrap_or_else(|_| not_pq())
}

/// `murk circle migrate --finish --resume --to-key FILE`: write the switch
/// this machine kept back to the path, after it was lost before its commit
/// (SPEC.md, M10 and M13). It makes no switch and records nothing.
fn cmd_resume(file: &str, vault_path: &str) {
    drop(switcher_key(file));
    let _lock = try_or_die(
        murk_cli::vault::lock(Path::new(vault_path)).map_err(murk_cli::MurkError::Vault),
    );
    let done = try_or_die(migration::resume::resume(vault_path));
    eprintln!(
        "{} wrote the switch of vault {} back to {vault_path}, byte for byte as this machine recorded it (generation {}). Commit {vault_path}",
        "◆".magenta(),
        done.vault_id,
        done.generation
    );
}

/// `murk circle migrate --finish --to-key FILE [--delete-groups G…]
/// [--drop-private R…] [--pair R S…] [--yes]`: switch the vault to
/// post-quantum keys (SPEC.md, M5, M13). Every refusal comes before anything
/// is written; the switch is made from the vault committed at HEAD, signed
/// with the key in FILE, and published in the steps of M13.
pub(crate) fn cmd_finish(file: &str, args: &Finish<'_>, vault_path: &str) {
    refuse_gates(args.yes);
    if args.resume {
        cmd_resume(file, vault_path);
        return;
    }
    let id = refuse_other_kinds(vault_path);
    refuse_recorded_move(vault_path, &id);
    let seed = switcher_key(file);
    let committed = try_or_die(publish::committed_base(vault_path));
    let _lock = try_or_die(
        murk_cli::vault::lock(Path::new(vault_path)).map_err(murk_cli::MurkError::Vault),
    );
    // Under the vault lock the file is still the committed one.
    if std::fs::read(vault_path).ok().as_deref() != Some(committed.bytes.as_slice()) {
        die(&publish::uncommitted_text(vault_path), 1);
    }
    let (vault, murk, identity) = load_vault(vault_path);
    if murk.loaded_as_grant {
        grant_refusal();
    }
    try_or_die(murk_cli::ensure_writable(&murk));
    if !identity.is_signing_capable() {
        die(
            &"your key cannot sign, so it cannot have handed over. Run `murk circle migrate --finish` as a member who handed over. Nothing was changed",
            1,
        );
    }

    // What the decision rests on: the 3.x records of every place, and the
    // token the publication compares again under the locks.
    let records = try_or_die(MoveRecords::read(&id, vault_path));
    let token = try_or_die(publish::Token::read(
        vault_path,
        &id,
        records.states.clone(),
    ));
    let me_new = vault4::Member::new(seed);
    let ask = |who: &str, recipient: &str, signer: &str| {
        super::pq_members::compare(who, recipient, signer)
    };
    let opts = FinishOptions {
        delete_groups: args.delete_groups.to_vec(),
        drop_private: args.drop_private.to_vec(),
        pairs: typed_pairs(args.pairs),
        compare: (!args.yes).then_some(&ask as switch::Compare<'_>),
    };
    let switch::Built {
        switch,
        meta,
        compared,
    } = try_or_die(switch::build_switch(
        &vault, &murk, &records, &identity, &me_new, &opts,
    ));
    let me =
        murk_cli::canonical_recipient(&identity.pubkey_string().unwrap_or_else(|e| die(&e, 1)))
            .into_owned();
    let name = name_of(&murk, &me);
    eprintln!(
        "{} switch vault {id} to post-quantum keys at generation {}: {}",
        "◆".magenta(),
        switch.body.generation,
        switch::describe(&switch)
    );
    if !args.yes
        && !confirm(
            "write the post-quantum vault, signed with your post-quantum key? Every value it carries is owed a rotation",
        )
    {
        die(&"aborted. Nothing was changed", 1);
    }
    try_or_die(publish::publish(&publish::Switching {
        vault_path,
        base_fork: &murk_cli::trust::vault_fingerprint(&vault),
        base_commit: &committed.commit,
        switch: &switch,
        meta: &meta,
        me: &me_new,
        legacy: &identity,
        compared: &compared,
        token,
    }));
    eprintln!(
        "{} {} moved vault {id} to post-quantum keys at generation {}. Commit and push {vault_path}. Every member then loads it with their post-quantum key, and passes their legacy key with --retiring-key FILE the first time",
        "◆".magenta(),
        terminal_text(&name),
        switch.body.generation
    );
    eprintln!(
        "  every value it carries is owed a rotation at its source: `murk doctor` lists them and names the write that clears each: `murk rotate KEY` or `murk add KEY --rotated` (only `murk add KEY --rotated` for a key that holds only personal overrides), once no member's private override of it from 3.x is left (`murk doctor` names who owes it)"
    );
}

/// Whether the meta of the 3.x vault at `vault_path` holds `migration`,
/// peeked with the resolved key before any load: nothing is verified or
/// recorded. `circle revoke --yes` is refused before any load unless it
/// does; the load then checks the authenticated meta again
/// ([`refuse_yes_without_move`]).
pub(crate) fn move_under_way(vault_path: &str) -> bool {
    use age::secrecy::ExposeSecret;
    let Ok(vault) = murk_cli::vault::read(Path::new(vault_path)) else {
        return false;
    };
    let Ok(key) = murk_cli::resolve_key_for_vault(vault_path) else {
        return false;
    };
    murk_cli::crypto::parse_identity(key.expose_secret())
        .ok()
        .and_then(|id| murk_cli::decrypt_meta(&vault, &id).ok().flatten())
        .is_some_and(|meta| meta.migration.is_some())
}

/// `circle revoke --yes` of a 3.x vault with no move under way is refused
/// as before the move existed, before the revoke names its target.
pub(crate) fn refuse_yes_without_move(current: &types::Murk, yes: bool) {
    if yes && current.migration.is_none() {
        die(
            &"--yes and --delete-groups of `circle revoke` are for post-quantum vaults",
            1,
        );
    }
}

/// `murk circle revoke` of a 3.x vault while a move is under way (the meta
/// holds `migration`): name each private value the revoke deletes, which
/// cannot move to post-quantum keys, and ask before anything is written,
/// unless `yes` (SPEC.md, M3, A legacy key that cannot sign takes no part).
pub(crate) fn confirm_lost_private_values(
    vault: &types::Vault,
    current: &types::Murk,
    targets: &[Vec<String>],
    yes: bool,
) {
    if current.migration.is_none() {
        return;
    }
    for key in targets.iter().flatten() {
        let lost: Vec<&str> = vault
            .secrets
            .iter()
            .filter(|(_, e)| e.private.keys().any(|k| murk_cli::same_recipient(k, key)))
            .map(|(name, _)| name.as_str())
            .collect();
        if lost.is_empty() {
            continue;
        }
        let msg = format!(
            "revoking {} deletes their private values ({}), which cannot move to post-quantum keys",
            terminal_text(&name_of(current, key)),
            lost.join(", ")
        );
        if yes {
            eprintln!("{} {msg}", "warn".yellow().bold());
            continue;
        }
        if murk_cli::hardening::strict_mode() || !io::stdin().is_terminal() {
            die(
                &format_args!("{msg}. Nothing was written. Run with --yes to revoke anyway"),
                1,
            );
        }
        if !confirm(&format!("{msg}. Continue?")) {
            die(&"aborted. Nothing was written", 1);
        }
    }
}
