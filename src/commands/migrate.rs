// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk circle migrate`: moving a 3.x vault to post-quantum keys (SPEC.md,
//! Moving a 3.x vault to 4.0). This release builds the first stage: each
//! member's handover statement (M1 to M3) and `--status`.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal};
use std::path::Path;

use colored::Colorize;
use murk_cli::handover::{self, Handover, Judge, Standing};
use murk_cli::{types, vault4};

use super::*;

/// Refuse a vault that `murk circle migrate` cannot move (SPEC.md, M1): a
/// 4.0 vault, a 2.x vault, or a 3.x vault with no vault id a post-quantum
/// vault can keep. Read before any key is used.
fn refuse_other_kinds(vault_path: &str) {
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

/// `murk circle migrate --to-key FILE [--replace] [--yes]`: hand over this
/// member's legacy key to the post-quantum key in FILE (SPEC.md, M2, M3).
pub(crate) fn cmd_migrate(file: &str, replace: bool, yes: bool, vault_path: &str) {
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

    let id = vault.vault_id.clone();
    let judge = Judge::read(&id);
    let empty = BTreeMap::new();
    let stored = murk.migration.as_ref().map_or(&empty, |m| &m.handovers);
    let verified: Vec<(&String, Handover)> = stored
        .iter()
        .filter_map(|(k, s)| handover::verify(s, k, &id).ok().map(|h| (k, h)))
        .collect();

    // Idempotent: a current statement of this member to this key is done
    // (`--replace` publishes it afresh); one to another key is replaced only
    // with --replace. A statement this machine never tied to the member's
    // legacy key, one someone else planted, say, blocks nothing.
    if let Some((_, own)) = verified.iter().find(|(k, _)| **k == me) {
        let same_key = own.new_fp == new_fp;
        if same_key && judge.currency(own).is_ok() && !replace {
            eprintln!(
                "{} you already handed over to recipient {} at generation {}. Nothing to do",
                "◆".magenta(),
                own.new_fp,
                own.generation()
            );
            report_progress(vault_path, &vault, &murk);
            return;
        }
        if !same_key && !replace && judge.proven(own) {
            die(
                &format_args!(
                    "you already handed over to recipient {} at generation {}. Run with --replace to hand over to the key in {file} instead",
                    own.new_fp,
                    own.generation()
                ),
                1,
            );
        }
    }

    // What murk refuses to publish (M3).
    for (key, h) in verified.iter().filter(|(k, _)| **k != me) {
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
    if vault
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
    if let Some(conflict) = handover::machine_pair_conflict(&new_fp, &signer_fp) {
        die(&format_args!("{conflict}. Nothing was changed"), 1);
    }

    let name = name_of(&murk, &me);
    eprintln!(
        "{} hand over {name} ({}) to the post-quantum key in {file}\n  recipient {new_fp}\n  signer    {signer_fp}",
        "◆".magenta(),
        murk_cli::truncate_pubkey(&me)
    );
    if !yes && !confirm("sign the handover with your legacy key and this post-quantum key?") {
        die(&"aborted. Nothing was changed", 1);
    }
    if !exists {
        let phrase = try_or_die(murk_cli::recovery::pq_phrase(&seed));
        try_or_die(murk_cli::write_key_to_file(
            key_path,
            seed.identity_string().as_str(),
        ));
        eprintln!("{} wrote a new post-quantum key to {file}", "◆".magenta());
        eprintln!(
            "{} {}",
            "⚠".yellow(),
            "RECOVERY WORDS — WRITE THESE DOWN AND STORE SAFELY:"
                .yellow()
                .bold()
        );
        eprintln!("  {}", phrase.as_str().bold());
    }
    let original = murk.clone();
    try_or_die(murk_cli::save_handover(
        vault_path, &mut vault, &original, &murk, &seed,
    ));
    eprintln!(
        "{} {name} handed over at generation {}. Commit and push {vault_path} so the other members see it",
        "◆".magenta(),
        vault.generation
    );
    let (vault, murk, _) = try_or_die(murk_cli::load_vault(vault_path));
    report_progress(vault_path, &vault, &murk);
}

/// After a handover: how many members handed over, and who must act.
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
    if murk.migration.is_none() {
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
