// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use age::secrecy::ExposeSecret;
use colored::Colorize;
use murk_cli::cli::{GroupCommand, PolicyCommand};
use murk_cli::vault;
use std::io::{self, IsTerminal};
use std::path::Path;

pub(crate) fn is_ssh_rsa(key: &str) -> bool {
    murk_cli::canonical_recipient(key).starts_with("ssh-rsa ")
}

/// Abort if any of the given keys are ssh-rsa, unless the user passed
/// `--allow-ssh-rsa`. Default-closed because ed25519 keys are smaller and
/// simpler, RSA support is a larger attack surface, and SSH keys of any type
/// have no post-quantum path, so RSA's larger keys buy nothing here.
pub(crate) fn reject_rsa_keys(keys: &[String], allow: bool) {
    let rsa_count = keys.iter().filter(|k| is_ssh_rsa(k)).count();
    if rsa_count == 0 {
        return;
    }
    if allow {
        eprintln!(
            "{} {} ssh-rsa key{} authorized via --allow-ssh-rsa — ed25519 is strongly recommended (smaller keys, smaller attack surface)",
            "warn".yellow().bold(),
            rsa_count,
            if rsa_count == 1 { "" } else { "s" }
        );
        return;
    }
    die(
        &format_args!(
            "refusing to authorize {rsa_count} ssh-rsa key{s} — ed25519 is strongly recommended (smaller keys, smaller attack surface). Pass --allow-ssh-rsa to override.",
            s = if rsa_count == 1 { "" } else { "s" }
        ),
        1,
    );
}

/// Add freshly-authorized pubkeys to `group` (if set). The caller must be a
/// member of the group. Dies on error.
pub(crate) fn add_recipients_to_group(
    current: &mut murk_cli::types::Murk,
    group: Option<&str>,
    pubkeys: &[String],
    operator_pubkey: &str,
) {
    let Some(g) = group else { return };
    for pk in pubkeys {
        try_or_die(murk_cli::add_member(current, g, pk, operator_pubkey));
    }
}

pub(crate) fn cmd_authorize(
    pubkey: &str,
    name: Option<&str>,
    group: Option<&str>,
    force: bool,
    allow_ssh_rsa: bool,
    vault_path: &str,
) {
    let (mut vault, murk, identity, _lock) = load_vault_locked(vault_path);
    let original = murk.clone();
    let mut current = murk;
    let operator_pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));

    if let Some(user) = pubkey.strip_prefix("github:") {
        let username = &user.to_ascii_lowercase();
        // Fetch all SSH keys from GitHub.
        let all_keys = try_or_die(murk_cli::fetch_keys(username).map_err(|e| e.to_string()));

        // TOFU: check fetched keys against pinned fingerprints. Pin checking
        // runs over the full key set (including ssh-rsa) so rotation of an
        // rsa key is still detected even though we refuse to authorize it.
        let pinned = try_or_die(murk_cli::decrypt_meta(&vault, &identity))
            .map(|m| murk_cli::github::pins_for(&m.github_pins, username))
            .unwrap_or_default();

        if !force && let Err(msg) = murk_cli::github::check_pins(username, &all_keys, &pinned) {
            die(&msg, 1);
        }

        // Filter ssh-rsa out of the authorize set unless explicitly allowed.
        // We don't abort the whole operation the way we do for a single raw
        // pubkey — GitHub users often have a mix of key types and the common
        // case is "use the ed25519 ones, skip the rsa ones with a warning."
        let rsa_skipped = all_keys.iter().filter(|(_, k)| is_ssh_rsa(k)).count();
        let keys: Vec<_> = if allow_ssh_rsa {
            all_keys.iter().collect()
        } else {
            all_keys.iter().filter(|(_, k)| !is_ssh_rsa(k)).collect()
        };
        if rsa_skipped > 0 && !allow_ssh_rsa {
            eprintln!(
                "{} skipped {} ssh-rsa key{} from {}@github — ed25519 is strongly recommended (smaller keys, smaller attack surface). Pass --allow-ssh-rsa to include them.",
                "warn".yellow().bold(),
                rsa_skipped,
                if rsa_skipped == 1 { "" } else { "s" },
                username
            );
        }
        if keys.is_empty() {
            die(
                &format_args!(
                    "no authorizable keys for {username}@github — all {total} key{s} were ssh-rsa and --allow-ssh-rsa was not set",
                    total = all_keys.len(),
                    s = if all_keys.len() == 1 { "" } else { "s" }
                ),
                1,
            );
        }

        let display_name = format!("{username}@github");
        let mut added = 0;
        let mut authorized: Vec<String> = Vec::new();
        let mut type_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();

        for (_, key_string) in &keys {
            // Skip keys already in the vault, in any form.
            if vault
                .recipients
                .iter()
                .any(|pk| murk_cli::same_recipient(pk, key_string))
            {
                continue;
            }

            let stored = try_or_die(murk_cli::authorize_recipient(
                &mut vault,
                &mut current,
                key_string,
                Some(&display_name),
            ));

            let key_type = murk_cli::github::key_type_label(key_string);
            *type_counts.entry(key_type.to_string()).or_default() += 1;
            authorized.push(stored);
            added += 1;
        }

        add_recipients_to_group(&mut current, group, &authorized, &operator_pubkey);

        if added == 0 {
            eprintln!(
                "{} all {} SSH keys for {}@github are already authorized",
                "◆".magenta(),
                keys.len(),
                username
            );
            return;
        }

        // Update pinned fingerprints for this GitHub user. Pin the full
        // upstream set, not just the filtered one, so future TOFU comparisons
        // still detect when an ssh-rsa key rotates even though we don't
        // authorize it.
        let new_pins: Vec<String> = all_keys
            .iter()
            .map(|(_, k)| murk_cli::github::fingerprint(k))
            .collect();
        murk_cli::github::set_pins(&mut current.github_pins, username, new_pins);

        save_vault(vault_path, &mut vault, &original, &current);

        // Build summary like "2 ssh-ed25519, 1 ssh-rsa".
        let mut parts: Vec<String> = type_counts
            .iter()
            .map(|(t, n)| format!("{n} {t}"))
            .collect();
        parts.sort();
        let summary = parts.join(", ");

        eprintln!(
            "{} authorized {} ({} key{})",
            "◆".magenta(),
            display_name.bold(),
            summary,
            if added == 1 { "" } else { "s" }
        );
    } else if let Some(path_hint) = pubkey.strip_prefix("ssh:") {
        // Read SSH public key from a file.
        let path = if path_hint.is_empty() {
            // Default: ~/.ssh/id_ed25519.pub
            murk_cli::home_dir()
                .unwrap_or_else(|| die(&"HOME is unset, empty or not an absolute path", 1))
                .join(".ssh/id_ed25519.pub")
        } else {
            if path_hint.starts_with('~') {
                let home = murk_cli::home_dir()
                    .unwrap_or_else(|| die(&"HOME is unset, empty or not an absolute path", 1));
                std::path::PathBuf::from(path_hint.replacen('~', &home.to_string_lossy(), 1))
            } else {
                std::path::PathBuf::from(path_hint)
            }
        };

        let contents = std::fs::read_to_string(&path).unwrap_or_else(|e| {
            die(&format_args!("cannot read {}: {e}", path.display()), 1);
        });
        // Take first non-empty line (pub files may have trailing newlines).
        // authorize_recipient drops the comment field and stores `type base64`.
        let key_line = contents
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or_else(|| die(&format_args!("empty key file: {}", path.display()), 1));

        reject_rsa_keys(&[key_line.trim().to_string()], allow_ssh_rsa);
        let stored = try_or_die(murk_cli::authorize_recipient(
            &mut vault,
            &mut current,
            key_line,
            name,
        ));

        add_recipients_to_group(
            &mut current,
            group,
            std::slice::from_ref(&stored),
            &operator_pubkey,
        );

        save_vault(vault_path, &mut vault, &original, &current);

        let display = name
            .map(|n| n.to_string())
            .unwrap_or_else(|| path.display().to_string());
        eprintln!("{} authorized {}", "◆".magenta(), display.bold());
    } else {
        // Raw pubkey (age or SSH).
        reject_rsa_keys(&[pubkey.to_string()], allow_ssh_rsa);
        let stored = try_or_die(murk_cli::authorize_recipient(
            &mut vault,
            &mut current,
            pubkey,
            name,
        ));

        add_recipients_to_group(
            &mut current,
            group,
            std::slice::from_ref(&stored),
            &operator_pubkey,
        );

        save_vault(vault_path, &mut vault, &original, &current);

        let display = current.recipients.get(&stored).unwrap_or(&stored);
        eprintln!("{} authorized {}", "◆".magenta(), display.bold());
    }
}

pub(crate) fn cmd_revoke(
    recipient: &str,
    (rotate, values_from): (bool, Option<&str>),
    (force, allow_orphan, yes): (bool, bool, bool),
    vault_path: &str,
) {
    let source = values_from.map_or(ValueSource::Prompt, |p| {
        ValueSource::Named(read_values_from(p))
    });
    // The confirmation and rotation prompts can take minutes; see `VaultSnapshot`.
    let on_disk = VaultSnapshot::take(vault_path);
    let (mut vault, murk, identity, _lock) = load_vault_locked(vault_path);
    let original = murk.clone();
    let mut current = murk;
    let operator_pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));
    super::migrate::refuse_yes_without_move(&current, yes);

    let targets = try_or_die(murk_cli::revoke_targets(&vault, &current, recipient));

    // Revoking yourself would leave a vault you can neither read nor sign, so
    // every other member would see a signature downgrade. Refuse before any
    // prompt or write, whether the key was named directly or through a name.
    if targets
        .iter()
        .flatten()
        .any(|pk| murk_cli::same_recipient(pk, &operator_pubkey))
    {
        die(
            &format_args!(
                "you can't revoke your own key — ask another recipient to run `murk circle revoke \"{operator_pubkey}\"`"
            ),
            1,
        );
    }

    // A GitHub user's name covers several keys: show them and confirm before
    // revoking them all.
    if targets.len() > 1 && !force {
        eprintln!("{} {recipient} has {} keys:", "◆".magenta(), targets.len());
        for entries in &targets {
            eprintln!("  {} {}", "▸".dimmed(), entries[0]);
        }
        if !io::stdin().is_terminal() {
            die(
                &format_args!(
                    "refusing to revoke {} keys without confirmation — pass --force to revoke them all",
                    targets.len()
                ),
                1,
            );
        }
        if !confirm(&format!("revoke all {} keys?", targets.len())) {
            die(&"aborted", 1);
        }
    }
    // Each revoked key's trusted-signer entry, for the external-anchor warning:
    // its verifying key comes from the loaded registry (an age key that never
    // signed has none, and was never anyone's anchor).
    let signer_entries: Vec<String> = targets
        .iter()
        .flatten()
        .map(|pk| murk_cli::canonical_recipient(pk).into_owned())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter_map(|key| {
            if key.starts_with("ssh-ed25519 ") {
                Some(murk_cli::trust::format_trusted_signer(&key, None))
            } else {
                current.signers.iter().find_map(|(s, vk)| {
                    murk_cli::same_recipient(s, &key)
                        .then(|| murk_cli::trust::format_trusted_signer(&key, Some(vk)))
                })
            }
        })
        .collect();
    // The anchor recorded in the vault can be edited by any trusted signer.
    // The key files this machine wrote cannot, so add what they list: a grant
    // whose local key file trusts a revoked key is revoked even if its
    // recorded anchor was trimmed.
    let revoked_keys: Vec<String> = targets.iter().flatten().cloned().collect();
    for (name, grant) in &mut current.grants {
        let Ok(path) = murk_cli::agent_key_file_path(vault_path, name) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let holds_grant_key = murk_cli::crypto::parse_identity(&text)
            .and_then(|id| id.pubkey_string())
            .is_ok_and(|pk| murk_cli::same_recipient(&pk, &grant.pubkey));
        let Ok(anchor) = murk_cli::agents::anchor_from_key_text(&text) else {
            continue;
        };
        if !holds_grant_key {
            continue;
        }
        for key in anchor.keys() {
            if revoked_keys
                .iter()
                .any(|r| murk_cli::same_recipient(r, key))
                && !grant
                    .anchors
                    .iter()
                    .any(|a| murk_cli::same_recipient(a, key))
            {
                grant.anchors.push(key.clone());
            }
        }
    }
    super::migrate::confirm_lost_private_values(&vault, &current, &targets, yes);
    let orphaned_before = murk_cli::orphaned_groups(&vault, &current);
    let result = try_or_die(murk_cli::revoke_recipient(
        &mut vault,
        &mut current,
        recipient,
    ));

    // A group whose last member who is a recipient goes keeps its values
    // readable only by keys outside the vault, so no recipient can rotate them.
    // Refuse that unless the user accepts it, before anything is written.
    let orphaned: Vec<murk_cli::OrphanedGroup> = murk_cli::orphaned_groups(&vault, &current)
        .into_iter()
        .filter(|g| !orphaned_before.contains(g))
        .collect();
    if !orphaned.is_empty() && !allow_orphan {
        let count = orphaned.len();
        let mut msg = format!(
            "refusing to revoke: {count} group{} would have no member who is a recipient",
            if count == 1 { "" } else { "s" }
        );
        for g in &orphaned {
            msg.push_str(&format!(
                "\ngroup {}: no recipient could then read or rotate {}",
                g.name,
                g.keys.join(", ")
            ));
        }
        msg.push_str("\nto keep the values, a member of the group adds another member first: `murk group add GROUP --member KEY`");
        msg.push_str("\nto revoke anyway, pass --allow-orphan. Then remove each value with `murk rm KEY --group GROUP` and the group with `murk group rm GROUP`");
        die(&msg, 1);
    }

    // Record that the exposed keys now owe a rotation before persisting, so the
    // obligation survives the user declining the prompt below (or the process
    // dying). An in-session rotation clears the marker again via `rotate_secret`.
    // A key the revoked recipient reached only through their own override has
    // nothing left to rotate once that override is removed, so it is not marked.
    let owed: Vec<String> = result
        .exposed_keys
        .iter()
        .filter(|k| {
            vault.secrets.get(*k).is_some_and(|e| {
                !e.shared.is_empty() || e.grouped.keys().any(|g| result.exposed_groups.contains(g))
            })
        })
        .cloned()
        .collect();
    murk_cli::mark_revoked(&mut vault, &owed, murk_cli::time::UtcTime::now());
    // A grant revoked because it trusted the revoked signer: the agent's key
    // can still decrypt its copies from git history, as after `agent revoke`.
    let grant_owed: Vec<String> = result
        .revoked_grants
        .iter()
        .flat_map(|(_, g)| g.scope.iter().cloned())
        .collect();
    murk_cli::mark_revoked(&mut vault, &grant_owed, murk_cli::time::UtcTime::now());

    // With --rotate, check the rotation batch against the post-revoke state
    // before writing anything, so refused input leaves the vault untouched.
    let plan = |vault: &murk_cli::types::Vault, current: &murk_cli::types::Murk| {
        let pubkey = try_or_die(identity.pubkey_string());
        let plans = plan_exposed(
            vault,
            current,
            &pubkey,
            &result.exposed_keys,
            &result.exposed_groups,
        );
        (pubkey, plans)
    };
    let mut checked = rotate.then(|| plan(&vault, &current));
    if let Some((_, plans)) = &checked {
        let retry = format!(
            "to revoke now and rotate afterwards, run `murk circle revoke {recipient}` without --rotate, then `murk rotate --all --values-from FILE`"
        );
        check_batch(&vault, plans, &source, Some(&retry));
    }

    // Group values the operator can't read can't be re-encrypted on save, so
    // their current ciphertext still opens with the revoked key until a group
    // member rotates them. They stay marked (above); say so.
    let mut stale: Vec<(String, String)> = vault
        .secrets
        .iter()
        .flat_map(|(k, e)| {
            let readable = current.grouped.get(k);
            e.grouped
                .keys()
                .filter(|g| result.exposed_groups.contains(g))
                .filter(move |g| !readable.is_some_and(|m| m.contains_key(*g)))
                .map(move |g| (g.clone(), k.clone()))
        })
        .collect();
    stale.sort();

    let display =
        murk_cli::terminal_text(result.display_name.as_deref().unwrap_or(recipient), false);
    let display = display.as_ref();

    // Decide on and collect the rotation before writing, so one save covers
    // the revoke and the rotated values: a refused or aborted batch writes
    // nothing, and the command never saves twice from one loaded state.
    let mut outcome = None;
    if !result.exposed_keys.is_empty() {
        let n = result.exposed_keys.len();
        let plural = if n == 1 { "" } else { "s" };
        eprintln!(
            "{} {display} had access to {n} secret{plural} — rotate them:",
            "⚠".yellow(),
        );
        for key in &result.exposed_keys {
            eprintln!("  {} {}", "▸".dimmed(), key.bold());
        }
        eprintln!();

        // Rotate now if --rotate was passed, or if the user opts in at the prompt.
        let do_rotate = rotate
            || (io::stdin().is_terminal()
                && confirm(&format!("rotate {n} exposed secret{plural} now?")));
        if do_rotate {
            let (pubkey, plans) = checked.take().unwrap_or_else(|| plan(&vault, &current));
            outcome = Some(rotate_exposed(
                &mut vault,
                &mut current,
                &pubkey,
                &plans,
                &source,
            ));
        }
    }

    on_disk.refuse_if_changed(
        "while murk waited for input",
        "re-run murk circle revoke to revoke from the current vault",
    );
    save_vault(vault_path, &mut vault, &original, &current);

    eprintln!(
        "{} removed {} from recipients",
        "◆".magenta(),
        display.bold(),
    );
    if recipient.starts_with("github:") || murk_cli::github::display_user(recipient).is_some() {
        for entries in &targets {
            eprintln!(
                "  {} {}",
                "▸".dimmed(),
                murk_cli::terminal_text(&entries[0], false)
            );
        }
    }
    for (group, key) in &stale {
        eprintln!(
            "{} you are not in group {group}, so {} could not be re-encrypted: {display} can still decrypt its current value until a member of {group} rotates it (`murk rotate --list` keeps listing it)",
            "⚠".yellow(),
            key.bold(),
        );
    }
    for g in &orphaned {
        eprintln!(
            "{} group {} has no member who is a recipient. No recipient can read or rotate {}.",
            "⚠".yellow(),
            g.name.bold(),
            g.keys.join(", ").bold(),
        );
        eprintln!(
            "  {}",
            format!(
                "clear it: run `murk rm KEY --group {g}` for each of its keys, then `murk group rm {g}`",
                g = g.name
            )
            .dimmed()
        );
    }
    match &outcome {
        Some(outcome) => {
            outcome.report();
            outcome.report_total();
        }
        None if !result.exposed_keys.is_empty() => eprintln!(
            "  {}",
            "run `murk rotate --all` to rotate each secret".dimmed()
        ),
        None => {}
    }
    for (name, grant) in &result.revoked_grants {
        eprintln!(
            "{} revoked agent grant {} ({}): its key file trusts {display} as a signer",
            "⚠".yellow(),
            name.bold(),
            grant.scope.join(", "),
        );
        // The revoked key file still trusts the removed signer, who can sign a
        // vault from before this revoke in which the grant is live. Delete it,
        // so an agent pointed at it fails closed until the grant is re-minted.
        let path = murk_cli::agent_key_file_path(vault_path, name).ok();
        let ours = path.as_ref().is_some_and(|p| {
            std::fs::read_to_string(p).is_ok_and(|text| {
                murk_cli::crypto::parse_identity(&text)
                    .and_then(|id| id.pubkey_string())
                    .is_ok_and(|pk| murk_cli::same_recipient(&pk, &grant.pubkey))
            })
        });
        match path {
            Some(p) if ours => match std::fs::remove_file(&p) {
                Ok(()) => eprintln!(
                    "  {}",
                    format!(
                        "deleted its key file {}",
                        murk_cli::home_short(&p.display().to_string())
                    )
                    .dimmed()
                ),
                Err(e) => eprintln!(
                    "{} could not delete its key file {}: {e} — delete it by hand",
                    "✕".red(),
                    p.display()
                ),
            },
            _ => eprintln!(
                "  {}",
                "delete every copy of its key file (one written with --out, or copied to the agent)"
                    .dimmed()
            ),
        }
    }
    if !result.revoked_grants.is_empty() {
        eprintln!(
            "  {}",
            "re-mint each with `murk agent grant --name NAME --only KEY… --renew` (or `murk agent connect`); the new key file no longer trusts them"
                .dimmed()
        );
    }
    if !signer_entries.is_empty() {
        eprintln!(
            "{} update every external trust anchor naming {display}: remove {} from MURK_TRUSTED_SIGNERS in CI and anywhere else it is set",
            "⚠".yellow(),
            signer_entries.join(", "),
        );
    }
    eprintln!();
    eprintln!(
        "  {}",
        "this recipient can still decrypt previous versions from git history".dimmed()
    );
}

pub(crate) fn cmd_group(sub: GroupCommand) {
    match sub {
        GroupCommand::Create { name, vault } => {
            let vault_path = murk_cli::resolve_vault_path(&vault);
            let (mut vault, murk, identity, _lock) = load_vault_locked(&vault_path);
            let original = murk.clone();
            let mut current = murk;
            let pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));

            try_or_die(murk_cli::create_group(&mut current, &name, &pubkey));
            save_vault(&vault_path, &mut vault, &original, &current);
            eprintln!("{} created group {}", "◆".magenta(), name.bold());
        }

        GroupCommand::Ls { json, vault } => {
            let vault_path = murk_cli::resolve_vault_path(&vault);
            let (_vault, murk, identity) = load_vault(&vault_path);
            let self_pubkey = identity.pubkey_string().ok();
            // A grant cannot open the meta, which holds group membership, so it
            // sees no groups even when the vault has some. Say so instead of
            // reporting that the vault has none.
            if murk.loaded_as_grant {
                eprintln!(
                    "{} agent grants cannot read group membership: it is in the encrypted meta, which a grant cannot open",
                    "warn".yellow().bold()
                );
            }

            if json {
                let map: serde_json::Map<String, serde_json::Value> = murk
                    .groups
                    .iter()
                    .map(|(name, members)| {
                        let arr: Vec<serde_json::Value> = members
                            .iter()
                            .map(|pk| serde_json::Value::String(pk.clone()))
                            .collect();
                        (name.clone(), serde_json::Value::Array(arr))
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&map).unwrap());
                return;
            }

            if murk.groups.is_empty() {
                if murk.loaded_as_grant {
                    return;
                }
                eprintln!(
                    "{}",
                    "no groups — create one with `murk group create`".dimmed()
                );
                return;
            }

            for (name, members) in &murk.groups {
                eprintln!("{} {}", "◆".magenta(), name.bold());
                for pk in members {
                    let label = murk
                        .recipients
                        .get(pk)
                        .filter(|n| !n.is_empty())
                        .cloned()
                        .unwrap_or_else(|| murk_cli::truncate_pubkey(pk));
                    let marker = if Some(pk) == self_pubkey.as_ref() {
                        "*"
                    } else {
                        " "
                    };
                    eprintln!("  {marker} {}", label.green().bold());
                }
            }
        }

        GroupCommand::Add {
            name,
            member,
            vault,
            ..
        } => {
            let vault_path = murk_cli::resolve_vault_path(&vault);
            let (mut vault, murk, identity, _lock) = load_vault_locked(&vault_path);
            let original = murk.clone();
            let mut current = murk;
            let pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));

            let member_pk = try_or_die(murk_cli::resolve_member(&vault, &current, &member));
            let added = try_or_die(murk_cli::add_member(
                &mut current,
                &name,
                &member_pk,
                &pubkey,
            ));
            if !added {
                eprintln!(
                    "{} {} is already in group {}",
                    "◆".magenta(),
                    member.bold(),
                    name.bold()
                );
                return;
            }
            save_vault(&vault_path, &mut vault, &original, &current);
            eprintln!(
                "{} added {} to group {}",
                "◆".magenta(),
                member.bold(),
                name.bold()
            );
        }

        GroupCommand::Rm {
            name,
            member,
            vault,
        } => {
            let vault_path = murk_cli::resolve_vault_path(&vault);
            let (mut vault, murk, identity, _lock) = load_vault_locked(&vault_path);
            let original = murk.clone();
            let mut current = murk;
            let pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));

            match member {
                Some(member) => {
                    let member_pk = try_or_die(murk_cli::resolve_member(&vault, &current, &member));
                    let removed = try_or_die(murk_cli::remove_member(
                        &mut current,
                        &name,
                        &member_pk,
                        &pubkey,
                    ));
                    if !removed {
                        eprintln!(
                            "{} {} is not in group {}",
                            "◆".magenta(),
                            member.bold(),
                            name.bold()
                        );
                        return;
                    }
                    // The removed member could read the group's current values
                    // and can still decrypt them from git history, so each one
                    // owes a rotation, as after a revoke.
                    let owed: Vec<String> = vault
                        .secrets
                        .iter()
                        .filter(|(_, e)| e.grouped.contains_key(&name))
                        .map(|(k, _)| k.clone())
                        .collect();
                    murk_cli::mark_revoked(&mut vault, &owed, murk_cli::time::UtcTime::now());
                    save_vault(&vault_path, &mut vault, &original, &current);
                    eprintln!(
                        "{} removed {} from group {}",
                        "◆".magenta(),
                        member.bold(),
                        name.bold()
                    );
                    if !owed.is_empty() {
                        let plural = if owed.len() == 1 { "" } else { "s" };
                        eprintln!();
                        eprintln!(
                            "{} {member} could read {} secret{plural} in {name} — rotate them:",
                            "⚠".yellow(),
                            owed.len(),
                        );
                        for key in &owed {
                            eprintln!("  {} {}", "▸".dimmed(), key.bold());
                        }
                        eprintln!(
                            "  {}",
                            "run `murk rotate KEY` for each; `murk rotate --list` tracks them"
                                .dimmed()
                        );
                    }
                }
                None => {
                    try_or_die(murk_cli::delete_group(&vault, &mut current, &name, &pubkey));
                    save_vault(&vault_path, &mut vault, &original, &current);
                    eprintln!("{} deleted group {}", "◆".magenta(), name.bold());
                }
            }
        }

        GroupCommand::Confirm { .. } => die(
            &"`murk group confirm` is for post-quantum vaults (made with `murk init --pq`)",
            1,
        ),
    }
}

pub(crate) fn cmd_policy(sub: PolicyCommand) {
    match sub {
        PolicyCommand::Show { json, vault } => {
            let vault_path = murk_cli::resolve_vault_path(&vault);
            // Policy lives in the plaintext header — no key needed to read it,
            // and with none nothing checks that it is the policy that was set.
            let v = murk_cli::vault::read(Path::new(&vault_path)).unwrap_or_else(|e| die(&e, 1));
            warn_if_keyless();
            print_policy(v.policy.as_ref(), json);
        }
        PolicyCommand::Set { allow_tag, vault } => {
            let vault_path = murk_cli::resolve_vault_path(&vault);
            let (mut vault, current, session) = Session::open_header(&vault_path);
            vault.policy = Some(murk_cli::types::Policy {
                agent_allow_tags: allow_tag.clone(),
            });
            session.save(&mut vault, &current);
            eprintln!(
                "{} agent allow-list set to {}",
                "◆".magenta(),
                allow_tag.join(", ").bold()
            );
        }
        PolicyCommand::Clear { vault } => {
            let vault_path = murk_cli::resolve_vault_path(&vault);
            let (mut vault, current, session) = Session::open_header(&vault_path);
            if vault.policy.is_none() {
                eprintln!("{} no policy to clear", "◆".magenta());
                return;
            }
            vault.policy = None;
            session.save(&mut vault, &current);
            eprintln!(
                "{} policy cleared — agent mode is unrestricted",
                "◆".magenta()
            );
        }
    }
}

/// Print an agent policy as `murk policy show` does.
pub(crate) fn print_policy(policy: Option<&murk_cli::types::Policy>, json: bool) {
    let tags = policy.map(|p| p.agent_allow_tags.clone());
    if json {
        let out = serde_json::json!({ "agent_allow_tags": tags });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return;
    }
    match tags {
        None => eprintln!(
            "{} no agent policy — agent mode is unrestricted",
            "◆".magenta()
        ),
        Some(tags) if tags.is_empty() => eprintln!(
            "{} agents are locked out (allow-list is empty)",
            "⚠".yellow()
        ),
        Some(tags) => {
            eprintln!("{} agents may only receive secrets tagged:", "◆".magenta());
            eprintln!("  {}", tags.join(", ").bold());
        }
    }
}

pub(crate) fn cmd_recipients(json: bool, vault_path: &str) {
    let path = Path::new(vault_path);
    let vault = try_or_die(vault::read(path));

    // Borrowed from the SecretString, never copied into a plain String.
    let secret_key = murk_cli::resolve_key().ok();
    if secret_key.is_none() {
        warn_unverified();
    }
    let entries = try_or_die(murk_cli::list_recipients(
        &vault,
        secret_key.as_ref().map(|s| s.expose_secret()),
    ));

    if json {
        let list: Vec<serde_json::Value> = entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "pubkey": e.pubkey,
                    "name": e.display_name,
                    "is_self": e.is_self,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&list).unwrap());
        return;
    }

    let has_names = entries.iter().any(|e| e.display_name.is_some());

    if !has_names {
        // Locked: plain pubkeys to stdout for piping.
        for entry in &entries {
            println!("{}", entry.pubkey);
        }
        return;
    }

    // Group entries by display name so multi-key recipients (e.g. github
    // users with several SSH keys) are shown as a single consolidated line.
    let mut groups: Vec<(Option<&str>, Vec<&murk_cli::RecipientEntry>)> = Vec::new();
    for entry in &entries {
        let name = entry.display_name.as_deref();
        if let Some(group) = groups.iter_mut().find(|(n, _)| {
            n.zip(name)
                .is_some_and(|(a, b)| murk_cli::github::same_display_name(a, b))
        }) {
            group.1.push(entry);
        } else {
            groups.push((name, vec![entry]));
        }
    }

    // Compute name column width for alignment.
    // Names are header text: escaped so they can't drive the terminal.
    let name_width = groups
        .iter()
        .map(|(name, _)| name.map_or(0, |n| murk_cli::terminal_text(n, false).len()))
        .max()
        .unwrap_or(0);

    for (name, group) in &groups {
        let is_self = group.iter().any(|e| e.is_self);
        let marker = if is_self { "◆" } else { " " };
        let label = murk_cli::terminal_text(name.unwrap_or(""), false);
        let label_padded = format!("{label:<name_width$}");

        let key_type = murk_cli::key_type_label(&group[0].pubkey);
        let key_info = if group.len() == 1 {
            murk_cli::truncate_pubkey(&group[0].pubkey)
        } else {
            format!("({} keys)", group.len())
        };

        if is_self {
            println!(
                "{} {}  {}",
                marker.magenta(),
                label_padded.magenta().bold(),
                format!("{key_info}  {key_type}").dimmed()
            );
        } else {
            println!(
                "{}",
                format!("  {label_padded}  {key_info}  {key_type}").dimmed()
            );
        }
    }
}
