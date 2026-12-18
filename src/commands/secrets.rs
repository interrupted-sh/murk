// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use colored::Colorize;
use murk_cli::{SecretTier, is_valid_key_name, types, vault};
use std::fs;
use std::path::Path;
use std::process;

/// Generate `length` random bytes and encode them as a fresh secret value,
/// either lowercase hex or URL-safe base64.
///
/// Both the raw entropy (`Zeroizing<Vec<u8>>`) and the encoded string are held
/// in [`zeroize::Zeroizing`] so the newly minted secret is wiped from memory on
/// drop instead of lingering on the heap.
pub(crate) fn random_secret(length: usize, hex: bool) -> zeroize::Zeroizing<String> {
    use base64::Engine;

    let bytes: zeroize::Zeroizing<Vec<u8>> =
        zeroize::Zeroizing::new((0..length).map(|_| rand::random::<u8>()).collect());

    let value = if hex {
        let mut s = String::with_capacity(length * 2);
        for b in bytes.iter() {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes.as_slice())
    };

    zeroize::Zeroizing::new(value)
}

/// Map `--group`/`--scoped` onto a tier (see [`SecretTier::parse`] for the
/// reserved names); `--scoped` is a deprecated alias for `--group me`. Both
/// flags at once is a usage error. `None` when neither flag is given: the
/// write keeps an existing key in its tier (see [`murk_cli::set_secret`]).
pub(crate) fn resolve_secret_tier(group: Option<&str>, scoped: bool) -> Option<SecretTier> {
    if let Some(g) = group {
        if scoped {
            die(
                &format_args!("pass either --group or --scoped, not both"),
                1,
            );
        }
        Some(SecretTier::parse(g))
    } else if scoped {
        eprintln!(
            "{} --scoped is deprecated; use --group me",
            "warn".yellow().bold()
        );
        Some(SecretTier::Me)
    } else {
        None
    }
}

/// Display suffix for the tiers a write landed in, e.g. ` (group prod)`.
fn tiers_label(tiers: &[SecretTier]) -> String {
    tiers.iter().map(tier_label).collect()
}

/// Tell the user when an explicit tier moved `key` out of the tiers it held.
fn report_move(key: &str, write: &murk_cli::SecretWrite) {
    if write.moved_from.is_empty() {
        return;
    }
    let name = |t: &SecretTier| match t {
        SecretTier::Everyone => "everyone".to_string(),
        SecretTier::Me => "me".to_string(),
        SecretTier::Group(g) => format!("group {g}"),
    };
    let from: Vec<String> = write.moved_from.iter().map(name).collect();
    let to: Vec<String> = write.tiers.iter().map(name).collect();
    eprintln!(
        "{} moved {} from {} to {}",
        "◆".magenta(),
        key.bold(),
        from.join(" and "),
        to.join(" and ")
    );
}

/// Read a key's value for the given tier from the working state.
pub(crate) fn tier_get(
    current: &murk_cli::types::Murk,
    tier: &SecretTier,
    pubkey: &str,
    key: &str,
) -> Option<zeroize::Zeroizing<String>> {
    match tier {
        SecretTier::Everyone => current.values.get(key).cloned(),
        SecretTier::Me => current
            .private
            .get(key)
            .and_then(|m| m.get(pubkey))
            .cloned(),
        SecretTier::Group(name) => current.grouped.get(key).and_then(|m| m.get(name)).cloned(),
    }
}

/// List all (key, value) pairs visible at the given tier, sorted by key.
pub(crate) fn tier_list(
    current: &murk_cli::types::Murk,
    tier: &SecretTier,
    pubkey: &str,
) -> Vec<(String, zeroize::Zeroizing<String>)> {
    let mut entries: Vec<(String, zeroize::Zeroizing<String>)> = match tier {
        SecretTier::Everyone => current
            .values
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        SecretTier::Me => current
            .private
            .iter()
            .filter_map(|(k, m)| m.get(pubkey).map(|v| (k.clone(), v.clone())))
            .collect(),
        SecretTier::Group(name) => current
            .grouped
            .iter()
            .filter_map(|(k, m)| m.get(name).map(|v| (k.clone(), v.clone())))
            .collect(),
    };
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries
}

/// Warn when a key is named like a loader/shell/tool variable: `export` and
/// `exec` will refuse to set it without `--allow-reserved`.
pub(crate) fn warn_if_reserved(key: &str) {
    if murk_cli::is_reserved_env_name(key) {
        eprintln!(
            "{} {} is a reserved environment name (it changes how programs, shells or murk run) — `murk export` and `murk exec` will refuse it unless you pass --allow-reserved",
            "warn".yellow().bold(),
            key.bold()
        );
    }
}

pub(crate) fn cmd_add(
    key: &str,
    value: &str,
    desc: Option<&str>,
    example: Option<&str>,
    group: Option<&str>,
    scoped: bool,
    tags: &[String],
    vault_path: &str,
) {
    if !is_valid_key_name(key) {
        die(
            &format_args!(
                "invalid key name: {}. Keys must start with a letter or underscore and contain only [A-Za-z0-9_]",
                key.bold()
            ),
            1,
        );
    }
    warn_if_reserved(key);

    let tier = resolve_secret_tier(group, scoped);

    let (mut vault, murk, identity, _lock) = load_vault_locked(vault_path);
    let pubkey = try_or_die(identity.pubkey_string());
    let original = murk.clone();
    let mut current = murk;

    let write = try_or_die(murk_cli::set_secret(
        &mut vault,
        &mut current,
        key,
        value,
        desc,
        example,
        tier.as_ref(),
        tags,
        &pubkey,
    ));
    let needs_desc_hint = write.needs_desc_hint;

    save_vault(vault_path, &mut vault, &original, &current);

    report_move(key, &write);
    eprintln!(
        "{} added {}{}",
        "◆".magenta(),
        key.bold(),
        tiers_label(&write.tiers)
    );

    if needs_desc_hint {
        eprintln!(
            "  {}",
            format!("run: murk describe {key} \"your description\"").dimmed()
        );
    }
}

pub(crate) fn cmd_import(
    file: &str,
    force: bool,
    group: Option<&str>,
    example: Option<&str>,
    vault_path: &str,
) {
    let tier = resolve_secret_tier(group, false);
    // Wrap the raw file contents in Zeroizing so the plaintext is wiped
    // from memory as soon as parsing completes, not when the function returns.
    let contents = zeroize::Zeroizing::new(
        fs::read_to_string(file)
            .unwrap_or_else(|e| die(&format_args!("cannot read {file}: {e}"), 1)),
    );

    // A malformed quoted value refuses the whole file: the lines after an
    // unclosed quote must not turn into secrets of their own. Notices name
    // line numbers, never the file's text.
    let parsed = murk_cli::parse_env(&contents)
        .unwrap_or_else(|e| die(&format_args!("{file}, {e} — nothing imported"), 1));
    for skipped in &parsed.skipped {
        eprintln!("{} skipping {skipped}", "⚠".yellow());
    }
    for notice in &parsed.hash_notices {
        eprintln!("{} {notice}", "⚠".yellow());
    }
    for duplicate in &parsed.duplicates {
        eprintln!("{} {duplicate}; the later value is kept", "⚠".yellow());
    }
    let pairs = parsed.pairs;
    for (key, _) in &pairs {
        warn_if_reserved(key);
    }

    if pairs.is_empty() {
        eprintln!("{}", format!("no secrets found in {file}").dimmed());
        return;
    }

    let (mut vault, mut current, pubkey, session) = Session::open(vault_path);

    // Check for collisions with existing secrets (any tier).
    if !force {
        let collisions: Vec<&str> = pairs
            .iter()
            .filter(|(k, _)| {
                current.values.contains_key(k)
                    || current.grouped.contains_key(k)
                    || current.private.contains_key(k)
            })
            .map(|(k, _)| k.as_str())
            .collect();
        if !collisions.is_empty() {
            for key in &collisions {
                eprintln!("{} {} already exists", "warn".yellow().bold(), key.bold());
            }
            die(
                &format_args!(
                    "{} existing secret{} would be overwritten. Use --force to overwrite",
                    collisions.len(),
                    if collisions.len() == 1 { "" } else { "s" }
                ),
                1,
            );
        }
    }

    // Any refusal dies before the vault is saved, so the import is all or nothing.
    let mut imported = Vec::with_capacity(pairs.len());
    for (key, value) in &pairs {
        let write = try_or_die(murk_cli::set_secret(
            &mut vault,
            &mut current,
            key,
            value,
            None,
            example,
            tier.as_ref(),
            &[],
            &pubkey,
        ));
        imported.push((key, write));
    }

    session.save(&mut vault, &current);
    for (key, write) in &imported {
        report_move(key, write);
        eprintln!(
            "  {} {}{}",
            "◆".magenta(),
            key.bold(),
            tiers_label(&write.tiers)
        );
    }
    let count = imported.len();
    let label = match &tier {
        Some(SecretTier::Group(name)) => format!(" into group {name}"),
        Some(SecretTier::Me) => " (me)".to_string(),
        Some(SecretTier::Everyone) | None => String::new(),
    };
    eprintln!(
        "{} imported {count} secret{}{label}",
        "◆".magenta(),
        if count == 1 { "" } else { "s" }
    );
}

pub(crate) fn cmd_generate(
    key: &str,
    length: usize,
    hex: bool,
    desc: Option<&str>,
    example: Option<&str>,
    group: Option<&str>,
    tags: &[String],
    vault_path: &str,
) {
    if !is_valid_key_name(key) {
        die(
            &format_args!(
                "invalid key name: {}. Keys must start with a letter or underscore and contain only [A-Za-z0-9_]",
                key.bold()
            ),
            1,
        );
    }
    warn_if_reserved(key);

    let tier = resolve_secret_tier(group, false);
    let value = random_secret(length, hex);

    let (mut vault, mut current, pubkey, session) = Session::open(vault_path);

    let write = try_or_die(murk_cli::set_secret(
        &mut vault,
        &mut current,
        key,
        &value,
        desc,
        example,
        tier.as_ref(),
        tags,
        &pubkey,
    ));

    session.save(&mut vault, &current);
    report_move(key, &write);
    eprintln!(
        "{} generated {}{}",
        "◆".magenta(),
        key.bold(),
        tiers_label(&write.tiers)
    );
}

pub(crate) fn cmd_rotate(
    key: Option<&str>,
    all: bool,
    generate: bool,
    length: usize,
    hex: bool,
    values_from: Option<&str>,
    vault_path: &str,
) {
    if key.is_none() && !all {
        die(&"specify a key name or use --all", 1);
    }
    if key.is_some() && all {
        die(&"cannot specify both a key name and --all", 1);
    }
    if all && generate {
        die(
            &"--generate cannot be used with --all — external secrets need manual rotation",
            1,
        );
    }
    let source = if generate {
        ValueSource::Generate { length, hex }
    } else if let Some(path) = values_from {
        ValueSource::Named(read_values_from(path))
    } else {
        ValueSource::Prompt
    };

    // A prompted value can take minutes; see `VaultSnapshot`.
    let on_disk = VaultSnapshot::take(vault_path);
    let (mut vault, mut current, pubkey, session) = Session::open(vault_path);

    let keys_to_rotate: Vec<String> = if all {
        vault.secrets.keys().cloned().collect()
    } else {
        let k = key.unwrap();
        if !vault.secrets.contains_key(k) {
            die(&format_args!("key {} not found in vault", k.bold()), 1);
        }
        vec![k.to_string()]
    };

    // Plan every key before reading any value, so a refusal never leaves input
    // half-consumed or the vault half-rotated.
    let plans: Vec<KeyPlan> = keys_to_rotate
        .into_iter()
        .map(|k| {
            let tiers = murk_cli::key_tiers(&vault, &current, &k, &pubkey);
            match rotation_targets(&tiers) {
                Ok(targets) => {
                    let note = (tiers.own_override && !targets.contains(&SecretTier::Me)).then(
                        || format!("your personal override of {k} is unchanged — `murk add {k} --group me` replaces it"),
                    );
                    KeyPlan {
                        key: k,
                        targets,
                        skipped: Vec::new(),
                        note,
                    }
                }
                Err(msg) => KeyPlan {
                    key: k,
                    targets: Vec::new(),
                    skipped: vec![msg],
                    note: None,
                },
            }
        })
        .collect();

    if !all && let Some(reason) = plans[0].skipped.first() {
        die(
            &format_args!("cannot rotate {}: {reason}", plans[0].key.bold()),
            1,
        );
    }
    check_batch(&vault, &plans, &source, None);

    if plans.is_empty() {
        eprintln!("{}", "no secrets to rotate".dimmed());
        return;
    }

    let outcome = run_rotation(&mut vault, &mut current, &pubkey, &plans, &source);
    if outcome.rotated == 0 {
        return;
    }
    on_disk.refuse_if_changed(
        "while murk waited for the new values",
        "re-run murk rotate to rotate the current vault",
    );
    let kept = session.save_rotation(&mut vault, &current);
    outcome.report();
    for note in kept {
        eprintln!("{} {note}", "note".blue().bold());
    }

    if outcome.rotated > 1 {
        eprintln!();
        eprintln!(
            "{} rotated {} secrets",
            "✓".green(),
            outcome.rotated.to_string().bold()
        );
    }
}

/// The tiers `rotate` replaces for a key: its base value, wherever it lives (the
/// shared value or the groups the operator belongs to). A personal override is
/// a deliberate per-recipient deviation, so it is rotated only when it is the
/// key's sole value the operator holds. Errors (with the reason) when the key
/// can't be rotated without leaving a stale value or moving it to a wider tier.
fn rotation_targets(tiers: &murk_cli::KeyTiers) -> Result<Vec<SecretTier>, String> {
    if let Some(group) = tiers.foreign_groups.first() {
        return Err(format!(
            "it is held by group {group}, which you are not a member of — a member must rotate it"
        ));
    }
    let mut targets = Vec::new();
    if tiers.shared {
        targets.push(SecretTier::Everyone);
    }
    targets.extend(tiers.groups.iter().cloned().map(SecretTier::Group));
    if targets.is_empty() {
        if !tiers.own_override {
            return Err(
                "it holds only other recipients' personal overrides, which only they can rotate"
                    .to_string(),
            );
        }
        targets.push(SecretTier::Me);
    }
    Ok(targets)
}

/// List keys needing rotation — the same signals doctor reports, but scoped to
/// rotation and machine-readable. With a key it also lists the values of an
/// orphaned group ([`murk_cli::orphaned_groups`]), which no recipient can
/// rotate. Human mode exits 1 when anything is listed, so it can gate scripts;
/// JSON mode exits 0 either way.
///
/// A gate must not be passable by editing the plaintext header, so with a key
/// the vault is loaded and verified first ([`read_header`]); a tampered or
/// untrusted vault fails the command. With no key it reads the schema as
/// written and says so (`verified: false`, the `warn` line), and `MURK_STRICT`
/// refuses to hand back such a result.
pub(crate) fn cmd_rotate_list(json: bool, vault_path: &str) {
    let (vault, murk) = read_header(vault_path);
    // Group membership is in the encrypted meta, so only a key finds orphans.
    let orphaned = murk
        .as_ref()
        .map(|m| murk_cli::orphaned_groups(&vault, m))
        .unwrap_or_default();
    report_rotation(&vault, &orphaned, (murk.is_some(), None), json);
}

/// Report what `rotate --list` lists for `vault`, whose orphaned groups are
/// `orphaned`; `verified` when a key loaded and checked it. `marks` is `Some`
/// for a 4.0 vault, with what each of its marked keys still waits for.
pub(crate) fn report_rotation(
    vault: &types::Vault,
    orphaned: &[murk_cli::OrphanedGroup],
    (verified, marks): (bool, Option<&OwedBy>),
    json: bool,
) {
    let issues = rotatable_issues(
        vault,
        orphaned,
        murk_cli::rotation_health(vault, murk_cli::time::UtcTime::now()),
    );

    if !verified {
        warn_unverified();
    }
    let refuse = !verified && murk_cli::hardening::strict_mode();

    if json {
        let mut out = serde_json::json!({ "verified": verified, "issues": &issues });
        // Present only when a group is orphaned, so the usual shape is unchanged.
        if !orphaned.is_empty() {
            out["orphaned"] = orphaned
                .iter()
                .map(|g| serde_json::json!({ "group": g.name, "keys": g.keys }))
                .collect();
        }
        // Present only for a vault moved from 3.x with a listed key that a
        // member's carried override still holds exposed (SPEC.md, M15): the
        // key's name, and the names of those members, as the text lists them.
        let owed_by: serde_json::Map<String, serde_json::Value> = issues
            .iter()
            .filter_map(|issue| match issue {
                murk_cli::RotationIssue::RevokePending { key, .. } => marks?
                    .keys
                    .get(key)
                    .filter(|o| !o.owners.is_empty())
                    .map(|o| (key.clone(), serde_json::json!(o.owners))),
                _ => None,
            })
            .collect();
        if !owed_by.is_empty() {
            out["owed_by"] = owed_by.into();
        }
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        if refuse {
            refuse_unverified();
        }
        return;
    }

    if issues.is_empty() && orphaned.is_empty() {
        if refuse {
            refuse_unverified();
        }
        eprintln!("{} no keys need rotation", "ok".green().bold());
        return;
    }

    let findings: Vec<Finding> = issues
        .iter()
        .map(|issue| rotation_finding(issue, marks))
        .chain(orphaned.iter().flat_map(orphan_findings))
        .collect();
    report_findings(&findings, "rotation");
}

/// `MURK_STRICT` does not accept a result no key checked.
fn refuse_unverified() -> ! {
    die(
        &"MURK_STRICT refuses an unverified result\nset MURK_KEY or MURK_KEY_FILE so the vault can be checked",
        1,
    )
}

pub(crate) fn cmd_rm(key: &str, group: Option<&str>, vault_path: &str) {
    let (mut vault, murk, identity, _lock) = load_vault_locked(vault_path);
    let pubkey = try_or_die(identity.pubkey_string());
    let original = murk.clone();
    let mut current = murk;

    if let Some(group) = group {
        rm_orphaned_value(&mut vault, &mut current, key, group);
        save_vault(vault_path, &mut vault, &original, &current);
        eprintln!(
            "{} removed the value of {} in group {group}",
            "◆".magenta(),
            key.bold()
        );
        return;
    }

    // Removing a key drops only what the operator can read; anything else
    // would stay on disk while `ls` stops listing it. Refuse instead. The one
    // exception is the value of an orphaned group: no recipient can read it,
    // so any recipient may drop its ciphertext (see `murk_cli::orphaned_groups`).
    let orphaned: Vec<String> = murk_cli::orphaned_groups(&vault, &current)
        .into_iter()
        .filter(|g| g.keys.iter().any(|k| k == key))
        .map(|g| g.name)
        .collect();
    let tiers = murk_cli::key_tiers(&vault, &current, key, &pubkey);
    if let Some(group) = tiers.foreign_groups.iter().find(|g| !orphaned.contains(g)) {
        die(
            &format_args!(
                "{key} is held by group {group}, which you are not a member of — only a member can change it"
            ),
            1,
        );
    }
    let holds_unreadable = vault
        .secrets
        .get(key)
        .is_some_and(|e| !e.private.is_empty());
    if holds_unreadable && !tiers.shared && tiers.groups.is_empty() && !tiers.own_override {
        let hint = match orphaned.first() {
            Some(g) => format!(
                "\nto remove only the value of orphaned group {g}, run `murk rm {key} --group {g}`"
            ),
            None => String::new(),
        };
        die(
            &format_args!(
                "{key} holds other recipients' personal overrides, which only they can remove{hint}"
            ),
            1,
        );
    }

    murk_cli::remove_secret(&mut vault, &mut current, key);
    // The save keeps ciphertext the operator could not read at load, so drop
    // the orphaned values here.
    if let Some(entry) = vault.secrets.get_mut(key) {
        entry.grouped.retain(|g, _| !orphaned.contains(g));
        if entry.shared.is_empty() && entry.private.is_empty() && entry.grouped.is_empty() {
            vault.secrets.remove(key);
        }
    }

    save_vault(vault_path, &mut vault, &original, &current);
    eprintln!("{} removed {}", "◆".magenta(), key.bold());
}

/// `murk rm KEY --group GROUP`: drop only the value of `key` held by `group`,
/// which must be orphaned ([`murk_cli::orphaned_groups`]). Every other value of
/// the key, including other recipients' personal overrides, stays. When no
/// value is left, the key goes with it.
fn rm_orphaned_value(vault: &mut types::Vault, current: &mut types::Murk, key: &str, group: &str) {
    let orphaned = murk_cli::orphaned_groups(vault, current)
        .into_iter()
        .any(|g| g.name == group && g.keys.iter().any(|k| k == key));
    if !orphaned {
        die(
            &format_args!(
                "{key} has no value in an orphaned group {group}\n`--group` removes only the value of a group with no member who is a recipient. To remove the key, run `murk rm {key}`"
            ),
            1,
        );
    }
    let entry = vault
        .secrets
        .get_mut(key)
        .expect("an orphaned group's key has a vault entry");
    entry.grouped.remove(group);
    if entry.shared.is_empty() && entry.private.is_empty() && entry.grouped.is_empty() {
        murk_cli::remove_secret(vault, current, key);
        vault.secrets.remove(key);
    } else if entry.shared.is_empty() && entry.grouped.is_empty() {
        // Only personal overrides are left. A revoked key never read those, so
        // the rotation the marker asked for is gone with the group value.
        if let Some(schema) = vault.schema.get_mut(key) {
            schema.revoked_at = None;
        }
    }
}

/// In strict mode, refuse to write plaintext secret values to a regular file on
/// stdout (e.g. `murk export > .env`, `murk get KEY > token.txt`). Pipes and
/// terminals are allowed — the rule targets accidental disk persistence, the
/// same threat the `edit` RAM-tmpdir guard addresses. `hint` is a one-line
/// suggestion of a safe alternative. Returns having exited the process on a
/// refusal.
pub(crate) fn strict_guard_plaintext_stdout(hint: &str) {
    if murk_cli::hardening::strict_mode() && murk_cli::hardening::stdout_is_regular_file() {
        eprintln!(
            "{} MURK_STRICT refuses writing plaintext secrets to a file",
            "error".red().bold()
        );
        eprintln!("  {}", hint.dimmed());
        process::exit(1);
    }
}

pub(crate) fn cmd_get(key: &str, vault_path: &str) {
    strict_guard_plaintext_stdout("capture in a variable instead, e.g. TOKEN=$(murk get KEY)");
    let (vault, murk, identity) = load_vault(vault_path);
    let pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));
    // An agent grant is always held to the policy; an operator only under
    // self-scope. Fails closed before any value is printed.
    try_or_die(murk_cli::enforce_agent_policy(
        &vault,
        &murk,
        &pubkey,
        &[key.to_string()],
    ));

    if let Some(value) = murk_cli::get_secret(&murk, key, &pubkey) {
        // A terminal would act on escape sequences in the value; a pipe gets
        // the exact bytes.
        if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
            println!("{}", murk_cli::terminal_text(value, true));
        } else {
            println!("{value}");
        }
        return;
    }

    // A granted agent sees every key *name* (the schema is plaintext header) but
    // can only decrypt its scope. Saying "key not found" for a key whose name it
    // can read is misleading — name the real reason the read failed closed.
    let out_of_scope = murk
        .grants
        .values()
        .any(|g| murk_cli::same_recipient(&g.pubkey, &pubkey) && !g.scope.iter().any(|k| k == key));
    if out_of_scope && vault.schema.contains_key(key) {
        die(
            &format_args!("{} is outside this grant's scope", key.bold()),
            1,
        );
    }

    die(
        &format_args!(
            "key not found: {}. Run {} to see available keys",
            key.bold(),
            "murk ls".bold()
        ),
        1,
    );
}

pub(crate) fn cmd_ls(tags: &[String], json: bool, vault_path: &str) {
    let path = Path::new(vault_path);
    let vault = try_or_die(vault::read(path));
    warn_if_keyless(vault_path);

    let keys = murk_cli::list_keys(&vault, tags);
    if json {
        println!("{}", serde_json::to_string_pretty(&keys).unwrap());
    } else {
        for key in keys {
            println!("{key}");
        }
    }
}

pub(crate) fn cmd_describe(
    key: &str,
    description: &str,
    example: Option<&str>,
    tags: &[String],
    rotate_every: Option<&str>,
    expires: Option<&str>,
    vault_path: &str,
) {
    let rotation_patch = parse_rotate_every(rotate_every).unwrap_or_else(|e| die(&e, 2));
    let expires_patch = parse_expires(expires).unwrap_or_else(|e| die(&e, 2));

    let (mut vault, murk, identity, _lock) = load_vault_locked(vault_path);
    let original = murk.clone();
    let pubkey = try_or_die(identity.pubkey_string());
    try_or_die(murk_cli::require_group_access(&vault, &murk, key, &pubkey));

    murk_cli::describe_key(
        &mut vault,
        key,
        description,
        example,
        tags,
        rotation_patch,
        expires_patch.as_ref().map(|inner| inner.as_deref()),
    );

    // Describe only changes schema (plaintext) — but we still need to write the vault.
    // Re-save with no value changes so ciphertext is preserved.
    save_vault(vault_path, &mut vault, &original, &murk);
}

/// Parse `--rotate-every` into a tri-state schema patch: `None` leaves the
/// interval untouched, `Some(None)` clears it, `Some(Some(n))` sets N days.
pub(crate) fn parse_rotate_every(input: Option<&str>) -> Result<Option<Option<u32>>, String> {
    let Some(raw) = input else { return Ok(None) };
    let s = raw.trim();
    if s.eq_ignore_ascii_case("never") || s.eq_ignore_ascii_case("none") {
        return Ok(Some(None));
    }
    let digits = s.strip_suffix(['d', 'D']).unwrap_or(s);
    match digits.parse::<u32>() {
        Ok(0) => Ok(Some(None)),
        Ok(n) => Ok(Some(Some(n))),
        Err(_) => Err(format!(
            "invalid --rotate-every {raw:?} (use days like 90 or 90d, or never)"
        )),
    }
}

/// Parse `--expires` into a tri-state patch. Accepts a full RFC-3339 timestamp
/// or a bare `YYYY-MM-DD` date (stored as end-of-day UTC); `never` clears it.
pub(crate) fn parse_expires(input: Option<&str>) -> Result<Option<Option<String>>, String> {
    let Some(raw) = input else { return Ok(None) };
    let s = raw.trim();
    if s.eq_ignore_ascii_case("never") || s.eq_ignore_ascii_case("none") {
        return Ok(Some(None));
    }
    if let Some(t) = murk_cli::time::UtcTime::parse_in_range(s) {
        return Ok(Some(Some(t.format())));
    }
    if let Some(d) = murk_cli::time::parse_date(s) {
        return Ok(Some(Some(format!("{d}T23:59:59Z"))));
    }
    Err(format!(
        "invalid --expires {raw:?} (use a date like 2026-09-01, or never)"
    ))
}

pub(crate) fn cmd_export(tags: &[String], json: bool, allow_reserved: bool, vault_path: &str) {
    strict_guard_plaintext_stdout("pipe to a process instead, e.g. eval \"$(murk export)\"");
    let (vault, murk, identity) = load_vault(vault_path);
    let pubkey = identity.pubkey_string().unwrap_or_else(|e| die(&e, 1));

    if json {
        let mut raw = murk_cli::resolve_secrets(&vault, &murk, &pubkey, tags);
        apply_agent_policy(
            &mut raw,
            &vault,
            murk_cli::agent_policy_applies(&murk, &pubkey),
        );
        raw.retain(|k, _| {
            let ok = is_valid_key_name(k);
            if !ok {
                eprintln!("{} skipping unsafe key name: {}", "⚠".yellow(), k.bold());
            }
            ok
        });
        // JSON output is routinely turned into an environment too.
        refuse_reserved(raw.keys(), allow_reserved);
        // serde_json copies into its own owned String, so zeroization ends here.
        // Controlled boundary: JSON export intentionally writes plaintext to
        // stdout (murk-lints secret_uncontrolled_escape).
        #[cfg_attr(dylint_lib = "murk_lints", allow(secret_uncontrolled_escape))]
        let map: serde_json::Map<String, serde_json::Value> = raw
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.to_string())))
            .collect();
        println!("{}", serde_json::to_string_pretty(&map).unwrap());
    } else {
        let mut exports = murk_cli::export_secrets(&vault, &murk, &pubkey, tags);
        apply_agent_policy(
            &mut exports,
            &vault,
            murk_cli::agent_policy_applies(&murk, &pubkey),
        );
        exports.retain(|k, _| {
            let ok = is_valid_key_name(k);
            if !ok {
                eprintln!("{} skipping unsafe key name: {}", "⚠".yellow(), k.bold());
            }
            ok
        });
        // Checked before anything is printed: `eval "$(murk export)"` must not
        // half-apply.
        refuse_reserved(exports.keys(), allow_reserved);
        for (k, escaped) in &exports {
            println!("export {k}='{}'", escaped.as_str());
        }
    }
}

/// For an agent grant or under self-scope (`applies`), drop keys the vault's
/// agent policy forbids from an export map, warning (not silently) about what
/// was withheld. A no-op without a policy or when the policy doesn't apply.
pub(crate) fn apply_agent_policy(
    map: &mut std::collections::BTreeMap<String, zeroize::Zeroizing<String>>,
    vault: &types::Vault,
    applies: bool,
) {
    if !(applies && vault.policy.is_some()) {
        return;
    }
    let withheld: Vec<String> = map
        .keys()
        .filter(|k| !murk_cli::is_agent_key_allowed(vault, k))
        .cloned()
        .collect();
    if withheld.is_empty() {
        return;
    }
    map.retain(|k, _| murk_cli::is_agent_key_allowed(vault, k));
    eprintln!(
        "{} agent policy: withholding {} key(s) not allowed by policy: {}",
        "⚠".yellow(),
        withheld.len(),
        withheld.join(", ")
    );
}

pub(crate) fn cmd_edit(key: Option<&str>, scoped: bool, group: Option<&str>, vault_path: &str) {
    // The tier whose values are edited. A line for a key outside it is written
    // with `set_secret`: into `explicit` when given, else where the key lives.
    let explicit = resolve_secret_tier(group, scoped);
    let tier = explicit.clone().unwrap_or(SecretTier::Everyone);

    // The editor can stay open for minutes; see `VaultSnapshot`.
    let on_disk = VaultSnapshot::take(vault_path);
    let (mut vault, mut current, pubkey, session) = Session::open(vault_path);
    let refuse_if_changed = || {
        on_disk.refuse_if_changed(
            "while the editor was open",
            "re-run murk edit to edit the current vault",
        );
    };
    if murk_cli::hardening::self_scope() && vault.policy.is_some() {
        match key {
            Some(k) => try_or_die(murk_cli::check_agent_keys(&vault, &[k.to_string()])),
            None => die(
                &format_args!(
                    "bulk edit is unavailable under self-scope — edit a specific allowed key"
                ),
                1,
            ),
        }
    }

    if let SecretTier::Group(name) = &tier {
        match current.groups.get(name) {
            None => die(&format_args!("group not found: {name}"), 1),
            Some(members)
                if !members
                    .iter()
                    .any(|pk| murk_cli::same_recipient(pk, &pubkey)) =>
            {
                die(
                    &format_args!("you must be a member of group \"{name}\" to edit it"),
                    1,
                )
            }
            Some(_) => {}
        }
    }

    // Editing a listed shared or group value is refused, like `add`, when a
    // group the operator is not in also holds the key.
    let check_listed = |vault: &types::Vault, current: &types::Murk, k: &str| {
        if tier != SecretTier::Me {
            let tiers = murk_cli::key_tiers(vault, current, k, &pubkey);
            try_or_die(murk_cli::check_foreign_groups(k, &tiers));
        }
    };

    let tier_label = match &tier {
        SecretTier::Everyone => String::new(),
        SecretTier::Me => " (me)".to_string(),
        SecretTier::Group(name) => format!(" (group {name})"),
    };

    // Build the edit buffer. Values use the `.env` quoting of `murk_cli::dotenv`,
    // so every value, multi-line or not, reads back byte for byte.
    use murk_cli::dotenv;
    let quoting_note = "# Values with newlines, quotes, # or spaces at either end are in \"double\n\
                        # quotes\" with \\n \\t \\\" \\\\ escapes.\n";
    let (header, entries) = if let Some(k) = key {
        let value = tier_get(&current, &tier, &pubkey, k).unwrap_or_else(|| {
            die(&format_args!("key {} not found{tier_label}", k.bold()), 1);
        });
        check_listed(&vault, &current, k);
        (
            format!(
                "# Editing {k}{tier_label}\n# Save and quit to apply. Empty value or exit non-zero to abort.\n{quoting_note}{}\n",
                dotenv::VALUE_MARKER,
            ),
            vec![(k.to_string(), value)] as Vec<(String, zeroize::Zeroizing<String>)>,
        )
    } else {
        let entries = tier_list(&current, &tier, &pubkey);
        let scope_note = match &tier {
            SecretTier::Everyone => String::new(),
            SecretTier::Me => "# Editing your personal (me) values.\n".to_string(),
            SecretTier::Group(name) => format!("# Editing group {name} values.\n"),
        };
        let header = format!(
            "# Edit secrets below. Lines starting with # are ignored.\n\
             # Format: KEY=VALUE (one per line).\n\
             {quoting_note}\
             # Delete a line to remove that secret. Add KEY=VALUE to create.\n\
             # Save and quit to apply. Exit non-zero to abort.\n{scope_note}\n",
        );
        (header, entries)
    };

    let single_key = key.is_some();
    let mut buffer = zeroize::Zeroizing::new(header);
    if single_key {
        dotenv::push_value(&mut buffer, &entries[0].1);
    } else {
        for (k, v) in &entries {
            buffer.push_str(k);
            buffer.push('=');
            dotenv::push_value(&mut buffer, v);
            buffer.push('\n');
        }
    }

    // The scratch dir: XDG_RUNTIME_DIR if set (typically tmpfs), else a
    // RAM-backed /dev/shm, else the system temp dir.
    let dir = std::env::var("XDG_RUNTIME_DIR")
        .ok()
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| {
            let shm = std::path::PathBuf::from("/dev/shm");
            (cfg!(unix) && shm.is_dir() && murk_cli::hardening::is_ram_backed(&shm)).then_some(shm)
        })
        .unwrap_or_else(std::env::temp_dir);
    let ram_backed = murk_cli::hardening::is_ram_backed(&dir);

    // Strict mode: refuse to write the decrypted secret anywhere but RAM. The
    // best-effort wipe below can't undo a write to a journaled/CoW disk, so when
    // MURK_STRICT is set we fail closed rather than fall back to a disk temp dir.
    if murk_cli::hardening::strict_mode() && !ram_backed {
        eprintln!(
            "{} MURK_STRICT is set but {} is not RAM-backed",
            "error".red().bold(),
            dir.display()
        );
        eprintln!(
            "  {}",
            "edit would write the secret to disk — aborting".dimmed()
        );
        eprintln!(
            "  {}",
            "use add/rotate/import (stdin) instead, or point XDG_RUNTIME_DIR at a tmpfs".dimmed()
        );
        std::process::exit(1);
    }
    if !ram_backed {
        eprintln!(
            "{} the plaintext goes to a scratch file in {}, which is not RAM-backed",
            "⚠".yellow(),
            dir.display()
        );
        eprintln!(
            "  {}",
            "murk wipes it afterwards, but a journaling or copy-on-write disk can keep a copy; \
             point XDG_RUNTIME_DIR at a tmpfs, or set MURK_STRICT=1 to refuse"
                .dimmed()
        );
    }

    use super::editor::{EditAbort, edit_in_scratch_file};
    let edited = match edit_in_scratch_file(&dir, &buffer) {
        Ok(text) => text,
        Err(EditAbort::Failed(msg)) => die(&msg, 1),
        #[cfg(unix)]
        Err(EditAbort::Signaled(sig)) => {
            // The editor was killed: die from the same signal, as git does.
            super::signals::raise_default(sig);
            process::exit(128 + sig);
        }
    };

    // Parse and apply changes. A buffer that does not parse saves nothing.
    fn refused(e: &murk_cli::dotenv::ParseError) -> ! {
        die(
            &format_args!(
                "edited file, {e} — nothing saved\nsee the quoting notes at the top of the file"
            ),
            1,
        )
    }
    if single_key {
        let k = key.unwrap();
        let Some(new_value) = dotenv::parse_single(&edited).unwrap_or_else(|e| refused(&e)) else {
            eprintln!("{} empty value — no changes", "◆".magenta());
            return;
        };

        let old_value = tier_get(&current, &tier, &pubkey, k);

        if old_value.as_ref().map(|v| v.as_str()) == Some(new_value.as_str()) {
            eprintln!("{} no changes", "◆".magenta());
            return;
        }

        // The value exists in this tier (the buffer was built from it), so it is
        // replaced in place without moving the key.
        try_or_die(murk_cli::rotate_secret(
            &mut vault,
            &mut current,
            k,
            &new_value,
            &tier,
            &pubkey,
        ));

        refuse_if_changed();
        session.save(&mut vault, &current);
        eprintln!("{} updated {}{tier_label}", "◆".magenta(), k.bold());
    } else {
        // Multi-key: diff the parsed entries against the original.
        let new_entries: std::collections::BTreeMap<String, zeroize::Zeroizing<String>> =
            dotenv::parse_edit_buffer(&edited)
                .unwrap_or_else(|e| refused(&e))
                .into_iter()
                .collect();

        // Compute diff.
        let old_entries: std::collections::BTreeMap<String, zeroize::Zeroizing<String>> =
            entries.into_iter().collect();
        let mut added = 0usize;
        let mut updated = 0usize;
        let mut removed = 0usize;

        // Add or update.
        for (k, v) in &new_entries {
            match old_entries.get(k) {
                Some(old_v) if old_v.as_str() == v.as_str() => {} // Unchanged.
                Some(_) => {
                    check_listed(&vault, &current, k);
                    try_or_die(murk_cli::rotate_secret(
                        &mut vault,
                        &mut current,
                        k,
                        v,
                        &tier,
                        &pubkey,
                    ));
                    updated += 1;
                }
                None => {
                    // Not listed in this tier: the key is new, or lives elsewhere.
                    let existed = vault.secrets.contains_key(k);
                    let write = try_or_die(murk_cli::set_secret(
                        &mut vault,
                        &mut current,
                        k,
                        v,
                        None,
                        None,
                        explicit.as_ref(),
                        &[],
                        &pubkey,
                    ));
                    report_move(k, &write);
                    if existed {
                        updated += 1;
                    } else {
                        added += 1;
                    }
                }
            }
        }

        // Remove deleted keys.
        for k in old_entries.keys() {
            if !new_entries.contains_key(k) {
                match &tier {
                    SecretTier::Everyone => {
                        current.values.remove(k);
                        current.private.remove(k);
                        current.grouped.remove(k);
                        vault.schema.remove(k);
                    }
                    SecretTier::Me => {
                        if let Some(m) = current.private.get_mut(k) {
                            m.remove(&pubkey);
                        }
                    }
                    SecretTier::Group(name) => {
                        if let Some(m) = current.grouped.get_mut(k) {
                            m.remove(name);
                        }
                    }
                }
                removed += 1;
            }
        }

        if added == 0 && updated == 0 && removed == 0 {
            eprintln!("{} no changes", "◆".magenta());
            return;
        }

        refuse_if_changed();
        session.save(&mut vault, &current);

        let mut parts = vec![];
        if added > 0 {
            parts.push(format!("{added} added"));
        }
        if updated > 0 {
            parts.push(format!("{updated} updated"));
        }
        if removed > 0 {
            parts.push(format!("{removed} removed"));
        }
        eprintln!("{} {}", "◆".magenta(), parts.join(", "));
    }
}

/// Overwrite a file with zeros and remove it.
pub(crate) fn overwrite_and_remove(path: &std::path::Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = meta.len() as usize;
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path) {
            use std::io::Write;
            let _ = f.write_all(&vec![0u8; len]);
            let _ = f.sync_all();
        }
    }
    let _ = std::fs::remove_file(path);
}

#[cfg(test)]
mod describe_flags {
    use super::{parse_expires, parse_rotate_every};

    #[test]
    fn rotate_every_tri_state() {
        // Absent flag leaves the field untouched.
        assert_eq!(parse_rotate_every(None), Ok(None));
        // Days, with or without the `d` suffix.
        assert_eq!(parse_rotate_every(Some("90")), Ok(Some(Some(90))));
        assert_eq!(parse_rotate_every(Some("90d")), Ok(Some(Some(90))));
        // `never` and zero both clear it.
        assert_eq!(parse_rotate_every(Some("never")), Ok(Some(None)));
        assert_eq!(parse_rotate_every(Some("0")), Ok(Some(None)));
        // Garbage is rejected.
        assert!(parse_rotate_every(Some("soon")).is_err());
    }

    #[test]
    fn expires_accepts_date_and_normalizes() {
        // Bare date becomes end-of-day UTC.
        assert_eq!(
            parse_expires(Some("2026-09-01")),
            Ok(Some(Some("2026-09-01T23:59:59Z".into())))
        );
        // Full RFC-3339 is normalized to the stored format.
        assert_eq!(
            parse_expires(Some("2026-09-01T12:00:00Z")),
            Ok(Some(Some("2026-09-01T12:00:00Z".into())))
        );
        // `never` clears; absent leaves untouched.
        assert_eq!(parse_expires(Some("never")), Ok(Some(None)));
        assert_eq!(parse_expires(None), Ok(None));
        // Garbage is rejected.
        assert!(parse_expires(Some("2026-13-99")).is_err());
    }

    #[test]
    fn expires_keeps_the_lenient_forms_and_their_normal_form() {
        for (input, stored) in [
            ("2026-09-01T14:30:00.75+02:30", "2026-09-01T12:00:00Z"),
            ("2026-09-01 12:00:00z", "2026-09-01T12:00:00Z"),
            ("2026-08-31T23:00:00\u{2212}13:00", "2026-09-01T12:00:00Z"),
            ("2026-9-1", "2026-09-01T23:59:59Z"),
            ("+2026-09-01", "2026-09-01T23:59:59Z"),
            ("9999-12-31", "9999-12-31T23:59:59Z"),
            ("9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"),
        ] {
            assert_eq!(
                parse_expires(Some(input)),
                Ok(Some(Some(stored.into()))),
                "{input:?}"
            );
        }
        // Outside years 0000-9999 in UTC there is no four-digit year to store.
        for past in [
            "9999-12-31T23:00:00-01:00",
            "0000-01-01T00:00:00+01:00",
            "+12026-09-01",
        ] {
            assert!(parse_expires(Some(past)).is_err(), "{past:?}");
        }
    }
}
