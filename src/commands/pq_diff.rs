// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk diff REF` on a post-quantum vault (SPEC.md, Commands on a 4.0
//! vault, and Salvaging a revision from before a revoke, The header diff):
//! the output. What is read, judged and labelled is
//! [`murk_cli::vault4::diff`].
//!
//! The diff writes nothing. It reads the vault at the path even when this
//! machine has not accepted it, and says so; a revision that lists or was
//! signed by a removed key is shown by its header alone.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use colored::Colorize;
use murk_cli::pq::Fingerprint;
use murk_cli::vault4::Opened;
use murk_cli::vault4::diff::{
    self, Change, HeaderView, Label, Op, Revision, SignerSide, SlotAudience,
};

use super::*;

/// `murk diff REF` (SPEC.md, Commands on a 4.0 vault).
pub(crate) fn diff(git_ref: &str, show_values: bool, json: bool, vault_path: &str) {
    const WHAT: &str = "murk diff";
    if show_values {
        super::secrets::strict_guard_plaintext_stdout(
            "pipe the output to a program instead of redirecting it to a file",
        );
    }
    let path = Path::new(vault_path);
    let me = super::pq_salvage::operator_key(vault_path, WHAT);
    if let Some(warning) = murk_cli::env_permission_warning() {
        eprintln!("{warning}");
    }
    // `diff` is the review step before `murk trust`, so it runs on a vault
    // this machine does not trust yet; it still fails on a broken signature.
    let working = try_or_die(diff::working(path, &me));
    if let Some(why) = &working.untrusted {
        not_trusted(&format!("{vault_path} is"), why);
    }
    for w in &working.opened.warnings {
        eprintln!("{} {w}", "warn".yellow().bold());
    }

    let old = match murk_cli::vault_at_revision(git_ref, vault_path).unwrap_or_else(|e| die(&e, 1))
    {
        None => {
            eprintln!(
                "{} {vault_path} does not exist at {git_ref} — every secret shows as added",
                "◆".magenta()
            );
            None
        }
        Some(contents) => {
            match try_or_die(diff::revision(
                path,
                &working,
                &me,
                git_ref,
                contents.as_bytes(),
            )) {
                Revision::Header(view) => {
                    header_view(&view, show_values, json);
                    return;
                }
                Revision::Full { opened, untrusted } => {
                    let accepted = untrusted.is_none();
                    if let Some(why) = untrusted {
                        not_trusted(&format!("vault at {git_ref} is"), &why);
                    }
                    for w in &opened.warnings {
                        eprintln!("{} {w}", "warn".yellow().bold());
                    }
                    Some((opened, accepted))
                }
            }
        }
    };

    let new = &working.opened;
    let values = |o: &Opened| -> HashMap<String, zeroize::Zeroizing<String>> {
        o.resolved().into_iter().collect()
    };
    let old_side = old.as_ref().map(|(o, accepted)| (&**o, *accepted));
    let mut entries = murk_cli::diff_secrets(
        &old_side.map(|(o, _)| values(o)).unwrap_or_default(),
        &values(new),
    );
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    let changes = old_side.map_or_else(Vec::new, |(o, _)| diff::changes(o, new, &me));
    let names = diff::names(old_side, new, working.untrusted.is_none());
    // The agent policy withholds values as for 3.x (a grant, or self-scope),
    // judged by the working vault's policy and tags.
    let (header, murk) = super::pq::projection(new, &me);
    let withheld = super::git::withhold_by_policy(
        &mut entries,
        &header,
        &murk,
        &me.recipient.to_string(),
        show_values,
    );
    let values_for = |key: &str| show_values && !withheld.contains(key);

    if json {
        let out = serde_json::json!({
            "secrets": super::git::secrets_json(&entries, &values_for),
            "changes": changes.iter().map(|c| change_json(c, &names)).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return;
    }
    for change in &changes {
        println!("{}", change_line(change, &names));
    }
    if entries.is_empty() {
        if changes.is_empty() {
            eprintln!("{}", "no changes".dimmed());
        }
        return;
    }
    super::git::print_secrets(&entries, &values_for);
}

/// Warn that this machine does not trust `what`, as 3.x does; under
/// `MURK_STRICT` the case is refused instead.
fn not_trusted(what: &str, why: &str) {
    let first = why.lines().next().unwrap_or_default();
    if murk_cli::hardening::strict_mode() {
        die(
            &format_args!(
                "{what} not trusted on this machine, and MURK_STRICT refuses to show it: {first}"
            ),
            1,
        );
    }
    eprintln!(
        "{} {what} not trusted on this machine: {first}",
        "warn".yellow().bold()
    );
}

/// `fp` as its short form, for a name that nobody gave.
fn short(fp: &str) -> String {
    fp.parse::<Fingerprint>()
        .map_or_else(|_| fp.to_string(), |f| f.short())
}

/// A recipient as the output names it: its display name, when `names` has
/// one, and its short fingerprint. Names are vault-supplied and escaped.
fn label(names: &BTreeMap<String, String>, fp: &str) -> String {
    match names.get(fp).filter(|n| !n.is_empty()) {
        Some(n) => format!("{} ({})", murk_cli::terminal_text(n, false), short(fp)),
        None => short(fp),
    }
}

/// A signer as the output names it: by name only when this machine verified
/// its pair (SPEC.md, Verified pairs); otherwise its short fingerprint,
/// labelled unverified.
fn signer_label(names: &BTreeMap<String, String>, s: &SignerSide) -> String {
    if s.verified {
        label(names, &s.key)
    } else {
        format!("{} (unverified)", short(&s.key))
    }
}

fn sign(op: Op) -> colored::ColoredString {
    match op {
        Op::Added => "+".magenta().bold(),
        Op::Removed => "-".red().bold(),
        Op::Changed => "~".yellow().bold(),
    }
}

/// The terminal line of `change`, every vault-supplied string escaped.
fn change_line(change: &Change, names: &BTreeMap<String, String>) -> String {
    match change {
        Change::Recipient { op, key } => format!("{} recipient {}", sign(*op), label(names, key)),
        Change::Signer { from, to } => format!(
            "{} signer {} {} {}",
            sign(Op::Changed),
            signer_label(names, from),
            "→".dimmed(),
            signer_label(names, to)
        ),
        Change::SigningKey { key, fingerprint } => format!(
            "{} signing key of {} {} {fingerprint}",
            sign(Op::Changed),
            label(names, key),
            "→".dimmed()
        ),
        Change::Policy => format!("{} policy", sign(Op::Changed)),
        Change::Grant {
            op: Op::Removed,
            name,
            ..
        } => format!(
            "{} grant {}",
            sign(Op::Removed),
            murk_cli::terminal_text(name, false)
        ),
        Change::Grant { op, name, key } => format!(
            "{} grant {} ({})",
            sign(*op),
            murk_cli::terminal_text(name, false),
            key.as_deref().map(|k| label(names, k)).unwrap_or_default()
        ),
        Change::GroupMember { op, group, key } => format!(
            "{} group {} member {}",
            sign(*op),
            murk_cli::terminal_text(group, false),
            label(names, key)
        ),
    }
}

/// `change` as `--json`, as 3.x gives it: the kind, the op, the key and its
/// name.
fn change_json(change: &Change, names: &BTreeMap<String, String>) -> serde_json::Value {
    let name = |k: &str| names.get(k).filter(|n| !n.is_empty()).cloned();
    match change {
        Change::Recipient { op, key } => serde_json::json!({
            "kind": "recipient", "op": op.json(), "key": key, "name": name(key),
        }),
        Change::Signer { from, to } => serde_json::json!({
            "kind": "signer", "op": "changed",
            "from": from.key, "from_signer": from.signer, "from_verified": from.verified,
            "from_name": if from.verified { name(&from.key) } else { None },
            "to": to.key, "to_signer": to.signer, "to_verified": to.verified,
            "to_name": if to.verified { name(&to.key) } else { None },
        }),
        Change::SigningKey { key, fingerprint } => serde_json::json!({
            "kind": "signing_key", "op": "changed", "key": key, "name": name(key),
            "to": fingerprint,
        }),
        Change::Policy => serde_json::json!({ "kind": "policy", "op": "changed" }),
        Change::Grant { op, name, key } => serde_json::json!({
            "kind": "grant", "op": op.json(), "name": name, "key": key,
        }),
        Change::GroupMember { op, group, key } => serde_json::json!({
            "kind": "group_member", "op": op.json(), "group": group, "key": key,
            "name": name(key),
        }),
    }
}

/// The audience of a value slot as the output names it.
fn audience(a: &SlotAudience) -> String {
    match a {
        SlotAudience::Shared => "shared".into(),
        SlotAudience::Group(g) => format!("group {}", murk_cli::terminal_text(g, false)),
        SlotAudience::Private(o) => format!("private to {}", short(o)),
    }
}

/// The attribution line of the header view (SPEC.md, The header diff).
fn attribution_line(v: &HeaderView, git_ref: &str) -> String {
    match &v.label {
        Label::Verified => "signer's pair verified on this machine".to_string(),
        Label::Own => "signer's pair is this machine's own, derived from your key".to_string(),
        Label::RemovedMember => format!(
            "signed by the removed member {}, under the pair verified on this machine before the removal",
            label(&v.names, &v.signer)
        ),
        Label::Contradicted(why) => format!(
            "signer contradicts the pair verified on this machine: {}",
            murk_cli::terminal_text(why, false)
        ),
        Label::Accepted => {
            "content accepted earlier on this machine; signer not attributed".to_string()
        }
        Label::Unattributed => format!(
            "unattributed: {git_ref}'s signer is not verified on this machine. To read its values, give the pair after an out-of-band check, `murk salvage {git_ref} --pair {} {}`, or `murk salvage {git_ref} --unattributed`",
            v.signer, v.signer_key
        ),
    }
}

/// The header view of a revision that lists or was signed by a removed key:
/// recipients with the removed key named, the schema and the value slots
/// that differ. It opens nothing of the revision.
fn header_view(v: &HeaderView, show_values: bool, json: bool) {
    let git_ref = murk_cli::terminal_text(&v.git_ref, false).into_owned();
    let headline = if v.listed_removed.is_empty() {
        format!("{git_ref} gives a member removed from a group that group's key")
    } else {
        format!("{git_ref} lists a removed member")
    };
    if show_values {
        eprintln!(
            "{} no value is shown: murk opens no value of {git_ref}",
            "warn".yellow().bold()
        );
    }
    if json {
        let doc = serde_json::json!({
            "header_only": true,
            "trusted": false,
            "attribution": v.label.json(),
            "label": headline,
            "ref": v.git_ref,
            "signer": { "recipient": v.signer, "signer": v.signer_key },
            "removed": v.listed_removed,
            "group_removed": v.group_listed.iter().map(|(g, k)| serde_json::json!({
                "group": g, "key": k,
            })).collect::<Vec<_>>(),
            "contradiction": match &v.label {
                Label::Contradicted(why) => Some(why),
                _ => None,
            },
            "recipients": v.recipients.iter().map(|r| serde_json::json!({
                "recipient": r.recipient,
                "signer": r.signer,
                "grant": r.grant,
                "removed": r.removed,
                "in_current": r.in_current,
            })).collect::<Vec<_>>(),
            "schema": v.schema.iter().map(|(op, name)| serde_json::json!({
                "name": name, "op": op.json(),
            })).collect::<Vec<_>>(),
            "slots": v.slots.iter().map(|s| serde_json::json!({
                "name": s.name,
                "audience": match &s.audience {
                    SlotAudience::Shared => "shared".to_string(),
                    SlotAudience::Group(g) => format!("group:{g}"),
                    SlotAudience::Private(o) => format!("private:{o}"),
                },
                "op": s.op.json(),
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
        return;
    }

    println!("{}", headline.bold());
    if v.group_listed.is_empty() {
        println!(
            "  header view only: murk opens nothing of {git_ref}, neither its meta nor any value, so its groups, grants and names are not shown"
        );
    } else {
        println!(
            "  header view only: murk opens no value of {git_ref}; it read its meta only to find the removal from a group, so its groups, grants and names are not shown"
        );
        for (g, k) in &v.group_listed {
            println!(
                "  {}",
                format!(
                    "REMOVED FROM A GROUP: {git_ref} gives {} the key of group {}, from which this machine removed it",
                    label(&v.names, k),
                    murk_cli::terminal_text(g, false)
                )
                .red()
                .bold()
            );
        }
        println!("  To read its values, use `murk salvage {git_ref}`");
    }
    println!("Signer: recipient {}, signer {}", v.signer, v.signer_key);
    println!("  {}", attribution_line(v, &git_ref));
    println!("Recipients in {git_ref}:");
    for r in &v.recipients {
        let mut line = format!("  {}", r.recipient);
        if let Some(s) = &r.signer {
            line.push_str(&format!("  signer {s}"));
        }
        if r.grant {
            line.push_str("  agent grant");
        }
        if r.removed {
            line.push_str(&format!(
                "  {}",
                "REMOVED: this machine counts this key as removed from this vault"
                    .red()
                    .bold()
            ));
        } else if !r.in_current {
            line.push_str("  not in the vault now");
        }
        println!("{line}");
    }
    if !v.schema.is_empty() {
        println!("Schema, from {git_ref} to the vault now:");
        for (op, name) in &v.schema {
            println!("  {} {}", sign(*op), murk_cli::terminal_text(name, false));
        }
    }
    if v.slots.is_empty() {
        println!("Value slots: none differ from {git_ref}");
    } else {
        println!("Value slots that differ, compared by ciphertext:");
        for s in &v.slots {
            println!(
                "  {} {} ({})",
                sign(s.op),
                murk_cli::terminal_text(&s.name, false).bold(),
                audience(&s.audience)
            );
        }
    }
}
