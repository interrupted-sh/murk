// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk salvage REV` and `murk add --salvaged-from` on a post-quantum
//! vault (SPEC.md, Salvaging a revision from before a revoke): the terminal,
//! the review and the output. What is read, attributed and marked is
//! [`murk_cli::vault4::salvage`].
//!
//! Salvage writes nothing. It runs only for a person at a terminal: every
//! answer (the bundle comparison, the commit prefix) is read from
//! `/dev/tty`, never from stdin, and it refuses under `MURK_STRICT`, in agent
//! context and with no terminal.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::Path;

use age::secrecy::ExposeSecret;
use colored::Colorize;
use murk_cli::pqtrust::PqTrust;
use murk_cli::vault4::salvage::{self, Attribution, Evidence, Identity, Revision, Shown};
use murk_cli::vault4::{self, Member, Opened, grant};

use super::*;

/// The options of `murk salvage`.
pub(crate) struct Salvaging<'a> {
    pub rev: &'a str,
    pub json: bool,
    pub pair: Option<&'a Vec<String>>,
    pub bundle: Option<&'a String>,
    pub unattributed: bool,
}

/// The evidence options of `murk add --salvaged-from`.
pub(crate) struct SalvagedFrom<'a> {
    pub commit: &'a str,
    pub pair: Option<&'a Vec<String>>,
    pub bundle: Option<&'a String>,
    pub unattributed: bool,
}

/// Refuse under `MURK_STRICT` and in agent context, also on a terminal an
/// agent can type into.
fn refuse_strict(what: &str) {
    if murk_cli::hardening::strict_mode() {
        die(
            &format_args!(
                "{what} runs only for a person at a terminal: it refuses under MURK_STRICT and in agent context. Nothing was shown or changed"
            ),
            1,
        );
    }
}

/// This run's key, refused when it is an agent grant's, before any slot of
/// any revision is opened.
fn operator_key(vault_path: &str, what: &str) -> Member {
    let key = try_or_die(murk_cli::resolve_key_for_vault(vault_path));
    let text = key.expose_secret();
    let me = try_or_die(vault4::member_for(Path::new(vault_path), text));
    if grant::is_grant_key_text(text) || grant::names_grant(Path::new(vault_path), &me) {
        die(
            &format_args!(
                "{what} needs an operator key: an agent grant key is read-only and opens no revision. Nothing was shown or changed"
            ),
            1,
        );
    }
    me
}

/// The current vault at `vault_path`, loaded read-only: every check of a
/// normal load for this key under this machine's trust file, none of its
/// updates committed. Its trust records must exist.
fn current_vault(vault_path: &str, what: &str) -> (Opened, PqTrust) {
    let path = Path::new(vault_path);
    let me = operator_key(vault_path, what);
    let o = vault4::preflight(path)
        .and_then(|pre| vault4::open_unrecorded(path, pre, &me))
        .unwrap_or_else(|e| {
            die(
                &format_args!(
                    "the current vault at {} would not load for your key, so {what} does not run: {e}",
                    path.display()
                ),
                1,
            )
        });
    let Some(records) = o.records().cloned() else {
        die(
            &format_args!(
                "this machine holds no trust records for vault {}, so {what} cannot judge a revision of it. Review the vault with `murk trust` first",
                o.file.body.vault_id
            ),
            1,
        );
    };
    (o, records)
}

/// The evidence the flags give. A bundle's self-signature is checked as it
/// is read, and its pair is evidence only after a yes at the terminal.
fn evidence(pair: Option<&Vec<String>>, bundle: Option<&String>, unattributed: bool) -> Evidence {
    if unattributed {
        return Evidence::Unattributed;
    }
    if let Some((recipient, signer)) = super::pq_members::typed_pair(pair) {
        return Evidence::Pair { recipient, signer };
    }
    let Some(source) = bundle else {
        return Evidence::None;
    };
    let b = try_or_die(vault4::bundle::read(source));
    let (recipient, signer) = (b.recipient_fp().to_string(), b.signer_fp().to_string());
    match super::pq_members::compare("the signer of the revision", &recipient, &signer) {
        Some(true) => Evidence::Bundle {
            recipient,
            signer,
            file: source.clone(),
        },
        Some(false) => die(
            &"the bundle's pair was not confirmed at the terminal: it is no evidence. Nothing was shown or changed",
            1,
        ),
        None => die(
            &"a --bundle is evidence only after its pair is compared at a terminal, and there is none here. Nothing was shown or changed",
            1,
        ),
    }
}

/// Display names of recipients: the current vault's meta, then the
/// revision's, then the vault's history for the removed members and the
/// recipients the trust file names that neither gives.
fn names(
    vault_path: &str,
    me: &Member,
    o: &Opened,
    rev: &Revision,
    records: &PqTrust,
    removed: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut names: BTreeMap<String, String> = rev.meta.recipients.clone();
    names.extend(o.meta.recipients.clone());
    let wanted: BTreeSet<String> = removed
        .iter()
        .cloned()
        .chain(records.pairs.iter().map(|p| p.recipient.clone()))
        .chain(records.pairs.iter().filter_map(|p| p.added_by.clone()))
        .filter(|k| !names.contains_key(k))
        .collect();
    for (k, n) in salvage::names_from_history(Path::new(vault_path), me, &wanted) {
        names.entry(k).or_insert(n);
    }
    names
}

/// What a revision read with salvage's checks gives: the revision, the
/// keys counted as removed, the attribution and the values shown.
struct Read {
    rev: Revision,
    removed: BTreeSet<String>,
    names: BTreeMap<String, String>,
    attribution: Attribution,
    shown: Vec<Shown>,
    foreign: Vec<String>,
}

/// Read the revision at `commit` against the current vault `o`, with every
/// check salvage makes before it shows anything.
fn read_revision(
    vault_path: &str,
    commit: &str,
    o: &Opened,
    records: &PqTrust,
    ev: &Evidence,
    what: &str,
) -> Read {
    let me = operator_key(vault_path, what);
    let bytes = try_or_die(salvage::revision_bytes(commit, vault_path));
    if !salvage::is_pq_revision(&bytes) {
        die(
            &format_args!(
                "{vault_path} at commit {} is a 3.x revision of the vault. Read it with `murk salvage REV --retiring-key FILE`, giving the legacy key you handed over from",
                &commit[..12]
            ),
            1,
        );
    }
    let rev = try_or_die(salvage::read(commit, &bytes, &o.file, &me));
    let removed = salvage::removed(records, o, &rev);
    let names = names(vault_path, &me, o, &rev, records, &removed);
    let name = |fp: &str| {
        names.get(fp).map_or_else(
            || salvage::short(fp),
            |n| murk_cli::terminal_text(n, false).into_owned(),
        )
    };
    let attribution = try_or_die(salvage::attribute(&rev, records, &me, ev, &removed, &name));
    let (shown, foreign) = try_or_die(salvage::values(
        &rev,
        &me,
        &removed,
        o,
        attribution.identity == Identity::Unknown,
    ));
    Read {
        rev,
        removed,
        names,
        attribution,
        shown,
        foreign,
    }
}

/// `murk salvage REV` (SPEC.md, Salvaging a revision from before a revoke).
pub(crate) fn salvage(a: &Salvaging<'_>, vault_path: &str) {
    const WHAT: &str = "murk salvage";
    refuse_strict(WHAT);
    let Some(mut tty) = super::pq_members::open_tty() else {
        die(
            &"murk salvage asks at a terminal (/dev/tty), and there is none here: it never shows values unattended. Nothing was shown",
            1,
        );
    };
    let commit = try_or_die(salvage::commit_id(a.rev, vault_path));
    let (o, records) = current_vault(vault_path, WHAT);
    let ev = evidence(a.pair, a.bundle, a.unattributed);
    let r = read_revision(vault_path, &commit, &o, &records, &ev, WHAT);
    let name = |fp: &str| {
        r.names.get(fp).map_or_else(
            || salvage::short(fp),
            |n| murk_cli::terminal_text(n, false).into_owned(),
        )
    };

    for note in &r.attribution.notes {
        eprintln!("{} {note}", "warn".yellow().bold());
    }
    eprint!("{}", banner(vault_path, a.rev, &commit, &r, &ev, &name));
    let short = &commit[..12];
    eprint!(
        "Type the first 12 characters of commit {short}… to show the values this key can read: "
    );
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::BufReader::new(&mut tty)
        .read_line(&mut line)
        .is_err()
        || line.trim() != short
    {
        die(
            &format_args!("that is not the start of commit {short}…: nothing was shown"),
            1,
        );
    }

    if a.json {
        let values: Vec<serde_json::Value> = r
            .shown
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "audience": s.audience.arg(),
                    "value": s.value.as_str(),
                    "current": s.current.json(),
                    "owed_rotation": s.owed,
                    "replay": s.owed.then(|| salvage::replay(s, &commit, vault_path, &ev)),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "salvage": true,
            "commit": commit,
            "vault": vault_path,
            "signer": {
                "name": r.rev.meta.recipients.get(&r.rev.signer_recipient()),
                "recipient": r.rev.signer_recipient(),
                "signer": r.rev.declared_signer(),
            },
            "attribution": r.attribution.identity.json(),
            "removed": r.removed.iter().collect::<Vec<_>>(),
            "warnings": r.attribution.notes,
            "values": values,
            "not_shown": r.foreign,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).expect("JSON of strings")
        );
        return;
    }
    for s in &r.shown {
        let mut value = zeroize::Zeroizing::new(String::new());
        murk_cli::dotenv::push_value(&mut value, &s.value);
        let current = match s.current {
            salvage::Current::Same => "same as the current vault",
            salvage::Current::Differs => "differs from the current vault",
            salvage::Current::Absent => "not in the current vault",
        };
        let mut out = format!(
            "{} ({}) = {} [{current}]",
            murk_cli::terminal_text(&s.name, false).bold(),
            murk_cli::terminal_text(s.audience.arg(), false),
            value.as_str()
        );
        if s.owed {
            out.push_str(&format!(
                "  {} owed rotation: {}",
                "⚠".yellow(),
                salvage::OWED_MARK
            ));
        }
        println!("{out}");
        if s.owed {
            let argv = salvage::replay(s, &commit, vault_path, &ev);
            println!("    {}", salvage::replay_line(&argv));
        }
    }
    for k in &r.foreign {
        eprintln!(
            "  {} your private value of {} in this revision was not written with your key, so it is not shown",
            "note".dimmed(),
            murk_cli::terminal_text(k, false)
        );
    }
    if r.shown.is_empty() {
        eprintln!("{}", "this key reads no value in this revision".dimmed());
    }
}

/// The review salvage shows before it asks (SPEC.md, Review), every name
/// and value escaped.
fn banner(
    vault_path: &str,
    rev: &str,
    commit: &str,
    r: &Read,
    ev: &Evidence,
    name: &dyn Fn(&str) -> String,
) -> String {
    let t = |s: &str| murk_cli::terminal_text(s, false).into_owned();
    let short = &commit[..12];
    let signer_r = r.rev.signer_recipient();
    let listed: Vec<String> = r
        .rev
        .members()
        .into_iter()
        .filter(|k| r.removed.contains(k))
        .map(|k| format!("{} (recipient {k})", name(&k)))
        .collect();
    let mut text = String::new();
    if listed.is_empty() {
        text.push_str(&format!(
            "SALVAGE. murk salvage reads {} at commit {short}… ({}) without loading it.\nIt lists no member removed from this vault on this machine.\n",
            t(vault_path),
            t(rev)
        ));
    } else {
        let signed = if r.removed.contains(&signer_r) {
            " and was signed by one of them"
        } else {
            ""
        };
        text.push_str(&format!(
            "SALVAGE. murk salvage reads {} at commit {short}… ({}), which this machine refuses to load,\nbecause it lists {}{signed}, removed from this vault on this machine.\n",
            t(vault_path),
            t(rev),
            listed.join(", ")
        ));
    }
    let signer_name = name(&signer_r);
    text.push_str(&format!(
        "Signer: {signer_name}, recipient {signer_r}, signer {}.\n",
        r.rev.declared_signer()
    ));
    let removed_note = if r.removed.contains(&signer_r) {
        format!(" {signer_name} is a REMOVED member.")
    } else {
        String::new()
    };
    let identity = match r.attribution.identity {
        Identity::Own => "CONFIRMED by this machine's own key, for this run".to_string(),
        Identity::Verified => "CONFIRMED by a pair verified on this machine".to_string(),
        Identity::Removed => format!(
            "the REMOVED member {signer_name}, by the pair verified on this machine before the removal. This shows that {signer_name} signed it, not that {signer_name} may"
        ),
        Identity::Typed => format!("CONFIRMED by --pair (typed), for this run only.{removed_note}"),
        Identity::Bundle => {
            let file = match ev {
                Evidence::Bundle { file, .. } => t(file),
                _ => String::new(),
            };
            format!("CONFIRMED by --bundle {file}, for this run only.{removed_note}")
        }
        Identity::Unknown => "UNKNOWN (--unattributed: integrity checked, identity not): anyone with push access could have written this revision".to_string(),
    };
    text.push_str(&format!("  Identity: {identity}\n"));
    text.push_str("Content: UNTRUSTED. Anything in it may come from a removed member. Review each value before you add it again.\n");
    let who: Vec<String> = r.removed.iter().map(|k| name(k)).collect();
    let when = if who.is_empty() {
        "whether it was written before or after a removal".to_string()
    } else {
        format!(
            "whether it was written before or after {} {} removed",
            who.join(", "),
            if who.len() == 1 { "was" } else { "were" }
        )
    };
    text.push_str(&format!(
        "Time: UNPROVEN. murk cannot tell {when}: its counter and its signature say who wrote it, not when.\n"
    ));
    text
}

/// The checks `murk add --salvaged-from` makes before the add opens the
/// vault for writing (SPEC.md, Adding values again): no prefix is asked, the
/// full commit id on the command line is the confirmation. Returns the
/// commit id.
pub(crate) fn add_preconditions(s: &SalvagedFrom<'_>, vault_path: &str) -> String {
    const WHAT: &str = "murk add --salvaged-from";
    refuse_strict(WHAT);
    let commit = try_or_die(salvage::salvaged_from(s.commit, vault_path));
    operator_key(vault_path, WHAT);
    commit
}

/// Check, on the current vault `o` the add opened, that `value` is one salvage
/// marks owed rotation for `key` in `audience` at `commit`, attributed as
/// salvage attributes it. Refuses and exits otherwise.
pub(crate) fn add_check(
    s: &SalvagedFrom<'_>,
    commit: &str,
    o: &Opened,
    key: &str,
    audience: &salvage::Audience,
    value: &str,
    vault_path: &str,
) {
    const WHAT: &str = "murk add --salvaged-from";
    let Some(records) = o.records() else {
        die(
            &format_args!(
                "this machine holds no trust records for vault {}, so {WHAT} cannot judge a revision of it. Review the vault with `murk trust` first",
                o.file.body.vault_id
            ),
            1,
        );
    };
    let ev = evidence(s.pair, s.bundle, s.unattributed);
    let r = read_revision(vault_path, commit, o, records, &ev, WHAT);
    try_or_die(salvage::check_salvaged(
        &r.shown,
        commit,
        key,
        audience,
        value,
        &o.meta.groups,
    ));
}
