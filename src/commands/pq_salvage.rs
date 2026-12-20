// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk salvage REV` and `murk add --salvaged-from` on a post-quantum
//! vault (SPEC.md, Salvaging a revision from before a revoke): the terminal,
//! the review and the output. What is read, attributed and marked is
//! [`murk_cli::vault4::salvage`].
//!
//! Salvage writes nothing. It runs only for a person at a terminal: every
//! answer (the bundle comparison, the commit prefix) is read from the
//! terminal (`/dev/tty`, or the Windows console), never from stdin, and it
//! refuses under `MURK_STRICT`, in agent context and with no terminal.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::Path;

use age::secrecy::ExposeSecret;
use colored::Colorize;
use murk_cli::pqtrust::PqTrust;
use murk_cli::vault4::salvage::{self, Attribution, Evidence, Identity, Shown};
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
pub(crate) fn operator_key(vault_path: &str, what: &str) -> Member {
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
    let o = vault4::preflight_unrecorded(path)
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
/// revision's (`rev_names`), then the vault's history for the removed members
/// and the recipients the trust file names that neither gives.
fn names(
    vault_path: &str,
    me: &Member,
    o: &Opened,
    rev_names: &BTreeMap<String, String>,
    records: &PqTrust,
    removed: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut names = rev_names.clone();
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

/// What a revision read with salvage's checks gives: who it says signed it,
/// its members, the keys counted as removed, the names to show, the
/// attribution and the values shown.
struct Read {
    /// The signer's recipient fingerprint, or, for a 3.x revision whose
    /// signer handed over to no key of this vault, its legacy recipient.
    signer_recipient: String,
    /// The signer fingerprint, or the legacy signer's verifying key.
    declared_signer: String,
    members: BTreeSet<String>,
    removed: BTreeSet<String>,
    names: BTreeMap<String, String>,
    attribution: Attribution,
    shown: Vec<Shown>,
    foreign: Vec<String>,
    /// The retiring key file a 3.x revision was read with.
    retiring: Option<String>,
    /// The legacy key of a member who left before the move ran it (SPEC.md,
    /// M10): it reads no current value and adds nothing again.
    left: Option<String>,
    /// Each member the revision's meta lists in a group this machine
    /// recorded them as removed from, and that group (rule 10).
    group_listed: Vec<(String, String)>,
}

/// Read the revision at `commit` against the current vault `o`, with every
/// check salvage makes before it shows anything. A 3.x revision of a vault
/// that moved to post-quantum keys is read with the retiring key
/// (`--retiring-key FILE`, SPEC.md M10), and only with it.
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
        return read_legacy_revision(vault_path, commit, &bytes, &me, o, records, ev);
    }
    let rev = try_or_die(salvage::read(commit, &bytes, &o.file, &me));
    let members = rev.members();
    let removed = salvage::removed(records, o, &members);
    let names = names(vault_path, &me, o, &rev.meta.recipients, records, &removed);
    let name = |fp: &str| show_name(&names, fp);
    let signed = rev.signed_as();
    let attribution = try_or_die(salvage::attribute(
        &signed, records, &me, ev, &removed, &name,
    ));
    let group_removed = salvage::group_removed(records);
    let (shown, foreign) = try_or_die(salvage::values(
        &rev,
        &me,
        &removed,
        &group_removed,
        o,
        attribution.identity == Identity::Unknown,
    ));
    let group_listed = rev
        .meta
        .groups
        .iter()
        .flat_map(|(g, ks)| ks.iter().map(move |k| (k, g)))
        .filter(|(k, g)| {
            !removed.contains(*k) && group_removed.get(*g).is_some_and(|s| s.contains(*k))
        })
        .map(|(k, g)| (k.clone(), g.clone()))
        .collect();
    Read {
        signer_recipient: signed.recipient,
        declared_signer: signed.signer,
        members,
        removed,
        names,
        attribution,
        shown,
        foreign,
        retiring: None,
        left: None,
        group_listed,
    }
}

/// [`read_revision`] of a 3.x revision (SPEC.md, M10): decrypted with the
/// retiring key only, its signer attributed only through the old verifying
/// key of a statement in `migrated` and the verified pair of its new key.
fn read_legacy_revision(
    vault_path: &str,
    commit: &str,
    bytes: &[u8],
    me: &Member,
    o: &Opened,
    records: &PqTrust,
    ev: &Evidence,
) -> Read {
    let Some(retiring) = try_or_die(murk_cli::retiring_identity()) else {
        die(
            &format_args!(
                "{vault_path} at commit {} is a 3.x revision of the vault. Read it with `murk salvage REV --retiring-key FILE`, giving the legacy key you handed over from",
                &commit[..12]
            ),
            1,
        );
    };
    let rev = try_or_die(salvage::read_legacy(commit, bytes, &o.file, me, &retiring));
    let members = rev.members();
    let removed = salvage::removed(records, o, &members);
    let names = names(vault_path, me, o, &rev.names(), records, &removed);
    let name = |fp: &str| show_name(&names, fp);
    let (attribution, signer_recipient, declared_signer) = match rev.signed_as() {
        Some(signed) => (
            try_or_die(salvage::attribute(
                &signed, records, me, ev, &removed, &name,
            )),
            signed.recipient,
            signed.signer,
        ),
        None if matches!(ev, Evidence::Unattributed) => (
            Attribution {
                identity: Identity::Unknown,
                notes: Vec::new(),
            },
            rev.signer
                .clone()
                .unwrap_or_else(|| "nobody (unsigned)".into()),
            "none".into(),
        ),
        None => die(
            &format_args!(
                "the 3.x revision at commit {} is {}, and no statement in this vault's move hands over its signer's key, so no pair attributes it. Read it with --unattributed, which checks only its integrity. Nothing was shown",
                &commit[..12],
                rev.signer.as_deref().map_or_else(
                    || "unsigned".to_string(),
                    |s| format!("signed by {}", murk_cli::terminal_text(s, false))
                )
            ),
            1,
        ),
    };
    let shown = salvage::legacy_values(&rev, Some(o));
    Read {
        signer_recipient,
        declared_signer,
        members,
        removed,
        names,
        attribution,
        shown,
        foreign: Vec::new(),
        retiring: murk_cli::retiring_key_path(),
        left: None,
        group_listed: Vec::new(),
    }
}

/// The legacy key this run uses when it is one (`MURK_KEY` or the key file
/// hold a 3.x key, not a post-quantum one), refused when it is an agent
/// grant's. `None` for any other key, which [`operator_key`] judges.
fn legacy_operator(vault_path: &str, what: &str) -> Option<murk_cli::crypto::MurkIdentity> {
    let key = try_or_die(murk_cli::resolve_key_for_vault(vault_path));
    let text = key.expose_secret();
    if vault4::seed_from_key_text(text).is_ok() {
        return None;
    }
    if grant::is_grant_key_text(text) {
        die(
            &format_args!(
                "{what} needs an operator key: an agent grant key is read-only and opens no revision. Nothing was shown or changed"
            ),
            1,
        );
    }
    murk_cli::crypto::parse_identity(text).ok()
}

/// Read the revision at `commit` with `key`, the legacy key of a member who
/// left before the move (SPEC.md, M10): no statement in `migrated` hands it
/// over. The key opens nothing of the 4.0 vault, so the current vault at `P`
/// is checked by its header (its signature verifies under the key its own
/// bindings declare for its signer: the file is intact, whoever signed it)
/// and, where this machine holds records for the id, by the identity gate
/// and rule 10 as a load checks them, all of it writing nothing. Only
/// `--unattributed` shows values: no signer is attributed through the move
/// record, so no pair can attribute one.
fn read_as_left(
    a: &Salvaging<'_>,
    vault_path: &str,
    commit: &str,
    key: &murk_cli::crypto::MurkIdentity,
) -> Read {
    let short = &commit[..12];
    let me = key.pubkey_string().unwrap_or_else(|e| die(&e, 1));
    let shown_key = murk_cli::truncate_pubkey(&me);
    if a.pair.is_some() || a.bundle.is_some() {
        die(
            &format_args!(
                "your key ({shown_key}) handed over to no key of this vault, so murk names no signer through its move record and no pair attributes a 3.x signer. Read the revision with --unattributed, which checks only its integrity. Nothing was shown"
            ),
            1,
        );
    }
    if murk_cli::retiring_key_path().is_some() {
        die(
            &format_args!(
                "--retiring-key reads a revision with the legacy key you handed over from, next to your post-quantum key. This run's key ({shown_key}) is itself a legacy key: run without --retiring-key. Nothing was shown"
            ),
            1,
        );
    }
    let path = Path::new(vault_path);
    let pre = vault4::preflight_unrecorded(path).unwrap_or_else(|e| {
        die(
            &format_args!(
                "the current vault at {} does not pass its checks, so murk salvage does not run: {e}",
                path.display()
            ),
            1,
        )
    });
    if let Err(e) = pre.refuse_listed_removed(path) {
        die(
            &format_args!(
                "the current vault at {} does not pass its checks, so murk salvage does not run: {e}",
                path.display()
            ),
            1,
        );
    }
    let bytes = try_or_die(salvage::revision_bytes(commit, vault_path));
    if salvage::is_pq_revision(&bytes) {
        die(
            &format_args!(
                "{vault_path} at commit {short} is a post-quantum revision, and your legacy key ({shown_key}) opens nothing of it. Nothing was shown"
            ),
            1,
        );
    }
    let rev = try_or_die(salvage::read_left(commit, &bytes, pre.file(), key));
    let signer = rev.signer.clone();
    if !a.unattributed {
        die(
            &format_args!(
                "the 3.x revision at commit {short} is {}, and your key ({shown_key}) handed over to no key of this vault, so murk names no signer through its move record. Read it with --unattributed, which checks only its integrity. Nothing was shown",
                signer.as_deref().map_or_else(
                    || "unsigned".to_string(),
                    |s| format!("signed by {}", murk_cli::terminal_text(s, false))
                )
            ),
            1,
        );
    }
    let shown = salvage::legacy_values(&rev, None);
    Read {
        signer_recipient: signer.unwrap_or_else(|| "nobody (unsigned)".into()),
        declared_signer: "none".into(),
        members: rev.members(),
        removed: BTreeSet::new(),
        names: rev.names(),
        attribution: Attribution {
            identity: Identity::Unknown,
            notes: Vec::new(),
        },
        shown,
        foreign: Vec::new(),
        retiring: None,
        left: Some(shown_key),
        group_listed: Vec::new(),
    }
}

/// The display form of recipient `fp`: its name, escaped, else its short
/// fingerprint.
fn show_name(names: &BTreeMap<String, String>, fp: &str) -> String {
    names.get(fp).map_or_else(
        || salvage::short(fp),
        |n| murk_cli::terminal_text(n, false).into_owned(),
    )
}

/// `murk salvage REV` (SPEC.md, Salvaging a revision from before a revoke).
pub(crate) fn salvage(a: &Salvaging<'_>, vault_path: &str) {
    const WHAT: &str = "murk salvage";
    refuse_strict(WHAT);
    let Some(tty) = super::pq_members::open_tty() else {
        die(
            &"murk salvage asks at a terminal, and there is none here: it never shows values unattended. Nothing was shown",
            1,
        );
    };
    let commit = try_or_die(salvage::commit_id(a.rev, vault_path));
    let (r, ev) = match legacy_operator(vault_path, WHAT) {
        Some(key) => (
            read_as_left(a, vault_path, &commit, &key),
            Evidence::Unattributed,
        ),
        None => {
            let (o, records) = current_vault(vault_path, WHAT);
            let ev = evidence(a.pair, a.bundle, a.unattributed);
            let r = read_revision(vault_path, &commit, &o, &records, &ev, WHAT);
            (r, ev)
        }
    };
    let name = |fp: &str| show_name(&r.names, fp);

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
    if std::io::BufReader::new(&tty).read_line(&mut line).is_err() || line.trim() != short {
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
                    "replay": (s.owed && r.left.is_none())
                        .then(|| salvage::replay(s, &commit, vault_path, &ev, r.retiring.as_deref()))
                        .filter(|argv| salvage::unprintable(argv).is_none()),
                })
            })
            .collect();
        let doc = serde_json::json!({
            "salvage": true,
            "commit": commit,
            "vault": vault_path,
            "signer": {
                "name": r.names.get(&r.signer_recipient),
                "recipient": r.signer_recipient,
                "signer": r.declared_signer,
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
            salvage::Current::NotCompared => "not compared: this key cannot read the current vault",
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
        if s.owed && r.left.is_none() {
            let argv = salvage::replay(s, &commit, vault_path, &ev, r.retiring.as_deref());
            match salvage::unprintable(&argv) {
                None => println!("    {}", salvage::replay_line(&argv)),
                Some(arg) => println!(
                    "    (no murk add command: its argument {} holds a control character, so it would not replay as printed; use a path without one and run murk salvage again)",
                    murk_cli::terminal_text(arg, false)
                ),
            }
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
    } else if r.left.is_none()
        && r.shown.iter().any(|s| s.owed)
        && matches!(&ev, Evidence::Bundle { file, .. } if file == "-")
    {
        eprintln!(
            "  {} each command above names the bundle as {}: `murk add` reads the value from stdin, so save the bundle to a file and put its path there",
            "note".dimmed(),
            salvage::BUNDLE_FILE
        );
    } else if r.left.is_some() {
        eprintln!(
            "  {} this key is not a member of the post-quantum vault, so it cannot add these values again: rotate each at its source, and give the new value to a member to add",
            "note".dimmed()
        );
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
    let signer_r = r.signer_recipient.clone();
    let listed: Vec<String> = r
        .members
        .iter()
        .filter(|k| r.removed.contains(*k))
        .map(|k| format!("{} (recipient {k})", name(k)))
        .collect();
    let in_groups: Vec<String> = r
        .group_listed
        .iter()
        .map(|(k, g)| format!("{} (recipient {k}) the key of group {}", name(k), t(g)))
        .collect();
    let gives = |lead: &str| {
        format!(
            "{lead} gives {}, from which this machine removed them.\n",
            in_groups.join(", and ")
        )
    };
    let mut text = String::new();
    if listed.is_empty() && in_groups.is_empty() {
        text.push_str(&format!(
            "SALVAGE. murk salvage reads {} at commit {short}… ({}) without loading it.\nIt lists no member removed from this vault on this machine.\n",
            t(vault_path),
            t(rev)
        ));
    } else if listed.is_empty() {
        text.push_str(&format!(
            "SALVAGE. murk salvage reads {} at commit {short}… ({}), which this machine refuses to load,\n{}",
            t(vault_path),
            t(rev),
            gives("because it")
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
        if !in_groups.is_empty() {
            text.push_str(&gives("It also"));
        }
    }
    if let Some(file) = &r.retiring {
        text.push_str(&format!(
            "It is a 3.x revision of this vault, read with the retiring key in {}. Every value of a 3.x revision owes a rotation: legacy keys are not post-quantum.\n",
            t(file)
        ));
    }
    if let Some(key) = &r.left {
        text.push_str(&format!(
            "Your key ({key}) is a legacy key that handed over to no key of this vault: it is not a member of the post-quantum vault. murk opens only what this key's own 3.x wraps in the revision open, and names no signer through the vault's move record.\nThe current vault at {} was checked for integrity only: its signature verifies under the key its own bindings name for its signer. That proves the file is intact, not who signed it.\n",
            t(vault_path)
        ));
    }
    let signer_name = name(&signer_r);
    text.push_str(&format!(
        "Signer: {signer_name}, recipient {signer_r}, signer {}.\n",
        r.declared_signer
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
    if s.bundle.is_some_and(|b| b == "-") {
        die(
            &format_args!(
                "{WHAT} reads the value from stdin, so it cannot read a bundle there too: save the bundle to a file and pass --bundle FILE. Nothing was changed"
            ),
            1,
        );
    }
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
