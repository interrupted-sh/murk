// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The commands that change who is in a post-quantum (format 4.0) vault and
//! whose pair counts: `circle authorize`, `group create`, `group add
//! --member`, `group confirm`, and `murk trust --unverify` (SPEC.md,
//! Authorizing a member, Signer registry in a 4.0 vault, and Verified
//! pairs).
//!
//! Every question that compares a pair reads its answer from the terminal
//! (`/dev/tty`, or the Windows console), never from stdin, and is asked only
//! outside agent context and `MURK_STRICT`, without `--yes` ([`compare`]).
//! Only a yes there sets a pair's verified flag.

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::Path;

use colored::Colorize;
use murk_cli::pq::Fingerprint;
use murk_cli::pqtrust::{self, PqTrust};
use murk_cli::vault4::bundle::{self, Bundle};
use murk_cli::vault4::{self, Changes, Confirmation, Member, Opened, members, registry};

use super::*;

/// Whether a verification question can be asked: a terminal this process
/// can open ([`open_tty`]), outside agent context and `MURK_STRICT`.
pub(crate) fn can_ask() -> bool {
    !murk_cli::hardening::strict_mode() && open_tty().is_some()
}

/// The controlling terminal, opened for one question: `/dev/tty`.
#[cfg(not(windows))]
pub(crate) type Tty = std::fs::File;

/// The controlling terminal, opened for one question: the console.
#[cfg(windows)]
pub(crate) type Tty = murk_cli::console::Console;

/// Open the controlling terminal: `/dev/tty`, or on Windows the console
/// (`CONIN$` and `CONOUT$`). Either reaches the person at the terminal even
/// when stdin and stdout are redirected. `None` without one.
pub(crate) fn open_tty() -> Option<Tty> {
    #[cfg(not(windows))]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()
    }
    #[cfg(windows)]
    {
        murk_cli::console::Console::open()
    }
}

/// The place decision's question at the terminal (SPEC.md rule 7, The place
/// decision): never when the command was given `--yes` (`yes`) or without a
/// terminal (agent context and `MURK_STRICT` are refused before it is
/// asked). Reads the answer from the terminal ([`open_tty`]), never from
/// stdin.
pub(crate) fn install_place_decider(yes: bool) {
    vault4::places::set_decider(move |q| {
        use vault4::places::Answer;
        if yes {
            return Answer::CannotAsk;
        }
        let Some(mut tty) = open_tty() else {
            return Answer::CannotAsk;
        };
        let t = |s: &str| murk_cli::terminal_text(s, false).into_owned();
        let mut text = format!(
            "{} is a new place for vault {} on this machine, and {}.\n  known places:\n",
            t(&q.path),
            q.vault_id,
            t(&q.reason)
        );
        for (place, exists) in &q.known {
            text.push_str(&format!(
                "    {}{}\n",
                t(place),
                if *exists { "" } else { " (missing)" }
            ));
        }
        text.push_str(&format!("  counter {}\n", q.counter));
        for (b, n) in &q.marks {
            text.push_str(&format!("  branch {} marked at {n}\n", t(b)));
        }
        text.push_str("  if it is the same vault, this command will:\n");
        for c in &q.changes {
            text.push_str(&format!("    {}\n", t(c)));
        }
        text.push_str(&format!(
            "Is {} the same vault as the one known at these places, or a different vault that carries the same id? [same/different]: ",
            t(&q.path)
        ));
        if write!(tty, "{text}").and_then(|()| tty.flush()).is_err() {
            return Answer::CannotAsk;
        }
        let mut line = String::new();
        if std::io::BufReader::new(&tty).read_line(&mut line).is_err() {
            return Answer::CannotAsk;
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "same" | "s" => Answer::Same,
            _ => Answer::Different,
        }
    });
}

/// Show the full pair of `who` and ask, at the terminal, whether it matches
/// what the person gave out of band. `None` when the question cannot be
/// asked ([`can_ask`]); stdin never answers it.
pub(crate) fn compare(who: &str, recipient: &str, signer: &str) -> Option<bool> {
    if murk_cli::hardening::strict_mode() {
        return None;
    }
    let mut tty = open_tty()?;
    eprintln!("  {who}\n    recipient {recipient}\n    signer {signer}");
    write!(
        tty,
        "Does this pair match what {who} gave you out of band? [y/N]: "
    )
    .ok()?;
    tty.flush().ok()?;
    let mut line = String::new();
    std::io::BufReader::new(&tty).read_line(&mut line).ok()?;
    Some(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// How a recording command left a member's pair that is not verified here.
#[derive(Clone, Copy)]
enum Unverified {
    /// The command recorded the pair (unverified).
    Recorded,
    /// The command recorded nothing new: the pair stays as this machine
    /// held it, unverified.
    Kept,
    /// The command recorded nothing, and this machine holds no pair for
    /// the member.
    NotConfirmed,
}

/// The note a recording command prints for a pair it leaves unverified
/// (SPEC.md, Verified pairs).
fn unverified_note(name: &str, how: Unverified) {
    let text = match how {
        Unverified::Recorded => format!(
            "recorded {name}'s pair unverified: run without --yes at a terminal to verify it"
        ),
        Unverified::Kept => {
            format!("kept {name}'s pair unverified: run without --yes at a terminal to verify it")
        }
        Unverified::NotConfirmed => format!(
            "{name}'s pair is not confirmed on this machine: run without --yes at a terminal, or pass --pair, to confirm it"
        ),
    };
    eprintln!("  {}", text.dimmed());
}

/// `--pair R S`: two full fingerprints.
pub(crate) fn typed_pair(pair: Option<&Vec<String>>) -> Option<(String, String)> {
    let p = pair?;
    Some((pair_fingerprint(&p[0]), pair_fingerprint(&p[1])))
}

/// One fingerprint `t` of a `--pair`, which must be a full fingerprint as
/// murk writes it; otherwise exits.
pub(crate) fn pair_fingerprint(t: &str) -> String {
    t.parse::<Fingerprint>()
        .ok()
        .map(|f| f.to_string())
        .filter(|f| f == t)
        .unwrap_or_else(|| {
            die(
                &format_args!(
                    "--pair takes a full recipient fingerprint and a full signer fingerprint (SHA256:…, 43 characters each), not {}",
                    murk_cli::terminal_text(&murk_cli::truncate_pubkey(t), false)
                ),
                1,
            )
        })
}

fn read_bundle(source: Option<&String>) -> Option<Bundle> {
    source.map(|s| try_or_die(bundle::read(s)))
}

fn fp_text(fp: &[u8; 32]) -> String {
    Fingerprint::from_bytes(*fp).to_string()
}

fn records(vault_path: &str, o: &Opened) -> Option<PqTrust> {
    try_or_die(pqtrust::read(vault_path, &o.file.body.vault_id))
}

fn lock(vault_path: &str) -> murk_cli::vault::VaultLock {
    try_or_die(murk_cli::vault::lock(Path::new(vault_path)).map_err(murk_cli::MurkError::Vault))
}

fn open(vault_path: &str) -> (Member, Opened) {
    super::pq::open_vault(vault_path)
}

/// The message of a key that is not a bundle (SPEC.md, Post-quantum only).
fn not_a_bundle(key: &str) -> String {
    let kind = vault4::check::key_kind(key);
    let what = if key.starts_with("age1pq1") {
        "A bare post-quantum key is not enough: it does not carry the signing key.".to_string()
    } else {
        let mut k = kind.to_string();
        if let Some(c) = k.get_mut(..1) {
            c.make_ascii_uppercase();
        }
        format!("{k} is not post-quantum.")
    };
    format!(
        "this vault is post-quantum: it takes only post-quantum age keys, as a key bundle (`murk init --pq` prints one). {what}"
    )
}

/// The options of a command that records a pair.
pub(crate) struct Confirming<'a> {
    pub yes: bool,
    pub pair: Option<&'a Vec<String>>,
    pub bundle: Option<&'a String>,
}

/// `murk circle authorize <bundle>` on a post-quantum vault, in the steps of
/// SPEC.md, Authorizing a member.
#[allow(clippy::too_many_lines)] // one step per step of SPEC.md
pub(crate) fn authorize(
    key: &str,
    name: Option<&str>,
    group: Option<&str>,
    how: &Confirming<'_>,
    vault_path: &str,
) {
    if !bundle::is_bundle(key) {
        die(&not_a_bundle(key), 1);
    }
    // Step 1: the bundle's self-signature.
    let b = try_or_die(bundle::parse(key));
    let typed = typed_pair(how.pair);
    if let Some(other) = read_bundle(how.bundle)
        && (other.recipient != b.recipient || other.verifying_key != b.verifying_key)
    {
        die(
            &"the bundle given with --bundle is not the one being authorized: nothing was written",
            1,
        );
    }
    let (r, s) = (b.recipient_fp().to_string(), b.signer_fp().to_string());
    if let Some((tr, ts)) = &typed
        && (*tr != r || *ts != s)
    {
        die(
            &format_args!(
                "--pair {tr} {ts} is not the bundle's pair (recipient {r}, signer {s}): nothing was written"
            ),
            1,
        );
    }
    let _lock = lock(vault_path);
    let (me, o) = open(vault_path);
    let rec = records(vault_path, &o);
    let fp = *b.recipient_fp().as_bytes();
    let label = name.map_or_else(|| b.recipient_fp().short(), str::to_string);
    if o.header.lists(&fp) {
        die(
            &format_args!("{label} (recipient {r}) is already a member of this vault"),
            1,
        );
    }
    // Step 2: a grant, current or revoked here.
    let revoked = o.meta.revoked_grants.contains_key(&r)
        || rec
            .as_ref()
            .is_some_and(|x| x.grants.contains(&r) || x.revoked_grants_seen.contains_key(&r));
    if o.header.grants.contains(&fp) || revoked {
        die(
            &format_args!(
                "recipient {r} is an agent grant key of this vault, current or revoked on this machine; an agent grant never becomes a member"
            ),
            1,
        );
    }
    // Step 3: one signer fingerprint never pairs with two recipients.
    let in_vault =
        o.file.body.bindings.iter().find(|(k, vk)| {
            **k != r && murk_cli::pq::signer_fingerprint(&decode(vk)).to_string() == s
        });
    let pinned_other = rec
        .as_ref()
        .and_then(|x| x.pair_with_signer(&s))
        .filter(|p| p.recipient != r);
    if let Some(other) = in_vault
        .map(|(k, _)| k.clone())
        .or_else(|| pinned_other.map(|p| p.recipient.clone()))
    {
        die(
            &format_args!(
                "signer {s} is paired with another recipient ({other}) here. One signing key never speaks for two recipients: nothing was written"
            ),
            1,
        );
    }
    // Step 4: a recipient has one verifying key.
    let held = rec.as_ref().and_then(|x| x.pair_of(&r)).cloned();
    if let Some(p) = &held
        && p.signer != s
    {
        die(
            &format_args!(
                "this machine pins recipient {r} to signer {}, not {s}. A pinned pair is never replaced: the way out is a new key for that member",
                p.signer
            ),
            1,
        );
    }
    // Step 5: a key recorded as removed is added back.
    let readd = rec.as_ref().is_some_and(|x| x.is_removed(&r));
    // Steps 6 and 7: the full pair, the comparison or --yes.
    eprintln!("{} authorize {label}", "◆".magenta());
    let reach = rec
        .as_ref()
        .and_then(|x| vault4::places::changes_reach(x, &o.place.place));
    if let Some(note) = &reach {
        eprintln!("  {}", murk_cli::terminal_text(note, false).yellow());
    }
    let asked = if how.yes || !can_ask() {
        eprintln!("  {label}\n    recipient {r}\n    signer {s}");
        None
    } else {
        compare(&label, &r, &s)
    };
    if asked == Some(false) {
        die(&"the pair was not confirmed: nothing was written", 1);
    }
    if let Some(p) = &held
        && let Some(adder) = &p.added_by
        && asked.is_none()
        && typed.is_none()
    {
        let by = o.meta.recipients.get(adder).map_or_else(
            || adder.clone(),
            |n| murk_cli::terminal_text(n, false).into_owned(),
        );
        die(
            &format_args!(
                "{label}'s signing key is held here on {by}'s word, so `--yes` cannot vouch for it. Check the pair with {label} and run the command without --yes, or pass --pair <recipient fingerprint> <signer fingerprint>"
            ),
            1,
        );
    }
    let verified = asked == Some(true);
    // Step 8.
    let mut changes = Changes::of(&o);
    changes.added.push((b.recipient.clone(), label.clone()));
    changes.keys.insert(r.clone(), b.verifying_key.clone());
    changes.confirm.push(Confirmation {
        recipient: r.clone(),
        signer: s,
        verified,
    });
    if readd {
        changes.readd.insert(r.clone());
    }
    if let Some(g) = group {
        let members = changes
            .groups
            .get_mut(g)
            .unwrap_or_else(|| die(&format_args!("group {} does not exist", g.bold()), 1));
        members.insert(r.clone());
    }
    try_or_die(vault4::save(Path::new(vault_path), &o, &me, &changes));
    eprintln!(
        "{} authorized {}{}",
        "◆".magenta(),
        label.bold(),
        if readd { " again" } else { "" }
    );
    if let Some(note) = &reach {
        eprintln!("  {}", murk_cli::terminal_text(note, false));
    }
    let stored_verified = verified || held.is_some_and(|p| p.verified);
    if !stored_verified {
        unverified_note(&label, Unverified::Recorded);
    }
}

fn decode(vk: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(vk)
        .unwrap_or_default()
}

/// `murk group create G`: the group with this member alone, and its
/// envelope.
pub(crate) fn group_create(name: &str, vault_path: &str) {
    try_or_die(members::check_group_name(name));
    let _lock = lock(vault_path);
    let (me, o) = open(vault_path);
    if o.meta.groups.contains_key(name) {
        die(&format_args!("group {} already exists", name.bold()), 1);
    }
    let mut changes = Changes::of(&o);
    changes
        .groups
        .insert(name.to_string(), BTreeSet::from([fp_text(&me.fp)]));
    try_or_die(vault4::save(Path::new(vault_path), &o, &me, &changes));
    eprintln!("{} created group {}", "◆".magenta(), name.bold());
}

/// What confirming one member's pair came to.
struct Checked {
    confirmation: Option<Confirmation>,
    key: Option<Vec<u8>>,
    /// Whether the pair is verified on this machine after the command.
    verified: bool,
    /// The person answered no to the comparison.
    declined: bool,
}

/// Confirm the pair of member `fp` of `o` as `how` says (SPEC.md,
/// Independent confirmation and Verified pairs): the interactive comparison
/// (or a typed `--pair`, or `--bundle`, compared at the terminal when it
/// can be) records the pair as independently confirmed, and only a yes at
/// the terminal verifies it. `--yes`, or no terminal, without `--pair`,
/// changes nothing. The verifying key comes from the vault's `bindings`,
/// the bundle, or a revision the member signed; with none, the command
/// refuses.
fn check_member(
    o: &Opened,
    vault_path: &str,
    rec: Option<&PqTrust>,
    fp: &[u8; 32],
    typed: Option<&(String, String)>,
    b: Option<&Bundle>,
    yes: bool,
    label: &str,
) -> Checked {
    let r = fp_text(fp);
    let held = rec.and_then(|x| x.pair_of(&r));
    let wanted = typed
        .map(|(_, s)| s.clone())
        .or_else(|| b.map(|b| b.signer_fp().to_string()));
    if let (Some((_, ts)), Some(vk)) = (typed, o.file.body.bindings.get(&r))
        && murk_cli::pq::signer_fingerprint(&decode(vk)).to_string() != *ts
    {
        die(
            &format_args!(
                "--pair does not match the pair this vault holds for {label}: nothing was written"
            ),
            1,
        );
    }
    let key = members::key_bytes(o, Path::new(vault_path), &r, wanted.as_deref(), b);
    // A typed --pair names the pair by its fingerprints, which is all the
    // trust file records: it needs no key bytes to be recorded, only to be
    // published.
    let s = match (&key, typed) {
        (Some(vk), _) => murk_cli::pq::signer_fingerprint(vk).to_string(),
        (None, Some((_, s))) => {
            eprintln!(
                "  {}",
                format!("no copy of {label}'s verifying key is available, so this save cannot publish the pair; the next save after the vault or {label}'s bundle carries it does")
                    .dimmed()
            );
            s.clone()
        }
        (None, None) if yes && b.is_none() => {
            return Checked {
                confirmation: None,
                key: None,
                verified: held.is_some_and(|p| p.verified),
                declined: false,
            };
        }
        (None, None) => die(
            &format_args!(
                "no copy of {label}'s verifying key is available. Ask {label} for their key bundle (`murk init --pq` prints it) and pass it with --bundle"
            ),
            1,
        ),
    };
    if let Some(p) = held
        && p.signer != s
    {
        die(
            &format_args!(
                "this machine pins {label} (recipient {r}) to signer {}, not {s}. A pinned pair is never replaced: nothing was written",
                p.signer
            ),
            1,
        );
    }
    let asked = if yes || !can_ask() {
        None
    } else {
        compare(label, &r, &s)
    };
    let confirmed = asked == Some(true) || (asked.is_none() && typed.is_some());
    let verified = asked == Some(true) || held.is_some_and(|p| p.verified);
    Checked {
        confirmation: confirmed.then(|| Confirmation {
            recipient: r,
            signer: s,
            verified: asked == Some(true),
        }),
        key,
        verified,
        declined: asked == Some(false),
    }
}

/// A `--pair` given with `--bundle` must name the bundle's pair (SPEC.md,
/// Verified pairs), whoever the command then confirms.
fn pair_matches_bundle(typed: Option<&(String, String)>, b: Option<&Bundle>) {
    if let (Some((tr, ts)), Some(b)) = (typed, b)
        && (*tr != b.recipient_fp().to_string() || *ts != b.signer_fp().to_string())
    {
        die(
            &format_args!(
                "--pair {tr} {ts} is not the pair of the bundle given with --bundle (recipient {}, signer {}): nothing was written",
                b.recipient_fp(),
                b.signer_fp()
            ),
            1,
        );
    }
}

/// How a recording command left `recipient`'s unverified pair, given the
/// records after it ran: `recorded` when the command recorded the pair.
fn left_as(after: Option<&PqTrust>, recipient: &str, recorded: bool) -> Unverified {
    if recorded {
        Unverified::Recorded
    } else if after.is_some_and(|t| t.pair_of(recipient).is_some()) {
        Unverified::Kept
    } else {
        Unverified::NotConfirmed
    }
}

/// `murk group add G --member X` on a post-quantum vault: X joins G, G gets
/// a new key, and X's pair is confirmed as [`check_member`] says.
pub(crate) fn group_add(name: &str, member: &str, how: &Confirming<'_>, vault_path: &str) {
    let typed = typed_pair(how.pair);
    let b = read_bundle(how.bundle);
    pair_matches_bundle(typed.as_ref(), b.as_ref());
    let _lock = lock(vault_path);
    let (me, o) = open(vault_path);
    let fp = try_or_die(members::find(&o, member));
    let r = fp_text(&fp);
    let label = members::label(&o, &fp);
    let Some(group) = o.meta.groups.get(name) else {
        die(&format_args!("group {} does not exist", name.bold()), 1);
    };
    if !group.contains(&fp_text(&me.fp)) {
        die(
            &format_args!(
                "you are not a member of group {}, so you cannot give it the new key a new member needs",
                name.bold()
            ),
            1,
        );
    }
    if group.contains(&r) {
        eprintln!(
            "{} {label} is already in group {}",
            "◆".magenta(),
            name.bold()
        );
        return;
    }
    if typed.as_ref().is_some_and(|(tr, _)| *tr != r)
        || b.as_ref()
            .is_some_and(|b| b.recipient_fp().to_string() != r)
    {
        die(
            &format_args!(
                "--pair or --bundle names another recipient than {label}: nothing was written"
            ),
            1,
        );
    }
    let rec = records(vault_path, &o);
    let mut changes = Changes::of(&o);
    let mut note = None;
    if fp != me.fp {
        let checked = check_member(
            &o,
            vault_path,
            rec.as_ref(),
            &fp,
            typed.as_ref(),
            b.as_ref(),
            how.yes,
            &label,
        );
        if checked.declined {
            die(&"the pair was not confirmed: nothing was written", 1);
        }
        note = (!checked.verified).then_some(checked.confirmation.is_some());
        if let Some(c) = checked.confirmation {
            changes.confirm.push(c);
        }
        if let Some(vk) = checked.key {
            changes.keys.insert(r.clone(), vk);
        }
    }
    changes
        .groups
        .get_mut(name)
        .expect("the group exists")
        .insert(r.clone());
    try_or_die(vault4::save(Path::new(vault_path), &o, &me, &changes));
    eprintln!("{} added {label} to group {}", "◆".magenta(), name.bold());
    if let Some(recorded) = note {
        let after = records(vault_path, &o);
        unverified_note(&label, left_as(after.as_ref(), &r, recorded));
    }
}

/// `murk group confirm G`: the full pair of each member of G (or of the one
/// `--pair` or `--bundle` names), confirmed as [`check_member`] says; a
/// save publishes the pairs it confirmed (SPEC.md, Re-vouching after a
/// drop).
pub(crate) fn group_confirm(name: &str, how: &Confirming<'_>, vault_path: &str) {
    let typed = typed_pair(how.pair);
    let b = read_bundle(how.bundle);
    pair_matches_bundle(typed.as_ref(), b.as_ref());
    let _lock = lock(vault_path);
    let (me, o) = open(vault_path);
    let Some(group) = o.meta.groups.get(name) else {
        die(&format_args!("group {} does not exist", name.bold()), 1);
    };
    let only = typed
        .as_ref()
        .map(|(r, _)| r.clone())
        .or_else(|| b.as_ref().map(|b| b.recipient_fp().to_string()));
    if let Some(r) = &only
        && !group.contains(r)
    {
        die(
            &format_args!(
                "recipient {r} is not a member of group {}: nothing was written",
                name.bold()
            ),
            1,
        );
    }
    let rec = records(vault_path, &o);
    let mine = fp_text(&me.fp);
    let mut changes = Changes::of(&o);
    let mut unverified = Vec::new();
    for r in group {
        if *r == mine || only.as_ref().is_some_and(|x| x != r) {
            continue;
        }
        let fp = *r
            .parse::<Fingerprint>()
            .expect("a group member is a fingerprint")
            .as_bytes();
        let label = members::label(&o, &fp);
        let checked = check_member(
            &o,
            vault_path,
            rec.as_ref(),
            &fp,
            typed.as_ref(),
            b.as_ref(),
            how.yes,
            &label,
        );
        if !checked.verified {
            unverified.push((label, r.clone(), checked.confirmation.is_some()));
        }
        if let Some(c) = checked.confirmation {
            changes.confirm.push(c);
        }
        if let Some(vk) = checked.key {
            changes.keys.insert(r.clone(), vk);
        }
    }
    if changes.confirm.is_empty() {
        eprintln!(
            "{} no pair in group {} was confirmed; nothing was written",
            "◆".magenta(),
            name.bold()
        );
    } else {
        try_or_die(vault4::save(Path::new(vault_path), &o, &me, &changes));
        eprintln!(
            "{} confirmed {} pair{} in group {}",
            "◆".magenta(),
            changes.confirm.len(),
            if changes.confirm.len() == 1 { "" } else { "s" },
            name.bold()
        );
    }
    let after = records(vault_path, &o);
    for (label, r, recorded) in unverified {
        unverified_note(&label, left_as(after.as_ref(), &r, recorded));
    }
}

/// `murk trust --unverify <recipient fp>` (SPEC.md, A wrong verified pair):
/// clear the verified flag of the exact pair recorded for that recipient,
/// a removed member's included, after the comparison question at a
/// terminal. Refused where the question cannot be asked, in the loss state,
/// with no writable trust records, and for this run's own pair, which is
/// never stored as verified.
pub(crate) fn unverify(recipient: &str, vault_path: &str) {
    let path = Path::new(vault_path);
    let fp = recipient
        .parse::<Fingerprint>()
        .ok()
        .filter(|f| f.to_string() == recipient)
        .unwrap_or_else(|| {
            die(
                &"--unverify takes a full recipient fingerprint (SHA256:…, 43 characters)",
                1,
            )
        });
    if !can_ask() {
        die(
            &"murk trust --unverify asks at a terminal, outside agent context and MURK_STRICT: nothing was changed",
            1,
        );
    }
    let (v, _) = try_or_die(vault4::read(path));
    let id = v.body.vault_id.clone();
    try_or_die(pqtrust::write_guard(vault_path));
    let rec = try_or_die(pqtrust::read(vault_path, &id)).unwrap_or_else(|| {
        die(
            &"this machine has no trust records for this vault: nothing to clear",
            1,
        )
    });
    let me = super::pq::member_of(vault_path);
    let Some(p) = rec.pair_of(recipient).cloned() else {
        die(
            &format_args!("this machine records no pair for {recipient}"),
            1,
        );
    };
    // The own pair: the one this run's key derives, unless that key is
    // removed or pending removal here.
    let own = fp == me.recipient_fp()
        && p.signer == me.signer_fp().to_string()
        && !rec.is_removed(recipient);
    if own {
        die(
            &"this is your own current pair: it is derived from your key on each run and never stored as verified, so there is nothing to clear",
            1,
        );
    }
    match compare(recipient, &p.recipient, &p.signer) {
        Some(true) => {}
        _ => die(&"not confirmed: nothing was changed", 1),
    }
    let _lock = lock(vault_path);
    // `--unverify` clears one flag and changes nothing else (SPEC.md,
    // Verified pairs): it never lists the place.
    let at = pqtrust::At::Unlisted;
    try_or_die(pqtrust::update(vault_path, &id, "unverify", at, |txn| {
        if !registry::set_verified(txn, &p.recipient, &p.signer, false) {
            return Err(format!(
                "this machine no longer records the pair of {recipient}"
            ));
        }
        Ok(())
    }));
    eprintln!(
        "{} cleared the verified flag of {recipient}'s pair; it stays recorded",
        "◆".magenta()
    );
}

/// The options of `murk circle revoke` on a post-quantum vault.
pub(crate) struct Revoking<'a> {
    pub yes: bool,
    pub delete_groups: &'a [String],
    pub allow_orphan: bool,
}

/// Record the load of `o`, opened with [`super::pq::open_deferred`] once the
/// command's own refusals passed, then save `changes`.
fn save_recorded(vault_path: &str, me: &Member, o: &Opened, changes: &Changes) {
    super::pq::record_open(vault_path, me, o);
    try_or_die(vault4::save(Path::new(vault_path), o, me, changes));
}

/// The labels of the members of `group` other than `except`, for a message.
fn others(o: &Opened, group: &BTreeSet<String>, except: &[&str]) -> String {
    let names: Vec<String> = group
        .iter()
        .filter(|k| !except.contains(&k.as_str()))
        .map(|k| match k.parse::<Fingerprint>() {
            Ok(f) => members::label(o, f.as_bytes()),
            Err(_) => k.clone(),
        })
        .collect();
    if names.is_empty() {
        "no other member".into()
    } else {
        names.join(", ")
    }
}

/// Mark the schema entries of `keys` `revoked_at`: the removed member could
/// read their values, which now owe a rotation at their source.
fn mark_owed(changes: &mut Changes, keys: &BTreeSet<String>) {
    let now = murk_cli::time::UtcTime::now().format();
    for k in keys {
        if let Some(e) = changes.schema.get_mut(k) {
            e.revoked_at = Some(now.clone());
        }
    }
}

/// `murk circle revoke R` on a post-quantum vault (SPEC.md, Membership
/// changes): `R` leaves the vault, `shared` and every group that held `R`
/// get a new key made by this member, `R`'s private values and every grant
/// whose anchors trust `R` go, and every value `R` could read is marked
/// `revoked_at`. A group this member cannot open is refused unless
/// `--delete-groups` names it; a group whose only member is `R` is refused
/// unless `--allow-orphan`. Both delete the group and its values. This
/// machine records the removal (rule 12) whatever it held for `R` before.
#[allow(clippy::too_many_lines)] // one step per rule of a revoke
pub(crate) fn revoke(who: &str, how: &Revoking<'_>, vault_path: &str) {
    let _lock = lock(vault_path);
    let (me, o) = super::pq::open_deferred(vault_path);
    let fp = try_or_die(members::find(&o, who));
    let r = fp_text(&fp);
    let label = members::label(&o, &fp);
    let mine = fp_text(&me.fp);
    if fp == me.fp {
        die(
            &format_args!(
                "you can't revoke your own key — ask another member to run `murk circle revoke {r}`"
            ),
            1,
        );
    }
    for g in how.delete_groups {
        if !o.meta.groups.get(g).is_some_and(|m| m.contains(&r)) {
            die(
                &format_args!(
                    "--delete-groups {}: {label} is not a member of that group; it takes only groups that hold the revoked member. Nothing was written",
                    g.bold()
                ),
                1,
            );
        }
    }
    let rec = records(vault_path, &o);
    let mut changes = Changes::of(&o);
    changes.revoked.insert(r.clone());
    let mut deleted: Vec<String> = Vec::new();
    let mut orphaned: Vec<String> = Vec::new();
    let mut outside: Vec<String> = Vec::new();
    for (g, members) in &o.meta.groups {
        if !members.contains(&r) {
            continue;
        }
        let only_r = members.iter().all(|k| *k == r);
        if how.delete_groups.contains(g) {
            deleted.push(g.clone());
        } else if only_r {
            if how.allow_orphan {
                deleted.push(g.clone());
            } else {
                orphaned.push(g.clone());
            }
        } else if !members.contains(&mine) {
            outside.push(g.clone());
        } else {
            changes
                .groups
                .get_mut(g)
                .expect("a group of the meta")
                .remove(&r);
        }
    }
    if !orphaned.is_empty() {
        let mut msg = format!(
            "refusing to revoke {label}: {} would have no member left",
            orphaned
                .iter()
                .map(|g| format!("group {g}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        msg.push_str("\nto keep the values, a member of the group adds another member first: `murk group add GROUP --member KEY`");
        msg.push_str("\nto revoke anyway, pass --allow-orphan: murk then deletes the group and its values and marks them owed a rotation");
        die(&msg, 1);
    }
    if !outside.is_empty() {
        let lines: Vec<String> = outside
            .iter()
            .map(|g| {
                format!(
                    "you are not a member of group {g}, so you cannot give it a new key without {r}. Ask a member of {g} ({}) to run `murk group rm {g} --member {r}` first, or to run the revoke. If no member of {g} can, run `murk circle revoke {r} --delete-groups {g}` to delete {g} and its values",
                    others(&o, &o.meta.groups[g], &[r.as_str()])
                )
            })
            .collect();
        die(&lines.join("\n"), 1);
    }

    // Every value the removed member could read owes a rotation: the shared
    // values, and the values of every group that held them.
    let held: BTreeSet<&String> = o
        .meta
        .groups
        .iter()
        .filter(|(_, m)| m.contains(&r))
        .map(|(g, _)| g)
        .collect();
    let mut owed: BTreeSet<String> = BTreeSet::new();
    let mut lost: Vec<(String, String)> = Vec::new();
    for (k, e) in &o.file.body.secrets {
        if !e.shared.is_empty() || e.grouped.keys().any(|g| held.contains(g)) {
            owed.insert(k.clone());
        }
        for g in e.grouped.keys().filter(|g| deleted.contains(g)) {
            lost.push((g.clone(), k.clone()));
        }
    }
    if !deleted.is_empty() {
        eprintln!(
            "{} revoking {label} deletes {}, with every value it holds:",
            "◆".magenta(),
            deleted
                .iter()
                .map(|g| format!("group {}", g.bold()))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for (g, k) in &lost {
            eprintln!(
                "  {} {} {}",
                "▸".dimmed(),
                k.bold(),
                format!("({g})").dimmed()
            );
        }
        if !how.yes && how.delete_groups.iter().any(|g| deleted.contains(g)) {
            if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                die(
                    &"murk circle revoke --delete-groups needs confirmation\nreview the values above, then rerun with --yes",
                    1,
                );
            }
            if !confirm("Delete these groups and their values?") {
                die(&"aborted: nothing was written", 1);
            }
        }
        for g in &deleted {
            changes.groups.remove(g);
            for values in changes.grouped.values_mut() {
                values.remove(g);
            }
        }
    }

    // Grants that trust the removed member: an anchor that names them, or a
    // pair this machine holds on their word. A grant with no anchor recorded
    // trusts an unknown set, so it goes with any member's removal.
    let vouched: BTreeSet<String> = rec
        .as_ref()
        .map(|x| {
            x.pairs
                .iter()
                .filter(|p| p.added_by.as_deref() == Some(r.as_str()))
                .map(|p| p.recipient.clone())
                .collect()
        })
        .unwrap_or_default();
    for (name, g) in &o.meta.grants {
        let trusts_r = g.anchors.is_empty()
            || g.anchors.iter().any(|a| {
                a.split_whitespace()
                    .nth(1)
                    .is_some_and(|k| k == r || vouched.contains(k))
            });
        if trusts_r {
            changes.revoke_grants.insert(name.clone());
            owed.extend(g.scope.iter().cloned());
        }
    }
    // A grant whose key file in this machine's own slot trusts the removed
    // member goes too, even when its recorded anchors were trimmed.
    for name in super::pq_grants::slot_trusts(&o, vault_path, &r) {
        if let Some(g) = o.meta.grants.get(&name) {
            owed.extend(g.scope.iter().cloned());
        }
        changes.revoke_grants.insert(name);
    }
    // The pair the removed member signed under, to take out of every
    // `MURK_TRUSTED_SIGNERS` that names it.
    let entry = o
        .file
        .body
        .bindings
        .get(&r)
        .map(|vk| murk_cli::pq::signer_fingerprint(&decode(vk)).to_string())
        .or_else(|| {
            rec.as_ref()
                .and_then(|x| x.pair_of(&r))
                .map(|p| p.signer.clone())
        })
        .map(|s| format!("pq {r} {s}"));
    mark_owed(&mut changes, &owed);
    save_recorded(vault_path, &me, &o, &changes);
    eprintln!("{} revoked {label}", "◆".magenta());
    for name in &changes.revoke_grants {
        eprintln!(
            "{} revoked agent grant {}: it trusted {label}",
            "◆".magenta(),
            name.bold()
        );
    }
    if !changes.revoke_grants.is_empty() {
        for path in super::pq_grants::delete_slot_files(&changes.revoke_grants, vault_path) {
            eprintln!("  {}", format!("deleted its key file {path}").dimmed());
        }
        eprintln!(
            "  {}",
            "delete every other copy of those key files (one written with --out, one on an agent host or another operator's machine): a copy still trusts the revoked key. Then mint each grant again with `murk agent grant`".dimmed()
        );
    }
    if let Some(entry) = &entry {
        eprintln!(
            "  {}",
            format!("remove {entry} from MURK_TRUSTED_SIGNERS in CI and anywhere else it is set")
                .dimmed()
        );
    }
    if !owed.is_empty() {
        eprintln!(
            "{} {label} could read {} value{} — rotate each at its source:",
            "⚠".yellow(),
            owed.len(),
            if owed.len() == 1 { "" } else { "s" }
        );
        for k in &owed {
            eprintln!("  {} {}", "▸".dimmed(), k.bold());
        }
    }
}

/// `murk group rm G --member X` on a post-quantum vault: X leaves G, and G
/// gets a new key made by this member, who must be in G and stay in it
/// (SPEC.md, Leaving a group). Every value of G is marked `revoked_at`: X
/// could read it. Without `--member`, a member of G deletes the group, which
/// must hold no value.
pub(crate) fn group_rm(name: &str, member: Option<&str>, vault_path: &str) {
    let _lock = lock(vault_path);
    let (me, o) = super::pq::open_deferred(vault_path);
    let mine = fp_text(&me.fp);
    let Some(group) = o.meta.groups.get(name) else {
        die(&format_args!("group {} does not exist", name.bold()), 1);
    };
    let mut changes = Changes::of(&o);
    let Some(member) = member else {
        if !group.contains(&mine) {
            die(
                &format_args!("you must be a member of group {} to delete it", name.bold()),
                1,
            );
        }
        let held: Vec<&String> = o
            .file
            .body
            .secrets
            .iter()
            .filter(|(_, e)| e.grouped.contains_key(name))
            .map(|(k, _)| k)
            .collect();
        if !held.is_empty() {
            die(
                &format_args!(
                    "group {} still holds {} value(s) ({}): remove them first",
                    name.bold(),
                    held.len(),
                    held.iter()
                        .map(|k| k.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                1,
            );
        }
        changes.groups.remove(name);
        save_recorded(vault_path, &me, &o, &changes);
        eprintln!("{} deleted group {}", "◆".magenta(), name.bold());
        return;
    };
    let fp = try_or_die(members::find(&o, member));
    let r = fp_text(&fp);
    let label = members::label(&o, &fp);
    if !group.contains(&r) {
        eprintln!("{} {label} is not in group {}", "◆".magenta(), name.bold());
        return;
    }
    if fp == me.fp {
        if group.len() == 1 {
            die(
                &format_args!(
                    "you cannot remove yourself from group {name}: you are its only member, and a group is left to no one only by deleting it. Remove its values (`murk rm`), then delete it with `murk group rm {name}`"
                ),
                1,
            );
        }
        die(
            &format_args!(
                "you cannot remove yourself from group {name}, because the new key for {name} would be made by you. Ask another member of {name} ({}) to remove you",
                others(&o, group, &[mine.as_str()])
            ),
            1,
        );
    }
    if !group.contains(&mine) {
        die(
            &format_args!(
                "you are not a member of group {}, so you cannot change its members",
                name.bold()
            ),
            1,
        );
    }
    changes
        .groups
        .get_mut(name)
        .expect("the group exists")
        .remove(&r);
    let owed: BTreeSet<String> = o
        .file
        .body
        .secrets
        .iter()
        .filter(|(_, e)| e.grouped.contains_key(name))
        .map(|(k, _)| k.clone())
        .collect();
    mark_owed(&mut changes, &owed);
    save_recorded(vault_path, &me, &o, &changes);
    eprintln!(
        "{} removed {label} from group {}",
        "◆".magenta(),
        name.bold()
    );
    if !owed.is_empty() {
        eprintln!(
            "{} {label} could read {} value{} in {name} — rotate each at its source:",
            "⚠".yellow(),
            owed.len(),
            if owed.len() == 1 { "" } else { "s" }
        );
        for k in &owed {
            eprintln!("  {} {}", "▸".dimmed(), k.bold());
        }
    }
}
