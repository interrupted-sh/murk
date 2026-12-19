// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk salvage` and `murk add --salvaged-from` (SPEC.md, Salvaging a
//! revision from before a revoke): read a revision of the vault that this
//! machine refuses to load, with the operator's own key only, attribute its
//! signer only through verified pairs or evidence given for the run, and
//! mark every value a removed member could read as owed rotation.
//!
//! Nothing here writes: no vault file, no trust record, no git object. A
//! revision read here never counts as current, as history or as a merge
//! authority, and a pair given as evidence is never recorded.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use zeroize::Zeroizing;

use super::format::{self, Meta4, Vault4};
use super::seal::{self, Aud, AudienceKey, Slot};
use super::{Member, Opened, b64d, check, fp_text};
use crate::pq::Fingerprint;
use crate::pqtrust::PqTrust;
use crate::validate::show;

/// The owed-rotation mark printed on a value's line.
pub const OWED_MARK: &str = "a removed member could read this value, or it already owes a rotation. Rotate it at its source; do not add it again as it is";

/// The refusal of a `--salvaged-from` that is not a full commit id.
pub const FULL_COMMIT: &str = "--salvaged-from needs the full commit id that murk salvage printed";

/// The full commit id that `rev` names in the repository of the vault at
/// `vault_path`. Outside git there is no revision to name.
pub fn commit_id(rev: &str, vault_path: &str) -> Result<String, String> {
    crate::git::commit_id(rev, vault_path)
        .map_err(|e| format!("murk salvage reads a vault revision from git: {e}"))
}

/// The commit `text` names for `--salvaged-from`: only a full 40- or
/// 64-character commit id that git resolves to itself, never a ref name or a
/// short id.
pub fn salvaged_from(text: &str, vault_path: &str) -> Result<String, String> {
    let full = matches!(text.len(), 40 | 64)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !full {
        return Err(FULL_COMMIT.into());
    }
    let commit = commit_id(text, vault_path)?;
    if commit != text {
        return Err(FULL_COMMIT.into());
    }
    Ok(commit)
}

/// A revision of the vault, checked and opened with the operator's key.
pub struct Revision {
    /// The full commit id it was read at.
    pub commit: String,
    pub file: Vault4,
    pub header: check::Header,
    pub meta: Meta4,
    pub groups: check::Groups,
    /// The audience keys the operator's key opens in it.
    keys: BTreeMap<Aud, AudienceKey>,
}

impl Revision {
    /// The recipient fingerprint of the signer.
    pub fn signer_recipient(&self) -> String {
        fp_text(&self.header.signer)
    }

    /// The signer fingerprint of the key the revision declares for its
    /// signer, under which its signature verified.
    pub fn declared_signer(&self) -> String {
        crate::pq::signer_fingerprint(&self.header.signer_key.to_bytes()).to_string()
    }

    /// The members of the revision (every recipient that is not an agent
    /// grant), by recipient fingerprint.
    pub fn members(&self) -> BTreeSet<String> {
        self.header.shared.iter().map(fp_text).collect()
    }
}

/// Whether `bytes` read as a 4.0 vault by their `version`, before anything
/// else is checked: a 3.x revision is read with `--retiring-key`.
pub fn is_pq_revision(bytes: &[u8]) -> bool {
    super::merge::involves_pq(&[bytes])
}

/// The bytes of the vault at `vault_path` in `commit`.
pub fn revision_bytes(commit: &str, vault_path: &str) -> Result<Vec<u8>, String> {
    crate::git::vault_at_revision(commit, vault_path)?
        .map(String::into_bytes)
        .ok_or_else(|| format!("{vault_path} does not exist at commit {commit}"))
}

/// Read the revision in `bytes` (at `commit`) as salvage takes it: a 4.0
/// vault with the vault id of `current`, passing load-time validation (the
/// header checks, the signature under the key it declares for its signer,
/// and the checks made once the meta is open), opened with `me`'s key only.
pub fn read(commit: &str, bytes: &[u8], current: &Vault4, me: &Member) -> Result<Revision, String> {
    let short = &commit[..12];
    let invalid =
        |e: String| format!("the revision at commit {short} fails load-time validation: {e}");
    let file = format::parse(bytes).map_err(invalid)?;
    if file.body.vault_id != current.body.vault_id {
        return Err(format!(
            "the revision at commit {short} is vault {}, not this vault ({}): murk salvage reads only revisions of the vault at this path",
            show(&file.body.vault_id),
            current.body.vault_id
        ));
    }
    let header = check::header(&file).map_err(invalid)?;
    let id = file.vault_id();
    let ident = me.seed.identity();
    let shared = AudienceKey::unwrap(
        &ident,
        &id,
        Aud::Shared,
        seal::unhex16(&file.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&file.body.envelopes.shared.wrap),
        header.shared.clone(),
    )
    .map_err(|e| invalid(format!("the shared envelope {e}: {}", check::TAMPERED)))?
    .ok_or_else(|| {
        format!(
            "your key ({}) is not a member of the revision at commit {short}, and murk salvage decrypts only with your own key",
            me.recipient_fp().short()
        )
    })?;
    let meta_plain = shared
        .open(&id, &Slot::Meta, &b64d(&file.body.meta))
        .map_err(|e| invalid(format!("the meta {e}: {}", check::TAMPERED)))?;
    let meta = format::parse_meta(&meta_plain).map_err(invalid)?;
    let groups = check::meta(&file, &header, &meta).map_err(invalid)?;
    let mut keys = BTreeMap::from([(Aud::Shared, shared)]);
    // Every group whose wrap opens for this key, whether or not the meta
    // lists the key in it: load-time validation counts a wrap's stanzas, not
    // whose they are.
    for (g, env) in &file.body.envelopes.groups {
        let aud = Aud::Group(g.clone());
        if let Some(k) = AudienceKey::unwrap(
            &ident,
            &id,
            aud.clone(),
            seal::unhex16(&env.epoch).expect("checked"),
            &b64d(&env.wrap),
            groups.get(g).cloned().unwrap_or_default(),
        )
        .map_err(|e| {
            invalid(format!(
                "the envelope of group {} {e}: {}",
                show(g),
                check::TAMPERED
            ))
        })? {
            keys.insert(aud, k);
        }
    }
    Ok(Revision {
        commit: commit.to_string(),
        file,
        header,
        meta,
        groups,
        keys,
    })
}

/// The keys salvage counts as removed for `rev` read against the current
/// vault `current` ([`super::salvage_removed`]).
pub fn removed(records: &PqTrust, current: &Opened, rev: &Revision) -> BTreeSet<String> {
    let listed: BTreeSet<String> = current
        .header
        .recipients
        .iter()
        .map(|(_, f)| fp_text(f))
        .collect();
    super::salvage_removed(
        records,
        &listed,
        current.file.body.generation,
        &rev.members(),
    )
}

/// How the run attributes the revision's signer.
#[derive(Clone, Debug)]
pub enum Evidence {
    /// No flag: only a verified (or own) pair attributes.
    None,
    /// `--pair <recipient> <signer>`, typed.
    Pair { recipient: String, signer: String },
    /// `--bundle FILE`, its self-signature checked and its pair compared at
    /// the terminal.
    Bundle {
        recipient: String,
        signer: String,
        file: String,
    },
    /// `--unattributed`.
    Unattributed,
}

impl Evidence {
    /// The flags of the replay command that carry this evidence.
    pub fn flags(&self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::Pair { recipient, signer } => {
                vec!["--pair".into(), recipient.clone(), signer.clone()]
            }
            Self::Bundle { file, .. } => vec!["--bundle".into(), file.clone()],
            Self::Unattributed => vec!["--unattributed".into()],
        }
    }
}

/// Who the run says signed the revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    /// The pair derived from the operator key loaded for this run.
    Own,
    /// A pair a person verified on this machine.
    Verified,
    /// A removed member's pair, verified on this machine before the removal.
    Removed,
    /// `--pair`, for this run only.
    Typed,
    /// `--bundle`, for this run only.
    Bundle,
    /// `--unattributed`: integrity checked, identity not.
    Unknown,
}

impl Identity {
    /// The `"attribution"` value of `--json`.
    pub fn json(self) -> &'static str {
        match self {
            Self::Own => "own",
            Self::Verified => "verified",
            Self::Removed => "verified-removed",
            Self::Typed => "pair",
            Self::Bundle => "bundle",
            Self::Unknown => "unattributed",
        }
    }
}

/// The attribution of a revision, and what the run must say about it.
#[derive(Clone, Debug)]
pub struct Attribution {
    pub identity: Identity,
    /// Warnings about unverified pairs that contradict the revision, and,
    /// under `--unattributed`, the contradiction that would have refused it.
    pub notes: Vec<String>,
}

/// Attribute the signer of `rev` (SPEC.md, Attribution, Otherwise `--pair`,
/// Rule 3 against verified pairs, No pair at all): only through a verified
/// pair or the run's own pair, or the evidence given for this run, never
/// through the revision's own `bindings`, the vouching rule or independent
/// confirmation. `name` gives a recipient fingerprint's display form.
pub fn attribute(
    rev: &Revision,
    records: &PqTrust,
    me: &Member,
    evidence: &Evidence,
    removed: &BTreeSet<String>,
    name: &dyn Fn(&str) -> String,
) -> Result<Attribution, String> {
    let short = &rev.commit[..12];
    let recipient = rev.signer_recipient();
    let signer = rev.declared_signer();
    let (me_r, me_s) = (me.recipient_fp().to_string(), me.signer_fp().to_string());
    // The own pair, unless this machine records the key as removed or
    // pending removal; and a stored verified pair for the own recipient
    // with another signer, which leaves neither pair attributing.
    let own = !records.is_removed(&me_r);
    let stored_own = records
        .pair_of(&me_r)
        .filter(|p| p.verified)
        .map(|p| p.signer.clone());
    let own_contradicted = own && stored_own.as_ref().is_some_and(|s| *s != me_s);
    let mut verified: Vec<(String, String, bool)> = records
        .pairs
        .iter()
        .filter(|p| p.verified && !(own_contradicted && p.recipient == me_r))
        .map(|p| (p.recipient.clone(), p.signer.clone(), false))
        .collect();
    if own && !own_contradicted {
        verified.insert(0, (me_r.clone(), me_s.clone(), true));
    }

    let mut problem = None;
    if let Some((other, _, _)) = verified
        .iter()
        .find(|(r, s, _)| *s == signer && *r != recipient)
    {
        problem = Some(format!(
            "signer {signer} is verified on this machine for another recipient ({}). One signing key never speaks for two recipients",
            name(other)
        ));
    }
    let mut attributed = None;
    if problem.is_none() && recipient == me_r && own_contradicted {
        problem = Some(format!(
            "commit {short} is signed as {} with signer {signer}, and this machine verified {} with signer {}, but your key derives signer {me_s}: neither pair attributes it. If the verified pair is wrong, clear it with `murk trust --unverify {recipient}`",
            name(&recipient),
            name(&recipient),
            stored_own.as_deref().unwrap_or_default()
        ));
    }
    if problem.is_none()
        && let Some((_, held, is_own)) = verified.iter().find(|(r, _, _)| *r == recipient)
    {
        if *held == signer {
            attributed = Some(if *is_own {
                Identity::Own
            } else if removed.contains(&recipient) {
                Identity::Removed
            } else {
                Identity::Verified
            });
        } else {
            problem = Some(format!(
                "commit {short} is signed as {} with signer {signer}, but this machine verified {} with signer {held}",
                name(&recipient),
                name(&recipient)
            ));
        }
    }

    let mut notes = unverified_notes(records, &recipient, &signer, name);
    if matches!(evidence, Evidence::Unattributed) {
        notes.extend(problem);
        return Ok(Attribution {
            identity: Identity::Unknown,
            notes,
        });
    }
    if let Some(p) = problem {
        return Err(p);
    }
    let given = match evidence {
        Evidence::Pair { recipient, signer }
        | Evidence::Bundle {
            recipient, signer, ..
        } => Some((recipient, signer)),
        Evidence::None | Evidence::Unattributed => None,
    };
    if let Some((r, s)) = given
        && (*r != recipient || *s != signer)
    {
        return Err(format!(
            "the pair you gave (recipient {r}, signer {s}) is not the pair commit {short} is signed with (recipient {recipient}, signer {signer}). Nothing was shown"
        ));
    }
    let identity = match (attributed, evidence) {
        (Some(i), _) => i,
        (None, Evidence::Pair { .. }) => Identity::Typed,
        (None, Evidence::Bundle { .. }) => Identity::Bundle,
        (None, _) => {
            let mut text = format!(
                "commit {short} is signed by {} (recipient {recipient}, signer {signer}), whose pair is not verified on this machine. Check the pair with them out of band and pass it with --pair {recipient} {signer}, or their key bundle with --bundle FILE; or pass --unattributed to read it with its signer UNKNOWN. Nothing was shown",
                name(&recipient)
            );
            for n in &notes {
                text.push_str("\n  ");
                text.push_str(n);
            }
            return Err(text);
        }
    };
    Ok(Attribution { identity, notes })
}

/// The warnings about unverified pairs that contradict a revision signed as
/// `recipient` with `signer`: another signer held for the recipient, or the
/// signer held for another recipient. They never refuse (SPEC.md,
/// Attribution): each names the held pair and whose word, or which step,
/// recorded it.
fn unverified_notes(
    records: &PqTrust,
    recipient: &str,
    signer: &str,
    name: &dyn Fn(&str) -> String,
) -> Vec<String> {
    records
        .pairs
        .iter()
        .filter(|p| !p.verified && ((p.recipient == recipient) != (p.signer == signer)))
        .map(|p| {
            let how = match &p.added_by {
                Some(adder) => format!("on {}'s word", name(adder)),
                None => "confirmed without a comparison".to_string(),
            };
            format!(
                "this machine holds signer {} for {}, unverified ({how})",
                p.signer,
                name(&p.recipient)
            )
        })
        .collect()
}

/// The audience of a value, as `--group` names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Audience {
    Everyone,
    Group(String),
    Me,
}

impl Audience {
    /// The `--group` argument.
    pub fn arg(&self) -> &str {
        match self {
            Self::Everyone => "everyone",
            Self::Group(g) => g,
            Self::Me => "me",
        }
    }
}

/// How a value of the revision compares with the current vault's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Current {
    Same,
    Differs,
    Absent,
}

impl Current {
    pub fn json(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Differs => "differs",
            Self::Absent => "absent",
        }
    }
}

/// One value of the revision this key reads.
pub struct Shown {
    pub name: String,
    pub audience: Audience,
    pub value: Zeroizing<String>,
    pub current: Current,
    pub owed: bool,
}

/// What salvage shows of `rev`: every value the operator's key opens (the
/// `shared` values, the values of the groups whose wrap opens for it, its
/// own private values), each compared with the current vault `current` and
/// marked owed rotation when its schema entry in the revision or the
/// current one carries `revoked_at`, or when a removed member could read it
/// in the revision (a `shared` value; a value of a group a removed member
/// was in, or of a group whose membership the revision's meta does not show
/// this key). Under `--unattributed` (`all_owed`) every value is marked.
/// The second list holds the names of private values another key wrote,
/// which are not shown (V2).
pub fn values(
    rev: &Revision,
    me: &Member,
    removed: &BTreeSet<String>,
    current: &Opened,
    all_owed: bool,
) -> Result<(Vec<Shown>, Vec<String>), String> {
    let id = rev.file.vault_id();
    let ident = me.seed.identity();
    let owner_key = me.seed.owner_key();
    let mine = fp_text(&me.fp);
    let text = |name: &str, mut bytes: Zeroizing<Vec<u8>>| -> Result<Zeroizing<String>, String> {
        String::from_utf8(std::mem::take(&mut *bytes))
            .map(Zeroizing::new)
            .map_err(|e| {
                drop(Zeroizing::new(e.into_bytes()));
                format!("secret {} in the revision is not UTF-8", show(name))
            })
    };
    let tampered = |name: &str, e: String| {
        format!(
            "secret {} in the revision {e}: {}",
            show(name),
            check::TAMPERED
        )
    };
    let shared_readable = rev.members().iter().any(|m| removed.contains(m));
    let marked_entry = |v: &Vault4, name: &str| {
        v.body
            .schema
            .get(name)
            .is_some_and(|e| e.revoked_at.is_some())
    };
    let mut shown = Vec::new();
    let mut foreign = Vec::new();
    for (name, entry) in &rev.file.body.secrets {
        let slot = Slot::Secret(name);
        let entry_owed =
            all_owed || marked_entry(&rev.file, name) || marked_entry(&current.file, name);
        let mut push = |audience: Audience, value: Zeroizing<String>, readable: bool| {
            let now = match &audience {
                Audience::Everyone => current.values.get(name),
                Audience::Group(g) => current.grouped.get(name).and_then(|m| m.get(g)),
                Audience::Me => current.private.get(name),
            };
            let compared = match now {
                None => Current::Absent,
                Some(v) if v.as_str() == value.as_str() => Current::Same,
                Some(_) => Current::Differs,
            };
            shown.push(Shown {
                name: name.clone(),
                audience,
                value,
                current: compared,
                owed: entry_owed || readable,
            });
        };
        if !entry.shared.is_empty() {
            let plain = rev.keys[&Aud::Shared]
                .open(&id, &slot, &b64d(&entry.shared))
                .map_err(|e| tampered(name, e))?;
            push(Audience::Everyone, text(name, plain)?, shared_readable);
        }
        for (g, blob) in &entry.grouped {
            let Some(key) = rev.keys.get(&Aud::Group(g.clone())) else {
                continue;
            };
            let plain = key
                .open(&id, &slot, &b64d(blob))
                .map_err(|e| tampered(name, e))?;
            let readable = rev
                .meta
                .groups
                .get(g)
                .is_none_or(|m| !m.contains(&mine) || m.iter().any(|k| removed.contains(k)));
            push(Audience::Group(g.clone()), text(name, plain)?, readable);
        }
        if let Some(blob) = entry.private.get(&mine) {
            match seal::open_own(&ident, &owner_key, &id, &me.fp, name, &b64d(blob))
                .map_err(|e| tampered(name, e))?
            {
                Some(seal::Own::Value(plain)) => push(Audience::Me, text(name, plain)?, false),
                Some(seal::Own::NotYours) => foreign.push(name.clone()),
                None => {
                    return Err(tampered(
                        name,
                        "is not sealed to your key as its scoped entry says".into(),
                    ));
                }
            }
        }
    }
    Ok((shown, foreign))
}

/// Check a value `murk add --salvaged-from` adds again (SPEC.md, Adding
/// values again): `key` must have a value marked owed rotation in `shown`
/// (what salvage shows of the revision) for `audience`, equal to `value`;
/// a group audience must still exist in the current vault (`groups`).
pub fn check_salvaged(
    shown: &[Shown],
    commit: &str,
    key: &str,
    audience: &Audience,
    value: &str,
    groups: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), String> {
    let of_key: Vec<&Shown> = shown.iter().filter(|s| s.name == key).collect();
    let same: Vec<&&Shown> = of_key.iter().filter(|s| s.audience == *audience).collect();
    if same.is_empty()
        && let Some(other) = of_key.first()
    {
        return Err(format!(
            "{} in {commit} is a value of {}, not of {}: --group must be its audience in the revision, so a value is never published to another audience. Nothing was changed",
            show(key),
            other.audience.arg(),
            audience.arg()
        ));
    }
    if let Audience::Group(g) = audience
        && !same.is_empty()
        && !groups.contains_key(g)
    {
        return Err(format!(
            "group {g} no longer exists here. Create it (`murk group create {g}`) or choose the audience yourself with a plain `murk add`, which keeps no salvage check"
        ));
    }
    if same.iter().any(|s| s.owed && s.value.as_str() == value) {
        return Ok(());
    }
    Err(format!(
        "this value is not one murk salvage marked for {} in {commit}. For a value rotated at its source use `murk add {} --rotated`; for another value use a plain `murk add`. Nothing was changed",
        show(key),
        show(key)
    ))
}

/// `text` in POSIX single quotes (`'` as `'\''`).
pub fn sh_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// The argv of the command salvage offers for a marked value: `murk add KEY
/// --salvaged-from COMMIT --vault P --group A` with the run's evidence.
pub fn replay(s: &Shown, commit: &str, vault_path: &str, evidence: &Evidence) -> Vec<String> {
    let mut argv: Vec<String> = [
        "murk",
        "add",
        &s.name,
        "--salvaged-from",
        commit,
        "--vault",
        vault_path,
        "--group",
        s.audience.arg(),
    ]
    .map(String::from)
    .to_vec();
    argv.extend(evidence.flags());
    argv
}

/// [`replay`] as one shell line, every argument after `murk add` that is
/// not a flag shell-quoted, so it replays to the same target.
pub fn replay_line(argv: &[String]) -> String {
    let mut line = String::from("murk add");
    for a in &argv[2..] {
        line.push(' ');
        if a.starts_with("--")
            && a.len() > 2
            && a[2..].bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        {
            line.push_str(a);
        } else {
            line.push_str(&sh_quote(a));
        }
    }
    line
}

/// The display names of `wanted` recipient fingerprints that the current
/// and the revision's meta do not give, from the newest revisions of the
/// vault file in HEAD's history whose meta this key opens: a removed
/// member's name is in the revisions from before the removal. Names are
/// their signer's word, shown next to the full fingerprint.
pub fn names_from_history(
    vault_path: &Path,
    me: &Member,
    wanted: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    if wanted.is_empty() {
        return found;
    }
    let Ok(abs) = std::path::absolute(vault_path) else {
        return found;
    };
    crate::git::lineage_walk_commits(&abs, 200, 16 * 1024 * 1024, |_, bytes| {
        if let Ok(v) = format::parse(bytes)
            && let Ok(h) = check::header(&v)
            && let Ok(meta) = super::open_meta(&v, &h, me)
        {
            for (k, n) in meta.recipients {
                if wanted.contains(&k) {
                    found.entry(k).or_insert(n);
                }
            }
        }
        wanted.iter().all(|k| found.contains_key(k))
    });
    found
}

/// The short form of a recipient fingerprint, for a name nobody gave.
pub fn short(fp: &str) -> String {
    fp.parse::<Fingerprint>()
        .map_or_else(|_| show(fp), |f| format!("recipient {}", f.short()))
}
