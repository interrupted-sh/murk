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

    /// Who the revision says signed it.
    pub fn signed_as(&self) -> SignedAs {
        SignedAs {
            commit: self.commit.clone(),
            recipient: self.signer_recipient(),
            signer: self.declared_signer(),
        }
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

/// The keys this machine recorded as removed from each group, committed or
/// pending (rule 10): for a value of group `g`, a key in `g`'s set counts as
/// removed as much as one removed from the vault.
pub fn group_removed(records: &PqTrust) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let pairs = records
        .group_removals
        .iter()
        .map(|r| (&r.group, &r.key))
        .chain(
            records
                .pending_group_removals
                .iter()
                .map(|r| (&r.group, &r.key)),
        );
    for (g, k) in pairs {
        out.entry(g.clone()).or_default().insert(k.clone());
    }
    out
}

/// The keys salvage counts as removed for a revision whose members are
/// `members`, read against the current vault `current`
/// ([`super::salvage_removed`]).
pub fn removed(
    records: &PqTrust,
    current: &Opened,
    members: &BTreeSet<String>,
) -> BTreeSet<String> {
    let listed: BTreeSet<String> = current
        .header
        .recipients
        .iter()
        .map(|(_, f)| fp_text(f))
        .collect();
    super::salvage_removed(records, &listed, current.file.body.generation, members)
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

/// Who a revision says signed it: the recipient fingerprint and the signer
/// fingerprint of the key its signature verified under, at a commit.
#[derive(Clone, Debug)]
pub struct SignedAs {
    pub commit: String,
    pub recipient: String,
    pub signer: String,
}

/// The attribution of a revision, and what the run must say about it.
#[derive(Clone, Debug)]
pub struct Attribution {
    pub identity: Identity,
    /// Warnings about unverified pairs that contradict the revision, and,
    /// under `--unattributed`, the contradiction that would have refused it.
    pub notes: Vec<String>,
}

/// What this machine's verified pairs say about a signer: the identity a
/// verified or own pair gives it, or the contradiction of one (SPEC.md,
/// Attribution, Rule 3 against verified pairs). Salvage and the header diff
/// both read it; neither attributes through anything else.
#[derive(Clone, Debug)]
pub struct Standing {
    /// Set when a verified or own pair gives the signer exactly this pair.
    pub attributed: Option<Identity>,
    /// Set when the signer's pair contradicts a verified or own pair, in
    /// words.
    pub problem: Option<String>,
    /// The pairs that count as verified (recipient, signer, own).
    verified: Vec<(String, String, bool)>,
}

/// The standing of a revision signed as `recipient` with `signer`, read
/// against this machine's verified pairs and the own pair of `me`.
/// `subject` names the revision in a refusal (`commit 3f2a9c…`, or the ref
/// the user gave), and `removed` the keys counted as removed: a pair
/// verified before a removal still attributes, as the removed member's.
/// `name` gives a recipient fingerprint's display form.
pub fn standing(
    subject: &str,
    recipient: &str,
    signer: &str,
    records: &PqTrust,
    me: &Member,
    removed: &BTreeSet<String>,
    name: &dyn Fn(&str) -> String,
) -> Standing {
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
        .find(|(r, s, _)| s == signer && r != recipient)
    {
        problem = Some(format!(
            "signer {signer} is verified on this machine for another recipient ({}). One signing key never speaks for two recipients",
            name(other)
        ));
    }
    let mut attributed = None;
    if problem.is_none() && recipient == me_r && own_contradicted {
        problem = Some(format!(
            "{subject} is signed as {} with signer {signer}, and this machine verified {} with signer {}, but your key derives signer {me_s}: neither pair attributes it. If the verified pair is wrong, clear it with `murk trust --unverify {recipient}`",
            name(recipient),
            name(recipient),
            stored_own.as_deref().unwrap_or_default()
        ));
    }
    if problem.is_none()
        && let Some((_, held, is_own)) = verified.iter().find(|(r, _, _)| r == recipient)
    {
        if held == signer {
            attributed = Some(if *is_own {
                Identity::Own
            } else if removed.contains(recipient) {
                Identity::Removed
            } else {
                Identity::Verified
            });
        } else {
            problem = Some(format!(
                "{subject} is signed as {} with signer {signer}, but this machine verified {} with signer {held}",
                name(recipient),
                name(recipient)
            ));
        }
    }
    Standing {
        attributed,
        problem,
        verified,
    }
}

/// Attribute the signer of a revision, as `signed` names it (SPEC.md, Attribution, Otherwise `--pair`,
/// Rule 3 against verified pairs, No pair at all): only through a verified
/// pair or the run's own pair, or the evidence given for this run, never
/// through the revision's own `bindings`, the vouching rule or independent
/// confirmation. `name` gives a recipient fingerprint's display form.
pub fn attribute(
    signed: &SignedAs,
    records: &PqTrust,
    me: &Member,
    evidence: &Evidence,
    removed: &BTreeSet<String>,
    name: &dyn Fn(&str) -> String,
) -> Result<Attribution, String> {
    let short = &signed.commit[..12];
    let (recipient, signer) = (signed.recipient.clone(), signed.signer.clone());
    let Standing {
        attributed,
        problem,
        verified,
    } = standing(
        &format!("commit {short}"),
        &recipient,
        &signer,
        records,
        me,
        removed,
        name,
    );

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
    if let Some((r, s)) = given {
        check_evidence(r, s, &verified, signed, name)?;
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

/// A pair given as evidence for the revision `signed` (`--pair`, or a
/// compared `--bundle`): its signer verified for another recipient is
/// refused whatever else it says (Rule 3 against verified pairs), and it
/// must be the revision's own pair.
fn check_evidence(
    r: &str,
    s: &str,
    verified: &[(String, String, bool)],
    signed: &SignedAs,
    name: &dyn Fn(&str) -> String,
) -> Result<(), String> {
    if let Some((other, _, _)) = verified.iter().find(|(vr, vs, _)| vs == s && vr != r) {
        return Err(format!(
            "signer {s} is verified on this machine for another recipient ({}). One signing key never speaks for two recipients. Nothing was shown",
            name(other)
        ));
    }
    if r != signed.recipient || s != signed.signer {
        return Err(format!(
            "the pair you gave (recipient {r}, signer {s}) is not the pair commit {} is signed with (recipient {}, signer {}). Nothing was shown",
            &signed.commit[..12],
            signed.recipient,
            signed.signer
        ));
    }
    Ok(())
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
    /// The key of this run cannot read the current vault: a legacy key that
    /// handed over to no key of it (SPEC.md, M10).
    NotCompared,
}

impl Current {
    pub fn json(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Differs => "differs",
            Self::Absent => "absent",
            Self::NotCompared => "not-compared",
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
/// in the revision (a `shared` value; a value of a group a member removed
/// from the vault or from that group (`group_removed`) was in, or of a group
/// whose membership the revision's meta does not show this key). Under
/// `--unattributed` (`all_owed`), and when the revision's signer is a removed
/// member, every value is marked; when the signer was removed from a group,
/// every value of that group.
/// The second list holds the names of private values another key wrote,
/// which are not shown (V2).
pub fn values(
    rev: &Revision,
    me: &Member,
    removed: &BTreeSet<String>,
    group_removed: &BTreeMap<String, BTreeSet<String>>,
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
    // A revision signed by a removed member: they chose each ciphertext in
    // it, or could have, whatever its meta says of the groups.
    let signer = rev.signer_recipient();
    let all_owed = all_owed || removed.contains(&signer);
    let out_of = |g: &String, k: &String| {
        removed.contains(k) || group_removed.get(g).is_some_and(|s| s.contains(k))
    };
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
            shown.push(Shown {
                name: name.clone(),
                current: compare_current(current, name, &audience, &value),
                audience,
                value,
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
            let readable = out_of(g, &signer)
                || rev
                    .meta
                    .groups
                    .get(g)
                    .is_none_or(|m| !m.contains(&mine) || m.iter().any(|k| out_of(g, k)));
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

/// How the value `value` of `name` for `audience` compares with what the
/// current vault `current` holds there for this key.
fn compare_current(current: &Opened, name: &str, audience: &Audience, value: &str) -> Current {
    let now = match audience {
        Audience::Everyone => current.values.get(name),
        Audience::Group(g) => current.grouped.get(name).and_then(|m| m.get(g)),
        Audience::Me => current.private.get(name),
    };
    match now {
        None => Current::Absent,
        Some(v) if v.as_str() == value => Current::Same,
        Some(_) => Current::Differs,
    }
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
/// --salvaged-from COMMIT --vault P --group A` with the run's evidence, and
/// the retiring key file a 3.x revision is read with.
pub fn replay(
    s: &Shown,
    commit: &str,
    vault_path: &str,
    evidence: &Evidence,
    retiring: Option<&str>,
) -> Vec<String> {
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
    match evidence {
        // `murk add` reads the value from stdin, so a bundle read there
        // cannot come back the same way: the person saves it to a file.
        Evidence::Bundle { file, .. } if file == "-" => {
            argv.extend(["--bundle".to_string(), BUNDLE_FILE.to_string()]);
        }
        _ => argv.extend(evidence.flags()),
    }
    if let Some(file) = retiring {
        argv.extend(["--retiring-key".to_string(), file.to_string()]);
    }
    argv
}

/// The argument of the replay `argv` that holds a control character, if
/// one does: single quotes keep it one argument, but printed it is raw (a
/// newline splits the command over two lines), so the command is not
/// printed at all.
pub fn unprintable(argv: &[String]) -> Option<&String> {
    argv.iter().find(|a| a.chars().any(char::is_control))
}

/// What [`replay`] names a bundle that salvage read from stdin: a place for
/// the path of the file the person saves it to.
pub const BUNDLE_FILE: &str = "FILE";

/// [`replay`] as one shell line, every argument after `murk add` that is
/// not a flag shell-quoted, so it replays to the same target. The
/// [`BUNDLE_FILE`] placeholder after `--bundle` is left as it is, to be
/// replaced.
pub fn replay_line(argv: &[String]) -> String {
    let mut line = String::from("murk add");
    for (i, a) in argv.iter().enumerate().skip(2) {
        line.push(' ');
        let placeholder = a == BUNDLE_FILE && argv[i - 1] == "--bundle";
        let flag = a.starts_with("--")
            && a.len() > 2
            && a[2..].bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
        if placeholder || flag {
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

/// A 3.x revision of a vault that moved to post-quantum keys, read with the
/// retiring key (SPEC.md, M10: `murk salvage REV --retiring-key FILE`).
pub struct LegacyRevision {
    /// The full commit id it was read at.
    pub commit: String,
    vault: crate::types::Vault,
    murk: crate::types::Murk,
    /// Each legacy recipient a statement in `migrated` hands over, and the
    /// recipient fingerprint of its new key.
    map: BTreeMap<String, String>,
    /// The new pair of the 3.x signer, when a statement in `migrated` hands
    /// over the legacy key whose verifying key signed the revision.
    signer_pair: Option<(String, String)>,
    /// The 3.x signer's legacy recipient, when the revision is signed.
    pub signer: Option<String>,
    /// The retiring key's legacy recipient.
    me_legacy: String,
}

impl LegacyRevision {
    /// A legacy recipient in the terms of the 4.0 vault: the recipient
    /// fingerprint of the key it handed over to, else the legacy recipient.
    fn mapped(&self, legacy: &str) -> String {
        self.map
            .get(legacy)
            .cloned()
            .unwrap_or_else(|| legacy.to_string())
    }

    /// The revision's members in the terms of the 4.0 vault.
    pub fn members(&self) -> BTreeSet<String> {
        self.vault
            .recipients
            .iter()
            .map(|r| self.mapped(r))
            .collect()
    }

    /// The display names the revision's meta gives, by mapped recipient.
    pub fn names(&self) -> BTreeMap<String, String> {
        self.murk
            .recipients
            .iter()
            .map(|(k, n)| (self.mapped(k), n.clone()))
            .collect()
    }

    /// Who the revision says signed it, through `migrated`: `None` when it
    /// is unsigned, or when no statement hands over its signer's key.
    pub fn signed_as(&self) -> Option<SignedAs> {
        self.signer_pair.as_ref().map(|(r, s)| SignedAs {
            commit: self.commit.clone(),
            recipient: r.clone(),
            signer: s.clone(),
        })
    }
}

/// Read the 3.x revision in `bytes` (at `commit`) of the vault `current`,
/// which moved to post-quantum keys, with the legacy key `retiring` only:
/// when `migrated` holds a statement that hands that key over to `me`'s key.
/// The revision's MAC and signature are checked under its own keys; its
/// signer is attributed only through the old verifying key of a statement in
/// `migrated` (see [`LegacyRevision::signed_as`]).
pub fn read_legacy(
    commit: &str,
    bytes: &[u8],
    current: &Vault4,
    me: &Member,
    retiring: &crate::crypto::MurkIdentity,
) -> Result<LegacyRevision, String> {
    let handovers = handovers(commit, current)?;
    let id = &current.body.vault_id;
    let map = handovers
        .iter()
        .map(|h| (h.old().to_string(), h.new_fp.to_string()))
        .collect();
    let me_legacy = retiring
        .pubkey_string()
        .map_err(|e| format!("the retiring key: {e}"))?;
    if !handovers
        .iter()
        .any(|h| h.old() == me_legacy && *h.new_fp.as_bytes() == me.fp)
    {
        return Err(
            "the --retiring-key file is not the key you handed over from: the move record holds no statement that hands it over to your post-quantum key"
                .into(),
        );
    }
    let (vault, murk, signer, signer_vk) = verify_legacy(commit, bytes, id, retiring)?;
    let signer_pair = signer.as_ref().and_then(|s| {
        let vk = signer_vk.as_deref()?;
        handovers
            .iter()
            .find(|h| h.old() == s && h.old_vk_b64() == vk)
            .map(|h| (h.new_fp.to_string(), h.signer_fp.to_string()))
    });
    Ok(LegacyRevision {
        commit: commit.to_string(),
        vault,
        murk,
        map,
        signer_pair,
        signer,
        me_legacy,
    })
}

/// The verified statements of `current`'s move record, refused when the
/// vault did not move from 3.x (a 3.x file at `commit` is then not one of
/// its revisions) or when one does not verify.
fn handovers(commit: &str, current: &Vault4) -> Result<Vec<crate::handover::Handover>, String> {
    use base64::Engine;
    let Some(migrated) = &current.body.migrated else {
        return Err(format!(
            "the vault at commit {} is a 3.x vault, but this vault did not move from 3.x: a 3.x file is not one of its revisions",
            &commit[..12]
        ));
    };
    migrated
        .handovers
        .iter()
        .map(|stored| {
            let statement = base64::engine::general_purpose::STANDARD
                .decode(&stored.statement)
                .map_err(|_| "a statement in the vault's move record is not base64".to_string())
                .and_then(|b| crate::handover::Statement::parse(&b))?;
            crate::handover::verify(stored, &statement.old_recipient, &current.body.vault_id)
                .map_err(|e| format!("a statement in the vault's move record does not verify: {e}"))
        })
        .collect()
}

/// The 3.x revision in `bytes` (at `commit`) of vault `id`, its MAC and
/// signature checked under its own keys and its meta decrypted with `key`:
/// the vault, its meta, its signer's legacy recipient (`None` when it is
/// unsigned) and the signer's verifying key.
#[allow(clippy::type_complexity)]
fn verify_legacy(
    commit: &str,
    bytes: &[u8],
    id: &str,
    key: &crate::crypto::MurkIdentity,
) -> Result<
    (
        crate::types::Vault,
        crate::types::Murk,
        Option<String>,
        Option<String>,
    ),
    String,
> {
    let short = &commit[..12];
    let invalid = |e: String| format!("the 3.x revision at commit {short} does not verify: {e}");
    let contents = std::str::from_utf8(bytes).map_err(|_| invalid("it is not UTF-8".into()))?;
    let vault = crate::vault::parse(contents).map_err(|e| invalid(e.to_string()))?;
    if vault.vault_id != id {
        return Err(format!(
            "the revision at commit {short} is vault {}, not this vault ({id})",
            show(&vault.vault_id)
        ));
    }
    let side = crate::load::verify_side(&vault, key).map_err(|e| invalid(e.to_string()))?;
    let murk = crate::load::decrypt_vault(&vault, key).map_err(|e| invalid(e.to_string()))?;
    let signer = match &side.signature {
        crate::types::SignatureState::Signed { signer, .. } => Some(signer.clone()),
        crate::types::SignatureState::Unsigned => None,
    };
    Ok((vault, murk, signer, side.signer_vk))
}

/// Read the 3.x revision in `bytes` (at `commit`) of the vault `current`,
/// which moved to post-quantum keys, with `key`, a legacy operator key that
/// no statement in `migrated` hands over (SPEC.md, M10: a member who left
/// before the move). It decrypts with `key` alone, so it opens only what
/// that key's own 3.x wraps in the revision open, and it maps no legacy key
/// through `migrated`: no signer is attributed through the move record. A
/// key that a statement hands over is refused with the way to read the
/// revision as the member it became.
pub fn read_left(
    commit: &str,
    bytes: &[u8],
    current: &Vault4,
    key: &crate::crypto::MurkIdentity,
) -> Result<LegacyRevision, String> {
    let handovers = handovers(commit, current)?;
    let me_legacy = key.pubkey_string().map_err(|e| format!("this key: {e}"))?;
    if let Some(h) = handovers.iter().find(|h| h.old() == me_legacy) {
        return Err(format!(
            "your key ({}) handed over to recipient {} when vault {} moved to post-quantum keys. Point MURK_KEY_FILE at the file of that key and pass this key with --retiring-key: `murk salvage REV --retiring-key FILE`. Nothing was shown",
            crate::recipients::truncate_pubkey(&me_legacy),
            h.new_fp,
            current.body.vault_id
        ));
    }
    let (vault, murk, signer, _) = verify_legacy(commit, bytes, &current.body.vault_id, key)?;
    Ok(LegacyRevision {
        commit: commit.to_string(),
        vault,
        murk,
        map: BTreeMap::new(),
        signer_pair: None,
        signer,
        me_legacy,
    })
}

/// What salvage shows of the 3.x revision `rev`: its shared values, the
/// values of the groups its key reads, and that key's own private values.
/// Every one is marked owed rotation: a 3.x revision is encrypted to legacy
/// keys, which a future quantum computer can read (SPEC.md, M10 and M15).
/// Each is compared with the current vault when this run reads it
/// (`opened`).
pub fn legacy_values(rev: &LegacyRevision, opened: Option<&Opened>) -> Vec<Shown> {
    let mut shown = Vec::new();
    let mut push = |name: &str, audience: Audience, value: &Zeroizing<String>| {
        shown.push(Shown {
            name: name.to_string(),
            current: opened.map_or(Current::NotCompared, |o| {
                compare_current(o, name, &audience, value)
            }),
            audience,
            value: value.clone(),
            owed: true,
        });
    };
    let mut names: BTreeSet<&String> = rev.murk.values.keys().collect();
    names.extend(rev.murk.grouped.keys());
    names.extend(rev.murk.private.keys());
    for name in names {
        if let Some(v) = rev.murk.values.get(name) {
            push(name, Audience::Everyone, v);
        }
        if let Some(groups) = rev.murk.grouped.get(name) {
            let mut sorted: Vec<_> = groups.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(b.0));
            for (g, v) in sorted {
                push(name, Audience::Group(g.clone()), v);
            }
        }
        if let Some(v) = rev
            .murk
            .private
            .get(name)
            .and_then(|m| m.get(&rev.me_legacy))
        {
            push(name, Audience::Me, v);
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::MemberSeed;
    use crate::pqtrust::{PendingRemoval, Removal};

    /// Row PQ-T-attr:removed-not-own (SPEC.md, Salvaging a revision from
    /// before a revoke, line 1372): "A removed or pending-removed key is
    /// never own, for any use of the word in this section, even on a stale
    /// revision it can still open." A revision signed by this run's own key
    /// is attributed as own while the key is a member (the control); once
    /// this machine records the key as removed, or as pending removal, the
    /// same revision is not attributed at all without evidence.
    ///
    /// Mutant: count the run's key as own whatever this machine recorded.
    #[test]
    fn row_pq_t_attr_removed_not_own() {
        let me = Member::new(MemberSeed::from_bytes([9; 32]));
        let (me_r, me_s) = (me.recipient_fp().to_string(), me.signer_fp().to_string());
        let signed = SignedAs {
            commit: "a".repeat(40),
            recipient: me_r.clone(),
            signer: me_s,
        };
        let name = |fp: &str| fp.to_string();
        let attribute_with = |records: &PqTrust, removed: &BTreeSet<String>| {
            attribute(&signed, records, &me, &Evidence::None, removed, &name)
        };
        let member = PqTrust::fresh("0123456789abcdef0123456789abcdef");
        let control = attribute_with(&member, &BTreeSet::new());
        assert!(
            control.as_ref().is_ok_and(|a| a.identity == Identity::Own),
            "control: the run's own key attributes its own revision: {control:?}"
        );

        let mut gone = member.clone();
        gone.removed.push(Removal {
            key: me_r.clone(),
            at: 2,
        });
        let mut pending = member;
        pending.pending_removals.push(PendingRemoval {
            key: me_r.clone(),
            generation: 2,
            path: "/v/.murk".into(),
        });
        let removed = BTreeSet::from([me_r]);
        eprintln!("ROW PQ-T-attr:removed-not-own DECISIVE");
        for (what, records) in [("removed", &gone), ("pending removal", &pending)] {
            let ran = attribute_with(records, &removed);
            assert!(
                ran.is_err(),
                "a key recorded as {what} is never own: the revision needs evidence: {ran:?}"
            );
        }
    }
}
