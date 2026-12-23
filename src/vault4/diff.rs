// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk diff REF` of a 4.0 vault (SPEC.md, Commands on a 4.0 vault, and
//! Salvaging a revision from before a revoke, The header diff): the review
//! step before `murk trust`.
//!
//! The vault at the path is read even when this machine has not accepted it
//! ([`working`]); the revision is read as history ([`revision`]), and
//! shown only as this machine's records allow. A revision that lists or was
//! signed by a removed key, or that gives a key the key of a group this
//! machine removed it from, has no value opened: the header view
//! ([`HeaderView`]) decrypts no value of it, and labels its signer only
//! through verified pairs, as salvage does ([`salvage::standing`]).
//!
//! Nothing here writes: no trust record, no pin, no git object. A read for
//! review never counts as a load, current or history, or as a merge
//! authority.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::format::{self, Vault4};
use super::salvage::{self, Identity};
use super::{Member, Opened, Reading, b64d, check, fp_text};
use crate::pqtrust::PqTrust;
use crate::validate::show;

/// How a recipient, a schema entry, a value slot or a grant changed from the
/// revision to the vault at the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Added,
    Removed,
    Changed,
}

impl Op {
    /// The `"op"` of `--json`.
    pub fn json(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
        }
    }
}

/// The vault at the path, read for the diff.
pub struct Working {
    pub opened: Opened,
    /// Why this machine's records refuse the vault, when they do: the diff
    /// reads it anyway, as the review step before `murk trust`, and says so.
    pub untrusted: Option<String>,
}

/// Read the vault at `path` with `me`'s key, for the diff (SPEC.md, Trust,
/// rule 1: `murk diff` decrypts the working vault even when this machine has
/// not accepted it). Every refusal that needs no record stands
/// ([`Reading::Review`]): the strict reader, the header checks and the
/// signature, `me` a member, rule 7's loss of this machine's records,
/// `MURK_TRUSTED_SIGNERS` and `MURK_EXPECTED_VAULT`, the vault's own grant
/// tombstones and V2's owner tag. Any other refusal of a load is returned
/// as `untrusted`, and the vault is read without it. Records nothing, a
/// failed lineage check included.
pub fn working(path: &Path, me: &Member) -> Result<Working, String> {
    let bytes = super::read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The keyed load first, as SPEC says: it judges a pulled switch by the
    // migration judgement, where the review read would refuse a vault id
    // this machine holds as 3.x.
    let pre = super::preflight_bytes_unrecorded(path, &bytes);
    let pending_move = pre.as_ref().is_ok_and(super::Preflight::pending_move);
    match pre.and_then(|pre| super::open_reading(path, pre, me, &[], Reading::Current)) {
        Ok(opened) => Ok(Working {
            opened,
            untrusted: None,
        }),
        // A pulled switch is judged by the migration judgement alone: its
        // refusal (no retiring key, a wrong one, a switch it refuses) is the
        // answer, and the review read, which cannot read a vault id this
        // machine holds as 3.x, is not tried.
        Err(why) if pending_move => Err(why),
        Err(why) => {
            // When the review read refuses too, the load's own reason is the
            // one to give.
            let review = super::review_preflight(path, &bytes).map_err(|_| why.clone())?;
            Ok(Working {
                opened: super::open_reading(path, review, me, &[], Reading::Review)?,
                untrusted: Some(why),
            })
        }
    }
}

/// A revision of the vault, as the diff shows it.
pub enum Revision {
    /// Read as history with `me`'s key. `untrusted` says why this machine
    /// has no record that trusts it, when it has no record at all.
    Full {
        opened: Box<Opened>,
        untrusted: Option<String>,
    },
    /// Judged from its header alone: it lists or was signed by a removed key.
    Header(Box<HeaderView>),
}

/// Read the revision whose bytes are `bytes` (named `git_ref` by the user)
/// against the vault `current` at `path`. The revision is verified before
/// anything in it is read: it must be a 4.0 vault with this vault id that
/// passes the header checks, with its signature verifying under the key its
/// own `bindings` declare for its signer; then this machine's records judge
/// it. A revision that lists or was signed by a key this machine counts as
/// removed ([`super::removed_keys`]) is opened by nothing but its header, and
/// only against a vault this machine accepts. So is one that gives a key the
/// key of a group this machine recorded it removed from (committed or
/// pending); to find that, its meta is read as the history read reads it
/// first ([`super::history_groups`]), and no value of it is opened.
pub fn revision(
    path: &Path,
    current: &Working,
    me: &Member,
    git_ref: &str,
    bytes: &[u8],
) -> Result<Revision, String> {
    let refused =
        |e: String| format!("vault at {git_ref} failed verification, so it is not shown: {e}");
    if !salvage::is_pq_revision(bytes) {
        return Err(format!(
            "{git_ref} is not a post-quantum (4.0) revision of this vault, which murk diff reads. A 3.x revision of a moved vault is read with `murk salvage {git_ref} --retiring-key FILE`, giving the legacy key you moved from"
        ));
    }
    let file = format::parse(bytes).map_err(refused)?;
    let here = &current.opened;
    if file.body.vault_id != here.file.body.vault_id {
        return Err(format!(
            "{git_ref} is vault {}, not this vault ({}): murk diff compares only revisions of the vault at this path",
            show(&file.body.vault_id),
            here.file.body.vault_id
        ));
    }
    let header = check::header_unsigned(&file).map_err(refused)?;
    // (1) of The header diff, and no less for a full read: a signature that
    // does not verify refuses, whatever else holds.
    check::signature(&file, &header).map_err(refused)?;

    let records = here.records();
    let listed: BTreeSet<String> = here
        .header
        .recipients
        .iter()
        .map(|(_, f)| fp_text(f))
        .collect();
    let removed = records
        .map(|r| super::removed_keys(r, &listed, here.file.body.generation))
        .unwrap_or_default();
    // A revision signed by a removed key lists it too: the signer is one of
    // the recipients the header checks found live.
    let listed_removed: BTreeSet<String> = header
        .recipients
        .iter()
        .map(|(_, f)| fp_text(f))
        .filter(|k| removed.contains(k))
        .collect();
    let Some(records) = records else {
        return history(path, here, me, git_ref, file, header);
    };
    let group_listed = if listed_removed.is_empty() {
        group_removals(path, &file, &header, me, records, git_ref)?
    } else {
        Vec::new()
    };
    if listed_removed.is_empty() && group_listed.is_empty() {
        return history(path, here, me, git_ref, file, header);
    }

    if let Some(why) = &current.untrusted {
        return Err(format!(
            "{git_ref} lists a key this machine counts as removed from this vault or from a group, so murk diff opens no value of it, and the vault at {} is not one this machine accepts ({}{}): there is nothing to show it against. To read its values, use `murk salvage {git_ref}`",
            path.display(),
            why.lines().next().unwrap_or_default(),
            deleted_by(path, here, me, records)
        ));
    }

    let names = here.meta.recipients.clone();
    let name = |fp: &str| {
        names.get(fp).map_or_else(
            || salvage::short(fp),
            |n| crate::validate::terminal_text(n, false).into_owned(),
        )
    };
    let signer = fp_text(&header.signer);
    let signer_key = header.signer_key.fingerprint().to_string();
    let standing = salvage::standing(git_ref, &signer, &signer_key, records, me, &removed, &name);
    let label = Label::of(standing, records.accepted(&file.fork_fingerprint()));

    let recipients = header
        .recipients
        .iter()
        .map(|(_, f)| {
            let fp = fp_text(f);
            RecipientRow {
                signer: file
                    .body
                    .bindings
                    .get(&fp)
                    .map(|vk| crate::pq::signer_fingerprint(&b64d(vk)).to_string()),
                grant: header.grants.contains(f),
                removed: removed.contains(&fp),
                in_current: listed.contains(&fp),
                recipient: fp,
            }
        })
        .collect();
    Ok(Revision::Header(Box::new(HeaderView {
        git_ref: git_ref.to_string(),
        signer,
        signer_key,
        label,
        listed_removed,
        group_listed,
        recipients,
        schema: schema_changes(&file, &here.file),
        slots: slot_changes(&file, &here.file),
        names,
    })))
}

/// Who deleted the groups this machine holds that the working vault `here`
/// no longer has (SPEC.md, The header diff; rule 9, A group deleted by a
/// non-member), as the header view's refusal names them. The groups held
/// are those of this branch's mark, else the recorded ones. The deleter is
/// the signer of the revision that dropped the group, found in the vault's
/// git history ([`deleter_of`]), never a later saver: named by the name that
/// revision gives its signer when this machine holds the signer's pair
/// verified, otherwise by recipient fingerprint, and named not at all when
/// that revision cannot be found or verified. Empty when the vault deletes no
/// group this machine holds.
fn deleted_by(path: &Path, here: &Opened, me: &Member, records: &PqTrust) -> String {
    let branch = super::branch_of(path);
    let held = branch
        .as_ref()
        .and_then(|b| records.groups_at_mark.get(b))
        .unwrap_or(&records.groups);
    let mut said = Vec::new();
    for g in held.keys().filter(|g| !here.meta.groups.contains_key(*g)) {
        let who = match deleter_of(path, here, me, g) {
            // A revision signed under a key that contradicts the pair this
            // machine verified for its claimed signer is that signer only on
            // its own word: it names no one.
            Some(d)
                if records
                    .pair_of(&d.recipient)
                    .is_some_and(|p| p.verified && p.signer != d.signer) =>
            {
                "was deleted by a revision whose signing key contradicts the pair this machine verified for the recipient it claims to be signed by, so no deleter is named".to_string()
            }
            Some(d) => {
                let signer = d.recipient;
                let verified = records
                    .pair_of(&signer)
                    .is_some_and(|p| p.verified && p.signer == d.signer);
                match d.names.get(&signer).filter(|_| verified) {
                    Some(name) => format!(
                        "was deleted by {} (recipient {signer}, whose pair is verified on this machine)",
                        crate::validate::terminal_text(name, false)
                    ),
                    None => format!(
                        "was deleted by recipient {signer} (its pair is not verified on this machine, so it is not named)"
                    ),
                }
            }
            None => "was deleted by a revision murk cannot find or verify in this checkout's history, so no deleter is named".to_string(),
        };
        said.push(format!("group {} {who}", show(g)));
    }
    if said.is_empty() {
        String::new()
    } else {
        format!("; {}", said.join("; "))
    }
}

/// The signer of a revision, with the names its meta gives.
struct Signed {
    /// The signer's recipient fingerprint.
    recipient: String,
    /// The signer fingerprint of the key it signed with.
    signer: String,
    names: BTreeMap<String, String>,
}

impl Signed {
    fn of(h: &check::Header, meta: &format::Meta4) -> Self {
        Self {
            recipient: fp_text(&h.signer),
            signer: h.signer_key.fingerprint().to_string(),
            names: meta.recipients.clone(),
        }
    }
}

/// The revision that deleted group `g`, by its signer: walking from the
/// working vault `here` back through the history of the vault's path (as
/// the lineage check walks it), the newest revision without `g` whose
/// predecessor holds `g`. Every revision on the way must read, open with
/// `me`'s key and verify under the key its own `bindings` declare for its
/// signer. `None` when that does not hold or no revision with `g` is found.
fn deleter_of(path: &Path, here: &Opened, me: &Member, g: &str) -> Option<Signed> {
    let abs = std::path::absolute(path).ok()?;
    let mut newer = Some(Signed::of(&here.header, &here.meta));
    let mut found = None;
    crate::git::lineage_walk_commits(
        &abs,
        super::places::LINEAGE_REVISIONS,
        super::places::LINEAGE_BYTES,
        |_, bytes| {
            let read = (|| {
                let v = format::parse(bytes).ok()?;
                let h = check::header(&v).ok()?;
                check::signature(&v, &h).ok()?;
                let meta = super::open_meta(&v, &h, me).ok()?;
                Some((meta.groups.contains_key(g), Signed::of(&h, &meta)))
            })();
            let Some((holds, signed)) = read else {
                newer = None;
                return true;
            };
            if holds {
                found = newer.take();
                return true;
            }
            newer = Some(signed);
            false
        },
    );
    found
}

/// Each group whose key the revision `file` gives a key `records` hold as
/// removed from it (committed or pending), with that key. The group lists
/// are in the meta: read as the history read reads it first
/// ([`super::history_groups`]), before any value is opened, and refused as
/// that read refuses.
fn group_removals(
    path: &Path,
    file: &Vault4,
    header: &check::Header,
    me: &Member,
    records: &crate::pqtrust::PqTrust,
    git_ref: &str,
) -> Result<Vec<(String, String)>, String> {
    let groups = super::history_groups(path, file, header, me, records)
        .map_err(|why| format!("vault at {git_ref} is not shown: {why}"))?;
    Ok(groups
        .iter()
        .flat_map(|(g, ks)| ks.iter().map(move |k| (g.clone(), fp_text(k))))
        .filter(|(g, k)| records.is_group_removed(g, k))
        .collect())
}

/// A revision that lists and is signed by no removed key, read as history
/// ([`Reading::History`]). With records, a revision they refuse is not shown;
/// with none, and no `MURK_TRUSTED_SIGNERS`, it is shown with a warning.
fn history(
    path: &Path,
    here: &Opened,
    me: &Member,
    git_ref: &str,
    file: Vault4,
    header: check::Header,
) -> Result<Revision, String> {
    let records = here.records();
    let pre = super::revision_preflight(records, file.clone(), header, path);
    match super::open_reading(path, pre, me, &[], Reading::History) {
        Ok(opened) => Ok(Revision::Full {
            opened: Box::new(opened),
            untrusted: None,
        }),
        Err(why) if records.is_none() && super::env_pairs()?.is_none() => {
            let header = check::header(&file)?;
            let pre = super::revision_preflight(None, file, header, path);
            Ok(Revision::Full {
                opened: Box::new(super::open_reading(
                    path,
                    pre,
                    me,
                    &[],
                    Reading::HistoryReview,
                )?),
                untrusted: Some(why),
            })
        }
        Err(why) => Err(format!("vault at {git_ref} is not shown: {why}")),
    }
}

impl Label {
    /// The label of a revision whose signer stands as `standing` on this
    /// machine, whose fork fingerprint this machine holds when `accepted`:
    /// (2) a contradiction of a verified or own pair, before everything
    /// else; (3) the signer's verified or own pair; (4) content this machine
    /// accepted; (5) nothing.
    fn of(standing: salvage::Standing, accepted: bool) -> Self {
        if let Some(problem) = standing.problem {
            return Self::Contradicted(problem);
        }
        match standing.attributed {
            Some(Identity::Own) => Self::Own,
            Some(Identity::Removed) => Self::RemovedMember,
            Some(_) => Self::Verified,
            None if accepted => Self::Accepted,
            None => Self::Unattributed,
        }
    }
}

/// What the header diff says of a revision's signer (SPEC.md, The header
/// diff): the first of these that applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Label {
    /// (3) the signer's pair is verified on this machine.
    Verified,
    /// (3) the signer's pair is this machine's own, derived from the key
    /// loaded for the run.
    Own,
    /// (3) the signer is a removed member, under the pair verified on this
    /// machine before the removal.
    RemovedMember,
    /// (2) the revision's `bindings` pair contradicts a verified or own
    /// pair; the contradiction, in words.
    Contradicted(String),
    /// (4) the revision's fork fingerprint is one the trust file holds.
    Accepted,
    /// (5) none of those.
    Unattributed,
}

impl Label {
    /// The `"attribution"` of `--json`.
    pub fn json(&self) -> &'static str {
        match self {
            Self::Verified | Self::RemovedMember => "verified",
            Self::Own => "own",
            Self::Contradicted(_) => "contradicted",
            Self::Accepted => "content-accepted-earlier",
            Self::Unattributed => "unattributed",
        }
    }
}

/// One recipient of the revision, as its header lists it.
#[derive(Clone, Debug)]
pub struct RecipientRow {
    /// The recipient fingerprint.
    pub recipient: String,
    /// The signer fingerprint of the key its `bindings` entry gives it.
    pub signer: Option<String>,
    /// An agent grant, not a member.
    pub grant: bool,
    /// A key this machine counts as removed from this vault.
    pub removed: bool,
    /// The vault at the path still lists it.
    pub in_current: bool,
}

/// The audience of a value slot, as the header gives it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SlotAudience {
    Shared,
    Group(String),
    Private(String),
}

/// A value slot that differs between the revision and the vault at the
/// path, compared by ciphertext.
#[derive(Clone, Debug)]
pub struct SlotChange {
    pub name: String,
    pub audience: SlotAudience,
    pub op: Op,
}

/// The header view of a revision that lists or was signed by a removed key
/// (SPEC.md, Trust in a 4.0 vault, rule 10): recipients with the removed key
/// named, the schema and the changed value slots. It holds nothing of the
/// revision's meta or values, which were never opened.
pub struct HeaderView {
    /// The revision, as the user named it.
    pub git_ref: String,
    /// The signer's recipient fingerprint, and the signer fingerprint of the
    /// key the revision declares for it.
    pub signer: String,
    pub signer_key: String,
    pub label: Label,
    /// The keys the revision lists that this machine counts as removed (its
    /// signer too, when it is signed by one).
    pub listed_removed: BTreeSet<String>,
    /// Each group whose key the revision gives a key this machine recorded
    /// as removed from that group (committed or pending), and that key. Not
    /// empty only when `listed_removed` is: the revision's meta was read to
    /// find them, and nothing else of it.
    pub group_listed: Vec<(String, String)>,
    pub recipients: Vec<RecipientRow>,
    /// The schema entries that differ from the revision to the vault at the
    /// path.
    pub schema: Vec<(Op, String)>,
    pub slots: Vec<SlotChange>,
    /// Display names from the vault at the path, never from the revision.
    pub names: BTreeMap<String, String>,
}

/// The schema entries that differ: added to, removed from, or changed in
/// `new` since `old`.
fn schema_changes(old: &Vault4, new: &Vault4) -> Vec<(Op, String)> {
    let (was, now) = (&old.body.schema, &new.body.schema);
    let mut out = Vec::new();
    for (k, v) in now {
        match was.get(k) {
            None => out.push((Op::Added, k.clone())),
            Some(w) if w != v => out.push((Op::Changed, k.clone())),
            Some(_) => {}
        }
    }
    out.extend(
        was.keys()
            .filter(|k| !now.contains_key(*k))
            .map(|k| (Op::Removed, k.clone())),
    );
    out.sort_by(|a, b| a.1.cmp(&b.1));
    out
}

fn nonempty(s: &str) -> Option<&str> {
    (!s.is_empty()).then_some(s)
}

/// The value slots (name and audience) that differ between `old` and `new`,
/// compared by ciphertext.
fn slot_changes(old: &Vault4, new: &Vault4) -> Vec<SlotChange> {
    let empty = crate::types::SecretEntry::default();
    let names: BTreeSet<&String> = old
        .body
        .secrets
        .keys()
        .chain(new.body.secrets.keys())
        .collect();
    let mut out = Vec::new();
    for name in names {
        let (was, now) = (
            old.body.secrets.get(name).unwrap_or(&empty),
            new.body.secrets.get(name).unwrap_or(&empty),
        );
        let mut slots: BTreeMap<SlotAudience, (Option<&str>, Option<&str>)> = BTreeMap::new();
        let (shared_was, shared_now) = (nonempty(&was.shared), nonempty(&now.shared));
        if shared_was.is_some() || shared_now.is_some() {
            slots.insert(SlotAudience::Shared, (shared_was, shared_now));
        }
        for (g, blob) in &was.grouped {
            slots.entry(SlotAudience::Group(g.clone())).or_default().0 = Some(blob);
        }
        for (g, blob) in &now.grouped {
            slots.entry(SlotAudience::Group(g.clone())).or_default().1 = Some(blob);
        }
        for (o, blob) in &was.private {
            slots.entry(SlotAudience::Private(o.clone())).or_default().0 = Some(blob);
        }
        for (o, blob) in &now.private {
            slots.entry(SlotAudience::Private(o.clone())).or_default().1 = Some(blob);
        }
        for (audience, pair) in slots {
            let op = match pair {
                (None, Some(_)) => Op::Added,
                (Some(_), None) => Op::Removed,
                (Some(a), Some(b)) if a != b => Op::Changed,
                _ => continue,
            };
            out.push(SlotChange {
                name: name.clone(),
                audience,
                op,
            });
        }
    }
    out
}

/// One change to who can read or sign the vault, or to its policy, grants or
/// groups, from `old` to `new`. Every field is vault-supplied; none is a
/// secret value. Keys are recipient fingerprints.
#[derive(Clone, Debug)]
pub enum Change {
    Recipient {
        op: Op,
        key: String,
    },
    Signer {
        from: SignerSide,
        to: SignerSide,
    },
    SigningKey {
        key: String,
        fingerprint: String,
    },
    Policy,
    Grant {
        op: Op,
        name: String,
        key: Option<String>,
    },
    GroupMember {
        op: Op,
        group: String,
        key: String,
    },
}

/// The signer of one side of a [`Change::Signer`]: its recipient
/// fingerprint, the signer fingerprint of the key that side declares for it,
/// and whether this machine verified that pair (SPEC.md, Verified pairs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerSide {
    pub key: String,
    pub signer: String,
    pub verified: bool,
}

/// Whether the pair (`recipient`, `signer`) is verified on this machine:
/// `me`'s own pair, or a pair `records` hold verified.
fn verified_pair(records: Option<&PqTrust>, me: &Member, recipient: &str, signer: &str) -> bool {
    (me.recipient_fp().to_string() == recipient && me.signer_fp().to_string() == signer)
        || records
            .and_then(|r| r.pair_of(recipient))
            .is_some_and(|p| p.verified && p.signer == signer)
}

/// The display names `old` and `new` give each recipient, by recipient
/// fingerprint: the current ones, and for a key gone since the revision (a
/// removed member, a former signer) the name it had there. A side this
/// machine does not accept (`accepted` false) never overrides a name the
/// accepted side gives.
pub fn names(
    old: Option<(&Opened, bool)>,
    new: &Opened,
    new_accepted: bool,
) -> BTreeMap<String, String> {
    match old {
        Some((o, old_accepted)) if old_accepted && !new_accepted => {
            let mut names = new.meta.recipients.clone();
            names.extend(o.meta.recipients.clone());
            names
        }
        _ => {
            let mut names = old
                .map(|(o, _)| o.meta.recipients.clone())
                .unwrap_or_default();
            names.extend(new.meta.recipients.clone());
            names
        }
    }
}

/// The changes from `old` to `new`: recipients (members, not grants),
/// the signer and signing keys, the policy, grants and group members. A
/// signer is marked verified only by `me`'s own pair or a pair this
/// machine's records (those `new` was read with) hold verified.
pub fn changes(old: &Opened, new: &Opened, me: &Member) -> Vec<Change> {
    let members =
        |o: &Opened| -> BTreeSet<String> { o.header.shared.iter().map(fp_text).collect() };
    let (before, after) = (members(old), members(new));
    let mut out = Vec::new();
    out.extend(after.difference(&before).map(|k| Change::Recipient {
        op: Op::Added,
        key: k.clone(),
    }));
    out.extend(before.difference(&after).map(|k| Change::Recipient {
        op: Op::Removed,
        key: k.clone(),
    }));
    for (k, vk) in &new.file.body.bindings {
        if old.file.body.bindings.get(k).is_some_and(|was| was != vk) {
            out.push(Change::SigningKey {
                key: k.clone(),
                fingerprint: crate::pq::signer_fingerprint(&b64d(vk)).to_string(),
            });
        }
    }
    let signer = |o: &Opened| fp_text(&o.header.signer);
    if signer(old) != signer(new) {
        let side = |o: &Opened| {
            let key = signer(o);
            let signer = o.header.signer_key.fingerprint().to_string();
            SignerSide {
                verified: verified_pair(new.records(), me, &key, &signer),
                key,
                signer,
            }
        };
        out.push(Change::Signer {
            from: side(old),
            to: side(new),
        });
    }
    if old.file.body.policy != new.file.body.policy {
        out.push(Change::Policy);
    }
    for (name, g) in &new.meta.grants {
        match old.meta.grants.get(name) {
            Some(was) if was == g => {}
            was => out.push(Change::Grant {
                op: if was.is_some() {
                    Op::Changed
                } else {
                    Op::Added
                },
                name: name.clone(),
                key: Some(g.pubkey.clone()),
            }),
        }
    }
    out.extend(
        old.meta
            .grants
            .keys()
            .filter(|n| !new.meta.grants.contains_key(*n))
            .map(|n| Change::Grant {
                op: Op::Removed,
                name: n.clone(),
                key: None,
            }),
    );
    let groups: BTreeSet<&String> = old
        .meta
        .groups
        .keys()
        .chain(new.meta.groups.keys())
        .collect();
    let none = BTreeSet::new();
    for g in groups {
        let (was, now) = (
            old.meta.groups.get(g).unwrap_or(&none),
            new.meta.groups.get(g).unwrap_or(&none),
        );
        for (op, set) in [
            (Op::Added, now.difference(was)),
            (Op::Removed, was.difference(now)),
        ] {
            out.extend(set.map(|k| Change::GroupMember {
                op,
                group: g.clone(),
                key: k.clone(),
            }));
        }
    }
    out
}
