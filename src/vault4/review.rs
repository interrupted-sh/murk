// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk trust` of a 4.0 vault: a trust decision on a machine that has not
//! accepted the vault (a fresh machine, or one whose records refuse it), the
//! recovery of rule 7 when this machine's trust records are lost, `--re-add`
//! of a key recorded as removed, and the verification question for the
//! signer's pair (SPEC.md, Salvaging a revision from before a revoke, In
//! `murk trust`), also when the vault already loads.

use std::collections::BTreeSet;
use std::path::Path;

use super::seal::{self, Aud, AudienceKey, Slot};
use super::{
    Member, Place, accept, b64d, check, check_epochs, check_groups, epoch_records, format, fp_text,
    json, judge_in, place_of, places, read_file, record_vault, registry,
};
use crate::pqtrust;
use crate::validate::show;

/// One recipient as `murk trust` shows it.
pub struct ReviewMember {
    /// The full recipient fingerprint.
    pub recipient: String,
    /// The full signer fingerprint of its `bindings` entry, when it has one.
    pub signer: Option<String>,
    /// The display name the meta gives it.
    pub name: Option<String>,
}

/// An audience key the reviewed vault brings that this machine's records do
/// not hold yet (rules 5 and 9): another epoch, or another key under an
/// epoch this machine accepted. Private values and agent grants are direct
/// seals with no audience key, so only `shared` and the groups have one.
pub struct NewKey {
    /// The audience as murk names it: `shared` or `group G`.
    pub audience: String,
    pub epoch: String,
    /// Its maker: the recipient fingerprint of the vault's signer.
    pub maker: String,
    /// The maker's signer fingerprint: the verifying key that signed the
    /// vault.
    pub maker_signer: String,
    /// The display name the meta gives the maker.
    pub maker_name: Option<String>,
    /// Whether the maker is a member of the audience in this machine's
    /// records, as a load judges it (rule 9). `None` with no trust records
    /// (a first trust or the recovery): there is nothing to judge it by.
    pub member: Option<bool>,
}

impl NewKey {
    /// Whether this machine's records say the maker is outside the audience.
    pub fn outsider(&self) -> bool {
        self.member == Some(false)
    }
}

/// What `murk trust` shows before it accepts a 4.0 vault.
#[allow(clippy::struct_excessive_bools)] // each a separate fact the command shows
pub struct Review {
    pub vault_id: String,
    pub generation: u64,
    /// The signer's full pair: recipient and signer fingerprints.
    pub signer: (String, String),
    pub signer_name: Option<String>,
    /// Every recipient but the agent grants.
    pub members: Vec<ReviewMember>,
    /// Whether this machine's trust records for the vault are lost, so this
    /// is the recovery of rule 7.
    pub lost: bool,
    /// Whether the counter is at 2^53 − 1 (rule 13).
    pub at_limit: bool,
    /// Whether the vault already loads here, so `murk trust` records
    /// nothing but the answer to the verification question.
    pub already: bool,
    /// Whether the signer's pair is this machine's own (derived from the key
    /// loaded for this run), so the verification question is not asked:
    /// nothing about the own pair is stored as verified.
    pub own: bool,
    /// The keys `--re-add` names, by recipient fingerprint, and whether the
    /// vault lists each.
    pub re_add: Vec<(String, bool)>,
    /// Every audience key the vault brings that this machine's records do
    /// not hold, with its maker.
    pub new_keys: Vec<NewKey>,
    /// When other places share the trust records this changes: the note
    /// naming them (rule 7, Changes reach every place).
    pub places: Option<String>,
}

/// How `murk trust` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trusted {
    /// The trust question was answered no; nothing was written.
    Declined,
    /// The vault already loaded here; at most the signer's verified flag was
    /// set.
    Already,
    /// The vault was accepted and recorded.
    Recorded,
}

/// What `murk trust --re-add K` lifts for the reviewed vault: K's removal
/// from the vault, and its removal from each group the vault gives it the
/// key of (rule 10, Removal from a group). A removal from a group the
/// vault does not give K stays.
fn lift_readd(r: &mut pqtrust::PqTrust, key: &str, groups: &registry::GroupMap) {
    r.lift_removal(key);
    for (g, members) in groups {
        if members.contains(key) {
            r.lift_group_removal(g, key);
        }
    }
}

/// Whether `signer` may make a new key for `aud` by this machine's records
/// `r`, as a load judges the vault's signer (rule 9): not recorded as
/// removed; for `shared` a member of the vault as recorded here; for a group
/// a member of it in the vault and as recorded here, and not recorded as
/// removed from it (a group the records do not hold: a member of the group
/// it made, judged against its members at deletion as rule 7 judges it).
fn records_member(
    r: &pqtrust::PqTrust,
    aud: &Aud,
    signer: &str,
    groups: &registry::GroupMap,
    listed: &BTreeSet<String>,
) -> bool {
    if r.is_removed(signer) {
        return false;
    }
    match aud {
        Aud::Group(g) => {
            groups.get(g).is_some_and(|m| m.contains(signer))
                && !r.is_group_removed(g, signer)
                && match r.groups.get(g) {
                    Some(m) => m.contains(signer),
                    None => r.deleted_groups.get(g).is_none_or(|d| {
                        d.contains(signer) || d.iter().all(|k| !listed.contains(k))
                    }),
                }
        }
        _ => r.trusted.contains(signer),
    }
}

/// The audience keys of `envelopes` that `known` does not hold, each made by
/// `signer` and judged against the records `r` (none: no records to judge
/// by). `commits` holds the commitments of the keys the reviewer opens; a
/// key it cannot open is compared by its epoch id, as a load compares it.
#[allow(clippy::too_many_arguments)] // the vault's audiences, its signer and the records judging them
fn new_keys(
    envelopes: &format::Envelopes,
    commits: &std::collections::BTreeMap<String, String>,
    known: &super::KnownKeys,
    r: Option<&pqtrust::PqTrust>,
    signer: &str,
    signer_fp: &str,
    signer_name: Option<&String>,
    groups: &registry::GroupMap,
    listed: &BTreeSet<String>,
) -> Vec<NewKey> {
    let shared = (Aud::Shared, &envelopes.shared.epoch);
    let each = envelopes
        .groups
        .iter()
        .map(|(g, e)| (Aud::Group(g.clone()), &e.epoch));
    std::iter::once(shared)
        .chain(each)
        .filter(|(aud, epoch)| !known.holds(&aud.label(), epoch, commits.get(&aud.label())))
        .map(|(aud, epoch)| NewKey {
            audience: aud.show(),
            maker_signer: signer_fp.to_string(),
            epoch: epoch.clone(),
            maker: signer.to_string(),
            maker_name: signer_name.cloned(),
            member: r.map(|r| records_member(r, &aud, signer, groups, listed)),
        })
        .collect()
}

/// The removed key `name` names: a display name in the meta, a full
/// recipient key the vault lists, or a full recipient fingerprint.
fn re_add_key(
    name: &str,
    meta: &format::Meta4,
    h: &check::Header,
    records: &pqtrust::PqTrust,
) -> Result<String, String> {
    let named = meta
        .recipients
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(k, _)| k.clone())
        .or_else(|| {
            h.recipients
                .iter()
                .find(|(r, _)| r.to_string() == name)
                .map(|(_, f)| fp_text(f))
        })
        .or_else(|| {
            name.parse::<crate::pq::Fingerprint>()
                .ok()
                .map(|f| f.to_string())
                .filter(|f| f == name)
        })
        .ok_or_else(|| {
            format!(
                "--re-add {}: give the name the vault lists, or the key's full recipient fingerprint",
                show(name)
            )
        })?;
    let in_removed_group = meta
        .groups
        .iter()
        .any(|(g, m)| m.contains(&named) && records.is_group_removed(g, &named));
    if !records.is_removed(&named) && !in_removed_group {
        return Err(format!(
            "--re-add {}: {named} is not recorded as removed from this vault on this machine",
            show(name)
        ));
    }
    Ok(named)
}

/// `murk trust` of the 4.0 vault at `path` with `me`'s key. The vault must
/// pass every load-time check, its signature must verify, and `me` must be
/// one of its members. It never replaces a pinned pair (`--re-add`
/// included), and refuses a vault that lists or was signed by a key this
/// machine holds as removed unless `re_add` names the key. A vault that
/// already loads here is left as it is: `confirm` is not asked. Otherwise
/// `confirm` sees the [`Review`]; when it says yes, the trust file records
/// the vault ([`record_vault`]: the signer's pair confirmed, the other
/// entries on the signer's word by the vouching rule), this member's own
/// pair, the epochs and the marks, and takes the re-added keys out of the
/// removals. A recovery first keeps the unreadable file's bytes
/// ([`pqtrust::recover`]). Then `verify` asks the verification question for
/// the signer's pair, unless it is the own pair; a yes sets the flag of
/// that exact pair when it is recorded, and a no or no answer leaves the
/// flag as it was.
#[allow(clippy::too_many_lines)] // one step per check of a trust decision, in order
pub fn trust(
    path: &Path,
    me: &Member,
    re_add: &[String],
    confirm: impl FnOnce(&Review) -> bool,
    verify: impl FnOnce(&Review) -> Option<bool>,
) -> Result<Trusted, String> {
    let path_str = path.to_string_lossy().into_owned();
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The version first: a newer file says so, whatever else is wrong.
    let v = format::parse(&bytes)?;
    // As in 3.0, the variable does not decide `murk trust`, but a value not
    // of its form refuses it.
    super::env_pairs()?;
    let id = v.body.vault_id.clone();
    let (mut records, lost) = match pqtrust::read(&path_str, &id) {
        Ok(r) => (r, false),
        Err(_) if pqtrust::is_lost(&path_str, &id) && re_add.is_empty() => (None, true),
        Err(e) => return Err(e),
    };
    let h = check::header(&v)?;
    // A new place: the lineage check, and the place decision before the
    // review when it fails (rule 7).
    let info = places::assess(path, &bytes, &v, records.as_ref());
    // The proof that this `murk trust` may list its place: at a new place
    // only the place decision gives it (rule 7: every `murk trust` there
    // that would change the records needs it).
    let mut decided: Option<places::Cleared> = None;
    if info.read_only()
        && let Some(r) = &records
    {
        decided = Some(places::decide(
            path,
            &info,
            r,
            places::NO_LINEAGE,
            vec![
                format!("list {} as a place of vault {id}", path.display()),
                "then review the vault, and record what you accept at every place of the vault"
                    .into(),
            ],
        )?);
        records = pqtrust::read(&path_str, &id)?;
    }
    if !h.lists(&me.fp) || h.grants.contains(&me.fp) {
        return Err(format!(
            "your key ({}) is not a member of {}, so murk cannot review it. Ask a member to authorize it with the bundle `murk init --pq` prints",
            me.recipient_fp().short(),
            path.display()
        ));
    }
    let signer = fp_text(&h.signer);
    let signer_fp = h.signer_key.fingerprint().to_string();
    if h.signer == me.fp && h.signer_key.to_bytes() != me.verifying_key {
        return Err(format!(
            "the vault is signed as your key under a signing key that is not yours: {}",
            check::TAMPERED
        ));
    }
    let pair_of = |k: &str| {
        v.body
            .bindings
            .get(k)
            .map(|vk| crate::pq::signer_fingerprint(&b64d(vk)).to_string())
    };

    // The meta, for the names, the groups and the keys --re-add names.
    let vid = v.vault_id();
    let shared = AudienceKey::unwrap(
        &me.seed.identity(),
        &vid,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .map_err(|e| format!("the shared envelope {e}: {}", check::TAMPERED))?
    .ok_or_else(|| {
        format!(
            "the shared envelope has no stanza for your key: {}",
            check::TAMPERED
        )
    })?;
    let meta_plain = shared
        .open(&vid, &Slot::Meta, &b64d(&v.body.meta))
        .map_err(|e| format!("the meta {e}: {}", check::TAMPERED))?;
    let meta = format::parse_meta(&meta_plain)?;
    let groups = check::meta(&v, &h, &meta)?;
    let commits = super::key_commits(&v, me);
    let epochs = epoch_records(&v.body.envelopes, &h.shared, &groups, &commits);
    let listed: BTreeSet<String> = h.recipients.iter().map(|(_, f)| fp_text(f)).collect();

    let mut readd = BTreeSet::new();
    if !re_add.is_empty() {
        let r = records.as_ref().ok_or_else(|| {
            "--re-add: this machine records no removal from this vault".to_string()
        })?;
        for name in re_add {
            readd.insert(re_add_key(name, &meta, &h, r)?);
        }
    }
    let record_checks = |r: &pqtrust::PqTrust| -> Result<(), String> {
        if r.is_removed(&signer) && !readd.contains(&signer) {
            return Err(format!(
                "{} is signed by {signer}, which this machine recorded as removed from this vault. Review it, then run `murk trust --re-add {signer}` to trust that key again",
                path.display()
            ));
        }
        if let Some(removed) = listed
            .iter()
            .find(|k| r.is_removed(k) && !readd.contains(*k))
        {
            return Err(super::removed_listed(path, removed, r));
        }
        for (g, members) in &meta.groups {
            if let Some(k) = members
                .iter()
                .find(|k| r.is_group_removed(g, k) && !readd.contains(*k))
            {
                return Err(super::group_removed_listed(path, g, k));
            }
        }
        if let Some(p) = r.pair_of(&signer)
            && p.signer != signer_fp
        {
            return Err(format!(
                "the vault is signed as {signer} with signer {signer_fp}, but this machine pins signer {}. A pinned pair is never replaced: {}",
                p.signer,
                check::TAMPERED
            ));
        }
        for k in v.body.bindings.keys() {
            let s = pair_of(k).expect("a bindings key");
            if let Some(other) = r.pair_with_signer(&s)
                && other.recipient != *k
            {
                return Err(format!(
                    "the vault pairs {} with signer {s}, which this machine pins for another recipient: {}",
                    show(k),
                    check::TAMPERED
                ));
            }
            if readd.contains(k)
                && let Some(p) = r.pair_of(k)
                && p.signer != s
            {
                return Err(format!(
                    "the vault pairs {k}, which --re-add names, with signer {s}, but this machine pins signer {} for it. A pinned pair is never replaced, by `murk trust` or by --re-add: the way out is a new key for that member",
                    p.signer
                ));
            }
        }
        check_epochs(r, &epochs)
    };
    if let Some(r) = &records
        && let Err(refusal) = record_checks(r)
    {
        // At a new place a refusal that reads the records needs the place
        // decision; on "same vault" the place is listed and the refusal
        // stands with its usual way forward.
        if info.is_new() && !info.read_only() {
            places::decide(
                path,
                &info,
                r,
                &format!("this machine's records refuse it: {refusal}"),
                vec![format!("list {} as a place of vault {id}", path.display())],
            )?;
        }
        return Err(refusal);
    }
    if let Some(mismatch) =
        crate::trust::env_expected_vault()?.and_then(|e| e.mismatch(&id, v.body.generation))
    {
        return Err(mismatch.message(&path_str));
    }

    let place = place_of(path);
    // The records with the keys --re-add names no longer removed: what
    // `murk trust` judges the vault by.
    let lifted = records.as_ref().map(|r| {
        let mut r = r.clone();
        for k in &readd {
            lift_readd(&mut r, k, &meta.groups);
        }
        r
    });
    // A vault that already loads here, once the keys --re-add names are no
    // longer removed, is left as it is: only their removal records (committed
    // or pending) are cleared, whether or not the vault lists them.
    let already = !lost
        && lifted.as_ref().is_some_and(|r| {
            judge_in(&v, &h, me, Some(r), None, &place, path).is_ok()
                && check_groups(r, &meta.groups, &v.body.envelopes, &commits, &[], &h, path).is_ok()
        });
    // Every audience key the records do not hold, and whether its maker is a
    // member of the audience here (rules 5 and 9).
    let new_keys = new_keys(
        &v.body.envelopes,
        &commits,
        &super::KnownKeys::of(lifted.as_ref(), &[], super::branch_of(path).as_deref()),
        lifted.as_ref(),
        &signer,
        &signer_fp,
        meta.recipients.get(&signer),
        &meta.groups,
        &listed,
    );
    // At a new place, a `murk trust` that would change the records needs the
    // place decision before its review: a trust decision or a `--re-add`.
    let ask = |reason: &str| -> Result<places::Cleared, String> {
        let r = records
            .as_ref()
            .ok_or_else(|| "internal error: a new place with no records".to_string())?;
        places::decide(
            path,
            &info,
            r,
            reason,
            vec![
                format!("list {} as a place of vault {id}", path.display()),
                "then review the vault, and record what you accept at every place of the vault"
                    .into(),
            ],
        )
    };
    if decided.is_none() && info.is_new() && (!already || !readd.is_empty()) {
        decided = Some(ask(if already {
            "`--re-add` changes its records"
        } else {
            "this machine's records do not accept it yet"
        })?);
    }
    let review = Review {
        vault_id: id.clone(),
        generation: v.body.generation,
        signer: (signer.clone(), signer_fp.clone()),
        signer_name: meta.recipients.get(&signer).cloned(),
        members: h
            .recipients
            .iter()
            .filter(|(_, f)| h.shared.contains(f))
            .map(|(_, f)| {
                let k = fp_text(f);
                ReviewMember {
                    signer: pair_of(&k),
                    name: meta.recipients.get(&k).cloned(),
                    recipient: k,
                }
            })
            .collect(),
        lost,
        at_limit: v.body.generation == json::MAX_UINT,
        already,
        own: h.signer == me.fp,
        re_add: readd
            .iter()
            .map(|k| (k.clone(), listed.contains(k)))
            .collect(),
        new_keys,
        places: records
            .as_ref()
            .and_then(|r| places::changes_reach(r, &info.place)),
    };
    // The stop point of the trust file's replace: `--re-add`'s or a trust
    // decision's.
    let point = if readd.is_empty() { "trust" } else { "re-add" };
    if (!already || !readd.is_empty()) && !confirm(&review) {
        return Ok(Trusted::Declined);
    }
    let verified = if review.own { None } else { verify(&review) };

    if already {
        let flag = verified == Some(true)
            && records
                .as_ref()
                .and_then(|r| r.pair_of(&signer))
                .is_some_and(|p| p.signer == signer_fp && !p.verified);
        if flag || !readd.is_empty() {
            // The verified flag is known only after the review.
            if decided.is_none() && info.is_new() {
                decided = Some(ask("recording the pair as verified changes its records")?);
            }
            let cleared = decided.clone().or_else(|| info.cleared(&id));
            let at = cleared
                .as_ref()
                .map_or(pqtrust::At::Unlisted, pqtrust::At::Listing);
            pqtrust::update(&path_str, &id, point, at, |txn| {
                for k in &readd {
                    lift_readd(txn, k, &meta.groups);
                }
                if flag {
                    registry::set_verified(txn, &signer, &signer_fp, true);
                }
                Ok(())
            })?;
        }
        return Ok(Trusted::Already);
    }

    let fork = v.fork_fingerprint();
    let generation = v.body.generation;
    let record = |txn: &mut pqtrust::Txn| -> Result<(), String> {
        for k in &readd {
            lift_readd(txn, k, &meta.groups);
        }
        record_vault(
            txn,
            me,
            &h,
            &v.body.bindings,
            &meta,
            generation,
            &place,
            true,
        )?;
        accept(
            txn,
            me,
            &h.shared,
            &meta.groups,
            &epochs,
            generation,
            &place,
            &fork,
            true,
        )?;
        if verified == Some(true) {
            registry::set_verified(txn, &signer, &signer_fp, true);
        }
        // `murk trust` of an earlier revision lowers the branch's mark (or,
        // outside git, the overall mark), and no other.
        match &place {
            Place::Branch(b) => {
                txn.branches.insert(b.clone(), generation);
                txn.branch_heads.insert(b.clone(), fork.clone());
            }
            Place::NotARepo => {
                txn.generation = generation;
                txn.head.clone_from(&fork);
            }
            Place::Detached => {}
        }
        Ok(())
    };
    let cleared = decided.or_else(|| info.cleared(&id).filter(|_| !info.is_new()));
    let at = cleared
        .as_ref()
        .map_or(pqtrust::At::Unlisted, pqtrust::At::Listing);
    if lost {
        pqtrust::recover(&path_str, &id, at, record)?;
    } else {
        pqtrust::update(&path_str, &id, point, at, record)?;
    }
    Ok(Trusted::Recorded)
}
