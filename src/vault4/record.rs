// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::format::Meta4;
use super::{
    Member, Opened, Place, Removals, b64d, check, check_epochs, check_groups, check_vault_values,
    env_pairs, epoch_records, judge_in, load_baseline, registry, unchanged, values,
};
use crate::pq::fp_text;
use crate::pqtrust::{self, EpochRecord, PqTrust};

/// Record a current keyed load in the trust file (SPEC.md, What a load
/// records): the vault's trusted recipients, groups and registry entries by
/// the vouching rule ([`record_vault`]), this member's own pair, the epochs
/// and the marks. A load is current when it is newer than every vault this
/// machine accepted, outside git or on a branch accepted here before. A load
/// on such a branch that is not current only raises the branch's mark (and
/// records the removals of the members its previous mark listed). A load
/// never gives a branch its first mark, and a load on a detached HEAD, on a
/// branch never accepted here, on a machine with no trust records, under
/// `MURK_TRUSTED_SIGNERS`, or while the trust file holds a pending removal
/// (rule 12: only the next write completes it) records nothing, nor does one
/// that would change nothing. Each of those still takes the pin lock and is
/// judged again on the records the lock holder reads, as a save's publish
/// step does: another process may have recorded a vault since this load read
/// them, and a transition those records refuse (its signer, a removal, the
/// rollback mark, a group change, an epoch, a lost trust file) fails the
/// load with that refusal, as in 3.0, and nothing is recorded. A load whose
/// records cannot be locked (the pin lock not taken, or its candidates
/// moving at every attempt) was not judged under the lock, so it fails too
/// and prints nothing. Only a load with no trust records, or whose records
/// cannot be written, takes no lock (a read never refuses because it cannot
/// write); a failure to write the trust file or the pin after the judgement
/// is a warning.
#[allow(clippy::too_many_lines)] // one step per rule a load applies, in order
pub(super) fn record_load(
    path: &Path,
    o: &Opened,
    me: &Member,
    records: Option<&PqTrust>,
    place: &Place,
    expect: Option<&[u8]>,
) -> Result<(), String> {
    // Lock-free, as 3.0 is where it takes no pin lock: a machine with no
    // trust records (where a 4.0 load never writes the first ones), and a
    // machine whose records cannot be written (`MURK_NO_SIGNER_PIN`, no
    // usable home, a read-only pin directory). Those loads were judged
    // once, on the records they read.
    let lockless = || expect.map_or(Ok(()), |b| unchanged(path, b));
    let Some(r) = records else {
        return lockless();
    };
    if pqtrust::write_guard(&path.to_string_lossy()).is_err() {
        return lockless();
    }
    // Every other load takes the pin lock and is judged again on the
    // records the lock holder reads, as 3.0 re-assesses every trusted load
    // there, also one that records nothing: a load under
    // `MURK_TRUSTED_SIGNERS` (judged with the variable's pairs), on a
    // detached HEAD or a branch never accepted here, or one that would
    // change nothing. A refusal there fails the load; only a failure to
    // write the records is a warning. Such a load leaves the update with
    // `NOTHING_TO_RECORD`, so nothing is written.
    let env = env_pairs()?;
    let known = match place {
        Place::NotARepo => true,
        Place::Branch(b) => r.accepted_branch(b),
        Place::Detached => false,
    };
    let epochs = epoch_records(
        &o.file.body.envelopes,
        &o.header.shared,
        &o.groups,
        &o.commits,
    );
    let fork = o.file.fork_fingerprint();
    let generation = o.file.body.generation;
    let mark = match place {
        Place::Branch(b) => r.branches.get(b).copied().unwrap_or(0),
        _ => r.generation,
    };
    // A pending removal is completed only by the next write (rule 12), and a
    // read never writes the trust file around one: while one is pending, a
    // load is judged under the lock and records nothing.
    let records_something = env.is_none()
        && known
        && r.pending_removals.is_empty()
        && r.pending_group_removals.is_empty()
        && !(generation <= r.generation && mark >= generation)
        // A load that a repair opened (V2, The way out) records nothing: the
        // save that replaces the named values records the vault it writes.
        && o.repair.is_empty();
    // A key this machine recorded with no commitment (a load by a key
    // outside the audience), judged now by a member's load: the load
    // records its commitment even when it records nothing else.
    let fills = env.is_none() && epochs.iter().any(|e| fills_commitment(r, e));
    let mut verdict = None;
    let cleared = o.place.cleared(&o.file.body.vault_id);
    let at = cleared
        .as_ref()
        .map_or(pqtrust::At::Unlisted, pqtrust::At::Listing);
    let result = pqtrust::update(
        &path.to_string_lossy(),
        &o.file.body.vault_id,
        "load",
        at,
        |txn| {
            // The file the command read must still be at the path, checked
            // under the lock set, before anything is written.
            if let Some(b) = expect
                && let Err(e) = unchanged(path, b)
            {
                verdict = Some(Err(e.clone()));
                return Err(e);
            }
            let judged = if txn.is_fresh() {
                Err(format!(
                    "the trust records of {} were removed while it loaded. Run the command again",
                    path.display()
                ))
            } else {
                judge_in(
                    &o.file,
                    &o.header,
                    me,
                    Some(&**txn),
                    env.as_ref(),
                    place,
                    path,
                )
                .and_then(|()| {
                    check_groups(
                        txn,
                        &o.meta.groups,
                        &o.file.body.envelopes,
                        &o.commits,
                        &[],
                        &o.header,
                        path,
                    )
                })
                .and_then(|()| check_epochs(txn, &epochs))
                .and_then(|()| {
                    let repair: Vec<&String> = o.repair.iter().collect();
                    check_vault_values(txn, &o.file, &o.header, &o.meta, me, place, &repair)
                })
            };
            verdict = Some(judged.clone());
            judged?;
            // The audiences this load compared with their 3.x side leave
            // the list of unchecked ones (SPEC.md, M7), in this write.
            let cleared = env.is_none()
                && txn.pending_removals.is_empty()
                && txn.pending_group_removals.is_empty()
                && txn
                    .migration
                    .as_ref()
                    .is_some_and(|m| m.unchecked.iter().any(|l| o.compared_unchecked.contains(l)));
            if cleared && let Some(m) = txn.migration.as_mut() {
                m.unchecked.retain(|l| !o.compared_unchecked.contains(l));
            }
            if !records_something
                || !txn.pending_removals.is_empty()
                || !txn.pending_group_removals.is_empty()
            {
                if fills
                    && txn.pending_removals.is_empty()
                    && txn.pending_group_removals.is_empty()
                    && epochs.iter().any(|e| fills_commitment(txn, e))
                {
                    fill_commitments(txn, &epochs);
                    return Ok(());
                }
                if cleared {
                    return Ok(());
                }
                return Err(NOTHING_TO_RECORD.into());
            }
            let snap = values::snapshot(&o.file, &o.meta.groups, &fp_text(&me.fp));
            if generation > txn.generation {
                let stamps = values::group_changes(txn, place, &o.meta.groups, &epochs);
                record_vault(
                    txn,
                    me,
                    &o.header,
                    &o.file.body.bindings,
                    &o.meta,
                    generation,
                    place,
                    false,
                )?;
                accept(
                    txn,
                    me,
                    &o.header.shared,
                    &o.meta.groups,
                    &epochs,
                    generation,
                    place,
                    &fork,
                    false,
                    &snap,
                    &values::Fallback::All,
                )?;
                values::stamp(txn, &stamps, generation, &fork, true);
                Ok(())
            } else {
                // The branch's next state, though not current: it still
                // records the removals it carries from the vault accepted at
                // the branch's previous mark: the members that vault listed
                // and this one does not, and the keys it took out of a group
                // while they stay in the vault.
                if let Place::Branch(b) = place
                    && generation > txn.branches.get(b).copied().unwrap_or(0)
                    && txn.members_at_mark.contains_key(b)
                {
                    let listed: BTreeSet<String> = o
                        .header
                        .recipients
                        .iter()
                        .map(|(_, f)| fp_text(f))
                        .collect();
                    let (before_members, before_groups) = load_baseline(txn, place, false);
                    Removals::between(&before_members, &before_groups, &listed, &o.meta.groups)
                        .record(txn, generation);
                }
                // A next-state load that changes a group against the
                // branch's mark raises its stamp and names no fence
                // revision (rule 10, The group bound).
                if let Place::Branch(b) = place
                    && generation > txn.branches.get(b).copied().unwrap_or(0)
                {
                    let stamps = values::group_changes(txn, place, &o.meta.groups, &epochs);
                    values::stamp(txn, &stamps, generation, &fork, false);
                }
                advance_branch(
                    txn,
                    &o.header.shared,
                    &o.meta.groups,
                    &epochs,
                    generation,
                    place,
                    &fork,
                    false,
                    &snap,
                );
                Ok(())
            }
        },
    );
    match (verdict, result) {
        // The judgement under the lock refused, or the update stopped
        // before it because the records it read under the lock refuse (a
        // lost trust file, a collision, the kind): that refusal is the
        // load's, whatever the records say later.
        (Some(Err(refusal)), _) | (None, Err(pqtrust::UpdateError::Refused(refusal))) => {
            Err(refusal)
        }
        // The records could not be locked (the lock not taken, or its
        // candidates moving at every attempt), so this load, whose records
        // are writable, was never judged again under the lock: it fails
        // closed and prints nothing.
        (_, Err(pqtrust::UpdateError::Unlocked(e))) => Err(format!(
            "this load was not judged again under the lock of this machine's trust records, so murk shows nothing: {e}"
        )),
        (_, Ok(())) => Ok(()),
        (Some(Ok(())), Err(pqtrust::UpdateError::Refused(e))) if e == NOTHING_TO_RECORD => Ok(()),
        // The judged load could not be recorded: a read never refuses
        // because it cannot write. This includes `record_vault` or `accept`
        // failing after the judgement under the lock passed (this machine
        // already pins the loading key's own recipient to another signing
        // key, say): the vault was accepted on those records, so failing to
        // record it is a warning, not a refusal.
        (_, Err(e)) => {
            eprintln!("warn could not record this load in the trust file: {e}");
            Ok(())
        }
    }
}

/// How [`record_load`]'s update ends for a load that records nothing: no
/// error to report, and nothing written.
const NOTHING_TO_RECORD: &str = "nothing to record";

/// What recording an accepted vault (a current load, `murk trust`) does to
/// the trusted set, the groups and the registry, in the order of rule 4
/// under Trust in a 4.0 vault. The signature and the signer were judged
/// before. Then come the removals the vault carries: a vault newer than
/// every one this machine accepted records each trusted member it no longer
/// lists as removed (rule 10), before any entry is judged, so that the
/// removal of a voucher drops what they vouched for; its revoked grants'
/// ids are recorded as seen. Then the trusted set becomes the vault's
/// members, the signer's own pair is confirmed when `confirms_signer`
/// (`murk trust`), every pair held on a word that no longer counts is
/// dropped (judged with the groups as recorded before and the vault's
/// groups), the vault's entries are pinned on the signer's word where the
/// signer may vouch for them, and the vault's groups replace the recorded
/// ones, a deleted group's members kept.
pub(super) fn record_vault(
    r: &mut PqTrust,
    me: &Member,
    h: &check::Header,
    bindings: &BTreeMap<String, String>,
    meta: &Meta4,
    generation: u64,
    place: &Place,
    confirms_signer: bool,
) -> Result<(), String> {
    let groups = &meta.groups;
    let signer = fp_text(&h.signer);
    let members: BTreeSet<String> = h.shared.iter().map(fp_text).collect();
    if generation > r.generation {
        let (before_members, before_groups) = load_baseline(r, place, true);
        Removals::between(&before_members, &before_groups, &members, groups).record(r, generation);
    }
    for (k, ids) in &meta.revoked_grants {
        r.revoked_grants_seen
            .entry(k.clone())
            .or_default()
            .extend(ids.iter().cloned());
    }
    r.trusted = members;
    let trusted = r.trusted.clone();
    r.ever_trusted.extend(trusted);
    r.grants.extend(h.grants.iter().map(fp_text));
    if confirms_signer && h.signer != me.fp {
        registry::confirm(r, &signer, &h.signer_key.fingerprint().to_string(), false)?;
    }
    let dropped = registry::drop_unbelieved(r, groups);
    let entries: BTreeMap<String, String> = bindings
        .iter()
        .map(|(k, vk)| {
            (
                k.clone(),
                crate::pq::signer_fingerprint(&b64d(vk)).to_string(),
            )
        })
        .collect();
    registry::pin_entries(r, &entries, &signer, &fp_text(&me.fp), groups, &dropped)?;
    replace_groups(r, groups);
    Ok(())
}

/// The vault's groups replace the recorded ones. A recorded group the vault
/// no longer holds is kept in `deleted_groups` with its members, until a
/// vault holds a group of that name again.
pub(super) fn replace_groups(r: &mut PqTrust, groups: &registry::GroupMap) {
    let old = std::mem::replace(&mut r.groups, groups.clone());
    for (g, members) in old {
        if !groups.contains_key(&g) {
            r.deleted_groups.insert(g, members);
        }
    }
    r.deleted_groups.retain(|g, _| !groups.contains_key(g));
}

/// The facts an accepted vault leaves in the trust file: this member's own
/// pair, the epochs, the overall mark and, outside git, its fork
/// fingerprint, and on a branch its mark, fork fingerprint and `members`
/// (the vault's `shared` audience), with the value record (rule 14): the
/// branch's from `snap` when its mark moves, and the fallback as `fallback`
/// says. Only `own` (an own save, `murk init`, `murk trust`) gives a branch
/// its first mark.
pub(super) fn accept(
    r: &mut PqTrust,
    me: &Member,
    members: &BTreeSet<[u8; 32]>,
    groups: &registry::GroupMap,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    own: bool,
    snap: &values::Snapshot,
    fallback: &values::Fallback<'_>,
) -> Result<(), String> {
    accept_as(
        r,
        (&fp_text(&me.fp), &me.signer_fp().to_string()),
        members,
        groups,
        epochs,
        generation,
        place,
        fork,
        own,
        snap,
        fallback,
    )
}

/// [`accept`] for the member whose recipient and signer fingerprints are
/// `(mine, signer)`.
pub(super) fn accept_as(
    r: &mut PqTrust,
    (mine, signer): (&str, &str),
    members: &BTreeSet<[u8; 32]>,
    groups: &registry::GroupMap,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    own: bool,
    snap: &values::Snapshot,
    fallback: &values::Fallback<'_>,
) -> Result<(), String> {
    r.record_pair(mine, signer, None)?;
    r.trusted.insert(mine.to_string());
    r.ever_trusted.insert(mine.to_string());
    record_epochs(r, epochs);
    if generation >= r.generation {
        r.generation = generation;
        r.head = fork.to_string();
    }
    // Whose line (rule 14, The fallback): decided by the mark before this
    // recording, so a first mark follows the rule of a place with no mark.
    let marked = matches!(place, Place::Branch(b) if r.accepted_branch(b));
    advance_branch(
        r, members, groups, epochs, generation, place, fork, own, snap,
    );
    values::record_fallback(r, snap, fallback, marked);
    Ok(())
}

/// Record the epochs of an accepted vault (rule 5): each becomes its
/// audience's current epoch; an epoch recorded before keeps its record and
/// takes the key commitment of the accepted vault when this machine opens
/// that key (a key judged new under a known epoch replaces the old one).
fn record_epochs(r: &mut PqTrust, epochs: &[EpochRecord]) {
    for e in epochs {
        for x in r.epochs.iter_mut().filter(|x| x.audience == e.audience) {
            x.current = x.epoch == e.epoch;
        }
        match r
            .epochs
            .iter_mut()
            .find(|x| x.audience == e.audience && x.epoch == e.epoch)
        {
            Some(x) => {
                if !e.key_sha256.is_empty() {
                    x.key_sha256.clone_from(&e.key_sha256);
                }
            }
            None => r.epochs.push(EpochRecord {
                current: true,
                ..e.clone()
            }),
        }
    }
}

/// Whether `e`, an epoch a member's accepted load opened, fills a record
/// this machine holds for it with no key commitment.
fn fills_commitment(r: &PqTrust, e: &EpochRecord) -> bool {
    !e.key_sha256.is_empty()
        && (r
            .epochs
            .iter()
            .any(|x| x.audience == e.audience && x.epoch == e.epoch && x.key_sha256.is_empty())
            || r.epochs_at_mark.values().any(|m| {
                m.get(&e.audience)
                    .is_some_and(|x| x.epoch == e.epoch && x.key_sha256.is_empty())
            }))
}

/// Give each record of `epochs` this machine holds with no key commitment
/// the commitment the accepted load computed (rule 5).
fn fill_commitments(r: &mut PqTrust, epochs: &[EpochRecord]) {
    for e in epochs.iter().filter(|e| !e.key_sha256.is_empty()) {
        for x in r
            .epochs
            .iter_mut()
            .filter(|x| x.audience == e.audience && x.epoch == e.epoch && x.key_sha256.is_empty())
        {
            x.key_sha256.clone_from(&e.key_sha256);
        }
        for m in r.epochs_at_mark.values_mut() {
            if let Some(x) = m.get_mut(&e.audience)
                && x.epoch == e.epoch
                && x.key_sha256.is_empty()
            {
                x.key_sha256.clone_from(&e.key_sha256);
            }
        }
    }
}

/// Raise the mark of the branch checked out to `generation` (a branch with
/// no mark only when `own`), with its fork fingerprint, members, groups,
/// epochs and value record (`snap`, rule 14). Each epoch of a group that the
/// old mark held and the new one does not (another epoch of the group, or
/// no group) is recorded as replaced (rule 10, V7).
fn advance_branch(
    r: &mut PqTrust,
    members: &BTreeSet<[u8; 32]>,
    groups: &registry::GroupMap,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    own: bool,
    snap: &values::Snapshot,
) {
    if let Place::Branch(b) = place
        && (own || r.accepted_branch(b))
    {
        let mark = r.branches.entry(b.clone()).or_insert(0);
        if generation >= *mark {
            *mark = generation;
            r.branch_heads.insert(b.clone(), fork.to_string());
            r.members_at_mark
                .insert(b.clone(), members.iter().map(fp_text).collect());
            r.groups_at_mark.insert(b.clone(), groups.clone());
            let now: BTreeMap<String, pqtrust::MarkEpoch> = epochs
                .iter()
                .map(|e| {
                    (
                        e.audience.clone(),
                        pqtrust::MarkEpoch {
                            epoch: e.epoch.clone(),
                            key_sha256: e.key_sha256.clone(),
                        },
                    )
                })
                .collect();
            if let Some(old) = r.epochs_at_mark.insert(b.clone(), now.clone()) {
                for (aud, was) in old.iter().filter(|(a, _)| a.starts_with("group:")) {
                    if now.get(aud).is_some_and(|e| e.epoch == was.epoch) {
                        continue;
                    }
                    for e in r
                        .epochs
                        .iter_mut()
                        .filter(|e| e.audience == *aud && e.epoch == was.epoch)
                    {
                        e.replaced = true;
                    }
                }
            }
            values::record_branch(r, b, snap);
        }
    }
}
