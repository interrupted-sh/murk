// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The values this machine accepted (SPEC.md, Trust in a 4.0 vault, rule
//! 14): the value record of each group the loading key opens and of its own
//! private values, the judgement of a vault against it (V3, no replaced
//! value comes back; V4, who changes a value), and its recording.
//!
//! A value is known by the digest of its stored blob
//! ([`pqtrust::value_digest`]), never by its plaintext, so the record judges
//! a group's values without its key and names keys only, never a value.

use std::collections::{BTreeMap, BTreeSet};

use super::format::Vault4;
use super::{GroupRecords, Place, b64d, registry};
use crate::pqtrust::{self, PqTrust, ValueRecord};
use crate::types::SecretEntry;
use crate::validate::show;

/// Audience label → secret name → digest of its stored blob: the values of
/// one vault that a key judges.
pub(crate) type Snapshot = BTreeMap<String, BTreeMap<String, String>>;

/// The audience label of group `g` in the value record.
pub(crate) fn group_label(g: &str) -> String {
    format!("group:{g}")
}

/// The audience label of the private values of recipient `me`.
pub(crate) fn private_label(me: &str) -> String {
    format!("private:{me}")
}

/// The values of `v` that the key `me` (a recipient fingerprint) judges:
/// each group of `groups` that lists it, and its own private values. Every
/// such audience is present, an empty one included, so a recording of it
/// marks the names it no longer holds as absent.
pub(crate) fn snapshot(v: &Vault4, groups: &registry::GroupMap, me: &str) -> Snapshot {
    snapshot_of(&v.body.secrets, groups, me)
}

/// [`snapshot`] of the secrets `secrets` of a vault (a merge's result
/// before it is signed).
pub(crate) fn snapshot_of(
    secrets: &BTreeMap<String, SecretEntry>,
    groups: &registry::GroupMap,
    me: &str,
) -> Snapshot {
    let mut out = Snapshot::new();
    for (g, members) in groups {
        if members.contains(me) {
            out.insert(group_label(g), BTreeMap::new());
        }
    }
    let own = private_label(me);
    out.insert(own.clone(), BTreeMap::new());
    for (name, entry) in secrets {
        for (g, blob) in &entry.grouped {
            if let Some(m) = out.get_mut(&group_label(g)) {
                m.insert(name.clone(), pqtrust::value_digest(&b64d(blob)));
            }
        }
        if let Some(blob) = entry.private.get(me) {
            out.get_mut(&own)
                .expect("inserted above")
                .insert(name.clone(), pqtrust::value_digest(&b64d(blob)));
        }
    }
    out
}

/// The stored blob of `name` in audience `aud` (a value record label) of
/// `secrets`.
fn blob_in<'a>(
    secrets: &'a BTreeMap<String, SecretEntry>,
    aud: &str,
    name: &str,
) -> Option<&'a String> {
    let e = secrets.get(name)?;
    match (aud.strip_prefix("group:"), aud.strip_prefix("private:")) {
        (Some(g), _) => e.grouped.get(g),
        (_, Some(k)) => e.private.get(k),
        _ => None,
    }
}

/// One input of a keyed merge as V5 judges it.
pub(crate) struct MergeInput<'a> {
    pub v: &'a Vault4,
    /// Its signer's recipient fingerprint.
    pub signer: String,
    /// Its groups; `None` for an ancestor the merging key cannot read.
    pub groups: Option<&'a registry::GroupMap>,
}

/// Rule 14, V5: what a keyed merge by the key `me` at `place` may not take
/// into its result (`secrets`, with groups `result_groups` and recipients
/// `listed`), judged against this machine's records `r` (the branch's
/// record at its mark, else the fallback; never ours) for each group of the
/// result `me` is in and `me`'s own private values. Each value is judged by
/// its source blob in the input it comes from (`sources`: 1 ours, 2 theirs,
/// for an audience value; a private value by its bytes), before any
/// re-seal: a source the branch's record or the fallback retired is refused
/// unless it is ours and ours is the vault accepted at the mark
/// (`ours_accepted`); a value that differs from the record must come from
/// an input that holds that blob, differs from the ancestor for it and is
/// signed by a member of the group as recorded here (`records`) or, for a
/// private value, by its owner; a group value the result lacks and the
/// record holds needs an input that made the deletion, signed by a member,
/// unless the group has no member who is a recipient.
#[allow(clippy::too_many_arguments)] // the records, the three inputs, the result
pub(crate) fn merge_findings(
    r: &PqTrust,
    records: &GroupRecords,
    place: &Place,
    inputs: &[MergeInput<'_>; 3],
    secrets: &BTreeMap<String, SecretEntry>,
    result_groups: &registry::GroupMap,
    sources: &BTreeMap<(String, String), usize>,
    me: &str,
    listed: &BTreeSet<String>,
    ours_accepted: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let empty = ValueRecord::default();
    let branch_record = |aud: &str| match place {
        Place::Branch(b) => r.values_at_mark.get(b).and_then(|m| m.get(aud)),
        _ => None,
    };
    for (aud, now) in snapshot_of(secrets, result_groups, me) {
        let rec = record_for(r, place, false, &aud).0.unwrap_or(&empty);
        let fallback = r.values.get(&aud).unwrap_or(&empty);
        let group = aud.strip_prefix("group:");
        let what = |name: &str| match group {
            Some(g) => format!("{} (group {})", show(name), show(g)),
            None => format!("{} (your private value)", show(name)),
        };
        let may = |x: &MergeInput<'_>| match group {
            Some(g) => records.is_member(r, g, &x.signer, x.groups, listed),
            None => x.signer == me,
        };
        let base = |name: &str| blob_in(&inputs[0].v.body.secrets, &aud, name);
        for name in now.keys() {
            let result = blob_in(secrets, &aud, name);
            let src = match group {
                Some(_) => sources.get(&(aud.clone(), name.clone())).copied(),
                None => [1, 2]
                    .into_iter()
                    .find(|&i| blob_in(&inputs[i].v.body.secrets, &aud, name) == result),
            };
            let Some(src) = src else { continue };
            let Some(blob) = blob_in(&inputs[src].v.body.secrets, &aud, name) else {
                continue;
            };
            let d = pqtrust::value_digest(&b64d(blob));
            let retired = branch_record(&aud).is_some_and(|x| x.is_retired(name, &d))
                || fallback.is_retired(name, &d);
            if retired && !(src == 1 && ours_accepted) {
                out.push(format!(
                    "the merge would put back a value of {} that this machine saw replaced. Take the newer value, or load that branch first and accept it there with `murk trust`",
                    what(name)
                ));
                continue;
            }
            if rec.values.get(name) == Some(&d) {
                continue;
            }
            let made = [1, 2].into_iter().any(|i| {
                let held = blob_in(&inputs[i].v.body.secrets, &aud, name);
                held == Some(blob) && held != base(name) && may(&inputs[i])
            });
            if !made {
                out.push(unmade(group, name));
            }
        }
        let Some(g) = group else { continue };
        let orphan = !result_groups
            .get(g)
            .is_some_and(|m| m.iter().any(|k| listed.contains(k)));
        for (name, d) in &rec.values {
            if d.is_empty() || now.contains_key(name) || orphan {
                continue;
            }
            let made = [1, 2].into_iter().any(|i| {
                blob_in(&inputs[i].v.body.secrets, &aud, name).is_none()
                    && base(name).is_some()
                    && may(&inputs[i])
            });
            if !made {
                out.push(unmade(group, name));
            }
        }
    }
    out
}

/// V5's refusal of a result value no input that may change it made.
fn unmade(group: Option<&str>, name: &str) -> String {
    match group {
        Some(g) => format!(
            "the merge changes the values of group {g} ({}), and no input that holds the change, made it and is signed by a member of {g} on this machine. Take the newer value, or load that branch first and accept it there with `murk trust`",
            show(name),
            g = show(g)
        ),
        None => format!(
            "the merge changes your private value of {}, and no input that holds the change, made it and is signed by you. Take the newer value, or load that branch first and accept it there with `murk trust`",
            show(name)
        ),
    }
}

/// For each audience, the names whose digest differs between `old` and
/// `new`: what an own save changed against the file it replaced.
pub(crate) fn changed(old: &Snapshot, new: &Snapshot) -> BTreeMap<String, BTreeSet<String>> {
    let empty = BTreeMap::new();
    new.iter()
        .map(|(aud, now)| {
            let before = old.get(aud).unwrap_or(&empty);
            let names = before
                .keys()
                .chain(now.keys())
                .filter(|n| before.get(*n) != now.get(*n))
                .cloned()
                .collect();
            (aud.clone(), names)
        })
        .collect()
}

/// Which retired digests V3 refuses a vault on.
enum Replaced<'a> {
    /// A branch with a mark: that branch's record.
    Branch(&'a str),
    /// Outside git: the fallback's, except its current value of a name.
    Outside,
    /// A detached HEAD, a branch with no mark, a history load of another
    /// revision: none (V4 judges against the fallback).
    Off,
}

/// The record a vault at `place` is judged against for audience `aud` (V4:
/// the branch's at its mark, else the fallback), and how V3 applies.
fn record_for<'r>(
    r: &'r PqTrust,
    place: &'r Place,
    history: bool,
    aud: &str,
) -> (Option<&'r ValueRecord>, Replaced<'r>) {
    match place {
        Place::Branch(b) if r.branches.contains_key(b) => (
            r.values_at_mark.get(b).and_then(|m| m.get(aud)),
            Replaced::Branch(b),
        ),
        Place::NotARepo if !history => (r.values.get(aud), Replaced::Outside),
        _ => (r.values.get(aud), Replaced::Off),
    }
}

/// Who signed a judged vault, and what it holds.
pub(crate) struct Judged<'a> {
    /// The signer's recipient fingerprint.
    pub signer: &'a str,
    /// The signer's display name in the vault's meta.
    pub signer_name: Option<&'a str>,
    /// The judging key's recipient fingerprint.
    pub me: &'a str,
    /// The vault's groups.
    pub groups: &'a registry::GroupMap,
    /// The vault's recipients.
    pub listed: &'a BTreeSet<String>,
}

impl Judged<'_> {
    fn signer_shown(&self) -> String {
        match self.signer_name {
            Some(n) => format!("{} ({})", show(n), self.signer),
            None => self.signer.to_string(),
        }
    }
}

/// The audience as a refusal names it.
fn audience_shown(aud: &str) -> String {
    match aud.strip_prefix("group:") {
        Some(g) => format!("group {}", show(g)),
        None => "your private values".to_string(),
    }
}

/// Every way `snap`, the values of a vault that `j` describes, fails rule
/// 14 on this machine (`r`, judged at `place`): first each value V3 refuses
/// (a retired digest, whoever signed), then each change V4 refuses (a group
/// value changed by a signer who is not a member of the group as recorded
/// here, `records`; a private value changed in a vault its owner did not
/// sign). `history` marks a history load of another revision, which V3
/// does not judge. The lines name keys, audiences and the signer, never a
/// value.
pub(crate) fn findings(
    r: &PqTrust,
    records: &GroupRecords,
    snap: &Snapshot,
    j: &Judged<'_>,
    place: &Place,
    history: bool,
) -> Vec<Finding> {
    let mut replaced = Vec::new();
    let mut changes = Vec::new();
    let empty = ValueRecord::default();
    let signer = j.signer_shown();
    for (aud, now) in snap {
        let (rec, v3) = record_for(r, place, history, aud);
        let rec = rec.unwrap_or(&empty);
        let private = aud.starts_with("private:");
        let what = |name: &str| {
            if private {
                format!("your private value of {}", show(name))
            } else {
                format!("secret {} ({})", show(name), audience_shown(aud))
            }
        };
        for (name, d) in now {
            let (hit, where_) = match &v3 {
                Replaced::Branch(b) => (rec.is_retired(name, d), format!("on branch {}", show(b))),
                Replaced::Outside => (
                    rec.is_retired(name, d)
                        && rec.values.get(name).map(String::as_str) != Some(d.as_str()),
                    "outside git".to_string(),
                ),
                Replaced::Off => (false, String::new()),
            };
            if hit {
                replaced.push(Finding {
                    aud: aud.clone(),
                    names: vec![name.clone()],
                    line: format!(
                        "{} in a vault signed by {signer} holds a value that this machine saw replaced {where_}: an earlier value was put back. Review it with `murk diff`, then run `murk trust` to accept it",
                        what(name)
                    ),
                });
            }
        }
        let names: BTreeSet<&String> = now
            .keys()
            .chain(
                rec.values
                    .iter()
                    .filter(|(_, d)| !d.is_empty())
                    .map(|(n, _)| n),
            )
            .collect();
        let mut refused = Vec::new();
        for name in names {
            let before = rec.values.get(name).filter(|d| !d.is_empty());
            let after = now.get(name);
            if before == after {
                continue;
            }
            let removal = after.is_none();
            let allowed = if private {
                j.signer == j.me || removal
            } else {
                let g = &aud["group:".len()..];
                records.is_member(r, g, j.signer, Some(j.groups), j.listed)
                    || (removal
                        && !j
                            .groups
                            .get(g)
                            .is_some_and(|m| m.iter().any(|k| j.listed.contains(k))))
            };
            if !allowed {
                refused.push(name.clone());
            }
        }
        if refused.is_empty() {
            continue;
        }
        if private {
            for name in refused {
                changes.push(Finding {
                    aud: aud.clone(),
                    line: format!(
                        "your private value of {} changed in a vault signed by {signer}, not by you. Review it with `murk diff`, then run `murk trust` to accept it",
                        show(&name)
                    ),
                    names: vec![name],
                });
            }
        } else {
            let g = show(&aud["group:".len()..]);
            let keys: Vec<String> = refused.iter().map(|n| show(n)).collect();
            changes.push(Finding {
                aud: aud.clone(),
                line: format!(
                    "the values of group {g} changed ({}) in a vault signed by {signer}, who is not a member of {g} on this machine. Review it with `murk diff`, then run `murk trust` to accept it",
                    keys.join(", ")
                ),
                names: refused,
            });
        }
    }
    replaced.extend(changes);
    replaced
}

/// One way a vault fails rule 14 on this machine: the audience, the names
/// it concerns and the line that names them (never a value).
pub(crate) struct Finding {
    pub aud: String,
    pub names: Vec<String>,
    pub line: String,
}

/// How a recording updates the fallback (rule 14, The fallback).
pub(crate) enum Fallback<'a> {
    /// A current load or `murk trust`: the snapshot becomes the vault.
    All,
    /// An own save: only the names it changed against the file it replaced.
    Only(&'a BTreeMap<String, BTreeSet<String>>),
}

/// Record `snap` into branch `b`'s value record: each digest it displaces
/// or removes is retired there and in the fallback's effective retired set,
/// with the branch as its source (rule 14, Whose line). Audiences `snap`
/// does not hold are left as they are, so two operator keys on one machine
/// keep their own.
pub(crate) fn record_branch(r: &mut PqTrust, b: &str, snap: &Snapshot) {
    let (at_mark, fallback) = (&mut r.values_at_mark, &mut r.values);
    let records = at_mark.entry(b.to_string()).or_default();
    for (aud, now) in snap {
        let rec = records.entry(aud.clone()).or_default();
        rec.record(now, None, Some(fallback.entry(aud.clone()).or_default()));
    }
    prune_forgotten(r);
}

/// Whether a branch's record retires `digest` for `name` in audience `aud`:
/// a branch with a mark, or one `murk trust --forget-branch` dropped. Such
/// an entry of the fallback's effective retired set has a branch as its
/// source, and only that branch's own acceptance takes it out (rule 14,
/// What takes a digest out).
fn branch_retired(r: &PqTrust, aud: &str, name: &str, digest: &str) -> bool {
    r.values_at_mark
        .values()
        .filter_map(|m| m.get(aud))
        .any(|rec| rec.is_retired(name, digest))
        || r.retired_forgotten
            .values()
            .filter_map(|m| m.get(aud)?.get(name))
            .any(|list| list.iter().any(|x| x == digest))
}

/// Record `snap` into the fallback as `how` says, at a place that had a
/// mark before this recording when `marked` (rule 14, The fallback). On a
/// branch with a mark the update is a snapshot move: the branch's own line
/// retired what it replaced through [`record_branch`], and the move retires
/// nothing more. At any other place it retires each digest it displaces or
/// removes. A current load or `murk trust` takes out of the retired set each
/// digest it records whose only source is the fallback; an entry a branch's
/// record holds stays.
pub(crate) fn record_fallback(r: &mut PqTrust, snap: &Snapshot, how: &Fallback<'_>, marked: bool) {
    for (aud, now) in snap {
        let only = match how {
            Fallback::All => None,
            Fallback::Only(names) => match names.get(aud) {
                Some(n) if !n.is_empty() => Some(n),
                _ => continue,
            },
        };
        let held = r.values.get(aud).map(|x| &x.values);
        let names: BTreeSet<String> = held
            .into_iter()
            .flat_map(BTreeMap::keys)
            .chain(now.keys())
            .filter(|n| only.is_none_or(|o| o.contains(*n)))
            .cloned()
            .collect();
        let cleared: BTreeSet<String> = match how {
            Fallback::All => names
                .iter()
                .filter(|n| {
                    now.get(*n)
                        .is_some_and(|d| !d.is_empty() && !branch_retired(r, aud, n, d))
                })
                .cloned()
                .collect(),
            Fallback::Only(_) => BTreeSet::new(),
        };
        let fb = r.values.entry(aud.clone()).or_default();
        for name in names {
            let old = fb.values.get(&name).cloned().unwrap_or_default();
            let new = now.get(&name).cloned().unwrap_or_default();
            if !marked && old != new && !old.is_empty() {
                fb.retire(&name, &old);
            }
            if cleared.contains(&name) {
                fb.unretire(&name, &new);
            }
            if new.is_empty() && !fb.values.contains_key(&name) {
                continue;
            }
            fb.values.insert(name, new);
        }
    }
    prune_forgotten(r);
}

/// `murk trust` on branch `b` takes each digest of `snap` it accepts out of
/// the retirements `b`'s forgotten record kept (rule 14, What takes a digest
/// out: the same branch's line accepts it again).
pub(crate) fn accept_forgotten(r: &mut PqTrust, b: &str, snap: &Snapshot) {
    let Some(auds) = r.retired_forgotten.get_mut(b) else {
        return;
    };
    for (aud, now) in snap {
        let Some(names) = auds.get_mut(aud) else {
            continue;
        };
        for (name, d) in now {
            if let Some(list) = names.get_mut(name) {
                list.retain(|x| x != d);
            }
        }
    }
    prune_forgotten(r);
}

/// `murk trust --forget-branch b`: keep the retirements of `b`'s record,
/// with their source and their order, in `retired_forgotten` (rule 14, What
/// takes a digest out), joined after those an earlier forget of `b` kept.
/// Only digests the fallback's effective retired set still holds are kept.
pub(crate) fn keep_forgotten(r: &mut PqTrust, b: &str) {
    let Some(records) = r.values_at_mark.get(b) else {
        return;
    };
    for (aud, rec) in records {
        for (name, list) in &rec.retired {
            let kept = r
                .retired_forgotten
                .entry(b.to_string())
                .or_default()
                .entry(aud.clone())
                .or_default()
                .entry(name.clone())
                .or_default();
            for d in list {
                kept.retain(|x| x != d);
                kept.push(d.clone());
            }
        }
    }
    prune_forgotten(r);
}

/// Drop from `retired_forgotten` every digest the fallback's effective
/// retired set no longer holds (the newest-256 bound dropped it, or its
/// branch accepted it again), and every list, audience and branch left
/// empty. A kept entry only gives a digest of the effective set its source,
/// so this bounds each forgotten branch's list by the 256 of a name.
fn prune_forgotten(r: &mut PqTrust) {
    if r.retired_forgotten.is_empty() {
        return;
    }
    let fallback = &r.values;
    r.retired_forgotten.retain(|_, auds| {
        auds.retain(|aud, names| {
            names.retain(|name, list| {
                let held = fallback.get(aud).and_then(|x| x.retired.get(name));
                list.retain(|d| held.is_some_and(|h| h.contains(d)));
                !list.is_empty()
            });
            !names.is_empty()
        });
        !auds.is_empty()
    });
}

/// The groups whose creation, deletion, members or key the accepted vault
/// with `groups` and `epochs` changes against the records of its place `r`
/// (rule 10, The group bound): on a branch with a mark, the groups and
/// epochs at that mark; elsewhere, the recorded groups and each group's
/// current epoch with its key commitment. What moves rule 10's group bound.
/// A value-only change moves none, and so does a checkout that moved.
pub(crate) fn group_changes(
    r: &PqTrust,
    place: &Place,
    groups: &registry::GroupMap,
    epochs: &[pqtrust::EpochRecord],
) -> BTreeSet<String> {
    if let Place::Branch(b) = place
        && r.branches.contains_key(b)
    {
        let empty = registry::GroupMap::new();
        let at_mark: Vec<pqtrust::EpochRecord> = r
            .epochs_at_mark
            .get(b)
            .into_iter()
            .flatten()
            .map(|(aud, e)| pqtrust::EpochRecord {
                audience: aud.clone(),
                epoch: e.epoch.clone(),
                members_sha256: String::new(),
                key_sha256: e.key_sha256.clone(),
                current: true,
                replaced: false,
            })
            .collect();
        return changed_groups(
            r.groups_at_mark.get(b).unwrap_or(&empty),
            &at_mark,
            groups,
            epochs,
        );
    }
    let current: Vec<pqtrust::EpochRecord> =
        r.epochs.iter().filter(|e| e.current).cloned().collect();
    changed_groups(&r.groups, &current, groups, epochs)
}

/// The groups whose creation, deletion, members or key differ between
/// `before` (with its epochs) and `after` (with its epochs).
pub(crate) fn changed_groups(
    before: &registry::GroupMap,
    before_epochs: &[pqtrust::EpochRecord],
    after: &registry::GroupMap,
    after_epochs: &[pqtrust::EpochRecord],
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for g in before.keys().chain(after.keys()) {
        if before.get(g) != after.get(g) {
            out.insert(g.clone());
            continue;
        }
        let label = group_label(g);
        let now = after_epochs.iter().find(|e| e.audience == label);
        let was = before_epochs.iter().find(|e| e.audience == label);
        let same = match (was, now) {
            (Some(a), Some(b)) => {
                a.epoch == b.epoch
                    && (a.key_sha256.is_empty()
                        || b.key_sha256.is_empty()
                        || a.key_sha256 == b.key_sha256)
            }
            (None, None) => true,
            _ => false,
        };
        if !same {
            out.insert(g.clone());
        }
    }
    out
}

/// What an own save records of its values and groups: the saved vault's
/// values, the names it changed against the file it replaced, the groups it
/// changed against that file, and that file's generation and fork
/// fingerprint (rule 10, The group bound: a group the save carried is
/// stamped with the generation of the vault it saved over).
pub(crate) struct Saved {
    pub snap: Snapshot,
    pub changed: BTreeMap<String, BTreeSet<String>>,
    pub groups: BTreeSet<String>,
    pub over: u64,
    pub over_fork: String,
}

/// Stamp each group of `changed` with `generation`, the generation of the
/// vault with fork fingerprint `fork`, in `groups_changed_at` (rule 10, The
/// group bound). A stamp never goes down. A rise names `fork` as the fence
/// revision when `names`, else none; a tie with another vault leaves the
/// group with no fence revision.
pub(crate) fn stamp(
    r: &mut PqTrust,
    changed: &BTreeSet<String>,
    generation: u64,
    fork: &str,
    names: bool,
) {
    for g in changed {
        let at = r.groups_changed_at.entry(g.clone()).or_insert(0);
        if generation > *at {
            *at = generation;
            if names {
                r.groups_changed_by.insert(g.clone(), fork.to_string());
            } else {
                r.groups_changed_by.remove(g);
            }
        } else if generation == *at && r.groups_changed_by.get(g).is_some_and(|f| f != fork) {
            r.groups_changed_by.remove(g);
        }
    }
}

/// Whether `v` is the vault this machine accepted at the mark of `place`:
/// on a branch with a mark, the vault at that mark; outside git, the vault
/// at the overall mark. A detached HEAD and a branch with no mark have
/// none. A keyed merge counts ours as accepted only then (rule 14, V5; rule
/// 10, The group bound).
pub(crate) fn accepted_at_mark(r: &PqTrust, place: &Place, v: &Vault4) -> bool {
    let fork = v.fork_fingerprint();
    match place {
        Place::Branch(b) => {
            r.branches.get(b) == Some(&v.body.generation) && r.branch_heads.get(b) == Some(&fork)
        }
        Place::NotARepo => r.generation == v.body.generation && r.head == fork,
        Place::Detached => false,
    }
}
