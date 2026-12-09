// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Who may write a grouped value (see SPEC, Group values): a change to a
//! group's value is accepted only when a member of that group wrote it, and
//! a recipient's personal value of a key that also holds a group value only
//! when that recipient wrote it.
//!
//! A value is a *slot*: `(group, key)`, or `(me: R, key)` for R's personal
//! value of a key that also holds a group value. Slots are compared by a
//! digest of their ciphertext, so nothing is decrypted. A changed slot is
//! vouched for by (a) the judged vault's signer being a member, (b) a
//! member-signed revision in git history that introduced the state and that
//! no later member-signed revision replaced, or (c) the removal of a value of
//! a group with no member who is a recipient.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::git::{HeadState, HistoryCheck};
use crate::pins::{GroupValues, TrustPin};
use crate::recipients::canonical_recipient;
use crate::trust::{Checkout, Groups, TrustedSigners};
use crate::types::Vault;

/// Group → key → slot digest.
pub type Digests = BTreeMap<String, BTreeMap<String, String>>;

/// The digest of one ciphertext: the first 16 bytes of SHA-256 over it, as
/// 32 lowercase hex characters (the hash and length of
/// [`crate::trust::vault_fingerprint`]).
pub fn digest(ciphertext: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(ciphertext.as_bytes())
        .iter()
        .take(16)
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The digests of every grouped value in `vault`.
pub fn group_digests(vault: &Vault) -> Digests {
    let mut out = Digests::new();
    for (key, entry) in &vault.secrets {
        for (group, ct) in &entry.grouped {
            out.entry(group.clone())
                .or_default()
                .insert(key.clone(), digest(ct));
        }
    }
    out
}

/// The digests of `owner`'s (canonical) personal values of keys that also
/// hold a grouped value in `vault`: key → digest.
pub fn me_digests(vault: &Vault, owner: &str) -> BTreeMap<String, String> {
    vault
        .secrets
        .iter()
        .filter(|(_, e)| !e.grouped.is_empty())
        .filter_map(|(key, e)| {
            let ct = e
                .private
                .iter()
                .find(|(pk, _)| canonical_recipient(pk) == owner)?
                .1;
            Some((key.clone(), digest(ct)))
        })
        .collect()
}

/// The value record of an accepted `vault` (see
/// [`crate::pins::Sidecar::group_values`]): every group's digests, and the
/// personal-value digests of `me` (the recording key), if known.
pub fn record(vault: &Vault, me: Option<&str>, commit: Option<String>) -> GroupValues {
    GroupValues {
        generation: vault.generation,
        commit,
        groups: group_digests(vault),
        me: me
            .map(|m| (m.to_string(), me_digests(vault, m)))
            .filter(|(_, d)| !d.is_empty())
            .into_iter()
            .collect(),
    }
}

/// One slot.
#[derive(Debug, Clone, Copy)]
enum Slot<'a> {
    Group { group: &'a str, key: &'a str },
    Me { owner: &'a str, key: &'a str },
}

impl Slot<'_> {
    /// The slot's state in `vault`: the digest of its ciphertext, or `None`
    /// when absent.
    fn state(self, vault: &Vault) -> Option<String> {
        match self {
            Slot::Group { group, key } => vault
                .secrets
                .get(key)
                .and_then(|e| e.grouped.get(group))
                .map(|ct| digest(ct)),
            Slot::Me { owner, key } => vault
                .secrets
                .get(key)
                .filter(|e| !e.grouped.is_empty())
                .and_then(|e| {
                    e.private
                        .iter()
                        .find(|(pk, _)| canonical_recipient(pk) == owner)
                })
                .map(|(_, ct)| digest(ct)),
        }
    }
}

/// The value baseline a judgement on `head` uses (see SPEC, Group values):
/// the entry of the branch checked out, else the overall one (`""`). `None`
/// when there is neither.
pub fn baseline<'a>(pin: &'a TrustPin, head: &HeadState) -> Option<(&'a str, &'a GroupValues)> {
    let values = &pin.sidecar.group_values;
    if let HeadState::Branch(b) = head
        && let Some((name, entry)) = values.get_key_value(b)
    {
        return Some((name.as_str(), entry));
    }
    values.get_key_value("").map(|(n, e)| (n.as_str(), e))
}

/// The members of `group` whose signatures count for its values, as
/// [`crate::trust::group_change_violation`] chooses them: the pinned
/// members; else, for a group this machine saw deleted, its members then,
/// while one of them is still a recipient of `vault`; else (a new group) its
/// members in `groups`.
pub fn authority(pin: &TrustPin, group: &str, vault: &Vault, groups: &Groups) -> BTreeSet<String> {
    if let Some(was) = pin.groups.get(group) {
        return was.clone();
    }
    let recipients = recipients(vault);
    if let Some(was) = pin.sidecar.deleted_groups.get(group)
        && was.intersection(&recipients).next().is_some()
    {
        return was.clone();
    }
    groups
        .get(group)
        .map(|m| {
            m.iter()
                .map(|k| canonical_recipient(k).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn recipients(vault: &Vault) -> BTreeSet<String> {
    vault
        .recipients
        .iter()
        .map(|r| canonical_recipient(r).into_owned())
        .collect()
}

/// Whether `members` holds no recipient of `vault`: a value of such a group
/// may be removed by anyone (vouch (c)).
fn orphaned(members: &BTreeSet<String>, vault: &Vault) -> bool {
    members.is_disjoint(&recipients(vault))
}

/// History attribution (vouch (b)) for one judgement.
struct History<'a> {
    pin: &'a TrustPin,
    external: Option<&'a TrustedSigners>,
    checkout: &'a Checkout,
    vault_id: &'a str,
    /// The vault file, absolute; `None` outside git.
    abs: Option<&'a Path>,
    /// The walk's starts: HEAD, and in the merge driver `MERGE_HEAD`.
    starts: Vec<String>,
    /// `REBASE_HEAD`, `CHERRY_PICK_HEAD` and `REVERT_HEAD`, where they
    /// resolve: a start only for a group the merging key is a member of.
    picked: Vec<String>,
    /// For a merge driver run with no merge head (a cherry-pick, a rebase,
    /// a revert): theirs and the common ancestor, which git gives as the
    /// picked commit and its parent. Theirs counts as the picked revision
    /// for a group the merging key is a member of.
    picked_side: Option<(&'a Vault, &'a Vault)>,
}

impl History<'_> {
    /// The signers that count for `members`, with the verifying key this
    /// machine has for each (`MURK_TRUSTED_SIGNERS`, else the pin).
    fn anchor(&self, members: &BTreeSet<String>) -> TrustedSigners {
        members
            .iter()
            .filter_map(|m| match self.external {
                Some(ext) => ext.get(m).map(|vk| (m.clone(), vk.clone())),
                None => (self.pin.trusted.contains(m) || self.pin.removed.contains_key(m))
                    .then(|| (m.clone(), self.pin.pinned_key(m).cloned())),
            })
            .collect()
    }

    /// Whether a member-signed revision introduced `state` for `slot` (see
    /// [`crate::git::member_introduced_revision`]).
    fn introduced(
        &self,
        slot: Slot<'_>,
        state: Option<&String>,
        members: &BTreeSet<String>,
        bound: Option<u64>,
        with_picked: bool,
    ) -> HistoryCheck {
        let anchor = self.anchor(members);
        let counts = |v: &Vault| {
            crate::trust::verify_anchored(v, &anchor).is_ok_and(|signer| {
                !self.pin.removed.contains_key(&signer)
                    || crate::trust::signed_before_removal(
                        self.pin,
                        &signer,
                        v.generation,
                        self.checkout,
                    )
            })
        };
        let candidate = |v: &Vault| {
            v.version.starts_with("3.")
                && v.vault_id == self.vault_id
                && slot.state(v).as_ref() == state
                && bound.is_none_or(|b| v.generation > b)
                && counts(v)
        };
        if with_picked
            && let Some((theirs, base)) = self.picked_side
            && candidate(theirs)
            && slot.state(base).as_ref() != state
        {
            return HistoryCheck::Found;
        }
        let Some(abs) = self.abs else {
            return HistoryCheck::NotFound;
        };
        let mut starts = self.starts.clone();
        if with_picked {
            starts.extend(self.picked.iter().cloned());
        }
        if starts.is_empty() {
            return HistoryCheck::NotFound;
        }
        let parse = |bytes: &[u8]| serde_json::from_slice::<Vault>(bytes).ok();
        let holds = |bytes: &[u8]| parse(bytes).map(|v| slot.state(&v).as_ref() == state);
        let candidate = |bytes: &[u8]| parse(bytes).map(|v| candidate(&v));
        let replaces = |bytes: &[u8]| {
            parse(bytes).map(|v| {
                v.vault_id == self.vault_id && slot.state(&v).as_ref() != state && counts(&v)
            })
        };
        crate::git::member_introduced_revision(
            abs,
            &starts,
            &crate::git::IntroducerTests {
                holds,
                candidate,
                replaces,
                absent_holds: state.is_none(),
            },
        )
    }

    /// The bound a revision must be numbered above (condition 5): the
    /// generation of a branch's entry, unless the commit the entry was taken
    /// at is an ancestor of a start (ancestry then sees every later state).
    /// The overall entry (`""`) has none.
    fn bound(&self, name: &str, entry: &GroupValues) -> Option<u64> {
        if name.is_empty() {
            return None;
        }
        let Some(abs) = self.abs else {
            return Some(entry.generation);
        };
        let commit = entry.commit.clone().or_else(|| {
            // An entry an own save recorded has no commit; it is HEAD's when
            // HEAD holds the vault at the mark.
            let at_mark = self.pin.branch_heads.get(name)?;
            let head = crate::git::head_commit(abs)?;
            let bytes = crate::git::vault_at_commit(abs, &head)?;
            let vault: Vault = serde_json::from_slice(&bytes).ok()?;
            (crate::trust::vault_fingerprint(&vault) == *at_mark).then_some(head)
        });
        let dir = abs.parent()?;
        let reachable = commit.is_some_and(|c| {
            self.starts
                .iter()
                .any(|s| crate::git::is_ancestor(dir, &c, s))
        });
        (!reachable).then_some(entry.generation)
    }
}

/// A changed slot nothing vouches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unvouched {
    /// A grouped value.
    Group {
        group: String,
        key: String,
        /// Why git history could not decide, when that is why.
        undecided: Option<HistoryCheck>,
    },
    /// The judging key's own personal value.
    Me {
        key: String,
        undecided: Option<HistoryCheck>,
    },
}

/// Why a keyed merge result's values are a conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeIssue {
    /// A changed slot nothing vouches for.
    Unvouched(Unvouched),
    /// The branch has no value record and ours is not the vault at the
    /// mark: `key` differs from ours.
    NoBaseline { key: String },
}

fn undecided(check: HistoryCheck) -> Option<HistoryCheck> {
    (check != HistoryCheck::NotFound).then_some(check)
}

/// The changed slot of a vault being loaded that nothing vouches for, if
/// any (see SPEC, Group values): the grouped values of the groups the loader
/// is a member of as pinned, and the loader's own personal values of keys
/// that also hold a grouped value, against the value baseline. With no
/// baseline, nothing is judged (it is recorded when accepted).
pub fn load_violation(
    vault: &Vault,
    signer: &str,
    loader: &str,
    pin: &TrustPin,
    external: Option<&TrustedSigners>,
    checkout: &Checkout,
) -> Option<Unvouched> {
    let (name, entry) = baseline(pin, &checkout.head)?;
    let signer = canonical_recipient(signer).into_owned();
    let loader = canonical_recipient(loader).into_owned();
    let abs = checkout.vault_path();
    let history = History {
        pin,
        external,
        checkout,
        vault_id: &vault.vault_id,
        abs,
        starts: abs
            .and_then(crate::git::head_commit_holding_vault)
            .into_iter()
            .collect(),
        picked: Vec::new(),
        picked_side: None,
    };
    let mut bound = None;
    let mut bound_for = || *bound.get_or_insert_with(|| history.bound(name, entry));
    let now = group_digests(vault);
    let none = BTreeMap::new();
    for (group, members) in &pin.groups {
        if !members.contains(&loader) {
            continue;
        }
        let (is, was) = (
            now.get(group).unwrap_or(&none),
            entry.groups.get(group).unwrap_or(&none),
        );
        let keys: BTreeSet<&String> = is.keys().chain(was.keys()).collect();
        for key in keys {
            let state = is.get(key);
            if state == was.get(key) || members.contains(&signer) {
                continue;
            }
            if state.is_none() && orphaned(members, vault) {
                continue;
            }
            let slot = Slot::Group { group, key };
            match history.introduced(slot, state, members, bound_for(), false) {
                HistoryCheck::Found => {}
                check => {
                    return Some(Unvouched::Group {
                        group: group.clone(),
                        key: key.clone(),
                        undecided: undecided(check),
                    });
                }
            }
        }
    }
    if signer == loader {
        return None;
    }
    let was = entry.me.get(&loader).unwrap_or(&none);
    let only = BTreeSet::from([loader.clone()]);
    for (key, state) in me_digests(vault, &loader) {
        if was.get(&key) == Some(&state) {
            continue;
        }
        let slot = Slot::Me {
            owner: &loader,
            key: &key,
        };
        match history.introduced(slot, Some(&state), &only, bound_for(), false) {
            HistoryCheck::Found => {}
            check => {
                return Some(Unvouched::Me {
                    key,
                    undecided: undecided(check),
                });
            }
        }
    }
    None
}

/// The changed slot of a keyed merge result that nothing vouches for, if
/// any (see SPEC, Keyed merge): every group's values and the merging key's
/// own personal values, against this machine's value baseline for the
/// branch checked out, never the ancestor. Only (b) from the merge heads
/// and (c) vouch: the merging key signs the result, so its signature
/// vouches for nothing the merge carried. A revision reachable only from
/// `REBASE_HEAD`, `CHERRY_PICK_HEAD` or `REVERT_HEAD` vouches only for a
/// group the merging key is a member of.
///
/// The merge heads are `MERGE_HEAD` and the commits git names in
/// `GITHEAD_<id>` variables while `git merge` runs the driver. A driver run
/// with neither (a cherry-pick, a rebase, a revert) has no merge head: then
/// theirs, whose common ancestor git gives as the picked commit's parent,
/// counts as the picked revision.
///
/// With no value record for the branch or overall, `ours` is the baseline
/// when it is the vault at the mark; otherwise any slot that differs from
/// ours is a conflict ([`MergeIssue::NoBaseline`]).
pub fn merge_violation(
    merged: &Vault,
    groups: &Groups,
    [base, ours, theirs]: [&Vault; 3],
    merger: &str,
    pin: &TrustPin,
    external: Option<&TrustedSigners>,
    checkout: &Checkout,
) -> Option<MergeIssue> {
    let merger = canonical_recipient(merger).into_owned();
    let abs = checkout.vault_path();
    let in_memory;
    let (name, entry) = if let Some(found) = baseline(pin, &checkout.head) {
        found
    } else {
        let at_mark = match &checkout.head {
            HeadState::Branch(b) => pin.branch_heads.get(b),
            _ => Some(&pin.head),
        };
        if at_mark != Some(&crate::trust::vault_fingerprint(ours)) {
            return no_baseline(merged, ours, &merger);
        }
        in_memory = record(ours, Some(&merger), None);
        ("", &in_memory)
    };
    let resolve = |rev: &str| abs.and_then(|a| crate::git::resolve_commit(a, rev));
    let merge_heads: Vec<String> = std::iter::once("MERGE_HEAD".to_string())
        .chain(
            std::env::vars_os()
                .filter_map(|(k, _)| k.into_string().ok())
                .filter_map(|k| k.strip_prefix("GITHEAD_").map(str::to_string)),
        )
        .filter_map(|rev| resolve(&rev))
        .collect();
    let picked_side = merge_heads.is_empty().then_some((theirs, base));
    let history = History {
        pin,
        external,
        checkout,
        vault_id: &merged.vault_id,
        abs,
        starts: resolve("HEAD").into_iter().chain(merge_heads).collect(),
        picked: ["REBASE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD"]
            .into_iter()
            .filter_map(resolve)
            .collect(),
        picked_side,
    };
    let mut bound = None;
    let mut bound_for = || *bound.get_or_insert_with(|| history.bound(name, entry));
    let now = group_digests(merged);
    let none = BTreeMap::new();
    let names: BTreeSet<&String> = now.keys().chain(entry.groups.keys()).collect();
    for group in names {
        let (is, was) = (
            now.get(group).unwrap_or(&none),
            entry.groups.get(group).unwrap_or(&none),
        );
        let members = authority(pin, group, merged, groups);
        let keys: BTreeSet<&String> = is.keys().chain(was.keys()).collect();
        for key in keys {
            let state = is.get(key);
            if state == was.get(key) || (state.is_none() && orphaned(&members, merged)) {
                continue;
            }
            let slot = Slot::Group { group, key };
            let picked = members.contains(&merger);
            match history.introduced(slot, state, &members, bound_for(), picked) {
                HistoryCheck::Found => {}
                check => {
                    return Some(MergeIssue::Unvouched(Unvouched::Group {
                        group: group.clone(),
                        key: key.clone(),
                        undecided: undecided(check),
                    }));
                }
            }
        }
    }
    let was = entry.me.get(&merger).unwrap_or(&none);
    let only = BTreeSet::from([merger.clone()]);
    for (key, state) in me_digests(merged, &merger) {
        if was.get(&key) == Some(&state) {
            continue;
        }
        let slot = Slot::Me {
            owner: &merger,
            key: &key,
        };
        match history.introduced(slot, Some(&state), &only, bound_for(), true) {
            HistoryCheck::Found => {}
            check => {
                return Some(MergeIssue::Unvouched(Unvouched::Me {
                    key,
                    undecided: undecided(check),
                }));
            }
        }
    }
    None
}

/// The first grouped value or personal value of `merger` that differs
/// between `merged` and `ours` (the no-baseline rule).
fn no_baseline(merged: &Vault, ours: &Vault, merger: &str) -> Option<MergeIssue> {
    let (now, was) = (group_digests(merged), group_digests(ours));
    let none = BTreeMap::new();
    let names: BTreeSet<&String> = now.keys().chain(was.keys()).collect();
    for group in names {
        let (is, was) = (
            now.get(group).unwrap_or(&none),
            was.get(group).unwrap_or(&none),
        );
        if let Some(key) = is
            .keys()
            .chain(was.keys())
            .find(|k| is.get(*k) != was.get(*k))
        {
            return Some(MergeIssue::NoBaseline { key: key.clone() });
        }
    }
    let (is, was) = (me_digests(merged, merger), me_digests(ours, merger));
    is.keys()
        .chain(was.keys())
        .find(|k| is.get(*k) != was.get(*k))
        .map(|k| MergeIssue::NoBaseline { key: k.clone() })
}

/// Why a save may not write a value, if it may not (see SPEC, Group
/// values): a grouped value of a group the saver is not a member of (in the
/// groups as loaded, or in a group this save creates), other than a removal
/// in a group with no member who is a recipient; or another recipient's
/// personal value of a key that also holds a grouped value, added or
/// replaced. A removal of a personal value, and an agent grant's copy, are
/// not judged.
pub fn save_violation(
    before: &Vault,
    after: &Vault,
    loaded_groups: &Groups,
    saved_groups: &Groups,
    grant_keys: &BTreeSet<String>,
    saver: &str,
) -> Option<String> {
    let saver = canonical_recipient(saver).into_owned();
    let (now, was) = (group_digests(after), group_digests(before));
    let none = BTreeMap::new();
    let names: BTreeSet<&String> = now.keys().chain(was.keys()).collect();
    for group in names {
        let (is, was) = (
            now.get(group).unwrap_or(&none),
            was.get(group).unwrap_or(&none),
        );
        let members: BTreeSet<String> = loaded_groups
            .get(group)
            .or_else(|| saved_groups.get(group))
            .into_iter()
            .flatten()
            .map(|m| canonical_recipient(m).into_owned())
            .collect();
        if members.contains(&saver) {
            continue;
        }
        let keys: BTreeSet<&String> = is.keys().chain(was.keys()).collect();
        for key in keys {
            let state = is.get(key);
            if state == was.get(key) || (state.is_none() && orphaned(&members, after)) {
                continue;
            }
            return Some(format!(
                "{key} is held by group {group}, which you are not a member of — only a member can change it"
            ));
        }
    }
    for (key, entry) in after.secrets.iter().filter(|(_, e)| !e.grouped.is_empty()) {
        for (pk, ct) in &entry.private {
            let owner = canonical_recipient(pk);
            if owner == saver || grant_keys.contains(owner.as_ref()) {
                continue;
            }
            let was = before.secrets.get(key).and_then(|e| {
                e.private
                    .iter()
                    .find(|(p, _)| canonical_recipient(p) == owner)
            });
            if was.map(|(_, c)| c) != Some(ct) {
                return Some(format!(
                    "the personal value of {key} for {} can be changed only by them",
                    crate::truncate_pubkey(&owner)
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SecretEntry;

    /// Key, its grouped values and its personal values.
    type Entry<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a [(&'a str, &'a str)]);

    fn vault(entries: &[Entry<'_>]) -> Vault {
        let mut v: Vault = serde_json::from_value(serde_json::json!({
            "version": "3.0",
            "created": "",
            "vault_name": "",
            "vault_id": "id",
            "generation": 5,
            "recipients": ["age1alice", "age1bob", "age1carol"],
            "schema": {},
            "secrets": {},
            "meta": "",
        }))
        .unwrap();
        for (key, grouped, private) in entries {
            v.secrets.insert(
                (*key).to_string(),
                SecretEntry {
                    grouped: grouped
                        .iter()
                        .map(|(g, c)| ((*g).into(), (*c).into()))
                        .collect(),
                    private: private
                        .iter()
                        .map(|(r, c)| ((*r).into(), (*c).into()))
                        .collect(),
                    ..SecretEntry::default()
                },
            );
        }
        v
    }

    fn groups(entries: &[(&str, &[&str])]) -> Groups {
        entries
            .iter()
            .map(|(g, m)| {
                (
                    (*g).to_string(),
                    m.iter().map(|k| (*k).to_string()).collect(),
                )
            })
            .collect()
    }

    /// A5: a marked branch with no value record of its own is judged
    /// against the overall record, never skipped.
    #[test]
    fn row_r_ga_a5() {
        eprintln!("ROW R-GA-A5 DECISIVE");
        let mut pin = TrustPin::default();
        let overall = GroupValues {
            generation: 3,
            ..GroupValues::default()
        };
        pin.sidecar
            .group_values
            .insert(String::new(), overall.clone());
        pin.branches.insert("main".into(), 3);
        let head = HeadState::Branch("main".into());
        assert_eq!(baseline(&pin, &head), Some(("", &overall)));
        let own = GroupValues {
            generation: 4,
            ..GroupValues::default()
        };
        pin.sidecar.group_values.insert("main".into(), own.clone());
        assert_eq!(baseline(&pin, &head), Some(("main", &own)));
        assert_eq!(baseline(&pin, &HeadState::Detached), Some(("", &overall)));
    }

    /// A9: a save writes a group's value only as a member, and another
    /// recipient's personal value only to remove it.
    #[test]
    fn row_r_ga_a9() {
        eprintln!("ROW R-GA-A9 DECISIVE");
        let ops = groups(&[("ops", &["age1alice", "age1carol"])]);
        let none = BTreeSet::new();
        let before = vault(&[("K", &[("ops", "c1")], &[("age1carol", "p1")])]);
        let rotated = vault(&[("K", &[("ops", "c2")], &[("age1carol", "p1")])]);
        assert!(save_violation(&before, &rotated, &ops, &ops, &none, "age1bob").is_some());
        assert!(save_violation(&before, &rotated, &ops, &ops, &none, "age1alice").is_none());
        // A group this save creates: its members write it.
        let added = vault(&[
            ("K", &[("ops", "c1")], &[("age1carol", "p1")]),
            ("N", &[("dev", "d1")], &[]),
        ]);
        let with_dev = groups(&[("ops", &["age1alice", "age1carol"]), ("dev", &["age1bob"])]);
        assert!(save_violation(&before, &added, &ops, &with_dev, &none, "age1bob").is_none());
        // Another recipient's personal value: added or replaced is refused,
        // removed saves; a grant's copy is not judged.
        let replaced = vault(&[("K", &[("ops", "c1")], &[("age1carol", "p2")])]);
        assert!(save_violation(&before, &replaced, &ops, &ops, &none, "age1alice").is_some());
        assert!(save_violation(&before, &replaced, &ops, &ops, &none, "age1carol").is_none());
        let dropped = vault(&[("K", &[("ops", "c1")], &[])]);
        assert!(save_violation(&before, &dropped, &ops, &ops, &none, "age1alice").is_none());
        let grant = BTreeSet::from(["age1carol".to_string()]);
        assert!(save_violation(&before, &replaced, &ops, &ops, &grant, "age1alice").is_none());
        // Removing a value of a group with no member who is a recipient.
        let orphan = groups(&[("ops", &["age1gone"])]);
        let removed = vault(&[]);
        assert!(save_violation(&before, &removed, &orphan, &orphan, &none, "age1bob").is_none());
        assert!(save_violation(&before, &removed, &ops, &ops, &none, "age1bob").is_some());
    }

    /// A10: a vault in an older format is judged too: a changed group value
    /// a non-member signed, with no history to vouch for it, is refused.
    #[test]
    fn row_r_ga_a10() {
        eprintln!("ROW R-GA-A10 DECISIVE");
        let mut pin = TrustPin::default();
        pin.groups.insert(
            "ops".into(),
            ["age1alice".to_string(), "age1carol".to_string()].into(),
        );
        let before = vault(&[("K", &[("ops", "c1")], &[])]);
        let mut entry = record(&before, Some("age1alice"), None);
        entry.generation = 5;
        pin.sidecar.group_values.insert(String::new(), entry);
        let mut older = vault(&[("K", &[("ops", "c2")], &[])]);
        older.version = "2.1".into();
        let checkout = Checkout::at(HeadState::Detached);
        assert!(matches!(
            load_violation(&older, "age1bob", "age1alice", &pin, None, &checkout),
            Some(Unvouched::Group { .. })
        ));
        assert_eq!(
            load_violation(&older, "age1carol", "age1alice", &pin, None, &checkout),
            None
        );
    }
}
