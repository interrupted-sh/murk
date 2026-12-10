// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Who may write a grouped value (see SPEC, Group values): a change to a
//! group's value is accepted only when a member of that group signed it, and
//! a recipient's personal value of a key that also holds a group value only
//! when that recipient signed it.
//!
//! A value is a *slot*: `(group, key)`, or `(me: R, key)` for R's personal
//! value of a key that also holds a group value. Slots are compared by a
//! digest of their ciphertext, so nothing is decrypted. Only signed data
//! decides: a vault's contents, its signer and its counter. Git history is
//! not read, because nothing signs the commit graph.

use std::collections::{BTreeMap, BTreeSet};

use crate::git::HeadState;
use crate::pins::{GroupValues, TrustPin};
use crate::recipients::canonical_recipient;
use crate::trust::{Checkout, Groups};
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
pub fn record(vault: &Vault, me: Option<&str>) -> GroupValues {
    GroupValues {
        generation: vault.generation,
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

/// A changed slot nothing vouches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unvouched {
    /// A grouped value.
    Group { group: String, key: String },
    /// The judging key's own personal value.
    Me { key: String },
}

/// Why a keyed merge result's values are a conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeIssue {
    /// A changed slot no side vouches for.
    Unvouched(Unvouched),
    /// The branch has no value record and ours is not the vault at the
    /// mark: `key` differs from ours.
    NoBaseline { key: String },
}

/// The changed slot of a vault being loaded that nothing vouches for, if
/// any (see SPEC, Group values): the grouped values of the groups the loader
/// is a member of as pinned, and the loader's own personal values of keys
/// that also hold a grouped value, against the value record. A changed
/// grouped value is vouched for only by the vault's signer being a member of
/// the group as pinned, or (removal only) by the group having no member who
/// is a recipient. A changed personal value only by the loader's own
/// signature; its removal needs nothing (the group value applies). With no
/// record, nothing is judged (it is recorded when accepted).
pub fn load_violation(
    vault: &Vault,
    signer: &str,
    loader: &str,
    pin: &TrustPin,
    checkout: &Checkout,
) -> Option<Unvouched> {
    let (_, entry) = baseline(pin, &checkout.head)?;
    let signer = canonical_recipient(signer).into_owned();
    let loader = canonical_recipient(loader).into_owned();
    let now = group_digests(vault);
    let none = BTreeMap::new();
    for (group, members) in &pin.groups {
        if !members.contains(&loader) || members.contains(&signer) {
            continue;
        }
        let (is, was) = (
            now.get(group).unwrap_or(&none),
            entry.groups.get(group).unwrap_or(&none),
        );
        let keys: BTreeSet<&String> = is.keys().chain(was.keys()).collect();
        for key in keys {
            let state = is.get(key);
            if state == was.get(key) || (state.is_none() && orphaned(members, vault)) {
                continue;
            }
            return Some(Unvouched::Group {
                group: group.clone(),
                key: key.clone(),
            });
        }
    }
    if signer == loader {
        return None;
    }
    let was = entry.me.get(&loader).unwrap_or(&none);
    me_digests(vault, &loader)
        .into_iter()
        .find(|(key, state)| was.get(key) != Some(state))
        .map(|(key, _)| Unvouched::Me { key })
}

/// One input of a keyed merge, as [`merge_violation`] judges it.
#[derive(Debug, Clone, Copy)]
pub struct Sides<'a> {
    /// The authority ancestor, `None` for a two-way merge.
    pub base: Option<&'a Vault>,
    pub ours: &'a Vault,
    pub theirs: &'a Vault,
}

/// The changed slot of a keyed merge result that nothing vouches for, if
/// any (see SPEC, Keyed merge): every group's values and the merging key's
/// own personal values, against this machine's value record for the branch
/// checked out, never the ancestor. The merging key signs the result, so its
/// signature vouches for nothing the merge carried. A changed slot is
/// credited only to ours or theirs: a side that holds the result's state,
/// is signed by a member of the group as pinned (for a personal value, by
/// its owner), and whose state differs from the authority ancestor's (it
/// made the change, rather than carrying it). A two-way merge credits
/// nothing. A removal in a group with no member who is a recipient, and a
/// personal value's removal, need nothing.
///
/// With no value record for the branch or overall, `ours` is the record
/// when it is the vault at the mark; otherwise any slot that differs from
/// ours is a conflict ([`MergeIssue::NoBaseline`]).
pub fn merge_violation(
    merged: &Vault,
    groups: &Groups,
    sides: Sides<'_>,
    merger: &str,
    pin: &TrustPin,
    checkout: &Checkout,
) -> Option<MergeIssue> {
    let merger = canonical_recipient(merger).into_owned();
    let in_memory;
    let entry = if let Some((_, found)) = baseline(pin, &checkout.head) {
        found
    } else {
        let at_mark = match &checkout.head {
            HeadState::Branch(b) => pin.branch_heads.get(b),
            _ => Some(&pin.head),
        };
        if at_mark != Some(&crate::trust::vault_fingerprint(sides.ours)) {
            return no_baseline(merged, sides.ours, &merger);
        }
        in_memory = record(sides.ours, Some(&merger));
        &in_memory
    };
    // A side that holds `state` for `slot`, whose ancestor holds another,
    // signed by one of `signers`.
    let credited = |slot: Slot<'_>, state: Option<&String>, signers: &BTreeSet<String>| {
        let Some(base) = sides.base else {
            return false;
        };
        slot.state(base).as_ref() != state
            && [sides.ours, sides.theirs].iter().any(|side| {
                slot.state(side).as_ref() == state
                    && side
                        .sig
                        .as_ref()
                        .is_some_and(|s| signers.contains(canonical_recipient(&s.signer).as_ref()))
            })
    };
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
            if state == was.get(key)
                || (state.is_none() && orphaned(&members, merged))
                || credited(Slot::Group { group, key }, state, &members)
            {
                continue;
            }
            return Some(MergeIssue::Unvouched(Unvouched::Group {
                group: group.clone(),
                key: key.clone(),
            }));
        }
    }
    let was = entry.me.get(&merger).unwrap_or(&none);
    let owner = BTreeSet::from([merger.clone()]);
    me_digests(merged, &merger)
        .into_iter()
        .find(|(key, state)| {
            was.get(key) != Some(state)
                && !credited(
                    Slot::Me {
                        owner: &merger,
                        key,
                    },
                    Some(state),
                    &owner,
                )
        })
        .map(|(key, _)| MergeIssue::Unvouched(Unvouched::Me { key }))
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

/// The value record an own save of `saved` leaves for a mark whose record
/// was `prior` (see [`crate::pins::Sidecar::group_values`]): `prior` with
/// only the slots the save changed against the file it loaded (`loaded`)
/// replaced, numbered as `saved`. A save on a stale checkout therefore does
/// not record the stale values it only carried. With no `prior` or no loaded
/// file, the whole of `saved`.
pub fn own_save_record(
    prior: Option<&GroupValues>,
    loaded: Option<&Vault>,
    saved: &Vault,
    me: Option<&str>,
) -> GroupValues {
    let (Some(prior), Some(loaded)) = (prior, loaded) else {
        return record(saved, me);
    };
    let mut out = prior.clone();
    out.generation = saved.generation;
    let (before, after) = (group_digests(loaded), group_digests(saved));
    let none = BTreeMap::new();
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for group in names {
        let (was, is) = (
            before.get(group).unwrap_or(&none),
            after.get(group).unwrap_or(&none),
        );
        for key in was.keys().chain(is.keys()) {
            if was.get(key) == is.get(key) {
                continue;
            }
            let slots = out.groups.entry(group.clone()).or_default();
            match is.get(key) {
                Some(d) => slots.insert(key.clone(), d.clone()),
                None => slots.remove(key),
            };
        }
    }
    out.groups.retain(|_, slots| !slots.is_empty());
    if let Some(me) = me {
        let (was, is) = (me_digests(loaded, me), me_digests(saved, me));
        for key in was.keys().chain(is.keys()) {
            if was.get(key) == is.get(key) {
                continue;
            }
            let slots = out.me.entry(me.to_string()).or_default();
            match is.get(key) {
                Some(d) => slots.insert(key.clone(), d.clone()),
                None => slots.remove(key),
            };
        }
        out.me.retain(|_, slots| !slots.is_empty());
    }
    out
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
        let mut entry = record(&before, Some("age1alice"));
        entry.generation = 5;
        pin.sidecar.group_values.insert(String::new(), entry);
        let mut older = vault(&[("K", &[("ops", "c2")], &[])]);
        older.version = "2.1".into();
        let checkout = Checkout::at(HeadState::Detached);
        assert!(matches!(
            load_violation(&older, "age1bob", "age1alice", &pin, &checkout),
            Some(Unvouched::Group { .. })
        ));
        assert_eq!(
            load_violation(&older, "age1carol", "age1alice", &pin, &checkout),
            None
        );
    }
}
