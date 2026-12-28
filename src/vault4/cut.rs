// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The agent policy cut of a 4.0 vault (SPEC.md, Agent grants in a 4.0
//! vault): which keys the policy and tags a write signs shut a grant out
//! of, and what one key holds before and after a save, for its rotation debt.

use std::collections::{BTreeMap, BTreeSet};

use super::Opened;
use super::changes::Changes;
use super::format::GrantRecord;
use super::seal::Aud;
use crate::debt::KeyValues;
use crate::types::{Policy, SchemaEntry, SecretEntry};

/// The keys the agent policy `policy`, over the tags of `schema`, shuts the
/// grant `g` out of: each key of its scope that still holds a shared value
/// (`shared`), and each key with a stored copy for its key in `secrets`,
/// scoped or not. Only a copy under the grant's own fingerprint counts. The
/// load checks keep every grant key apart from every member's on a machine
/// whose records know the member; one with no trust records cannot tell a
/// forged grant record naming a member from a real one, as in 3.x.
pub(crate) fn shut_out(
    g: &GrantRecord,
    secrets: &BTreeMap<String, SecretEntry>,
    shared: impl Fn(&String) -> bool,
    policy: Option<&Policy>,
    schema: &BTreeMap<String, SchemaEntry>,
) -> BTreeSet<String> {
    let copies = secrets
        .iter()
        .filter(|(_, e)| e.private.contains_key(&g.pubkey))
        .map(|(k, _)| k);
    g.scope
        .iter()
        .filter(|k| shared(k))
        .chain(copies)
        .filter(|k| !crate::policy::agent_key_allowed(policy, schema, k))
        .cloned()
        .collect()
}

/// Whether `key` holds a group value, in a group the save keeps, that the
/// writer of `o` cannot read: the save carries it over unread, unless it
/// removes the key.
fn unread_group_carried(o: &Opened, changes: &Changes, key: &str) -> bool {
    !changes.removed.contains(key)
        && o.file.body.secrets.get(key).is_some_and(|e| {
            e.grouped.keys().any(|g| {
                !o.keys.contains_key(&Aud::Group(g.clone())) && changes.groups.contains_key(g)
            })
        })
}

/// Whether `key` still holds a value after the save of `changes` over `o`:
/// a shared value, a group value the writer sets or keeps, or one it carries
/// over unread.
pub(crate) fn live_after(o: &Opened, changes: &Changes, key: &str) -> bool {
    !changes.removed.contains(key)
        && (changes.values.contains_key(key)
            || changes
                .grouped
                .get(key)
                .is_some_and(|m| m.keys().any(|g| changes.groups.contains_key(g)))
            || unread_group_carried(o, changes, key))
}

/// What `key` holds in `o` and after the save of `changes`, for its rotation
/// debt: a key the cut takes, or one an expired grant kept, so one the save
/// does not remove. Every member reads every shared value, so none is
/// unread.
pub(crate) fn saved_values<'a>(
    o: &'a Opened,
    changes: &'a Changes,
    key: &str,
) -> KeyValues<&'a str> {
    KeyValues {
        shared_at_load: o.values.get(key).map(|v| v.as_str()),
        unread_shared: false,
        groups_at_load: o
            .grouped
            .get(key)
            .into_iter()
            .flat_map(|m| m.values().map(|v| v.as_str()))
            .collect(),
        unread_group_carried: unread_group_carried(o, changes, key),
        shared_after: changes.values.get(key).map(|v| v.as_str()),
        groups_after: changes
            .grouped
            .get(key)
            .into_iter()
            .flatten()
            .filter(|(g, _)| changes.groups.contains_key(*g))
            .map(|(_, v)| v.as_str())
            .collect(),
    }
}
