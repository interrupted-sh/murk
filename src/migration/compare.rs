// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The switch changes keys only (SPEC.md, Moving a 3.x vault to 4.0, M7).
//!
//! The migration judgement refuses a switch that changes anything but keys
//! and ciphertexts, compared with its base: the recipients and their names,
//! the groups and their members, every value name in every audience, the
//! plaintext of each value in every audience that both keys open (the
//! operator's post-quantum key opens the switch, the retiring legacy key
//! opens the base), the policy, and the schema. The refusals show names,
//! never a value.

use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::MurkIdentity;
use crate::handover;
use crate::load::JudgedBase;
use crate::migration::stage;
use crate::recipients::{canonical_recipient, same_recipient, truncate_pubkey};
use crate::validate::show;
use crate::vault4::format::Migrated;
use crate::vault4::{Member, Opened};

/// "the move to post-quantum keys changes WHAT against its 3.x revision R. A
/// move changes keys only. Nothing was changed" (SPEC.md, M7).
pub fn changes(what: &str, revision: &str) -> String {
    format!(
        "the move to post-quantum keys changes {what} against its 3.x revision {revision}. A move changes keys only. Nothing was changed"
    )
}

/// What the checks that need no legacy key read.
pub(crate) struct Roster<'a> {
    pub opened: &'a Opened,
    /// The 3.x revision's header, when this machine found it.
    pub base: Option<&'a JudgedBase>,
    pub migrated: &'a Migrated,
    /// Legacy recipient (canonical) → new recipient fingerprint.
    pub map: &'a BTreeMap<String, String>,
}

/// The hard checks of a review that hold with no legacy key (SPEC.md, M14),
/// from the switch itself and this machine's records: the recipients are
/// exactly the new keys of the statements, no grant or tombstone is carried,
/// the identity fields are the base's, the groups map one to one, and every
/// group and private blob has the staging that signed it, and nothing else
/// has one (M7).
pub(crate) fn roster(r: &Roster<'_>) -> Result<(), String> {
    // `base` is `None` when the 3.x revision was not found: its identity
    // fields cannot be compared then (M14, Reviewable).
    let (o, rev) = (r.opened, r.migrated.base.as_str());
    let file = &o.file.body;
    let refuse = |what: String| changes(&what, rev);
    let keys: BTreeSet<&String> = r.map.values().collect();
    let listed: BTreeSet<String> = o
        .header
        .recipients
        .iter()
        .map(|(_, f)| fp_text(f))
        .collect();
    if o.header.recipients.len() != keys.len() || listed.iter().any(|k| !keys.contains(k)) {
        return Err(refuse("the recipients".into()));
    }
    if !o.header.grants.is_empty()
        || !file.agents.is_empty()
        || !o.meta.grants.is_empty()
        || !o.meta.revoked_grants.is_empty()
    {
        return Err(refuse("the recipients".into()));
    }
    if let Some(base) = r.base.map(|b| &b.vault) {
        if file.vault_name != base.vault_name {
            return Err(refuse("the vault name".into()));
        }
        if file.repo != base.repo {
            return Err(refuse("the repository".into()));
        }
        if file.created != base.created {
            return Err(refuse("the creation time".into()));
        }
    }
    for (g, members) in &o.meta.groups {
        if members.iter().any(|k| !keys.contains(k)) {
            return Err(refuse(format!("the members of group {}", show(g))));
        }
    }
    // Staging coverage is total and exact.
    if o.meta.groups.keys().ne(r.migrated.groups.keys()) {
        let g = o
            .meta
            .groups
            .keys()
            .chain(r.migrated.groups.keys())
            .find(|g| !o.meta.groups.contains_key(*g) || !r.migrated.groups.contains_key(*g))
            .map_or("", String::as_str);
        return Err(refuse(format!("the members of group {}", show(g))));
    }
    for (k, entry) in &file.secrets {
        for p in entry.private.keys() {
            if !r.migrated.private.get(p).is_some_and(|m| m.contains_key(k)) {
                return Err(refuse(show(k)));
            }
        }
    }
    for (p, values) in &r.migrated.private {
        if let Some(k) = values.keys().find(|k| {
            !file
                .secrets
                .get(*k)
                .is_some_and(|e| e.private.contains_key(p))
        }) {
            return Err(refuse(show(k)));
        }
    }
    Ok(())
}

/// What the comparison reads.
pub(crate) struct Inputs<'a> {
    /// The switch, opened with the operator's post-quantum key.
    pub opened: &'a Opened,
    /// The base, opened with the retiring legacy key, as its judgement left
    /// it.
    pub base: &'a JudgedBase,
    pub migrated: &'a Migrated,
    /// Legacy recipient (canonical) → new recipient fingerprint.
    pub map: &'a BTreeMap<String, String>,
    pub me: &'a Member,
    pub legacy: &'a MurkIdentity,
    /// The base's 3.x fork fingerprint, as the messages name the revision.
    pub base_fork: &'a str,
}

/// The retiring key must be the key the operator handed over from: it opens
/// the 3.x revision, and `migrated` hands it over to the key that opens the
/// switch. Returns its canonical recipient. A key that is not is a wrong
/// argument, never a change the move made.
pub(crate) fn key_is_yours(i: &Inputs<'_>) -> Result<String, String> {
    let me_legacy = canonical_recipient(
        &i.legacy
            .pubkey_string()
            .map_err(|e| format!("the retiring key does not read: {e}"))?,
    )
    .into_owned();
    if i.map.get(&me_legacy) != Some(&fp_text(&i.me.fp)) {
        return Err("the retiring key is not the key you handed over from: it opens the 3.x revision, but `migrated` does not hand it over to the key that opens the post-quantum vault. Pass the legacy key you handed over from with --retiring-key FILE. Nothing was changed".into());
    }
    Ok(me_legacy)
}

fn fp_text(fp: &[u8; 32]) -> String {
    crate::pq::Fingerprint::from_bytes(*fp).to_string()
}

/// An audience neither key opens, which the comparison could not look at
/// (M7, What the comparison opens).
pub(crate) struct Unchecked {
    /// Its label in the trust file's `migration.unchecked`.
    pub label: String,
    /// How the review names it.
    pub shown: String,
}

/// Compare the switch with its base. Returns the audiences neither key
/// opens, which the comparison could not look at (M7, What the comparison
/// opens), or the refusal.
#[allow(clippy::too_many_lines)] // one block per kind of change M7 names
pub(crate) fn keys_only(i: &Inputs<'_>) -> Result<Vec<Unchecked>, String> {
    let rev = i.base_fork;
    let refuse = |what: String| changes(&what, rev);
    let (o, base) = (i.opened, i.base);
    let file = &o.file.body;
    let members = handover::members(&base.vault, &base.murk);
    let me_legacy = key_is_yours(i)?;
    let me_new = fp_text(&i.me.fp);

    // The recipients: exactly the new keys of the base's non-grant
    // recipients, one each, and no agent grant.
    let expected: BTreeSet<String> = members
        .iter()
        .map(|l| i.map.get(l).cloned())
        .collect::<Option<_>>()
        .ok_or_else(|| refuse("the recipients".into()))?;
    let actual: BTreeSet<String> = o
        .header
        .recipients
        .iter()
        .map(|(_, f)| fp_text(f))
        .collect();
    if actual != expected
        || o.header.recipients.len() != expected.len()
        || !o.header.grants.is_empty()
        || !file.agents.is_empty()
    {
        return Err(refuse("the recipients".into()));
    }
    // Each new key has the display name of its old key.
    for l in &members {
        let name = base
            .murk
            .recipients
            .iter()
            .find(|(k, _)| same_recipient(k, l))
            .map_or_else(|| truncate_pubkey(l), |(_, n)| n.clone());
        if o.meta.recipients.get(&i.map[l]) != Some(&name) {
            return Err(refuse(format!("{}'s name", show(&name))));
        }
    }
    if o.meta.recipients.len() != members.len() || !o.meta.grants.is_empty() {
        return Err(refuse("the recipients".into()));
    }

    // The groups: the base's, each old key replaced by its new key, less the
    // groups the switch deleted.
    let base_groups = stage::group_members(&base.murk.groups, &members);
    for g in &i.migrated.delete_groups {
        if !base_groups.contains_key(g) {
            return Err(refuse(format!("the members of group {}", show(g))));
        }
    }
    let deleted: BTreeSet<&String> = i.migrated.delete_groups.iter().collect();
    let want_groups: BTreeMap<String, BTreeSet<String>> = base_groups
        .iter()
        .filter(|(g, _)| !deleted.contains(g))
        .map(|(g, m)| (g.clone(), m.iter().map(|l| i.map[l].clone()).collect()))
        .collect();
    if let Some(g) = want_groups
        .keys()
        .chain(o.meta.groups.keys())
        .find(|g| want_groups.get(*g) != o.meta.groups.get(*g))
    {
        return Err(refuse(format!("the members of group {}", show(g))));
    }
    if file.envelopes.groups.keys().ne(want_groups.keys())
        || i.migrated
            .groups
            .keys()
            .any(|g| !want_groups.contains_key(g))
    {
        return Err(refuse(format!(
            "the members of group {}",
            show(
                file.envelopes
                    .groups
                    .keys()
                    .chain(want_groups.keys())
                    .find(|g| !want_groups.contains_key(*g)
                        || !file.envelopes.groups.contains_key(*g))
                    .map_or("", String::as_str)
            )
        )));
    }

    // Every value name, in every audience.
    let dropped: BTreeSet<&String> = i.migrated.drop_private.iter().collect();
    let names: BTreeSet<&String> = base
        .vault
        .secrets
        .keys()
        .chain(file.secrets.keys())
        .collect();
    for k in names {
        let (was, now) = (base.vault.secrets.get(k), file.secrets.get(k));
        let had = |f: &dyn Fn(&crate::types::SecretEntry) -> bool| was.is_some_and(f);
        let has = |f: &dyn Fn(&crate::types::SecretEntry) -> bool| now.is_some_and(f);
        if had(&|e| !e.shared.is_empty()) != has(&|e| !e.shared.is_empty()) {
            return Err(refuse(show(k)));
        }
        let groups_was: BTreeSet<&String> = was
            .into_iter()
            .flat_map(|e| e.grouped.keys())
            .filter(|g| !deleted.contains(g))
            .collect();
        let groups_now: BTreeSet<&String> =
            now.into_iter().flat_map(|e| e.grouped.keys()).collect();
        if let Some(g) = groups_was.symmetric_difference(&groups_now).next() {
            return Err(refuse(format!("{} (group {})", show(k), show(g))));
        }
        let private_was: BTreeSet<String> = was
            .into_iter()
            .flat_map(|e| e.private.keys())
            .map(|o| canonical_recipient(o).into_owned())
            .filter(|o| !dropped.contains(o))
            .filter_map(|o| i.map.get(&o).cloned())
            .collect();
        let private_now: BTreeSet<String> = now
            .into_iter()
            .flat_map(|e| e.private.keys().cloned())
            .collect();
        if private_was != private_now {
            return Err(refuse(show(k)));
        }
    }
    // A drop names an owner of the base.
    if let Some(d) = i
        .migrated
        .drop_private
        .iter()
        .find(|d| !members.contains(*d))
    {
        return Err(refuse(format!("{}'s private values", truncate_pubkey(d))));
    }

    // A drop is for private values no one staged (M5): the owner of a value
    // with a current staging in the base's meta never has it dropped.
    if !dropped.is_empty()
        && let Some(meta) = &base.murk.migration
    {
        let statements = crate::migration::held_statements(&base.vault, meta, &members);
        let report = crate::migration::report(&base.vault, &base.murk, &statements);
        if let Some(staged) = report
            .private
            .iter()
            .find(|p| dropped.contains(&p.owner) && p.state.is_current())
        {
            let who = base
                .murk
                .recipients
                .iter()
                .find(|(k, _)| same_recipient(k, &staged.owner))
                .map_or_else(|| truncate_pubkey(&staged.owner), |(_, n)| n.clone());
            return Err(refuse(format!(
                "{}'s staged private value {} (a drop is for values no one staged)",
                show(&who),
                show(&staged.name)
            )));
        }
    }

    // The plaintext of each value in every audience both keys open.
    for (k, entry) in &file.secrets {
        if !entry.shared.is_empty() {
            let now = o.values.get(k).map(|v| v.as_str());
            let was = base.murk.values.get(k).map(|v| v.as_str());
            if now != was {
                return Err(refuse(show(k)));
            }
        }
        for g in entry.grouped.keys() {
            let now = o.grouped.get(k).and_then(|m| m.get(g)).map(|v| v.as_str());
            let was = base
                .murk
                .grouped
                .get(k)
                .and_then(|m| m.get(g))
                .map(|v| v.as_str());
            if now != was {
                return Err(refuse(format!("{} (group {})", show(k), show(g))));
            }
        }
        // A private value the switch dropped is a deletion, not a change.
        if dropped.contains(&me_legacy) {
            if o.private.contains_key(k) {
                return Err(refuse(show(k)));
            }
            continue;
        }
        let now = o.private.get(k).map(|v| v.as_str());
        let was = base
            .murk
            .private
            .get(k)
            .and_then(|m| m.iter().find(|(p, _)| same_recipient(p, &me_legacy)))
            .map(|(_, v)| v.as_str());
        if now != was {
            return Err(refuse(show(k)));
        }
    }

    // The policy, and the schema with `revoked_at` set on every value the
    // switch carries (M15).
    if file.policy != base.vault.policy {
        return Err(refuse("the policy".into()));
    }
    if file.schema.keys().ne(base.vault.schema.keys()) {
        return Err(refuse("the schema".into()));
    }
    for (k, now) in &file.schema {
        let was = &base.vault.schema[k];
        let carried = file.secrets.contains_key(k);
        let mut now_cmp = now.clone();
        let mut was_cmp = was.clone();
        let revoked_ok = match (&was.revoked_at, &now.revoked_at) {
            (Some(a), Some(b)) => a == b,
            (None, Some(_)) => true,
            (None, None) => !carried,
            (Some(_), None) => false,
        };
        now_cmp.revoked_at = None;
        was_cmp.revoked_at = None;
        if now_cmp != was_cmp || !revoked_ok {
            return Err(refuse("the schema".into()));
        }
    }

    // What neither key opens.
    let mut unchecked = Vec::new();
    for (g, m) in &o.meta.groups {
        if !m.contains(&me_new) {
            unchecked.push(Unchecked {
                label: crate::migration::unchecked::group_label(g),
                shown: format!("group {}", show(g)),
            });
        }
    }
    // Each other owner whose private values the switch carries, by the new
    // key that owns them there.
    let others: BTreeSet<String> = base
        .vault
        .secrets
        .values()
        .flat_map(|e| e.private.keys())
        .filter(|p| !same_recipient(p, &me_legacy))
        .map(|p| canonical_recipient(p).into_owned())
        .filter(|p| !i.migrated.drop_private.contains(p))
        .collect();
    for p in &others {
        let Some(new) = i.map.get(p) else {
            continue;
        };
        let name = base
            .murk
            .recipients
            .iter()
            .find(|(k, _)| same_recipient(k, p))
            .map_or_else(|| truncate_pubkey(p), |(_, n)| n.clone());
        unchecked.push(Unchecked {
            label: crate::migration::unchecked::private_label(new),
            shown: format!("the private values of {}", show(&name)),
        });
    }
    Ok(unchecked)
}
