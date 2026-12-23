// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Moving a 3.x vault to 4.0: what members stage inside the 3.x vault before
//! the switch (SPEC.md, Moving a 3.x vault to 4.0, M4).
//!
//! - [`stage`] makes, reads and judges the stagings of groups and private
//!   values.
//! - [`records`] reads the 3.x records that judge a move: the cuts of every
//!   place, the deleted groups of each place and the anchor.
//!
//! This module holds what the save, `murk circle migrate` and `--status`
//! share: which statements count, where each staging stands, and the drop of
//! stale stagings on a save.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::handover::{self, Handover, Standing};
use crate::types;
use stage::{Held, State};

pub mod compare;
pub mod history;
pub mod judge;
pub mod publish;
pub mod records;
pub mod recover;
pub mod resume;
pub mod review;
pub mod stage;
pub mod switch;
pub mod unchecked;

/// The statements a stager may wrap to on this machine (SPEC.md, M4): each
/// member's statement that verifies and is current here, and each that is
/// valid and current but that no recording on this machine accepted, because
/// the machine holds no verifying key for the member's legacy key. The
/// stager proves the second kind, and the first, before wrapping to it (see
/// [`handover::prove`]); a staging of it needs the full pair compared at a
/// terminal, or `--pair`. A statement that is stale, or that the handover
/// record does not cover, is no one's to wrap to.
#[derive(Clone, Debug, Default)]
pub struct Wrappable {
    /// Old recipient → statement.
    pub statements: BTreeMap<String, Handover>,
    /// The members in `statements` whose statement this machine never
    /// accepted.
    pub unrecorded: BTreeSet<String>,
}

/// The statements of `standings` a stager may wrap to.
pub fn wrappable(standings: &[(String, String, Standing)]) -> Wrappable {
    let mut out = Wrappable::default();
    for (key, _, s) in standings {
        match s {
            Standing::HandedOver(h) => {
                out.statements.insert(key.clone(), h.clone());
            }
            Standing::NotCurrent(h, handover::NotCurrent::Unproven) => {
                out.statements.insert(key.clone(), h.clone());
                out.unrecorded.insert(key.clone());
            }
            _ => {}
        }
    }
    out
}

/// The statements the meta holds that verify and are of members of the
/// vault, by old recipient: what a save judges its stagings by. A save
/// consults no machine record; [`counting`] adds the machine's.
pub fn held_statements(
    vault: &types::Vault,
    migration: &types::Migration,
    members: &BTreeSet<String>,
) -> BTreeMap<String, Handover> {
    migration
        .handovers
        .iter()
        .filter(|(key, _)| members.contains(*key))
        .filter_map(|(key, stored)| {
            let h = handover::verify(stored, key, &vault.vault_id).ok()?;
            Some((key.clone(), h))
        })
        .collect()
}

/// Where the staging of one group stands.
#[derive(Clone, Debug)]
pub struct GroupReport {
    pub group: String,
    /// Canonical members, as [`stage::group_members`] gives them.
    pub members: BTreeSet<String>,
    pub state: State,
    /// The old recipient of the stager of the staging in the meta, if any.
    pub by: Option<String>,
    /// Members with no statement that counts: the group waits for them.
    pub waiting: Vec<String>,
}

/// Where the staging of one private value stands.
#[derive(Clone, Debug)]
pub struct PrivateReport {
    /// The owner's canonical old recipient.
    pub owner: String,
    pub name: String,
    pub state: State,
}

/// Where every staging of a vault stands.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub groups: Vec<GroupReport>,
    pub private: Vec<PrivateReport>,
}

/// Where every group and every member's private value stands in `vault`,
/// judged by `statements` (see [`stage::Held::statements`]). Agent grants
/// have no part: their keys are neither group members nor owners.
pub fn report(
    vault: &types::Vault,
    murk: &types::Murk,
    statements: &BTreeMap<String, Handover>,
) -> Report {
    let members = handover::members(vault, murk);
    let groups = stage::group_members(&murk.groups, &members);
    let held = Held {
        vault_id: &vault.vault_id,
        groups: &groups,
        secrets: &vault.secrets,
        statements,
    };
    let migration = murk.migration.as_ref();
    let mut out = Report::default();
    for (group, of) in &groups {
        out.groups.push(GroupReport {
            group: group.clone(),
            members: of.clone(),
            state: stage::group_state(&held, migration, group),
            by: migration
                .and_then(|m| m.groups.get(group))
                .map(|s| s.by.clone()),
            waiting: of
                .iter()
                .filter(|m| !statements.contains_key(*m))
                .cloned()
                .collect(),
        });
    }
    for (name, entry) in &vault.secrets {
        for owner in entry.private.keys() {
            let owner = crate::recipients::canonical_recipient(owner).into_owned();
            if members.contains(&owner) {
                out.private.push(PrivateReport {
                    state: stage::private_state(&held, migration, &owner, name),
                    owner,
                    name: name.clone(),
                });
            }
        }
    }
    out
}

/// What a vault's stagings are judged against besides its ciphertexts: the
/// meta's groups, display names and grants.
#[derive(Clone, Copy)]
pub struct View<'a> {
    pub groups: &'a BTreeMap<String, Vec<String>>,
    pub names: &'a HashMap<String, String>,
    pub grants: &'a BTreeMap<String, types::GrantEntry>,
}

impl<'a> View<'a> {
    /// The view of a loaded or about-to-be-saved state.
    pub fn of(murk: &'a types::Murk) -> Self {
        Self {
            groups: &murk.groups,
            names: &murk.recipients,
            grants: &murk.grants,
        }
    }

    /// The view of a merged meta.
    pub fn of_meta(meta: &'a types::Meta) -> Self {
        Self {
            groups: &meta.groups,
            names: &meta.recipients,
            grants: &meta.grants,
        }
    }

    fn label(&self, key: &str) -> String {
        crate::trust::label(self.names, key)
    }
}

/// The text a save says for a staging it drops (SPEC.md, M4, Current or
/// stale): "group G changed after it was staged. A member of G (…) must run
/// `murk circle migrate` again".
fn dropped_group(view: &View<'_>, group: &str, members: Option<&BTreeSet<String>>) -> String {
    let g = crate::validate::show(group);
    match members {
        Some(of) => format!(
            "group {g} changed after it was staged. A member of {g} ({}) must run `murk circle migrate` again",
            of.iter()
                .map(|m| view.label(m))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => format!("group {g} no longer exists, so its staging is dropped"),
    }
}

/// The text a merge says for a staging it drops because its two sides hold
/// different ones: of group `group`, or, with `owner`, of that member's
/// private value `group` (SPEC.md, M4, 3.x merges).
fn dropped_differing(view: &View<'_>, group: &str, owner: Option<&str>) -> String {
    let what = crate::validate::show(group);
    match owner {
        Some(owner) => {
            let label = view.label(owner);
            format!(
                "the merge dropped {label}'s staged private value {what}: the two sides hold different stagings of it. {label} must run `murk circle migrate` again"
            )
        }
        None => format!(
            "the merge dropped the staging of group {what}: the two sides hold different stagings of it. A member of {what} must run `murk circle migrate` again"
        ),
    }
}

fn dropped_private(view: &View<'_>, member: bool, owner: &str, name: &str) -> String {
    let label = view.label(owner);
    let name = crate::validate::show(name);
    if member {
        format!(
            "{label}'s private value {name} changed after it was staged. {label} must run `murk circle migrate` again"
        )
    } else {
        format!("{label} is no longer a member, so their staged private value {name} is dropped")
    }
}

/// Drop the stagings of `migration` that are not current in `vault` (SPEC.md,
/// M4, Current or stale; M9, Before the switch): a group whose members or
/// values changed, a statement of a member that was replaced or removed, a
/// private value that changed or whose owner left. `vault` is the vault the
/// save writes and `view` its meta's groups, names and grants. Returns what
/// to say, one line for each staging dropped. A save that holds no staging
/// changes nothing.
pub fn prune(
    migration: &mut types::Migration,
    vault: &types::Vault,
    view: &View<'_>,
) -> Vec<String> {
    if migration.groups.is_empty() && migration.private.is_empty() {
        return Vec::new();
    }
    let members = handover::members_without(vault, view.grants);
    let groups = stage::group_members(view.groups, &members);
    let statements = held_statements(vault, migration, &members);
    let held = Held {
        vault_id: &vault.vault_id,
        groups: &groups,
        secrets: &vault.secrets,
        statements: &statements,
    };
    let mut said = Vec::new();
    migration.groups.retain(|group, s| {
        let keep = stage::is_current_group(&held, group, s).is_ok();
        if !keep {
            said.push(dropped_group(view, group, groups.get(group)));
        }
        keep
    });
    migration.private.retain(|owner, values| {
        values.retain(|name, s| {
            let keep = stage::is_current_private(&held, owner, name, s).is_ok();
            if !keep {
                said.push(dropped_private(view, members.contains(owner), owner, name));
            }
            keep
        });
        !values.is_empty()
    });
    said
}

/// The one statement of a member that two sides leave: what both hold, what
/// the only side that holds one holds, or, when they differ, the newer one
/// (M3: a statement is not current beside a newer one, or one of equal
/// generation, so two of one generation leave none).
fn newer_statement<'a>(
    ours: Option<&'a types::StoredHandover>,
    theirs: Option<&'a types::StoredHandover>,
    verified: impl Fn(&types::StoredHandover) -> Option<Handover>,
) -> Option<&'a types::StoredHandover> {
    match (ours, theirs) {
        (Some(left), Some(right)) if left == right => Some(left),
        (Some(left), Some(right)) => match (verified(left), verified(right)) {
            (Some(l), Some(r)) if l.generation() > r.generation() => Some(left),
            (Some(l), Some(r)) if r.generation() > l.generation() => Some(right),
            (Some(_), None) => Some(left),
            (None, Some(_)) => Some(right),
            _ => None,
        },
        (side, None) | (None, side) => side,
    }
}

/// What a 3.x keyed merge keeps of the `migration` of its two sides (SPEC.md,
/// M4, 3.x merges): a statement or a staging only when both sides hold the
/// same one, or one side holds it, and it is current in the result; otherwise
/// the merge drops it and names it, which only delays the switch. (What both
/// sides hold and the result made stale goes too: the next save would drop
/// it. Two different stagings of one group or private value go as well,
/// whichever is current: neither side holds the same one, and the merge keeps
/// neither.) `vault` is the merged vault and `view` its merged meta's groups,
/// names and grants. With no `migration` on either side, the result has none
/// either.
pub fn merge(
    (ours, theirs): (Option<&types::Migration>, Option<&types::Migration>),
    vault: &types::Vault,
    view: &View<'_>,
) -> (Option<types::Migration>, Vec<String>) {
    if ours.is_none() && theirs.is_none() {
        return (None, Vec::new());
    }
    let empty = types::Migration::default();
    let (ours, theirs) = (ours.unwrap_or(&empty), theirs.unwrap_or(&empty));
    let members = handover::members_without(vault, view.grants);
    let mut said = Vec::new();
    let mut out = types::Migration::default();

    // Statements: a member's, at most one each. When the sides differ, the
    // later one stays only if the other is older (M3: a statement is not
    // current beside a newer one, or one of equal generation).
    let keys: BTreeSet<&String> = ours
        .handovers
        .keys()
        .chain(theirs.handovers.keys())
        .collect();
    for key in keys {
        let who = view.label(key);
        let verified = |s: &types::StoredHandover| handover::verify(s, key, &vault.vault_id).ok();
        let chosen = newer_statement(ours.handovers.get(key), theirs.handovers.get(key), verified);
        match chosen.filter(|s| members.contains(key) && verified(s).is_some()) {
            Some(s) => {
                out.handovers.insert(key.clone(), s.clone());
            }
            None => said.push(format!(
                "the merge dropped {who}'s handover statement: it is not the one statement of a member that both sides hold or that holds up in the result. {who} runs `murk circle migrate` again"
            )),
        }
    }

    // Stagings are current in the result, judged by the statements it keeps.
    let groups = stage::group_members(view.groups, &members);
    let statements = held_statements(vault, &out, &members);
    let held = Held {
        vault_id: &vault.vault_id,
        groups: &groups,
        secrets: &vault.secrets,
        statements: &statements,
    };
    let names: BTreeSet<&String> = ours.groups.keys().chain(theirs.groups.keys()).collect();
    for group in names {
        let (o, t) = (ours.groups.get(group), theirs.groups.get(group));
        let current = |s: &&types::GroupStaging| stage::is_current_group(&held, group, s).is_ok();
        match (o, t) {
            (Some(a), Some(b)) if a != b => said.push(dropped_differing(view, group, None)),
            (Some(s), _) | (None, Some(s)) if current(&s) => {
                out.groups.insert(group.clone(), s.clone());
            }
            _ => said.push(dropped_group(view, group, groups.get(group))),
        }
    }
    let owners: BTreeSet<&String> = ours.private.keys().chain(theirs.private.keys()).collect();
    for owner in owners {
        let side = |m: &'_ types::Migration| m.private.get(owner).cloned().unwrap_or_default();
        let (o, t) = (side(ours), side(theirs));
        let secrets: BTreeSet<&String> = o.keys().chain(t.keys()).collect();
        for name in secrets {
            let current = |s: &&types::PrivateStaging| {
                stage::is_current_private(&held, owner, name, s).is_ok()
            };
            match (o.get(name), t.get(name)) {
                (Some(a), Some(b)) if a != b => {
                    said.push(dropped_differing(view, name, Some(owner.as_str())));
                }
                (Some(s), _) | (None, Some(s)) if current(&s) => {
                    out.private
                        .entry(owner.clone())
                        .or_default()
                        .insert(name.clone(), s.clone());
                }
                _ => said.push(dropped_private(view, members.contains(owner), owner, name)),
            }
        }
    }
    (Some(out), said)
}

#[cfg(test)]
mod tests;
