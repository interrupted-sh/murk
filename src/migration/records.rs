// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The 3.x records that judge a move (SPEC.md, Moving a 3.x vault to 4.0,
//! Which 3.x records judge a move).
//!
//! Before M4 stages and M5 publishes, murk reads every 3.x pin on this
//! machine whose vault id is the id, at every place, with its sidecar:
//!
//! - **Cuts** are unioned over all of them. A removal from the vault in
//!   `removed` counts on any branch, whatever `removed_on` says, unless a
//!   later re-add at that same place lifted it (a place whose pin no longer
//!   holds the entry). A member that `group_members_seen` records leaving a
//!   group counts unless a later return at that same place replaced the
//!   record. A revoked grant counts.
//! - **Deleted groups** are kept per place, never merged.
//! - **Standing** comes only from the **anchor**: the pin at the path being
//!   judged.
//!
//! A pin that names the id and cannot be read is an error, never a missing
//! record.

use std::collections::{BTreeMap, BTreeSet};

use crate::pins::TrustPin;

/// One place's record of a deleted group: the members it had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletedGroup {
    /// The pin file of the place.
    pub place: String,
    /// Canonical members at the deletion.
    pub members: BTreeSet<String>,
}

/// The records that judge a move of one vault id on this machine.
#[derive(Clone, Debug, Default)]
pub struct MoveRecords {
    /// The pin at the path being judged, when it names the id.
    pub anchor: Option<TrustPin>,
    /// The pin files read, by name.
    pub places: Vec<String>,
    /// The file name of the anchor's pin, when there is one.
    pub anchor_file: Option<String>,
    /// Each pin read, by file name, with its sidecar: the copy the first
    /// recording of a move keeps (SPEC.md, M6, The 3.x records stay).
    pub pins: Vec<(String, TrustPin)>,
    /// The state of every pin of the id as read ([`crate::handover::PinStates`]):
    /// taken before the anchor and the pins are read, so a pin that changes
    /// while they are read differs from it at a publish.
    pub states: crate::handover::PinStates,
    /// The state of the handover record of the id, taken with `states`
    /// ([`crate::handover::RecordMark`]).
    pub record: crate::handover::RecordMark,
    /// Canonical key → the pin files that record it as removed from the
    /// vault.
    pub removed: BTreeMap<String, BTreeSet<String>>,
    /// Group → canonical member → the pin files that record the member
    /// leaving the group.
    pub left: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// Canonical grant keys that a pin records as revoked, with an id the
    /// machine has not re-admitted.
    pub revoked_grants: BTreeSet<String>,
    /// Group → each place's own record of its deletion.
    pub deleted_groups: BTreeMap<String, Vec<DeletedGroup>>,
}

impl MoveRecords {
    /// Read the records of vault id `id` for a move judged at `vault_path`.
    /// Takes no lock: each file is replaced by an atomic rename. What it
    /// decided by is held in [`MoveRecords::cover`], which the publish of the
    /// save that acts on it compares under the lock set (the pin lock and the
    /// lock of the vault id, and the lock of each pin read), so a record
    /// written at another place in between sends the writer back to read
    /// again.
    ///
    /// The states come first, before the anchor, the pins and every other
    /// record the caller reads for the same decision (the [`Judge`]): what is
    /// read after them is at least as new, so a change after them differs
    /// from them at the publish. A removal record that the anchor's read
    /// copies into the sidecar changes the pin's state after the states were
    /// taken, which sends the writer back to read once more.
    ///
    /// [`Judge`]: crate::handover::Judge
    pub fn read(id: &str, vault_path: &str) -> Result<Self, String> {
        let states = crate::handover::pin_states_of(id);
        let record = crate::handover::record_mark_of(id);
        let anchor = crate::pins::read_anywhere(vault_path)?.filter(|p| p.vault_id == id);
        let anchor_file = anchor
            .as_ref()
            .and_then(|_| crate::pins::existing_pin_path(vault_path))
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        let pins = crate::handover::read_pins_of(id)?;
        Ok(Self {
            anchor_file,
            states,
            record,
            ..Self::from_pins(anchor, pins)
        })
    }

    /// [`MoveRecords::read`] for a place with no anchor, judged with the pin
    /// file `chosen` as the anchor (SPEC.md, Which 3.x records judge a move,
    /// A place with no anchor): the person chose it from a list. A place that
    /// has an anchor keeps it; `chosen` must be a 3.x pin of the id.
    pub fn read_anchored(id: &str, vault_path: &str, chosen: Option<&str>) -> Result<Self, String> {
        let mut records = Self::read(id, vault_path)?;
        if records.anchor.is_none()
            && let Some(file) = chosen
        {
            let pin = records
                .pins
                .iter()
                .find(|(name, pin)| name == file && !crate::pqtrust::is_marker(pin))
                .map(|(_, pin)| pin.clone())
                .ok_or_else(|| {
                    format!(
                        "{file} is not a 3.x trust record of vault {id} on this machine. Nothing was changed"
                    )
                })?;
            records.anchor = Some(pin);
            records.anchor_file = Some(file.to_string());
        }
        Ok(records)
    }

    /// What a save that acts on these records publishes against.
    pub fn cover(&self) -> crate::handover::Cover {
        crate::handover::Cover {
            pins: self.states.clone(),
            record: self.record,
        }
    }

    /// The records of `pins` (pin file name, pin with its sidecar), judged
    /// from `anchor`.
    pub fn from_pins(anchor: Option<TrustPin>, pins: Vec<(String, TrustPin)>) -> Self {
        let mut out = Self {
            anchor,
            ..Self::default()
        };
        out.pins.clone_from(&pins);
        for (place, pin) in pins {
            for key in pin.removed.keys() {
                out.removed
                    .entry(key.clone())
                    .or_default()
                    .insert(place.clone());
            }
            for (group, seen) in &pin.sidecar.group_members_seen {
                for (member, change) in seen {
                    if !change.in_group {
                        out.left
                            .entry(group.clone())
                            .or_default()
                            .entry(member.clone())
                            .or_default()
                            .insert(place.clone());
                    }
                }
            }
            for (grant, ids) in &pin.sidecar.revoked_grants_seen {
                let readmitted = pin.sidecar.readmitted_grants.get(grant);
                if ids
                    .iter()
                    .any(|id| !readmitted.is_some_and(|r| r.contains(id)))
                {
                    out.revoked_grants.insert(grant.clone());
                }
            }
            for (group, members) in &pin.sidecar.deleted_groups {
                out.deleted_groups
                    .entry(group.clone())
                    .or_default()
                    .push(DeletedGroup {
                        place: place.clone(),
                        members: members.clone(),
                    });
            }
            out.places.push(place);
        }
        out
    }

    /// The pin files that record `key` as removed from the vault.
    pub fn removed_at(&self, key: &str) -> Option<&BTreeSet<String>> {
        self.removed.get(key)
    }

    /// The pin files that record `key` leaving `group`.
    pub fn left_at(&self, group: &str, key: &str) -> Option<&BTreeSet<String>> {
        self.left.get(group)?.get(key)
    }

    /// Why no audience of `group` may be wrapped to the new key of `key`
    /// (SPEC.md, M4, What a stager proves; M6, step 3): this machine
    /// recorded it as removed from the vault, or as leaving the group.
    /// `label` names the member in the text. `None` when no record cuts it.
    pub fn cut(&self, group: &str, key: &str, label: &str) -> Option<String> {
        if self.removed_at(key).is_some() {
            return Some(format!(
                "the move gives {label} the key of group {}, but this machine recorded {label} as removed from the vault. Merge the branch that removed them into the branch that moves, and move again. Nothing was changed",
                crate::validate::show(group)
            ));
        }
        if self.left_at(group, key).is_some() {
            return Some(format!(
                "the move gives {label} the key of group {}, but this machine recorded them leaving {}. Merge the branch that removed them from {} into the branch that moves, and move again. Nothing was changed",
                crate::validate::show(group),
                crate::validate::show(group),
                crate::validate::show(group)
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests;
