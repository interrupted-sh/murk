// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Where a switch and its base are in the git history (SPEC.md, Moving a 3.x
//! vault to 4.0, M6, step 2).
//!
//! The **switch** is the revision of the vault's path numbered
//! `base_generation + 1` whose `migrated` equals the vault's, found in the
//! first 1,000 revisions of the history from HEAD, as the lineage check walks
//! (rule 7, First use at a place); the working file itself when that is the
//! revision. The **base** is the revision of the path the switch's commit
//! replaced along its first parent. A switch that is the working file and not
//! committed has HEAD's file at the path as its base.

use std::path::Path;

use crate::git::{self, LineageWalk};
use crate::vault4::format::{self, Vault4};
use crate::vault4::places::{LINEAGE_BYTES, LINEAGE_REVISIONS};

/// The switch and its base, found.
#[derive(Debug, Clone)]
pub struct Found {
    /// The switch's commit; `None` for a switch that is only the working
    /// file.
    pub switch_commit: Option<String>,
    /// The switch itself: the candidate when it is the switch, else the
    /// revision of the history that is (SPEC.md, M6, step 2: a later
    /// revision is judged against the switch as a later load).
    pub switch: Vault4,
    /// The base file's bytes.
    pub base_bytes: Vec<u8>,
    /// The commit that holds the base: the history the base is judged in ends
    /// here.
    pub base_commit: String,
    /// Whether the switch is the working file and not committed.
    pub uncommitted: bool,
}

/// Why the base or the switch was not found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Missing {
    /// The vault is not in a git history this machine can read.
    NoHistory,
    /// No revision of the path in the first 1,000 revisions is the switch.
    NoSwitch,
    /// The switch has no parent that holds the path.
    NoBase,
}

/// Find the switch of `candidate`, the vault at `path`, and its base. With
/// `in_memory` the candidate is a switch not yet written: it is taken as the
/// uncommitted working file, whose base is HEAD's file.
pub fn find(path: &Path, candidate: &Vault4, in_memory: bool) -> Result<Found, Missing> {
    let migrated = candidate.body.migrated.as_ref().ok_or(Missing::NoSwitch)?;
    let abs = std::path::absolute(path).map_err(|_| Missing::NoHistory)?;
    let head = git::head_commit(&abs).ok_or(Missing::NoHistory)?;
    let is_switch = |v: &Vault4| {
        v.body.vault_id == candidate.body.vault_id
            && v.body.generation == migrated.base_generation + 1
            && v.body.migrated.as_ref() == Some(migrated)
    };
    // The switch is the working file itself and it is not committed at HEAD:
    // its base is HEAD's file.
    if is_switch(candidate) && (in_memory || !git::vault_is_committed_at_head(&abs)) {
        let base_bytes = git::vault_at_commit(&abs, &head).ok_or(Missing::NoBase)?;
        return Ok(Found {
            switch: candidate.clone(),
            switch_commit: None,
            base_bytes,
            base_commit: head,
            uncommitted: true,
        });
    }
    let mut at: Option<(String, Vault4)> = None;
    let walk = git::lineage_walk_commits(&abs, LINEAGE_REVISIONS, LINEAGE_BYTES, |commit, b| {
        match format::parse(b) {
            Ok(v) if is_switch(&v) => {
                at = Some((commit.to_string(), v));
                true
            }
            _ => false,
        }
    });
    let (LineageWalk::Found, Some((switch_commit, switch))) = (walk, at) else {
        return Err(Missing::NoSwitch);
    };
    let base_commit = git::first_parent(&abs, &switch_commit).ok_or(Missing::NoBase)?;
    let base_bytes = git::vault_at_commit(&abs, &base_commit).ok_or(Missing::NoBase)?;
    Ok(Found {
        switch,
        switch_commit: Some(switch_commit),
        base_bytes,
        base_commit,
        uncommitted: false,
    })
}
