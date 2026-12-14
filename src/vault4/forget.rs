// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk trust --forget-branch B` (SPEC.md, Trust in a 4.0 vault, rule 14,
//! The trust file's size): drop what this machine recorded for one branch of
//! a 4.0 vault, to make room in a trust file that holds too many branches.

use std::path::Path;

use super::{branch_of, read};
use crate::pqtrust::{self, PqTrust};
use crate::validate::show;

/// What forgetting a branch drops, as the question shows it. Compared again
/// under the lock, so the answer holds only for what was shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forgetting {
    pub vault_id: String,
    pub branch: String,
    /// The generation of the branch's mark, when it has one.
    pub mark: Option<u64>,
    /// The groups recorded at the mark.
    pub groups: usize,
    /// The audiences whose epochs are recorded at the mark.
    pub epochs: usize,
    /// The members recorded at the mark.
    pub members: usize,
    /// The judged values of the branch's value record.
    pub values: usize,
    /// The retired digests of the branch's value record.
    pub retired: usize,
}

impl Forgetting {
    /// What `records` hold for `branch`; `None` when they hold nothing.
    fn of(records: &PqTrust, branch: &str) -> Option<Self> {
        let held = records.branches.contains_key(branch)
            || records.branch_heads.contains_key(branch)
            || records.groups_at_mark.contains_key(branch)
            || records.epochs_at_mark.contains_key(branch)
            || records.members_at_mark.contains_key(branch)
            || records.values_at_mark.contains_key(branch);
        if !held {
            return None;
        }
        let values = records.values_at_mark.get(branch);
        Some(Self {
            vault_id: records.vault_id.clone(),
            branch: branch.to_string(),
            mark: records.branches.get(branch).copied(),
            groups: records
                .groups_at_mark
                .get(branch)
                .map_or(0, std::collections::BTreeMap::len),
            epochs: records
                .epochs_at_mark
                .get(branch)
                .map_or(0, std::collections::BTreeMap::len),
            members: records
                .members_at_mark
                .get(branch)
                .map_or(0, std::collections::BTreeSet::len),
            values: values.map_or(0, |v| v.values().map(|r| r.values.len()).sum()),
            retired: values.map_or(0, |v| {
                v.values()
                    .map(|r| r.retired.values().map(Vec::len).sum::<usize>())
                    .sum()
            }),
        })
    }

    /// The lines of the question: the branch, and each thing it forgets.
    pub fn lines(&self) -> Vec<String> {
        let mark = self.mark.map_or_else(
            || "no mark (only other records of the branch)".to_string(),
            |n| format!("its mark, generation {n}"),
        );
        vec![
            format!(
                "branch {} of vault {}",
                show(&self.branch),
                self.vault_id
            ),
            format!("forgets {mark}"),
            format!(
                "forgets what was recorded at the mark: {} groups, {} audiences' epochs, {} members",
                self.groups, self.epochs, self.members
            ),
            format!(
                "forgets the branch's value record: {} judged values, {} retired digests",
                self.values, self.retired
            ),
            "changes nothing else: the other branches' marks, the removals, the pairs, the groups and the fallback value record stay. Afterwards the branch is one with no mark here: a stale revision on it is no longer refused for its age, and its values are judged against the fallback record only (rule 14, V4)".to_string(),
        ]
    }
}

/// Forget `branch` of the vault at `path` after `confirm` says yes to what
/// it shows (rule 14, The trust file's size). Drops only the branch's mark
/// (`branches`, `branch_heads`), `groups_at_mark`, `epochs_at_mark`,
/// `members_at_mark` and `values_at_mark`, keeping that record's retired
/// digests in `retired_forgotten`, and nothing else, under the lock
/// set, on the records read again under it: when they no longer hold what
/// was shown, nothing is changed. The checked-out branch is never forgotten
/// (it is in use: its next load would run without the mark that protects
/// it). Returns `None` when `confirm` said no.
///
/// Refused like every read of this machine's records: at a path whose pin
/// names another post-quantum vault id (rule 7, Another vault id at a pinned
/// path), with lost or oversized records, and with none.
pub fn forget_branch(
    path: &Path,
    branch: &str,
    confirm: impl FnOnce(&Forgetting) -> bool,
) -> Result<Option<Forgetting>, String> {
    let path_str = path.to_string_lossy().into_owned();
    let (v, _) = read(path)?;
    let id = v.body.vault_id.clone();
    pqtrust::identity_gate(&path_str, &id)?;
    pqtrust::write_guard(&path_str)?;
    let records = pqtrust::read(&path_str, &id)?.ok_or_else(|| {
        "this machine has no trust records for this vault: there is no branch to forget".to_string()
    })?;
    if branch_of(path).as_deref() == Some(branch) {
        return Err(format!(
            "{} is the branch checked out: it is in use, and forgetting it would drop the mark that protects its next load. Check out another branch (or a detached HEAD) first. Nothing was changed",
            show(branch)
        ));
    }
    let shown = Forgetting::of(&records, branch).ok_or_else(|| {
        format!(
            "this machine holds nothing for branch {} of vault {id}. Nothing was changed",
            show(branch)
        )
    })?;
    if !confirm(&shown) {
        return Ok(None);
    }
    pqtrust::update(&path_str, &id, "trust", pqtrust::At::Unlisted, |txn| {
        if Forgetting::of(txn, branch).as_ref() != Some(&shown) {
            return Err(format!(
                "the trust records for vault {id} changed while you were deciding; run the command again"
            ));
        }
        // The branch's retirements keep their source in the fallback's
        // effective retired set (rule 14, What takes a digest out).
        super::values::keep_forgotten(txn, branch);
        txn.branches.remove(branch);
        txn.branch_heads.remove(branch);
        txn.groups_at_mark.remove(branch);
        txn.epochs_at_mark.remove(branch);
        txn.members_at_mark.remove(branch);
        txn.values_at_mark.remove(branch);
        Ok(())
    })?;
    Ok(Some(shown))
}
