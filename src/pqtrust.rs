// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one trust file of a post-quantum (4.0) vault id on this machine:
//! `pq-<vault id>.json` in the pin directory, shared by every place of the
//! id, with its loss witness `pq-<vault id>.witness`, its lock
//! `pq-<vault id>.lock` and its lineage cache `pq-<vault id>.lineage`
//! (SPEC.md, "Post-quantum vaults", Encodings and rules 6, 7 and 12 under
//! "Trust in a 4.0 vault").
//!
//! Every trust fact this machine keeps for a 4.0 vault is in this file. The
//! 3.0 pin keeps only a **marker**: the vault id and `ever_trusted` holding
//! recipient fingerprints (`SHA256:…`), every other field empty. murk reads
//! only the marker back from the pin, never a trust fact.
//!
//! - [`read`]: the records for a vault id, or the refusal the rules give
//!   (a vault-id collision, rule 6's kind refusal, rule 7's loss rule).
//! - [`update`]: change the records under the lock set, by atomic replace,
//!   then write the marker; it lists its place only with the proof
//!   [`places::Cleared`] ([`At`]).
//! - [`recover`]: rule 7's recovery, the one path that starts from no
//!   records: the unreadable file's bytes are kept at `.bad-…` first.
//! - [`check_legacy`]: what a 3.x vault at a path or id with 4.0 records
//!   meets (warnings only; it never moves a `pq-` file).
//!
//! The file is read by the strict grammar ([`parse`]): unknown fields, two
//! equal keys, numbers above 2^53 − 1, non-canonical fingerprints, unsorted
//! lists and two equal entries are refused, so a file murk cannot fully read
//! is an error, never a partial state.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hex::encode as hex_string;
use crate::pins::{self, TrustPin};
use crate::trust::absolute;

mod strict;
pub use strict::parse;
use strict::{R, fingerprint, group_name, hex, text};
mod reads;
pub use reads::{
    check_legacy, collision, identity_gate, is_pq_version, legacy_identity_gate_message,
    other_pq_id, pinned_legacy_other, pinned_other, read, records_of, shares_identity_refused,
    vault_header,
};
mod writes;
pub(crate) use writes::atomic_replace;
use writes::lock_refusal;
pub use writes::{
    At, Txn, UpdateError, held_records, is_lost, recover, update, update_also, update_move,
    write_guard,
};

/// The trust file's format version (`v`).
pub const TRUST_FILE_VERSION: u64 = 1;
/// The vault kind a trust file records.
pub const KIND: &str = "4.0";
/// The largest number the strict grammar allows: 2^53 − 1.
pub const MAX_NUMBER: u64 = (1 << 53) - 1;
/// The `head` of a trust file that records no accepted vault yet.
pub const NO_HEAD: &str = "00000000000000000000000000000000";

/// The environment variable of the stop hook (SPEC.md, Test hook for
/// interrupted saves). Read only in builds with the `test-hooks` feature.
pub const STOP_VAR: &str = "MURK_TEST_STOP_AFTER";
/// The exit status of a command the stop hook stopped.
pub const STOP_STATUS: i32 = 86;
/// The environment variable that replaces the trust file's read and write
/// limit (SPEC.md, Test hook for interrupted saves). Read only in builds
/// with the `test-hooks` feature.
pub const LIMIT_VAR: &str = "MURK_TEST_TRUST_FILE_LIMIT";

/// One pair as the trust file records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRecord {
    /// The recipient fingerprint.
    pub recipient: String,
    /// The signer fingerprint of the recipient's verifying key.
    pub signer: String,
    /// `None` for a pair confirmed independently on this machine, else the
    /// recipient fingerprint of the member on whose word it is held.
    pub added_by: Option<String>,
    /// Set only by a person's comparison at a terminal (SPEC.md, Salvaging,
    /// Verified pairs). This machine's own pair is derived at run time and
    /// is never stored as verified.
    pub verified: bool,
}

/// One removal record: the key and the generation it was removed at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    pub key: String,
    pub at: u64,
}

/// A removal written before a save's rename (rule 12, step 1). Every read
/// counts it as committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingRemoval {
    pub key: String,
    pub generation: u64,
    /// The absolute path of the vault the save wrote.
    pub path: String,
}

/// One removal of a key from a group (rule 10, Removal from a group): the
/// group, the key and the generation it was removed at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRemoval {
    pub group: String,
    pub key: String,
    pub at: u64,
}

/// A removal from a group written before a save's or merge's rename (rule
/// 12, step 1). Every read counts it as committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingGroupRemoval {
    pub group: String,
    pub key: String,
    pub generation: u64,
    /// The absolute path of the vault the write renamed.
    pub path: String,
}

/// One accepted epoch of an audience, with its members hash (rule 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EpochRecord {
    /// `shared` or `group:<name>`.
    pub audience: String,
    /// 32 lowercase hex characters.
    pub epoch: String,
    /// 64 lowercase hex characters.
    pub members_sha256: String,
    /// The commitment to the epoch's key (rule 5): 64 lowercase hex
    /// characters, or empty when this machine could not open the key (it is
    /// not in the audience).
    pub key_sha256: String,
    /// Whether this is the audience's current epoch: the one of the vault
    /// this machine accepted last that holds the audience.
    pub current: bool,
    /// Whether a recording on a branch whose mark held this epoch moved the
    /// mark to another epoch of the audience, or to a vault without it
    /// (rule 10, V7). Never set back.
    pub replaced: bool,
}

/// How many retired digests one name keeps in one value record (rule 14,
/// The record).
pub const MAX_RETIRED: usize = 256;

/// The value record of one audience (rule 14): for each secret name, the
/// digest of its stored blob ([`value_digest`]) or `""` for a name an
/// earlier recording held and this one does not; and the digests that
/// recordings replaced or removed, oldest first, at most [`MAX_RETIRED`]
/// for each name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ValueRecord {
    pub values: BTreeMap<String, String>,
    pub retired: BTreeMap<String, Vec<String>>,
}

impl ValueRecord {
    /// Whether `digest` is retired for `name`.
    pub fn is_retired(&self, name: &str, digest: &str) -> bool {
        self.retired
            .get(name)
            .is_some_and(|d| d.iter().any(|x| x == digest))
    }

    /// Retire `digest` for `name` as the newest entry (an entry already
    /// there moves to the newest place), dropping the oldest past
    /// [`MAX_RETIRED`].
    pub fn retire(&mut self, name: &str, digest: &str) {
        if digest.is_empty() {
            return;
        }
        let list = self.retired.entry(name.to_string()).or_default();
        list.retain(|x| x != digest);
        list.push(digest.to_string());
        if list.len() > MAX_RETIRED {
            let excess = list.len() - MAX_RETIRED;
            list.drain(..excess);
        }
    }

    /// Take `digest` out of `name`'s retired digests (a value accepted).
    pub fn unretire(&mut self, name: &str, digest: &str) {
        if let Some(list) = self.retired.get_mut(name) {
            list.retain(|x| x != digest);
            if list.is_empty() {
                self.retired.remove(name);
            }
        }
    }

    /// Record `now` (name → digest of every value the audience holds) as the
    /// record's values: each digest it displaces or removes is retired here
    /// and in `also` (the fallback's own retired digests, which hold the
    /// union of every branch's), each name it held that `now` lacks becomes
    /// absent, and each digest it records leaves the retired digests.
    /// `only`, when given, limits the recording to those names.
    pub fn record(
        &mut self,
        now: &BTreeMap<String, String>,
        only: Option<&BTreeSet<String>>,
        mut also: Option<&mut ValueRecord>,
    ) {
        let names: BTreeSet<String> = self
            .values
            .keys()
            .chain(now.keys())
            .filter(|n| only.is_none_or(|o| o.contains(*n)))
            .cloned()
            .collect();
        for name in names {
            let old = self.values.get(&name).cloned().unwrap_or_default();
            let new = now.get(&name).cloned().unwrap_or_default();
            if old != new && !old.is_empty() {
                self.retire(&name, &old);
                if let Some(a) = also.as_deref_mut() {
                    a.retire(&name, &old);
                }
            }
            if !new.is_empty() {
                self.unretire(&name, &new);
            }
            if new.is_empty() && !self.values.contains_key(&name) {
                continue;
            }
            self.values.insert(name, new);
        }
    }
}

/// The digest of a stored blob in the value record (rule 14, Encodings):
/// the first 16 bytes of the SHA-256 of the blob after base64 decoding, as
/// 32 lowercase hex characters.
pub fn value_digest(blob: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex_string(&Sha256::digest(blob)[..16])
}

/// Whether `label` names an audience of the value record: `group:<name>` or
/// `private:<recipient fingerprint>`.
fn value_audience(label: &str, field: &str) -> R {
    if let Some(g) = label.strip_prefix("group:") {
        return group_name(g, field);
    }
    if let Some(fp) = label.strip_prefix("private:") {
        return fingerprint(fp, field);
    }
    Err(format!(
        "{field}: {label:?} is neither group:<name> nor private:<recipient>"
    ))
}

/// An audience's epoch at a branch's mark, with its key commitment (empty
/// when this machine did not open the key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkEpoch {
    pub epoch: String,
    pub key_sha256: String,
}

/// One place where this machine used the vault (rule 7, First use at a
/// place): a repository's common git directory with the vault's path in
/// the work tree, or outside git (`repo` `None`) the vault's real absolute
/// path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaceRecord {
    pub repo: Option<String>,
    pub path: String,
    /// The file's `seq` when this place was last added or touched.
    pub seq: u64,
}

/// The fork fingerprint of a vault this machine accepted for the id, for
/// the lineage check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedHead {
    pub fork: String,
    pub seq: u64,
}

/// A place, as it is compared: where, not when.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    pub repo: Option<String>,
    pub path: String,
}

impl Place {
    /// The place of the vault at `vault_path`.
    pub fn of(vault_path: &str) -> Self {
        match pins::vault_location(vault_path) {
            Some((repo, path)) => Self {
                repo: Some(repo),
                path,
            },
            None => Self {
                repo: None,
                path: crate::git::real_parent(&absolute(vault_path))
                    .to_string_lossy()
                    .into_owned(),
            },
        }
    }

    /// How a person reads it: the vault's file path.
    pub fn show(&self) -> String {
        match &self.repo {
            None => self.path.clone(),
            Some(repo) => {
                let common = Path::new(repo);
                let base = if common.file_name().is_some_and(|n| n == ".git") {
                    common.parent().unwrap_or(common).to_path_buf()
                } else {
                    common.to_path_buf()
                };
                base.join(&self.path).to_string_lossy().into_owned()
            }
        }
    }

    /// Whether the place still exists on this machine: its repository's
    /// git directory, or outside git the vault file.
    pub fn exists(&self) -> bool {
        match &self.repo {
            Some(repo) => Path::new(repo).is_dir(),
            None => Path::new(&self.path).exists(),
        }
    }
}

/// One standing a group inherited from an earlier vault id (rule 7, N1 on
/// every id change): the members that id's records gave the group when the
/// vault id at its path changed, less the keys cut since (G5, G5b).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inherited {
    /// The vault id the standing came from.
    pub from: String,
    pub members: BTreeSet<String>,
}

/// Keep each standing of `standings` once: two with the same `from` and
/// the same members are the same constraint, and the file holds no two
/// equal entries (rule 7, N1 on every id change). Different standings stay
/// apart.
pub fn dedup_standings(standings: &mut Vec<Inherited>) {
    let mut seen = BTreeSet::new();
    standings.retain(|s| seen.insert(s.clone()));
}

/// How many inherited standings one group keeps (rule 7, N1 on every id
/// change). An id change that would give a group more is refused.
pub const MAX_INHERITED: usize = 16;

/// One entry of a move's mapping (SPEC.md, Encodings, `migration`): a legacy
/// recipient and the recipient fingerprint of the key it handed over to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mapped {
    pub legacy: String,
    pub key: String,
}

/// A cut this machine recorded under a move, by the legacy key it was
/// mapped from (SPEC.md, Encodings, `migration`; M5, M6 and M10): `scope`
/// is `vault` or `group:<name>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyCut {
    pub legacy: String,
    pub scope: String,
    pub generation: u64,
}

/// The move from 3.x that this machine recorded for the vault id
/// (SPEC.md, Encodings, `migration`; Moving a 3.x vault to 4.0, M6): the
/// 3.x fork fingerprint of the base, the generation of the switch, the
/// SHA-256 of its `migrated` field, its own fork fingerprint, the mapping
/// from each legacy recipient to its new fingerprint, the cuts this machine
/// recorded under any move, and the audiences its first recording could not
/// compare.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveRecord {
    pub base: String,
    pub generation: u64,
    pub migrated_sha256: String,
    pub switch: String,
    pub mapping: Vec<Mapped>,
    pub legacy_cuts: Vec<LegacyCut>,
    /// Each audience the first recording of the move could not compare with
    /// its 3.x side, by label (SPEC.md, M7, What the comparison opens):
    /// `group:<name>` or `private:<recipient fingerprint>`. A later load that
    /// opens one compares it first, and a comparison that passes, or a
    /// review that accepts it, takes it out. A file written before the field
    /// reads it as empty.
    #[serde(default)]
    pub unchecked: Vec<String>,
}

/// How many places and accepted heads the file keeps (Encodings, `seq`).
pub const MAX_PLACES: usize = 64;
pub const MAX_ACCEPTED_HEADS: usize = 1024;

/// Every trust fact this machine keeps for one 4.0 vault (SPEC.md,
/// Encodings, "The 4.0 trust file"). Keys are named by recipient
/// fingerprint. Field order is the file's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PqTrust {
    pub v: u64,
    pub vault_id: String,
    pub kind: String,
    /// Increased by one by each write that adds or touches a place or an
    /// accepted head; that entry gets the new value.
    pub seq: u64,
    /// The places this machine used the vault at, at most [`MAX_PLACES`].
    pub places: Vec<PlaceRecord>,
    /// The fork fingerprints of the vaults this machine accepted for the
    /// id, at most [`MAX_ACCEPTED_HEADS`].
    pub accepted_heads: Vec<AcceptedHead>,
    pub trusted: BTreeSet<String>,
    pub ever_trusted: BTreeSet<String>,
    pub grants: BTreeSet<String>,
    pub groups: BTreeMap<String, BTreeSet<String>>,
    pub pairs: Vec<PairRecord>,
    pub removed: Vec<Removal>,
    pub pending_removals: Vec<PendingRemoval>,
    pub group_removals: Vec<GroupRemoval>,
    pub pending_group_removals: Vec<PendingGroupRemoval>,
    pub generation: u64,
    pub branches: BTreeMap<String, u64>,
    pub head: String,
    pub branch_heads: BTreeMap<String, String>,
    pub members_at_mark: BTreeMap<String, BTreeSet<String>>,
    /// Branch → the groups of the vault accepted at that branch's mark: the
    /// baseline a load on the branch measures removals from a group against.
    pub groups_at_mark: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    /// Branch → each audience's epoch, with its key commitment, in the vault
    /// accepted at that branch's mark: with the audience's current epoch,
    /// the keys a load on that branch knows (rule 9).
    pub epochs_at_mark: BTreeMap<String, BTreeMap<String, MarkEpoch>>,
    pub epochs: Vec<EpochRecord>,
    /// Branch → audience → the value record of the vault accepted at that
    /// branch's mark (rule 14).
    pub values_at_mark: BTreeMap<String, BTreeMap<String, ValueRecord>>,
    /// Audience → the fallback value record (rule 14): the vault of this
    /// machine's last current load or recording, and its effective retired
    /// set, newest last. An entry's source is derived: every branch whose
    /// record (`values_at_mark`, or `retired_forgotten` once forgotten)
    /// retires the digest, else the fallback itself.
    pub values: BTreeMap<String, ValueRecord>,
    /// Branch → audience → name → the retired digests of a branch whose
    /// record `murk trust --forget-branch` dropped (rule 14, What takes a
    /// digest out): they keep their source, so no recording at another
    /// place takes them out of the fallback's effective retired set.
    pub retired_forgotten: BTreeMap<String, BTreeMap<String, BTreeMap<String, Vec<String>>>>,
    /// Group → the generation of the accepted vault that last created it,
    /// deleted it, or changed its members or key (rule 10, The group bound).
    pub groups_changed_at: BTreeMap<String, u64>,
    /// Group → the fork fingerprint of its fence revision: the vault whose
    /// recording set `groups_changed_at` to its value (rule 10, The group
    /// bound). A group with no fence revision has no entry.
    pub groups_changed_by: BTreeMap<String, String>,
    pub deleted_groups: BTreeMap<String, BTreeSet<String>>,
    /// Group → the standings that earlier vault ids at a pinned path held
    /// for it when the vault id changed (rule 7, N1 on every id change),
    /// each with the id it came from: at most [`MAX_INHERITED`] per group.
    /// Each is cut and orphaned on its own, and never merged or cleared by
    /// a later acceptance; a change to the group passes every standing that
    /// is not orphaned.
    pub inherited_groups: BTreeMap<String, Vec<Inherited>>,
    pub revoked_grants_seen: BTreeMap<String, BTreeSet<String>>,
    pub readmitted_grants: BTreeMap<String, BTreeSet<String>>,
    pub grants_live_on: BTreeMap<String, BTreeMap<String, String>>,
    /// The move from 3.x this machine recorded for the id, or `None` for a
    /// vault id it never saw moved (always written, `null` when absent).
    pub migration: Option<MoveRecord>,
}

impl PqTrust {
    /// The records of a machine that has none yet for `vault_id`.
    pub fn fresh(vault_id: &str) -> Self {
        Self {
            v: TRUST_FILE_VERSION,
            vault_id: vault_id.to_string(),
            kind: KIND.to_string(),
            seq: 0,
            places: Vec::new(),
            accepted_heads: Vec::new(),
            trusted: BTreeSet::new(),
            ever_trusted: BTreeSet::new(),
            grants: BTreeSet::new(),
            groups: BTreeMap::new(),
            pairs: Vec::new(),
            removed: Vec::new(),
            pending_removals: Vec::new(),
            group_removals: Vec::new(),
            pending_group_removals: Vec::new(),
            generation: 0,
            branches: BTreeMap::new(),
            head: NO_HEAD.to_string(),
            branch_heads: BTreeMap::new(),
            members_at_mark: BTreeMap::new(),
            groups_at_mark: BTreeMap::new(),
            epochs_at_mark: BTreeMap::new(),
            epochs: Vec::new(),
            values_at_mark: BTreeMap::new(),
            values: BTreeMap::new(),
            retired_forgotten: BTreeMap::new(),
            groups_changed_at: BTreeMap::new(),
            groups_changed_by: BTreeMap::new(),
            deleted_groups: BTreeMap::new(),
            inherited_groups: BTreeMap::new(),
            revoked_grants_seen: BTreeMap::new(),
            readmitted_grants: BTreeMap::new(),
            grants_live_on: BTreeMap::new(),
            migration: None,
        }
    }

    /// Whether a recording on `branch` may move its mark: this machine
    /// accepted a vault there. A branch that only holds the floor a move
    /// seeded from its 3.x mark (its head is [`NO_HEAD`]) is not accepted:
    /// it still refuses a rollback, but a load never records on it and a
    /// current load never begins from it (SPEC.md, M6).
    pub fn accepted_branch(&self, branch: &str) -> bool {
        self.branches.contains_key(branch)
            && self.branch_heads.get(branch).is_none_or(|h| h != NO_HEAD)
    }

    /// Whether `place` is listed in `places`.
    pub fn lists(&self, place: &Place) -> bool {
        self.places
            .iter()
            .any(|p| p.repo == place.repo && p.path == place.path)
    }

    /// The listed places other than `except`, newest first.
    pub fn other_places(&self, except: &Place) -> Vec<Place> {
        let mut v: Vec<&PlaceRecord> = self
            .places
            .iter()
            .filter(|p| !(p.repo == except.repo && p.path == except.path))
            .collect();
        v.sort_by_key(|p| std::cmp::Reverse(p.seq));
        v.into_iter()
            .map(|p| Place {
                repo: p.repo.clone(),
                path: p.path.clone(),
            })
            .collect()
    }

    /// Whether `fork` is an accepted head.
    pub fn accepted(&self, fork: &str) -> bool {
        self.accepted_heads.iter().any(|h| h.fork == fork)
    }

    /// The SHA-256 of `accepted_heads` in canonical form, as 64 hex
    /// characters: the lineage cache's key part.
    pub fn heads_sha256(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut heads = self.accepted_heads.clone();
        let _ = sort_canonical(&mut heads);
        let bytes = serde_json::to_vec(&heads).unwrap_or_default();
        hex_string(&Sha256::digest(bytes))
    }

    /// Mark `place` and the fork fingerprints in `forks` as touched by this
    /// write: `seq` goes up by one and each gets it; the lowest are dropped
    /// past the caps.
    fn touch(&mut self, place: Option<&Place>, forks: &[String]) {
        if place.is_none() && forks.is_empty() {
            return;
        }
        self.seq = self.seq.saturating_add(1).min(MAX_NUMBER);
        let seq = self.seq;
        if let Some(place) = place {
            self.places
                .retain(|p| !(p.repo == place.repo && p.path == place.path));
            self.places.push(PlaceRecord {
                repo: place.repo.clone(),
                path: place.path.clone(),
                seq,
            });
        }
        for f in forks {
            self.accepted_heads.retain(|h| h.fork != *f);
            self.accepted_heads.push(AcceptedHead {
                fork: f.clone(),
                seq,
            });
        }
        cap(&mut self.places, MAX_PLACES, |p| p.seq);
        cap(&mut self.accepted_heads, MAX_ACCEPTED_HEADS, |h| h.seq);
    }

    /// Whether `key` counts as removed: a removal record or a pending
    /// removal, which every read counts as committed (rule 12).
    pub fn is_removed(&self, key: &str) -> bool {
        self.removed.iter().any(|r| r.key == key)
            || self.pending_removals.iter().any(|r| r.key == key)
    }

    /// Whether `key` counts as removed from group `group` (rule 10, Removal
    /// from a group): a record or a pending one, which every read counts as
    /// committed (rule 12).
    pub fn is_group_removed(&self, group: &str, key: &str) -> bool {
        self.group_removals
            .iter()
            .any(|r| r.group == group && r.key == key)
            || self
                .pending_group_removals
                .iter()
                .any(|r| r.group == group && r.key == key)
    }

    /// Record `key` as removed from `group` at generation `at`, and drop any
    /// pending record of it. An existing record stays as it was.
    pub fn record_group_removal(&mut self, group: &str, key: &str, at: u64) {
        if !self
            .group_removals
            .iter()
            .any(|r| r.group == group && r.key == key)
        {
            self.group_removals.push(GroupRemoval {
                group: group.to_string(),
                key: key.to_string(),
                at,
            });
        }
        self.pending_group_removals
            .retain(|r| !(r.group == group && r.key == key));
        self.cut_removed(Some(group), key);
    }

    /// Take `key` out of `group` (every group with `None`) in the groups of
    /// every branch's mark and in `deleted_groups`, as recording or lifting
    /// its removal does (Trust in a 4.0 vault, rule 9, G5, G5b and G6): a
    /// removal ends a membership a mark or a deleted group recorded, and a
    /// re-add does not restore it. A deleted group left with no member is
    /// dropped: anyone may create it again, as rule 7 says.
    pub fn cut_removed(&mut self, group: Option<&str>, key: &str) {
        let hit = |g: &String| group.is_none_or(|x| x == g);
        for groups in self.groups_at_mark.values_mut() {
            for (g, members) in groups.iter_mut() {
                if hit(g) {
                    members.remove(key);
                }
            }
        }
        for (g, members) in &mut self.deleted_groups {
            if hit(g) {
                members.remove(key);
            }
        }
        self.deleted_groups.retain(|_, m| !m.is_empty());
        for (g, standings) in &mut self.inherited_groups {
            if hit(g) {
                for s in standings.iter_mut() {
                    s.members.remove(key);
                }
                dedup_standings(standings);
            }
        }
    }

    /// Lift the removal of `key` from the vault, committed and pending: a
    /// deliberate re-add (`murk circle authorize` or `murk trust --re-add`).
    /// A recorded removal is cut first ([`PqTrust::cut_removed`]), so the
    /// re-add restores no mark's or deleted group's membership.
    pub fn lift_removal(&mut self, key: &str) {
        if self.is_removed(key) {
            self.cut_removed(None, key);
        }
        self.removed.retain(|r| r.key != key);
        self.pending_removals.retain(|r| r.key != key);
    }

    /// Lift the cuts by legacy identity of the legacy key that the move this
    /// machine recorded maps to `key`: from the vault, or from `group` only
    /// (SPEC.md, M10, Recovery: a cut on L is lifted only by a deliberate
    /// `murk trust --re-add` of the key a move maps from L). A removal's own
    /// lift ([`PqTrust::lift_removal`]) leaves it.
    pub fn lift_legacy_cuts(&mut self, key: &str, group: Option<&str>) {
        let Some(m) = &mut self.migration else {
            return;
        };
        let from: Vec<String> = m
            .mapping
            .iter()
            .filter(|e| e.key == key)
            .map(|e| e.legacy.clone())
            .collect();
        let scope = group.map_or_else(|| "vault".to_string(), |g| format!("group:{g}"));
        m.legacy_cuts
            .retain(|c| !(from.contains(&c.legacy) && c.scope == scope));
    }

    /// Add to `migration.legacy_cuts` each removal and removal from a group,
    /// committed or pending, of a key the recorded move maps from a legacy
    /// key, as a cut by that legacy key (SPEC.md, M10, Recovery). Only adds:
    /// no recovery drops a cut, and a deliberate re-add lifts it
    /// ([`PqTrust::lift_removal`]). Every write of the trust file runs it,
    /// so a removal recorded under a move is kept by legacy identity as soon
    /// as it is recorded.
    pub fn sync_legacy_cuts(&mut self) {
        if self.migration.is_none() {
            return;
        }
        let derived = crate::migration::recover::kept_cuts(self);
        if let Some(m) = &mut self.migration {
            for c in derived {
                if !m
                    .legacy_cuts
                    .iter()
                    .any(|x| x.legacy == c.legacy && x.scope == c.scope)
                {
                    m.legacy_cuts.push(c);
                }
            }
        }
    }

    /// Lift the removal of `key` from `group`, committed and pending: a
    /// deliberate re-add to the group (`murk group add G --member K`). A
    /// recorded removal is cut first, as in [`PqTrust::lift_removal`].
    pub fn lift_group_removal(&mut self, group: &str, key: &str) {
        if self.is_group_removed(group, key) {
            self.cut_removed(Some(group), key);
        }
        self.group_removals
            .retain(|r| !(r.group == group && r.key == key));
        self.pending_group_removals
            .retain(|r| !(r.group == group && r.key == key));
    }

    /// The pair recorded for `recipient`.
    pub fn pair_of(&self, recipient: &str) -> Option<&PairRecord> {
        self.pairs.iter().find(|p| p.recipient == recipient)
    }

    /// The pair recorded with signer fingerprint `signer`.
    pub fn pair_with_signer(&self, signer: &str) -> Option<&PairRecord> {
        self.pairs.iter().find(|p| p.signer == signer)
    }

    /// Record the pair (`recipient`, `signer`), on `added_by`'s word or
    /// independently (`None`). A pinned pair is never replaced: a recipient
    /// already paired with another signer, or a signer already paired with
    /// another recipient, is an error. For the same pair, an independent
    /// confirmation upgrades one held on someone's word; the verified flag is
    /// kept as it was (a new pair starts unverified).
    pub fn record_pair(
        &mut self,
        recipient: &str,
        signer: &str,
        added_by: Option<&str>,
    ) -> Result<(), String> {
        if let Some(other) = self.pair_with_signer(signer)
            && other.recipient != recipient
        {
            return Err(format!(
                "signer {signer} is paired with another recipient ({}) on this machine. One signing key never speaks for two recipients",
                other.recipient
            ));
        }
        match self.pairs.iter_mut().find(|p| p.recipient == recipient) {
            Some(p) if p.signer != signer => Err(format!(
                "recipient {recipient} is pinned to signer {} on this machine, not {signer}. A pinned pair is never replaced",
                p.signer
            )),
            Some(p) => {
                if added_by.is_none() {
                    p.added_by = None;
                }
                Ok(())
            }
            None => {
                self.pairs.push(PairRecord {
                    recipient: recipient.to_string(),
                    signer: signer.to_string(),
                    added_by: added_by.map(str::to_string),
                    verified: false,
                });
                Ok(())
            }
        }
    }

    /// Record `key` as removed at generation `at`, and drop any pending
    /// removal of it. One record per key: an existing record stays as it was
    /// (a pending removal of a key already removed changes nothing, rule
    /// 10). The key leaves `trusted`.
    pub fn record_removal(&mut self, key: &str, at: u64) {
        if !self.removed.iter().any(|r| r.key == key) {
            self.removed.push(Removal {
                key: key.to_string(),
                at,
            });
        }
        self.pending_removals.retain(|r| r.key != key);
        self.trusted.remove(key);
        self.cut_removed(None, key);
    }

    /// Write every pending removal as committed (the cleanup of rule 12,
    /// done by a write that holds the pin lock, from the record alone).
    pub fn commit_pending(&mut self) {
        for r in std::mem::take(&mut self.pending_removals) {
            self.record_removal(&r.key, r.generation);
        }
        for r in std::mem::take(&mut self.pending_group_removals) {
            self.record_group_removal(&r.group, &r.key, r.generation);
        }
    }

    /// The canonical bytes of these records: pretty JSON with lists sorted
    /// by the canonical JSON of their elements, and a final newline. Errors
    /// when the records would not read back by the strict grammar.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let bytes = self.clone().canonical_in_place()?;
        parse(&bytes).map_err(|e| {
            format!(
                "internal error: murk would write a post-quantum trust file it cannot read: {e}"
            )
        })?;
        Ok(bytes)
    }

    /// [`PqTrust::to_bytes`] for records the caller keeps only for their
    /// size, sorting them in place and without the check that the bytes
    /// read back.
    fn canonical_in_place(&mut self) -> Result<Vec<u8>, String> {
        sort_canonical(&mut self.places)?;
        sort_canonical(&mut self.accepted_heads)?;
        sort_canonical(&mut self.pairs)?;
        sort_canonical(&mut self.removed)?;
        sort_canonical(&mut self.pending_removals)?;
        sort_canonical(&mut self.group_removals)?;
        sort_canonical(&mut self.pending_group_removals)?;
        sort_canonical(&mut self.epochs)?;
        for standings in self.inherited_groups.values_mut() {
            sort_canonical(standings)?;
        }
        if let Some(m) = &mut self.migration {
            sort_canonical(&mut m.mapping)?;
            sort_canonical(&mut m.legacy_cuts)?;
            sort_canonical(&mut m.unchecked)?;
        }
        let mut bytes = serde_json::to_vec_pretty(&*self)
            .map_err(|e| format!("internal error: trust file: {e}"))?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// What fills the file, for the message of a write the size limit
    /// refuses (rule 14, The trust file's size): the branches with a mark,
    /// the judged values and the retired digests, in each branch's value
    /// record and in the fallback.
    fn fill(&self) -> (usize, usize, usize) {
        let records = self.values_at_mark.values().flat_map(BTreeMap::values);
        let records = records.chain(self.values.values());
        let (mut values, mut retired) = (0, 0);
        for r in records {
            values += r.values.len();
            retired += r.retired.values().map(Vec::len).sum::<usize>();
        }
        retired += self
            .retired_forgotten
            .values()
            .flat_map(BTreeMap::values)
            .flat_map(BTreeMap::values)
            .map(Vec::len)
            .sum::<usize>();
        (self.branches.len(), values, retired)
    }
}

/// Keep the `max` entries of `items` with the highest `seq`, dropping the
/// lowest first and, among equal `seq`, the first in canonical order.
fn cap<T: Serialize>(items: &mut Vec<T>, max: usize, seq: impl Fn(&T) -> u64) {
    if items.len() <= max {
        return;
    }
    let _ = sort_canonical(items);
    // A stable sort by seq keeps canonical order among equals, so the
    // entries to drop are the first ones.
    items.sort_by_key(|x| seq(x));
    let excess = items.len() - max;
    items.drain(..excess);
}

fn canonical<T: Serialize>(x: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(x).map_err(|e| format!("internal error: trust file: {e}"))
}

fn sort_canonical<T: Serialize>(items: &mut Vec<T>) -> Result<(), String> {
    let mut keyed: Vec<(Vec<u8>, T)> = std::mem::take(items)
        .into_iter()
        .map(|x| Ok((canonical(&x)?, x)))
        .collect::<Result<_, String>>()?;
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    items.extend(keyed.into_iter().map(|(_, x)| x));
    Ok(())
}

// ── Files on disk ──

/// Whether `id` names `pq-` files: only a vault id of 32 lowercase hex
/// characters does (rule 7), so a case-insensitive file system maps no two
/// ids to one file.
pub fn names_files(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `pq-<id>.<ext>` in the pin directory, when there is one and `id` names
/// files.
fn id_file(id: &str, ext: &str) -> Option<PathBuf> {
    names_files(id)
        .then(pins::pin_dir)
        .flatten()
        .map(|d| d.join(format!("pq-{id}.{ext}")))
}

/// The trust file of vault id `id`: `pq-<id>.json` in the pin directory.
pub fn trust_file(id: &str) -> Option<PathBuf> {
    id_file(id, "json")
}

/// The loss witness of vault id `id`: `pq-<id>.witness`.
pub fn witness_file(id: &str) -> Option<PathBuf> {
    id_file(id, "witness")
}

/// The lineage cache of vault id `id`: `pq-<id>.lineage`.
pub fn lineage_file(id: &str) -> Option<PathBuf> {
    id_file(id, "lineage")
}

/// The kept 3.x records of vault id `id`: `pq-<id>.legacy`.
pub fn legacy_file(id: &str) -> Option<PathBuf> {
    id_file(id, "legacy")
}

/// One 3.x pin and its sidecar, as the first recording of a move kept them
/// (SPEC.md, Encodings, The kept 3.x records).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyPin {
    /// The pin's file name in the pin directory.
    pub file: String,
    pub pin: TrustPin,
    pub sidecar: Option<pins::Sidecar>,
}

/// `pq-<vault id>.legacy` (SPEC.md, M6, The 3.x records stay): every 3.x pin
/// of the id as the move read it, written once and never changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyCopy {
    pub v: u64,
    pub vault_id: String,
    /// The fork fingerprint of the switch whose first recording kept this
    /// copy: the first move this machine recorded for the id.
    pub switch: String,
    /// The file name of the pin that judged the first recording: the anchor,
    /// or the pin a person chose where the place had none. `null` when the
    /// recording had neither.
    pub anchor: Option<String>,
    pub pins: Vec<LegacyPin>,
}

impl LegacyCopy {
    /// The copy of `pins` (each with its sidecar) for vault id `vault_id`,
    /// kept by the first recording of the move whose switch has the fork
    /// fingerprint `switch`, judged from the pin file `anchor`.
    pub fn new(vault_id: &str, switch: &str, anchor: Option<String>, pins: Vec<LegacyPin>) -> Self {
        Self {
            v: TRUST_FILE_VERSION,
            vault_id: vault_id.to_string(),
            switch: switch.to_string(),
            anchor,
            pins,
        }
    }

    /// The file's bytes: pretty JSON and a final newline.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("internal error: kept 3.x records: {e}"))?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// Read `pq-<vault id>.legacy` by the strict grammar: its version and
/// vault id, with the pins and sidecars as their 3.x types read them.
pub fn parse_legacy(bytes: &[u8]) -> Result<LegacyCopy, String> {
    let c: LegacyCopy = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if c.v != TRUST_FILE_VERSION {
        return Err(format!("v: {} is not {TRUST_FILE_VERSION}", c.v));
    }
    hex(&c.vault_id, 32, "vault_id")?;
    hex(&c.switch, 32, "switch")?;
    Ok(c)
}

/// The kept 3.x records of `id`, `None` when this machine kept none.
pub fn read_legacy(id: &str) -> Result<Option<LegacyCopy>, String> {
    let Some(path) = legacy_file(id) else {
        return Ok(None);
    };
    let Some(bytes) = read_opt(&path)? else {
        return Ok(None);
    };
    let c = parse_legacy(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    if c.vault_id != id {
        return Err(format!(
            "{} records vault id {}",
            path.display(),
            c.vault_id
        ));
    }
    Ok(Some(c))
}

/// Whether the kept 3.x records are accounted for (SPEC.md, M6, The 3.x
/// records stay): a first recording writes the copy before the trust file, so
/// a copy has a trust file beside it (`trust_exists`) unless it was left by a
/// first recording that stopped before it wrote the trust file and was
/// abandoned (M13). The 3.x records have changed since then, say by a revoke,
/// so such a copy is neither kept by the next first recording nor judged by
/// a recovery.
fn legacy_accounted(trust_exists: bool) -> bool {
    trust_exists
}

/// Write the kept 3.x records once: a copy that a trust file accounts for
/// (`trust_exists`, the trust file this write found) stays as it is, and the
/// next first recording keeps its own copy instead of one it does not.
fn write_legacy_once(path: &Path, copy: &[u8], trust_exists: bool) -> Result<(), String> {
    if legacy_accounted(trust_exists) && std::fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    atomic_replace(path, copy, "legacy")
}

/// The kept 3.x records at `legacy`, refused when no trust file at `trust`
/// accounts for them ([`legacy_accounted`]): a recovery judges by them, and
/// a copy an abandoned first recording left stands for 3.x records that have
/// changed since.
fn check_accounted(legacy: &Path, trust: Option<&Path>) -> Result<(), String> {
    let trust_exists = trust.is_some_and(|t| std::fs::symlink_metadata(t).is_ok());
    if legacy_accounted(trust_exists) {
        return Ok(());
    }
    Err(format!(
        "{} is a copy of 3.x records that no trust file accounts for ({} is missing): a first recording that stopped before it wrote the trust file and was abandoned left it, and the 3.x records have changed since. Nothing was changed",
        legacy.display(),
        trust.map_or_else(|| "the trust file".to_string(), |t| t.display().to_string())
    ))
}

/// Whether `copy` was kept for a move that `records` recorded (SPEC.md, M10,
/// Recovery): the switch of the move `migration` records, or of one it
/// accepted before (a recovery replaces `migration`, and the first move's
/// switch stays among the accepted heads). A copy that no recorded move's
/// switch names is not the copy of a recording this machine completed, and
/// stands for 3.x records that may have changed since.
fn legacy_belongs(copy: &LegacyCopy, records: &PqTrust) -> bool {
    records
        .migration
        .as_ref()
        .is_some_and(|m| m.switch == copy.switch)
        || records.accepted_heads.iter().any(|h| h.fork == copy.switch)
}

/// [`read_legacy`] for a judgement that goes by the copy (a recovery): this
/// machine's trust file of `id` must account for the copy
/// ([`legacy_accounted`]), and `records`, its records, must have recorded the
/// move the copy was kept for ([`legacy_belongs`]).
pub fn read_kept_legacy(id: &str, records: &PqTrust) -> Result<Option<LegacyCopy>, String> {
    let Some(copy) = read_legacy(id)? else {
        return Ok(None);
    };
    if let Some(path) = legacy_file(id) {
        check_accounted(&path, trust_file(id).as_deref())?;
        if !legacy_belongs(&copy, records) {
            return Err(format!(
                "{} was kept for the move whose switch is {}, which this machine's trust records for vault {id} did not record (they record {}). It is not the copy of a recording this machine completed, so the kept move cannot be judged against it. Nothing was changed",
                path.display(),
                copy.switch,
                records
                    .migration
                    .as_ref()
                    .map_or("no move", |m| m.switch.as_str())
            ));
        }
    }
    Ok(Some(copy))
}

/// The files one vault path and vault id read: the pin at the path (for
/// its marker) and the id's trust file and witness.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Files {
    pin: PathBuf,
    trust: Option<PathBuf>,
    witness: Option<PathBuf>,
}

impl Files {
    fn at(pin: PathBuf, id: &str) -> Self {
        Self {
            pin,
            trust: trust_file(id),
            witness: witness_file(id),
        }
    }

    /// The trust file's path for a message.
    fn trust_shown(&self) -> String {
        self.trust
            .as_ref()
            .map_or_else(|| "no trust file".to_string(), |p| p.display().to_string())
    }
}

/// The files of `vault_path` with vault id `id`: the pin at the path is the
/// first pin candidate ([`pins::pin_paths`]) that exists, as a 3.x read
/// takes it, else the first.
fn files(vault_path: &str, id: &str) -> Option<Files> {
    choose(&pins::pin_paths(vault_path), id)
}

/// The first of the ordered pin `candidates` that exists, else the first,
/// with `id`'s files.
fn choose(candidates: &[PathBuf], id: &str) -> Option<Files> {
    let exists = |p: &Path| std::fs::symlink_metadata(p).is_ok();
    candidates
        .iter()
        .find(|pin| exists(pin))
        .or(candidates.first())
        .cloned()
        .map(|p| Files::at(p, id))
}

/// How many times [`lock`] takes the lock set again when the candidates
/// changed while it waited, before it refuses.
const LOCK_ATTEMPTS: u32 = 16;

/// The 4.0 lock set of a writer, with the pin candidates (in
/// [`pins::pin_paths`] order) that it verified under the lock. The trust
/// file and the witness are fixed by the vault id; the candidates only name
/// the pins whose marker the writer reads and writes, chosen once from them.
struct Held {
    _locks: Vec<pins::PinLock>,
    candidates: Vec<PathBuf>,
    id: String,
}

impl Held {
    /// The files the writer reads: the pin at the path among the verified
    /// candidates, and the id's files.
    fn read_files(&self) -> Files {
        choose(&self.candidates, &self.id).expect("lock() verified a non-empty set")
    }

    /// The files the writer writes: the first verified candidate's pin, and
    /// the id's files.
    fn write_files(&self) -> Files {
        Files::at(self.candidates[0].clone(), &self.id)
    }
}

/// The path whose lock file is the vault id lock: `pq-<id>.lock` is
/// `pq-<id>.json` with the lock extension ([`pins::lock_all`]).
fn id_lock_pin(id: &str) -> Option<PathBuf> {
    trust_file(id)
}

/// The 4.0 lock set of a writer for `vault_path` with vault id `id`
/// (SPEC.md, Publication and locks): the vault id lock `pq-<id>.lock` and
/// the lock of every pin candidate ([`pins::pin_paths`]: the repository
/// identity, the vault's real and lexical paths, and each sibling
/// worktree's real path), taken together in sorted order
/// ([`pins::lock_all`]).
///
/// Every writer of one vault id holds the same id lock, in every checkout,
/// clone, worktree and git layout, so their writes of the trust file run one
/// after the other; writers of different ids never wait on each other's id
/// lock. The candidates only name the pins whose marker the writer writes.
/// They can change while it waits: a `git init` adds the repository
/// identity, and a `git worktree add` a sibling. When the set computed under
/// the lock is not within the set it holds (or empty), the writer releases
/// its locks, waits as a publish does ([`pins::backoff`]) and starts again,
/// at most [`LOCK_ATTEMPTS`] times. The verified candidates come back with
/// the locks ([`Held`]). `files` names the pin directory in a refusal.
fn lock(vault_path: &str, id: &str, also: Option<&str>, files: &Files) -> Result<Held, String> {
    lock_with(vault_path, id, also, &[], files)
}

/// [`lock`] that also takes the lock of each pin in `extra` (the 3.x pins of
/// the id a move's first recording replaces, M6, M13).
fn lock_with(
    vault_path: &str,
    id: &str,
    also: Option<&str>,
    extra: &[PathBuf],
    files: &Files,
) -> Result<Held, String> {
    let id_pin = id_lock_pin(id)
        .ok_or_else(|| format!("internal error: vault id {id} names no post-quantum trust file"))?;
    let also_pin = match also {
        Some(other) => Some(id_lock_pin(other).ok_or_else(|| {
            format!("internal error: vault id {other} names no post-quantum trust file")
        })?),
        None => None,
    };
    pause("MURK_TEST_PAUSE_BEFORE_LOCK");
    for attempt in 1..=LOCK_ATTEMPTS {
        if attempt > 1 {
            pins::backoff(attempt);
        }
        let mut held = pins::pin_paths(vault_path);
        held.push(id_pin.clone());
        held.extend(also_pin.iter().cloned());
        held.extend(extra.iter().cloned());
        held.sort();
        held.dedup();
        note_lock_attempt();
        let locks = pins::lock_all(&held).map_err(|e| lock_refusal(files, e))?;
        pause("MURK_TEST_PAUSE_AFTER_LOCK");
        let candidates = if moving_candidates() {
            Vec::new()
        } else {
            pins::pin_paths(vault_path)
        };
        if !candidates.is_empty() && candidates.iter().all(|p| held.binary_search(p).is_ok()) {
            pause("MURK_TEST_PAUSE_AFTER_CHECK");
            return Ok(Held {
                _locks: locks,
                candidates,
                id: id.to_string(),
            });
        }
        drop(locks);
    }
    Err(format!(
        "the trust records of {vault_path} moved each time murk took their lock (a `git init` or `git worktree add` running meanwhile?). Nothing was written. Run the command again"
    ))
}

/// The test hook that makes every coverage check of [`lock`] fail, as if
/// the candidates moved each time: `MURK_TEST_CANDIDATES_MOVE` set in a test
/// or `test-hooks` build.
fn moving_candidates() -> bool {
    #[cfg(any(test, feature = "test-hooks"))]
    return std::env::var_os("MURK_TEST_CANDIDATES_MOVE").is_some();
    #[cfg(not(any(test, feature = "test-hooks")))]
    false
}

/// The test hook that counts lock attempts: with
/// `MURK_TEST_LOCK_ATTEMPTS=<dir>` in a test or `test-hooks` build, each
/// attempt of [`lock`] creates `<dir>/attempt-<n>` (from 1) before it waits
/// for the locks.
fn note_lock_attempt() {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(dir) = std::env::var_os("MURK_TEST_LOCK_ATTEMPTS") {
        let dir = PathBuf::from(dir);
        for n in 1u32.. {
            let made = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(format!("attempt-{n}")));
            if made.is_ok() || n > 10_000 {
                break;
            }
        }
    }
}

/// The test hooks around a writer's pin lock: with `MURK_TEST_PAUSE_BEFORE_LOCK`
/// (between the choice of trust file and the lock),
/// `MURK_TEST_PAUSE_AFTER_LOCK` (holding it, before its coverage check),
/// `MURK_TEST_PAUSE_AFTER_CHECK` (holding it, after the check) or
/// `MURK_TEST_PAUSE_AFTER_UNLOCK` (an [`update`] done, its lock released,
/// its result not yet returned) set to `<dir>` in a test or
/// `test-hooks` build, the first writer to reach the point creates
/// `<dir>/paused` and waits (up to a minute) for `<dir>/resume`; every other
/// writer goes on. `murk circle migrate` has one too, with
/// `MURK_TEST_PAUSE_AFTER_JUDGE` (after it read the pins, the handover
/// record and judged them, before it decides by them), and so has the review
/// of a recovery in `murk trust`, with `MURK_TEST_PAUSE_AFTER_REVIEW_READ`
/// (after it showed what `--re-add` lifts from the records it read, before it
/// reads them again under the vault lock).
pub fn pause(var: &str) {
    #[cfg(not(any(test, feature = "test-hooks")))]
    let _ = var;
    #[cfg(any(test, feature = "test-hooks"))]
    if let Some(dir) = std::env::var_os(var) {
        let dir = PathBuf::from(dir);
        let first = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join("paused"))
            .is_ok();
        if first {
            for _ in 0..6000 {
                if dir.join("resume").exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

/// The largest trust file, pin or vault header murk reads here.
const READ_LIMIT: u64 = crate::validate::MAX_VAULT_BYTES as u64;

/// The largest trust file murk reads or writes: [`READ_LIMIT`], or, in a
/// `test-hooks` build with `MURK_TEST_TRUST_FILE_LIMIT=<bytes>` set, that
/// many bytes (SPEC.md, Test hook for interrupted saves). No other build
/// reads the variable.
fn trust_limit() -> u64 {
    #[cfg(feature = "test-hooks")]
    if let Some(v) = std::env::var_os(LIMIT_VAR).and_then(|v| v.to_str()?.parse().ok()) {
        return v;
    }
    READ_LIMIT
}

/// A size for a message: whole MiB, rounded up, or bytes below one MiB
/// (only an injected limit is that small).
fn size_text(bytes: u64) -> String {
    if bytes >= 1 << 20 {
        format!("{} MiB", bytes.div_ceil(1 << 20))
    } else {
        format!("{bytes} bytes")
    }
}

/// Read the regular file at `path`, at most `limit` bytes: `Ok(None)` when
/// it does not exist. It is opened without following a symlink and without
/// blocking on a FIFO (`O_NOFOLLOW | O_NONBLOCK` on Unix), and the opened
/// descriptor must be a regular file no larger than `limit`; the read stops
/// one byte past the limit, so a file that grows meanwhile is refused too.
pub fn read_regular(path: &Path, limit: u64) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::{Error, ErrorKind, Read};

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "it is a symlink: refusing to follow it",
        ));
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "it is a symlink: refusing to follow it",
            ));
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "it is not a regular file",
        ));
    }
    let oversized = || {
        Error::new(
            ErrorKind::FileTooLarge,
            format!("it is larger than the {} murk reads", size_text(limit)),
        )
    };
    if meta.len() > limit {
        return Err(oversized());
    }
    let mut out = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(limit + 1).read_to_end(&mut out)?;
    if out.len() as u64 > limit {
        return Err(oversized());
    }
    Ok(Some(out))
}

/// What the pin says about vault ids.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PinView {
    vault_id: String,
    /// `ever_trusted` holds a recipient fingerprint: the 4.0 marker.
    marker: bool,
}

/// The state of a trust file.
#[derive(Debug, Clone)]
enum FileState {
    Missing,
    /// It exists and does not read by the grammar.
    Unreadable {
        error: String,
    },
    /// It is larger than the limit murk reads (rule 14, The trust file's
    /// size): refused at every read, never treated as lost.
    TooLarge {
        bytes: u64,
    },
    Valid(Box<PqTrust>),
}

/// The state of a loss witness.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WitnessState {
    Missing,
    /// It exists and does not read by the grammar.
    Unreadable(String),
    /// It reads, and names this vault id.
    Valid(String),
}

/// What this machine's files hold for one vault path and vault id.
#[derive(Debug, Clone)]
struct Observed {
    files: Files,
    pin: Option<PinView>,
    pin_bytes: Option<Vec<u8>>,
    file: FileState,
    file_bytes: Option<Vec<u8>>,
    witness: WitnessState,
}

fn read_opt(path: &Path) -> Result<Option<Vec<u8>>, String> {
    read_regular(path, READ_LIMIT).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// Whether `pin` (a 3.0 pin) is a 4.0 marker.
pub(crate) fn is_marker(pin: &TrustPin) -> bool {
    pin.ever_trusted.iter().any(|k| k.starts_with("SHA256:"))
}

fn read_pin(path: &Path) -> Result<(Option<Vec<u8>>, Option<PinView>), String> {
    let pin_bytes = read_opt(path)?;
    let pin = match &pin_bytes {
        None => None,
        Some(bytes) => {
            let pin: TrustPin = serde_json::from_slice(bytes).map_err(|e| {
                format!(
                    "trust pin {} is corrupt ({e}) — delete it and run `murk trust`",
                    path.display()
                )
            })?;
            Some(PinView {
                marker: is_marker(&pin),
                vault_id: pin.vault_id,
            })
        }
    };
    Ok((pin_bytes, pin))
}

fn observe_files(files: Files) -> Result<Observed, String> {
    let (pin_bytes, pin) = read_pin(&files.pin)?;
    Ok(observe_id(files, pin, pin_bytes))
}

/// The id's own files, with the pin already read.
fn observe_id(files: Files, pin: Option<PinView>, pin_bytes: Option<Vec<u8>>) -> Observed {
    let (file_bytes, file) = files
        .trust
        .as_deref()
        .map_or((None, FileState::Missing), read_trust);
    let witness = files
        .witness
        .as_deref()
        .map_or(WitnessState::Missing, read_witness);
    Observed {
        files,
        pin,
        pin_bytes,
        file,
        file_bytes,
        witness,
    }
}

/// The trust file at `path`, as bytes and state. A file that exists but
/// cannot be read (a directory, no permission) is unreadable, as one that
/// does not parse: the records it may hold are not this machine's to forget.
/// One larger than the limit ([`trust_limit`]) is too large, never lost.
fn read_trust(path: &Path) -> (Option<Vec<u8>>, FileState) {
    match read_regular(path, trust_limit()) {
        Ok(None) => (None, FileState::Missing),
        Ok(Some(bytes)) => {
            let state = match parse(&bytes) {
                Ok(t) => FileState::Valid(Box::new(t)),
                Err(error) => FileState::Unreadable { error },
            };
            (Some(bytes), state)
        }
        Err(e) if e.kind() == std::io::ErrorKind::FileTooLarge => {
            let bytes =
                std::fs::metadata(path).map_or(trust_limit().saturating_add(1), |m| m.len());
            (None, FileState::TooLarge { bytes })
        }
        Err(e) => (
            None,
            FileState::Unreadable {
                error: format!("cannot read {}: {e}", path.display()),
            },
        ),
    }
}

/// The loss witness, `{ "v": 1, "vault_id": "<32 hex>" }`, read by the
/// strict grammar.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    v: u64,
    vault_id: String,
}

/// Read a loss witness by the strict grammar: its vault id.
pub fn parse_witness(bytes: &[u8]) -> Result<String, String> {
    let w: Witness = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if w.v != TRUST_FILE_VERSION {
        return Err(format!("v: {} is not {TRUST_FILE_VERSION}", w.v));
    }
    hex(&w.vault_id, 32, "vault_id")?;
    Ok(w.vault_id)
}

fn witness_bytes(id: &str) -> Result<Vec<u8>, String> {
    let mut b = serde_json::to_vec_pretty(&Witness {
        v: TRUST_FILE_VERSION,
        vault_id: id.to_string(),
    })
    .map_err(|e| format!("internal error: witness: {e}"))?;
    b.push(b'\n');
    Ok(b)
}

fn read_witness(path: &Path) -> WitnessState {
    match read_opt(path) {
        Ok(None) => WitnessState::Missing,
        Ok(Some(bytes)) => match parse_witness(&bytes) {
            Ok(id) => WitnessState::Valid(id),
            Err(e) => WitnessState::Unreadable(e),
        },
        Err(e) => WitnessState::Unreadable(e),
    }
}

fn observe(vault_path: &str, id: &str) -> Result<Option<Observed>, String> {
    files(vault_path, id).map(observe_files).transpose()
}

/// The vault kind this machine's records give for an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Post-quantum (4.0).
    Pq,
    /// 2.x or 3.x.
    Legacy,
}

impl Observed {
    /// The kind the evidence gives `id` (rule 6, Order of checks): 4.0
    /// evidence (its witness, its trust file when that parses and names the
    /// id, or a pin at the path with the marker for it) before a pin that
    /// names it without the marker. A file that does not parse or names
    /// another id is not evidence of kind.
    fn kind_of(&self, id: &str) -> Option<Kind> {
        if self.witness == WitnessState::Valid(id.to_string()) {
            return Some(Kind::Pq);
        }
        if let FileState::Valid(t) = &self.file
            && t.vault_id == id
        {
            return Some(Kind::Pq);
        }
        match &self.pin {
            Some(p) if p.vault_id == id && p.marker => Some(Kind::Pq),
            Some(p) if p.vault_id == id => Some(Kind::Legacy),
            _ => None,
        }
    }

    fn marker_for(&self, id: &str) -> bool {
        self.pin
            .as_ref()
            .is_some_and(|p| p.vault_id == id && p.marker)
    }
}

// ── Messages ──

/// Rule 6: a 3.x file at an id this machine knows as 4.0.
pub fn downgrade_message(vault_path: &str, id: &str) -> String {
    format!(
        "{vault_path} is a 3.x vault, but this machine accepted vault {id} as a post-quantum (4.0) vault. Refusing a downgrade"
    )
}

/// M10: a 3.x file at an id whose move this machine recorded, at generation
/// `generation`.
pub fn moved_downgrade_message(vault_path: &str, id: &str, generation: u64) -> String {
    format!(
        "{vault_path} is a 3.x revision of vault {id}, which moved to post-quantum keys at generation {generation} on this machine. A 3.x branch is not loaded or merged after the move. Merge it before the move, or read its values with `murk salvage REV --retiring-key FILE` and add them again"
    )
}

/// What a 4.0 file at a vault id meets on this machine before any trust
/// record is judged (SPEC.md, M6, Which 3.x records judge a move).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    /// An ordinary 4.0 vault id here (or a fresh machine): [`read`] decides.
    Records,
    /// The id is 3.x here (the pin at the path names it, and no 4.0 record
    /// exists): a file with `migrated` is judged as a move.
    Move,
    /// No pin at the path names the id, while other 3.x pins do: their file
    /// names.
    NoAnchor(Vec<String>),
}

/// The standing of vault `vault_id` at `vault_path` ([`Standing`]).
/// Reads only; takes no lock.
pub fn standing(vault_path: &str, vault_id: &str) -> Result<Standing, String> {
    let Some(o) = observe(vault_path, vault_id)? else {
        return Ok(Standing::Records);
    };
    if o.kind_of(vault_id) == Some(Kind::Pq)
        || !matches!(o.file, FileState::Missing)
        || o.witness != WitnessState::Missing
    {
        return Ok(Standing::Records);
    }
    if o.kind_of(vault_id) == Some(Kind::Legacy) {
        return Ok(Standing::Move);
    }
    let pins: Vec<String> = crate::handover::read_pins_of(vault_id)?
        .into_iter()
        .filter(|(_, pin)| !is_marker(pin))
        .map(|(name, _)| name)
        .collect();
    Ok(if pins.is_empty() {
        Standing::Records
    } else {
        Standing::NoAnchor(pins)
    })
}

/// Rule 6: a 4.0 file at an id this machine knows as 3.x. `pin` is the pin
/// file that records the id.
pub fn other_kind_message(vault_path: &str, id: &str, pin: &Path) -> String {
    format!(
        "{vault_path} is a post-quantum (4.0) vault, but this machine accepted vault {id} as a 3.x vault. A post-quantum vault is a new vault: create one with `murk init --pq`. This machine's records show the id as 3.x: either the vault really was 3.x here, or its post-quantum trust file was lost or damaged next to an old pin. Delete the pin ({}) and run `murk trust` only if you know from another source that this vault id is post-quantum; otherwise deleting it would let a post-quantum file replace a 3.x vault on this machine",
        pin.display()
    )
}

/// Rule 7: the loss message.
pub fn loss_message(vault_id: &str, trust_file: &str, why: &str) -> String {
    format!(
        "this machine's post-quantum trust records for vault {vault_id} ({trust_file}) are missing or cannot be read: {why}. Nothing was changed. Review the vault and run `murk trust`, which trusts it again from scratch: the removals, confirmations and marks this machine recorded are gone, at every place of this vault"
    )
}

/// Rule 7, Another vault id at a pinned path: the refusal of every load,
/// save, keyed merge and `murk trust` that cannot be answered at a terminal.
pub fn identity_gate_message(vault_path: &str, new: &str, old: &str) -> String {
    format!(
        "{vault_path} holds vault {new}, but this machine's pin for {vault_path} names vault {old}. Nothing was changed. Run `murk trust` at a terminal to review it as another vault at {vault_path}"
    )
}

/// Rule 14, The trust file's size: a trust file larger than the limit murk
/// reads, refused at every read, never treated as lost. murk cannot read it,
/// so `murk trust --forget-branch` cannot shrink it either.
pub fn too_large_message(vault_id: &str, trust_file: &str, bytes: u64) -> String {
    format!(
        "this machine's trust records for vault {vault_id} ({trust_file}) are {}, larger than the {} murk reads. Nothing was changed. murk cannot read them, so it cannot forget branches from them either: restore a smaller copy of the file, or move it away and run `murk trust`, which trusts the vault again from scratch and loses what the file recorded",
        size_text(bytes),
        size_text(trust_limit())
    )
}

/// Rule 14, The trust file's size: a write whose trust file would be `bytes`
/// long, more than the limit, is refused before anything is published.
/// `replaced` says that the vault file was already renamed into place
/// ([`closed`]).
fn too_large_write_message(records: &PqTrust, bytes: u64, replaced: bool) -> String {
    let (branches, values, retired) = records.fill();
    closed(
        format!(
            "this machine's trust records for vault {} would be {}, larger than the {} murk reads (branches with a mark: {branches}, judged values: {values}, retired digests: {retired})",
            records.vault_id,
            size_text(bytes),
            size_text(trust_limit())
        ),
        "Nothing was written. Run `murk trust --forget-branch <branch>` at a terminal for branches you no longer use",
        replaced,
    )
}

/// A refusal of a write that changed nothing: the `cause`, then the
/// sentences of `closing` that say so and say what to do about it. Once the
/// vault file the write belongs to was renamed into place (`replaced`,
/// [`Txn::vault_replaced`]) none of them holds, and the cause stands as the
/// failing write reported it.
fn closed(cause: String, closing: &str, replaced: bool) -> String {
    if replaced {
        cause
    } else {
        format!("{cause}. {closing}")
    }
}

/// Rule 6: two vault files with one id, one of them post-quantum.
pub fn collision_message(vault_path: &str, other: &str, id: &str) -> String {
    format!(
        "{vault_path} and {other} carry the same vault id {id}, and one of them is a post-quantum vault. murk cannot tell them apart. Keep one vault file and delete the other; a copy you need as a separate vault must be made with `murk init --pq`"
    )
}

/// Rule 7: `--shares-identity-with` on a 4.0 vault or a path whose records
/// say 4.0.
pub const SHARES_IDENTITY_MESSAGE: &str = "`--shares-identity-with` is not available for post-quantum vaults. Keep one vault file, delete the copy, then review the kept one with `murk trust`";

fn write_refused(cause: &str, fix: &str) -> String {
    format!(
        "murk cannot write a post-quantum vault here: {cause}. A post-quantum write needs this machine's trust records. {fix}"
    )
}

// ── The lineage cache ──

/// One definitive lineage failure (SPEC.md, Encodings, The lineage cache):
/// the place, HEAD's commit, the working file's SHA-256 and the SHA-256 of
/// `accepted_heads` in canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineageKey {
    pub repo: String,
    pub path: String,
    pub head: String,
    pub file_sha256: String,
    pub heads_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LineageCache {
    v: u64,
    vault_id: String,
    failed: Vec<LineageKey>,
}

/// The most failures the cache keeps, and its largest size.
const LINEAGE_ENTRIES: usize = 64;
const LINEAGE_BYTES: u64 = 64 * 1024;

/// The failures in the lineage cache of `id`, oldest first. A cache that is
/// missing, does not read by the grammar, or names another id counts as
/// empty: it holds no trust fact, and can only make the check fail.
fn lineage_cache(id: &str) -> Vec<LineageKey> {
    let Some(path) = lineage_file(id) else {
        return Vec::new();
    };
    let Ok(Some(bytes)) = read_regular(&path, LINEAGE_BYTES) else {
        return Vec::new();
    };
    let Ok(c) = serde_json::from_slice::<LineageCache>(&bytes) else {
        return Vec::new();
    };
    let valid = c.v == TRUST_FILE_VERSION
        && c.vault_id == id
        && c.failed.len() <= LINEAGE_ENTRIES
        && c.failed.iter().enumerate().all(|(i, k)| {
            !c.failed[..i].contains(k)
                && text(&k.repo, "repo").is_ok()
                && text(&k.path, "path").is_ok()
                && hex(&k.file_sha256, 64, "").is_ok()
                && hex(&k.heads_sha256, 64, "").is_ok()
                && k.head.len() >= 40
                && k.head
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        });
    if valid { c.failed } else { Vec::new() }
}

/// Whether the lineage cache of `id` holds the failure `key`.
pub fn lineage_failed(id: &str, key: &LineageKey) -> bool {
    lineage_cache(id).contains(key)
}

/// Record the definitive lineage failure `key` for `id`, by atomic replace
/// without the lock set, only where the trust file could be written. A key
/// already there moves to the newest position; the oldest are dropped past
/// 64 entries and until the file fits in 64 KiB. A failed write is a
/// warning, never a refusal.
pub fn cache_lineage_failure(vault_path: &str, id: &str, key: LineageKey) {
    if write_guard(vault_path).is_err() {
        return;
    }
    let Some(path) = lineage_file(id) else {
        return;
    };
    let mut failed = lineage_cache(id);
    failed.retain(|k| *k != key);
    failed.push(key);
    let excess = failed.len().saturating_sub(LINEAGE_ENTRIES);
    failed.drain(..excess);
    let bytes = loop {
        let Ok(mut b) = serde_json::to_vec_pretty(&LineageCache {
            v: TRUST_FILE_VERSION,
            vault_id: id.to_string(),
            failed: failed.clone(),
        }) else {
            return;
        };
        b.push(b'\n');
        if b.len() as u64 <= LINEAGE_BYTES || failed.is_empty() {
            break b;
        }
        failed.remove(0);
    };
    if let Some(dir) = path.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
            .map_err(|e| e.to_string())
            .and_then(|()| atomic_replace(&path, &bytes, "lineage"))
    {
        eprintln!(
            "warn could not write the lineage cache {}: {e}",
            path.display()
        );
    }
}

// ── The stop hook ──

/// Every stop point (SPEC.md, Test hook for interrupted saves).
pub fn stop_points() -> Vec<String> {
    let mut out: Vec<String> = [
        "pending-removal",
        "before-rename",
        "migrate-before-rename",
        "rename",
        "pq-json",
        "pin",
        "recovery-kept",
        "witness",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    for p in [
        "pending-removal",
        "pq-json",
        "trust",
        "load",
        "merge",
        "unverify",
        "re-add",
        "grant-revoke",
        "witness",
    ] {
        out.push(format!("{p}.tmp-written"));
        out.push(format!("{p}.renamed"));
    }
    out
}

/// In a `test-hooks` build, an unknown `MURK_TEST_STOP_AFTER` point, or a
/// `MURK_TEST_TRUST_FILE_LIMIT` that is not a number of bytes, is an error.
/// Elsewhere the variables are ignored.
pub fn check_hook_vars() -> Result<(), String> {
    #[cfg(feature = "test-hooks")]
    {
        if let Some(v) = std::env::var_os(STOP_VAR) {
            let v = v.to_string_lossy();
            if !stop_points().iter().any(|p| *p == v) {
                return Err(format!("{STOP_VAR}: unknown stop point {v:?}"));
            }
        }
        if let Some(v) = std::env::var_os(LIMIT_VAR)
            && v.to_str().and_then(|v| v.parse::<u64>().ok()).is_none()
        {
            return Err(format!(
                "{LIMIT_VAR}: not a number of bytes: {}",
                v.to_string_lossy()
            ));
        }
    }
    Ok(())
}

/// In a `test-hooks` build, exit with status [`STOP_STATUS`] right here,
/// without cleanup, when `MURK_TEST_STOP_AFTER` names `point`.
pub fn stop_after(point: &str) {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os(STOP_VAR).is_some_and(|v| v == point) {
        std::process::exit(STOP_STATUS);
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = point;
}

#[cfg(test)]
mod tests;
