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
use std::fmt;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::pins::{self, TrustPin};
use crate::vault4::places;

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

fn hex_string(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn absolute(vault_path: &str) -> PathBuf {
    let p = Path::new(vault_path);
    match std::env::current_dir() {
        Ok(cwd) if !p.is_absolute() => cwd.join(p),
        _ => p.to_path_buf(),
    }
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

// ── Strict reading ──

/// A JSON object read as a map that refuses two equal keys (compared after
/// their escapes are decoded).
struct StrictMap<V>(BTreeMap<String, V>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for StrictMap<V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V_<V>(PhantomData<V>);
        impl<'de, V: Deserialize<'de>> Visitor<'de> for V_<V> {
            type Value = StrictMap<V>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some(k) = map.next_key::<String>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate key {k:?}")));
                    }
                    let v = map.next_value()?;
                    out.insert(k, v);
                }
                Ok(StrictMap(out))
            }
        }
        d.deserialize_map(V_(PhantomData))
    }
}

/// The file as it is read, before the checks that need more than serde.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    v: u64,
    vault_id: String,
    kind: String,
    seq: u64,
    places: Vec<PlaceRecord>,
    accepted_heads: Vec<AcceptedHead>,
    trusted: Vec<String>,
    ever_trusted: Vec<String>,
    grants: Vec<String>,
    groups: StrictMap<Vec<String>>,
    pairs: Vec<PairRecord>,
    removed: Vec<Removal>,
    pending_removals: Vec<PendingRemoval>,
    group_removals: Vec<GroupRemoval>,
    pending_group_removals: Vec<PendingGroupRemoval>,
    generation: u64,
    branches: StrictMap<u64>,
    head: String,
    branch_heads: StrictMap<String>,
    members_at_mark: StrictMap<Vec<String>>,
    groups_at_mark: StrictMap<StrictMap<Vec<String>>>,
    epochs_at_mark: StrictMap<StrictMap<MarkEpoch>>,
    epochs: Vec<EpochRecord>,
    values_at_mark: StrictMap<StrictMap<WireValues>>,
    values: StrictMap<WireValues>,
    // Read as empty in a file written before they existed (Encodings).
    #[serde(default = "no_forgotten")]
    retired_forgotten: StrictMap<StrictMap<StrictMap<Vec<String>>>>,
    groups_changed_at: StrictMap<u64>,
    #[serde(default = "no_fences")]
    groups_changed_by: StrictMap<String>,
    deleted_groups: StrictMap<Vec<String>>,
    #[serde(default = "no_inherited")]
    inherited_groups: StrictMap<Vec<WireInherited>>,
    revoked_grants_seen: StrictMap<Vec<String>>,
    readmitted_grants: StrictMap<Vec<String>>,
    grants_live_on: StrictMap<StrictMap<String>>,
    /// Always present (`null` when absent): a file without it is refused.
    #[serde(deserialize_with = "present")]
    migration: Option<MoveRecord>,
}

/// A field that must be written out, even as `null`.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

/// Read a move record by the strict grammar.
fn move_record(m: &MoveRecord) -> R {
    hex(&m.base, 32, "migration.base")?;
    number(m.generation, "migration.generation")?;
    hex(&m.migrated_sha256, 64, "migration.migrated_sha256")?;
    hex(&m.switch, 32, "migration.switch")?;
    for e in &m.mapping {
        text(&e.legacy, "migration.mapping.legacy")?;
        if e.legacy.is_empty() {
            return Err("migration.mapping.legacy: empty".into());
        }
        fingerprint(&e.key, "migration.mapping.key")?;
    }
    sorted_unique(&m.mapping, |e| e.legacy.clone(), "migration.mapping")?;
    for c in &m.legacy_cuts {
        text(&c.legacy, "migration.legacy_cuts.legacy")?;
        number(c.generation, "migration.legacy_cuts.generation")?;
        let ok = c.scope == "vault"
            || c.scope
                .strip_prefix("group:")
                .is_some_and(|g| !g.is_empty() && !g.contains(':'));
        if !ok {
            return Err(format!(
                "migration.legacy_cuts.scope: {:?} is neither vault nor group:<name>",
                c.scope
            ));
        }
        text(&c.scope, "migration.legacy_cuts.scope")?;
    }
    sorted_unique(
        &m.legacy_cuts,
        |c| (c.legacy.clone(), c.scope.clone()),
        "migration.legacy_cuts",
    )?;
    for label in &m.unchecked {
        unchecked_label(label)?;
    }
    sorted_unique(&m.unchecked, Clone::clone, "migration.unchecked")
}

/// One label of `migration.unchecked`: `group:<name>` (a group name holds no
/// `:` and no control character) or `private:<recipient fingerprint>`.
fn unchecked_label(label: &str) -> R {
    if let Some(g) = label.strip_prefix("group:") {
        if g.is_empty() || g.contains(':') {
            return Err(format!("migration.unchecked: {label:?} names no group"));
        }
        return text(g, "migration.unchecked");
    }
    if let Some(fp) = label.strip_prefix("private:") {
        return fingerprint(fp, "migration.unchecked");
    }
    Err(format!(
        "migration.unchecked: {label:?} is neither group:<name> nor private:<recipient fingerprint>"
    ))
}

/// An inherited standing as it is read.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WireInherited {
    from: String,
    members: Vec<String>,
}

/// A value record as it is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireValues {
    values: StrictMap<String>,
    retired: StrictMap<Vec<String>>,
}

/// Read one value record by the strict grammar.
fn value_record(w: WireValues, field: &str) -> Result<ValueRecord, String> {
    for (name, d) in &w.values.0 {
        text(name, field)?;
        if !d.is_empty() {
            hex(d, 32, &format!("{field}.values.{name}"))?;
        }
    }
    for (name, list) in &w.retired.0 {
        text(name, field)?;
        retired_list(list, &format!("{field}.retired.{name}"))?;
    }
    Ok(ValueRecord {
        values: w.values.0,
        retired: w.retired.0,
    })
}

/// Read one list of retired digests: 1 to [`MAX_RETIRED`] digests, each 32
/// lowercase hex characters, no two equal.
fn retired_list(list: &[String], f: &str) -> R {
    if list.is_empty() || list.len() > MAX_RETIRED {
        return Err(format!(
            "{f}: {} digests, not 1 to {MAX_RETIRED}",
            list.len()
        ));
    }
    for d in list {
        hex(d, 32, f)?;
    }
    if list.iter().collect::<BTreeSet<_>>().len() != list.len() {
        return Err(format!("{f}: two equal digests"));
    }
    Ok(())
}

fn value_records(
    map: StrictMap<WireValues>,
    field: &str,
) -> Result<BTreeMap<String, ValueRecord>, String> {
    map.0
        .into_iter()
        .map(|(aud, w)| {
            let f = format!("{field}.{aud}");
            value_audience(&aud, &f)?;
            Ok((aud, value_record(w, &f)?))
        })
        .collect()
}

fn no_inherited() -> StrictMap<Vec<WireInherited>> {
    StrictMap(BTreeMap::new())
}

fn no_forgotten() -> StrictMap<StrictMap<StrictMap<Vec<String>>>> {
    StrictMap(BTreeMap::new())
}

fn no_fences() -> StrictMap<String> {
    StrictMap(BTreeMap::new())
}

type R = Result<(), String>;

fn fingerprint(s: &str, field: &str) -> R {
    s.parse::<crate::pq::Fingerprint>()
        .map(|_| ())
        .map_err(|e| format!("{field}: {e}"))
}

fn hex(s: &str, len: usize, field: &str) -> R {
    if s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(format!("{field}: not {len} lowercase hex characters"))
    }
}

fn group_name(s: &str, field: &str) -> R {
    if s.is_empty() || s.contains(':') {
        return Err(format!("{field}: {s:?} is not a group name"));
    }
    text(s, field)
}

fn number(n: u64, field: &str) -> R {
    if n <= MAX_NUMBER {
        Ok(())
    } else {
        Err(format!("{field}: {n} is above 2^53 - 1"))
    }
}

fn text(s: &str, field: &str) -> R {
    if s.chars().any(char::is_control) {
        Err(format!("{field}: holds a control character"))
    } else {
        Ok(())
    }
}

/// A list sorted by the canonical JSON of its elements, with no two equal
/// elements and, by `key`, no two elements with the same key.
fn sorted_unique<T: Serialize, K: Ord>(items: &[T], key: impl Fn(&T) -> K, field: &str) -> R {
    let canon: Vec<Vec<u8>> = items.iter().map(canonical).collect::<Result<_, _>>()?;
    if !canon.windows(2).all(|w| w[0] < w[1]) {
        return Err(format!("{field}: not sorted, or two equal entries"));
    }
    let keys: BTreeSet<K> = items.iter().map(key).collect();
    if keys.len() != items.len() {
        return Err(format!("{field}: two entries for one key"));
    }
    Ok(())
}

fn fp_list(items: Vec<String>, field: &str) -> Result<BTreeSet<String>, String> {
    for x in &items {
        fingerprint(x, field)?;
    }
    sorted_unique(&items, Clone::clone, field)?;
    Ok(items.into_iter().collect())
}

fn hex_list(items: Vec<String>, len: usize, field: &str) -> Result<BTreeSet<String>, String> {
    for x in &items {
        hex(x, len, field)?;
    }
    sorted_unique(&items, Clone::clone, field)?;
    Ok(items.into_iter().collect())
}

fn fp_lists(
    map: StrictMap<Vec<String>>,
    field: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    map.0
        .into_iter()
        .map(|(k, v)| {
            text(&k, field)?;
            Ok((k.clone(), fp_list(v, &format!("{field}.{k}"))?))
        })
        .collect()
}

fn id_lists(
    map: StrictMap<Vec<String>>,
    field: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    map.0
        .into_iter()
        .map(|(k, v)| {
            fingerprint(&k, field)?;
            Ok((k.clone(), hex_list(v, 32, &format!("{field}.{k}"))?))
        })
        .collect()
}

/// Read a trust file by the strict grammar. The error names the field.
#[allow(clippy::too_many_lines)] // one check per field, in the file's order
pub fn parse(bytes: &[u8]) -> Result<PqTrust, String> {
    let w: Wire = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if w.v != TRUST_FILE_VERSION {
        return Err(format!("v: {} is not {TRUST_FILE_VERSION}", w.v));
    }
    hex(&w.vault_id, 32, "vault_id")?;
    if w.kind != KIND {
        return Err(format!("kind: {:?} is not {KIND:?}", w.kind));
    }
    number(w.seq, "seq")?;
    for p in &w.places {
        if let Some(r) = &p.repo {
            text(r, "places.repo")?;
        }
        text(&p.path, "places.path")?;
        number(p.seq, "places.seq")?;
        if p.seq > w.seq {
            return Err("places.seq: above the file's seq".into());
        }
    }
    sorted_unique(&w.places, |p| (p.repo.clone(), p.path.clone()), "places")?;
    if w.places.len() > MAX_PLACES {
        return Err(format!("places: more than {MAX_PLACES} entries"));
    }
    for h in &w.accepted_heads {
        hex(&h.fork, 32, "accepted_heads.fork")?;
        number(h.seq, "accepted_heads.seq")?;
        if h.seq > w.seq {
            return Err("accepted_heads.seq: above the file's seq".into());
        }
    }
    sorted_unique(&w.accepted_heads, |h| h.fork.clone(), "accepted_heads")?;
    if w.accepted_heads.len() > MAX_ACCEPTED_HEADS {
        return Err(format!(
            "accepted_heads: more than {MAX_ACCEPTED_HEADS} entries"
        ));
    }
    let trusted = fp_list(w.trusted, "trusted")?;
    let ever_trusted = fp_list(w.ever_trusted, "ever_trusted")?;
    let grants = fp_list(w.grants, "grants")?;
    let groups = fp_lists(w.groups, "groups")?;
    for p in &w.pairs {
        fingerprint(&p.recipient, "pairs.recipient")?;
        fingerprint(&p.signer, "pairs.signer")?;
        if let Some(a) = &p.added_by {
            fingerprint(a, "pairs.added_by")?;
        }
    }
    sorted_unique(&w.pairs, |p| p.recipient.clone(), "pairs")?;
    for r in &w.removed {
        fingerprint(&r.key, "removed.key")?;
        number(r.at, "removed.at")?;
    }
    sorted_unique(&w.removed, |r| r.key.clone(), "removed")?;
    for r in &w.pending_removals {
        fingerprint(&r.key, "pending_removals.key")?;
        number(r.generation, "pending_removals.generation")?;
        text(&r.path, "pending_removals.path")?;
    }
    sorted_unique(&w.pending_removals, |r| r.key.clone(), "pending_removals")?;
    for r in &w.group_removals {
        group_name(&r.group, "group_removals.group")?;
        fingerprint(&r.key, "group_removals.key")?;
        number(r.at, "group_removals.at")?;
    }
    sorted_unique(
        &w.group_removals,
        |r| (r.group.clone(), r.key.clone()),
        "group_removals",
    )?;
    for r in &w.pending_group_removals {
        group_name(&r.group, "pending_group_removals.group")?;
        fingerprint(&r.key, "pending_group_removals.key")?;
        number(r.generation, "pending_group_removals.generation")?;
        text(&r.path, "pending_group_removals.path")?;
    }
    sorted_unique(
        &w.pending_group_removals,
        |r| (r.group.clone(), r.key.clone()),
        "pending_group_removals",
    )?;
    number(w.generation, "generation")?;
    for (b, n) in &w.branches.0 {
        text(b, "branches")?;
        number(*n, &format!("branches.{b}"))?;
    }
    hex(&w.head, 32, "head")?;
    for (b, h) in &w.branch_heads.0 {
        text(b, "branch_heads")?;
        hex(h, 32, &format!("branch_heads.{b}"))?;
    }
    let members_at_mark = fp_lists(w.members_at_mark, "members_at_mark")?;
    let mut groups_at_mark = BTreeMap::new();
    for (b, groups) in w.groups_at_mark.0 {
        text(&b, "groups_at_mark")?;
        let field = format!("groups_at_mark.{b}");
        for g in groups.0.keys() {
            group_name(g, &field)?;
        }
        groups_at_mark.insert(b, fp_lists(groups, &field)?);
    }
    let mut epochs_at_mark = BTreeMap::new();
    for (b, auds) in w.epochs_at_mark.0 {
        text(&b, "epochs_at_mark")?;
        for (label, m) in &auds.0 {
            let field = format!("epochs_at_mark.{b}.{label}");
            let ok = label == "shared"
                || label
                    .strip_prefix("group:")
                    .is_some_and(|g| !g.is_empty() && !g.contains(':'));
            if !ok {
                return Err(format!("{field}: neither shared nor group:<name>"));
            }
            hex(&m.epoch, 32, &field)?;
            if !m.key_sha256.is_empty() {
                hex(&m.key_sha256, 64, &field)?;
            }
        }
        epochs_at_mark.insert(b, auds.0);
    }
    for e in &w.epochs {
        let ok = e.audience == "shared"
            || e.audience
                .strip_prefix("group:")
                .is_some_and(|g| !g.is_empty() && !g.contains(':'));
        if !ok {
            return Err(format!(
                "epochs.audience: {:?} is neither shared nor group:<name>",
                e.audience
            ));
        }
        text(&e.audience, "epochs.audience")?;
        hex(&e.epoch, 32, "epochs.epoch")?;
        hex(&e.members_sha256, 64, "epochs.members_sha256")?;
        if !e.key_sha256.is_empty() {
            hex(&e.key_sha256, 64, "epochs.key_sha256")?;
        }
    }
    for (i, e) in w.epochs.iter().enumerate() {
        if e.current
            && w.epochs[..i]
                .iter()
                .any(|x| x.current && x.audience == e.audience)
        {
            return Err(format!("epochs: two current epochs for {:?}", e.audience));
        }
    }
    sorted_unique(&w.epochs, |e| e.epoch.clone(), "epochs")?;
    let mut values_at_mark = BTreeMap::new();
    for (b, auds) in w.values_at_mark.0 {
        text(&b, "values_at_mark")?;
        values_at_mark.insert(
            b.clone(),
            value_records(auds, &format!("values_at_mark.{b}"))?,
        );
    }
    let values = value_records(w.values, "values")?;
    let mut retired_forgotten = BTreeMap::new();
    for (b, auds) in w.retired_forgotten.0 {
        text(&b, "retired_forgotten")?;
        let mut out = BTreeMap::new();
        for (aud, names) in auds.0 {
            let f = format!("retired_forgotten.{b}.{aud}");
            value_audience(&aud, &f)?;
            if names.0.is_empty() {
                return Err(format!("{f}: no names"));
            }
            for (name, list) in &names.0 {
                text(name, &f)?;
                retired_list(list, &format!("{f}.{name}"))?;
            }
            out.insert(aud, names.0);
        }
        if out.is_empty() {
            return Err(format!("retired_forgotten.{b}: no audiences"));
        }
        retired_forgotten.insert(b, out);
    }
    for (g, n) in &w.groups_changed_at.0 {
        group_name(g, "groups_changed_at")?;
        number(*n, &format!("groups_changed_at.{g}"))?;
    }
    for (g, fork) in &w.groups_changed_by.0 {
        group_name(g, "groups_changed_by")?;
        hex(fork, 32, &format!("groups_changed_by.{g}"))?;
        if !w.groups_changed_at.0.contains_key(g) {
            return Err(format!(
                "groups_changed_by.{g}: a fence revision for a group groups_changed_at does not hold"
            ));
        }
    }
    let deleted_groups = fp_lists(w.deleted_groups, "deleted_groups")?;
    let mut inherited_groups = BTreeMap::new();
    for (g, standings) in w.inherited_groups.0 {
        group_name(&g, "inherited_groups")?;
        if standings.is_empty() || standings.len() > MAX_INHERITED {
            return Err(format!(
                "inherited_groups: group {g:?} has {} standings, not 1 to {MAX_INHERITED}",
                standings.len()
            ));
        }
        let mut out = Vec::new();
        for s in standings {
            hex(&s.from, 32, "inherited_groups.from")?;
            out.push(Inherited {
                from: s.from,
                members: fp_list(s.members, "inherited_groups.members")?,
            });
        }
        sorted_unique(
            &out,
            |s| (s.from.clone(), s.members.clone()),
            "inherited_groups",
        )?;
        inherited_groups.insert(g, out);
    }
    let revoked_grants_seen = id_lists(w.revoked_grants_seen, "revoked_grants_seen")?;
    let readmitted_grants = id_lists(w.readmitted_grants, "readmitted_grants")?;
    let mut grants_live_on = BTreeMap::new();
    for (k, v) in w.grants_live_on.0 {
        fingerprint(&k, "grants_live_on")?;
        for (b, sha) in &v.0 {
            text(b, "grants_live_on")?;
            text(sha, "grants_live_on")?;
        }
        grants_live_on.insert(k, v.0);
    }
    if let Some(m) = &w.migration {
        move_record(m)?;
    }
    Ok(PqTrust {
        v: w.v,
        vault_id: w.vault_id,
        kind: w.kind,
        seq: w.seq,
        places: w.places,
        accepted_heads: w.accepted_heads,
        trusted,
        ever_trusted,
        grants,
        groups,
        pairs: w.pairs,
        removed: w.removed,
        pending_removals: w.pending_removals,
        group_removals: w.group_removals,
        pending_group_removals: w.pending_group_removals,
        generation: w.generation,
        branches: w.branches.0,
        head: w.head,
        branch_heads: w.branch_heads.0,
        members_at_mark,
        groups_at_mark,
        epochs_at_mark,
        epochs: w.epochs,
        values_at_mark,
        values,
        retired_forgotten,
        groups_changed_at: w.groups_changed_at.0,
        groups_changed_by: w.groups_changed_by.0,
        deleted_groups,
        inherited_groups,
        revoked_grants_seen,
        readmitted_grants,
        grants_live_on,
        migration: w.migration,
    })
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

// ── Vault files in a checkout ──

/// What a vault file's header says: its version and vault id.
#[derive(Deserialize)]
struct Header {
    #[serde(default)]
    version: String,
    #[serde(default)]
    vault_id: String,
}

/// Whether a header `version` is a post-quantum one (major 4).
pub fn is_pq_version(version: &str) -> bool {
    version.split('.').next() == Some("4")
}

/// The version and id of the vault file at `path`, from its header alone.
/// A murk 0.13 file's id is the one its first 0.14 save takes.
pub fn vault_header(path: &Path) -> Option<(bool, String)> {
    let bytes = read_regular(path, READ_LIMIT).ok()??;
    let h: Header = serde_json::from_slice(&bytes).ok()?;
    if is_pq_version(&h.version) {
        return Some((true, h.vault_id));
    }
    let vault = crate::vault::parse(std::str::from_utf8(&bytes).ok()?).ok()?;
    Some((false, crate::trust::header_vault_id(&vault)))
}

/// The other vault files in the checkout of `vault_path` (tracked `.murk`,
/// `.murk.*` and `*.murk`), as `/`-separated paths, each with whether it is
/// post-quantum and its id.
fn other_vault_files(vault_path: &str) -> Vec<(String, PathBuf, bool, String)> {
    let abs = absolute(vault_path);
    let resolved = crate::git::real_parent(&abs);
    let Some(root) = resolved.parent().and_then(crate::git::worktree_root) else {
        return Vec::new();
    };
    let Ok(rel_self) = resolved.strip_prefix(&root) else {
        return Vec::new();
    };
    let rel_self: Vec<String> = rel_self
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let rel_self = rel_self.join("/");
    let Ok(out) = crate::git::git_command()
        .args([
            "ls-files",
            "-z",
            "--",
            ":(glob)**/.murk",
            ":(glob)**/.murk.*",
            ":(glob)**/*.murk",
        ])
        .current_dir(&root)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|p| !p.is_empty() && *p != rel_self)
        .filter_map(|p| {
            let file = root.join(p);
            let (pq, id) = vault_header(&file)?;
            Some((p.to_string(), file, pq, id))
        })
        .collect()
}

/// Whether the records of the vault path `vault_path` name `id` as 4.0: its
/// trust file names it, or its pin carries the marker for it. Unreadable
/// files say nothing here; the loss rule judges them at that path.
fn records_say_pq(vault_path: &str, id: &str) -> bool {
    observe(vault_path, id)
        .ok()
        .flatten()
        .is_some_and(|o| o.kind_of(id) == Some(Kind::Pq))
}

/// Rule 6, vault id collisions: the refusal when another vault file in the
/// checkout of `vault_path` carries `id`, and either file is a 4.0 vault
/// (`self_pq` for this one) or either path's records name the id as 4.0.
/// Outside git, and for an empty id, nothing applies.
pub fn collision(vault_path: &str, id: &str, self_pq: bool) -> Option<String> {
    if id.is_empty() {
        return None;
    }
    let others: Vec<_> = other_vault_files(vault_path)
        .into_iter()
        .filter(|(_, _, _, other_id)| other_id == id)
        .collect();
    if others.is_empty() {
        return None;
    }
    let self_says = self_pq || records_say_pq(vault_path, id);
    others.into_iter().find_map(|(rel, file, pq, _)| {
        let other_path = file.to_string_lossy().into_owned();
        (self_says || pq || records_say_pq(&other_path, id))
            .then(|| collision_message(vault_path, &rel, id))
    })
}

/// Whether `--shares-identity-with` must be refused for `vault_path` and
/// `other`: either file is a 4.0 vault, or either path's records say 4.0
/// for the id of either file.
pub fn shares_identity_refused(vault_path: &str, other: &str) -> bool {
    [vault_path, other].iter().any(|p| {
        vault_header(Path::new(p)).is_some_and(|(pq, id)| {
            pq || records_say_pq(vault_path, &id) || records_say_pq(other, &id)
        })
    })
}

// ── Reads ──

/// The trust records for the 4.0 vault `vault_id` at `vault_path`.
///
/// `Ok(None)`: a fresh machine for the id (no witness, no trust file, no
/// pin with the marker at the path), or no home directory. `Ok(Some(_))`:
/// the records, pending removals counted by [`PqTrust::is_removed`]. `Err`:
/// the refusal, checked in this order: a vault id collision (rule 6), the
/// kind (rule 6), the loss rule (rule 7). A corrupt pin gives the 3.0 pin
/// error. Reads take no lock and write nothing. A grant load and `murk
/// verify --signature-only` must not call this: they read no trust records.
pub fn read(vault_path: &str, vault_id: &str) -> Result<Option<PqTrust>, String> {
    if let Some(refusal) = collision(vault_path, vault_id, true) {
        return Err(refusal);
    }
    let Some(o) = observe(vault_path, vault_id)? else {
        return Ok(None);
    };
    judge_pq(vault_path, vault_id, &o)
}

/// The post-quantum vault id other than `vault_id` that the pin at
/// `vault_path` names with the 4.0 marker (rule 7, Another vault id at a
/// pinned path), when there is one. Reads the pin only.
pub fn pinned_other(vault_path: &str, vault_id: &str) -> Option<String> {
    let files = files(vault_path, vault_id)?;
    let (_, pin) = read_pin(&files.pin).ok()?;
    pin.filter(|p| p.marker && p.vault_id != vault_id && names_files(&p.vault_id))
        .map(|p| p.vault_id)
}

/// The 3.x vault id other than `vault_id` that the pin at `vault_path` names
/// (a pin with no 4.0 marker), when there is one (SPEC.md, M11). A pin or a
/// trust file that cannot be read is an error, never "no such pin".
///
/// The one exception is rule 7's "No pin, or another pin": this machine's
/// trust file for the vault lists this very path as a place it used the
/// vault at, so the pin naming another vault is what an older murk left
/// there after it, and the trust file decides for its own id. A vault this
/// machine knows only from other places is another vault at this path, and
/// the gate holds.
pub fn pinned_legacy_other(vault_path: &str, vault_id: &str) -> Result<Option<String>, String> {
    let Some(o) = observe(vault_path, vault_id)? else {
        return Ok(None);
    };
    let Some(pin) = o
        .pin
        .as_ref()
        .filter(|p| !p.marker && p.vault_id != vault_id && names_files(&p.vault_id))
    else {
        return Ok(None);
    };
    if let FileState::Valid(t) = &o.file
        && t.vault_id == vault_id
        && t.lists(&Place::of(vault_path))
    {
        return Ok(None);
    }
    Ok(Some(pin.vault_id.clone()))
}

/// M11: the refusal of a 4.0 vault of another id at a path whose pin names a
/// 3.x vault.
pub fn legacy_identity_gate_message(vault_path: &str, new: &str, old: &str) -> String {
    format!(
        "{vault_path} holds post-quantum vault {new}, but this machine's pin for {vault_path} names 3.x vault {old}. A move to post-quantum keys keeps the vault id, so this is another vault, and the records of {old} do not apply to it. Nothing was changed. Run `murk trust` at a terminal to review it as another vault at {vault_path}"
    )
}

/// The identity gate (rule 7, Another vault id at a pinned path) for every
/// load, save and keyed merge of the vault `vault_id` at `vault_path`:
/// refused, before anything is read or written, when the pin there names
/// another post-quantum vault id, or (M11) a 3.x vault id. Only `murk trust`
/// at a terminal, which reviews the vault as another vault at the path,
/// passes it.
pub fn identity_gate(vault_path: &str, vault_id: &str) -> Result<(), String> {
    if let Some(old) = pinned_other(vault_path, vault_id) {
        return Err(identity_gate_message(vault_path, vault_id, &old));
    }
    match pinned_legacy_other(vault_path, vault_id)? {
        Some(old) => Err(legacy_identity_gate_message(vault_path, vault_id, &old)),
        None => Ok(()),
    }
}

/// The post-quantum vault id other than `vault_id` that the pin at
/// `vault_path` names with the 4.0 marker, with its records when they read
/// for it (`None` when its trust file is missing, unreadable or names
/// another id: records that existed and cannot be read). `None` when the
/// pin names no other post-quantum id. `murk trust` of a vault id this
/// machine has no records of judges the makers of its keys by them (rule
/// 9, A new key in `murk trust`). Reads take no lock and write nothing.
pub fn other_pq_id(vault_path: &str, vault_id: &str) -> Option<(String, Option<PqTrust>)> {
    let old = pinned_other(vault_path, vault_id)?;
    let records = records_of(vault_path, &old);
    Some((old, records))
}

/// The records of vault id `id` as its trust file holds them, `None` when
/// it is missing, unreadable or names another id. Takes no lock.
pub fn records_of(vault_path: &str, id: &str) -> Option<PqTrust> {
    match observe(vault_path, id).ok()??.file {
        FileState::Valid(t) if t.vault_id == id => Some(*t),
        _ => None,
    }
}

fn judge_pq(vault_path: &str, vault_id: &str, o: &Observed) -> Result<Option<PqTrust>, String> {
    if o.kind_of(vault_id) == Some(Kind::Legacy) {
        return Err(other_kind_message(vault_path, vault_id, &o.files.pin));
    }
    let loss = |why: String| Err(loss_message(vault_id, &o.files.trust_shown(), &why));
    match &o.file {
        FileState::Valid(t) if t.vault_id == vault_id => Ok(Some((**t).clone())),
        FileState::Valid(t) => loss(format!("it records vault id {}", t.vault_id)),
        FileState::Unreadable { error } => loss(error.clone()),
        // Never the loss state: murk cannot read the file, and does not
        // take it for gone (rule 14, The trust file's size).
        FileState::TooLarge { bytes } => {
            Err(too_large_message(vault_id, &o.files.trust_shown(), *bytes))
        }
        FileState::Missing if o.witness != WitnessState::Missing => loss(format!(
            "the file is missing, while the loss witness {} records that this machine holds them",
            o.files
                .witness
                .as_ref()
                .map_or_else(String::new, |p| p.display().to_string())
        )),
        FileState::Missing if o.marker_for(vault_id) => {
            loss("the file is missing, while the pin marks this vault as post-quantum".into())
        }
        FileState::Missing => Ok(None),
    }
}

/// What a 2.x or 3.x vault at `vault_path` with id `vault_id` meets from the
/// 4.0 files (rule 7, A 3.x vault and a trust file): a collision with a 4.0
/// side (rule 6), and a downgrade refusal when there is 4.0 evidence for the
/// id (rule 6). A trust file or a witness for its id that does not parse or
/// names another id is ignored with a warning naming it. No 4.0 file is
/// read for a trust fact, moved or removed.
pub fn check_legacy(vault_path: &str, vault_id: &str) -> Result<(), String> {
    if let Some(refusal) = collision(vault_path, vault_id, false) {
        return Err(refusal);
    }
    let Some(o) = observe_tolerant(vault_path, vault_id) else {
        return Ok(());
    };
    judge_legacy(vault_path, vault_id, &o)
}

/// [`observe`] for the 3.x path, where a corrupt pin is the 3.0 code's to
/// report: it reads the id's files alone then.
fn observe_tolerant(vault_path: &str, id: &str) -> Option<Observed> {
    let files = files(vault_path, id)?;
    if let Ok(o) = observe_files(files.clone()) {
        return Some(o);
    }
    Some(observe_id(files, None, None))
}

/// Why a 3.x vault's path ignores an oversized trust file: the text the 3.x
/// path gave before the trust file had a size refusal of its own, kept byte
/// for byte (a 3.x vault's output does not change); the 4.0 refusal names
/// the file's size instead.
fn legacy_too_large(trust: &Path) -> String {
    format!(
        "cannot read {}: it is larger than the {} murk reads",
        trust.display(),
        size_text(trust_limit())
    )
}

fn judge_legacy(vault_path: &str, vault_id: &str, o: &Observed) -> Result<(), String> {
    if o.kind_of(vault_id) == Some(Kind::Pq) {
        if let FileState::Valid(t) = &o.file
            && t.vault_id == vault_id
            && let Some(m) = &t.migration
        {
            return Err(moved_downgrade_message(vault_path, vault_id, m.generation));
        }
        return Err(downgrade_message(vault_path, vault_id));
    }
    match &o.file {
        FileState::Unreadable { error } => {
            warn_ignored(vault_path, o.files.trust.as_deref(), error);
        }
        FileState::TooLarge { .. } => {
            if let Some(trust) = o.files.trust.as_deref() {
                warn_ignored(vault_path, Some(trust), &legacy_too_large(trust));
            }
        }
        FileState::Valid(t) => warn_ignored(
            vault_path,
            o.files.trust.as_deref(),
            &format!("it records vault id {}", t.vault_id),
        ),
        FileState::Missing => {}
    }
    match &o.witness {
        WitnessState::Unreadable(e) => warn_ignored(vault_path, o.files.witness.as_deref(), e),
        WitnessState::Valid(other) if other != vault_id => warn_ignored(
            vault_path,
            o.files.witness.as_deref(),
            &format!("it records vault id {other}"),
        ),
        _ => {}
    }
    Ok(())
}

fn warn_ignored(vault_path: &str, file: Option<&Path>, why: &str) {
    static WARNED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());
    let Some(file) = file else {
        return;
    };
    if WARNED
        .lock()
        .map_or(true, |mut w| w.insert(file.to_path_buf()))
    {
        eprintln!(
            "warn murk ignores the post-quantum file {} for the 3.x vault {vault_path}: {why}",
            file.display()
        );
    }
}

// ── Writes ──

/// Why no 4.0 write can happen for `vault_path`, checked before anything is
/// written (rule 7, Every 4.0 write takes the lock): no home directory, a
/// read-only pin directory, or `MURK_NO_SIGNER_PIN`.
pub fn write_guard(vault_path: &str) -> Result<(), String> {
    if pins::pin_writes_off() {
        return Err(write_refused(
            "MURK_NO_SIGNER_PIN is set",
            "Unset MURK_NO_SIGNER_PIN",
        ));
    }
    let Some(pin) = pins::pin_path(vault_path) else {
        return Err(write_refused(
            "there is no usable home directory for its trust records, or git tracks a file in the trust pin directory",
            "Set HOME to a writable absolute directory outside any repository",
        ));
    };
    let dir = pin.parent().unwrap_or(Path::new("."));
    let existing = dir.ancestors().find(|d| d.exists()).unwrap_or(dir);
    if !pins::dir_writable(existing) {
        return Err(write_refused(
            &format!("the trust pin directory {} is read-only", dir.display()),
            &format!("Make {} writable", existing.display()),
        ));
    }
    Ok(())
}

/// The first recording of a move (SPEC.md, M6, M13): [`update`] for a vault
/// id this machine holds as 3.x and records no 4.0 file for yet. Takes the
/// 4.0 lock set of the id, hands `f` fresh records (the migration judgement
/// seeds them), lists the place, and writes in the order of M13: the kept 3.x
/// records, the trust file (stop point `pq-json`), the witness, then the pin
/// marker (stop point `pin`). Refuses when the machine already holds 4.0
/// records for the id.
pub fn update_move<T>(
    vault_path: &str,
    vault_id: &str,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    use UpdateError::{Refused, Unlocked, Unwritten};
    write_guard(vault_path).map_err(Unlocked)?;
    if let Some(refusal) = collision(vault_path, vault_id, true) {
        return Err(Refused(refusal));
    }
    let files = files(vault_path, vault_id).ok_or_else(|| {
        Unlocked(write_refused(
            "there is no usable home directory",
            "Set HOME to a writable absolute directory",
        ))
    })?;
    let cleared = places::Cleared::first_records(Path::new(vault_path), vault_id);
    let place = At::Listing(&cleared)
        .place(vault_path, vault_id)
        .map_err(Refused)?;
    // Every 3.x pin of the id is locked: the move replaces what they hold
    // (SPEC.md, M6, M13).
    let pins_of_id: Vec<PathBuf> = crate::handover::pin_states_of(vault_id)
        .keys()
        .filter_map(|name| pins::pin_dir().map(|d| d.join(name)))
        .collect();
    let held = lock_with(vault_path, vault_id, None, &pins_of_id, &files).map_err(Unlocked)?;
    let o = observe_files(held.read_files()).map_err(Refused)?;
    if o.kind_of(vault_id) == Some(Kind::Pq)
        || !matches!(o.file, FileState::Missing)
        || o.witness != WitnessState::Missing
    {
        return Err(Refused(format!(
            "this machine already holds post-quantum trust records for vault {vault_id}, so its move is not recorded again. Nothing was changed. Run the command again"
        )));
    }
    let target = held.write_files();
    let records = PqTrust::fresh(vault_id);
    let mut txn = Txn {
        before: records.clone(),
        records,
        fresh: true,
        trust: target.trust.clone().ok_or_else(|| {
            Unlocked(format!(
                "internal error: vault id {vault_id} names no post-quantum trust file"
            ))
        })?,
        on_disk: None,
        witness: target.witness.clone(),
        witness_last: true,
        legacy: None,
        listing: place.map(|(p, _)| p.clone()),
        replace_other: false,
        replaced: false,
    };
    let out = f(&mut txn).map_err(Refused)?;
    let mut records = std::mem::replace(&mut txn.records, PqTrust::fresh(vault_id));
    txn.settle(&mut records);
    txn.records = records;
    txn.write("pq-json").map_err(Unwritten)?;
    finish_marker(&o, &target, &txn.records, false).map_err(Unwritten)?;
    pause("MURK_TEST_PAUSE_AFTER_UNLOCK");
    Ok(out)
}

/// The records of one [`update`], under the lock set. Derefs to the
/// records; [`Txn::write`] replaces the trust file with them mid-way (rule
/// 12's pending removal before the vault rename).
#[allow(clippy::struct_excessive_bools)] // each a separate fact of this write
pub struct Txn {
    records: PqTrust,
    /// The records as the lock set found them (pending removals completed):
    /// what the write's own marks are measured against.
    before: PqTrust,
    fresh: bool,
    trust: PathBuf,
    on_disk: Option<Vec<u8>>,
    /// The witness to write before the first write of the trust file, when
    /// it is missing (or, in a recovery, unreadable).
    witness: Option<PathBuf>,
    /// Whether the witness comes after the trust file instead: the first
    /// recording of a move (SPEC.md, M13, Why this order).
    witness_last: bool,
    /// The kept 3.x records the first recording of a move writes, once,
    /// before its trust file: the file and its bytes.
    legacy: Option<(PathBuf, Vec<u8>)>,
    /// The place this write may list: only from a [`places::Cleared`]
    /// proof ([`At`]).
    listing: Option<Place>,
    /// Whether this write may replace a pin marker that names another
    /// post-quantum vault id ([`Txn::replace_other_marker`]).
    replace_other: bool,
    /// Whether the vault file this write records was already renamed into
    /// place ([`Txn::vault_replaced`]).
    replaced: bool,
}

impl Txn {
    /// Say that the vault file this write records is now renamed into place
    /// (the publication of a move, SPEC.md, M13). A refusal of the write that
    /// follows can no longer say that nothing was written or changed, or
    /// advise as if so: [`Txn::closing`] and the size check leave those
    /// sentences out and give the cause alone.
    pub fn vault_replaced(&mut self) {
        self.replaced = true;
    }

    /// The message of a refusal that changed nothing: `cause`, then
    /// `closing`, which says so and what to do about it ([`closed`]).
    pub fn closing(&self, cause: String, closing: &str) -> String {
        closed(cause, closing, self.replaced)
    }

    /// List the place this write may list (none for [`At::Unlisted`]) and
    /// mark `forks` as accepted now, for a write `f` makes itself before
    /// the update's own (`murk init --pq --from-copy`'s trust file before
    /// its rename).
    pub fn touch_now(&mut self, forks: &[String]) {
        let place = self.listing.clone();
        self.records.touch(place.as_ref(), forks);
    }
}

impl std::ops::Deref for Txn {
    type Target = PqTrust;
    fn deref(&self) -> &PqTrust {
        &self.records
    }
}

impl std::ops::DerefMut for Txn {
    fn deref_mut(&mut self) -> &mut PqTrust {
        &mut self.records
    }
}

impl Txn {
    /// Let this write replace a pin marker at the path that names another
    /// post-quantum vault id. Only a write that judged the vault by that
    /// id's records, or made the new id from it, does: `murk trust` (rule
    /// 9, N1) and `murk init --pq --from-copy`. Any other write leaves such
    /// a marker as it is, so the next `murk trust` still finds the old id.
    pub fn replace_other_marker(&mut self) {
        self.replace_other = true;
    }

    /// Whether the machine had no records for this vault when the lock was
    /// taken.
    pub fn is_fresh(&self) -> bool {
        self.fresh
    }

    /// Replace the trust file with the records as they are now, one atomic
    /// replace with the stop points `<point>.tmp-written` and
    /// `<point>.renamed`, then the stop point `<point>` itself. Writes
    /// nothing when the file already holds these bytes, and nothing, the
    /// witness included, when the file would be larger than the limit
    /// (rule 14, The trust file's size). The first write writes the witness
    /// first when it is missing (rule 7, The loss witness), durable before
    /// the trust file, with the stop point `witness` in a first trust.
    pub fn write(&mut self, point: &str) -> Result<(), String> {
        self.records.sync_legacy_cuts();
        let bytes = self.records.to_bytes()?;
        check_size(&self.records, bytes.len(), self.replaced)?;
        if !self.witness_last
            && let Some(w) = self.witness.take()
        {
            atomic_replace(&w, &witness_bytes(&self.records.vault_id)?, "witness")?;
            if self.fresh {
                stop_after("witness");
            }
        }
        if let Some((path, copy)) = self.legacy.take() {
            write_legacy_once(&path, &copy, self.on_disk.is_some())?;
        }
        if self.on_disk.as_deref() != Some(bytes.as_slice()) {
            atomic_replace(&self.trust, &bytes, point)?;
            self.on_disk = Some(bytes);
        }
        // A move's first recording stops after the trust file and before the
        // witness (M13: "trust file, no witness").
        stop_after(point);
        if self.witness_last
            && let Some(w) = self.witness.take()
        {
            atomic_replace(&w, &witness_bytes(&self.records.vault_id)?, "witness")?;
            stop_after("witness");
        }
        Ok(())
    }

    /// Keep the 3.x records `copy` holds at `pq-<id>.legacy` when this write
    /// writes the trust file, before it (SPEC.md, M6, The 3.x records stay),
    /// and write the witness after the trust file, not before it (M13).
    pub fn keep_legacy(&mut self, copy: &LegacyCopy) -> Result<(), String> {
        let path = legacy_file(&self.records.vault_id).ok_or_else(|| {
            format!(
                "internal error: vault id {} names no kept 3.x records",
                self.records.vault_id
            )
        })?;
        self.legacy = Some((path, copy.to_bytes()?));
        self.witness_last = true;
        Ok(())
    }

    /// Refuse, before anything is published (rule 14, The trust file's
    /// size), when the trust file would be larger than the limit with
    /// `records`, the records a publish is about to hold, and what every
    /// write adds to them (its place and its new heads). A publish calls it
    /// before it renames the vault into place: its trust file is written
    /// after.
    pub fn ensure_fits(&self, records: &PqTrust) -> Result<(), String> {
        let mut settled = records.clone();
        self.settle(&mut settled);
        let bytes = settled.canonical_in_place()?;
        check_size(&settled, bytes.len(), self.replaced)
    }

    /// What every write ends with, when `records` (the ones `f` changed)
    /// differ from the ones it found or list a new place: the place and the
    /// heads that are new are marked as touched. A write that lists no place
    /// adds no accepted head either (rule 7): a head is accepted only
    /// through a place that passed the lineage check or the place decision,
    /// so an unlisted write (`--unverify`, a write at a place this machine
    /// has not cleared) cannot widen the lineage check. Fresh records list
    /// nothing yet and keep their heads. A write touches its place when it
    /// records anything or lists the place for the first time (Encodings,
    /// `seq`): a keyed merge at a listed place that removes nobody leaves
    /// the file as it was.
    fn settle(&self, records: &mut PqTrust) {
        let listed = self.listing.as_ref();
        let heads = if listed.is_none() && !self.fresh {
            Vec::new()
        } else {
            new_heads(&self.before, records)
        };
        if *records != self.before || listed.is_some_and(|p| !self.before.lists(p)) {
            records.touch(listed, &heads);
        }
    }
}

/// Refuse the write of `records` as a file of `len` bytes when `len` is more
/// than the limit (rule 14, The trust file's size).
fn check_size(records: &PqTrust, len: usize, replaced: bool) -> Result<(), String> {
    let len = len as u64;
    if len > trust_limit() {
        return Err(too_large_write_message(records, len, replaced));
    }
    Ok(())
}

/// Why [`update`] changed nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// A trust decision: the records read under the lock refuse (a lost or
    /// unreadable trust file, the kind, a vault id collision, a corrupt
    /// pin), or the change itself refused.
    Refused(String),
    /// The records could not be locked, so nothing was read or judged
    /// under the lock: no usable home, a read-only pin directory,
    /// `MURK_NO_SIGNER_PIN`, a lock that could not be taken, or
    /// candidates that moved at every attempt.
    Unlocked(String),
    /// The records were read and judged under the lock, but writing the
    /// trust file, the witness or the pin failed.
    Unwritten(String),
}

impl UpdateError {
    /// The message, whatever the kind.
    pub fn message(&self) -> &str {
        match self {
            Self::Refused(m) | Self::Unlocked(m) | Self::Unwritten(m) => m,
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl From<UpdateError> for String {
    fn from(e: UpdateError) -> Self {
        match e {
            UpdateError::Refused(m) | UpdateError::Unlocked(m) | UpdateError::Unwritten(m) => m,
        }
    }
}

/// The fork fingerprints a write marked: the overall head and each branch
/// head that `after` holds and `before` did not.
fn new_heads(before: &PqTrust, after: &PqTrust) -> Vec<String> {
    let mut out = Vec::new();
    if after.head != before.head && after.head != NO_HEAD {
        out.push(after.head.clone());
    }
    for (b, h) in &after.branch_heads {
        if before.branch_heads.get(b) != Some(h) && h != NO_HEAD && !out.contains(h) {
            out.push(h.clone());
        }
    }
    out
}

/// Change the trust records of the 4.0 vault `vault_id` at `vault_path`.
///
/// Refuses before anything is written with no home directory, a read-only
/// pin directory or `MURK_NO_SIGNER_PIN` ([`write_guard`]). Takes the 4.0
/// lock set, reads the files again under it (the refusals of [`read`]
/// apply, so a lost file stays refused: its way out is [`recover`]),
/// commits any pending removal left by an earlier save (except for a load,
/// `point` `load`: a read never completes one), and hands `f` the records
/// (or fresh ones, [`Txn::is_fresh`]). When `f` succeeds, the place of
/// `vault_path` and every mark `f` set are touched ([`PqTrust::touch`]),
/// the trust file is replaced at `point` (see [`Txn::write`]; the witness
/// first when it is missing), and then the pin marker is written when it
/// changed; a save (`point` `pq-json`) stops at `pin` after it. When `f`
/// fails, nothing more is written. `f` runs under the lock set: it must not
/// take a lock (see [`pins::LOCK_ORDER`]). The error says whether the
/// records refused ([`UpdateError::Refused`], `f`'s own error included),
/// could not be locked and so were not judged ([`UpdateError::Unlocked`]),
/// or were judged but not written ([`UpdateError::Unwritten`]).
pub fn update<T>(
    vault_path: &str,
    vault_id: &str,
    point: &str,
    at: At<'_>,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    update_also(vault_path, vault_id, None, point, at, f)
}

/// [`update`], also holding the vault id lock of `also`, so that `f` reads
/// that id's records as no writer of it can change them: `murk trust` of a
/// vault id with no records here, whose keys the records of the id the pin
/// at its path names judge (rule 9, A new key in `murk trust`). The id
/// locks are taken with the rest of the set, in sorted order.
pub fn update_also<T>(
    vault_path: &str,
    vault_id: &str,
    also: Option<&str>,
    point: &str,
    at: At<'_>,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    use UpdateError::{Refused, Unlocked};
    write_guard(vault_path).map_err(Unlocked)?;
    if let Some(refusal) = collision(vault_path, vault_id, true) {
        return Err(Refused(refusal));
    }
    let files = files(vault_path, vault_id).ok_or_else(|| {
        Unlocked(write_refused(
            "there is no usable home directory",
            "Set HOME to a writable absolute directory",
        ))
    })?;
    let place = at.place(vault_path, vault_id).map_err(Refused)?;
    let out = update_locked(vault_path, vault_id, also, point, &files, place, f);
    pause("MURK_TEST_PAUSE_AFTER_UNLOCK");
    out
}

/// [`update`] from the lock set on: the pin it reads and writes comes only
/// from the candidates [`lock`] verified and holds. The lock set is
/// released on return.
/// Whether a trust-file write lists its place (rule 7, First use at a
/// place): only with the proof [`places::Cleared`] that the place may be
/// listed; [`At::Unlisted`] writes leave `places` as they are (`murk trust
/// --unverify`, which the place decision does not cover).
#[derive(Debug, Clone, Copy)]
pub enum At<'a> {
    Listing(&'a places::Cleared),
    Unlisted,
}

impl<'a> At<'a> {
    /// The place to list, with whether only a fresh write lists it; the
    /// proof must be for this path and id.
    fn place(self, vault_path: &str, vault_id: &str) -> Result<Option<(&'a Place, bool)>, String> {
        match self {
            At::Unlisted => Ok(None),
            At::Listing(c) if c.vault_id() == vault_id && *c.place() == Place::of(vault_path) => {
                Ok(Some((c.place(), c.fresh_only())))
            }
            At::Listing(_) => Err(format!(
                "internal error: the place proof is not for {vault_path} and vault id {vault_id}"
            )),
        }
    }
}

#[allow(clippy::too_many_arguments)] // the update, and the other id it reads under the lock
fn update_locked<T>(
    vault_path: &str,
    vault_id: &str,
    also: Option<&str>,
    point: &str,
    files: &Files,
    place: Option<(&Place, bool)>,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    use UpdateError::{Refused, Unlocked, Unwritten};
    let held = lock(vault_path, vault_id, also, files).map_err(Unlocked)?;
    let o = observe_files(held.read_files()).map_err(Refused)?;
    let current = judge_pq(vault_path, vault_id, &o).map_err(Refused)?;
    let fresh = current.is_none();
    let mut records = current.unwrap_or_else(|| PqTrust::fresh(vault_id));
    // A read never completes a pending removal (rule 12): only a write that
    // holds the lock does. A load records only what it accepted.
    if point != "load" {
        records.commit_pending();
    }
    let target = held.write_files();
    let listed = place.and_then(|(p, fresh_only)| (!fresh_only || fresh).then_some(p));
    let mut txn = Txn {
        before: records.clone(),
        records,
        fresh,
        trust: target.trust.clone().ok_or_else(|| {
            Unlocked(format!(
                "internal error: vault id {vault_id} names no post-quantum trust file"
            ))
        })?,
        on_disk: o.file_bytes.clone(),
        witness: (o.witness == WitnessState::Missing)
            .then(|| target.witness.clone())
            .flatten(),
        witness_last: false,
        legacy: None,
        listing: listed.cloned(),
        replace_other: false,
        replaced: false,
    };
    let out = f(&mut txn).map_err(Refused)?;
    let mut records = std::mem::replace(&mut txn.records, PqTrust::fresh(vault_id));
    txn.settle(&mut records);
    txn.records = records;
    txn.write(point).map_err(Unwritten)?;
    finish_marker(&o, &target, &txn.records, txn.replace_other).map_err(Unwritten)?;
    Ok(out)
}

fn lock_refusal(files: &Files, e: pins::LockError) -> String {
    let dir = files.pin.parent().unwrap_or(Path::new("."));
    if e.read_only() {
        write_refused(
            &format!("the trust pin directory {} is read-only", dir.display()),
            &format!("Make {} writable", dir.display()),
        )
    } else {
        e.into()
    }
}

/// Write the pin marker for `records` at `target` when the pin there does
/// not hold it, then the stop point `pin` (a save's step 4, a copy's last
/// write).
fn finish_marker(
    o: &Observed,
    target: &Files,
    records: &PqTrust,
    replace_other: bool,
) -> Result<(), String> {
    // A marker of another post-quantum vault id keeps the link to that id's
    // records (rule 9, N1) until a write that judged the vault by them.
    if !replace_other
        && o.pin
            .as_ref()
            .is_some_and(|p| p.marker && p.vault_id != records.vault_id && names_files(&p.vault_id))
    {
        stop_after("pin");
        return Ok(());
    }
    let marker = marker_bytes(records)?;
    let held = if target.pin == o.files.pin {
        o.pin_bytes.clone()
    } else {
        read_opt(&target.pin)?
    };
    if let Some(marker) = marker
        && held.as_deref() != Some(marker.as_slice())
    {
        if o.pin
            .as_ref()
            .is_some_and(|p| !p.vault_id.is_empty() && p.vault_id != records.vault_id)
        {
            eprintln!(
                "warn the trust pin {} named another vault id. murk replaces it with the marker of post-quantum vault {}",
                o.files.pin.display(),
                records.vault_id
            );
        }
        pins::write_pin_file(&target.pin, &marker)
            .map_err(|e| format!("cannot write trust pin {}: {e}", target.pin.display()))?;
    }
    stop_after("pin");
    Ok(())
}

/// The pin marker for `records`: the vault id and `ever_trusted` holding the
/// recipient fingerprints of the vault it recorded, every other field empty.
/// `None` when the records hold no recipient yet.
fn marker_bytes(records: &PqTrust) -> Result<Option<Vec<u8>>, String> {
    let mut keys = records.ever_trusted.clone();
    keys.extend(records.trusted.iter().cloned());
    if keys.is_empty() {
        return Ok(None);
    }
    let pin = TrustPin {
        v: pins::PIN_VERSION,
        vault_id: records.vault_id.clone(),
        ever_trusted: keys,
        ..TrustPin::default()
    };
    serde_json::to_vec_pretty(&pin)
        .map(Some)
        .map_err(|e| format!("trust pin: {e}"))
}

/// Rule 7's recovery for the 4.0 vault `vault_id` at `vault_path`: `murk
/// trust` reviewed the vault as on a fresh machine, at any place of the id.
/// Under the lock set, an unreadable trust file, or one naming another id,
/// is first kept at `pq-<id>.json.bad-<unix time>` (or `…-<n>`, the
/// smallest `n` from 1 that names no file; never overwriting), and the
/// directory fsynced (stop point `recovery-kept`). Then `f` builds the
/// records from fresh ones, and they are written at the point `trust`, the
/// witness first when it is missing or unreadable, then the marker. Nothing
/// is read from the old file. Refused when the records are readable for
/// the id (use [`update`]) and when rule 6 gives the id as 3.x.
pub fn recover(
    vault_path: &str,
    vault_id: &str,
    at: At<'_>,
    f: impl FnOnce(&mut Txn) -> Result<(), String>,
) -> Result<(), String> {
    write_guard(vault_path)?;
    if let Some(refusal) = collision(vault_path, vault_id, true) {
        return Err(refusal);
    }
    let files = files(vault_path, vault_id).ok_or_else(|| {
        write_refused(
            "there is no usable home directory",
            "Set HOME to a writable absolute directory",
        )
    })?;
    let place = at.place(vault_path, vault_id)?;
    let held = lock(vault_path, vault_id, None, &files)?;
    let o = observe_files(held.read_files())?;
    if o.kind_of(vault_id) == Some(Kind::Legacy) {
        return Err(other_kind_message(vault_path, vault_id, &o.files.pin));
    }
    if let FileState::Valid(t) = &o.file
        && t.vault_id == vault_id
    {
        return Err(format!(
            "internal error: the post-quantum trust records for {vault_path} are readable, so there is nothing to recover"
        ));
    }
    let trust = o
        .files
        .trust
        .clone()
        .ok_or_else(|| format!("internal error: vault id {vault_id} names no trust file"))?;
    match (&o.file_bytes, &o.file) {
        (Some(bytes), _) => {
            keep_bad(&trust, bytes)?;
            stop_after("recovery-kept");
        }
        // It exists but its bytes cannot be read (no permission, a
        // directory): they cannot be kept aside, so nothing replaces them.
        (None, FileState::TooLarge { bytes }) => {
            return Err(too_large_message(
                vault_id,
                &trust.display().to_string(),
                *bytes,
            ));
        }
        (None, FileState::Unreadable { error }) => {
            return Err(format!(
                "the post-quantum trust file {} cannot be read ({error}), so murk cannot keep its bytes before it writes a new one. Nothing was changed. Make the file readable, or move it out of the way yourself, then run `murk trust` again",
                trust.display()
            ));
        }
        (None, _) => {}
    }
    let target = held.write_files();
    let mut txn = Txn {
        records: PqTrust::fresh(vault_id),
        before: PqTrust::fresh(vault_id),
        fresh: true,
        trust,
        on_disk: None,
        witness: (o.witness != WitnessState::Valid(vault_id.to_string()))
            .then(|| target.witness.clone())
            .flatten(),
        witness_last: false,
        legacy: None,
        listing: place.map(|(p, _)| p.clone()),
        replace_other: false,
        replaced: false,
    };
    f(&mut txn)?;
    let heads = new_heads(&PqTrust::fresh(vault_id), &txn.records);
    txn.records.touch(place.map(|(p, _)| p), &heads);
    txn.write("trust")?;
    finish_marker(&o, &target, &txn.records, false)
}

/// Whether, in the loss state of `vault_id` at `vault_path`, this machine
/// evidently held trust records for the id: its trust file exists and does
/// not read for the id, or the pin at the path carries the marker for it
/// (written only after a trust file). A witness with no trust file and no
/// marker is also what a first trust that stopped before its trust file
/// leaves, so it alone is not such evidence (rule 7, Loss).
pub fn held_records(vault_path: &str, vault_id: &str) -> bool {
    observe(vault_path, vault_id)
        .ok()
        .flatten()
        .is_some_and(|o| !matches!(o.file, FileState::Missing) || o.marker_for(vault_id))
}

/// Whether the trust records of the vault id `vault_id` at `vault_path` are
/// in the loss state (what [`recover`] is for). A trust file that is too
/// large is never in it (rule 14, The trust file's size).
pub fn is_lost(vault_path: &str, vault_id: &str) -> bool {
    observe(vault_path, vault_id)
        .ok()
        .flatten()
        .is_some_and(|o| {
            o.kind_of(vault_id) != Some(Kind::Legacy)
                && !matches!(o.file, FileState::TooLarge { .. })
                && judge_pq(vault_path, vault_id, &o).is_err()
        })
}

/// Keep `bytes`, the trust file at `trust`, at `<trust>.bad-<unix time>`,
/// or `…-<n>` with the smallest `n` from 1 that names no existing file: a
/// hard link to the file when it still holds `bytes`, else (or where links
/// are not supported) a new file written and fsynced. Never overwrites.
/// Then fsyncs the directory.
fn keep_bad(trust: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let name = trust
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = trust.parent().unwrap_or(Path::new("."));
    let same_bytes = read_opt(trust)?.as_deref() == Some(bytes);
    for n in 0u64.. {
        let target = if n == 0 {
            dir.join(format!("{name}.bad-{time}"))
        } else {
            dir.join(format!("{name}.bad-{time}-{n}"))
        };
        let linked = if same_bytes {
            std::fs::hard_link(trust, &target)
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        };
        match linked {
            Ok(()) => return fsync_dir(trust),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {}
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&target) {
            Ok(mut file) => {
                file.write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
                return fsync_dir(trust);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot write {}: {e}", target.display())),
        }
    }
    unreachable!("u64 names run out")
}

/// Replace `path` with `bytes` atomically: a `0600` temporary file next to
/// it, written and fsynced (stop point `<point>.tmp-written`), renamed over
/// `path` (stop point `<point>.renamed`), then the directory fsynced. A
/// symlink at `path` is refused.
pub(crate) fn atomic_replace(path: &Path, bytes: &[u8], point: &str) -> Result<(), String> {
    use std::io::Write;

    let fail = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "cannot write {}: it is a symlink — refusing to follow it",
            path.display()
        ));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(fail)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(fail)?;
    }
    tmp.write_all(bytes).map_err(fail)?;
    tmp.as_file().sync_all().map_err(fail)?;
    stop_after(&format!("{point}.tmp-written"));
    tmp.persist(path).map_err(|e| fail(e.error))?;
    stop_after(&format!("{point}.renamed"));
    fsync_dir(path)
}

/// fsync the directory that holds `path`, so a rename or link in it is
/// durable. A no-op where directories cannot be opened (Windows).
fn fsync_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let dir = path.parent().unwrap_or(Path::new("."));
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("cannot sync {}: {e}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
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
mod tests {
    use super::*;

    /// The kept 3.x records are written once while a trust file accounts for
    /// them; a copy with no trust file beside it comes from a first
    /// recording that was abandoned, and the next one replaces it.
    #[test]
    fn a_kept_copy_with_no_trust_file_is_replaced_and_one_with_it_stays() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir
            .path()
            .join("pq-00112233445566778899aabbccddeeff.legacy");
        write_legacy_once(&path, b"first", false).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        write_legacy_once(&path, b"second", false).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"second",
            "a copy no trust file accounts for is replaced"
        );
        write_legacy_once(&path, b"third", true).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"second",
            "a copy a trust file accounts for stays as it is"
        );
    }

    /// Row PQ-M10-recover-legacy, SPEC.md, M6 (The 3.x records stay) and M10
    /// (Recovery): a recovery judges by the kept 3.x records only while a
    /// trust file accounts for them. A copy with no trust file beside it is
    /// refused, naming it, by the accounting that decides which copy a first
    /// recording keeps.
    #[test]
    fn row_pq_m10_recover_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir
            .path()
            .join("pq-00112233445566778899aabbccddeeff.legacy");
        let trust = dir.path().join("pq-00112233445566778899aabbccddeeff.json");
        std::fs::write(&legacy, b"copy").unwrap();
        eprintln!("ROW PQ-M10-recover-legacy DECISIVE");
        let refused = check_accounted(&legacy, Some(&trust)).unwrap_err();
        assert!(
            refused.contains("pq-00112233445566778899aabbccddeeff.legacy")
                && refused.contains("no trust file accounts for"),
            "{refused}"
        );
        assert!(check_accounted(&legacy, None).is_err());
        // The same accounting decides what a first recording replaces.
        write_legacy_once(&legacy, b"second", trust.exists()).unwrap();
        assert_eq!(std::fs::read(&legacy).unwrap(), b"second");
        // A trust file beside it accounts for it.
        std::fs::write(&trust, b"{}").unwrap();
        check_accounted(&legacy, Some(&trust)).unwrap();
        write_legacy_once(&legacy, b"third", trust.exists()).unwrap();
        assert_eq!(std::fs::read(&legacy).unwrap(), b"second");
    }

    /// A kept copy belongs to the move the trust file records, or to one it
    /// accepted before (a recovery replaces `migration`, and the first move's
    /// switch stays among the accepted heads); to no other.
    #[test]
    fn a_kept_copy_belongs_to_a_recorded_move_only() {
        let id = "00112233445566778899aabbccddeeff";
        let copy = LegacyCopy::new(id, &"a".repeat(32), None, Vec::new());
        let mut r = PqTrust::fresh(id);
        assert!(!legacy_belongs(&copy, &r), "no move is recorded");
        r.migration = Some(MoveRecord {
            base: "0".repeat(32),
            generation: 3,
            migrated_sha256: "0".repeat(64),
            switch: "a".repeat(32),
            mapping: Vec::new(),
            legacy_cuts: Vec::new(),
            unchecked: Vec::new(),
        });
        assert!(legacy_belongs(&copy, &r), "the recorded move's switch");
        if let Some(m) = r.migration.as_mut() {
            m.switch = "b".repeat(32);
        }
        assert!(!legacy_belongs(&copy, &r), "a switch no move recorded");
        r.accepted_heads.push(AcceptedHead {
            fork: "a".repeat(32),
            seq: 1,
        });
        assert!(legacy_belongs(&copy, &r), "a switch it accepted before");
    }

    /// A 3.x vault keeps its warning text for an oversized trust file at its
    /// id: "cannot read <path>: it is larger than the 64 MiB murk reads", as
    /// the 3.x path gave it before the 4.0 size refusal (which names the
    /// file's size).
    #[test]
    fn legacy_warning_for_an_oversized_trust_file_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pq-00112233445566778899aabbccddeeff.json");
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(READ_LIMIT + 1).unwrap();
        drop(f);
        assert!(matches!(read_trust(&path).1, FileState::TooLarge { .. }));
        let want = format!(
            "cannot read {}: it is larger than the 64 MiB murk reads",
            path.display()
        );
        assert_eq!(legacy_too_large(&path), want);
        let opener = read_regular(&path, READ_LIMIT).unwrap_err();
        assert_eq!(format!("cannot read {}: {opener}", path.display()), want);
    }

    /// Inherited standings read back byte for byte, each apart, and the
    /// reader refuses a group with more than [`MAX_INHERITED`].
    #[test]
    fn inherited_groups_round_trip_and_cap() {
        let fp = |n: u8| crate::pq::Fingerprint::from_bytes([n; 32]).to_string();
        let mut r = PqTrust::fresh("00112233445566778899aabbccddeeff");
        let standing = |from: &str, m: &[u8]| Inherited {
            from: from.to_string(),
            members: m.iter().map(|n| fp(*n)).collect(),
        };
        r.inherited_groups.insert(
            "prod".into(),
            vec![
                standing("ffeeddccbbaa99887766554433221100", &[2]),
                standing("00112233445566778899aabbccddeeff", &[1, 2]),
            ],
        );
        let bytes = r.to_bytes().unwrap();
        let back = parse(&bytes).unwrap();
        assert_eq!(back.to_bytes().unwrap(), bytes);
        assert_eq!(back.inherited_groups["prod"].len(), 2);
        let mut cut = back.clone();
        cut.cut_removed(None, &fp(2));
        assert_eq!(
            cut.inherited_groups["prod"].len(),
            2,
            "a cut merges nothing"
        );
        // Two standings from one id that a cut makes equal are kept once,
        // so the file still reads back.
        let mut same = PqTrust::fresh("00112233445566778899aabbccddeeff");
        same.inherited_groups.insert(
            "prod".into(),
            vec![
                standing("ffeeddccbbaa99887766554433221100", &[1, 2]),
                standing("ffeeddccbbaa99887766554433221100", &[1, 3]),
            ],
        );
        same.cut_removed(None, &fp(2));
        same.cut_removed(None, &fp(3));
        assert_eq!(same.inherited_groups["prod"].len(), 1);
        assert!(parse(&same.to_bytes().unwrap()).is_ok());
        let many: Vec<Inherited> = (0..=MAX_INHERITED)
            .map(|i| standing(&format!("{i:032x}"), &[1]))
            .collect();
        r.inherited_groups.insert("prod".into(), many);
        assert!(
            r.to_bytes().is_err(),
            "more than the cap does not read back"
        );
    }

    /// [`super::update`] with the place of `vault_path` cleared to be
    /// listed: these tests exercise storage, not the place decision.
    fn update<T>(
        vault_path: &str,
        vault_id: &str,
        point: &str,
        f: impl FnOnce(&mut Txn) -> Result<T, String>,
    ) -> Result<T, UpdateError> {
        let c = places::Cleared::for_tests(vault_path, vault_id);
        super::update(vault_path, vault_id, point, At::Listing(&c), f)
    }

    /// [`super::recover`] with the place cleared, as [`update`].
    fn recover(
        vault_path: &str,
        vault_id: &str,
        f: impl FnOnce(&mut Txn) -> Result<(), String>,
    ) -> Result<(), String> {
        let c = places::Cleared::for_tests(vault_path, vault_id);
        super::recover(vault_path, vault_id, At::Listing(&c), f)
    }

    /// An unlisted write (`murk trust --unverify`'s) takes the vault id
    /// lock: at another place of the id, whose pin candidates share no
    /// lock with the first, it waits while the first place holds its lock
    /// set, then goes through.
    #[test]
    fn an_unlisted_write_takes_the_vault_id_lock() {
        with_home(|home, vault| {
            first_trust(vault);
            let other = home.join("elsewhere").join(".murk");
            std::fs::create_dir_all(other.parent().unwrap()).unwrap();
            let other = other.to_str().unwrap().to_string();
            let held = lock(vault, ID, None, &files(vault, ID).unwrap()).unwrap();
            let writer = std::thread::spawn(move || {
                super::update(&other, ID, "unverify", At::Unlisted, |t| {
                    t.generation = 5;
                    Ok(())
                })
            });
            std::thread::sleep(std::time::Duration::from_millis(500));
            assert!(
                !writer.is_finished(),
                "the unlisted write waits for the vault id lock"
            );
            drop(held);
            join(writer).unwrap();
            assert_eq!(read(vault, ID).unwrap().unwrap().generation, 5);
        });
    }

    /// An unlisted write keeps the write guard (refused under
    /// `MURK_NO_SIGNER_PIN`, writing nothing) and the loss-state refusal
    /// (a trust file gone while the witness stands).
    #[test]
    fn an_unlisted_write_keeps_the_write_guard_and_the_loss_refusal() {
        with_home(|home, vault| {
            first_trust(vault);
            let before = snapshot(home);
            unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
            let out = super::update(vault, ID, "unverify", At::Unlisted, |_| Ok(()));
            unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
            assert!(matches!(out, Err(UpdateError::Unlocked(_))), "{out:?}");
            assert_eq!(snapshot(home), before, "the refused write wrote nothing");
            std::fs::remove_file(trust_file(ID).unwrap()).unwrap();
            let before = snapshot(home);
            let out = super::update(vault, ID, "unverify", At::Unlisted, |_| Ok(()));
            match out {
                Err(UpdateError::Refused(e)) => assert!(e.contains("are gone"), "{e}"),
                other => panic!("the loss state must refuse: {other:?}"),
            }
            assert_eq!(snapshot(home), before, "the refused write wrote nothing");
        });
    }

    /// An unlisted write leaves `places` as it is, and a proof for
    /// another path or id is refused.
    #[test]
    fn only_a_cleared_write_lists_its_place() {
        with_home(|_, vault| {
            update(vault, ID, "trust", |t| {
                t.trusted.insert(fp(1));
                t.ever_trusted.insert(fp(1));
                Ok(())
            })
            .unwrap();
            let before = read(vault, ID).unwrap().unwrap().places;
            let dir = tempfile::tempdir().unwrap();
            let other = dir.path().join(".murk");
            let other = other.to_str().unwrap();
            super::update(other, ID, "unverify", At::Unlisted, |t| {
                t.generation = 2;
                Ok(())
            })
            .unwrap();
            let r = read(vault, ID).unwrap().unwrap();
            assert_eq!(r.generation, 2);
            assert_eq!(r.places, before, "an unlisted write lists no place");
            let wrong = places::Cleared::for_tests(vault, ID);
            assert!(super::update(other, ID, "trust", At::Listing(&wrong), |_| Ok(())).is_err());
            let wrong_id = places::Cleared::for_tests(other, "fedcba9876543210fedcba9876543210");
            assert!(super::update(other, ID, "trust", At::Listing(&wrong_id), |_| Ok(())).is_err());
            assert_eq!(read(vault, ID).unwrap().unwrap().places, before);
        });
    }

    /// An unlisted write that moves a head accepts no new fork head: only a
    /// write that lists its place (a place that passed the lineage check or
    /// the place decision) widens the lineage check.
    #[test]
    fn an_unlisted_write_accepts_no_head() {
        with_home(|_, vault| {
            update(vault, ID, "trust", |t| {
                t.trusted.insert(fp(1));
                t.ever_trusted.insert(fp(1));
                Ok(())
            })
            .unwrap();
            let before = read(vault, ID).unwrap().unwrap().accepted_heads;
            let dir = tempfile::tempdir().unwrap();
            let other = dir.path().join(".murk");
            let other = other.to_str().unwrap();
            let fork = "ab".repeat(16);
            super::update(other, ID, "unverify", At::Unlisted, |t| {
                t.head.clone_from(&fork);
                t.branch_heads.insert("main".into(), fork.clone());
                Ok(())
            })
            .unwrap();
            let r = read(vault, ID).unwrap().unwrap();
            assert_eq!(r.head, fork, "the write itself is kept");
            assert_eq!(
                r.accepted_heads, before,
                "an unlisted write accepts no head"
            );
            assert!(!r.accepted(&fork));
        });
    }

    /// Sandbox HOME, serialized with every other test that changes the
    /// environment. `f` gets the path of a vault outside git.
    fn with_home<T>(f: impl FnOnce(&Path, &str) -> T) -> T {
        let _lock = crate::testutil::ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        let prev = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", dir.path()) };
        unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
        let vault = dir.path().join("work").join(".murk");
        std::fs::create_dir_all(vault.parent().unwrap()).unwrap();
        let out = f(dir.path(), vault.to_str().unwrap());
        match prev {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        out
    }

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "fedcba9876543210fedcba9876543210";

    fn fp(n: u8) -> String {
        crate::pq::signer_fingerprint(&[n]).to_string()
    }

    fn paths(vault: &str) -> (PathBuf, PathBuf) {
        let f = files(vault, ID).unwrap();
        (f.pin, f.trust.unwrap())
    }

    fn witness_path() -> PathBuf {
        witness_file(ID).unwrap()
    }

    /// A first trust decision: alice's pair, confirmed.
    fn first_trust(vault: &str) {
        update(vault, ID, "trust", |t| {
            assert!(t.is_fresh());
            t.trusted.insert(fp(1));
            t.ever_trusted.insert(fp(1));
            t.record_pair(&fp(1), &fp(2), None)?;
            t.generation = 1;
            Ok(())
        })
        .unwrap();
    }

    fn snapshot(home: &Path) -> BTreeMap<String, Vec<u8>> {
        let dir = home.join(".config/murk/signer-pins");
        std::fs::read_dir(&dir)
            .map(|d| {
                d.flatten()
                    .map(|e| {
                        (
                            e.file_name().to_string_lossy().into_owned(),
                            std::fs::read(e.path()).unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn a_first_trust_writes_the_trust_file_and_a_marker_pin_only() {
        with_home(|home, vault| {
            assert_eq!(read(vault, ID).unwrap(), None, "a fresh machine");
            first_trust(vault);
            let records = read(vault, ID).unwrap().expect("records");
            assert_eq!(
                records.pair_of(&fp(1)).map(|p| p.signer.clone()),
                Some(fp(2))
            );
            let (pin, trust) = paths(vault);
            let pin: TrustPin = serde_json::from_slice(&std::fs::read(pin).unwrap()).unwrap();
            assert_eq!(pin.vault_id, ID);
            assert_eq!(pin.ever_trusted, [fp(1)].into());
            assert!(pin.trusted.is_empty() && pin.signers.is_empty() && pin.generation == 0);
            assert!(trust.exists());
            let names: Vec<String> = snapshot(home).into_keys().collect();
            assert!(
                !names.iter().any(|n| n.ends_with(".lineage.json")),
                "no sidecar: {names:?}"
            );
            // Every field is present, the own pair stored unverified.
            let v: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&trust).unwrap()).unwrap();
            assert_eq!(v.as_object().unwrap().len(), 34);
            assert!(trust.ends_with(format!("pq-{ID}.json")));
            assert_eq!(
                parse_witness(&std::fs::read(witness_path()).unwrap()).unwrap(),
                ID
            );
            assert_eq!(v["pairs"][0]["verified"], serde_json::json!(false));
        });
    }

    /// `migration` is always written and always read (Encodings): a file
    /// without it is refused, a move record reads back sorted, and a
    /// mapping that names one legacy key twice is refused.
    #[test]
    fn the_move_record_is_required_sorted_and_one_to_one() {
        let mut t = PqTrust::fresh(ID);
        t.migration = Some(MoveRecord {
            base: "ab".repeat(16),
            generation: 9,
            migrated_sha256: "cd".repeat(32),
            switch: "ef".repeat(16),
            mapping: vec![
                Mapped {
                    legacy: "age1b".into(),
                    key: fp(2),
                },
                Mapped {
                    legacy: "age1a".into(),
                    key: fp(1),
                },
            ],
            legacy_cuts: vec![
                LegacyCut {
                    legacy: "age1a".into(),
                    scope: "group:prod".into(),
                    generation: 10,
                },
                LegacyCut {
                    legacy: "age1a".into(),
                    scope: "group:ops".into(),
                    generation: 9,
                },
            ],
            unchecked: Vec::new(),
        });
        let bytes = t.to_bytes().unwrap();
        let back = parse(&bytes).unwrap();
        let m = back.migration.unwrap();
        assert_eq!(m.mapping[0].legacy, "age1a");
        assert_eq!(m.legacy_cuts[0].scope, "group:ops");

        let mut doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        doc["migration"]["mapping"][1]["legacy"] = "age1a".into();
        let err = parse(&serde_json::to_vec(&doc).unwrap()).unwrap_err();
        assert!(err.contains("migration.mapping"), "{err}");

        let mut doc: serde_json::Value =
            serde_json::from_slice(&PqTrust::fresh(ID).to_bytes().unwrap()).unwrap();
        doc.as_object_mut().unwrap().remove("migration");
        let err = parse(&serde_json::to_vec(&doc).unwrap()).unwrap_err();
        assert!(err.contains("migration"), "{err}");
    }

    /// Row PQ-M7-unchecked:grammar. `migration.unchecked` is a sorted,
    /// unique list of `group:<name>` and `private:<recipient fingerprint>`
    /// labels: duplicates, an unsorted list, an unknown label and a wrong
    /// type are refused, and a file written before the field reads it as
    /// empty (SPEC.md, Encodings, `migration`).
    #[test]
    fn row_pq_m7_unchecked_grammar() {
        let mut t = PqTrust::fresh(ID);
        t.migration = Some(MoveRecord {
            base: "ab".repeat(16),
            generation: 9,
            migrated_sha256: "cd".repeat(32),
            switch: "ef".repeat(16),
            mapping: Vec::new(),
            legacy_cuts: Vec::new(),
            unchecked: vec![format!("private:{}", fp(1)), "group:prod".into()],
        });
        let bytes = t.to_bytes().unwrap();
        let back = parse(&bytes).unwrap().migration.unwrap();
        assert_eq!(
            back.unchecked,
            vec!["group:prod".to_string(), format!("private:{}", fp(1))],
            "written sorted, read back"
        );
        let doc: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let with = |list: serde_json::Value| {
            let mut d = doc.clone();
            d["migration"]["unchecked"] = list;
            parse(&serde_json::to_vec(&d).unwrap())
        };
        eprintln!("ROW PQ-M7-unchecked:grammar DECISIVE");
        for (what, list) in [
            (
                "a duplicate",
                serde_json::json!(["group:prod", "group:prod"]),
            ),
            (
                "an unsorted list",
                serde_json::json!(["group:z", "group:a"]),
            ),
            ("an unknown label", serde_json::json!(["shared"])),
            ("a group with no name", serde_json::json!(["group:"])),
            (
                "a private label with no fingerprint",
                serde_json::json!(["private:bob"]),
            ),
            ("a wrong type", serde_json::json!([7])),
            ("not a list", serde_json::json!("group:prod")),
        ] {
            let err = with(list).expect_err(what);
            assert!(
                err.contains("unchecked") || err.contains("invalid type"),
                "{what}: {err}"
            );
        }
        let mut d = doc.clone();
        d["migration"].as_object_mut().unwrap().remove("unchecked");
        let old = parse(&serde_json::to_vec(&d).unwrap()).unwrap();
        assert!(
            old.migration.unwrap().unchecked.is_empty(),
            "a file written before the field reads it as empty"
        );
    }

    #[test]
    fn the_strict_grammar_refuses_what_it_cannot_fully_read() {
        let good = {
            let mut t = PqTrust::fresh(ID);
            t.trusted.insert(fp(1));
            t.record_pair(&fp(1), &fp(2), None).unwrap();
            t.record_pair(&fp(3), &fp(4), Some(&fp(1))).unwrap();
            t.record_removal(&fp(5), 3);
            t.touch(
                Some(&Place {
                    repo: None,
                    path: "/v/.murk".into(),
                }),
                &[],
            );
            String::from_utf8(t.to_bytes().unwrap()).unwrap()
        };
        assert!(parse(good.as_bytes()).is_ok());
        let stored_path = format!(
            "\"path\": {}",
            serde_json::to_string(&parse(good.as_bytes()).unwrap().places[0].path).unwrap()
        );
        let pair1 = format!("\"recipient\": \"{}\"", fp(1));
        let refused = [
            good.replacen("\"v\": 1,", "\"v\": 1, \"v\": 1,", 1),
            good.replacen(
                "\"branches\": {}",
                "\"branches\": {\"a\": 1, \"\\u0061\": 1}",
                1,
            ),
            good.replacen("\"generation\": 0", "\"generation\": 9007199254740992", 1),
            good.replacen("\"generation\": 0", "\"generation\": 1e3", 1),
            good.replacen("\"generation\": 0", "\"generation\": \"0\"", 1),
            good.replacen(
                "\"kind\": \"4.0\",",
                "\"kind\": \"4.0\", \"extra\": true,",
                1,
            ),
            // The stored path is absolute in the platform's spelling
            // (`D:/v/.murk` on Windows), so replace it as written.
            good.replacen(&stored_path, "\"path\": \"\\ud800\"", 1),
            good.replacen(&fp(1), &fp(1).replace("SHA256:", "sha256:"), 1),
            good.replacen("\"verified\": false", "\"verified\": 0", 1),
            // two pairs for one recipient
            good.replacen(&format!("\"recipient\": \"{}\"", fp(3)), &pair1, 1),
            // a fence revision for a group with no stamp
            good.replacen(
                "\"groups_changed_by\": {}",
                &format!(
                    "\"groups_changed_by\": {{\"prod\": \"{}\"}}",
                    "a".repeat(32)
                ),
                1,
            ),
            // a fence revision that is not a fork fingerprint
            good.replacen(
                "\"groups_changed_at\": {}",
                "\"groups_changed_at\": {\"prod\": 3}",
                1,
            )
            .replacen(
                "\"groups_changed_by\": {}",
                "\"groups_changed_by\": {\"prod\": \"A\"}",
                1,
            ),
            // a forgotten branch with an empty list, and with none
            good.replacen(
                "\"retired_forgotten\": {}",
                "\"retired_forgotten\": {\"old\": {\"group:prod\": {\"K\": []}}}",
                1,
            ),
            good.replacen(
                "\"retired_forgotten\": {}",
                "\"retired_forgotten\": {\"old\": {}}",
                1,
            ),
        ];
        for (i, bytes) in refused.iter().enumerate() {
            assert_ne!(bytes, &good, "vector {i} changed nothing");
            assert!(parse(bytes.as_bytes()).is_err(), "vector {i} was accepted");
        }
        // An unsorted list.
        let mut t = parse(good.as_bytes()).unwrap();
        t.trusted.insert(fp(9));
        let bytes = String::from_utf8(t.to_bytes().unwrap()).unwrap();
        let (a, b) = (fp(1), fp(9));
        let swapped = bytes
            .replacen(&a, "@A@", 1)
            .replacen(&b, &a, 1)
            .replacen("@A@", &b, 1);
        assert!(parse(swapped.as_bytes()).is_err());
    }

    #[test]
    fn a_lost_trust_file_is_refused_while_the_marker_expects_it() {
        with_home(|home, vault| {
            first_trust(vault);
            let (_, trust) = paths(vault);
            let good = std::fs::read(&trust).unwrap();
            let other = parse(&good)
                .map(|mut t| {
                    t.vault_id = OTHER.into();
                    t.to_bytes().unwrap()
                })
                .unwrap();
            for (what, bytes) in [
                ("missing", None),
                ("corrupt", Some(b"{\"v\":1,".to_vec())),
                ("another id", Some(other)),
            ] {
                match &bytes {
                    None => std::fs::remove_file(&trust).unwrap(),
                    Some(b) => std::fs::write(&trust, b).unwrap(),
                }
                let before = snapshot(home);
                let err = read(vault, ID).unwrap_err();
                assert!(err.contains("missing or cannot be read"), "{what}: {err}");
                let err = update(vault, ID, "load", |_| Ok(())).unwrap_err();
                assert!(matches!(err, UpdateError::Refused(_)), "{what}: {err:?}");
                assert!(
                    err.message().contains("Nothing was changed"),
                    "{what}: {err}"
                );
                assert_eq!(before, snapshot(home), "{what}: a refusal changes nothing");
                // A 3.x vault with this id is a downgrade, never the loss rule.
                let err = check_legacy(vault, ID).unwrap_err();
                assert!(err.contains("Refusing a downgrade"), "{what}: {err}");
            }
            std::fs::write(&trust, &good).unwrap();
            assert!(read(vault, ID).unwrap().is_some());
        });
    }

    #[test]
    fn a_trust_file_that_cannot_be_read_keeps_the_marker_in_force() {
        with_home(|home, vault| {
            first_trust(vault);
            let (_, trust) = paths(vault);
            std::fs::remove_file(&trust).unwrap();
            std::fs::create_dir(&trust).unwrap();
            let before = snapshot(home);
            let err = check_legacy(vault, ID).unwrap_err();
            assert!(err.contains("Refusing a downgrade"), "{err}");
            let err = read(vault, ID).unwrap_err();
            assert!(err.contains("missing or cannot be read"), "{err}");
            assert!(is_lost(vault, ID));
            assert!(recover(vault, ID, |_| Ok(())).is_err());
            assert!(trust.is_dir());
            assert_eq!(before, snapshot(home), "a refusal changes nothing");
        });
    }

    #[cfg(unix)]
    #[test]
    fn recovery_refuses_a_trust_file_whose_bytes_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        with_home(|home, vault| {
            first_trust(vault);
            let (pin, trust) = paths(vault);
            std::fs::write(&trust, b"old records").unwrap();
            std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o000)).unwrap();
            if std::fs::read(&trust).is_ok() {
                // Running as root: permissions do not stop the read.
                std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o600)).unwrap();
                return;
            }
            let names = |dir: &Path| -> Vec<String> {
                let mut v: Vec<String> = std::fs::read_dir(dir)
                    .unwrap()
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect();
                v.sort();
                v
            };
            let dir = trust.parent().unwrap().to_path_buf();
            let before = (names(&dir), std::fs::read(&pin).unwrap());
            assert!(is_lost(vault, ID));
            let err = recover(vault, ID, |_| Ok(())).unwrap_err();
            assert!(err.contains(&trust.display().to_string()), "{err}");
            assert!(err.contains("Nothing was changed"), "{err}");
            std::fs::set_permissions(&trust, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                std::fs::read(&trust).unwrap(),
                b"old records",
                "the old bytes are intact"
            );
            assert_eq!(
                before,
                (names(&dir), std::fs::read(&pin).unwrap()),
                "nothing written"
            );
            let _ = home;
        });
    }

    #[cfg(unix)]
    #[test]
    fn reads_refuse_symlinks_fifos_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"12345").unwrap();
        assert_eq!(
            read_regular(&file, 5).unwrap().as_deref(),
            Some(&b"12345"[..])
        );
        assert!(read_regular(&file, 4).is_err(), "over the cap");
        assert_eq!(read_regular(&dir.path().join("none"), 5).unwrap(), None);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(
            read_regular(&link, 5)
                .unwrap_err()
                .to_string()
                .contains("symlink")
        );
        assert!(read_regular(dir.path(), 5).is_err(), "a directory");
        let fifo = dir.path().join("fifo");
        let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(read_regular(&fifo, 5).is_err(), "a FIFO, without blocking");
        // A symlinked trust file is unreadable, never followed.
        with_home(|_, vault| {
            first_trust(vault);
            let (_, trust) = paths(vault);
            let real = trust.with_extension("real");
            std::fs::rename(&trust, &real).unwrap();
            std::os::unix::fs::symlink(&real, &trust).unwrap();
            assert!(
                read(vault, ID)
                    .unwrap_err()
                    .contains("missing or cannot be read")
            );
            assert!(vault_header(&link).is_none());
        });
    }

    type Writer = std::thread::JoinHandle<Result<(), UpdateError>>;

    const DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

    /// Wait until `done` holds, at most [`DEADLINE`]; `what` names it in the
    /// failure.
    fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
        let start = std::time::Instant::now();
        while !done() {
            assert!(start.elapsed() < DEADLINE, "{what} did not happen in 30 s");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Wait up to 30 s for the writer to reach its pause point (`paused` in
    /// `barrier`). A writer that exits first fails the test with its result.
    fn wait_paused(barrier: &Path, writer: Writer) -> Writer {
        wait_for("the writer's pause", || {
            assert!(
                !writer.is_finished() || barrier.join("paused").exists(),
                "the writer exited before its pause point"
            );
            barrier.join("paused").exists()
        });
        writer
    }

    /// Join `writer` within 30 s, with its result.
    fn join(writer: Writer) -> Result<(), UpdateError> {
        wait_for("the writer's end", || writer.is_finished());
        writer.join().expect("the writer panicked")
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    fn commit(dir: &Path) {
        git(
            dir,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "x",
            ],
        );
    }

    /// The git layout a second writer meets after `git init`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Layout {
        /// The same checkout.
        Plain,
        /// A linked worktree.
        Linked,
        /// A linked worktree of a repository made with
        /// `git init --separate-git-dir`, which cannot name the main checkout.
        SeparateGitDir,
        /// A worktree added with `git worktree add --relative-paths`.
        RelativePaths,
    }

    #[test]
    fn writers_before_and_after_git_init_take_the_same_lock() {
        writers_across_git_init(Layout::Plain);
    }

    #[test]
    fn a_linked_worktree_writer_takes_the_lock_of_the_first_checkout() {
        writers_across_git_init(Layout::Linked);
    }

    #[test]
    fn writers_across_a_separate_git_dir_init_keep_both_writers_changes() {
        writers_across_git_init(Layout::SeparateGitDir);
    }

    #[test]
    fn writers_across_a_relative_paths_worktree_keep_both_writers_changes() {
        writers_across_git_init(Layout::RelativePaths);
    }

    /// Make the repository of `vault`'s directory in `layout`, and return the
    /// vault path a second writer uses: the same one, or the vault's path in
    /// a linked worktree.
    fn make_layout(home: &Path, vault: &str, layout: Layout) -> String {
        let work = home.join("work");
        let sep = home.join("sep");
        let second = home.join("second");
        if layout == Layout::SeparateGitDir {
            git(
                &work,
                &["init", "-q", "--separate-git-dir", sep.to_str().unwrap()],
            );
        } else {
            git(&work, &["init", "-q"]);
        }
        if layout == Layout::Plain {
            return vault.to_string();
        }
        commit(&work);
        let mut add = vec!["worktree", "add", "-q"];
        if layout == Layout::RelativePaths {
            add.push("--relative-paths");
        }
        add.push(second.to_str().unwrap());
        git(&work, &add);
        second.join(".murk").to_string_lossy().into_owned()
    }

    /// The trust facts of `r`, without where its file sits (`repo_dir` and
    /// `path` change when the records move to the repository's pin).
    impl PqTrust {
        /// `r` with its lists in the order the file writes them.
        fn from_bytes_sorted(r: &PqTrust) -> PqTrust {
            parse(&r.to_bytes().unwrap()).unwrap()
        }
    }

    fn facts(r: &PqTrust) -> PqTrust {
        PqTrust {
            seq: 0,
            places: Vec::new(),
            accepted_heads: Vec::new(),
            ..r.clone()
        }
    }

    /// Two writers of one vault never lose each other's records across
    /// `git init`. Writer 1 locks before it and pauses holding its lock;
    /// the repository is made in `layout`, and writer 2 starts from it,
    /// records a trusted key, a pair, an epoch and a removal and, before it
    /// writes, waits until writer 1 has finished or is attempting the lock
    /// again (the attempt barrier). Writer 1 then resumes and raises the
    /// mark, so it writes last.
    ///
    /// In every layout the records that apply must be exactly what writer 2
    /// wrote plus writer 1's mark, and writer 2 must have started from the
    /// records written before `git init`: the trust file is the vault id's,
    /// whatever the layout.
    fn writers_across_git_init(layout: Layout) {
        with_home(|home, vault| {
            first_trust(vault);
            let before = read(vault, ID).unwrap().unwrap();
            let pause = tempfile::tempdir().unwrap();
            let attempts = tempfile::tempdir().unwrap();
            let (pause_dir, attempt_dir) =
                (pause.path().to_path_buf(), attempts.path().to_path_buf());
            unsafe { std::env::set_var("MURK_TEST_PAUSE_AFTER_LOCK", &pause_dir) };
            unsafe { std::env::set_var("MURK_TEST_LOCK_ATTEMPTS", &attempt_dir) };
            let attempt = move |n: u32| attempt_dir.join(format!("attempt-{n}")).exists();
            let finished1 = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (v, flag) = (vault.to_string(), finished1.clone());
            let writer1 = std::thread::spawn(move || {
                let out = update(&v, ID, "load", |t| {
                    t.generation = t.generation.max(2);
                    Ok(())
                });
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                out
            });
            let writer1 = wait_paused(&pause_dir, writer1);
            let vault2 = make_layout(home, vault, layout);
            let flag = finished1.clone();
            let wrote2 = std::sync::Arc::new(std::sync::Mutex::new(None::<PqTrust>));
            let keep = wrote2.clone();
            let writer2 = std::thread::spawn(move || {
                update(&vault2, ID, "load", |t| {
                    t.trusted.insert(fp(8));
                    t.ever_trusted.insert(fp(8));
                    t.record_pair(&fp(8), &fp(9), Some(&fp(1)))?;
                    t.epochs.push(EpochRecord {
                        audience: "shared".into(),
                        epoch: "ab".repeat(16),
                        members_sha256: "cd".repeat(32),
                        key_sha256: "ef".repeat(32),
                        current: true,
                        replaced: false,
                    });
                    t.record_removal(&fp(7), 3);
                    *keep.lock().unwrap() = Some((**t).clone());
                    wait_for("writer 1's end or its next lock attempt", || {
                        flag.load(std::sync::atomic::Ordering::SeqCst) || attempt(3)
                    });
                    Ok(())
                })
            });
            let attempts_dir = attempts.path().to_path_buf();
            wait_for("writer 2's lock attempt", || {
                attempts_dir.join("attempt-2").exists()
            });
            std::fs::write(pause_dir.join("resume"), b"").unwrap();
            let (out1, out2) = (join(writer1), join(writer2));
            unsafe { std::env::remove_var("MURK_TEST_PAUSE_AFTER_LOCK") };
            unsafe { std::env::remove_var("MURK_TEST_LOCK_ATTEMPTS") };
            out1.unwrap();
            out2.unwrap();
            let records = read(vault, ID).unwrap().unwrap();
            assert!(
                records.is_removed(&fp(7)),
                "{layout:?}: writer 2's removal is kept"
            );
            assert_eq!(records.generation, 2, "{layout:?}: writer 1's mark is kept");
            let mut expected = wrote2.lock().unwrap().take().expect("writer 2 recorded");
            expected.generation = expected.generation.max(2);
            assert_eq!(
                facts(&PqTrust::from_bytes_sorted(&records)),
                facts(&PqTrust::from_bytes_sorted(&expected)),
                "{layout:?}: every record writer 2 wrote is kept, plus writer 1's mark"
            );
            {
                let mut seen = before.clone();
                seen.trusted.extend([fp(8)]);
                assert!(
                    records.trusted.is_superset(&seen.trusted)
                        && before.pairs.iter().all(|p| records.pairs.contains(p)),
                    "{layout:?}: the records written before git init are kept"
                );
            }
        });
    }

    /// A layout change after a writer's coverage check never moves its
    /// write to a pin it does not hold. Writer 1 passes the check before
    /// `git init` and pauses; a separate-git-dir repository (or a
    /// `--relative-paths` worktree) is made, and writer 2 in the linked
    /// worktree, whose locks are disjoint from writer 1's, reads and then
    /// waits until writer 1 has finished. Writer 1 must write only the file
    /// it verified, so writer 2's write cannot overwrite it: writer 1's mark
    /// and writer 2's removal are both on disk afterwards.
    fn write_after_check(layout: Layout) {
        with_home(|home, vault| {
            first_trust(vault);
            let before = read(vault, ID).unwrap().unwrap();
            let pause = tempfile::tempdir().unwrap();
            let attempts = tempfile::tempdir().unwrap();
            let pause_dir = pause.path().to_path_buf();
            let attempt_dir = attempts.path().to_path_buf();
            unsafe { std::env::set_var("MURK_TEST_PAUSE_AFTER_CHECK", &pause_dir) };
            unsafe { std::env::set_var("MURK_TEST_LOCK_ATTEMPTS", &attempt_dir) };
            let v = vault.to_string();
            let writer1 = std::thread::spawn(move || {
                update(&v, ID, "load", |t| {
                    t.generation = t.generation.max(2);
                    Ok(())
                })
            });
            let writer1 = wait_paused(&pause_dir, writer1);
            let vault2 = make_layout(home, vault, layout);
            let writer2 = std::thread::spawn(move || {
                update(&vault2, ID, "load", |t| {
                    t.record_removal(&fp(7), 3);
                    Ok(())
                })
            });
            // Writer 2 is waiting for the lock set writer 1 holds: the
            // vault id lock is in both, whatever the layout.
            wait_for("writer 2's lock attempt", || {
                attempt_dir.join("attempt-2").exists()
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            assert!(
                !writer2.is_finished(),
                "{layout:?}: writer 2 ran while writer 1 held the vault id lock"
            );
            std::fs::write(pause_dir.join("resume"), b"").unwrap();
            let (out1, out2) = (join(writer1), join(writer2));
            unsafe { std::env::remove_var("MURK_TEST_PAUSE_AFTER_CHECK") };
            unsafe { std::env::remove_var("MURK_TEST_LOCK_ATTEMPTS") };
            out1.unwrap();
            out2.unwrap();
            let r = read(vault, ID).unwrap().unwrap();
            assert!(r.is_removed(&fp(7)), "{layout:?}: writer 2's removal");
            assert_eq!(r.generation, 2, "{layout:?}: writer 1's mark");
            assert!(
                before.pairs.iter().all(|p| r.pairs.contains(p)) && r.trusted.contains(&fp(1)),
                "{layout:?}: the records from before git init are kept"
            );
        });
    }

    #[test]
    fn a_separate_git_dir_init_after_the_lock_check_moves_no_write() {
        write_after_check(Layout::SeparateGitDir);
    }

    #[test]
    fn a_relative_paths_worktree_after_the_lock_check_moves_no_write() {
        write_after_check(Layout::RelativePaths);
    }

    /// When the candidates move at every attempt, the writer refuses after
    /// its last attempt and writes nothing.
    #[test]
    fn a_writer_whose_candidates_keep_moving_writes_nothing() {
        with_home(|home, vault| {
            first_trust(vault);
            let before = snapshot(home);
            unsafe { std::env::set_var("MURK_TEST_CANDIDATES_MOVE", "1") };
            let out = update(vault, ID, "load", |t| {
                t.generation = 9;
                Ok(())
            });
            unsafe { std::env::remove_var("MURK_TEST_CANDIDATES_MOVE") };
            let err = out.unwrap_err();
            assert!(matches!(err, UpdateError::Unlocked(_)), "{err:?}");
            assert!(err.message().contains("Nothing was written"), "{err}");
            let after: BTreeMap<_, _> = snapshot(home)
                .into_iter()
                .filter(|(n, _)| Path::new(n).extension().is_none_or(|e| e != "lock"))
                .collect();
            let before: BTreeMap<_, _> = before
                .into_iter()
                .filter(|(n, _)| Path::new(n).extension().is_none_or(|e| e != "lock"))
                .collect();
            assert_eq!(before, after, "the trust file and the pin are unchanged");
        });
    }

    /// A writer that chose its trust file before `git init` and waited for
    /// the lock chooses again under it: it never overwrites the removal that
    /// a writer after `git init` recorded at the repository's pin meanwhile.
    #[test]
    fn a_writer_that_waited_for_the_lock_keeps_the_records_written_meanwhile() {
        with_home(|home, vault| {
            first_trust(vault);
            let barrier = tempfile::tempdir().unwrap();
            let barrier_path = barrier.path().to_path_buf();
            unsafe { std::env::set_var("MURK_TEST_PAUSE_BEFORE_LOCK", &barrier_path) };
            let v = vault.to_string();
            let writer1 = std::thread::spawn(move || {
                update(&v, ID, "load", |t| {
                    t.generation = t.generation.max(2);
                    Ok(())
                })
            });
            let writer1 = wait_paused(&barrier_path, writer1);
            let git = std::process::Command::new("git")
                .args(["init", "-q"])
                .current_dir(home.join("work"))
                .output()
                .unwrap();
            assert!(git.status.success());
            update(vault, ID, "load", |t| {
                t.record_removal(&fp(7), 3);
                Ok(())
            })
            .unwrap();
            let first = trust_file(ID).unwrap();
            assert!(read(vault, ID).unwrap().unwrap().is_removed(&fp(7)));
            std::fs::write(barrier_path.join("resume"), b"").unwrap();
            let out = join(writer1);
            unsafe { std::env::remove_var("MURK_TEST_PAUSE_BEFORE_LOCK") };
            out.unwrap();
            let records = parse(&std::fs::read(&first).unwrap()).unwrap();
            assert!(records.is_removed(&fp(7)), "the removal survives writer 1");
            assert_eq!(records.generation, 2, "writer 1's change is on top of it");
            assert!(read(vault, ID).unwrap().unwrap().is_removed(&fp(7)));
        });
    }

    #[test]
    fn kinds_never_switch() {
        with_home(|_, vault| {
            let (pin, trust) = paths(vault);
            std::fs::create_dir_all(pin.parent().unwrap()).unwrap();
            // A 3.x pin (no marker, no key at all) for the id.
            let legacy = TrustPin {
                v: pins::PIN_VERSION,
                vault_id: ID.into(),
                ..TrustPin::default()
            };
            std::fs::write(&pin, serde_json::to_vec(&legacy).unwrap()).unwrap();
            assert_eq!(check_legacy(vault, ID), Ok(()));
            let err = read(vault, ID).unwrap_err();
            assert!(
                err.contains("murk init --pq") && err.contains(&pin.display().to_string()),
                "{err}"
            );
            // An unreadable trust file next to that pin: no 4.0 evidence, so
            // the kind is still 3.x, and the 3.x vault only warns.
            std::fs::write(&trust, b"not json").unwrap();
            assert!(read(vault, ID).unwrap_err().contains("murk init --pq"));
            assert_eq!(check_legacy(vault, ID), Ok(()));
            // A trust file that names the id makes it 4.0 whatever the pin says.
            std::fs::write(&trust, PqTrust::fresh(ID).to_bytes().unwrap()).unwrap();
            assert!(read(vault, ID).unwrap().is_some());
            assert!(
                check_legacy(vault, ID)
                    .unwrap_err()
                    .contains("Refusing a downgrade")
            );
            // A trust file of another id is ignored for a 3.x vault.
            std::fs::write(&trust, PqTrust::fresh(OTHER).to_bytes().unwrap()).unwrap();
            assert_eq!(check_legacy(vault, ID), Ok(()));
        });
    }

    #[test]
    fn a_trust_file_applies_with_the_pin_missing_and_the_next_write_restores_the_marker() {
        with_home(|_, vault| {
            first_trust(vault);
            let (pin, _) = paths(vault);
            update(vault, ID, "load", |t| {
                t.pending_removals.push(PendingRemoval {
                    key: fp(7),
                    generation: 4,
                    path: vault.into(),
                });
                Ok(())
            })
            .unwrap();
            update(vault, ID, "load", |t| {
                assert!(!t.pending_removals.is_empty(), "a load never completes it");
                Ok(())
            })
            .unwrap();
            std::fs::remove_file(&pin).unwrap();
            let records = read(vault, ID).unwrap().unwrap();
            assert!(records.is_removed(&fp(7)), "a pending removal counts");
            assert!(!pin.exists(), "a read writes nothing");
            update(vault, ID, "trust", |t| {
                assert!(!t.is_fresh());
                assert!(t.removed.iter().any(|r| r.key == fp(7) && r.at == 4));
                assert!(t.pending_removals.is_empty(), "a write completes it");
                Ok(())
            })
            .unwrap();
            assert!(pin.exists(), "the marker is back");
        });
    }

    #[test]
    fn every_write_is_refused_without_writable_records() {
        with_home(|home, vault| {
            unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
            let err = update(vault, ID, "trust", |_| Ok(())).unwrap_err();
            unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
            assert!(matches!(err, UpdateError::Unlocked(_)), "{err:?}");
            let err = err.message();
            assert!(
                err.contains("cannot write a post-quantum vault here"),
                "{err}"
            );
            assert!(err.contains("MURK_NO_SIGNER_PIN"), "{err}");
            assert!(snapshot(home).is_empty());

            // No home directory: murk falls back from HOME to USERPROFILE
            // (Windows), so both go.
            let profile = std::env::var_os("USERPROFILE");
            unsafe { std::env::remove_var("HOME") };
            unsafe { std::env::remove_var("USERPROFILE") };
            let err = write_guard(vault).unwrap_err();
            unsafe { std::env::set_var("HOME", home) };
            if let Some(profile) = profile {
                unsafe { std::env::set_var("USERPROFILE", profile) };
            }
            assert!(err.contains("needs this machine's trust records"), "{err}");

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let config = home.join(".config");
                std::fs::create_dir_all(&config).unwrap();
                std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o500)).unwrap();
                let writable = pins::dir_writable(&config);
                let out = update(vault, ID, "trust", |_| Ok(()));
                std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
                if !writable {
                    let err = out.unwrap_err();
                    assert!(matches!(err, UpdateError::Unlocked(_)), "{err:?}");
                    assert!(err.message().contains("read-only"), "{err}");
                    assert!(snapshot(home).is_empty());
                }
            }
        });
    }

    #[test]
    fn recovery_keeps_the_old_bytes_and_never_overwrites_a_kept_copy() {
        with_home(|_, vault| {
            first_trust(vault);
            let (_, trust) = paths(vault);
            let dir = trust.parent().unwrap().to_path_buf();
            let bad_names = || -> Vec<String> {
                let mut v: Vec<String> = std::fs::read_dir(&dir)
                    .unwrap()
                    .flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.contains(".json.bad-"))
                    .collect();
                v.sort();
                v
            };
            for round in 0..3u8 {
                let broken = format!("broken {round}");
                std::fs::write(&trust, &broken).unwrap();
                assert!(is_lost(vault, ID));
                recover(vault, ID, |t| {
                    assert!(
                        t.removed.is_empty() && t.pairs.is_empty(),
                        "nothing read back"
                    );
                    t.trusted.insert(fp(1));
                    t.ever_trusted.insert(fp(1));
                    Ok(())
                })
                .unwrap();
                assert!(read(vault, ID).unwrap().is_some());
                let names = bad_names();
                assert!(
                    names
                        .iter()
                        .any(|n| std::fs::read(dir.join(n)).unwrap() == broken.as_bytes()),
                    "round {round}: the old bytes are kept: {names:?}"
                );
                assert_eq!(names.len(), usize::from(round) + 1, "{names:?}");
            }
            assert!(
                recover(vault, ID, |_| Ok(())).is_err(),
                "readable records are not lost"
            );
        });
    }

    #[test]
    fn a_legacy_vault_leaves_damaged_post_quantum_files_in_place() {
        with_home(|home, vault| {
            let (_, trust) = paths(vault);
            std::fs::create_dir_all(trust.parent().unwrap()).unwrap();
            std::fs::write(&trust, b"garbage").unwrap();
            std::fs::write(witness_path(), b"also garbage").unwrap();
            let before = snapshot(home);
            assert_eq!(check_legacy(vault, ID), Ok(()));
            assert_eq!(before, snapshot(home), "nothing moved or removed");
            // A valid witness for its id is 4.0 evidence: a downgrade.
            std::fs::write(witness_path(), witness_bytes(ID).unwrap()).unwrap();
            assert!(
                check_legacy(vault, ID)
                    .unwrap_err()
                    .contains("Refusing a downgrade")
            );
            // A witness of another id is no evidence.
            std::fs::write(witness_path(), witness_bytes(OTHER).unwrap()).unwrap();
            assert_eq!(check_legacy(vault, ID), Ok(()));
            // An id that is not 32 lowercase hex names no file at all.
            assert!(trust_file(&ID.to_uppercase()).is_none());
            assert!(trust_file("abc").is_none());
        });
    }

    /// The witness alone keeps the loss state at every place: with the trust
    /// file deleted, a place with no marker is refused too, never fresh.
    #[test]
    fn the_witness_refuses_every_place_when_the_trust_file_is_lost() {
        with_home(|home, vault| {
            first_trust(vault);
            let (_, trust) = paths(vault);
            std::fs::remove_file(&trust).unwrap();
            let other = home.join("elsewhere").join("copy.murk");
            std::fs::create_dir_all(other.parent().unwrap()).unwrap();
            let other = other.to_str().unwrap();
            let err = read(other, ID).unwrap_err();
            assert!(err.contains("missing or cannot be read"), "{err}");
            // With the witness deleted too, only the marked place refuses.
            std::fs::remove_file(witness_path()).unwrap();
            assert!(read(vault, ID).is_err());
            assert_eq!(
                read(other, ID).unwrap(),
                None,
                "a place with no marker is fresh"
            );
        });
    }

    /// One trust file for the id: a write at another place reads and
    /// writes the same file and adds its place.
    #[test]
    fn every_place_of_a_vault_id_shares_one_trust_file() {
        with_home(|home, vault| {
            first_trust(vault);
            let other = home.join("clone").join(".murk");
            std::fs::create_dir_all(other.parent().unwrap()).unwrap();
            let other = other.to_str().unwrap();
            update(other, ID, "load", |t| {
                assert!(!t.is_fresh());
                t.record_removal(&fp(7), 2);
                Ok(())
            })
            .unwrap();
            let r = read(vault, ID).unwrap().unwrap();
            assert!(r.is_removed(&fp(7)));
            assert_eq!(r.places.len(), 2);
            assert!(r.lists(&Place::of(other)) && r.lists(&Place::of(vault)));
            let files: Vec<String> = snapshot(home)
                .into_keys()
                .filter(|n| n.contains(".json") && n.starts_with("pq-"))
                .collect();
            assert_eq!(files, vec![format!("pq-{ID}.json")]);
        });
    }

    #[test]
    fn places_and_heads_keep_the_newest_past_their_caps() {
        eprintln!("ROW PQ-T-places:caps DECISIVE");
        let mut t = PqTrust::fresh(ID);
        for i in 0..70 {
            t.touch(
                Some(&Place {
                    repo: None,
                    path: format!("/p/{i:03}"),
                }),
                &[format!("{i:032x}")],
            );
        }
        assert_eq!(t.places.len(), 64);
        assert!(!t.lists(&Place {
            repo: None,
            path: "/p/005".into()
        }));
        assert!(t.lists(&Place {
            repo: None,
            path: "/p/006".into()
        }));
        assert_eq!(t.seq, 70);
        assert!(parse(&t.to_bytes().unwrap()).is_ok());
        for i in 0..1100u32 {
            t.touch(None, &[format!("{i:032x}")]);
        }
        assert_eq!(t.accepted_heads.len(), 1024);
        assert!(!t.accepted(&format!("{:032x}", 75)));
        assert!(t.accepted(&format!("{:032x}", 1099)));
        // One write touching several: equal seq, the first in canonical
        // order dropped.
        let mut t = PqTrust::fresh(ID);
        let forks: Vec<String> = (0..1025u32).map(|i| format!("{i:032x}")).collect();
        t.touch(None, &forks);
        assert_eq!(t.accepted_heads.len(), 1024);
        assert!(!t.accepted(&format!("{:032x}", 0)));
    }

    #[test]
    fn a_pinned_pair_is_never_replaced_and_the_flag_is_kept() {
        let mut t = PqTrust::fresh(ID);
        t.record_pair(&fp(1), &fp(2), Some(&fp(9))).unwrap();
        t.pairs[0].verified = true;
        t.record_pair(&fp(1), &fp(2), None).unwrap();
        assert_eq!(
            t.pairs[0].added_by, None,
            "independent confirmation upgrades"
        );
        assert!(t.pairs[0].verified, "the stored flag is kept");
        assert!(t.record_pair(&fp(1), &fp(3), None).is_err());
        assert!(t.record_pair(&fp(4), &fp(2), None).is_err());
        assert_eq!(t.pairs.len(), 1);
    }

    /// Row PQ-T-places:ids. A vault id that is not 32 lowercase hex names
    /// no `pq-` file, an uppercase id is not mapped to its lowercase one,
    /// and a dev-build `<hash>.pq.json` is ignored.
    #[test]
    fn row_pq_t_places_ids() {
        with_home(|home, vault| {
            first_trust(vault);
            let dir = paths(vault).0.parent().unwrap().to_path_buf();
            let dev = dir.join("0123456789abcdef.pq.json");
            std::fs::write(&dev, PqTrust::fresh(ID).to_bytes().unwrap()).unwrap();
            let before = snapshot(home);
            eprintln!("ROW PQ-T-places:ids DECISIVE");
            for id in [
                ID.to_uppercase(),
                format!("{}g", &ID[..31]),
                ID[..30].to_string(),
                "../../x".into(),
            ] {
                assert!(!names_files(&id), "{id} names files");
                assert!(trust_file(&id).is_none() && witness_file(&id).is_none());
                assert!(lineage_file(&id).is_none());
            }
            // The uppercase id reads nothing of the lowercase id's records.
            let upper = ID.to_uppercase();
            assert!(!matches!(read(vault, &upper), Ok(Some(_))));
            assert_eq!(snapshot(home), before, "reading other ids wrote nothing");
            // A dev-build file never counts: the vault id's own file holds.
            let other = "fedcba9876543210fedcba9876543210";
            std::fs::remove_file(trust_file(ID).unwrap()).unwrap();
            std::fs::remove_file(witness_file(ID).unwrap()).unwrap();
            std::fs::remove_file(paths(vault).0).unwrap();
            assert!(
                read(vault, ID).unwrap().is_none(),
                "the dev-build file is ignored"
            );
            assert!(read(vault, other).unwrap().is_none());
        });
    }

    /// Row PQ-T-places:lineage-cache. A cached failure applies only to its
    /// exact key (a new accepted head changes `heads_sha256`, so it stops
    /// applying); a garbage cache is ignored and rewritten by the next
    /// failure; no cache is written under `MURK_NO_SIGNER_PIN`; a repeated
    /// key moves to the newest entry, and the oldest go past 64 entries.
    #[test]
    fn row_pq_t_places_lineage_cache() {
        with_home(|_, vault| {
            first_trust(vault);
            let key = |n: u32, heads: &str| LineageKey {
                repo: "/r/.git".into(),
                path: ".murk".into(),
                head: format!("{n:040x}"),
                file_sha256: "f".repeat(64),
                heads_sha256: heads.repeat(64),
            };
            let cache = lineage_file(ID).unwrap();
            eprintln!("ROW PQ-T-places:lineage-cache DECISIVE");
            unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
            cache_lineage_failure(vault, ID, key(1, "a"));
            unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
            assert!(!cache.exists(), "no cache under MURK_NO_SIGNER_PIN");
            std::fs::write(&cache, b"not json").unwrap();
            assert!(
                !lineage_failed(ID, &key(1, "a")),
                "a garbage cache is ignored"
            );
            cache_lineage_failure(vault, ID, key(1, "a"));
            assert!(
                lineage_failed(ID, &key(1, "a")),
                "the garbage cache was rewritten"
            );
            assert!(
                !lineage_failed(ID, &key(1, "b")),
                "a new accepted head stops the entry applying"
            );
            for n in 2..=70 {
                cache_lineage_failure(vault, ID, key(n, "a"));
            }
            cache_lineage_failure(vault, ID, key(7, "a"));
            let held = lineage_cache(ID);
            assert_eq!(held.len(), 64);
            assert_eq!(
                held.last(),
                Some(&key(7, "a")),
                "a repeated key moves to the newest"
            );
            assert!(
                !lineage_failed(ID, &key(1, "a")),
                "the oldest entries are dropped"
            );
            assert!(std::fs::metadata(&cache).unwrap().len() <= 64 * 1024);
            // Long keys: the oldest go until the file fits in 64 KiB.
            let long = |n: u32| LineageKey {
                repo: format!("/{}/{n}/.git", "r".repeat(3000)),
                ..key(n, "a")
            };
            for n in 100..140 {
                cache_lineage_failure(vault, ID, long(n));
            }
            let held = lineage_cache(ID);
            assert!(
                held.len() < 40,
                "entries were dropped to fit: {}",
                held.len()
            );
            assert_eq!(held.last(), Some(&long(139)), "the newest stays");
            assert!(std::fs::metadata(&cache).unwrap().len() <= 64 * 1024);
        });
    }
}
