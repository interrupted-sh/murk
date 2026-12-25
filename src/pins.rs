// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The local trust pin: what this machine last accepted for a vault.
//!
//! A vault carries its own recipient list, so "signed by a recipient" proves
//! nothing against someone who can write the file: they list their own key and
//! sign with it. Trust has to be anchored outside the repo. The pin is that
//! anchor — a per-vault record under `~/.config/murk/signer-pins/` holding:
//!
//! - `trusted`: the keys allowed to sign the next version (the non-grant
//!   recipients of the last vault this machine accepted);
//! - `grants`: every agent-grant key ever seen, which never count as signers;
//! - `groups`: group membership as last accepted, so a membership change by a
//!   non-member is refused;
//! - `vault_id` and `generation`: the vault's identity and the highest save
//!   counter accepted, so another vault's file or an older revision is refused;
//! - `was_signed`: whether a signed version was ever accepted, so a stripped
//!   signature is refused;
//! - `signers`: confirmed verifying keys of age signers, and `added_by`: for
//!   an entry pinned on another signer's word, that signer — the entry stops
//!   counting once they are removed;
//! - `removed`: keys removed from the vault, with the generation they were
//!   removed at, so an older revision cannot bring them back;
//! - `head` and `branch_heads`: fingerprints of the vaults accepted at the
//!   marks, so a different vault with the same counter is seen as a fork;
//! - `accepted_pre_upgrade`: per branch, the murk 0.13 file the user accepted
//!   there with `murk trust` once this machine had seen the vault in 0.14
//!   form, so that copy, and only it, may be written (upgraded) there.
//!
//! Fields new in this release live in a sidecar file next to the pin (see
//! [`Sidecar`]), which murk 0.15 never opens.
//!
//! The pin is written only by an accepted load, an explicit `murk trust`, or
//! this machine's own save — never from an unverified vault. See
//! [`crate::trust`] for the rules applied against it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Format version of a trust pin. Pins without it (murk ≤ 0.13 trust-on-first-
/// use registry pins) carry no trust decision; only their `was_signed` bit is
/// kept.
pub const PIN_VERSION: u32 = 2;

/// What this machine last accepted for one vault. See the module docs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustPin {
    #[serde(default)]
    pub v: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vault_id: String,
    #[serde(default)]
    pub generation: u64,
    /// Highest counter accepted per git branch. The rollback check compares
    /// with the branch the vault is checked out on, so moving to an older
    /// branch is not a rollback but a branch going backwards is. `generation`
    /// is the highest overall, used for vaults outside a repository and to
    /// number the next save.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub branches: BTreeMap<String, u64>,
    /// Every key that was ever a trusted signer here. A historical revision
    /// (`murk diff` against a git ref) verifies if its signer is in this set,
    /// so a teammate revoked since still verifies for their old revisions.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ever_trusted: BTreeSet<String>,
    /// Canonical recipient keys (see [`crate::recipients::canonical_recipient`])
    /// trusted to sign this vault.
    #[serde(default)]
    pub trusted: BTreeSet<String>,
    /// Canonical keys of every agent grant seen on an accepted version.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub grants: BTreeSet<String>,
    /// Group name → canonical member keys, as last accepted.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, BTreeSet<String>>,
    /// Canonical pubkey → base64 verifying key of an age signer.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub signers: BTreeMap<String, String>,
    /// For a `signers` entry this machine pinned from a signer registry on
    /// another signer's word: canonical recipient → that signer. The entry
    /// counts only while that signer may vouch for it (see
    /// [`TrustPin::believed_keys`]). An entry without one was confirmed
    /// here: with `murk trust`, or as this machine's own key.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub added_by: BTreeMap<String, String>,
    /// Keys an accepted vault removed: canonical key → the generation of the
    /// vault that removed it. Where the removal applies (see `removed_on`), a
    /// vault listing the key, at any generation, or signed by it, is refused.
    /// Only this machine's own save that adds the key again (`circle
    /// authorize`) or `murk trust --re-add` takes it out: a load never does.
    /// The sidecar keeps a copy (see [`Sidecar::removals`]), so a murk 0.15
    /// component that clears an entry here does not undo it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub removed: BTreeMap<String, u64>,
    /// The branches whose accepted history contains each removal: the branch
    /// it was made or accepted on, and every branch where an accepted vault at
    /// or after the removal no longer lists the key. A removal also applies
    /// on a branch whose git history holds it (see
    /// [`crate::trust::removal_applies`]), outside git, on a detached HEAD
    /// and on a branch this machine has no mark for (unless the vault is
    /// from before the removal, see `removed_at_commit`); a key in `removed`
    /// with no entry here applies everywhere.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub removed_on: BTreeMap<String, BTreeSet<String>>,
    /// The commit checked out when this machine made or accepted each
    /// removal: canonical key → full commit id. A vault the key signed, or
    /// one listing it on a branch the removal has not reached, counts as
    /// from before the removal only when git shows its commit is this one or
    /// an ancestor of it and the vault file is as committed there. A removal
    /// with no entry here (outside git, or recorded by an older murk) has no
    /// such exception.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub removed_at_commit: BTreeMap<String, String>,
    /// Fingerprint ([`crate::trust::vault_fingerprint`]) of the vault accepted
    /// at `generation`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub head: String,
    /// Fingerprint of the vault accepted at each branch's mark.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub branch_heads: BTreeMap<String, String>,
    /// Branch → fingerprint ([`crate::trust::pre_upgrade_fingerprint`]) of
    /// the murk 0.13 file `murk trust` accepted there (`""` outside git).
    /// Once this machine has seen the vault in 0.14 form, a 0.13 file that
    /// loads as history is read-only: a save or keyed merge over it is
    /// refused unless it is the copy recorded here for the branch. A pin
    /// written by murk 0.14.0 has no such entries, which refuses those writes
    /// until `murk trust`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub accepted_pre_upgrade: BTreeMap<String, String>,
    /// Whether a signed version of this vault was ever accepted here.
    #[serde(default)]
    pub was_signed: bool,
    /// The fields kept in the sidecar file (see [`Sidecar`]), never in the
    /// pin file.
    #[serde(skip)]
    pub sidecar: Sidecar,
}

/// Format version of a sidecar file.
pub const SIDECAR_VERSION: u32 = 1;

/// Pin fields newer than murk 0.15.2. They live in a sidecar file next to
/// the pin, `<hash>.lineage.json`, which murk 0.15.2 and older never open: a
/// murk 0.15.0–0.15.2 component that shares `HOME` and rewrites the pin (a
/// binding, or an older `murk` on `PATH`) drops the fields it does not know,
/// so they cannot live in the pin file. murk 0.15.3–0.15.5 read the sidecar
/// and drop its fields they do not know when they rewrite it. murk reads and writes the sidecar with the pin, under the
/// pin's lock, the sidecar first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sidecar {
    #[serde(default)]
    pub v: u32,
    /// The pin's vault id when this release last wrote the sidecar. When it
    /// differs from the pin's, an older murk accepted another vault at this
    /// path, and murk drops the sidecar.
    #[serde(default)]
    pub vault_id: String,
    /// The repository's common git directory. Empty outside git.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo_dir: String,
    /// This pin's vault path in the checkout, `/`-separated. Empty outside
    /// git.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Paths the user named with `murk trust --shares-identity-with` as
    /// holding this vault's id too. murk refuses each of them on this
    /// machine.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub identity_siblings: BTreeSet<String>,
    /// Groups an accepted vault deleted: group name → canonical members when
    /// it was deleted. A vault that creates the group again is judged as a
    /// change from these members.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub deleted_groups: BTreeMap<String, BTreeSet<String>>,
    /// A copy of the pin's removal records: canonical key → its entries in
    /// `removed`, `removed_on` and `removed_at_commit`. Every pin write
    /// copies them here, and so does every read that finds a record the
    /// sidecar lacks. A read lays them over the pin file (see [`read`]), so a
    /// murk 0.15 component that clears a record in the pin file does not
    /// undo it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub removals: BTreeMap<String, RemovalRecord>,
    /// Every revoked grant set (see [`crate::types::Meta::revoked_grants`])
    /// this machine accepted for the vault on a current load, an own save or
    /// `murk trust`: canonical grant key → revocation ids. A save writes them
    /// back, so a murk 0.15 save that dropped the vault's set does not undo
    /// a revocation here.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub revoked_grants_seen: crate::types::RevokedGrants,
    /// The revocation ids the user re-admitted with `murk trust --re-add`:
    /// canonical grant key → the ids that command showed. Only those ids
    /// stop counting; a later revocation of the key has a new id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub readmitted_grants: crate::types::RevokedGrants,
    /// Where this machine saw each grant live: canonical grant key → branch
    /// (`""` outside git) → the commit checked out at the latest current
    /// load, own save or `murk trust` that held the key's grant record (`""`
    /// with no commit). A save on that branch, on related history, that no
    /// longer holds the record gives the key a revocation id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grants_live_on: BTreeMap<String, BTreeMap<String, String>>,
    /// The canonical recipients of the vault this machine accepted at each
    /// branch's mark (see [`TrustPin::branches`]). A load that is the next
    /// state of its branch but not above every counter this machine accepted
    /// records as removed only the trusted keys this set listed and the vault
    /// no longer does (see [`crate::trust::accepted_pin`]), so a key added
    /// on another branch that has not reached this one is not taken for a
    /// removal. Kept here and not in the pin file, so a murk 0.15 component
    /// that rewrites the pin does not drop it.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub members_at_mark: BTreeMap<String, BTreeSet<String>>,
    /// The group values of the vault this machine accepted at each mark:
    /// branch (`""` for the overall mark) → the digests of its grouped
    /// values and of the recording key's own personal values (see
    /// [`GroupValues`]). A load and a keyed merge judge a changed group value
    /// against it (see [`crate::values`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_values: BTreeMap<String, GroupValues>,
    /// Group name → the generation of the accepted vault that last created,
    /// changed or deleted the group's membership. A merge credits a change to
    /// a group only to a side numbered above it (see
    /// [`crate::trust::unvouched_group_change`]). A group the pin holds with
    /// no entry reads as the pin's `generation`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups_changed_at: BTreeMap<String, u64>,
    /// Group name → canonical member → the last change to that member's
    /// place in the group this machine accepted. A merge result, or a save
    /// that only carries it, may not reverse it (see
    /// [`crate::trust::reversed_membership`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_members_seen: BTreeMap<String, BTreeMap<String, MemberSeen>>,
}

/// A change to a member's place in a group that this machine accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberSeen {
    /// Whether the change put the member in the group (`true`) or took them
    /// out of it (`false`).
    pub in_group: bool,
    /// The generation of the vault the change was accepted with.
    pub at: u64,
    /// The branch it was accepted on; empty outside git or at a detached
    /// HEAD.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub on: String,
}

/// The group values of one accepted vault (see [`Sidecar::group_values`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupValues {
    /// The generation of the vault the digests come from.
    pub generation: u64,
    /// Group → key → digest of the grouped ciphertext.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, BTreeMap<String, String>>,
    /// Canonical recipient → key → digest of their personal value of a key
    /// that also holds a grouped value (the recording key's only).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub me: BTreeMap<String, BTreeMap<String, String>>,
    /// Group → key → the digests this record replaced for that slot, oldest
    /// first, at most [`RETIRED_PER_SLOT`]. A vault holding one of them is
    /// refused (see [`crate::values`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub retired: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    /// As `retired`, for the personal values in `me`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub retired_me: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

/// The most replaced digests a value record keeps for one slot. Past it the
/// oldest is dropped, and a vault holding that value is judged as any other
/// change again.
pub const RETIRED_PER_SLOT: usize = 256;

impl Sidecar {
    /// Whether the sidecar records any trust state: a field past its
    /// identity (`v`, `vault_id`, `repo_dir`, `path`) that is not empty.
    fn records_state(&self) -> bool {
        let Self {
            v: _,
            vault_id: _,
            repo_dir: _,
            path: _,
            identity_siblings,
            deleted_groups,
            removals,
            revoked_grants_seen,
            readmitted_grants,
            grants_live_on,
            members_at_mark,
            group_values,
            groups_changed_at,
            group_members_seen,
        } = self;
        !(identity_siblings.is_empty()
            && deleted_groups.is_empty()
            && removals.is_empty()
            && revoked_grants_seen.is_empty()
            && readmitted_grants.is_empty()
            && grants_live_on.is_empty()
            && members_at_mark.is_empty()
            && group_values.is_empty()
            && groups_changed_at.is_empty()
            && group_members_seen.is_empty())
    }
}

/// One removal record as the sidecar keeps it (see [`Sidecar::removals`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalRecord {
    /// The pin's `removed` entry.
    pub at: u64,
    /// The pin's `removed_on` entry, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on: Option<BTreeSet<String>>,
    /// The pin's `removed_at_commit` entry, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_commit: Option<String>,
}

impl TrustPin {
    /// Whether this pin records a trust decision (a `murk trust`, an accepted
    /// load, or an own save), as opposed to a legacy or empty record.
    pub fn has_trust(&self) -> bool {
        self.v >= PIN_VERSION && !self.trusted.is_empty()
    }

    /// The verifying key pinned for `key` (canonical), if it still counts
    /// (see [`TrustPin::believed_keys`]).
    pub fn pinned_key(&self, key: &str) -> Option<&String> {
        let vk = self.signers.get(key)?;
        if !self.added_by.contains_key(key) {
            return Some(vk);
        }
        self.believed_keys(&BTreeMap::new())
            .contains(key)
            .then_some(vk)
    }

    /// The recipients whose pinned verifying key counts. An entry with no
    /// `added_by` was confirmed here and always counts. One pinned on a
    /// signer's word counts only while that signer may vouch for it (see
    /// [`TrustPin::may_vouch`]), and the signer's own key counts by this same
    /// rule. The set grows from the confirmed entries to a fixpoint, so a
    /// chain counts only back to a confirmed key, and a cycle never does.
    /// `groups` are groups to judge by besides the pinned ones and the
    /// deleted ones the sidecar keeps (a vault's groups, when it is accepted).
    pub fn believed_keys(&self, groups: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
        let mut believed: BTreeSet<String> = self
            .signers
            .keys()
            .filter(|k| !self.added_by.contains_key(*k))
            .cloned()
            .collect();
        // Each pass adds at least one entry or ends, so it takes at most one
        // pass per `added_by` entry, plus the one that finds nothing new.
        for _ in 0..=self.added_by.len() {
            let before = believed.len();
            let grown: Vec<String> = self
                .added_by
                .iter()
                .filter(|(key, adder)| {
                    !believed.contains(*key)
                        && self.signers.contains_key(*key)
                        && self.may_vouch(adder, key, &believed, groups)
                })
                .map(|(key, _)| key.clone())
                .collect();
            believed.extend(grown);
            if believed.len() == before {
                break;
            }
        }
        believed
    }

    /// Whether `adder`'s word binds a verifying key to `key` (both canonical),
    /// given the keys `believed` so far: `adder` is trusted here and not
    /// removed, has a key that counts (an ssh-ed25519 key is its own), and is
    /// a member of every group that holds `key`: the pinned groups, `groups`,
    /// and each deleted group the sidecar keeps, with its members at deletion.
    pub fn may_vouch(
        &self,
        adder: &str,
        key: &str,
        believed: &BTreeSet<String>,
        groups: &BTreeMap<String, BTreeSet<String>>,
    ) -> bool {
        self.trusted.contains(adder)
            && !self.removed.contains_key(adder)
            && (adder.starts_with("ssh-ed25519 ") || believed.contains(adder))
            && self
                .groups
                .values()
                .chain(groups.values())
                .chain(self.sidecar.deleted_groups.values())
                .all(|members| !members.contains(key) || members.contains(adder))
    }

    /// This pin with only the entries that count (see
    /// [`TrustPin::believed_keys`]), for a pin judged under other groups or
    /// another trusted set (a merge side or ancestor, a historical
    /// revision): an entry this pin does not believe must not count there.
    #[must_use]
    pub fn believed_only(mut self) -> Self {
        let believed = self.believed_keys(&BTreeMap::new());
        self.signers.retain(|k, _| believed.contains(k));
        self.added_by.retain(|k, _| believed.contains(k));
        self
    }

    /// The pin's removal records, as the sidecar keeps them.
    pub fn removal_records(&self) -> BTreeMap<String, RemovalRecord> {
        self.removed
            .iter()
            .map(|(k, &at)| {
                let record = RemovalRecord {
                    at,
                    on: self.removed_on.get(k).cloned(),
                    at_commit: self.removed_at_commit.get(k).cloned(),
                };
                (k.clone(), record)
            })
            .collect()
    }

    /// Lay the removal records `records` over this pin. A record the pin
    /// lacks is added. For a record it has, the larger generation wins, the
    /// branches where it applies are the union (no entry on either side
    /// means every branch), and the pin's commit is kept when it has one.
    /// Every removed key then leaves `trusted`. Only narrows. Returns the
    /// keys the pin did not record as removed, or trusted.
    fn overlay_removals(&mut self, records: &BTreeMap<String, RemovalRecord>) -> Vec<String> {
        let mut restored = Vec::new();
        for (k, r) in records {
            match self.removed.get_mut(k) {
                None => {
                    self.removed.insert(k.clone(), r.at);
                    match &r.on {
                        Some(on) => self.removed_on.insert(k.clone(), on.clone()),
                        None => self.removed_on.remove(k),
                    };
                    match &r.at_commit {
                        Some(c) => self.removed_at_commit.insert(k.clone(), c.clone()),
                        None => self.removed_at_commit.remove(k),
                    };
                    restored.push(k.clone());
                }
                Some(at) => {
                    *at = (*at).max(r.at);
                    match (self.removed_on.get_mut(k), &r.on) {
                        (Some(on), Some(more)) => on.extend(more.iter().cloned()),
                        _ => {
                            self.removed_on.remove(k);
                        }
                    }
                    if let Some(c) = &r.at_commit {
                        self.removed_at_commit
                            .entry(k.clone())
                            .or_insert_with(|| c.clone());
                    }
                    if self.trusted.contains(k) {
                        restored.push(k.clone());
                    }
                }
            }
        }
        let removed = &self.removed;
        self.trusted.retain(|k| !removed.contains_key(k));
        restored
    }

    /// Whether the sidecar lacks a removal record the pin holds (after the
    /// overlay), so a read must copy it.
    fn copy_due(&self) -> bool {
        self.v >= PIN_VERSION && self.removal_records() != self.sidecar.removals
    }
}

/// Path to the pin file for a vault: `~/.config/murk/signer-pins/<hash>.json`.
///
/// Inside a git checkout the hash is over the repository's common git
/// directory plus the vault's path in the checkout, so every worktree of the
/// repository shares one pin. Elsewhere it is over the vault's absolute path
/// with its directory resolved (`fs::canonicalize`), so `.murk`, `./.murk` and
/// a path through a symlinked directory share one pin.
pub fn pin_path(vault_path: &str) -> Option<PathBuf> {
    pin_paths(vault_path).into_iter().next()
}

/// The pin file murk reads for `vault_path`: the first of the candidate
/// paths (see [`pin_path`]) that exists, if any.
pub fn existing_pin_path(vault_path: &str) -> Option<PathBuf> {
    pin_paths(vault_path).into_iter().find(|p| p.exists())
}

/// Where a pin for `vault_path` may live, preferred first: the repository
/// identity (see [`pin_path`]), then the resolved absolute path, then the
/// lexical absolute path murk ≤ 0.13 used. Reads take the first that exists,
/// so a vault that was created before `git init`, or pinned by an older
/// release, keeps its pin; writes always go to the first.
pub(crate) fn pin_paths(vault_path: &str) -> Vec<PathBuf> {
    let Some(dir) = pin_dir() else {
        return Vec::new();
    };
    let Some(abs) = absolute_vault(vault_path) else {
        return Vec::new();
    };
    // The vault's directory resolved to its real path, in the plain form (see
    // `git::real_dir`): on Windows, `fs::canonicalize`'s verbatim `\\?\` form
    // matched no other spelling, so neither the work-tree root nor a sibling
    // checkout was ever found from it.
    let resolved = crate::git::real_parent(&abs);
    let mut identities = Vec::new();
    if let Some(repo) = crate::git::repository_vault_identity(&resolved) {
        identities.push(repo);
    }
    // The same vault in a sibling worktree, pinned by path before the
    // repository existed (or by murk ≤ 0.13): accept that pin too, under the
    // same real-path spelling it was written with (git records a sibling's
    // path in its own spelling, `/`-separated on Windows).
    let siblings: Vec<PathBuf> = crate::git::worktree_root(resolved.parent().unwrap_or(&resolved))
        .and_then(|root| {
            let relative = resolved.strip_prefix(&root).ok()?.to_path_buf();
            Some(
                crate::git::sibling_worktrees(&root)
                    .checkouts
                    .into_iter()
                    .map(|w| crate::git::real_parent(&w.join(&relative)))
                    .collect(),
            )
        })
        .unwrap_or_default();
    identities.push(resolved);
    identities.push(abs);
    identities.extend(siblings);
    identities.dedup();
    identities
        .iter()
        .map(|identity| dir.join(format!("{}.json", short_hash(identity))))
        .collect()
}

/// `vault_path` made absolute against the working directory.
fn absolute_vault(vault_path: &str) -> Option<PathBuf> {
    let p = std::path::Path::new(vault_path);
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        std::env::current_dir().ok().map(|cwd| cwd.join(p))
    }
}

fn short_hash(path: &std::path::Path) -> String {
    use sha2::{Digest, Sha256};
    crate::hex::encode(&Sha256::digest(path.to_string_lossy().as_bytes())[..8])
}

/// Whether `MURK_NO_SIGNER_PIN` is set (any value). murk then still reads an
/// existing pin and applies every rule against it, but never creates or
/// writes one.
pub fn pin_writes_off() -> bool {
    std::env::var_os("MURK_NO_SIGNER_PIN").is_some()
}

/// Whether a trust pin can be stored on this machine — false when opted
/// out ([`pin_writes_off`]) or when there is no usable pin directory (see
/// [`pin_dir`]). A pin that already exists is still read under the
/// opt-out.
pub fn signer_pin_available() -> bool {
    !pin_writes_off() && pin_dir().is_some()
}

/// The pin file a write goes to, or why no pin can be written.
fn writable_pin_path(vault_path: &str) -> Result<PathBuf, String> {
    if pin_writes_off() {
        return Err(
            "MURK_NO_SIGNER_PIN is set, so murk does not write the trust pin. Unset it to record trust here, or set MURK_TRUSTED_SIGNERS".to_string(),
        );
    }
    pin_path(vault_path).ok_or_else(|| {
        "no trust pin can be stored: there is no usable HOME, or git tracks a file in the trust pin directory. Set MURK_TRUSTED_SIGNERS instead"
            .to_string()
    })
}

/// Read the pin for `vault_path`, with its sidecar (see [`Sidecar`]), and
/// the sidecar's removal records laid over the pin file's.
/// `Ok(None)` when there is no home directory or no pin exists yet.
/// `MURK_NO_SIGNER_PIN` does not stop the read. A pin or sidecar that exists
/// but cannot be read or parsed is an error: silently treating it as empty
/// would forget a rollback high-water mark or a recorded deletion.
///
/// When the pin file holds a removal record that the sidecar lacks (one
/// made before this release, or by a murk 0.15 component), the read copies
/// it into the sidecar under the pin lock, so a murk 0.15 component that
/// later clears the pin file's record does not undo it. The pin file stays
/// as it is. When nothing is missing, the read takes no lock and writes
/// nothing. Under `MURK_NO_SIGNER_PIN` nothing is copied. A copy that
/// cannot be written only warns: this read already applies the pin file's
/// records. A caller that holds the pin lock must not call this (see
/// [`LOCK_ORDER`]).
pub fn read(vault_path: &str) -> Result<Option<TrustPin>, String> {
    check_lock_order()?;
    let raw = read_raw(vault_path)?;
    let pin = parse_raw(vault_path, &raw)?;
    if let (Some(first), Some((pin_file, _))) = (&pin, &raw.file)
        && first.copy_due()
        && !pin_writes_off()
        && !READ_ONLY.with(std::cell::Cell::get)
    {
        #[cfg(test)]
        test_hooks::run(&test_hooks::BEFORE_COPY);
        if let Err(e) = copy_removals(vault_path, first) {
            warn_copy_failed(vault_path, &sidecar_path(pin_file), &e);
        }
    }
    Ok(pin)
}

thread_local! {
    /// Set by [`read_only`]: [`read`] copies nothing.
    static READ_ONLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` with every [`read`] on this thread read-only: a removal record
/// the sidecar lacks is applied but not copied, so a command that must
/// write nothing (`murk circle migrate --status`) leaves the pin and the
/// sidecar as they are.
pub fn read_only<T>(f: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            READ_ONLY.with(|r| r.set(self.0));
        }
    }
    let _reset = Reset(READ_ONLY.with(|r| r.replace(true)));
    f()
}

/// The copy step of [`read`]: under the pin lock, read the pin file and the
/// sidecar again and write the sidecar with the removal records of both
/// reads, so a record cleared between the two reads is kept.
fn copy_removals(vault_path: &str, first: &TrustPin) -> Result<(), String> {
    let _lock = lock(vault_path)?;
    let raw = read_raw(vault_path)?;
    let (Some(mut pin), Some((pin_file, _))) = (parse_raw(vault_path, &raw)?, &raw.file) else {
        return Ok(());
    };
    pin.overlay_removals(&first.removal_records());
    if pin.copy_due() {
        write_sidecar(vault_path, pin_file, &pin)?;
    }
    Ok(())
}

/// Say once per process that the removal records for `vault_path` could not
/// be copied into `sidecar`.
fn warn_copy_failed(vault_path: &str, sidecar: &Path, error: &str) {
    static WARNED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());
    if WARNED
        .lock()
        .map_or(true, |mut w| w.insert(sidecar.to_path_buf()))
    {
        eprintln!(
            "warn cannot copy the removal records for {vault_path} into {}: {error}. An older murk component under this HOME can still erase them",
            sidecar.display()
        );
    }
}

/// The pin file and sidecar bytes for one vault, as read from disk: the
/// part of a publish token (see [`Snapshot`]) that covers the trust state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RawPin {
    /// The pin file that exists (see [`pin_paths`]) and its bytes.
    file: Option<(PathBuf, Vec<u8>)>,
    /// The bytes of that pin file's sidecar, or of the sidecar a write would
    /// go to when no pin file exists.
    sidecar: Option<Vec<u8>>,
}

/// Read the pin file and its sidecar for `vault_path` as bytes. Takes no lock.
fn read_raw(vault_path: &str) -> Result<RawPin, String> {
    let read_opt = |path: &Path| match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read trust pin {}: {e}", path.display())),
    };
    let paths = pin_paths(vault_path);
    let mut file = None;
    for path in &paths {
        if let Some(bytes) = read_opt(path)? {
            file = Some((path.clone(), bytes));
            break;
        }
    }
    let sidecar = match file.as_ref().map(|(p, _)| p).or(paths.first()) {
        Some(pin_file) => read_opt(&sidecar_path(pin_file))?,
        None => None,
    };
    Ok(RawPin { file, sidecar })
}

/// The pin that `raw` holds for `vault_path`, as [`read`] returns it: the
/// sidecar's removal records laid over the pin file's. With no pin file, a
/// sidecar that records removals for the vault id of the vault file at
/// `vault_path` still applies (see [`sidecar_without_pin`]).
fn parse_raw(vault_path: &str, raw: &RawPin) -> Result<Option<TrustPin>, String> {
    let Some((path, contents)) = &raw.file else {
        return sidecar_without_pin(vault_path, raw);
    };
    let mut pin: TrustPin = serde_json::from_slice(contents).map_err(|e| {
        format!(
            "trust pin {} is corrupt ({e}) — delete it and run `murk trust`",
            path.display()
        )
    })?;
    if pin.v < PIN_VERSION {
        // A murk ≤ 0.13 pin: its registry entries were recorded trust-on-first-
        // use from unverified vaults, so they carry no trust. Keep only the
        // downgrade bit.
        pin = TrustPin {
            was_signed: pin.was_signed,
            ..TrustPin::default()
        };
    } else {
        pin.sidecar = parse_sidecar(path, raw.sidecar.as_deref(), &pin.vault_id)?;
        let records = pin.sidecar.removals.clone();
        for key in pin.overlay_removals(&records) {
            warn_divergence(vault_path, path, &key);
        }
    }
    drop_unusable_signer_keys(&mut pin, path);
    Ok(Some(pin))
}

/// The pin in the pin file `pin_file`, with its sidecar, as [`read`] returns
/// a pin that exists: for the places of one vault id on this machine, not
/// only the one at a path (`crate::migration::records`). Takes no lock and
/// copies nothing.
pub(crate) fn read_pin_file(pin_file: &Path) -> Result<TrustPin, String> {
    let read_opt = |path: &Path| match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read trust pin {}: {e}", path.display())),
    };
    let contents = read_opt(pin_file)?
        .ok_or_else(|| format!("trust pin {} does not exist", pin_file.display()))?;
    let raw = RawPin {
        sidecar: read_opt(&sidecar_path(pin_file))?,
        file: Some((pin_file.to_path_buf(), contents)),
    };
    parse_raw(&pin_file.display().to_string(), &raw)?
        .ok_or_else(|| format!("trust pin {} does not exist", pin_file.display()))
}

/// The pin for `vault_path` when its pin file is missing but its sidecar is
/// not. No murk version deletes a pin file, so a missing one is the user's
/// own act (the advice for a corrupt pin), and what the sidecar records must
/// not go with it: removal records, grant revocations seen and re-admitted,
/// grant sightings, deleted groups. When the sidecar's vault id is the id of
/// the vault file at `vault_path`, the result is a pin with no trust
/// decision that holds the sidecar and its removal records: a load needs
/// `murk trust` as on a new machine, which names each removed key and
/// revoked grant the vault lists, and the next pin write keeps the sidecar's
/// fields. A sidecar of another vault, or that records nothing, applies to
/// nothing.
fn sidecar_without_pin(vault_path: &str, raw: &RawPin) -> Result<Option<TrustPin>, String> {
    let (Some(contents), Some(pin_file)) = (&raw.sidecar, pin_path(vault_path)) else {
        return Ok(None);
    };
    let sidecar = parse_sidecar(&pin_file, Some(contents), "")?;
    let same_vault = crate::vault::read(Path::new(vault_path))
        .is_ok_and(|v| !v.vault_id.is_empty() && v.vault_id == sidecar.vault_id);
    if !sidecar.records_state() || !same_vault {
        return Ok(None);
    }
    let mut pin = TrustPin {
        v: PIN_VERSION,
        vault_id: sidecar.vault_id.clone(),
        ..TrustPin::default()
    };
    pin.overlay_removals(&sidecar.removals);
    pin.sidecar = sidecar;
    Ok(Some(pin))
}

/// Say once per process that the pin file `pin_file` for `vault_path` no
/// longer records `key` as removed, but the sidecar's copy does.
fn warn_divergence(vault_path: &str, pin_file: &Path, key: &str) {
    static WARNED: std::sync::Mutex<BTreeSet<(PathBuf, String)>> =
        std::sync::Mutex::new(BTreeSet::new());
    if WARNED.lock().map_or(true, |mut w| {
        w.insert((pin_file.to_path_buf(), key.to_string()))
    }) {
        eprintln!(
            "warn the trust pin for {vault_path} no longer records {} as removed, but the copy of this release does. An older murk component (0.15.2 or earlier) under this HOME probably accepted a vault that lists them: a murk CLI earlier on PATH, the merge driver that git runs, or a binding. murk keeps them removed. Upgrade every murk component on this machine. If you re-added them on purpose with the older component, run `murk trust --vault {vault_path} --re-add {key}` with this release",
            crate::truncate_pubkey(key)
        );
    }
}

/// The sidecar file of the pin file `pin_file`: `<hash>.lineage.json`.
pub fn sidecar_path(pin_file: &Path) -> PathBuf {
    pin_file.with_extension("lineage.json")
}

/// The sidecar of the pin file `pin_file`, whose vault id is `pin_id`, from
/// its bytes `contents`. A missing sidecar reads as empty, and so does one
/// that records another vault id: an older murk accepted another vault at
/// this path, so the sidecar's records are not this vault's. murk says so
/// once, and the next pin write replaces the sidecar.
fn parse_sidecar(
    pin_file: &Path,
    contents: Option<&[u8]>,
    pin_id: &str,
) -> Result<Sidecar, String> {
    static WARNED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());

    let path = sidecar_path(pin_file);
    let Some(contents) = contents else {
        return Ok(Sidecar::default());
    };
    let sidecar: Sidecar = serde_json::from_slice(contents).map_err(|e| {
        format!(
            "trust pin {} is corrupt ({e}) — delete it and run `murk trust`",
            path.display()
        )
    })?;
    if !sidecar.vault_id.is_empty() && !pin_id.is_empty() && sidecar.vault_id != pin_id {
        let first = WARNED.lock().map_or(true, |mut w| w.insert(path.clone()));
        if first {
            eprintln!(
                "warn trust pin {} records vault id {}, but the pin records {pin_id}. An older murk accepted another vault at this path. murk ignores this file and writes a new one",
                path.display(),
                sidecar.vault_id
            );
        }
        return Ok(Sidecar::default());
    }
    Ok(sidecar)
}

/// Where `vault_path` sits in its git repository: the repository's common
/// git directory and the vault's `/`-separated path in the checkout. `None`
/// outside git.
pub fn vault_location(vault_path: &str) -> Option<(String, String)> {
    let p = Path::new(vault_path);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    let resolved = crate::git::real_parent(&abs);
    let root = crate::git::worktree_root(resolved.parent()?)?;
    let relative = resolved.strip_prefix(&root).ok()?;
    // The repository identity is `<common dir>/murk-vault/<relative>`.
    let mut common = crate::git::repository_vault_identity(&resolved)?;
    for _ in relative.components() {
        common.pop();
    }
    common.pop();
    let path: Vec<String> = relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some((common.to_string_lossy().into_owned(), path.join("/")))
}

/// Every sidecar on this machine whose pin file exists and records the same
/// vault id, with that pin file. Read without the pin lock: both files are
/// replaced by an atomic rename, so a read sees one whole version. A file
/// that cannot be read or parsed is left out.
pub fn peek_sidecars() -> Vec<(PathBuf, Sidecar)> {
    let Some(dir) = pin_dir() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    entries
        .filter_map(|e| {
            let path = e.ok()?.path();
            let name = path.file_name()?.to_str()?;
            let hash = name.strip_suffix(".lineage.json")?;
            let pin_file = dir.join(format!("{hash}.json"));
            let pin: TrustPin = serde_json::from_slice(&std::fs::read(&pin_file).ok()?).ok()?;
            let sidecar: Sidecar = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
            (pin.v >= PIN_VERSION && !pin.vault_id.is_empty() && pin.vault_id == sidecar.vault_id)
                .then_some((pin_file, sidecar))
        })
        .collect()
}

/// Remove the pin file `pin_file` and its sidecar, under the pin's lock:
/// `murk trust --shares-identity-with` retires another path of the vault on
/// this machine.
pub fn remove(pin_file: &Path) -> Result<(), String> {
    if pin_writes_off() {
        return Err(
            "MURK_NO_SIGNER_PIN is set, so murk does not write the trust pin. Unset it to record trust here".to_string(),
        );
    }
    let _lock = open_lock(pin_file)?;
    [pin_file.to_path_buf(), sidecar_path(pin_file)]
        .iter()
        .try_for_each(|path| match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("cannot remove {}: {e}", path.display()))
            }
            _ => Ok(()),
        })
}

/// The directory that holds the pins: `~/.config/murk/signer-pins`. `None`
/// when there is no usable home directory (see [`crate::env::home_dir`]): an
/// empty or relative `HOME` would put the pin inside the checkout, where a
/// pin committed to the repository would become this machine's trust
/// anchor. Also `None` when a git repository tracks a file in the directory
/// (see [`committed_dir`]), which an absolute `HOME` at or above a checkout
/// allows. murk then reads and writes no pin, as with no `HOME` at all.
pub(crate) fn pin_dir() -> Option<PathBuf> {
    let dir = crate::env::home_dir()?
        .join(".config")
        .join("murk")
        .join("signer-pins");
    let committed = committed_dir(
        &dir,
        "the trust pin directory",
        "murk uses no trust pin, and every signed vault is refused unless MURK_TRUSTED_SIGNERS names its signer",
        false,
    );
    (!committed).then_some(dir)
}

/// Why murk does not use a directory under HOME: a repository tracks a
/// file in it, or murk could not ask git.
#[derive(Clone)]
enum Committed {
    /// The absolute path of a file that git tracks in the directory.
    Tracked(String),
    /// What git (or murk) said when the question failed, line by line.
    Unknown(Vec<String>),
}

/// Whether a git repository tracks a file in the directory `dir` under HOME
/// (`what` names it in the warning), so a repository can supply this
/// machine's trust pin or stored key (for example with `HOME` at or above
/// a checkout). A git command that fails counts as tracked. Warns once per
/// directory when the answer is yes, with `consequence`. With `hide_paths`
/// the warning names no path and leaves out git's error, which can hold one:
/// key directories under MURK_STRICT or MURK_AGENT.
///
/// Git is asked from the directory itself (or its nearest existing
/// ancestor), so the repository that could track a file there answers: a
/// nested repository, a submodule or a linked worktree as well as the
/// vault's own checkout. When no ancestor of the directory has a `.git`
/// entry, no repository can track it, and murk runs no git command.
/// Otherwise every call runs `git ls-files` again, so a long-lived process
/// (a binding, `murk mcp`) sees a file that git starts to track. The one
/// exception is a thread that holds the pin lock: it runs no git command
/// outside [`LOCK_ORDER`], so it takes the last answer, which every lock
/// path computed just before it took the lock (it computes the pin path
/// first). With no answer yet, it counts the directory as tracked.
pub(crate) fn committed_dir(dir: &Path, what: &str, consequence: &str, hide_paths: bool) -> bool {
    static LAST: std::sync::Mutex<BTreeMap<PathBuf, Option<Committed>>> =
        std::sync::Mutex::new(BTreeMap::new());
    static WARNED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());

    let real = real_path(dir);
    if !real.ancestors().any(|d| d.join(".git").exists()) {
        return false;
    }
    let Ok(mut last) = LAST.lock() else {
        return true;
    };
    let answer = if check_lock_order().is_err() {
        last.get(&real).cloned().unwrap_or_else(|| {
            Some(Committed::Unknown(vec![format!(
                "murk did not ask git before it took the trust pin lock ({LOCK_ORDER})"
            )]))
        })
    } else {
        let answer = tracked_in(&real);
        last.insert(real.clone(), answer.clone());
        answer
    };
    drop(last);
    let Some(answer) = answer else {
        return false;
    };
    if WARNED.lock().map_or(true, |mut w| w.insert(real.clone())) {
        for line in committed_warning(&answer, what, &real, consequence, hide_paths) {
            eprintln!("{line}");
        }
    }
    true
}

/// The warning [`committed_dir`] prints for `answer`, line by line.
fn committed_warning(
    answer: &Committed,
    what: &str,
    dir: &Path,
    consequence: &str,
    hide_paths: bool,
) -> Vec<String> {
    let dir = dir.display();
    match answer {
        _ if hide_paths => vec![format!(
            "warn a git repository tracks a file in {what}, or murk cannot ask git. A file that a repository commits must never act as this machine's own, so {consequence}. Set HOME to a directory outside the repository (strict mode shows no path and no git error)"
        )],
        Committed::Tracked(file) => vec![format!(
            "warn a git repository tracks {file}, in {what} {dir}. A file that a repository commits must never act as this machine's own, so {consequence}. Set HOME to a directory outside the repository"
        )],
        Committed::Unknown(said) => std::iter::once(format!(
            "warn murk cannot ask git if a repository tracks a file in {what} {dir}, so {consequence}. Correct the git error below, or set HOME to a directory outside the repository"
        ))
        .chain(said.iter().map(|line| format!("  git: {line}")))
        .collect(),
    }
}

/// `path` with its nearest existing ancestor resolved to a real path (see
/// [`crate::git::real_dir`]) and the rest kept as given.
fn real_path(path: &Path) -> PathBuf {
    path.ancestors()
        .find_map(|dir| {
            let real = crate::git::real_dir(dir)?;
            let rest = path.strip_prefix(dir).ok()?;
            // Joining an empty rest would add a trailing separator.
            Some(if rest.as_os_str().is_empty() {
                real
            } else {
                real.join(rest)
            })
        })
        .unwrap_or_else(|| path.to_path_buf())
}

/// The environment variables that change which repository, index or
/// paths a git command uses. [`tracked_in`] removes them, so the
/// repository that holds the directory answers.
const GIT_DISCOVERY_ENV: [&str; 15] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CEILING_DIRECTORIES",
    "GIT_DISCOVERY_ACROSS_FILESYSTEM",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
];

/// Ask git, from the directory `dir` (a real path) or its nearest existing
/// ancestor, whether the repository there tracks a file under `dir`.
/// `None` when it tracks none.
fn tracked_in(dir: &Path) -> Option<Committed> {
    let Some(from) = dir.ancestors().find(|d| d.is_dir()) else {
        return Some(Committed::Unknown(vec![format!(
            "no directory of {} exists",
            dir.display()
        )]));
    };
    let mut cmd = crate::git::git_command();
    for name in GIT_DISCOVERY_ENV {
        cmd.env_remove(name);
    }
    let out = cmd
        .env("GIT_LITERAL_PATHSPECS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-C")
        .arg(from)
        .args(["ls-files", "-z", "--"])
        .arg(dir)
        .output();
    let out = match out {
        Ok(out) => out,
        Err(e) => {
            return Some(Committed::Unknown(vec![format!(
                "running git ls-files: {e}"
            )]));
        }
    };
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<String> = said
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|l| crate::terminal_text(l, false).into_owned())
            .collect();
        return Some(Committed::Unknown(if lines.is_empty() {
            vec![format!("git ls-files exited with {}", out.status)]
        } else {
            lines
        }));
    }
    let name = out.stdout.split(|b| *b == 0).find(|n| !n.is_empty())?;
    let file = from.join(String::from_utf8_lossy(name).as_ref());
    Some(Committed::Tracked(
        crate::terminal_text(&file.display().to_string(), false).into_owned(),
    ))
}

/// Drop from `pin` every 32-byte signing key [`crate::signing::checked_verifying_key`]
/// refuses (weak, non-canonical or off the curve: a pinned verifying key, or
/// an ssh-ed25519 signer, whose key is its own verifying key), warning once
/// per pin file. murk never pins such a key, so one here was written by
/// something else; trusting it would let a forged signature verify. The next
/// pin write leaves it out. A value that is not a 32-byte key at all is left
/// alone: it never verifies a signature.
fn drop_unusable_signer_keys(pin: &mut TrustPin, path: &std::path::Path) {
    use crate::signing::is_refused_signing_key as refused;
    static WARNED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());

    let refused_ssh = |k: &String| k.starts_with("ssh-ed25519 ") && refused(k);
    let mut dropped: BTreeSet<String> = pin
        .trusted
        .iter()
        .chain(&pin.ever_trusted)
        .filter(|k| refused_ssh(k))
        .cloned()
        .collect();
    pin.trusted.retain(|k| !refused_ssh(k));
    pin.ever_trusted.retain(|k| !refused_ssh(k));
    pin.signers.retain(|k, vk| {
        let bad = refused(vk);
        if bad {
            dropped.insert(k.clone());
        }
        !bad
    });
    if dropped.is_empty() {
        return;
    }
    let first = WARNED
        .lock()
        .map_or(true, |mut w| w.insert(path.to_path_buf()));
    if first {
        let keys: Vec<String> = dropped.iter().map(|k| crate::truncate_pubkey(k)).collect();
        eprintln!(
            "warn trust pin {} holds a weak or invalid signing key for {}; ignoring it — run `murk trust` to re-pin",
            path.display(),
            keys.join(", ")
        );
    }
}

/// Write the pin for `vault_path` and its sidecar, the sidecar first: a
/// crash between the two leaves the newer records in the sidecar, which only
/// narrows. A crash after a cleared record reaches the sidecar leaves it in
/// the pin file, and the next read copies it back. Errors when pinning is
/// unavailable or the write fails, so a caller recording an explicit trust
/// decision can say so.
pub fn write(vault_path: &str, pin: &TrustPin) -> Result<(), String> {
    write_rendered(&render(vault_path, pin)?)
}

/// A pin and its sidecar as [`write`] writes them.
struct Rendered {
    pin_file: PathBuf,
    pin: Vec<u8>,
    sidecar_file: PathBuf,
    sidecar: Vec<u8>,
}

impl Rendered {
    /// The SHA-256 of the pin file's bytes followed by its sidecar's.
    fn state(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(&self.pin);
        h.update(&self.sidecar);
        h.finalize().into()
    }
}

/// The bytes [`write`] writes for `pin` at `vault_path`.
fn render(vault_path: &str, pin: &TrustPin) -> Result<Rendered, String> {
    let path = writable_pin_path(vault_path)?;
    let mut pin = pin.clone();
    pin.v = PIN_VERSION;
    let sidecar = sidecar_bytes(vault_path, &pin)?;
    let json = serde_json::to_string_pretty(&pin).map_err(|e| format!("trust pin: {e}"))?;
    Ok(Rendered {
        sidecar_file: sidecar_path(&path),
        pin_file: path,
        pin: json.into_bytes(),
        sidecar,
    })
}

/// Write a rendered pin: the sidecar first, then the pin file.
fn write_rendered(r: &Rendered) -> Result<(), String> {
    let path = &r.pin_file;
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid trust pin path {}", path.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // ~/.config/murk should stay 0700 like the key dirs.
        if let Some(murk_dir) = parent.parent() {
            let _ = std::fs::set_permissions(murk_dir, std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    write_pin_file(&r.sidecar_file, &r.sidecar)
        .map_err(|e| format!("cannot write trust pin {}: {e}", r.sidecar_file.display()))?;
    #[cfg(test)]
    test_hooks::fail_after_sidecar()?;
    write_pin_file(path, &r.pin)
        .map_err(|e| format!("cannot write trust pin {}: {e}", path.display()))
}

/// The sidecar bytes of `pin`: its sidecar fields, the pin's vault id, the
/// pin's removal records, and this vault's place in its repository.
fn sidecar_bytes(vault_path: &str, pin: &TrustPin) -> Result<Vec<u8>, String> {
    let (repo_dir, rel) = vault_location(vault_path).unwrap_or_default();
    let sidecar = Sidecar {
        v: SIDECAR_VERSION,
        vault_id: pin.vault_id.clone(),
        repo_dir,
        path: rel,
        removals: pin.removal_records(),
        ..pin.sidecar.clone()
    };
    serde_json::to_string_pretty(&sidecar)
        .map(String::into_bytes)
        .map_err(|e| format!("trust pin: {e}"))
}

/// Write the sidecar of the pin file `pin_file` from `pin` (see
/// [`sidecar_bytes`]).
fn write_sidecar(vault_path: &str, pin_file: &Path, pin: &TrustPin) -> Result<(), String> {
    let sidecar_file = sidecar_path(pin_file);
    write_pin_file(&sidecar_file, &sidecar_bytes(vault_path, pin)?)
        .map_err(|e| format!("cannot write trust pin {}: {e}", sidecar_file.display()))
}

/// Render `pin`, update the handover record of its vault id when the
/// caller holds that id's lock (`locked_id`, see [`crate::handover`]), then
/// write the pin. The record comes first, so a stop between the two leaves
/// a record that covers a pin state that never came: the next recording
/// finds the pin past it and keeps the gap.
fn write_recording(
    vault_path: &str,
    locked_id: Option<&str>,
    before: Option<&TrustPin>,
    pin: &TrustPin,
    observed: Option<&crate::handover::Observation>,
) -> Result<(), String> {
    let rendered = render(vault_path, pin)?;
    if let Some(id) = locked_id.filter(|id| *id == pin.vault_id) {
        // A failed record write never refuses the 3.x command: the pin is
        // written, and the next recording finds it past the record.
        if let Err(e) = crate::handover::on_pin_write(&crate::handover::PinWrite {
            id,
            pin_file: &rendered.pin_file,
            before,
            after: pin,
            after_state: rendered.state(),
            observed,
        }) {
            eprintln!("warn {e}");
        }
    }
    write_rendered(&rendered)
}

/// The locks a 3.x recording holds: the pin lock, and the lock of the
/// vault id when it could be taken.
struct RecordingLocks {
    _held: Vec<PinLock>,
    /// The vault id whose lock is held, so whose handover record may be
    /// written.
    id: Option<String>,
}

/// The lock of the pin file `pin_file`, taken together with the lock of
/// vault id `id` when `id` names `pq-` files ([`crate::pqtrust::names_files`]),
/// in sorted order. A 3.x writer that records the id takes both, so the
/// handover record of the id is read and written under the id lock every
/// 4.0 writer of the id holds too.
///
/// A failure of the pin lock is the caller's error. The id lock guards
/// only the handover record, and a failed record write never refuses the
/// 3.x command (SPEC.md, M3): when the id lock file does not open or lock,
/// this warns and holds the pin lock alone, and the record is not written.
/// The next recording then finds the pin past the record and keeps a gap.
fn lock_with_id(pin_file: &Path, id: Option<&str>) -> Result<RecordingLocks, LockError> {
    let Some((id, id_pin)) = id.and_then(|id| Some((id, crate::pqtrust::trust_file(id)?))) else {
        return Ok(RecordingLocks {
            _held: vec![open_lock(pin_file)?],
            id: None,
        });
    };
    check_lock_order().map_err(LockError::other)?;
    let pin = open_lock_file(pin_file)?;
    let pin_only = |pin: LockFile, cause: &str| {
        warn_id_lock(id, cause);
        Ok(RecordingLocks {
            _held: vec![hold(pin)?],
            id: None,
        })
    };
    let id_file = match open_lock_file(&id_pin) {
        Ok(file) => file,
        Err(e) => return pin_only(pin, &e.message),
    };
    // Sorted order, as `lock_all` takes them.
    if pin.path <= id_file.path {
        let pin = hold(pin)?;
        return Ok(match hold(id_file) {
            Ok(id_lock) => RecordingLocks {
                _held: vec![pin, id_lock],
                id: Some(id.to_string()),
            },
            Err(e) => {
                warn_id_lock(id, &e.message);
                RecordingLocks {
                    _held: vec![pin],
                    id: None,
                }
            }
        });
    }
    match hold(id_file) {
        Ok(id_lock) => Ok(RecordingLocks {
            _held: vec![id_lock, hold(pin)?],
            id: Some(id.to_string()),
        }),
        Err(e) => pin_only(pin, &e.message),
    }
}

/// Warn that the lock of vault id `id` could not be taken, so its handover
/// record is not written by this recording.
fn warn_id_lock(id: &str, cause: &str) {
    eprintln!(
        "warn {cause}. The handover record of vault {id} is not updated; the command goes on under the trust pin's lock, and murk circle migrate will ask for a fresh handover"
    );
}

/// [`lock_with_id`], with the lock of every pin file in `cover` too (the
/// 3.x pins of the id that the writer read): the lock set of "Which 3.x
/// records judge a move", taken together in sorted order ([`lock_all`]). A
/// pin of the id that is not among them is no lock short: it is a pin that
/// appeared, which the publish refuses by its state.
///
/// A save that stages decided by those records, so this fails closed: a lock
/// of the set that does not open or lock, the id's included, is the
/// caller's error, and nothing is published. When it succeeds, the id's lock
/// is in the set whenever `id` names `pq-` files, and the result says so,
/// so the staging save writes the handover record of the id as every other
/// recording does.
fn lock_covering(
    pin_file: &Path,
    id: Option<&str>,
    cover: &crate::handover::Cover,
) -> Result<RecordingLocks, LockError> {
    let dir = pin_file.parent().unwrap_or_else(|| Path::new("."));
    let id = id.and_then(|id| Some((id, crate::pqtrust::trust_file(id)?)));
    let mut set = vec![pin_file.to_path_buf()];
    set.extend(id.as_ref().map(|(_, file)| file.clone()));
    set.extend(cover.pins.keys().map(|name| dir.join(name)));
    Ok(RecordingLocks {
        _held: lock_all(&set)?,
        id: id.map(|(id, _)| id.to_string()),
    })
}

/// The vault id the pin for `vault_path` records now, read without a lock.
fn pinned_id(vault_path: &str) -> Option<String> {
    read_raw(vault_path)
        .ok()
        .and_then(|raw| parse_raw(vault_path, &raw).ok().flatten())
        .map(|p| p.vault_id)
        .filter(|id| !id.is_empty())
}

/// Read, change and write the pin for `vault_path` and its sidecar under an
/// exclusive lock (`<pin>.lock`), so concurrent murk processes — worktrees of
/// one repository share a pin — never write from a stale read: a lowered
/// rollback mark, or keys and grants another process just learned, lost. `f`
/// gets the pin as it is now and returns the pin to write, or `None` to leave
/// it, or an error to report. With `None`, the sidecar still gets a copy of
/// any removal record it lacks (see [`read`]). A caller may hold the vault
/// lock, never the pin lock (see [`LOCK_ORDER`]).
pub fn update<F>(vault_path: &str, f: F) -> Result<(), String>
where
    F: FnOnce(Option<&TrustPin>) -> Result<Option<TrustPin>, String>,
{
    update_recording(vault_path, None, |fresh| {
        Ok(f(fresh)?.map(|pin| (pin, None)))
    })
}

/// [`update`] for a recording of a vault with vault id `id`: `f` also
/// returns what the recording observed ([`crate::handover::Observation`]).
/// The pin lock is taken together with the lock of the vault id (of `id`,
/// else of the id the pin records now), and the handover record of the id
/// is updated before the pin is written.
pub fn update_recording<F>(vault_path: &str, id: Option<&str>, f: F) -> Result<(), String>
where
    F: FnOnce(
        Option<&TrustPin>,
    ) -> Result<Option<(TrustPin, Option<crate::handover::Observation>)>, String>,
{
    let path = writable_pin_path(vault_path)?;
    let id = id.map(str::to_string).or_else(|| pinned_id(vault_path));
    let lock = lock_with_id(&path, id.as_deref())?;
    let current = read_held(vault_path)?;
    if let Some((pin, observed)) = f(current.as_ref())? {
        return write_recording(
            vault_path,
            lock.id.as_deref(),
            current.as_ref(),
            &pin,
            observed.as_ref(),
        );
    }
    if let Some(pin) = current.filter(TrustPin::copy_due)
        && let Some(pin_file) = existing_pin_path(vault_path)
        && let Err(e) = write_sidecar(vault_path, &pin_file, &pin)
    {
        warn_copy_failed(vault_path, &sidecar_path(&pin_file), &e);
    }
    Ok(())
}

/// [`read`] for a caller that holds the pin lock: it takes no lock and
/// copies nothing.
fn read_held(vault_path: &str) -> Result<Option<TrustPin>, String> {
    parse_raw(vault_path, &read_raw(vault_path)?)
}

/// Whether this thread holds a pin lock (see [`LOCK_ORDER`]).
pub(crate) fn lock_held() -> bool {
    check_lock_order().is_err()
}

/// [`read`] from a thread that may hold the pin lock: with it held, the
/// read takes no lock and copies nothing ([`read_held`]).
pub(crate) fn read_anywhere(vault_path: &str) -> Result<Option<TrustPin>, String> {
    if lock_held() {
        read_held(vault_path)
    } else {
        read(vault_path)
    }
}

/// The lock order, which every write path follows:
///
/// 1. A thread takes the vault lock (`<vault>.lock`, [`crate::vault::lock`])
///    before the pin lock (`<hash>.lock`, next to the pin), never the
///    reverse.
/// 2. A thread holds at most one vault lock and at most one pin lock, or
///    one pin lock set: a 4.0 writer takes the pin locks of every pin
///    candidate of its vault path together, in sorted order, with
///    [`lock_all`], and takes no lock after the set (see
///    `pqtrust::lock`, which releases the set and starts again when the
///    candidates changed while it waited).
/// 3. While a thread holds the pin lock or a pin lock set, it calls nothing
///    that takes a lock:
///    not `vault::lock`, [`update`], [`remove`] or [`Snapshot::publish`]. It
///    reads with [`read_held`] and writes with [`write`]. The only
///    subprocesses it runs are read-only git commands (`symbolic-ref`,
///    `rev-parse`, `merge-base --is-ancestor`, `cat-file -e`,
///    `cat-file blob <commit>:<path>`, `cat-file --batch`,
///    `cat-file --batch-check`, `rev-list --first-parent <commit> -- <path>`,
///    `rev-list --full-history <commit>..HEAD -- <path>`,
///    `rev-list --no-walk --parents --stdin`, `config --get`,
///    `config --get-regexp`, `diff --quiet HEAD --`), which take no
///    `index.lock`. It also reads the shallow file `rev-parse --git-path
///    shallow` names.
/// 4. The pin lock is never held across a signature, a confirmation prompt
///    or an editor session.
///
/// A flock lock belongs to the open file description, so a second lock of
/// the same lock file by the same thread would block for ever. A
/// thread-local count of held pin locks makes every lock request on a
/// thread that holds one fail with this error instead, in release builds
/// too.
pub const LOCK_ORDER: &str =
    "internal error: lock order (a lock was requested while the trust pin lock is held)";

thread_local! {
    /// How many pin locks this thread holds (see [`LOCK_ORDER`]).
    static PIN_LOCKS_HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Refuse a lock request on a thread that holds the pin lock (see
/// [`LOCK_ORDER`]). `vault::lock` and every pin-lock entry call this first.
pub(crate) fn check_lock_order() -> Result<(), String> {
    if PIN_LOCKS_HELD.with(std::cell::Cell::get) > 0 {
        return Err(LOCK_ORDER.to_string());
    }
    Ok(())
}

/// A held pin lock: `<pin>.lock`, released when dropped.
pub(crate) struct PinLock {
    file: std::fs::File,
}

impl Drop for PinLock {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.file);
        PIN_LOCKS_HELD.with(|n| n.set(n.get().saturating_sub(1)));
    }
}

/// Why the pin lock could not be taken.
#[derive(Debug)]
pub(crate) struct LockError {
    message: String,
    /// The pin directory or the lock file cannot be created or opened for
    /// writing: permission denied, or a read-only file system.
    read_only: bool,
    /// Whether the lock file, not the pin directory, is the path that
    /// could not be opened.
    lock_file: bool,
}

impl From<LockError> for String {
    fn from(e: LockError) -> Self {
        e.message
    }
}

impl LockError {
    /// Whether the pin directory or the lock file is not writable.
    pub(crate) fn read_only(&self) -> bool {
        self.read_only
    }

    /// A lock error with no path to blame.
    fn other(message: String) -> Self {
        Self {
            message,
            read_only: false,
            lock_file: false,
        }
    }

    fn io(what: &str, path: &Path, e: &std::io::Error, lock_file: bool) -> Self {
        Self {
            message: format!("cannot {what} {}: {e}", path.display()),
            read_only: matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ),
            lock_file,
        }
    }
}

/// Take the pin lock for `vault_path`. Errors when there is no home
/// directory, or when this thread already holds a pin lock.
pub(crate) fn lock(vault_path: &str) -> Result<PinLock, LockError> {
    let path = pin_path(vault_path).ok_or_else(|| {
        LockError::other("no home directory to keep the trust pin in".to_string())
    })?;
    open_lock(&path)
}

/// Take the locks of every pin file in `pins`, in sorted order so that two
/// writers never wait on each other's second lock. The thread then holds
/// several pin locks, which [`LOCK_ORDER`] counts as one: it takes them
/// together, before any other.
pub(crate) fn lock_all(pins: &[PathBuf]) -> Result<Vec<PinLock>, LockError> {
    check_lock_order().map_err(LockError::other)?;
    let mut sorted = pins.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.is_empty() {
        return Err(LockError::other(
            "no home directory to keep the trust pin in".to_string(),
        ));
    }
    sorted.iter().map(|p| take_lock(p)).collect()
}

/// Open and take the exclusive lock of the pin file `path`: `<pin>.lock`.
fn open_lock(path: &Path) -> Result<PinLock, LockError> {
    check_lock_order().map_err(LockError::other)?;
    take_lock(path)
}

/// [`open_lock`] without the lock-order check.
fn take_lock(path: &Path) -> Result<PinLock, LockError> {
    hold(open_lock_file(path)?)
}

/// An open lock file, not yet locked.
struct LockFile {
    file: std::fs::File,
    path: PathBuf,
}

/// Take the exclusive lock of an open lock file.
fn hold(lock: LockFile) -> Result<PinLock, LockError> {
    use fs2::FileExt;

    lock.file
        .lock_exclusive()
        .map_err(|e| LockError::other(format!("cannot lock {}: {e}", lock.path.display())))?;
    PIN_LOCKS_HELD.with(|n| n.set(n.get() + 1));
    Ok(PinLock { file: lock.file })
}

/// Create the pin directory and open the lock file of the pin file `path`
/// (`<pin>.lock`) for writing, without locking it.
fn open_lock_file(path: &Path) -> Result<LockFile, LockError> {
    let parent = path
        .parent()
        .ok_or_else(|| LockError::other(format!("invalid trust pin path {}", path.display())))?;
    std::fs::create_dir_all(parent).map_err(|e| LockError::io("create", parent, &e, false))?;
    let lock_path = path.with_extension("lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&lock_path).map_err(|e| {
        // A lock file that will not open for writing in a directory that
        // is writable is the lock file's fault; otherwise the directory's.
        let lock_file = e.kind() == std::io::ErrorKind::PermissionDenied
            && std::fs::symlink_metadata(&lock_path).is_ok()
            && dir_writable(parent);
        LockError::io("open", &lock_path, &e, lock_file)
    })?;
    Ok(LockFile {
        file,
        path: lock_path,
    })
}

/// Whether this process may create files in `dir`.
pub(crate) fn dir_writable(dir: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(dir.as_os_str().as_bytes())
            // SAFETY: `path` is a valid NUL-terminated string for the call.
            .is_ok_and(|path| unsafe { libc::access(path.as_ptr(), libc::W_OK) } == 0)
    }
    #[cfg(not(unix))]
    {
        std::fs::metadata(dir).is_ok_and(|m| !m.permissions().readonly())
    }
}

/// How many times a save or a merge prepares its result when the trust
/// state changes before it can publish (see [`Snapshot`]). Sibling
/// worktrees share one pin, and each save there rewrites it, so with
/// several worktrees saving at once an attempt often loses the race; the
/// wait before the next one ([`backoff`]) spreads the attempts out.
pub const PUBLISH_ATTEMPTS: u32 = 16;

/// Wait before publish attempt `next` (2 to [`PUBLISH_ATTEMPTS`]) after the
/// trust state changed: a random time up to 25 ms × 2^(next − 2), at most
/// 400 ms. The waits of one save or merge add up to at most 4.8 s. A full
/// random range spreads the waiting saves apart best. The caller holds no
/// pin lock while it waits.
pub fn backoff(next: u32) {
    let cap_ms: u64 = (25 << next.saturating_sub(2).min(4)).min(400);
    let ms = rand::random_range(0..=cap_ms);
    std::thread::sleep(std::time::Duration::from_millis(ms));
}

/// What a save, a keyed merge or a `murk trust` re-sign decided against:
/// the pin and sidecar bytes, the target file's bytes, and the branch and
/// commit checked out. The writer runs its checks against [`Snapshot::pin`],
/// prepares and signs its result without the pin lock, and then publishes
/// it with [`Snapshot::publish`], which renames the result over the target
/// only if all of this is unchanged.
pub struct Snapshot {
    vault_path: String,
    target: PathBuf,
    token: Token,
    pin: Option<TrustPin>,
    /// What the publish records of its vault (vault id, observation), for
    /// the handover record (see [`Snapshot::observe`]).
    observed: Option<(String, crate::handover::Observation)>,
    /// The 3.x pins of a vault id and its handover record, which the writer
    /// decided by, and their state when it read them (see
    /// [`Snapshot::cover`]).
    covers: Option<(String, crate::handover::Cover)>,
}

/// What must be unchanged for a publish (see [`Snapshot`]).
#[derive(Debug, PartialEq, Eq)]
struct Token {
    pin: RawPin,
    target: Option<Vec<u8>>,
    head: crate::git::HeadState,
    commit: Option<String>,
}

/// How a publish ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publish {
    /// The result replaced the target.
    Published,
    /// The pin, the sidecar, the branch or the commit changed since the
    /// snapshot. Nothing was written. The caller decides again from a new
    /// snapshot.
    TrustChanged,
    /// The target file changed since the snapshot. Nothing was written, and
    /// a new attempt cannot help: the caller's change was made to the file
    /// as it was.
    TargetChanged,
}

impl Snapshot {
    /// Read the trust state for `vault_path` and the target file `target`
    /// (the vault file for a save, git's `%A` for the merge driver). The
    /// first read is [`read`], so a removal record the sidecar lacks is
    /// copied before the token is taken.
    pub fn take(vault_path: &str, target: &Path) -> Result<Self, String> {
        read(vault_path)?;
        let raw = read_raw(vault_path)?;
        let pin = parse_raw(vault_path, &raw)?;
        let token = Token {
            pin: raw,
            target: read_target(target)?,
            head: crate::trust::head_of(vault_path),
            commit: crate::trust::commit_of(vault_path),
        };
        Ok(Self {
            vault_path: vault_path.to_string(),
            target: target.to_path_buf(),
            token,
            pin,
            observed: None,
            covers: None,
        })
    }

    /// Say that the writer decided by every 3.x pin of vault id `id` and by
    /// its handover record, in `cover` (what
    /// [`crate::migration::records::MoveRecords`] read, before any other
    /// record of the decision). The publish then takes the lock of each of
    /// those pins with the others and the id's, and goes on only if the pins
    /// and the record are in that state: a pin that changed, appeared or went,
    /// or a record a recording changed, is [`Publish::TrustChanged`].
    ///
    /// A publish with a cover has no lockless path: it takes that lock set
    /// whatever `MURK_NO_SIGNER_PIN` says and whether or not a pin exists
    /// for the path, and it refuses, writing nothing, when it cannot hold
    /// every lock of the set (no home directory, a pin directory or lock
    /// file that does not open for writing).
    pub fn cover(&mut self, id: &str, cover: crate::handover::Cover) {
        self.covers = Some((id.to_string(), cover));
    }

    /// Say what the pin the publish records observed of the vault with
    /// vault id `id`: the lock of that id is taken with the pin lock, and
    /// the handover record updated before the pin is written.
    pub fn observe(&mut self, id: &str, observation: crate::handover::Observation) {
        self.observed = Some((id.to_string(), observation));
    }

    /// The pin the checks run against.
    pub fn pin(&self) -> Option<&TrustPin> {
        self.pin.as_ref()
    }

    /// Publish `staged` over the target under the pin lock, if the pin, the
    /// sidecar, the target file, the branch and the commit are as the
    /// snapshot read them. Then, still under the lock, write the pin that
    /// `record` makes from the pin as it is now, the branch and the commit,
    /// unless pin writes are off. A failed pin write only warns: the vault
    /// is already written. Without a pin and without pin writes there is no
    /// pin lock: only the target file is compared.
    ///
    /// When the pin directory is not writable (permission denied, or a
    /// read-only file system) and no pin or sidecar exists for the vault,
    /// the publish goes on without the pin lock, writes no pin and no
    /// sidecar, and warns once the target is written. When a pin or sidecar
    /// exists, it fails and writes nothing.
    ///
    /// Both lockless cases are for a publish with no cover. One with a
    /// cover ([`Snapshot::cover`]) always takes its lock set, and a lock
    /// that does not open or lock fails it, whatever else is true.
    ///
    /// The rename is the only write to the target, so a crash leaves the
    /// old file or the new one. A crash before the pin write leaves the pin
    /// as it was, which records nothing that was not published.
    pub fn publish<F>(
        &self,
        staged: crate::vault::Staged,
        record: Option<F>,
    ) -> Result<Publish, String>
    where
        F: FnOnce(Option<&TrustPin>, &crate::git::HeadState, Option<&str>) -> TrustPin,
    {
        #[cfg(test)]
        test_hooks::run(&test_hooks::BEFORE_LOCK);
        let mut writes = signer_pin_available();
        // A save that decided by a cover checks it under the lock set of its
        // id, so it needs the set whatever the pin says (the closure below
        // fails when there is no pin directory to hold it).
        let covered = self.covers.is_some();
        let needs_lock = covered
            || (pin_path(&self.vault_path).is_some()
                && (writes || self.token.pin.file.is_some() || self.token.pin.sidecar.is_some()));
        // Lock order: the caller may hold the vault lock; this takes the
        // pin lock after it, and nothing below takes another lock.
        let mut unlocked = None;
        let id = self
            .observed
            .as_ref()
            .map(|(id, _)| id.clone())
            .or_else(|| self.pin.as_ref().map(|p| p.vault_id.clone()))
            .filter(|id| !id.is_empty());
        let lock_pin = || {
            let path = pin_path(&self.vault_path).ok_or_else(|| {
                LockError::other("no home directory to keep the trust pin in".to_string())
            })?;
            match &self.covers {
                Some((_, cover)) => lock_covering(&path, id.as_deref(), cover),
                None => lock_with_id(&path, id.as_deref()),
            }
        };
        let lock = match needs_lock.then(lock_pin).transpose() {
            Ok(lock) => lock,
            // A covered save fails closed, with or without a pin: without
            // the lock set it could not know the records it decided by are
            // still as it read them.
            Err(e) if covered => return Err(self.covered_lock_error(&e)),
            // No pin and no sidecar for this vault: the decision rests on no
            // recorded trust state, so no concurrent writer (a host process
            // sharing a read-only bind mount, say) can change what it was
            // made against. Publish as murk 0.15.2 did, without the lock and
            // without a pin write. The comparison below still refuses a
            // target, or a pin or sidecar, that appeared since the snapshot.
            Err(e)
                if e.read_only
                    && self.token.pin.file.is_none()
                    && self.token.pin.sidecar.is_none() =>
            {
                unlocked = Some((e.message, writes && record.is_some()));
                writes = false;
                None
            }
            // A pin or sidecar exists: another process that shares the
            // directory may still write it (a revocation from the host of a
            // read-only bind mount), so the publish needs the lock.
            Err(e) if e.read_only => return Err(self.read_only_pin_error(&e)),
            Err(e) => return Err(e.into()),
        };
        if read_target(&self.target)? != self.token.target {
            return Ok(Publish::TargetChanged);
        }
        let raw = read_raw(&self.vault_path)?;
        let head = crate::trust::head_of(&self.vault_path);
        let commit = crate::trust::commit_of(&self.vault_path);
        if raw != self.token.pin || head != self.token.head || commit != self.token.commit {
            return Ok(Publish::TrustChanged);
        }
        if let Some((id, cover)) = &self.covers
            && crate::handover::Cover::now(id) != *cover
        {
            return Ok(Publish::TrustChanged);
        }
        #[cfg(test)]
        test_hooks::run(&test_hooks::UNDER_LOCK);
        staged.persist(&self.target).map_err(|e| e.to_string())?;
        match unlocked {
            Some((cause, true)) => eprintln!(
                "warn {cause}. {} is written, but the trust pin is not updated: the trusted signers, groups, grants, rollback mark, branch and commit of this save are not recorded",
                self.target.display()
            ),
            Some((cause, false)) => eprintln!(
                "warn {cause}. {} is written without the trust pin lock",
                self.target.display()
            ),
            None => {}
        }
        if let Some(record) = record.filter(|_| writes) {
            let pin = record(self.pin.as_ref(), &head, commit.as_deref());
            let observed = self.observed.as_ref().map(|(_, o)| o);
            if let Err(e) = write_recording(
                &self.vault_path,
                lock.as_ref().and_then(|l| l.id.as_deref()),
                self.pin.as_ref(),
                &pin,
                observed,
            ) {
                eprintln!("warn {e}");
            }
        }
        Ok(Publish::Published)
    }

    /// Why a publish with a pin or sidecar cannot take its lock because the
    /// pin directory or the lock file is not writable.
    fn read_only_pin_error(&self, e: &LockError) -> String {
        let dir = pin_path(&self.vault_path)
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_default();
        let (cause, fix) = if e.lock_file {
            (
                format!(
                    "The lock file in the trust pin directory {} does not open for writing",
                    dir.display()
                ),
                "Make the lock file writable, or delete it so that murk makes a new one",
            )
        } else {
            (
                format!("The trust pin directory {} is read-only", dir.display()),
                "Run murk with a writable HOME",
            )
        };
        format!(
            "{}. {cause}. The directory holds a trust pin for {}, so murk cannot write the vault under the pin's lock. Nothing was written. {fix}. (MURK_NO_SIGNER_PIN helps only on a machine that has no pin for this vault.)",
            e.message, self.vault_path
        )
    }

    /// Why a publish with a cover cannot take its lock set, with or without
    /// a pin at the path.
    fn covered_lock_error(&self, e: &LockError) -> String {
        format!(
            "{}. This save stages for other members, decided by the 3.x trust records of this vault on this machine, so murk writes {} only while it holds the locks of those records. Nothing was written. Make the trust pin directory (under HOME) and its lock files writable, then run the command again. (MURK_NO_SIGNER_PIN does not lift this.)",
            e.message, self.vault_path
        )
    }
}

/// The bytes of the target file, or `None` when it does not exist.
fn read_target(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// Test hooks around the publish section: each runs once per publish, on
/// the thread that publishes, while it is set.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;

    pub(crate) type Hook = RefCell<Option<Box<dyn FnMut()>>>;

    thread_local! {
        /// After the result is prepared and before the pin lock is taken.
        pub(crate) static BEFORE_LOCK: Hook = const { RefCell::new(None) };
        /// Under the pin lock, after the token matched, before the rename.
        pub(crate) static UNDER_LOCK: Hook = const { RefCell::new(None) };
        /// In a save, just before the vault is signed.
        pub(crate) static BEFORE_SIGN: Hook = const { RefCell::new(None) };
        /// In [`super::read`], after the unlocked read found a record to
        /// copy, before the pin lock is taken.
        pub(crate) static BEFORE_COPY: Hook = const { RefCell::new(None) };
        /// Whether [`super::write`] fails after it wrote the sidecar and
        /// before it writes the pin file.
        pub(crate) static FAIL_AFTER_SIDECAR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The injected failure of [`FAIL_AFTER_SIDECAR`].
    pub(crate) fn fail_after_sidecar() -> Result<(), String> {
        if FAIL_AFTER_SIDECAR.with(std::cell::Cell::get) {
            return Err("injected failure after the sidecar write".into());
        }
        Ok(())
    }

    /// Set `hook` on this thread.
    pub(crate) fn set(hook: &'static std::thread::LocalKey<Hook>, f: impl FnMut() + 'static) {
        hook.with(|h| *h.borrow_mut() = Some(Box::new(f)));
    }

    /// Run `hook` if it is set on this thread.
    pub(crate) fn run(hook: &'static std::thread::LocalKey<Hook>) {
        let Some(mut f) = hook.with(|h| h.borrow_mut().take()) else {
            return;
        };
        f();
        hook.with(|h| {
            let mut slot = h.borrow_mut();
            if slot.is_none() {
                *slot = Some(f);
            }
        });
    }
}

/// Write the pin file atomically: a `0600` temp file in the same directory,
/// fsynced, then renamed over `path`. A symlink at `path` is refused outright —
/// pins are integrity data, and writing through a planted link would clobber
/// its target and let whoever controls that target steer the pin. The rename
/// replaces a directory entry and never follows a link, so a symlink planted
/// after the check cannot redirect the write either.
pub(crate) fn write_pin_file(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the pin is a symlink — refusing to follow it",
        ));
    }
    let dir = path.parent().unwrap_or(std::path::Path::new("."));
    let tmp = crate::fsutil::stage_0600(dir, &[contents])?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The value record and the record of when groups changed survive a
    /// write, a sidecar written before them still parses, and either alone
    /// is state a sidecar with no pin file keeps.
    #[test]
    fn the_group_records_round_trip_and_an_older_sidecar_parses() {
        let mut sidecar = Sidecar::default();
        sidecar.group_values.insert(
            "main".into(),
            GroupValues {
                generation: 7,
                groups: BTreeMap::from([(
                    "ops".to_string(),
                    BTreeMap::from([("K".to_string(), "d".repeat(32))]),
                )]),
                me: BTreeMap::new(),
                retired: BTreeMap::from([(
                    "ops".to_string(),
                    BTreeMap::from([("K".to_string(), vec!["e".repeat(32)])]),
                )]),
                retired_me: BTreeMap::new(),
            },
        );
        sidecar.groups_changed_at.insert("ops".into(), 5);
        sidecar.group_members_seen.insert(
            "ops".into(),
            BTreeMap::from([(
                "age1bob".to_string(),
                MemberSeen {
                    in_group: false,
                    at: 6,
                    on: "main".into(),
                },
            )]),
        );
        let text = serde_json::to_string(&sidecar).unwrap();
        assert_eq!(serde_json::from_str::<Sidecar>(&text).unwrap(), sidecar);
        assert!(sidecar.records_state());
        let older: Sidecar = serde_json::from_str(r#"{"v":1,"vault_id":"x"}"#).unwrap();
        assert!(older.group_values.is_empty() && older.groups_changed_at.is_empty());
        let only_changed = Sidecar {
            groups_changed_at: BTreeMap::from([("ops".to_string(), 1)]),
            ..Sidecar::default()
        };
        assert!(only_changed.records_state());
    }

    /// Sandbox HOME so the pin lands in a temp dir, and serialize with other
    /// tests that mutate HOME.
    fn with_home<T>(f: impl FnOnce(&str) -> T) -> T {
        use crate::testutil::ENV_LOCK;
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().unwrap();
        let prev = std::env::var_os("HOME");
        unsafe { std::env::set_var("HOME", dir.path()) };
        unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
        let out = f(dir.path().to_str().unwrap());
        match prev {
            Some(v) => unsafe { std::env::set_var("HOME", v) },
            None => unsafe { std::env::remove_var("HOME") },
        }
        out
    }

    /// The fixture gives alice the key her vault was signed under: an age
    /// signer whose own key this machine does not believe has no word to
    /// vouch with, so an entry pinned on it does not count.
    #[test]
    fn a_key_pinned_on_a_signers_word_counts_only_while_that_signer_is_trusted() {
        let mut pin = TrustPin {
            v: PIN_VERSION,
            trusted: ["age1alice".into(), "age1bob".into()].into(),
            signers: [
                ("age1alice".into(), "vk-alice".into()),
                ("age1bob".into(), "vk-bob".into()),
            ]
            .into(),
            added_by: [("age1bob".into(), "age1alice".into())].into(),
            ..Default::default()
        };
        assert_eq!(
            pin.pinned_key("age1bob").map(String::as_str),
            Some("vk-bob")
        );
        let mut unbelieved = pin.clone();
        unbelieved.signers.remove("age1alice");
        assert_eq!(unbelieved.pinned_key("age1bob"), None);
        pin.trusted.remove("age1alice");
        assert_eq!(pin.pinned_key("age1bob"), None);
    }

    /// Under MURK_STRICT or MURK_AGENT the warning about a key directory
    /// that git tracks names no path and repeats no git error, which can
    /// hold one. Otherwise it names both, so the user can fix it.
    #[test]
    fn committed_warning_hides_paths_and_git_errors_when_asked() {
        let dir = Path::new("/home/u/.config/murk/keys");
        let answers = [
            Committed::Tracked("/home/u/.config/murk/keys/abc".into()),
            Committed::Unknown(vec!["fatal: not a git repository: /srv/x/.git".into()]),
        ];
        for answer in &answers {
            let hidden = committed_warning(answer, "the key store", dir, "it is not used", true);
            assert_eq!(hidden.len(), 1, "{hidden:?}");
            assert!(!hidden[0].contains('/'), "{hidden:?}");
            let shown = committed_warning(answer, "the key store", dir, "it is not used", false);
            assert!(shown[0].contains("/home/u/.config/murk/keys"), "{shown:?}");
        }
        let shown = committed_warning(&answers[1], "the key store", dir, "it is not used", false);
        assert_eq!(shown[1], "  git: fatal: not a git repository: /srv/x/.git");
    }

    /// A long-lived process (a binding, `murk mcp`) that saw an untracked
    /// pin directory must stop using it once git tracks a file there, and
    /// use it again once git no longer does.
    #[test]
    fn committed_dir_follows_the_index_within_one_process() {
        let repo = tempfile::tempdir().unwrap();
        let root = repo.path();
        let git = |args: &[&str]| {
            let ok = crate::git::git_command()
                .arg("-C")
                .arg(root)
                .args(args)
                .status()
                .unwrap()
                .success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        let dir = root.join("home").join("signer-pins");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pin.json"), "{}").unwrap();
        let committed = || committed_dir(&dir, "the test directory", "nothing happens", false);

        assert!(!committed(), "an untracked file is not committed");
        git(&["add", "--", "home/signer-pins/pin.json"]);
        assert!(committed(), "the same process sees the file git now tracks");
        git(&["rm", "-q", "--cached", "--", "home/signer-pins/pin.json"]);
        assert!(!committed(), "and sees it untracked again");
    }

    #[test]
    fn legacy_pin_keeps_only_the_downgrade_bit() {
        with_home(|_| {
            let path = pin_path("/proj/.murk").unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(
                &path,
                r#"{"signers":{"age1mallory":"vkMALLORY"},"was_signed":true}"#,
            )
            .unwrap();
            let pin = read("/proj/.murk").unwrap().unwrap();
            assert!(pin.was_signed);
            assert!(
                pin.signers.is_empty(),
                "TOFU registry entries carry no trust"
            );
            assert!(!pin.has_trust());
        });
    }

    #[test]
    fn corrupt_pin_is_an_error_not_an_empty_pin() {
        with_home(|_| {
            let path = pin_path("/proj/.murk").unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "{not json").unwrap();
            assert!(read("/proj/.murk").unwrap_err().contains("corrupt"));
        });
    }

    #[test]
    fn dot_prefixed_paths_share_one_pin() {
        with_home(|home| {
            let dir = std::path::Path::new(home).join("repo");
            std::fs::create_dir_all(&dir).unwrap();
            let a = dir.join(".murk");
            let b = dir.join(".").join(".murk");
            assert_eq!(pin_path(a.to_str().unwrap()), pin_path(b.to_str().unwrap()));
        });
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_pin_is_refused_and_its_target_untouched() {
        with_home(|home| {
            let path = pin_path("/proj/.murk").unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let target = std::path::Path::new(home).join("victim");
            std::fs::write(&target, "original").unwrap();
            std::os::unix::fs::symlink(&target, &path).unwrap();

            assert!(write("/proj/.murk", &TrustPin::default()).is_err());

            assert_eq!(std::fs::read_to_string(&target).unwrap(), "original");
            assert!(
                std::fs::symlink_metadata(&path)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn new_pin_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        with_home(|_| {
            write("/proj/.murk", &TrustPin::default()).unwrap();
            let mode = std::fs::metadata(pin_path("/proj/.murk").unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        });
    }

    #[test]
    fn opt_out_reads_an_existing_pin_and_never_writes_it() {
        with_home(|_| {
            let pin = TrustPin {
                generation: 7,
                ..TrustPin::default()
            };
            write("/proj/.murk", &pin).unwrap();
            let file = pin_path("/proj/.murk").unwrap();
            let before = std::fs::read(&file).unwrap();

            unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
            let read_back = read("/proj/.murk");
            let wrote = write("/proj/.murk", &TrustPin::default());
            let updated = update("/proj/.murk", |_| Ok(Some(TrustPin::default())));
            let created = write("/other/.murk", &TrustPin::default());
            unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };

            assert_eq!(read_back.unwrap().unwrap().generation, 7);
            assert!(wrote.unwrap_err().contains("MURK_NO_SIGNER_PIN"));
            assert!(updated.unwrap_err().contains("MURK_NO_SIGNER_PIN"));
            assert!(created.is_err());
            assert_eq!(std::fs::read(&file).unwrap(), before);
            assert!(!pin_path("/other/.murk").unwrap().exists());
        });
    }

    /// The pin file as murk 0.15 parses it: the fields it knows, each kept
    /// as written. serde drops every other field, as 0.15 does.
    #[derive(Serialize, Deserialize)]
    struct Pin015 {
        #[serde(default)]
        v: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        vault_id: serde_json::Value,
        #[serde(default)]
        generation: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        branches: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        ever_trusted: serde_json::Value,
        #[serde(default)]
        trusted: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        grants: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        groups: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        signers: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        added_by: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        removed: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        removed_on: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        removed_at_commit: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        head: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        branch_heads: serde_json::Value,
        #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
        accepted_pre_upgrade: serde_json::Value,
        #[serde(default)]
        was_signed: serde_json::Value,
    }

    /// A murk 0.15 component that shares `HOME` rewrites the pin: it parses
    /// the pin into its own struct, moves the counter, and writes it back.
    /// The fields new in this release live in the sidecar, which it never
    /// opens, so they survive: the sidecar's bytes are unchanged, and this
    /// release reads the recorded deletion and the identity fields back.
    #[test]
    fn row_r_l_oldpin_sidecar() {
        with_home(|home| {
            let repo = Path::new(home).join("repo");
            std::fs::create_dir_all(&repo).unwrap();
            let init = crate::git::git_command()
                .args(["init", "-q"])
                .current_dir(&repo)
                .status()
                .unwrap();
            assert!(init.success());
            let vault = repo.join(".murk");
            let vault = vault.to_str().unwrap();

            let mut pin = TrustPin {
                vault_id: "id-1".into(),
                generation: 3,
                trusted: BTreeSet::from(["age1alice".to_string()]),
                ..TrustPin::default()
            };
            pin.sidecar.deleted_groups.insert(
                "ops".into(),
                BTreeSet::from(["age1alice".to_string(), "age1bob".to_string()]),
            );
            pin.sidecar.identity_siblings.insert("copy.murk".into());
            pin.sidecar.revoked_grants_seen.insert(
                "age1grant".into(),
                BTreeSet::from(["00112233445566778899aabbccddeeff".to_string()]),
            );
            pin.sidecar.readmitted_grants.insert(
                "age1other".into(),
                BTreeSet::from(["ffeeddccbbaa99887766554433221100".to_string()]),
            );
            pin.sidecar.grants_live_on.insert(
                "age1live".into(),
                BTreeMap::from([("main".to_string(), String::new())]),
            );
            write(vault, &pin).unwrap();
            let written = read(vault).unwrap().unwrap();
            eprintln!("ROW R-L-oldpin:sidecar DECISIVE");
            assert_eq!(
                written.sidecar.path, ".murk",
                "the sidecar records the path"
            );
            assert!(
                !written.sidecar.repo_dir.is_empty(),
                "the sidecar records the repository"
            );

            let pin_file = existing_pin_path(vault).unwrap();
            let sidecar_file = sidecar_path(&pin_file);
            let sidecar_before = std::fs::read(&sidecar_file).unwrap_or_default();
            let mut old: Pin015 =
                serde_json::from_slice(&std::fs::read(&pin_file).unwrap()).unwrap();
            old.generation = serde_json::json!(4);
            std::fs::write(&pin_file, serde_json::to_string_pretty(&old).unwrap()).unwrap();

            let after = read(vault).unwrap().unwrap();
            assert_eq!(after.generation, 4, "the older component's write took");
            assert_eq!(
                std::fs::read(&sidecar_file).unwrap_or_default(),
                sidecar_before,
                "the sidecar's bytes are unchanged"
            );
            assert_eq!(
                after.sidecar.deleted_groups, written.sidecar.deleted_groups,
                "the recorded deletion survives"
            );
            assert_eq!(
                after.sidecar.identity_siblings, written.sidecar.identity_siblings,
                "the identity siblings survive"
            );
            assert_eq!(
                (&after.sidecar.repo_dir, &after.sidecar.path),
                (&written.sidecar.repo_dir, &written.sidecar.path),
                "the repository and path survive"
            );
            assert_eq!(
                (
                    &after.sidecar.revoked_grants_seen,
                    &after.sidecar.readmitted_grants,
                    &after.sidecar.grants_live_on
                ),
                (
                    &written.sidecar.revoked_grants_seen,
                    &written.sidecar.readmitted_grants,
                    &written.sidecar.grants_live_on
                ),
                "the revoked grants seen, the re-admitted ids and the live sightings survive"
            );
            assert!(
                !written.sidecar.revoked_grants_seen.is_empty(),
                "the sidecar holds the revoked grants seen"
            );
        });
    }

    /// A sidecar that records another vault id than the pin's is dropped:
    /// an older murk accepted another vault at this path, so the records
    /// belong to the old vault. The next write records the pin's id.
    #[test]
    fn a_sidecar_of_another_vault_id_is_dropped() {
        with_home(|_| {
            let mut pin = TrustPin {
                vault_id: "id-1".into(),
                ..TrustPin::default()
            };
            pin.sidecar
                .deleted_groups
                .insert("ops".into(), BTreeSet::from(["age1bob".to_string()]));
            write("/proj/.murk", &pin).unwrap();
            let pin_file = pin_path("/proj/.murk").unwrap();
            let mut other: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&pin_file).unwrap()).unwrap();
            other["vault_id"] = serde_json::json!("id-2");
            std::fs::write(&pin_file, other.to_string()).unwrap();

            let read_back = read("/proj/.murk").unwrap().unwrap();
            assert_eq!(read_back.sidecar, Sidecar::default());
            write("/proj/.murk", &read_back).unwrap();
            let sidecar: Sidecar =
                serde_json::from_slice(&std::fs::read(sidecar_path(&pin_file)).unwrap()).unwrap();
            assert_eq!(sidecar.vault_id, "id-2");
            assert!(sidecar.deleted_groups.is_empty());
        });
    }

    // -- publication under the pin lock --

    /// A vault file at `<home>/work/.murk` holding `old`, and its path.
    fn old_target(home: &str) -> String {
        let dir = Path::new(home).join("work");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join(".murk");
        std::fs::write(&target, b"old").unwrap();
        target.to_str().unwrap().to_string()
    }

    type Record = fn(Option<&TrustPin>, &crate::git::HeadState, Option<&str>) -> TrustPin;

    #[test]
    fn row_r_i5_race_reentrant() {
        // The real publish section runs to completion while it holds the
        // pin lock: the rename, then the sidecar and pin writes, which take
        // no lock. It never asks for the lock it holds.
        with_home(|home| {
            let vp = old_target(home);
            let (tx, rx) = std::sync::mpsc::channel();
            let thread_vp = vp.clone();
            std::thread::spawn(move || {
                let target = Path::new(&thread_vp);
                let snapshot = Snapshot::take(&thread_vp, target).unwrap();
                let staged = crate::vault::stage(target, &crate::testutil::empty_vault()).unwrap();
                let record: Record = |prior, _, _| TrustPin {
                    v: PIN_VERSION,
                    vault_id: "00112233445566778899aabbccddeeff".into(),
                    generation: 7,
                    ..prior.cloned().unwrap_or_default()
                };
                let published = snapshot.publish(staged, Some(record));
                let held = PIN_LOCKS_HELD.with(std::cell::Cell::get);
                let _ = tx.send((published, held));
            });
            let (published, held) = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("the publish completes within 5 seconds");
            assert_eq!(published, Ok(Publish::Published));
            assert_eq!(held, 0, "the pin lock is released");
            assert!(
                crate::vault::read(Path::new(&vp)).is_ok(),
                "the result replaced the vault file"
            );
            eprintln!("ROW R-I5-race:reentrant DECISIVE");
            let pin = read(&vp).unwrap().expect("the own-save pin is written");
            assert_eq!(pin.generation, 7);
            let sidecar: Sidecar = serde_json::from_slice(
                &std::fs::read(sidecar_path(&pin_path(&vp).unwrap())).unwrap(),
            )
            .unwrap();
            assert_eq!(sidecar.vault_id, "00112233445566778899aabbccddeeff");
        });
    }

    #[test]
    fn row_r_i5_lockorder() {
        // Under the pin lock, a request for the vault lock or the pin lock
        // fails at once with the lock-order error. Neither blocks.
        with_home(|home| {
            let vp = old_target(home);
            let (tx, rx) = std::sync::mpsc::channel();
            let thread_vp = vp.clone();
            std::thread::spawn(move || {
                let target = Path::new(&thread_vp);
                let results = std::rc::Rc::new(std::cell::RefCell::new(None));
                let (seen, hook_vp) = (results.clone(), thread_vp.clone());
                test_hooks::set(&test_hooks::UNDER_LOCK, move || {
                    let vault_lock = crate::vault::lock(Path::new(&hook_vp))
                        .map(drop)
                        .map_err(|e| e.to_string());
                    let pin_update = update(&hook_vp, |_| {
                        Ok(Some(TrustPin {
                            v: PIN_VERSION,
                            generation: 99,
                            ..TrustPin::default()
                        }))
                    });
                    *seen.borrow_mut() = Some((vault_lock, pin_update));
                });
                let snapshot = Snapshot::take(&thread_vp, target).unwrap();
                let staged = crate::vault::stage(target, &crate::testutil::empty_vault()).unwrap();
                snapshot.publish(staged, None::<Record>).unwrap();
                let _ = tx.send(results.borrow_mut().take());
            });
            eprintln!("ROW R-I5-lockorder DECISIVE");
            let (vault_lock, pin_update) = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("neither lock request blocks")
                .expect("the hook ran under the pin lock");
            assert!(
                vault_lock.as_ref().is_err_and(|e| e.contains(LOCK_ORDER)),
                "{vault_lock:?}"
            );
            assert_eq!(pin_update, Err(LOCK_ORDER.to_string()));
            assert_eq!(read(&vp).unwrap(), None, "nothing wrote a pin");
        });
    }

    // -- the sidecar copy of the removal records --

    const BOB: &str = "age1bob";

    /// A pin for `/proj/.murk` whose file records bob as removed at 4 on
    /// `main`, as murk 0.15 writes it: no sidecar.
    fn pin_without_copy() -> PathBuf {
        let pin = TrustPin {
            v: PIN_VERSION,
            vault_id: "id-1".into(),
            generation: 4,
            trusted: BTreeSet::from(["age1alice".to_string()]),
            removed: BTreeMap::from([(BOB.to_string(), 4)]),
            removed_on: BTreeMap::from([(BOB.to_string(), BTreeSet::from(["main".to_string()]))]),
            removed_at_commit: BTreeMap::from([(BOB.to_string(), "c0ffee".to_string())]),
            ..TrustPin::default()
        };
        let file = pin_path("/proj/.murk").unwrap();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, serde_json::to_string_pretty(&pin).unwrap()).unwrap();
        file
    }

    /// The sidecar of `pin_file` as written, or `None`.
    fn sidecar_on_disk(pin_file: &Path) -> Option<Sidecar> {
        let bytes = std::fs::read(sidecar_path(pin_file)).ok()?;
        Some(serde_json::from_slice(&bytes).unwrap())
    }

    /// How many times [`read`] went on to copy (the pin lock is taken only
    /// then), counted on this thread.
    fn count_copies() -> std::rc::Rc<std::cell::Cell<u32>> {
        let copies = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = copies.clone();
        test_hooks::set(&test_hooks::BEFORE_COPY, move || seen.set(seen.get() + 1));
        copies
    }

    /// SPEC.md, Moving a 3.x vault to 4.0, Which 3.x records judge a move: the
    /// states a decision publishes against are taken before the anchor is
    /// read, so a change that the anchor's own read makes (it copies a
    /// removal record into the sidecar) differs from them at the publish,
    /// and a change at any later point cannot hide in them.
    #[test]
    fn the_states_of_a_move_are_taken_before_its_anchor_is_read() {
        with_home(|_| {
            pin_without_copy();
            let records =
                crate::migration::records::MoveRecords::read("id-1", "/proj/.murk").unwrap();
            assert!(
                records.anchor.is_some(),
                "the anchor is the pin of the path"
            );
            assert_ne!(
                records.cover(),
                crate::handover::Cover::now("id-1"),
                "the anchor's read changed the pin's state after the states were taken"
            );
            // Nothing left to copy: what is read now is what stands.
            let again =
                crate::migration::records::MoveRecords::read("id-1", "/proj/.murk").unwrap();
            assert_eq!(again.cover(), crate::handover::Cover::now("id-1"));
        });
    }

    #[test]
    fn row_r_l_oldpin_copy() {
        // (a) The first read copies a pin-file record into the sidecar and
        // leaves the pin file. (b) The next read finds nothing to copy: it
        // takes no lock and writes nothing.
        with_home(|_| {
            let file = pin_without_copy();
            let pin_bytes = std::fs::read(&file).unwrap();
            let copies = count_copies();
            read("/proj/.murk").unwrap().unwrap();
            eprintln!("ROW R-L-oldpin:copy DECISIVE");
            assert_eq!(copies.get(), 1);
            let sidecar = sidecar_on_disk(&file).expect("the first read writes the sidecar");
            let pin: TrustPin = serde_json::from_slice(&pin_bytes).unwrap();
            assert_eq!(sidecar.removals, pin.removal_records());
            assert_eq!(
                sidecar.vault_id, "id-1",
                "the copy records the pin's vault id"
            );
            assert_eq!(
                std::fs::read(&file).unwrap(),
                pin_bytes,
                "the pin file is unchanged"
            );

            let meta = std::fs::metadata(sidecar_path(&file)).unwrap();
            read("/proj/.murk").unwrap().unwrap();
            assert_eq!(copies.get(), 1, "the second read does not copy");
            let again = std::fs::metadata(sidecar_path(&file)).unwrap();
            assert_eq!(meta.modified().unwrap(), again.modified().unwrap());
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert_eq!(meta.ino(), again.ino(), "the sidecar was not rewritten");
            }
        });
    }

    #[test]
    fn row_r_l_oldpin_copy_union() {
        // A murk 0.15 component clears the record between the unlocked read
        // and the copy under the lock: the copy keeps it.
        with_home(|_| {
            let file = pin_without_copy();
            let hook_file = file.clone();
            test_hooks::set(&test_hooks::BEFORE_COPY, move || {
                let mut pin: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&hook_file).unwrap()).unwrap();
                pin["removed"] = serde_json::json!({});
                pin["removed_on"] = serde_json::json!({});
                pin["removed_at_commit"] = serde_json::json!({});
                std::fs::write(&hook_file, pin.to_string()).unwrap();
            });
            read("/proj/.murk").unwrap().unwrap();
            eprintln!("ROW R-L-oldpin:copy-union DECISIVE");
            let sidecar = sidecar_on_disk(&file).expect("the copy was written");
            assert_eq!(sidecar.removals.get(BOB).map(|r| r.at), Some(4));
            let pin = read("/proj/.murk").unwrap().unwrap();
            assert_eq!(pin.removed.get(BOB), Some(&4), "the record still applies");
        });
    }

    #[test]
    fn row_r_l_oldpin_held() {
        // A pin update that writes no pin still copies the record.
        with_home(|_| {
            let file = pin_without_copy();
            let pin_bytes = std::fs::read(&file).unwrap();
            update("/proj/.murk", |_| Ok(None)).unwrap();
            eprintln!("ROW R-L-oldpin:held DECISIVE");
            let sidecar = sidecar_on_disk(&file).expect("the update copies the record");
            assert_eq!(sidecar.removals.get(BOB).map(|r| r.at), Some(4));
            assert_eq!(
                std::fs::read(&file).unwrap(),
                pin_bytes,
                "the pin file is unchanged"
            );
        });
    }

    #[test]
    fn row_r_l_oldpin_removals() {
        // A murk 0.15 component clears bob's record in the pin file and
        // trusts him again. The sidecar, which it never opens, keeps the
        // copy, and a read lays it over the pin file.
        with_home(|_| {
            let file = pin_without_copy();
            read("/proj/.murk").unwrap().unwrap();
            let sidecar_bytes = std::fs::read(sidecar_path(&file)).unwrap();
            let mut old: Pin015 = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            old.removed = serde_json::json!({});
            old.removed_on = serde_json::json!({"age1bob": ["feature"]});
            old.removed_at_commit = serde_json::Value::Null;
            old.trusted = serde_json::json!(["age1alice", BOB]);
            old.generation = serde_json::json!(13);
            std::fs::write(&file, serde_json::to_string_pretty(&old).unwrap()).unwrap();

            let pin = read("/proj/.murk").unwrap().unwrap();
            eprintln!("ROW R-L-oldpin:removals DECISIVE");
            assert_eq!(pin.removed.get(BOB), Some(&4));
            assert_eq!(
                pin.removed_on.get(BOB),
                Some(&BTreeSet::from(["main".to_string()])),
                "the copy's branches replace those of a cleared record"
            );
            assert_eq!(
                pin.removed_at_commit.get(BOB).map(String::as_str),
                Some("c0ffee")
            );
            assert!(!pin.trusted.contains(BOB), "bob is not trusted");
            assert_eq!(std::fs::read(sidecar_path(&file)).unwrap(), sidecar_bytes);
        });
    }

    #[test]
    fn the_overlay_takes_the_wider_removal() {
        let mut pin = TrustPin {
            removed: BTreeMap::from([(BOB.to_string(), 4), ("age1carol".to_string(), 6)]),
            removed_on: BTreeMap::from([
                (BOB.to_string(), BTreeSet::from(["main".to_string()])),
                (
                    "age1carol".to_string(),
                    BTreeSet::from(["main".to_string()]),
                ),
            ]),
            trusted: BTreeSet::from([BOB.to_string()]),
            ..TrustPin::default()
        };
        let records = BTreeMap::from([
            (
                BOB.to_string(),
                RemovalRecord {
                    at: 7,
                    on: Some(BTreeSet::from(["dev".to_string()])),
                    at_commit: Some("c1".into()),
                },
            ),
            (
                "age1carol".to_string(),
                RemovalRecord {
                    at: 2,
                    on: None,
                    at_commit: None,
                },
            ),
        ]);
        let restored = pin.overlay_removals(&records);
        assert_eq!(
            restored,
            vec![BOB.to_string()],
            "bob was trusted in the pin file"
        );
        assert_eq!(
            pin.removed,
            BTreeMap::from([(BOB.to_string(), 7), ("age1carol".into(), 6)])
        );
        assert_eq!(
            pin.removed_on.get(BOB),
            Some(&BTreeSet::from(["dev".to_string(), "main".to_string()]))
        );
        assert_eq!(
            pin.removed_on.get("age1carol"),
            None,
            "no entry applies everywhere"
        );
        assert!(pin.trusted.is_empty());
    }

    #[test]
    fn row_r_l_oldpin_order() {
        // The sidecar is written before the pin file. (a) A write that adds
        // a record and fails after the sidecar leaves the record in the
        // sidecar, so it applies. (b) A write that clears it and fails there
        // leaves it in the pin file: the next read keeps it and copies it
        // back, and the user runs the command again.
        with_home(|_| {
            let file = pin_path("/proj/.murk").unwrap();
            let pin = TrustPin {
                v: PIN_VERSION,
                vault_id: "id-1".into(),
                trusted: BTreeSet::from(["age1alice".to_string()]),
                ..TrustPin::default()
            };
            write("/proj/.murk", &pin).unwrap();
            let mut added = pin.clone();
            added.removed.insert(BOB.to_string(), 4);
            test_hooks::FAIL_AFTER_SIDECAR.with(|f| f.set(true));
            let failed = write("/proj/.murk", &added);
            test_hooks::FAIL_AFTER_SIDECAR.with(|f| f.set(false));
            assert!(failed.is_err());
            eprintln!("ROW R-L-oldpin:order DECISIVE");
            assert!(sidecar_on_disk(&file).unwrap().removals.contains_key(BOB));
            let on_disk: TrustPin = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            assert!(
                !on_disk.removed.contains_key(BOB),
                "the pin file was not written"
            );
            let read_back = read("/proj/.murk").unwrap().unwrap();
            assert_eq!(
                read_back.removed.get(BOB),
                Some(&4),
                "(a) the record applies"
            );

            write("/proj/.murk", &read_back).unwrap();
            let mut cleared = read("/proj/.murk").unwrap().unwrap();
            cleared.removed.remove(BOB);
            test_hooks::FAIL_AFTER_SIDECAR.with(|f| f.set(true));
            let failed = write("/proj/.murk", &cleared);
            test_hooks::FAIL_AFTER_SIDECAR.with(|f| f.set(false));
            assert!(failed.is_err());
            assert!(sidecar_on_disk(&file).unwrap().removals.is_empty());
            let pin = read("/proj/.murk").unwrap().unwrap();
            assert_eq!(
                pin.removed.get(BOB),
                Some(&4),
                "(b) the record still applies"
            );
            let copy = sidecar_on_disk(&file).unwrap();
            assert_eq!(copy.removals.get(BOB).map(|r| r.at), Some(4));
            write("/proj/.murk", &pin).unwrap();
            let on_disk: TrustPin = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            assert_eq!(
                on_disk.removed.get(BOB),
                Some(&4),
                "the next write mirrors it"
            );
        });
    }

    #[test]
    fn row_r_l_oldpin_other_vault() {
        // An older murk accepted another vault at this path: the pin records
        // id-2, the sidecar id-1 with bob's removal. The sidecar is dropped,
        // so the new vault is judged with no record for bob.
        with_home(|_| {
            let file = pin_without_copy();
            read("/proj/.murk").unwrap().unwrap();
            let mut pin: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            pin["vault_id"] = serde_json::json!("id-2");
            pin["removed"] = serde_json::json!({});
            pin["removed_on"] = serde_json::json!({});
            pin["removed_at_commit"] = serde_json::json!({});
            std::fs::write(&file, pin.to_string()).unwrap();
            let read_back = read("/proj/.murk").unwrap().unwrap();
            assert_eq!(read_back.vault_id, "id-2");
            eprintln!("ROW R-L-oldpin:other-vault DECISIVE");
            assert!(
                read_back.removed.is_empty(),
                "no record of the old vault applies"
            );
            assert_eq!(read_back.sidecar, Sidecar::default());
        });
    }

    #[test]
    fn row_r_l_oldpin_no_pin() {
        // The pin file is gone, its sidecar is not. The sidecar's records
        // apply to the vault of its id, with no trust decision, and to no
        // other vault.
        with_home(|home| {
            let dir = Path::new(home).join("proj");
            std::fs::create_dir_all(&dir).unwrap();
            let vault_file = dir.join(".murk");
            let vp = vault_file.to_str().unwrap();
            let mut vault = crate::testutil::empty_vault();
            vault.vault_id = "00112233445566778899aabbccddeeff".into();
            std::fs::write(&vault_file, serde_json::to_string(&vault).unwrap()).unwrap();
            let pin = TrustPin {
                v: PIN_VERSION,
                vault_id: "00112233445566778899aabbccddeeff".into(),
                trusted: BTreeSet::from(["age1alice".to_string()]),
                removed: BTreeMap::from([(BOB.to_string(), 4)]),
                ..TrustPin::default()
            };
            write(vp, &pin).unwrap();
            std::fs::remove_file(pin_path(vp).unwrap()).unwrap();

            eprintln!("ROW R-L-oldpin:no-pin DECISIVE");
            let read_back = read(vp).unwrap().expect("the sidecar applies");
            assert_eq!(read_back.removed.get(BOB), Some(&4));
            assert!(!read_back.has_trust(), "no trust decision comes with it");

            vault.vault_id = "ffeeddccbbaa99887766554433221100".into();
            std::fs::write(&vault_file, serde_json::to_string(&vault).unwrap()).unwrap();
            assert_eq!(read(vp).unwrap(), None, "another vault's file reads no pin");
        });
    }

    #[test]
    fn row_r_l_oldpin_no_pin_l1() {
        // The pin file is gone, its sidecar is not, and the sidecar holds
        // grant state but no removal record. The grant state still applies,
        // and the next pin write keeps it.
        with_home(|home| {
            let dir = Path::new(home).join("proj");
            std::fs::create_dir_all(&dir).unwrap();
            let vault_file = dir.join(".murk");
            let vp = vault_file.to_str().unwrap();
            let mut vault = crate::testutil::empty_vault();
            vault.vault_id = "00112233445566778899aabbccddeeff".into();
            std::fs::write(&vault_file, serde_json::to_string(&vault).unwrap()).unwrap();
            let seen = BTreeMap::from([(BOB.to_string(), BTreeSet::from(["id-1".to_string()]))]);
            let pin = TrustPin {
                v: PIN_VERSION,
                vault_id: "00112233445566778899aabbccddeeff".into(),
                trusted: BTreeSet::from(["age1alice".to_string()]),
                sidecar: Sidecar {
                    revoked_grants_seen: seen.clone(),
                    ..Sidecar::default()
                },
                ..TrustPin::default()
            };
            write(vp, &pin).unwrap();
            let pin_file = pin_path(vp).unwrap();
            std::fs::remove_file(&pin_file).unwrap();

            eprintln!("ROW R-L-oldpin:no-pin-l1 DECISIVE");
            let read_back = read(vp).unwrap().expect("the sidecar applies");
            assert_eq!(read_back.sidecar.revoked_grants_seen, seen);
            assert!(!read_back.has_trust(), "no trust decision comes with it");

            update(vp, |fresh| {
                let mut next = fresh.cloned().expect("the sidecar applies under the lock");
                next.trusted = BTreeSet::from(["age1alice".to_string()]);
                Ok(Some(next))
            })
            .unwrap();
            assert_eq!(
                sidecar_on_disk(&pin_file).map(|s| s.revoked_grants_seen),
                Some(seen),
                "the next pin write keeps the grant state"
            );
        });
    }

    #[test]
    fn a_read_under_the_pin_lock_is_a_lock_order_error() {
        with_home(|_| {
            pin_without_copy();
            let held = lock("/proj/.murk").unwrap();
            // Checked first, so a lock order that lets the request through
            // fails here instead of blocking on the lock this thread holds.
            assert_eq!(check_lock_order(), Err(LOCK_ORDER.to_string()));
            eprintln!("ROW R-I5-lockorder:read DECISIVE");
            assert_eq!(read("/proj/.murk"), Err(LOCK_ORDER.to_string()));
            drop(held);
            assert!(read("/proj/.murk").unwrap().is_some());
        });
    }

    // -- the publish section's lock and its errors --

    /// Sets `MURK_NO_SIGNER_PIN` until dropped. The caller is in [`with_home`].
    struct PinWritesOff;

    impl PinWritesOff {
        fn set() -> Self {
            unsafe { std::env::set_var("MURK_NO_SIGNER_PIN", "1") };
            Self
        }
    }

    impl Drop for PinWritesOff {
        fn drop(&mut self) {
            unsafe { std::env::remove_var("MURK_NO_SIGNER_PIN") };
        }
    }

    /// Write a pin file for `vp` that trusts alice, with no sidecar and no
    /// removal record (so a read copies nothing). Returns the pin file.
    fn plain_pin(vp: &str) -> PathBuf {
        let pin = TrustPin {
            v: PIN_VERSION,
            vault_id: "id-1".into(),
            generation: 2,
            trusted: BTreeSet::from(["age1alice".to_string()]),
            ..TrustPin::default()
        };
        let file = pin_path(vp).unwrap();
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, serde_json::to_string_pretty(&pin).unwrap()).unwrap();
        file
    }

    /// Publish an empty vault over `vp` from a fresh snapshot. Returns the
    /// result, whether this thread held the pin lock in the publish section
    /// (`None` when the section was not reached), and whether `record` ran.
    fn publish_once(vp: &str) -> (Result<Publish, String>, Option<bool>, bool) {
        let snapshot = Snapshot::take(vp, Path::new(vp)).unwrap();
        publish_snapshot(vp, &snapshot)
    }

    fn publish_snapshot(
        vp: &str,
        snapshot: &Snapshot,
    ) -> (Result<Publish, String>, Option<bool>, bool) {
        let held = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = held.clone();
        test_hooks::set(&test_hooks::UNDER_LOCK, move || {
            seen.set(Some(check_lock_order().is_err()));
        });
        let recorded = std::rc::Rc::new(std::cell::Cell::new(false));
        let ran = recorded.clone();
        let record = move |prior: Option<&TrustPin>, _: &crate::git::HeadState, _: Option<&str>| {
            ran.set(true);
            TrustPin {
                v: PIN_VERSION,
                vault_id: "00112233445566778899aabbccddeeff".into(),
                ..prior.cloned().unwrap_or_default()
            }
        };
        let staged = crate::vault::stage(Path::new(vp), &crate::testutil::empty_vault()).unwrap();
        let published = snapshot.publish(staged, Some(record));
        test_hooks::UNDER_LOCK.with(|h| h.borrow_mut().take());
        (published, held.get(), recorded.get())
    }

    #[cfg(unix)]
    fn running_as_root() -> bool {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    /// Make `dir` read-only until dropped.
    #[cfg(unix)]
    struct ReadOnly(PathBuf);

    #[cfg(unix)]
    impl ReadOnly {
        fn set(dir: &Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            Self(dir.to_path_buf())
        }
    }

    #[cfg(unix)]
    impl Drop for ReadOnly {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    #[test]
    fn a_publish_that_records_the_pin_holds_the_pin_lock() {
        // The first save of a vault: no pin and no sidecar yet. The pin it
        // records is written under the lock, so a concurrent writer of the
        // same pin cannot interleave.
        with_home(|home| {
            let vp = old_target(home);
            let (published, held, recorded) = publish_once(&vp);
            assert_eq!(published, Ok(Publish::Published));
            assert_eq!(held, Some(true), "the publish section holds the pin lock");
            assert!(recorded, "the own-save pin is recorded");
        });
    }

    #[test]
    fn with_pin_writes_off_and_no_pin_a_publish_takes_no_lock_and_records_nothing() {
        with_home(|home| {
            let vp = old_target(home);
            let _off = PinWritesOff::set();
            let (published, held, recorded) = publish_once(&vp);
            assert_eq!(published, Ok(Publish::Published));
            assert_eq!(held, Some(false), "no pin lock without a pin to guard");
            assert!(!recorded, "MURK_NO_SIGNER_PIN records no pin");
            assert_eq!(read(&vp).unwrap(), None, "no pin was written");
        });
    }

    #[test]
    fn with_pin_writes_off_a_publish_over_an_existing_pin_holds_its_lock() {
        // Another process may still write the pin (a revocation), so the
        // publish checks it under the lock even though it writes no pin.
        with_home(|home| {
            let vp = old_target(home);
            plain_pin(&vp);
            let _off = PinWritesOff::set();
            let (published, held, recorded) = publish_once(&vp);
            assert_eq!(published, Ok(Publish::Published));
            assert_eq!(held, Some(true));
            assert!(!recorded);
        });
    }

    const COVERED_ID: &str = "00112233445566778899aabbccddeeff";

    /// A change to a pin of the id: the other place's pin file, and the file
    /// a new pin would appear at.
    type Change = fn(&Path, &Path);

    /// A pin for vault id [`COVERED_ID`] in the pin file `file`.
    fn pin_of_id(file: &Path) {
        let pin = TrustPin {
            v: PIN_VERSION,
            vault_id: COVERED_ID.into(),
            generation: 2,
            ..TrustPin::default()
        };
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, serde_json::to_string_pretty(&pin).unwrap()).unwrap();
    }

    /// SPEC.md, Moving a 3.x vault to 4.0, Which 3.x records judge a move: a
    /// publish that decided by the pins of a vault id holds the lock of each
    /// of them with the pin lock and the id lock, and goes on only if every
    /// one is in the state the writer read.
    #[test]
    fn a_covered_publish_holds_the_lock_of_every_pin_it_read_and_checks_their_state() {
        with_home(|home| {
            let vp = old_target(home);
            let own = pin_path(&vp).unwrap();
            let other = own.with_file_name("aaaaaaaaaaaaaaaa.json");
            let appeared = own.with_file_name("bbbbbbbbbbbbbbbb.json");
            pin_of_id(&own);
            pin_of_id(&other);

            // While it publishes, nobody else can take the other place's lock.
            let states = crate::handover::Cover::now(COVERED_ID);
            assert_eq!(states.pins.len(), 2);
            let other_lock = other.with_extension("lock");
            let blocked = std::rc::Rc::new(std::cell::Cell::new(None));
            let seen = blocked.clone();
            test_hooks::set(&test_hooks::UNDER_LOCK, move || {
                let file = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&other_lock)
                    .unwrap();
                seen.set(Some(fs2::FileExt::try_lock_exclusive(&file).is_err()));
            });
            let mut snapshot = Snapshot::take(&vp, Path::new(&vp)).unwrap();
            snapshot.cover(COVERED_ID, states);
            let staged =
                crate::vault::stage(Path::new(&vp), &crate::testutil::empty_vault()).unwrap();
            let record: Record = |prior, _, _| TrustPin {
                v: PIN_VERSION,
                ..prior.cloned().unwrap_or_default()
            };
            let published = snapshot.publish(staged, Some(record));
            test_hooks::UNDER_LOCK.with(|h| h.borrow_mut().take());
            assert_eq!(published, Ok(Publish::Published));
            assert_eq!(
                blocked.get(),
                Some(true),
                "the lock of the other place is held under the publish"
            );

            // A pin of the id that changed, appeared or went refuses it.
            let cases: [(&str, Change); 3] = [
                ("changed", |other, _| {
                    let mut text = std::fs::read_to_string(other).unwrap();
                    text.push('\n');
                    std::fs::write(other, text).unwrap();
                }),
                ("appeared", |other, appeared| {
                    std::fs::copy(other, appeared).unwrap();
                }),
                ("went", |other, _| std::fs::remove_file(other).unwrap()),
            ];
            for (what, change) in cases {
                let vp = old_target(home);
                pin_of_id(&own);
                pin_of_id(&other);
                let _ = std::fs::remove_file(&appeared);
                let states = crate::handover::Cover::now(COVERED_ID);
                let mut snapshot = Snapshot::take(&vp, Path::new(&vp)).unwrap();
                snapshot.cover(COVERED_ID, states);
                change(&other, &appeared);
                let (published, held, recorded) = publish_snapshot(&vp, &snapshot);
                assert_eq!(published, Ok(Publish::TrustChanged), "{what}");
                assert_eq!(held, None, "{what}: refused before the rename");
                assert!(!recorded, "{what}");
                assert_eq!(std::fs::read(&vp).unwrap(), b"old", "{what}");
            }
        });
    }

    #[test]
    fn a_pin_directory_lost_after_the_snapshot_makes_the_publish_decide_again() {
        // The snapshot read a pin; before the publish, the pin directory
        // stops being usable (HOME is no longer absolute; a repository
        // starting to track the directory does the same). The publish
        // writes nothing and asks the caller to decide again, without the
        // pin, instead of failing on a lock it no longer needs.
        with_home(|home| {
            let vp = old_target(home);
            plain_pin(&vp);
            let snapshot = Snapshot::take(&vp, Path::new(&vp)).unwrap();
            assert!(snapshot.pin().is_some());
            unsafe { std::env::set_var("HOME", "") };
            let (published, _, recorded) = publish_snapshot(&vp, &snapshot);
            unsafe { std::env::set_var("HOME", home) };
            assert_eq!(published, Ok(Publish::TrustChanged));
            assert!(!recorded);
            assert_eq!(std::fs::read(&vp).unwrap(), b"old", "nothing was written");
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_pin_directory_that_holds_a_pin_refuses_the_publish() {
        if running_as_root() {
            return;
        }
        with_home(|home| {
            let vp = old_target(home);
            let pin_file = plain_pin(&vp);
            let _ro = ReadOnly::set(pin_file.parent().unwrap());
            let (published, held, _) = publish_once(&vp);
            let err = published.unwrap_err();
            assert!(err.contains("is read-only"), "{err}");
            assert!(err.contains("Nothing was written"), "{err}");
            assert!(err.contains("Run murk with a writable HOME"), "{err}");
            assert_eq!(held, None, "the publish section was not reached");
            assert_eq!(std::fs::read(&vp).unwrap(), b"old");
        });
    }

    #[cfg(unix)]
    #[test]
    fn an_unwritable_lock_file_in_a_writable_pin_directory_is_blamed() {
        use std::os::unix::fs::PermissionsExt;
        if running_as_root() {
            return;
        }
        with_home(|home| {
            let vp = old_target(home);
            let pin_file = plain_pin(&vp);
            let lock_file = pin_file.with_extension("lock");
            std::fs::write(&lock_file, b"").unwrap();
            std::fs::set_permissions(&lock_file, std::fs::Permissions::from_mode(0o400)).unwrap();
            let (published, _, _) = publish_once(&vp);
            let err = published.unwrap_err();
            assert!(
                err.contains("The lock file in the trust pin directory")
                    && err.contains("does not open for writing"),
                "{err}"
            );
            assert!(
                err.contains("Make the lock file writable, or delete it"),
                "{err}"
            );
            assert!(!err.contains("is read-only"), "{err}");
            assert_eq!(std::fs::read(&vp).unwrap(), b"old");
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_error_that_is_not_read_only_fails_the_publish_as_it_is() {
        // The lock file is a symlink, which murk never follows. That is not
        // a read-only directory: the error is the open error, and nothing
        // is published.
        with_home(|home| {
            let vp = old_target(home);
            let pin_file = plain_pin(&vp);
            let lock_file = pin_file.with_extension("lock");
            std::os::unix::fs::symlink(Path::new(home).join("elsewhere"), &lock_file).unwrap();
            let (published, held, _) = publish_once(&vp);
            let err = published.unwrap_err();
            assert!(err.starts_with("cannot open "), "{err}");
            assert!(!err.contains("read-only"), "{err}");
            assert!(!err.contains("MURK_NO_SIGNER_PIN"), "{err}");
            assert_eq!(held, None);
            assert_eq!(std::fs::read(&vp).unwrap(), b"old");
        });
    }

    #[test]
    fn a_target_that_exists_but_cannot_be_read_is_an_error_not_missing() {
        // Read as missing, a publish would replace a file it never read.
        with_home(|home| {
            let dir = Path::new(home).join("work");
            std::fs::create_dir_all(dir.join(".murk")).unwrap();
            let vp = dir.join(".murk");
            let err = Snapshot::take(vp.to_str().unwrap(), &vp)
                .err()
                .expect("an unreadable target is an error");
            assert!(err.starts_with("cannot read "), "{err}");
        });
    }

    #[test]
    fn a_pin_that_exists_but_cannot_be_read_is_an_error_not_missing() {
        with_home(|_| {
            let file = pin_path("/proj/.murk").unwrap();
            std::fs::create_dir_all(&file).unwrap();
            let err = read("/proj/.murk").unwrap_err();
            assert!(err.starts_with("cannot read trust pin "), "{err}");
        });
    }

    #[test]
    fn a_sidecar_without_its_pin_that_records_nothing_applies_to_nothing() {
        with_home(|home| {
            let dir = Path::new(home).join("proj");
            std::fs::create_dir_all(&dir).unwrap();
            let vault_file = dir.join(".murk");
            let vp = vault_file.to_str().unwrap();
            let mut vault = crate::testutil::empty_vault();
            vault.vault_id = "00112233445566778899aabbccddeeff".into();
            std::fs::write(&vault_file, serde_json::to_string(&vault).unwrap()).unwrap();
            let pin_file = pin_path(vp).unwrap();
            std::fs::create_dir_all(pin_file.parent().unwrap()).unwrap();
            let sidecar = Sidecar {
                vault_id: vault.vault_id.clone(),
                path: ".murk".into(),
                ..Sidecar::default()
            };
            std::fs::write(
                sidecar_path(&pin_file),
                serde_json::to_string(&sidecar).unwrap(),
            )
            .unwrap();
            assert_eq!(read(vp).unwrap(), None, "the load is a first use");
        });
    }

    #[test]
    fn peek_sidecars_lists_only_sidecars_whose_pin_records_the_same_vault() {
        with_home(|_| {
            let dir = pin_dir().unwrap();
            std::fs::create_dir_all(&dir).unwrap();
            let put = |hash: &str, pin_id: &str, sidecar_id: &str| {
                let pin = TrustPin {
                    v: PIN_VERSION,
                    vault_id: pin_id.into(),
                    ..TrustPin::default()
                };
                let sidecar = Sidecar {
                    vault_id: sidecar_id.into(),
                    ..Sidecar::default()
                };
                std::fs::write(
                    dir.join(format!("{hash}.json")),
                    serde_json::to_string(&pin).unwrap(),
                )
                .unwrap();
                std::fs::write(
                    dir.join(format!("{hash}.lineage.json")),
                    serde_json::to_string(&sidecar).unwrap(),
                )
                .unwrap();
            };
            put("same", "id-1", "id-1");
            put("other", "id-1", "id-2");
            put("unnamed", "", "");
            let found: Vec<PathBuf> = peek_sidecars().into_iter().map(|(p, _)| p).collect();
            assert_eq!(found, vec![dir.join("same.json")]);
        });
    }

    #[test]
    fn remove_deletes_a_pin_that_has_no_sidecar() {
        with_home(|_| {
            let file = pin_without_copy();
            assert_eq!(remove(&file), Ok(()));
            assert!(!file.exists());
        });
    }

    #[test]
    fn remove_reports_a_pin_it_cannot_delete() {
        with_home(|_| {
            let file = pin_path("/proj/.murk").unwrap();
            std::fs::create_dir_all(file.join("inside")).unwrap();
            let err = remove(&file).unwrap_err();
            assert!(err.starts_with("cannot remove "), "{err}");
            assert!(file.exists());
        });
    }

    #[test]
    fn tracked_in_names_the_file_git_tracks() {
        let repo = tempfile::tempdir().unwrap();
        let root = crate::testutil::real_path(repo.path());
        let git = |args: &[&str]| {
            let ok = crate::git::git_command()
                .arg("-C")
                .arg(&root)
                .args(args)
                .status()
                .unwrap()
                .success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "-q"]);
        let dir = root.join("home").join("signer-pins");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pin.json"), "{}").unwrap();
        assert!(tracked_in(&dir).is_none(), "nothing is tracked yet");
        git(&["add", "--", "home/signer-pins/pin.json"]);
        match tracked_in(&dir) {
            Some(Committed::Tracked(file)) => {
                assert_eq!(file, dir.join("pin.json").display().to_string());
            }
            _ => panic!("git tracks pin.json"),
        }
    }

    #[test]
    fn tracked_in_passes_on_what_a_failing_git_said() {
        let repo = tempfile::tempdir().unwrap();
        let root = crate::testutil::real_path(repo.path());
        std::fs::write(root.join(".git"), "gitdir: does-not-exist\n").unwrap();
        let dir = root.join("signer-pins");
        std::fs::create_dir_all(&dir).unwrap();
        match tracked_in(&dir) {
            Some(Committed::Unknown(said)) => {
                assert!(said.iter().any(|l| l.starts_with("fatal: ")), "{said:?}");
            }
            _ => panic!("a failing git is an unknown answer"),
        }
    }

    #[test]
    fn backoff_late_in_a_save_waits_up_to_400_ms() {
        // Eight waits drawn from 0..=400 ms add up to less than 100 ms with
        // a probability below 1e-9.
        let start = std::time::Instant::now();
        for _ in 0..8 {
            backoff(PUBLISH_ATTEMPTS);
        }
        let waited = start.elapsed();
        assert!(
            waited >= std::time::Duration::from_millis(100),
            "{waited:?}"
        );
        assert!(
            waited < std::time::Duration::from_millis(8 * 400 + 2000),
            "{waited:?}"
        );
    }
}
