// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk trust` of a 4.0 vault: a trust decision on a machine that has not
//! accepted the vault (a fresh machine, or one whose records refuse it), the
//! recovery of rule 7 when this machine's trust records are lost, `--re-add`
//! of a key recorded as removed, and the verification question for the
//! signer's pair (SPEC.md, Salvaging a revision from before a revoke, In
//! `murk trust`), also when the vault already loads.

use std::collections::BTreeSet;
use std::path::Path;

use super::seal::{self, Aud, AudienceKey, Slot};
use super::{
    GroupRecords, Member, Place, accept, b64d, check, check_epochs, check_groups, epoch_records,
    format, fp_text, json, judge_in, place_of, places, read_file, record_vault, registry,
};
use crate::pqtrust;
use crate::validate::show;

/// One recipient as `murk trust` shows it.
pub struct ReviewMember {
    /// The full recipient fingerprint.
    pub recipient: String,
    /// The full signer fingerprint of its `bindings` entry, when it has one.
    pub signer: Option<String>,
    /// The display name the meta gives it.
    pub name: Option<String>,
}

/// What this machine's records say of the maker of a new audience key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// A member of the audience in the records, as a load judges it.
    Member,
    /// Not a member of the audience in the records.
    Outsider,
    /// This machine holds no trust records that could judge the maker: a
    /// first trust on a machine fresh for the vault.
    NoRecords,
    /// This machine held records that would judge the maker, but they
    /// cannot be read (the recovery of rule 7, or the unreadable records of
    /// the vault id the pin at this path names).
    Unknown,
}

/// A recipient fingerprint with the display name the meta gives it.
pub type Named = (String, Option<String>);

/// An audience key the reviewed vault brings that this machine's records do
/// not hold yet (rules 5 and 9): another epoch, or another key under an
/// epoch this machine accepted. Private values and agent grants are direct
/// seals with no audience key, so only `shared` and the groups have one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewKey {
    /// The audience as murk names it: `shared` or `group G`.
    pub audience: String,
    pub epoch: String,
    /// Its maker: the recipient fingerprint of the vault's signer.
    pub maker: String,
    /// The maker's signer fingerprint: the verifying key that signed the
    /// vault.
    pub maker_signer: String,
    /// The display name the meta gives the maker.
    pub maker_name: Option<String>,
    /// What the records judging the vault say of the maker.
    pub standing: Standing,
    /// For a group the judging records know (the recorded groups, a
    /// branch's mark, a deletion, or other branches' marks by G4:
    /// [`super::GroupRecords::decides`]): the
    /// keys the vault puts in it that the records do not, each with its
    /// display name. Accepting the
    /// vault records them as members of the group here.
    pub joins: Vec<Named>,
    /// For a group: the group of that name this machine knows at other
    /// branches' marks, by branch, with each member's display name (N2).
    pub elsewhere: Vec<(String, Vec<Named>)>,
}

impl NewKey {
    /// Whether accepting it needs a person at a terminal: its maker is not
    /// a member of the audience in the records, or records that would judge
    /// the maker cannot be read.
    pub fn needs_person(&self) -> bool {
        matches!(self.standing, Standing::Outsider | Standing::Unknown)
    }

    /// Whether accepting it records its maker as a member of the audience.
    pub fn maker_joins(&self) -> bool {
        self.joins.iter().any(|(k, _)| *k == self.maker)
    }

    /// The maker as the review names them.
    fn maker_shown(&self) -> String {
        format!(
            "{} (recipient {}, signer {})",
            crate::terminal_text(self.maker_name.as_deref().unwrap_or("(no name)"), false),
            self.maker,
            self.maker_signer
        )
    }

    /// What the review says of the maker's standing.
    pub fn standing_shown(&self) -> String {
        match self.standing {
            Standing::Member => format!("a member of {} on this machine", self.audience),
            Standing::Outsider => format!("NOT a member of {} on this machine", self.audience),
            Standing::NoRecords => {
                "no trust records on this machine to judge the maker by".to_string()
            }
            Standing::Unknown => {
                "this machine's records that would judge the maker cannot be read".to_string()
            }
        }
    }

    /// The review lines of this key: the audience and epoch, the maker and
    /// their standing, and who accepting it adds to the audience.
    pub fn lines(&self) -> Vec<String> {
        let mut out = vec![
            format!("{} epoch {}", self.audience, self.epoch),
            format!(
                "  made by {}: {}",
                self.maker_shown(),
                self.standing_shown()
            ),
        ];
        if self.maker_joins() {
            out.push(format!(
                "  accepting it makes its maker a member of {} on this machine: their later keys for it load without review",
                self.audience
            ));
        }
        for (branch, members) in &self.elsewhere {
            let shown: Vec<String> = members
                .iter()
                .map(|(k, name)| {
                    format!(
                        "{} ({k})",
                        crate::terminal_text(name.as_deref().unwrap_or("(no name)"), false)
                    )
                })
                .collect();
            out.push(format!(
                "  this machine knows another {} with members {} at branch {}",
                self.audience,
                if shown.is_empty() {
                    "(none left)".to_string()
                } else {
                    shown.join(", ")
                },
                crate::terminal_text(branch, false)
            ));
        }
        for (k, name) in &self.joins {
            out.push(format!(
                "  accepting it adds {} ({k}) to {} on this machine",
                crate::terminal_text(name.as_deref().unwrap_or("(no name)"), false),
                self.audience
            ));
        }
        out
    }

    /// Why accepting it needs a person, in one sentence.
    pub fn refusal(&self) -> String {
        match self.standing {
            Standing::Unknown => format!(
                "{} epoch {} is a new key made by {}, and the records that would judge whether they are a member of {} cannot be read",
                self.audience,
                self.epoch,
                self.maker_shown(),
                self.audience
            ),
            _ => format!(
                "{} epoch {} is a new key made by {}, who is not a member of {} on this machine. Whoever made it can read every value stored in {} after it",
                self.audience,
                self.epoch,
                self.maker_shown(),
                self.audience,
                self.audience
            ),
        }
    }
}

/// What `murk trust` shows before it accepts a 4.0 vault.
#[allow(clippy::struct_excessive_bools)] // each a separate fact the command shows
pub struct Review {
    pub vault_id: String,
    pub generation: u64,
    /// The signer's full pair: recipient and signer fingerprints.
    pub signer: (String, String),
    pub signer_name: Option<String>,
    /// Every recipient but the agent grants.
    pub members: Vec<ReviewMember>,
    /// Whether this machine's trust records for the vault are lost, so this
    /// is the recovery of rule 7.
    pub lost: bool,
    /// Whether the counter is at 2^53 − 1 (rule 13).
    pub at_limit: bool,
    /// Whether the vault already loads here, so `murk trust` records
    /// nothing but the answer to the verification question.
    pub already: bool,
    /// Whether the signer's pair is this machine's own (derived from the key
    /// loaded for this run), so the verification question is not asked:
    /// nothing about the own pair is stored as verified.
    pub own: bool,
    /// The keys `--re-add` names, by recipient fingerprint, and whether the
    /// vault lists each.
    pub re_add: Vec<(String, bool)>,
    /// What `--re-add` lifts under the move this machine recorded from 3.x:
    /// each cut by legacy identity of the legacy key that move maps to a
    /// re-added key (SPEC.md, M10).
    pub chain: Vec<String>,
    /// Every audience key the vault brings that this machine's records do
    /// not hold, with its maker.
    pub new_keys: Vec<NewKey>,
    /// The post-quantum vault id the pin at this path names, when this
    /// machine has no records of the reviewed vault's id: its records judge
    /// the new keys.
    pub replaces: Option<String>,
    /// The 3.x vault id the pin at this path names (SPEC.md, M11): the
    /// reviewed vault is another vault, and the records of that one do not
    /// apply to it.
    pub legacy_pin: Option<String>,
    /// What the records of that id refuse in the vault, judged as a vault
    /// of that id (rule 9, N1): each needs a person.
    pub old_refusals: Vec<String>,
    /// The standings of earlier vault ids an acceptance keeps for groups
    /// this id already holds a record of, each with the id it came from
    /// (rule 7, N1 on every id change).
    pub standings: Vec<String>,
    /// The values the vault changes that rule 14 refuses on this machine
    /// (V3 and V4): each changed name with its audience and the signer,
    /// never a value (V6).
    pub values: Vec<String>,
    /// At an id change, for each group of the vault the loading key is in,
    /// the names it gains and loses against the old id's value record
    /// (rule 7, Another vault id at a pinned path). Values are not compared
    /// across vault ids.
    pub names: Vec<String>,
    /// When other places share the trust records this changes: the note
    /// naming them (rule 7, Changes reach every place).
    pub places: Option<String>,
    /// Each group the vault deletes that a non-member of it deleted while a
    /// member is still a recipient (rule 9, A group deleted by a
    /// non-member): the group and who deleted it, then the members it
    /// revokes, the entries marked `revoked_at`, and the group's values in
    /// the revision accepted at the mark, or that no earlier list is
    /// available.
    pub deleted_groups: Vec<String>,
    /// Each audience this key opens that the move's first recording on this
    /// machine could not compare, and that no legacy key this run holds
    /// compares now (SPEC.md, M7): accepting shows its values uncompared and
    /// takes it off the list. Only a person at a terminal accepts one.
    pub uncompared: Vec<String>,
}

/// A revision of the vault in git history that this machine accepted at a
/// mark: its commit, the vault, and its meta when this key opens it.
struct AtMark {
    commit: String,
    vault: format::Vault4,
    meta: Option<format::Meta4>,
}

/// What the search for the revision accepted at a mark found.
enum Earlier {
    /// A revision with the fork fingerprint whose signature verifies.
    Found(Box<AtMark>),
    /// Revisions with the fork fingerprint, none of whose signatures
    /// verifies: the newest one's commit.
    Unverified(String),
    /// None within the search: HEAD's history of the path, within the
    /// lineage walk's bounds.
    NotFound,
    /// This machine records no fork fingerprint for that mark.
    NoMark,
}

/// The revision of the vault at `path` with vault id `id` and fork
/// fingerprint `fork` among the first revisions of its path in git history
/// from HEAD (the lineage walk's bounds), whose signature verifies.
fn revision_at_mark(path: &Path, id: &str, fork: &str, me: &Member) -> Earlier {
    let Ok(abs) = std::path::absolute(path) else {
        return Earlier::NotFound;
    };
    let mut found = Earlier::NotFound;
    crate::git::lineage_walk_commits(
        &abs,
        places::LINEAGE_REVISIONS,
        places::LINEAGE_BYTES,
        |commit, bytes| {
            let Ok(v) = format::parse(bytes) else {
                return false;
            };
            if v.body.vault_id != id || v.fork_fingerprint() != fork {
                return false;
            }
            let Ok(h) = check::header(&v) else {
                if matches!(found, Earlier::NotFound) {
                    found = Earlier::Unverified(commit.to_string());
                }
                return false;
            };
            let meta = open_meta(&v, &h, me);
            found = Earlier::Found(Box::new(AtMark {
                commit: commit.to_string(),
                vault: v,
                meta,
            }));
            true
        },
    );
    found
}

/// The meta of `v`, when `me` opens its shared envelope.
fn open_meta(v: &format::Vault4, h: &check::Header, me: &Member) -> Option<format::Meta4> {
    let vid = v.vault_id();
    let shared = AudienceKey::unwrap(
        &me.seed.identity(),
        &vid,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch)?,
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .ok()??;
    let plain = shared.open(&vid, &Slot::Meta, &b64d(&v.body.meta)).ok()?;
    format::parse_meta(&plain).ok()
}

fn short(commit: &str) -> &str {
    &commit[..commit.len().min(12)]
}

/// The review's lines for each group the vault `v` (meta `meta`, signed by
/// `signer`, listing `listed`) deletes that a load on `branch` refuses by
/// `r` (rule 9, A group deleted by a non-member): the deletions
/// [`GroupRecords::judged_deletions`] gives, whose signer may not change
/// the group as the refusal judges it. Each is described from the record
/// that decides it, and from the revision accepted at that record's mark
/// (the branch's mark, or the overall one for the recorded groups).
#[allow(clippy::too_many_arguments)] // the vault as reviewed, and the records judging it
fn deletion_lines(
    r: &pqtrust::PqTrust,
    branch: Option<&str>,
    v: &format::Vault4,
    meta: &format::Meta4,
    signer: &str,
    listed: &BTreeSet<String>,
    path: &Path,
    me: &Member,
) -> Vec<String> {
    let records = GroupRecords::of(r, branch);
    // The vault holds no key of a group it deletes, so its signer made the
    // deletion, and its own groups give no standing in it.
    let deleted: Vec<(&String, &BTreeSet<String>, bool)> = records
        .judged_deletions(&meta.groups, listed)
        .filter(|(g, _, _)| !records.may_change(Some(r), g, signer, listed, || false))
        .collect();
    if deleted.is_empty() {
        return Vec::new();
    }
    // The revision accepted at each mark a deletion is decided by, searched
    // once per fork fingerprint. A mark recorded with no revision (a branch
    // a move seeded, whose head is the empty fingerprint) has none.
    let mut searched: Vec<(String, Earlier)> = Vec::new();
    let mut earlier_of = |at_mark: bool| -> usize {
        let fork = if at_mark {
            branch.and_then(|b| r.branch_heads.get(b))
        } else {
            Some(&r.head)
        }
        .filter(|h| h.as_str() != pqtrust::NO_HEAD);
        let key = fork.cloned().unwrap_or_default();
        if let Some(i) = searched.iter().position(|(k, _)| *k == key) {
            return i;
        }
        let found = match fork {
            Some(f) => revision_at_mark(path, &r.vault_id, f, me),
            None => Earlier::NoMark,
        };
        searched.push((key, found));
        searched.len() - 1
    };
    let picks: Vec<usize> = deleted.iter().map(|(_, _, m)| earlier_of(*m)).collect();
    // The marks outside the deleted groups are judged against the revision
    // accepted at the branch's mark, else the overall one.
    let wide = earlier_of(branch.is_some_and(|b| r.groups_at_mark.contains_key(b)));
    let found = |i: usize| match &searched[i].1 {
        Earlier::Found(at) => Some(&**at),
        _ => None,
    };
    // Every entry a verified earlier list gives a deleted group: its marks
    // are shown under that group, not again among the others.
    let mut owned: BTreeSet<&String> = BTreeSet::new();
    let mut lines = Vec::new();
    for ((g, members, _), &i) in deleted.iter().zip(&picks) {
        let earlier = found(i);
        let label = |k: &str| {
            let name = meta.recipients.get(k).or_else(|| {
                earlier
                    .and_then(|at| at.meta.as_ref())
                    .and_then(|m| m.recipients.get(k))
            });
            match name {
                Some(n) => format!("{} ({k})", show(n)),
                None => k.to_string(),
            }
        };
        lines.push(format!(
            "group {} is deleted by {}, who is not a member of it on this machine",
            show(g),
            label(signer)
        ));
        let revoked: Vec<String> = members
            .iter()
            .filter(|k| !listed.contains(*k))
            .map(|k| label(k))
            .collect();
        lines.push(if revoked.is_empty() {
            "  the vault revokes none of its members".to_string()
        } else {
            format!("  revoked from it: {}", revoked.join(", "))
        });
        lines.push(group_marks_line(v, g, earlier, &mut owned));
        lines.push(values_line(g, &searched[i].1));
    }
    lines.push(wide_marks_line(v, found(wide), &owned));
    lines
}

/// The entries the revision `at` holds a value of group `g` for.
fn group_values<'a>(at: &'a AtMark, g: &str) -> Vec<&'a String> {
    at.vault
        .body
        .secrets
        .iter()
        .filter(|(_, e)| e.grouped.contains_key(g))
        .map(|(k, _)| k)
        .collect()
}

/// Whether `v` marks entry `k` `revoked_at`, and the revision at the mark
/// (when found) does not, or not with the same mark.
fn newly_marked(v: &format::Vault4, earlier: Option<&AtMark>, k: &str) -> bool {
    let mark = v.body.schema.get(k).and_then(|e| e.revoked_at.as_ref());
    mark.is_some()
        && earlier.is_none_or(|at| {
            at.vault
                .body
                .schema
                .get(k)
                .and_then(|e| e.revoked_at.as_ref())
                != mark
        })
}

/// The line for group `g`'s own entries the deletion marked `revoked_at`:
/// those the verified earlier list `earlier` gives it, which are added to
/// `owned`. Without that list the group's entries are not known.
fn group_marks_line<'a>(
    v: &format::Vault4,
    g: &str,
    earlier: Option<&'a AtMark>,
    owned: &mut BTreeSet<&'a String>,
) -> String {
    match earlier {
        Some(at) => {
            let own = group_values(at, g);
            owned.extend(own.iter().copied());
            let marked: Vec<String> = own
                .into_iter()
                .filter(|k| newly_marked(v, Some(at), k))
                .map(|k| show(k))
                .collect();
            if marked.is_empty() {
                format!(
                    "  the deletion marks no entry of group {} revoked_at",
                    show(g)
                )
            } else {
                format!(
                    "  entries of group {} the deletion marked revoked_at: {}",
                    show(g),
                    marked.join(", ")
                )
            }
        }
        None => format!(
            "  which entries were group {}'s is not known without the revision at the mark",
            show(g)
        ),
    }
}

/// The line, once for the vault, for the marks outside the deleted groups'
/// own entries (`owned`): those new since `wide`, the revision accepted at
/// the branch's mark (else the overall one), or every mark without it.
fn wide_marks_line(v: &format::Vault4, wide: Option<&AtMark>, owned: &BTreeSet<&String>) -> String {
    let others: Vec<String> = v
        .body
        .schema
        .keys()
        .filter(|k| !owned.contains(k) && newly_marked(v, wide, k))
        .map(|k| show(k))
        .collect();
    match (wide, others.is_empty()) {
        (Some(_), true) => {
            "no entry outside the deleted groups is newly marked revoked_at".to_string()
        }
        (Some(_), false) => format!(
            "entries outside the deleted groups newly marked revoked_at (shared values and other groups' values): {}",
            others.join(", ")
        ),
        (None, true) => "no entry in this vault is marked revoked_at".to_string(),
        (None, false) => format!(
            "entries marked revoked_at in this vault (marks from earlier saves included, as no revision at the mark shows which are new): {}",
            others.join(", ")
        ),
    }
}

/// Group `g`'s values in the revision accepted at the mark, or why there is
/// no earlier list of them.
fn values_line(g: &str, earlier: &Earlier) -> String {
    match earlier {
        Earlier::Found(at) => {
            let values: Vec<String> = group_values(at, g).into_iter().map(|k| show(k)).collect();
            if values.is_empty() {
                format!(
                    "  it held no values in the revision accepted at the mark (commit {})",
                    short(&at.commit)
                )
            } else {
                format!(
                    "  its values in the revision accepted at the mark (commit {}): {}",
                    short(&at.commit),
                    values.join(", ")
                )
            }
        }
        Earlier::Unverified(commit) => format!(
            "  no earlier list of the group's values is available: the revision this machine accepted at the mark is in git history (commit {}), but its signature does not verify",
            short(commit)
        ),
        Earlier::NotFound => "  no earlier list of the group's values is available: this checkout's git history (from HEAD, within murk's search bounds) holds no revision this machine accepted at the mark".to_string(),
        Earlier::NoMark => "  no earlier list of the group's values is available: this machine records no revision at the mark".to_string(),
    }
}

/// How `murk trust` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trusted {
    /// The trust question was answered no; nothing was written.
    Declined,
    /// The vault already loaded here; at most the signer's verified flag was
    /// set.
    Already,
    /// The vault was accepted and recorded.
    Recorded,
}

/// What `murk trust --re-add K` lifts for the reviewed vault, whose meta is
/// `meta`: K's removal from the vault, and its removal from each group the
/// vault gives it the key of (rule 10, Removal from a group). A removal
/// from a group the vault does not give K stays. For a revoked grant key,
/// every revocation id this machine or the vault holds for it is recorded
/// as re-admitted (rule 11); nothing else changes, and the key does not
/// become an operator.
fn lift_readd(r: &mut pqtrust::PqTrust, key: &str, meta: &format::Meta4) {
    r.lift_removal(key);
    // A deliberate re-add also lifts the cut by legacy identity of the key a
    // recorded move maps to it (SPEC.md, M10).
    r.lift_legacy_cuts(key, None);
    for (g, members) in &meta.groups {
        if members.contains(key) {
            r.lift_group_removal(g, key);
            r.lift_legacy_cuts(key, Some(g));
        }
    }
    let ids: BTreeSet<String> = r
        .revoked_grants_seen
        .get(key)
        .into_iter()
        .chain(meta.revoked_grants.get(key))
        .flatten()
        .cloned()
        .collect();
    if !ids.is_empty() {
        r.readmitted_grants
            .entry(key.to_string())
            .or_default()
            .extend(ids);
    }
}

/// Whether `signer` may make a new key for `aud` by this machine's records
/// `r`, as a load judges the vault's signer (rule 9): not recorded as
/// removed; for `shared` a member of the vault as recorded here; for a group
/// a member of it in the vault's own groups `groups` and as recorded here
/// ([`super::GroupRecords`], read as `held` gives them), and not recorded as
/// removed from it.
fn records_member(
    r: &pqtrust::PqTrust,
    held: &super::GroupRecords,
    aud: &Aud,
    signer: &str,
    groups: &registry::GroupMap,
    listed: &BTreeSet<String>,
) -> bool {
    if r.is_removed(signer) {
        return false;
    }
    match aud {
        Aud::Group(g) => held.is_member(r, g, signer, Some(groups), listed),
        _ => r.trusted.contains(signer),
    }
}

/// What an accepted vault id change at a pinned path adds to the new id's
/// records (rule 7, N1 on every id change).
#[derive(Default)]
struct Seeding {
    /// Groups the new id holds no record of and the vault lacks: the old
    /// id's standing, as the new id's `deleted_groups`.
    deleted: registry::GroupMap,
    /// Groups the new id already holds a record of: the old id's standing,
    /// and every standing the old id itself inherited, kept next to it.
    inherited: std::collections::BTreeMap<String, Vec<pqtrust::Inherited>>,
}

impl Seeding {
    /// The seeding of a change from vault id `old_id`, whose records are
    /// `old`, to a vault with groups `groups` on `branch`, against the new
    /// id's records `new` before the acceptance (`None`: it has none). The
    /// old id's standing for a group is the record that decides it there
    /// (G2, or, for a group only other branches' marks hold, one standing
    /// per such mark, G4: [`super::GroupRecords::kept`]), after the G5 and
    /// G5b cuts.
    fn of(
        old_id: &str,
        old: &pqtrust::PqTrust,
        new: Option<&pqtrust::PqTrust>,
        groups: &registry::GroupMap,
        branch: Option<&str>,
    ) -> Self {
        let records = super::GroupRecords::of(old, branch);
        let holds = |g: &str| {
            new.is_some_and(|r| {
                r.groups.contains_key(g)
                    || r.deleted_groups.contains_key(g)
                    || r.groups_at_mark.values().any(|m| m.contains_key(g))
                    || r.inherited_groups.contains_key(g)
            })
        };
        let mut out = Self::default();
        for (g, standings) in records.kept() {
            let carried = |out: &mut Self| {
                let list = out.inherited.entry(g.clone()).or_default();
                for s in &standings {
                    list.push(pqtrust::Inherited {
                        from: old_id.to_string(),
                        members: (*s).clone(),
                    });
                }
            };
            match standings.as_slice() {
                // A group the new id holds a record of keeps the old standing
                // beside it.
                _ if holds(g) => carried(&mut out),
                // A group the vault lacks, decided by one record: the old
                // standing becomes the new id's deletion record.
                [one] if !groups.contains_key(g) => {
                    if !one.is_empty() {
                        out.deleted.insert(g.clone(), (*one).clone());
                    }
                }
                // A group only other branches' marks hold, which the vault
                // lacks: one standing per mark, so that two which share no
                // recipient still let no one make it again.
                _ if !groups.contains_key(g) => carried(&mut out),
                _ => {}
            }
        }
        for (g, standings) in &old.inherited_groups {
            for s in standings {
                let members = s
                    .members
                    .iter()
                    .filter(|k| !old.is_removed(k) && !old.is_group_removed(g, k))
                    .cloned()
                    .collect();
                out.inherited
                    .entry(g.clone())
                    .or_default()
                    .push(pqtrust::Inherited {
                        from: s.from.clone(),
                        members,
                    });
            }
        }
        out
    }

    /// The standings each group would hold in `new` after this seeding: its
    /// own and the added ones, each exactly equal pair (same `from`, same
    /// members) kept once, before the limit is counted. Different standings
    /// stay apart; none is merged.
    fn merged(
        &self,
        new: Option<&pqtrust::PqTrust>,
    ) -> std::collections::BTreeMap<String, Vec<pqtrust::Inherited>> {
        let mut all = new.map(|r| r.inherited_groups.clone()).unwrap_or_default();
        for (g, added) in &self.inherited {
            let list = all.entry(g.clone()).or_default();
            list.extend(added.iter().cloned());
            pqtrust::dedup_standings(list);
        }
        all
    }

    /// The groups that would hold more inherited standings than the trust
    /// file keeps, with their count.
    fn over_cap(&self, new: Option<&pqtrust::PqTrust>) -> Vec<(String, usize)> {
        self.merged(new)
            .into_iter()
            .filter(|(_, l)| l.len() > pqtrust::MAX_INHERITED)
            .map(|(g, l)| (g, l.len()))
            .collect()
    }

    /// Write this seeding into `r`, the new id's records under the lock:
    /// nothing `r` holds is cleared.
    fn apply(&self, r: &mut pqtrust::PqTrust) {
        for (g, members) in &self.deleted {
            if !r.groups.contains_key(g) && !r.deleted_groups.contains_key(g) {
                r.deleted_groups.insert(g.clone(), members.clone());
            }
        }
        r.inherited_groups = self.merged(Some(r));
    }
}

/// The review's lines for an id change about names (rule 7, Another vault id
/// at a pinned path): for each group of the vault `me` is in, the names it
/// gains and loses against the old id `old_id`'s record of that group's
/// values, the one of `branch`'s mark, else the fallback. Only names are
/// compared, never a value or a digest: values are not compared across
/// vault ids.
fn id_change_names(
    old_id: &str,
    old: Option<&pqtrust::PqTrust>,
    branch: Option<&str>,
    secrets: &std::collections::BTreeMap<String, crate::types::SecretEntry>,
    groups: &registry::GroupMap,
    me: &str,
) -> Vec<String> {
    let list = |names: Vec<&String>| {
        if names.is_empty() {
            "no name".to_string()
        } else {
            names
                .into_iter()
                .map(|n| show(n))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let mut out = Vec::new();
    for (g, members) in groups {
        if !members.contains(me) {
            continue;
        }
        let audience = format!("group:{g}");
        let held = old.and_then(|r| {
            branch
                .and_then(|b| r.values_at_mark.get(b))
                .and_then(|m| m.get(&audience))
                .or_else(|| r.values.get(&audience))
        });
        let before: BTreeSet<&String> = held
            .map(|r| {
                r.values
                    .iter()
                    .filter(|(_, digest)| !digest.is_empty())
                    .map(|(n, _)| n)
                    .collect()
            })
            .unwrap_or_default();
        let now: BTreeSet<&String> = secrets
            .iter()
            .filter(|(_, e)| e.grouped.contains_key(g))
            .map(|(n, _)| n)
            .collect();
        let record = if held.is_some() {
            String::new()
        } else {
            format!(" (this machine holds no value record of vault {old_id} for it)")
        };
        out.push(format!(
            "group {} gains {} and loses {}{record}",
            show(g),
            list(now.difference(&before).copied().collect()),
            list(before.difference(&now).copied().collect()),
        ));
    }
    out
}

/// The review's lines for each group of `after`, the new id's records once
/// an id change is accepted, and of `groups`, the vault's own: each
/// standing with the vault id it came from (the vault's group, else the
/// record that decides it here by G2, or by G4 for a group only other
/// branches' marks hold, then each inherited one), whether it is
/// orphaned (no member left who is in `listed`), and who may change the
/// group: the recipients every standing that is not orphaned lists.
fn id_change_standings(
    id: &str,
    after: &pqtrust::PqTrust,
    groups: &registry::GroupMap,
    listed: &BTreeSet<String>,
    branch: Option<&str>,
) -> Vec<String> {
    let held = super::GroupRecords::of(after, branch);
    let names: BTreeSet<&String> = groups
        .keys()
        .chain(held.decided().map(|(g, _)| g))
        .chain(after.inherited_groups.keys())
        .collect();
    let mut out = Vec::new();
    for g in names {
        let own = groups.get(g).or_else(|| held.decides(g));
        let mut all: Vec<(&str, &BTreeSet<String>)> = own.map(|m| (id, m)).into_iter().collect();
        for s in after.inherited_groups.get(g).into_iter().flatten() {
            all.push((&s.from, &s.members));
        }
        let mut may: Option<BTreeSet<&String>> = None;
        for (from, members) in &all {
            let eligible: BTreeSet<&String> =
                members.iter().filter(|k| listed.contains(*k)).collect();
            let shown = if members.is_empty() {
                "no member left".to_string()
            } else {
                members.iter().cloned().collect::<Vec<_>>().join(", ")
            };
            let orphaned = if eligible.is_empty() {
                ", orphaned"
            } else {
                ""
            };
            out.push(format!(
                "group {} keeps the standing of vault {from} ({shown}{orphaned})",
                show(g)
            ));
            if !eligible.is_empty() {
                may = Some(match may {
                    None => eligible,
                    Some(m) => m.intersection(&eligible).copied().collect(),
                });
            }
        }
        out.push(match may {
            None => format!(
                "group {} may be changed by any recipient: no standing of it has a member left",
                show(g)
            ),
            Some(m) if m.is_empty() => format!(
                "group {}: its standings share no member who is a recipient, so a revision of it by another signer loads only after a person reviews it with `murk trust` at a terminal",
                show(g)
            ),
            Some(m) => format!(
                "group {} may be changed only by {}",
                show(g),
                m.into_iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        });
    }
    out
}

/// The records that judge the makers of a vault's new keys.
#[derive(Clone, Copy)]
enum Judge<'a> {
    /// The records of the vault's own id, or, for a vault id this machine
    /// has no records of, those of the post-quantum vault id the pin at
    /// its path names.
    Records(&'a pqtrust::PqTrust),
    /// This machine is fresh for the vault: nothing to judge by.
    Fresh,
    /// Records that would judge the maker exist but cannot be read.
    Unreadable,
}

/// The reviewed vault, as its new keys are judged.
struct Reviewed<'a> {
    envelopes: &'a format::Envelopes,
    /// The commitments of the keys the reviewer opens.
    commits: &'a std::collections::BTreeMap<String, String>,
    /// The signer's recipient and signer fingerprints.
    signer: &'a str,
    signer_fp: &'a str,
    /// The display names the meta gives the recipients.
    names: &'a std::collections::BTreeMap<String, String>,
    groups: &'a registry::GroupMap,
    listed: &'a BTreeSet<String>,
    /// The reviewer's own recipient fingerprint.
    me: &'a str,
    /// The branch the vault is checked out on, for the groups at its mark.
    branch: Option<&'a str>,
}

/// The audience keys of `v` that `known` does not hold, each made by `v`'s
/// signer and judged by `judge`. A key the reviewer cannot open is compared
/// by its epoch id, as a load compares it. When the records that would
/// judge the maker cannot be read, a key the reviewer made itself is its
/// own: it is a member of every audience it makes a key for.
fn judge_new_keys(v: &Reviewed<'_>, known: &super::KnownKeys, judge: Judge<'_>) -> Vec<NewKey> {
    let held = match judge {
        Judge::Records(r) => Some(super::GroupRecords::of(r, v.branch)),
        _ => None,
    };
    let shared = (Aud::Shared, &v.envelopes.shared.epoch);
    let each = v
        .envelopes
        .groups
        .iter()
        .map(|(g, e)| (Aud::Group(g.clone()), &e.epoch));
    std::iter::once(shared)
        .chain(each)
        .filter(|(aud, epoch)| !known.holds(&aud.label(), epoch, v.commits.get(&aud.label())))
        .map(|(aud, epoch)| {
            let standing = match judge {
                Judge::Records(r)
                    if held.as_ref().is_some_and(|h| {
                        records_member(r, h, &aud, v.signer, v.groups, v.listed)
                    }) =>
                {
                    Standing::Member
                }
                Judge::Records(_) => Standing::Outsider,
                Judge::Fresh => Standing::NoRecords,
                Judge::Unreadable if v.signer == v.me => Standing::Member,
                Judge::Unreadable => Standing::Unknown,
            };
            let joins = match (&held, &aud) {
                (Some(held), Aud::Group(g)) => match (held.decides(g), v.groups.get(g)) {
                    (Some(before), Some(after)) => after
                        .difference(before)
                        .map(|k| (k.clone(), v.names.get(k).cloned()))
                        .collect(),
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            };
            let elsewhere = match (&held, &aud) {
                (Some(held), Aud::Group(g)) => held
                    .others(g)
                    .iter()
                    .map(|(b, m)| {
                        (
                            b.clone(),
                            m.iter()
                                .map(|k| (k.clone(), v.names.get(k).cloned()))
                                .collect(),
                        )
                    })
                    .collect(),
                _ => Vec::new(),
            };
            NewKey {
                elsewhere,
                audience: aud.show(),
                epoch: epoch.clone(),
                maker: v.signer.to_string(),
                maker_signer: v.signer_fp.to_string(),
                maker_name: v.names.get(v.signer).cloned(),
                standing,
                joins,
            }
        })
        .collect()
}

/// The key a `--re-add` argument names in a 4.0 vault: a full recipient key
/// the vault lists, or a full recipient fingerprint. Never a name: the names
/// in the vault under review are its signer's word, and a signer could put
/// one member's name on another's key, so the person would lift a removal
/// they did not name. `murk trust` and `murk init --pq --from-copy` both
/// resolve by this.
pub(super) fn key_arg(arg: &str, h: &check::Header) -> Result<String, String> {
    h.recipients
        .iter()
        .find(|(r, _)| r.to_string() == arg)
        .map(|(_, f)| fp_text(f))
        .or_else(|| {
            arg.parse::<crate::pq::Fingerprint>()
                .ok()
                .map(|f| f.to_string())
                .filter(|f| f == arg)
        })
        .ok_or_else(|| {
            format!(
                "--re-add {}: a 4.0 vault takes no name here, because the names in the vault are its signer's word. Give the full recipient fingerprint (`SHA256:…`) shown in the review, or the public key. Nothing was changed",
                show(arg)
            )
        })
}

/// The removed key `arg` names, by [`key_arg`], that this machine recorded
/// as removed.
fn re_add_key(
    arg: &str,
    meta: &format::Meta4,
    h: &check::Header,
    records: &pqtrust::PqTrust,
) -> Result<String, String> {
    let named = key_arg(arg, h)?;
    let in_removed_group = meta
        .groups
        .iter()
        .any(|(g, m)| m.contains(&named) && records.is_group_removed(g, &named));
    let revoked_grant = super::grant::tombstoned(meta, Some(records)).contains_key(&named);
    if !records.is_removed(&named) && !in_removed_group && !revoked_grant {
        return Err(format!(
            "--re-add {}: {named} is not recorded as removed from this vault on this machine",
            show(arg)
        ));
    }
    Ok(named)
}

/// `murk trust` of the 4.0 vault at `path` with `me`'s key. The vault must
/// pass every load-time check, its signature must verify, and `me` must be
/// one of its members. It never replaces a pinned pair (`--re-add`
/// included), and refuses a vault that lists or was signed by a key this
/// machine holds as removed unless `re_add` names the key. A vault that
/// already loads here is left as it is: `confirm` is not asked. Otherwise
/// `confirm` sees the [`Review`]; when it says yes, the trust file records
/// the vault ([`record_vault`]: the signer's pair confirmed, the other
/// entries on the signer's word by the vouching rule), this member's own
/// pair, the epochs and the marks, and takes the re-added keys out of the
/// removals. A recovery first keeps the unreadable file's bytes
/// ([`pqtrust::recover`]). Then `verify` asks the verification question for
/// the signer's pair, unless it is the own pair; a yes sets the flag of
/// that exact pair when it is recorded, and a no or no answer leaves the
/// flag as it was.
#[allow(clippy::too_many_lines)] // one step per check of a trust decision, in order
pub fn trust(
    path: &Path,
    me: &Member,
    re_add: &[String],
    unattended: Option<&str>,
    confirm: impl FnOnce(&Review) -> bool,
    verify: impl FnOnce(&Review) -> Option<bool>,
) -> Result<Trusted, String> {
    let path_str = path.to_string_lossy().into_owned();
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The version first: a newer file says so, whatever else is wrong.
    let v = format::parse(&bytes)?;
    // As in 3.0, the variable does not decide `murk trust`, but a value not
    // of its form refuses it.
    super::env_pairs()?;
    let id = v.body.vault_id.clone();
    let (mut records, lost) = match pqtrust::read(&path_str, &id) {
        Ok(r) => (r, false),
        Err(_) if pqtrust::is_lost(&path_str, &id) && re_add.is_empty() => (None, true),
        Err(e) => return Err(e),
    };
    // The post-quantum vault id the pin at this path names, when it is
    // another id, with its records: read before anything this command
    // writes (rule 9, N1).
    let replaces = (!lost)
        .then(|| pqtrust::other_pq_id(&path_str, &id))
        .flatten();
    // At a path whose pin names another post-quantum vault id, a vault of a
    // different id is reviewed at a terminal only (rule 7, Another vault id
    // at a pinned path): never under `--yes`, in agent context, under
    // `MURK_STRICT` or with no terminal, before anything is read or written
    // for it, whether or not this machine has records of either id.
    if unattended.is_some()
        && let Some(old) = pqtrust::pinned_other(&path_str, &id)
    {
        return Err(pqtrust::identity_gate_message(&path_str, &id, &old));
    }
    // The same at a path whose pin names a 3.x vault (SPEC.md, M11): the
    // records of that vault do not apply to this one, and the review is the
    // one of another vault.
    let legacy_pin = pqtrust::pinned_legacy_other(&path_str, &id)?;
    if unattended.is_some()
        && let Some(old) = &legacy_pin
    {
        return Err(pqtrust::legacy_identity_gate_message(&path_str, &id, old));
    }
    let h = check::header(&v)?;
    // A new place: the lineage check, and the place decision before the
    // review when it fails (rule 7).
    let info = places::assess(path, &bytes, &v, records.as_ref(), places::Cache::Write);
    // The proof that this `murk trust` may list its place: at a new place
    // only the place decision gives it (rule 7: every `murk trust` there
    // that would change the records needs it).
    let mut decided: Option<places::Cleared> = None;
    if info.read_only()
        && let Some(r) = &records
    {
        decided = Some(places::decide(
            path,
            &info,
            r,
            places::NO_LINEAGE,
            vec![
                format!("list {} as a place of vault {id}", path.display()),
                "then review the vault, and record what you accept at every place of the vault"
                    .into(),
            ],
        )?);
        records = pqtrust::read(&path_str, &id)?;
    }
    if !h.lists(&me.fp) || h.grants.contains(&me.fp) {
        return Err(format!(
            "your key ({}) is not a member of {}, so murk cannot review it. Ask a member to authorize it with the bundle `murk init --pq` prints",
            me.recipient_fp().short(),
            path.display()
        ));
    }
    let signer = fp_text(&h.signer);
    let signer_fp = h.signer_key.fingerprint().to_string();
    if h.signer == me.fp && h.signer_key.to_bytes() != me.verifying_key {
        return Err(format!(
            "the vault is signed as your key under a signing key that is not yours: {}",
            check::TAMPERED
        ));
    }
    let pair_of = |k: &str| {
        v.body
            .bindings
            .get(k)
            .map(|vk| crate::pq::signer_fingerprint(&b64d(vk)).to_string())
    };

    // The meta, for the names, the groups and the keys --re-add names.
    let vid = v.vault_id();
    let ident = me.seed.identity();
    let shared = AudienceKey::unwrap(
        &ident,
        &vid,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .map_err(|e| format!("the shared envelope {e}: {}", check::TAMPERED))?
    .ok_or_else(|| {
        format!(
            "the shared envelope has no stanza for your key: {}",
            check::TAMPERED
        )
    })?;
    let meta_plain = shared
        .open(&vid, &Slot::Meta, &b64d(&v.body.meta))
        .map_err(|e| format!("the meta {e}: {}", check::TAMPERED))?;
    let meta = format::parse_meta(&meta_plain)?;
    let groups = check::meta(&v, &h, &meta)?;
    // V2: the owner tag is checked on every load, so no record could accept
    // a private value of this member's that another key wrote.
    let own = super::OwnPrivate::new(me, &ident, &v, &h, &meta, path);
    let me_text = fp_text(&me.fp);
    for (name, entry) in &v.body.secrets {
        if let Some(blob) = entry.private.get(&me_text) {
            own.open(name, blob)?;
        }
    }
    let commits = super::key_commits(&v, me);
    let epochs = epoch_records(&v.body.envelopes, &h.shared, &groups, &commits);
    let listed: BTreeSet<String> = h.recipients.iter().map(|(_, f)| fp_text(f)).collect();

    let mut readd = BTreeSet::new();
    if !re_add.is_empty() {
        let r = records.as_ref().ok_or_else(|| {
            "--re-add: this machine records no removal from this vault".to_string()
        })?;
        for arg in re_add {
            readd.insert(re_add_key(arg, &meta, &h, r)?);
        }
    }
    let record_checks = |r: &pqtrust::PqTrust| -> Result<(), String> {
        if r.is_removed(&signer) && !readd.contains(&signer) {
            return Err(format!(
                "{} is signed by {signer}, which this machine recorded as removed from this vault. Review it, then run `murk trust --re-add {signer}` to trust that key again",
                path.display()
            ));
        }
        if let Some(removed) = listed
            .iter()
            .find(|k| r.is_removed(k) && !readd.contains(*k))
        {
            return Err(super::removed_listed(path, removed, r));
        }
        for (g, members) in &meta.groups {
            if let Some(k) = members
                .iter()
                .find(|k| r.is_group_removed(g, k) && !readd.contains(*k))
            {
                return Err(super::group_removed_listed(path, g, k));
            }
        }
        if let Some(p) = r.pair_of(&signer)
            && p.signer != signer_fp
        {
            return Err(format!(
                "the vault is signed as {signer} with signer {signer_fp}, but this machine pins signer {}. A pinned pair is never replaced: {}",
                p.signer,
                check::TAMPERED
            ));
        }
        for k in v.body.bindings.keys() {
            let s = pair_of(k).expect("a bindings key");
            if let Some(other) = r.pair_with_signer(&s)
                && other.recipient != *k
            {
                return Err(format!(
                    "the vault pairs {} with signer {s}, which this machine pins for another recipient: {}",
                    show(k),
                    check::TAMPERED
                ));
            }
            if readd.contains(k)
                && let Some(p) = r.pair_of(k)
                && p.signer != s
            {
                return Err(format!(
                    "the vault pairs {k}, which --re-add names, with signer {s}, but this machine pins signer {} for it. A pinned pair is never replaced, by `murk trust` or by --re-add: the way out is a new key for that member",
                    p.signer
                ));
            }
        }
        let mut tombstoned = super::grant::tombstoned(&meta, Some(r));
        tombstoned.retain(|k, _| !readd.contains(k));
        super::grant::check_tombstones(&h, &tombstoned, false, path)?;
        check_epochs(r, &epochs)
    };
    if records.is_none() {
        super::grant::check_tombstones(&h, &super::grant::tombstoned(&meta, None), false, path)?;
    }
    if let Some(r) = &records
        && let Err(refusal) = record_checks(r)
    {
        // At a new place a refusal that reads the records needs the place
        // decision; on "same vault" the place is listed and the refusal
        // stands with its usual way forward.
        if info.is_new() && !info.read_only() {
            places::decide(
                path,
                &info,
                r,
                &format!("this machine's records refuse it: {refusal}"),
                vec![format!("list {} as a place of vault {id}", path.display())],
            )?;
        }
        return Err(refusal);
    }
    if let Some(mismatch) =
        crate::trust::env_expected_vault()?.and_then(|e| e.mismatch(&id, v.body.generation))
    {
        return Err(mismatch.message(&path_str));
    }

    let place = place_of(path);
    // The records with the keys --re-add names no longer removed: what
    // `murk trust` judges the vault by.
    let lifted = records.as_ref().map(|r| {
        let mut r = r.clone();
        for k in &readd {
            lift_readd(&mut r, k, &meta);
        }
        r
    });
    // A vault that already loads here, once the keys --re-add names are no
    // longer removed, is left as it is: only their removal records (committed
    // or pending) are cleared, whether or not the vault lists them.
    let already = !lost
        && lifted.as_ref().is_some_and(|r| {
            judge_in(&v, &h, me, Some(r), None, &place, path).is_ok()
                && check_groups(r, &meta.groups, &v.body.envelopes, &commits, &[], &h, path).is_ok()
                && super::vault_value_findings(r, &v, &h, &meta, me, &place).is_empty()
        });
    // The values this vault changes that rule 14 refuses on this machine
    // (V3 and V4): `murk trust` names each before it accepts them (V6).
    let value_lines = lifted
        .as_ref()
        .map(|r| {
            super::vault_value_findings(r, &v, &h, &meta, me, &place)
                .into_iter()
                .map(|f| f.line)
                .collect()
        })
        .unwrap_or_default();
    // A vault at a path whose pin names another post-quantum vault id: that
    // id's records judge it too (rule 9, N1), and judge the makers of its
    // keys when this machine has no records of its own id.
    let judge = match (&lifted, &replaces) {
        _ if lost && pqtrust::held_records(&path_str, &id) => Judge::Unreadable,
        _ if lost => Judge::Fresh,
        (Some(r), _) | (None, Some((_, Some(r)))) => Judge::Records(r),
        (None, Some((_, None))) => Judge::Unreadable,
        (None, None) => Judge::Fresh,
    };
    let me_fp = fp_text(&me.fp);
    let branch = super::branch_of(path);
    let reviewed = Reviewed {
        envelopes: &v.body.envelopes,
        commits: &commits,
        signer: &signer,
        signer_fp: &signer_fp,
        names: &meta.recipients,
        groups: &meta.groups,
        listed: &listed,
        me: &me_fp,
        branch: branch.as_deref(),
    };
    // Every audience key the records do not hold, and whether its maker is a
    // member of the audience here (rules 5 and 9).
    let new_keys = judge_new_keys(
        &reviewed,
        &super::KnownKeys::of(lifted.as_ref(), &[], branch.as_deref()),
        judge,
    );
    // A vault id with no records here, at a path whose pin names another
    // post-quantum id with readable records, is judged by those records as
    // a vault of that id would be (rule 9, N1): the removals and pinned
    // pairs, and every group change, a group it lacks included. Each
    // refusal needs a person.
    let as_old = |old: &pqtrust::PqTrust| -> Vec<String> {
        [
            record_checks(old),
            check_groups(
                old,
                &meta.groups,
                &v.body.envelopes,
                &commits,
                &[],
                &h,
                path,
            ),
            super::check_mark_only_deletions(old, &meta.groups, &h, path),
        ]
        .into_iter()
        .filter_map(Result::err)
        .collect()
    };
    let unread_old = |o: &str| {
        vec![format!(
            "this machine's records of vault {o}, which its pin at this path names, cannot be read, so they cannot judge this vault"
        )]
    };
    let old_refusals = match &replaces {
        Some((_, Some(old))) => as_old(old),
        Some((o, None)) if records.is_some() => unread_old(o),
        _ => Vec::new(),
    };
    // What an acceptance adds to this id's records (rule 7, N1 on every id
    // change): every standing of the old id is kept, and an acceptance that
    // could not keep them all is refused before anything is written.
    let seeding = match &replaces {
        Some((o, Some(old))) => {
            Seeding::of(o, old, lifted.as_ref(), &meta.groups, branch.as_deref())
        }
        _ => Seeding::default(),
    };
    if let (Some((o, _)), Some((g, n))) = (&replaces, seeding.over_cap(lifted.as_ref()).first()) {
        return Err(format!(
            "changing {} from vault {o} to vault {id} would give group {} {n} inherited standings, more than the {} murk keeps. Nothing was changed. Keep {} on vault {o}, or make {id} a separate vault at another path",
            path.display(),
            show(g),
            pqtrust::MAX_INHERITED,
            path.display()
        ));
    }
    // At an id change, the review shows each group the new id would hold:
    // every standing with the vault id it came from, whether it is orphaned,
    // and the signers who may change the group (rule 7, N1 on every id
    // change).
    let standings: Vec<String> = match &replaces {
        Some(_) => {
            let mut after = lifted
                .clone()
                .unwrap_or_else(|| pqtrust::PqTrust::fresh(&id));
            seeding.apply(&mut after);
            id_change_standings(&id, &after, &meta.groups, &listed, branch.as_deref())
        }
        None => Vec::new(),
    };
    let deleted_groups = lifted
        .as_ref()
        .map(|r| deletion_lines(r, branch.as_deref(), &v, &meta, &signer, &listed, path, me))
        .unwrap_or_default();
    // At an id change, the names each group the loading key is in gains and
    // loses against the old id's record (rule 7, Another vault id at a
    // pinned path): never a value, which is not compared across vault ids.
    let names: Vec<String> = match &replaces {
        Some((o, old)) => id_change_names(
            o,
            old.as_ref(),
            branch.as_deref(),
            &v.body.secrets,
            &meta.groups,
            &me_fp,
        ),
        None => Vec::new(),
    };
    // A vault this machine's own records already accept still needs the
    // old id's judgement and seeding when its path's pin names another id.
    let already = already && replaces.is_none();
    // The audiences this key opens that the move's first recording here
    // could not compare (SPEC.md, M7): each is compared now when this run
    // holds the legacy key that opens its 3.x side, and a change refuses;
    // the others only a person at a terminal accepts, uncompared. Every one
    // leaves the list in the write that records the acceptance.
    let mut unchecked_labels = Vec::new();
    let mut uncompared = Vec::new();
    let mut routes = Vec::new();
    if let Some(m) = records.as_ref().and_then(|r| r.migration.as_ref()) {
        let labels = crate::migration::unchecked::opened_by(m, &me_fp, |g| {
            meta.groups.get(g).is_some_and(|ms| ms.contains(&me_fp))
        });
        for label in labels {
            match crate::migration::unchecked::compare(
                path,
                &v,
                me,
                m,
                std::slice::from_ref(&label),
            ) {
                Ok(()) => {}
                Err(crate::migration::unchecked::Refusal::NoKey(_, route)) => {
                    uncompared.push(format!(
                        "{} was never compared with its 3.x revision on this machine, and no legacy key this run holds opens its 3.x side. Accepting shows its values as they are, never compared, and takes it off this machine's list of unchecked audiences",
                        crate::migration::unchecked::shown(&label)
                    ));
                    routes.push((label.clone(), route));
                }
                Err(crate::migration::unchecked::Refusal::Changed(e)) => return Err(e),
            }
            unchecked_labels.push(label);
        }
    }
    // An audience never compared is taken only at a terminal outside CI,
    // whatever else the review holds (SPEC.md, M7); a review of anything
    // else runs under CI as before.
    if !uncompared.is_empty() && unattended.is_none() && crate::hardening::ci_context() {
        let written = if decided.is_some() {
            "Nothing was written but the place listing you answered at the terminal"
        } else {
            "Nothing was written"
        };
        let names: Vec<String> = routes
            .iter()
            .map(|(l, _)| {
                format!(
                    "{}, never compared with its 3.x revision",
                    crate::migration::unchecked::shown(l)
                )
            })
            .collect();
        let route = match crate::migration::unchecked::ci_routes(
            routes.iter().map(|(l, r)| (l.as_str(), *r)),
        ) {
            Ok(rs) => format!("The route in CI: {}.", rs.join("; ")),
            Err(why) => format!("No route under CI: {why}."),
        };
        return Err(format!(
            "refusing under CI to take what only a person at a terminal outside CI accepts: {}. {written}.\n{route}\nOutside CI, `murk trust` at a terminal can accept it.",
            names.join("; ")
        ));
    }
    // A key that needs a person is refused where no person answers, before
    // the place decision or anything else is written. (A change of vault id
    // at a pinned path was refused above: it needs a terminal whatever its
    // keys are.) So is an audience no legacy key compares.
    if let Some(cause) = unattended {
        let refused: Vec<String> = new_keys
            .iter()
            .filter(|k| k.needs_person())
            .map(NewKey::refusal)
            .chain(uncompared.iter().cloned())
            .collect();
        if !refused.is_empty() {
            let written = if decided.is_some() {
                "nothing was written but the place listing you answered at the terminal"
            } else {
                "nothing was written"
            };
            return Err(format!(
                "refusing to trust it under {cause}: {}\n{written}. Review it at a terminal and run `murk trust` without --yes, or ask a member of the audience to give it a new key",
                refused.join("; ")
            ));
        }
    }
    // At a new place, a `murk trust` that would change the records needs the
    // place decision before its review: a trust decision or a `--re-add`.
    let ask = |reason: &str| -> Result<places::Cleared, String> {
        let r = records
            .as_ref()
            .ok_or_else(|| "internal error: a new place with no records".to_string())?;
        places::decide(
            path,
            &info,
            r,
            reason,
            vec![
                format!("list {} as a place of vault {id}", path.display()),
                "then review the vault, and record what you accept at every place of the vault"
                    .into(),
            ],
        )
    };
    if decided.is_none() && info.is_new() && (!already || !readd.is_empty()) {
        decided = Some(ask(if already {
            "`--re-add` changes its records"
        } else {
            "this machine's records do not accept it yet"
        })?);
    }
    let review = Review {
        vault_id: id.clone(),
        generation: v.body.generation,
        signer: (signer.clone(), signer_fp.clone()),
        signer_name: meta.recipients.get(&signer).cloned(),
        members: h
            .recipients
            .iter()
            .filter(|(_, f)| h.shared.contains(f))
            .map(|(_, f)| {
                let k = fp_text(f);
                ReviewMember {
                    signer: pair_of(&k),
                    name: meta.recipients.get(&k).cloned(),
                    recipient: k,
                }
            })
            .collect(),
        lost,
        at_limit: v.body.generation == json::MAX_UINT,
        already,
        own: h.signer == me.fp,
        re_add: readd
            .iter()
            .map(|k| (k.clone(), listed.contains(k)))
            .collect(),
        chain: records
            .as_ref()
            .map(|r| crate::migration::recover::chain_lines(r, &readd))
            .unwrap_or_default(),
        new_keys,
        replaces: replaces.map(|(old, _)| old),
        legacy_pin,
        old_refusals,
        standings,
        values: value_lines,
        names,
        places: records
            .as_ref()
            .and_then(|r| places::changes_reach(r, &info.place)),
        deleted_groups,
        uncompared,
    };
    // The stop point of the trust file's replace: `--re-add`'s or a trust
    // decision's.
    let point = if readd.is_empty() { "trust" } else { "re-add" };
    if (!already || !readd.is_empty() || !review.uncompared.is_empty()) && !confirm(&review) {
        return Ok(Trusted::Declined);
    }
    let verified = if review.own { None } else { verify(&review) };

    if already {
        let flag = verified == Some(true)
            && records
                .as_ref()
                .and_then(|r| r.pair_of(&signer))
                .is_some_and(|p| p.signer == signer_fp && !p.verified);
        if flag || !readd.is_empty() || !unchecked_labels.is_empty() {
            // The verified flag is known only after the review.
            if decided.is_none() && info.is_new() {
                decided = Some(ask("recording the pair as verified changes its records")?);
            }
            let cleared = decided.clone().or_else(|| info.cleared(&id));
            let at = cleared
                .as_ref()
                .map_or(pqtrust::At::Unlisted, pqtrust::At::Listing);
            pqtrust::update(&path_str, &id, point, at, |txn| {
                for k in &readd {
                    lift_readd(txn, k, &meta);
                }
                if flag {
                    registry::set_verified(txn, &signer, &signer_fp, true);
                }
                take_unchecked(txn, &unchecked_labels);
                Ok(())
            })?;
        }
        return Ok(Trusted::Already);
    }

    let fork = v.fork_fingerprint();
    let generation = v.body.generation;
    let record = |txn: &mut pqtrust::Txn| -> Result<(), String> {
        for k in &readd {
            lift_readd(txn, k, &meta);
        }
        // The review judged the new keys on records read before the lock:
        // judge them again on the records under it, and refuse when what
        // the review showed no longer holds (rule 9, A new key in `murk
        // trust`).
        // The records of the id the pin at the path names judged the vault
        // (and, with no records of this id, the makers of its keys). The
        // lock set holds that id's lock too, so they are read as no writer
        // can change them.
        let other = review
            .replaces
            .as_ref()
            .map(|o| (o.clone(), pqtrust::records_of(&path_str, o)));
        let again = match &other {
            Some((_, Some(old))) => as_old(old),
            Some((o, None)) if records.is_some() => unread_old(o),
            _ => Vec::new(),
        };
        let other_changed = again != review.old_refusals;
        if !lost {
            let changed = if txn.is_fresh() {
                records.is_some() || {
                    let judge = match &other {
                        Some((_, Some(r))) => Judge::Records(r),
                        Some((_, None)) => Judge::Unreadable,
                        None => Judge::Fresh,
                    };
                    other_changed
                        || judge_new_keys(
                            &reviewed,
                            &super::KnownKeys::of(None, &[], branch.as_deref()),
                            judge,
                        ) != review.new_keys
                }
            } else {
                let now: &pqtrust::PqTrust = txn;
                records.is_none()
                    || other_changed
                    || judge_new_keys(
                        &reviewed,
                        &super::KnownKeys::of(Some(now), &[], branch.as_deref()),
                        Judge::Records(now),
                    ) != review.new_keys
            };
            if changed {
                return Err(format!(
                    "the trust records for vault {id} changed while you were deciding; run the command again"
                ));
            }
        }
        // What the acceptance adds from the old id, against this id's records
        // as they are under the lock, before the vault is recorded.
        let seeding = match &other {
            Some((o, Some(old))) => {
                let now: &pqtrust::PqTrust = txn;
                let s = Seeding::of(
                    o,
                    old,
                    (!txn.is_fresh()).then_some(now),
                    &meta.groups,
                    branch.as_deref(),
                );
                if !s.over_cap((!txn.is_fresh()).then_some(now)).is_empty() {
                    return Err(format!(
                        "the trust records for vault {id} changed while you were deciding; run the command again"
                    ));
                }
                s
            }
            _ => Seeding::default(),
        };
        let snap = super::values::snapshot(&v, &meta.groups, &me_fp);
        let stamps = super::values::group_changes(txn, &place, &meta.groups, &epochs);
        // The same branch's line accepts these digests again: the
        // retirements its forgotten record kept for them leave (rule 14).
        if let Place::Branch(b) = &place {
            super::values::accept_forgotten(txn, b, &snap);
        }
        record_vault(
            txn,
            me,
            &h,
            &v.body.bindings,
            &meta,
            generation,
            &place,
            true,
        )?;
        accept(
            txn,
            me,
            &h.shared,
            &meta.groups,
            &epochs,
            generation,
            &place,
            &fork,
            true,
            &snap,
            &super::values::Fallback::All,
        )?;
        super::values::stamp(txn, &stamps, generation, &fork, true);
        // A new vault id accepted over the records of another: every group
        // those records know that the vault does not hold is recorded as
        // deleted, with every member they list for it, so a later revision
        // of the new id that makes the group again is judged as rule 7
        // judges a group made again, by a member of it.
        seeding.apply(txn);
        // This write judged the vault by the records of the id the pin
        // names, so it may replace that pin's marker.
        txn.replace_other_marker();
        if verified == Some(true) {
            registry::set_verified(txn, &signer, &signer_fp, true);
        }
        take_unchecked(txn, &unchecked_labels);
        // `murk trust` of an earlier revision lowers the branch's mark (or,
        // outside git, the overall mark), and no other.
        match &place {
            Place::Branch(b) => {
                txn.branches.insert(b.clone(), generation);
                txn.branch_heads.insert(b.clone(), fork.clone());
                // A lowered mark replaces the branch's value record the same
                // way, retiring what it displaces (V6); what it accepts again
                // leaves the fallback's retired set unless another branch's
                // record still retires it.
                super::values::record_branch(txn, b, &snap);
                super::values::record_fallback(txn, &snap, &super::values::Fallback::All, true);
            }
            Place::NotARepo => {
                txn.generation = generation;
                txn.head.clone_from(&fork);
            }
            Place::Detached => {}
        }
        Ok(())
    };
    let cleared = decided.or_else(|| info.cleared(&id).filter(|_| !info.is_new()));
    let at = cleared
        .as_ref()
        .map_or(pqtrust::At::Unlisted, pqtrust::At::Listing);
    if lost {
        pqtrust::recover(&path_str, &id, at, record)?;
    } else {
        pqtrust::update_also(
            &path_str,
            &id,
            review.replaces.as_deref(),
            point,
            at,
            record,
        )?;
    }
    Ok(Trusted::Recorded)
}

/// Take the audiences `labels` names off the list of unchecked audiences
/// (SPEC.md, M7): compared, or accepted uncompared at a terminal.
fn take_unchecked(txn: &mut pqtrust::PqTrust, labels: &[String]) {
    if let Some(m) = txn.migration.as_mut() {
        m.unchecked.retain(|l| !labels.contains(l));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "SHA256:signer";
    const OTHER: &str = "SHA256:other";

    /// Records where `S` is trusted and a member of `prod`.
    fn records() -> pqtrust::PqTrust {
        let mut r = pqtrust::PqTrust::fresh("00112233445566778899aabbccddeeff");
        r.trusted.insert(S.to_string());
        r.groups.insert(
            "prod".into(),
            BTreeSet::from([S.to_string(), OTHER.to_string()]),
        );
        r
    }

    /// The vault's own groups: `prod` holds `S`.
    fn vault_groups() -> registry::GroupMap {
        registry::GroupMap::from([(
            "prod".to_string(),
            BTreeSet::from([S.to_string(), OTHER.to_string()]),
        )])
    }

    fn judged(r: &pqtrust::PqTrust, aud: &Aud) -> bool {
        let listed = BTreeSet::from([S.to_string(), OTHER.to_string()]);
        let held = crate::vault4::GroupRecords::of(r, None);
        records_member(r, &held, aud, S, &vault_groups(), &listed)
    }

    /// Row PQ-T-trust-new-keys:judge-removed. A maker this machine recorded
    /// as removed from the vault makes no key as a member, for `shared` and
    /// for a group whose recorded members still hold them (as while the
    /// removal is pending).
    #[test]
    fn row_pq_t_trust_new_keys_judge_removed() {
        let mut r = records();
        r.record_removal(S, 3);
        r.trusted.insert(S.to_string());
        eprintln!("ROW PQ-T-trust-new-keys:judge-removed DECISIVE");
        assert!(
            !judged(&r, &Aud::Shared),
            "a removed maker is not a member of shared"
        );
        assert!(
            !judged(&r, &Aud::Group("prod".into())),
            "a removed maker is not a member of prod"
        );
    }

    /// Row PQ-T-trust-new-keys:judge-group-removed. A maker this machine
    /// recorded as removed from a group is not a member of it, even where
    /// the recorded members still hold them; they stay a member of `shared`.
    #[test]
    fn row_pq_t_trust_new_keys_judge_group_removed() {
        let mut r = records();
        r.record_group_removal("prod", S, 3);
        eprintln!("ROW PQ-T-trust-new-keys:judge-group-removed DECISIVE");
        assert!(
            !judged(&r, &Aud::Group("prod".into())),
            "a maker removed from prod is not a member of it"
        );
        assert!(
            judged(&r, &Aud::Shared),
            "control: they are a member of shared"
        );
    }

    /// Row PQ-T-trust-new-keys:judge-shared. A new `shared` key's maker is a
    /// member only when this machine trusts them as a member of the vault.
    #[test]
    fn row_pq_t_trust_new_keys_judge_shared() {
        let mut r = records();
        assert!(
            judged(&r, &Aud::Shared),
            "control: a trusted maker is a member"
        );
        r.trusted.clear();
        eprintln!("ROW PQ-T-trust-new-keys:judge-shared DECISIVE");
        assert!(
            !judged(&r, &Aud::Shared),
            "a maker this machine does not trust is not a member of shared"
        );
    }

    /// Row PQ-T-trust-new-keys:join-mark. On a branch whose mark is the only
    /// record of `prod`, a vault that puts its maker in `prod` with a new
    /// key: the maker is judged outside `prod` and the review says that
    /// accepting makes them a member, as for a group the recorded groups
    /// hold.
    #[test]
    fn row_pq_t_trust_new_keys_join_mark() {
        let mut r = pqtrust::PqTrust::fresh("00112233445566778899aabbccddeeff");
        r.trusted.insert(S.to_string());
        r.groups_at_mark.insert(
            "feature".into(),
            std::collections::BTreeMap::from([(
                "prod".to_string(),
                BTreeSet::from([OTHER.to_string()]),
            )]),
        );
        let envelope = |epoch: &str| format::Envelope {
            epoch: epoch.to_string(),
            wrap: String::new(),
        };
        let envelopes = format::Envelopes {
            shared: envelope("00000000000000000000000000000001"),
            groups: std::collections::BTreeMap::from([(
                "prod".to_string(),
                envelope("00000000000000000000000000000002"),
            )]),
        };
        let (commits, names) = (
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        );
        let (groups, listed) = (
            vault_groups(),
            BTreeSet::from([S.to_string(), OTHER.to_string()]),
        );
        let v = Reviewed {
            envelopes: &envelopes,
            commits: &commits,
            signer: S,
            signer_fp: "SHA256:signing",
            names: &names,
            groups: &groups,
            listed: &listed,
            me: OTHER,
            branch: Some("feature"),
        };
        let known = super::super::KnownKeys::of(Some(&r), &[], Some("feature"));
        eprintln!("ROW PQ-T-trust-new-keys:join-mark DECISIVE");
        let keys = judge_new_keys(&v, &known, Judge::Records(&r));
        let prod = keys
            .iter()
            .find(|k| k.audience.contains("prod"))
            .expect("prod's key is new");
        assert_eq!(prod.standing, Standing::Outsider);
        assert!(
            prod.maker_joins(),
            "the review says accepting makes the maker a member of prod"
        );
    }

    /// Records where `prod` is held only at branch `other`'s mark, by
    /// `OTHER`: G4 decides it on any other branch.
    fn marks_only() -> pqtrust::PqTrust {
        let mut r = pqtrust::PqTrust::fresh("00112233445566778899aabbccddeeff");
        r.trusted.insert(S.to_string());
        r.groups_at_mark.insert(
            "other".into(),
            std::collections::BTreeMap::from([(
                "prod".to_string(),
                BTreeSet::from([OTHER.to_string()]),
            )]),
        );
        r
    }

    /// Row PQ-T-trust-new-keys:join-marks. On branch `feature`, where only
    /// another branch's mark holds `prod` (G4), a vault that puts its maker
    /// in `prod` with a new key: the review says that accepting makes the
    /// maker a member, as when the branch's own mark holds it.
    #[test]
    fn row_pq_t_trust_new_keys_join_marks() {
        let r = marks_only();
        let envelope = |epoch: &str| format::Envelope {
            epoch: epoch.to_string(),
            wrap: String::new(),
        };
        let envelopes = format::Envelopes {
            shared: envelope("00000000000000000000000000000001"),
            groups: std::collections::BTreeMap::from([(
                "prod".to_string(),
                envelope("00000000000000000000000000000002"),
            )]),
        };
        let (commits, names) = (
            std::collections::BTreeMap::new(),
            std::collections::BTreeMap::new(),
        );
        let (groups, listed) = (
            vault_groups(),
            BTreeSet::from([S.to_string(), OTHER.to_string()]),
        );
        let v = Reviewed {
            envelopes: &envelopes,
            commits: &commits,
            signer: S,
            signer_fp: "SHA256:signing",
            names: &names,
            groups: &groups,
            listed: &listed,
            me: OTHER,
            branch: Some("feature"),
        };
        let known = super::super::KnownKeys::of(Some(&r), &[], Some("feature"));
        eprintln!("ROW PQ-T-trust-new-keys:join-marks DECISIVE");
        let keys = judge_new_keys(&v, &known, Judge::Records(&r));
        let prod = keys
            .iter()
            .find(|k| k.audience.contains("prod"))
            .expect("prod's key is new");
        assert_eq!(prod.standing, Standing::Outsider);
        assert!(
            prod.maker_joins(),
            "the review says accepting makes the maker a member of prod"
        );
    }

    /// Row PQ-T-trust-new-keys:standings-marks. The id change review shows
    /// a group the new id's records hold only at another branch's mark,
    /// with its G4 standing and who may change it, as for any other group.
    #[test]
    fn row_pq_t_trust_new_keys_standings_marks() {
        let after = marks_only();
        let listed = BTreeSet::from([S.to_string(), OTHER.to_string()]);
        eprintln!("ROW PQ-T-trust-new-keys:standings-marks DECISIVE");
        let lines = id_change_standings(
            "00112233445566778899aabbccddeeff",
            &after,
            &registry::GroupMap::new(),
            &listed,
            Some("feature"),
        );
        assert!(
            lines.iter().any(|l| l.contains("prod")
                && l.contains("keeps the standing")
                && l.contains(OTHER)),
            "the review shows prod's G4 standing: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("prod") && l.contains("only by") && l.contains(OTHER)),
            "the review shows who may change prod: {lines:?}"
        );
    }

    /// Old records holding `g2` only at two other branches' marks, with
    /// members that share no one: {A, B} at `feature`, {C, D} at
    /// `feature2`. G4 lets no one change it on `main`.
    fn disjoint_marks() -> pqtrust::PqTrust {
        let mut old = pqtrust::PqTrust::fresh("00112233445566778899aabbccddeeff");
        for (b, m) in [
            ("feature", ["SHA256:a", "SHA256:b"]),
            ("feature2", ["SHA256:c", "SHA256:d"]),
        ] {
            old.groups_at_mark.insert(
                b.into(),
                std::collections::BTreeMap::from([(
                    "g2".to_string(),
                    m.iter().map(ToString::to_string).collect(),
                )]),
            );
        }
        old
    }

    fn fps(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(ToString::to_string).collect()
    }

    /// Row PQ-T-trust-new-keys:mark-only-disjoint. An id change on `main`
    /// that drops `g2`, held only at two other marks whose members share no
    /// one, is refused for every signer: none is in both marks' standings.
    /// When every member of one mark has left the vault, that mark is
    /// orphaned on its own, and a member of the other may drop it.
    #[test]
    fn row_pq_t_trust_new_keys_mark_only_disjoint() {
        let old = disjoint_marks();
        let none = registry::GroupMap::new();
        let path = std::path::Path::new(".murk");
        let all = fps(&["SHA256:a", "SHA256:b", "SHA256:c", "SHA256:d"]);
        eprintln!("ROW PQ-T-trust-new-keys:mark-only-disjoint DECISIVE");
        for s in ["SHA256:a", "SHA256:c", "SHA256:e"] {
            assert!(
                super::super::mark_only_deletions(&old, &none, &all, s, Some("main"), path)
                    .is_err(),
                "{s} may not drop g2"
            );
        }
        let left = fps(&["SHA256:a", "SHA256:b"]);
        assert!(
            super::super::mark_only_deletions(&old, &none, &left, "SHA256:a", Some("main"), path)
                .is_ok(),
            "with feature2's members gone, a member of feature's g2 may drop it"
        );
    }

    /// Row PQ-T-trust-new-keys:mark-only-disjoint-kept. Accepting that id
    /// change keeps one standing per mark, so in the new id no one may make
    /// `g2` again while both have a recipient left.
    #[test]
    fn row_pq_t_trust_new_keys_mark_only_disjoint_kept() {
        let old = disjoint_marks();
        let none = registry::GroupMap::new();
        let all = fps(&["SHA256:a", "SHA256:b", "SHA256:c", "SHA256:d"]);
        let seeding = Seeding::of(
            "00112233445566778899aabbccddeeff",
            &old,
            None,
            &none,
            Some("main"),
        );
        let mut new = pqtrust::PqTrust::fresh("ffeeddccbbaa99887766554433221100");
        seeding.apply(&mut new);
        eprintln!("ROW PQ-T-trust-new-keys:mark-only-disjoint-kept DECISIVE");
        let held = crate::vault4::GroupRecords::of(&new, Some("main"));
        for s in ["SHA256:a", "SHA256:c", "SHA256:e"] {
            assert!(
                !held.is_member(&new, "g2", s, None, &all),
                "{s} may not make g2 again in the new id"
            );
        }
    }
}
