// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::format::{self, Meta4, Vault4};
use super::seal::Aud;
use super::{Member, Place, branch_of, check, group_removed_listed, registry, values};
use crate::pq::fp_text;
use crate::pqtrust::PqTrust;
use crate::validate::show;

/// Which record decides a group for a judgement (rule 9 under Trust in a
/// 4.0 vault, G2 to G4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// G at the judged branch's mark.
    Mark,
    /// The recorded groups (`groups`).
    Recorded,
    /// G's members at its deletion (`deleted_groups`), judged by rule 7.
    Deleted,
    /// Only other branches' marks hold G: the keys every one of them lists.
    Marks,
}

/// What this machine's records say about each group, for a judgement of a
/// vault checked out on a branch: "a member of the group as recorded here"
/// (rule 9 under Trust in a 4.0 vault, G1 to G9). Every judgement of group
/// standing reads it: a load, the locked re-judge, a save's judgement of the
/// revision it saves over (a save's own change is not judged by it), a
/// keyed merge, and `murk trust`'s review.
pub(crate) struct GroupRecords {
    /// For each group a record holds, the one record that decides it (G2:
    /// the first of the branch's mark, `groups` and `deleted_groups` that
    /// holds it, with no join; else G4), less the keys this machine counts
    /// as removed from the vault or from the group (G5, G5b).
    held: BTreeMap<String, (Held, BTreeSet<String>)>,
    /// G at each mark other than the judged branch's, less the same keys.
    others: BTreeMap<String, Vec<(String, BTreeSet<String>)>>,
    /// For each group, the standings earlier vault ids at a pinned path
    /// held for it (`inherited_groups`, rule 7, N1 on every id change), each
    /// less the same keys: a change to the group passes each that is not
    /// orphaned, whatever record G2 picks.
    inherited: BTreeMap<String, Vec<BTreeSet<String>>>,
    /// For each group decided by a mark, the recipients whose pair counts
    /// by the vouching rule but not when that record's members hold them
    /// too: a pair held on the word of someone outside the group gives no
    /// standing in it (G7). Worked out for the judgement only (G8).
    unvouched: registry::GroupMap,
}

impl GroupRecords {
    /// The records `r` for a vault on `branch` (`None`: a detached HEAD or
    /// outside git, which has no mark).
    pub(crate) fn of(r: &PqTrust, branch: Option<&str>) -> Self {
        let cut = |g: &str, m: &BTreeSet<String>| -> BTreeSet<String> {
            m.iter()
                .filter(|k| !r.is_removed(k) && !r.is_group_removed(g, k))
                .cloned()
                .collect()
        };
        let own = branch.and_then(|b| r.groups_at_mark.get(b));
        let mut others: BTreeMap<String, Vec<(String, BTreeSet<String>)>> = BTreeMap::new();
        for (b, groups) in &r.groups_at_mark {
            if Some(b.as_str()) == branch {
                continue;
            }
            for (g, m) in groups {
                others
                    .entry(g.clone())
                    .or_default()
                    .push((b.clone(), cut(g, m)));
            }
        }
        let names: BTreeSet<&String> = own
            .into_iter()
            .flat_map(BTreeMap::keys)
            .chain(r.groups.keys())
            .chain(r.deleted_groups.keys())
            .chain(others.keys())
            .collect();
        let mut held = BTreeMap::new();
        for g in names {
            let record = if let Some(m) = own.and_then(|o| o.get(g)) {
                (Held::Mark, cut(g, m))
            } else if let Some(m) = r.groups.get(g) {
                (Held::Recorded, m.clone())
            } else if let Some(m) = r.deleted_groups.get(g) {
                (Held::Deleted, cut(g, m))
            } else {
                let mut marks = others[g].iter().map(|(_, m)| m);
                let first = marks.next().cloned().unwrap_or_default();
                (
                    Held::Marks,
                    marks.fold(first, |acc, m| acc.intersection(m).cloned().collect()),
                )
            };
            held.insert(g.clone(), record);
        }
        let base = registry::believed(r, &registry::GroupMap::new());
        let mut unvouched = registry::GroupMap::new();
        for (g, (how, m)) in &held {
            if !matches!(how, Held::Mark | Held::Marks) {
                continue;
            }
            let extra = registry::GroupMap::from([(g.clone(), m.clone())]);
            let with = registry::believed(r, &extra);
            let out: BTreeSet<String> = base.difference(&with).cloned().collect();
            if !out.is_empty() {
                unvouched.insert(g.clone(), out);
            }
        }
        let inherited = r
            .inherited_groups
            .iter()
            .map(|(g, standings)| {
                (
                    g.clone(),
                    standings.iter().map(|s| cut(g, &s.members)).collect(),
                )
            })
            .collect();
        Self {
            held,
            others,
            inherited,
            unvouched,
        }
    }

    /// With no trust records: the groups of a keyed merge's common
    /// ancestor, which each side's change is judged against.
    pub(crate) fn ancestor(groups: &registry::GroupMap) -> Self {
        Self {
            held: groups
                .iter()
                .map(|(g, m)| (g.clone(), (Held::Recorded, m.clone())))
                .collect(),
            others: BTreeMap::new(),
            inherited: BTreeMap::new(),
            unvouched: registry::GroupMap::new(),
        }
    }

    /// The record a vault's group `g` is compared with (G2): the judged
    /// branch's mark or the recorded groups. A group decided by its members
    /// at deletion or by other branches' marks is compared with nothing:
    /// every member a vault gives it is judged as put in.
    fn compared(&self, g: &str) -> Option<&BTreeSet<String>> {
        self.held
            .get(g)
            .filter(|(how, _)| matches!(how, Held::Mark | Held::Recorded))
            .map(|(_, m)| m)
    }

    /// The groups [`GroupRecords::compared`] holds.
    fn compared_names(&self) -> impl Iterator<Item = &String> {
        self.held
            .iter()
            .filter(|(_, (how, _))| matches!(how, Held::Mark | Held::Recorded))
            .map(|(g, _)| g)
    }

    /// Each group these records hold with the record that decides it: G2's
    /// record, else, for a group only other branches' marks hold, G4's (a
    /// key every such mark lists), after the cuts of G5 and G5b. What an id
    /// change keeps of each group (rule 7, N1 on every id change).
    pub(crate) fn decided(&self) -> impl Iterator<Item = (&String, &BTreeSet<String>)> {
        self.held.iter().map(|(g, (_, m))| (g, m))
    }

    /// Every group these records compare a vault with (G2) that the vault's
    /// groups `groups` lack while a member of its record is still in
    /// `listed`: the deletions rule 9 judges, with that record and whether
    /// it is the judged branch's mark (else the recorded groups). A deletion
    /// of a group with no member left who is a recipient is not judged.
    /// The refusal of a deletion and `murk trust`'s review of it both read
    /// this, so the review shows every deletion a load refuses.
    pub(crate) fn judged_deletions<'a>(
        &'a self,
        groups: &'a registry::GroupMap,
        listed: &'a BTreeSet<String>,
    ) -> impl Iterator<Item = (&'a String, &'a BTreeSet<String>, bool)> + 'a {
        self.held.iter().filter_map(move |(g, (how, m))| {
            (matches!(how, Held::Mark | Held::Recorded)
                && !groups.contains_key(g)
                && m.iter().any(|k| listed.contains(k)))
            .then_some((g, m, *how == Held::Mark))
        })
    }

    /// Whether `signer` (the maker of a revision's change to `g`) may change
    /// group `g`: not recorded in `removals` as removed from the vault or
    /// from `g`, and a member by [`GroupRecords::standing`], else by
    /// `fallback`, the revision's own groups (when no record decides it).
    pub(crate) fn may_change(
        &self,
        removals: Option<&PqTrust>,
        g: &str,
        signer: &str,
        listed: &BTreeSet<String>,
        fallback: impl FnOnce() -> bool,
    ) -> bool {
        !removals.is_some_and(|r| r.is_removed(signer) || r.is_group_removed(g, signer))
            && self.standing(g, signer, listed).unwrap_or_else(fallback)
    }

    /// The record that decides group `g` (G2, else G4), after the cuts of
    /// G5 and G5b: [`GroupRecords::decided`] for one group.
    pub(crate) fn decides(&self, g: &str) -> Option<&BTreeSet<String>> {
        self.held.get(g).map(|(_, m)| m)
    }

    /// Group `g` at each mark other than the judged branch's, by branch,
    /// after the cuts of G5: what the review shows as another group of
    /// that name this machine knows.
    pub(crate) fn others(&self, g: &str) -> &[(String, BTreeSet<String>)] {
        self.others.get(g).map_or(&[], Vec::as_slice)
    }

    /// Whether every inherited standing of `g` that is not orphaned (a
    /// member of it is still in `listed`) lists `signer`, whatever G2 picks
    /// (rule 7, N1 on every id change). Two that share no member let no one
    /// pass.
    fn inherited_allow(&self, g: &str, signer: &str, listed: &BTreeSet<String>) -> bool {
        !self.inherited.get(g).is_some_and(|standings| {
            standings
                .iter()
                .any(|s| !s.contains(signer) && s.iter().any(|k| listed.contains(k)))
        })
    }

    /// The standings an id change keeps of each group these records hold
    /// (rule 7, N1 on every id change): the record that decides it by G2,
    /// or, for a group only other branches' marks hold, one standing per
    /// such mark (G4 asks for a key every one of them lists), each after
    /// the cuts of G5 and G5b, so each is orphaned on its own.
    pub(crate) fn kept(&self) -> impl Iterator<Item = (&String, Vec<&BTreeSet<String>>)> {
        self.held.iter().map(|(g, (how, m))| {
            let standings = if *how == Held::Marks {
                self.others(g).iter().map(|(_, m)| m).collect()
            } else {
                vec![m]
            };
            (g, standings)
        })
    }

    /// Whether `signer` may change group `g` by these records alone (G3,
    /// G4 and G7): a member the deciding record lists, whose pair, when it
    /// is held on another signer's word, counts with that record's members;
    /// for a group known only as deleted, one of its members at deletion,
    /// or anyone when none of them is in `listed` (rule 7). `None` when the
    /// records leave it to the revision: a group no record holds (G1), or a
    /// deleted group the signer may create again, is changed only by a
    /// member of the group it made.
    fn standing(&self, g: &str, signer: &str, listed: &BTreeSet<String>) -> Option<bool> {
        if !self.inherited_allow(g, signer, listed) {
            return Some(false);
        }
        let (how, m) = self.held.get(g)?;
        match how {
            Held::Deleted => {
                (!m.contains(signer) && m.iter().any(|k| listed.contains(k))).then_some(false)
            }
            _ => Some(
                m.contains(signer) && !self.unvouched.get(g).is_some_and(|u| u.contains(signer)),
            ),
        }
    }

    /// Whether `signer` of a revision whose groups are `own` is a member of
    /// group `g` as this machine records it, so may change it or make its
    /// key: not recorded as removed from the vault or from `g`, a member of
    /// `g` in `own` (`None`: a merge's ancestor the judge cannot read, whose
    /// own groups are not checked), and a member by
    /// [`GroupRecords::standing`]. `murk trust`'s review reads this, so it
    /// judges as a load does (G9).
    pub(crate) fn is_member(
        &self,
        r: &PqTrust,
        g: &str,
        signer: &str,
        own: Option<&registry::GroupMap>,
        listed: &BTreeSet<String>,
    ) -> bool {
        !r.is_removed(signer)
            && !r.is_group_removed(g, signer)
            && own.is_none_or(|gs| gs.get(g).is_some_and(|m| m.contains(signer)))
            && self.standing(g, signer, listed).unwrap_or(true)
    }
}

/// Rule 7 under Trust (and rule 9 under Trust in a 4.0 vault): a change to
/// a group's membership is signed by a member of that group as recorded
/// here ([`GroupRecords`]), a new group by one of its members. A group that
/// an accepted vault deleted is judged, when a vault holds it again, as a
/// change from its members at deletion, unless none of them is still a
/// recipient. Removing members who left the vault entirely is exempt, and
/// so is deleting a group with no member left who is a recipient. A new key
/// for a group (an epoch this machine did not accept for it, nor holds in
/// `also`) is a group change made only by a member of the group as
/// recorded here.
pub(super) fn check_groups(
    r: &PqTrust,
    groups: &registry::GroupMap,
    envelopes: &format::Envelopes,
    commits: &BTreeMap<String, String>,
    also: &[(&format::Envelopes, &BTreeMap<String, String>)],
    h: &check::Header,
    path: &Path,
) -> Result<(), String> {
    check_groups_made_by(
        r,
        groups,
        envelopes,
        commits,
        also,
        h,
        path,
        &BTreeMap::new(),
    )
}

/// [`check_groups`] for a switch, whose groups' keys were made by their
/// stagers, not by the switch's signer: `makers` names them by group.
pub(super) fn check_groups_made_by(
    r: &PqTrust,
    groups: &registry::GroupMap,
    envelopes: &format::Envelopes,
    commits: &BTreeMap<String, String>,
    also: &[(&format::Envelopes, &BTreeMap<String, String>)],
    h: &check::Header,
    path: &Path,
    makers: &BTreeMap<String, String>,
) -> Result<(), String> {
    let listed = h.listed();
    let branch = branch_of(path);
    check_group_changes(
        &GroupRecords::of(r, branch.as_deref()),
        Some((r, None)),
        groups,
        envelopes,
        commits,
        &KnownKeys::of(Some(r), also, branch.as_deref()),
        &[Input::of("the vault", h, groups, envelopes, commits).made_by(makers)],
        None,
        &listed,
        path,
        "on this machine",
        None,
    )
}

/// Rule 14 (V3 and V4) for a vault `me` judges, checked out at `place`,
/// against this machine's records `r`: [`values::findings`] for the groups
/// `me` is in and its own private values, every refusal in one message.
/// The private values `repair` names (V2, The way out: `murk add K --group
/// me` replaces them) are not judged.
pub(super) fn check_vault_values<S: AsRef<str>>(
    r: &PqTrust,
    v: &Vault4,
    h: &check::Header,
    meta: &Meta4,
    me: &Member,
    place: &Place,
    repair: &[S],
) -> Result<(), String> {
    let me_text = fp_text(&me.fp);
    let own = values::private_label(&me_text);
    // A key whose trusted role here is an agent grant has copies, not
    // private values: no owner writes them (V2, Whose entries are judged).
    let grant = meta.grants.values().any(|g| g.pubkey == me_text) || r.grants.contains(&me_text);
    let found: Vec<String> = vault_value_findings(r, v, h, meta, me, place)
        .into_iter()
        .filter(|f| !(grant && f.aud == own))
        .filter(|f| {
            f.aud != own
                || !f
                    .names
                    .iter()
                    .all(|n| repair.iter().any(|k| k.as_ref() == n))
        })
        .map(|f| f.line)
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    Err(found.join("; "))
}

/// Every line of rule 14 (V3 and V4) for a vault `me` judges at `place`:
/// what a load refuses, and what `murk trust` shows before it accepts
/// (V6). Names keys, audiences and the signer, never a value.
pub(super) fn vault_value_findings(
    r: &PqTrust,
    v: &Vault4,
    h: &check::Header,
    meta: &Meta4,
    me: &Member,
    place: &Place,
) -> Vec<values::Finding> {
    let me_text = fp_text(&me.fp);
    let signer = fp_text(&h.signer);
    let listed = h.listed();
    let branch = match place {
        Place::Branch(b) => Some(b.as_str()),
        _ => None,
    };
    values::findings(
        r,
        &GroupRecords::of(r, branch),
        &values::snapshot(v, &meta.groups, &me_text),
        &values::Judged {
            signer: &signer,
            signer_name: meta.recipients.get(&signer).map(String::as_str),
            me: &me_text,
            groups: &meta.groups,
            listed: &listed,
        },
        place,
        false,
    )
}

/// N1 at a change of vault id (rule 7, N1 on every id change): a vault that
/// lacks a group the old id's records `r` hold only at other branches' marks
/// deletes it. The old id's standing for such a group is one standing per
/// mark that holds it (G4: a member is a key every such mark lists), each
/// after G5's cuts and orphaned on its own, as [`GroupRecords::kept`]
/// keeps them. The deletion passes only when its signer is in every one of
/// them that is not orphaned, and in every inherited standing; when every
/// mark is orphaned (none of the members, the union of the marks, is still a
/// recipient), anyone may. For the vault's own id such a group is only
/// absent from the branch, so [`check_groups`] leaves it.
pub(crate) fn check_mark_only_deletions(
    r: &PqTrust,
    groups: &registry::GroupMap,
    h: &check::Header,
    path: &Path,
) -> Result<(), String> {
    let listed = h.listed();
    mark_only_deletions(
        r,
        groups,
        &listed,
        &fp_text(&h.signer),
        branch_of(path).as_deref(),
        path,
    )
}

/// [`check_mark_only_deletions`] of a vault with recipients `listed` and
/// signer `signer`, checked out on `branch`.
pub(crate) fn mark_only_deletions(
    r: &PqTrust,
    groups: &registry::GroupMap,
    listed: &BTreeSet<String>,
    signer: &str,
    branch: Option<&str>,
    path: &Path,
) -> Result<(), String> {
    let records = GroupRecords::of(r, branch);
    for (g, (how, _)) in &records.held {
        if *how != Held::Marks || groups.contains_key(g) {
            continue;
        }
        let live: Vec<&BTreeSet<String>> = records
            .others(g)
            .iter()
            .map(|(_, m)| m)
            .filter(|m| m.iter().any(|k| listed.contains(k)))
            .collect();
        if live.is_empty() {
            continue;
        }
        let member = !r.is_removed(signer)
            && !r.is_group_removed(g, signer)
            && live.iter().all(|m| m.contains(signer))
            && records.inherited_allow(g, signer, listed)
            && !records.unvouched.get(g).is_some_and(|u| u.contains(signer));
        if !member {
            return Err(format!(
                "{} deletes group {}, which this machine records at other branches' marks, but its signer {signer} is not a member of {} there. A group is deleted only by one of its members. Review the vault and run `murk trust`",
                path.display(),
                show(g),
                show(g)
            ));
        }
    }
    Ok(())
}

/// The audience keys a judge holds already (rules 5 and 9): each audience's
/// current epoch this machine accepted and, on a branch, its epoch at the
/// branch's mark, each with its key commitment, and the epochs of the vaults
/// in `also` (a keyed merge's ancestor and sides, each judged on its own)
/// with the commitments the judge computed for them. A key is known only
/// under its epoch and, when the judge opens it, with the same commitment:
/// the same epoch with another key, an older epoch the audience had before,
/// or a record with no commitment, is a new key.
pub(crate) struct KnownKeys(BTreeMap<String, Vec<(String, Option<String>)>>);

impl KnownKeys {
    /// The keys known for a judgement of a vault checked out on `branch`.
    pub(crate) fn of(
        r: Option<&PqTrust>,
        also: &[(&format::Envelopes, &BTreeMap<String, String>)],
        branch: Option<&str>,
    ) -> Self {
        let mut known: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
        let filled = |k: &str| (!k.is_empty()).then(|| k.to_string());
        for e in r.into_iter().flat_map(|r| &r.epochs).filter(|e| e.current) {
            known
                .entry(e.audience.clone())
                .or_default()
                .push((e.epoch.clone(), filled(&e.key_sha256)));
        }
        let at_mark = r.zip(branch).and_then(|(r, b)| r.epochs_at_mark.get(b));
        for (label, m) in at_mark.into_iter().flatten() {
            known
                .entry(label.clone())
                .or_default()
                .push((m.epoch.clone(), filled(&m.key_sha256)));
        }
        for (env, commits) in also {
            let shared = (Aud::Shared.label(), &env.shared);
            let groups = env
                .groups
                .iter()
                .map(|(g, e)| (Aud::Group(g.clone()).label(), e));
            for (label, e) in std::iter::once(shared).chain(groups) {
                let commit = commits.get(&label).cloned();
                known
                    .entry(label)
                    .or_default()
                    .push((e.epoch.clone(), commit));
            }
        }
        Self(known)
    }

    /// Whether the key of audience `label` at `epoch`, with commitment
    /// `commit` when the judge opens it, is known. A judge that opens the
    /// key knows it only through a record that holds the same commitment:
    /// a record with none (made where the key could not be opened) never
    /// vouches for a key a member opens. A judge that cannot open the key
    /// compares epoch ids only.
    pub(super) fn holds(&self, label: &str, epoch: &str, commit: Option<&String>) -> bool {
        self.0.get(label).is_some_and(|k| {
            k.iter().any(|(e, c)| {
                e == epoch
                    && match commit {
                        Some(mine) => c.as_ref() == Some(mine),
                        None => true,
                    }
            })
        })
    }
}

/// One revision whose group changes a judgement attributes: a vault a load
/// or a save judges, or a keyed merge's ancestor, ours or theirs.
pub(crate) struct Input<'a> {
    /// How the refusal names it.
    pub name: &'static str,
    /// Its signer's recipient fingerprint.
    pub signer: String,
    /// Its groups; `None` for an ancestor the merging key cannot read.
    pub groups: Option<&'a registry::GroupMap>,
    pub envelopes: &'a format::Envelopes,
    /// The commitments of the keys of its audiences the judge opens
    /// ([`key_commits`](super::key_commits)).
    pub commits: &'a BTreeMap<String, String>,
    /// Its signed generation, for rule 10's group bound in a keyed merge
    /// (`None`: not judged by the bound, as a load's vault is not).
    pub generation: Option<u64>,
    /// Its fork fingerprint, for the fence revision of rule 10's group
    /// bound (`None` with no number).
    pub fork: Option<String>,
    /// Whether it is the vault this machine accepted at the branch's mark
    /// (ours, unchanged): an accepted contribution the bound and V7 do not
    /// judge.
    pub accepted: bool,
    /// Group → the recipient fingerprint of whoever made its key, when that
    /// is not the signer: a switch carries each group's envelope as its
    /// stager made it (SPEC.md, M4 and M6, step 6).
    pub makers: BTreeMap<String, String>,
}

impl<'a> Input<'a> {
    /// The vault `h` heads, with `groups`, `envelopes` and `commits`.
    pub(crate) fn of(
        name: &'static str,
        h: &check::Header,
        groups: &'a registry::GroupMap,
        envelopes: &'a format::Envelopes,
        commits: &'a BTreeMap<String, String>,
    ) -> Self {
        Self {
            name,
            signer: fp_text(&h.signer),
            groups: Some(groups),
            envelopes,
            commits,
            generation: None,
            fork: None,
            accepted: false,
            makers: BTreeMap::new(),
        }
    }

    /// This input with the makers of the keys of the groups `makers` names.
    /// A group with an empty maker is one whose maker a person accepted at a
    /// terminal, though it has no standing in the group on this machine
    /// (SPEC.md, M14): its new key is not judged by who made it.
    pub(crate) fn made_by(mut self, makers: &BTreeMap<String, String>) -> Self {
        self.makers.clone_from(makers);
        self
    }

    /// Whether a person accepted the maker of group `g`'s key.
    fn waived(&self, g: &str) -> bool {
        self.makers.get(g).is_some_and(String::is_empty)
    }

    /// Who may be credited with a change to group `g`: its stager when this
    /// input carries the group's envelope as one made it, else its signer.
    fn maker_of(&self, g: &str) -> &str {
        self.makers
            .get(g)
            .filter(|m| !m.is_empty())
            .unwrap_or(&self.signer)
    }

    /// This input judged by rule 10's group bound and V7 as the vault with
    /// `generation` and fork fingerprint `fork`, unless `accepted`.
    pub(crate) fn numbered(mut self, generation: u64, fork: String, accepted: bool) -> Self {
        self.generation = Some(generation);
        self.fork = Some(fork);
        self.accepted = accepted;
        self
    }

    /// Whether it holds the key of audience `aud` at `epoch` with commitment
    /// `commit` (an unknown commitment on either side matches the epoch).
    fn has_key(&self, aud: &Aud, epoch: &str, commit: Option<&String>) -> bool {
        let env = match aud {
            Aud::Shared => Some(&self.envelopes.shared),
            Aud::Group(g) => self.envelopes.groups.get(g),
            Aud::Private(_) => None,
        };
        let mine = self.commits.get(&aud.label());
        env.is_some_and(|e| e.epoch == epoch)
            && (mine.is_none() || commit.is_none() || mine == commit)
    }

    fn holds(&self, g: &str, k: &str) -> bool {
        self.groups
            .and_then(|gs| gs.get(g))
            .is_some_and(|m| m.contains(k))
    }
}

/// Rules 5 and 9: a key under an epoch this machine accepted with another
/// key (the trust file's key commitment), in any of `inputs`, is a new key
/// made by that input's signer, who must be a member of the audience as
/// recorded here (`records`) and not recorded as removed from it (a group),
/// or a member of the vault (`shared`). An input whose key the judge cannot
/// open is not judged here: a member of the audience judges it when it
/// opens it.
pub(crate) fn check_replaced_keys(
    r: &PqTrust,
    records: &GroupRecords,
    inputs: &[Input<'_>],
    listed: &BTreeSet<String>,
    path: &Path,
    against: &str,
) -> Result<(), String> {
    for x in inputs {
        for (label, commit) in x.commits {
            let (aud, epoch) = match label.strip_prefix("group:") {
                Some(g) => (
                    Aud::Group(g.to_string()),
                    x.envelopes.groups.get(g).map(|e| &e.epoch),
                ),
                None => (Aud::Shared, Some(&x.envelopes.shared.epoch)),
            };
            let Some(epoch) = epoch else { continue };
            let replaced = r.epochs.iter().any(|e| {
                e.audience == *label
                    && e.epoch == *epoch
                    && !e.key_sha256.is_empty()
                    && e.key_sha256 != *commit
            });
            if !replaced {
                continue;
            }
            let s = &x.signer;
            let maker = match &aud {
                Aud::Group(g) => records.is_member(r, g, s, x.groups, listed),
                _ => !r.is_removed(s) && r.trusted.contains(s),
            };
            if !maker {
                return Err(format!(
                    "{} carries another key for {} under epoch {epoch}, which this machine accepted with a different key: a new key, made by {} (signed by {s}), who is not a member of {} {against}. Only a member of an audience makes its key: whoever makes it can read every value stored under it after it. Review the vault and run `murk trust`",
                    path.display(),
                    aud.show(),
                    x.name,
                    aud.show()
                ));
            }
        }
    }
    Ok(())
}

/// The one group judgement every entry point runs (rules 7 and 9, and rule
/// 10 at group level). `groups` and `envelopes` are what is judged: a
/// loaded or saved vault, or a keyed merge's result. Every way they differ
/// from `records` (the groups as the judge holds them: this machine's
/// records, or with no records a merge's ancestor) — a member put in or
/// taken out, a group created or deleted, a key `known` does not hold —
/// traces to an input of `inputs` that made it, whose signer is a member of
/// the group in `records` ([`GroupRecords::standing`]) and, with `removals`,
/// not recorded as removed from it (a group no record knows: a member of
/// the group it made). With more than one input, the first is a keyed
/// merge's ancestor: it made a change when it has it (the sides carry it
/// from there), else the sides that have it made it; a new key no input
/// holds is `fallback`'s (the merging key). A member recorded as removed is
/// carried, and so are a member who is not in `listed` (left the vault) and
/// a group with no member left in `listed`, as rule 7 says. First, with
/// `removals`, a group that gives a key recorded as removed from it the
/// group's key is refused unless `held` (a merge's ancestor) gave it too.
/// `path` and `against` name the judged vault and the judge in the refusal.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // the judge's view, the judged groups, their makers; one step per kind of change
pub(crate) fn check_group_changes(
    records: &GroupRecords,
    removals: Option<(&PqTrust, Option<&registry::GroupMap>)>,
    groups: &registry::GroupMap,
    envelopes: &format::Envelopes,
    commits: &BTreeMap<String, String>,
    known: &KnownKeys,
    inputs: &[Input<'_>],
    fallback: Option<&Input<'_>>,
    listed: &BTreeSet<String>,
    path: &Path,
    against: &str,
    bound: Option<(&PqTrust, Option<&str>)>,
) -> Result<(), String> {
    if let Some((r, held)) = removals {
        for (g, members) in groups {
            if let Some(k) = members.iter().find(|k| {
                r.is_group_removed(g, k)
                    && !held.is_some_and(|b| b.get(g).is_some_and(|m| m.contains(*k)))
            }) {
                return Err(group_removed_listed(path, g, k));
            }
        }
    }
    let recorded_out = |g: &str, k: &str| {
        removals.is_some_and(|(r, _)| r.is_removed(k) || r.is_group_removed(g, k))
    };
    // Whether `x`'s signer may change group `g`.
    let may = |x: &Input<'_>, g: &str| {
        let s = x.maker_of(g);
        records.may_change(removals.map(|(r, _)| r), g, s, listed, || x.holds(g, s))
    };
    // Rule 10's group bound and V7, in a keyed merge: an input's change to
    // `g` counts only when the input is numbered above this machine's last
    // change to `g`, or is `g`'s fence revision (its fork fingerprint and
    // generation are the stamp's), and its epoch of `g` is not one this
    // machine saw replaced. An accepted, unchanged ours, and an input with
    // no number (the merging key's own fresh key), are not judged. `None`
    // when it counts; else why not.
    let numbered = |x: &Input<'_>, g: &str| -> Option<String> {
        let (r, branch) = bound?;
        let generation = x.generation.filter(|_| !x.accepted)?;
        let known = r.groups.contains_key(g)
            || r.deleted_groups.contains_key(g)
            || r.groups_at_mark.values().any(|m| m.contains_key(g));
        let mark = branch
            .and_then(|b| r.branches.get(b).copied())
            .unwrap_or(r.generation);
        let last = match r.groups_changed_at.get(g) {
            Some(n) => *n,
            None if known => mark,
            None => 0,
        };
        let fence = r.groups_changed_at.get(g) == Some(&generation)
            && x.fork.is_some()
            && r.groups_changed_by.get(g) == x.fork.as_ref();
        if generation <= last && !fence {
            return Some(format!(
                "the merge changes group {} from what this machine accepted, and no side that holds the change is numbered after this machine's last change to {} ({}, signed by {}, is at generation {generation}, not above {last}). Make the change again on top of the current state",
                show(g),
                show(g),
                x.name,
                x.signer
            ));
        }
        let label = format!("group:{g}");
        let epoch = x.envelopes.groups.get(g).map(|e| e.epoch.as_str())?;
        r.epochs
            .iter()
            .any(|e| e.audience == label && e.epoch == epoch && e.replaced)
            .then(|| {
                format!(
                    "the merge would bring back group {} as it was at epoch {epoch}, which this machine saw replaced. Merge the branch that replaced it first, or make the change again on top of it",
                    show(g)
                )
            })
    };
    // Whether one of `by` may make a change to `g` (with `also`, a further
    // test of the maker): `Some` with the refusal of the bound or V7 when
    // only they stop a member, `None` with no member at all.
    let credit = |by: &[&Input<'_>], g: &str, also: &dyn Fn(&Input<'_>) -> bool| {
        let mut stopped = None;
        for x in by.iter().filter(|x| may(x, g) && also(x)) {
            match numbered(x, g) {
                None => return Ok(()),
                Some(why) => stopped = stopped.or(Some(why)),
            }
        }
        Err(stopped)
    };
    // The inputs that made a change `has` describes.
    let makers = |has: &dyn Fn(&Input<'_>) -> bool| -> Vec<&Input<'_>> {
        match inputs {
            [ancestor, sides @ ..] if !sides.is_empty() && has(ancestor) => vec![ancestor],
            [_, sides @ ..] if !sides.is_empty() => sides.iter().filter(|x| has(x)).collect(),
            all => all.iter().filter(|x| has(x)).collect(),
        }
    };
    let single = inputs.len() == 1;
    let names = |by: &[&Input<'_>]| {
        if by.is_empty() {
            "no input of the merge".to_string()
        } else {
            by.iter()
                .map(|x| format!("{} (signed by {})", x.name, x.signer))
                .collect::<Vec<_>>()
                .join(" and ")
        }
    };
    let members_refused = |g: &str, what: String, by: &[&Input<'_>]| {
        if single {
            format!(
                "{} changes the members of group {}, but its signer {} is not a member of {} {against}. A group's members are changed only by one of its members. Review the vault and run `murk trust`",
                path.display(),
                show(g),
                inputs[0].signer,
                show(g)
            )
        } else {
            format!(
                "{} would {what}, a change {} made, and no signer of it is a member of group {} {against}. A group's members and key are changed only by one of its members. Load the branch that made that change first, so this machine judges it, or keep one side and make the other side's changes again",
                path.display(),
                names(by),
                show(g)
            )
        }
    };
    if let Some((r, _)) = removals {
        check_replaced_keys(r, records, inputs, listed, path, against)?;
    }
    let judged: BTreeSet<&String> = records
        .judged_deletions(groups, listed)
        .map(|(g, _, _)| g)
        .collect();
    let all_names: BTreeSet<&String> = records.compared_names().chain(groups.keys()).collect();
    for g in all_names {
        let (before, after) = (records.compared(g), groups.get(g));
        match (before, after) {
            (Some(_), None) => {
                if judged.contains(g) {
                    let by = makers(&|x| x.groups.is_some_and(|gs| !gs.contains_key(g.as_str())));
                    if let Err(why) = credit(&by, g, &|_| true) {
                        return Err(why.unwrap_or_else(|| {
                            members_refused(g, format!("delete group {}", show(g)), &by)
                        }));
                    }
                }
            }
            (b, Some(a)) => {
                let empty = BTreeSet::new();
                let b = b.unwrap_or(&empty);
                for k in a.difference(b) {
                    let by = makers(&|x| x.holds(g, k));
                    if let Err(why) = credit(&by, g, &|_| true) {
                        return Err(why.unwrap_or_else(|| {
                            members_refused(
                                g,
                                format!("give {k} the key of group {}", show(g)),
                                &by,
                            )
                        }));
                    }
                }
                for k in b.difference(a) {
                    if recorded_out(g, k) || !listed.contains(k) {
                        continue;
                    }
                    let by = makers(&|x| x.groups.is_some() && !x.holds(g, k));
                    if let Err(why) = credit(&by, g, &|_| true) {
                        return Err(why.unwrap_or_else(|| {
                            members_refused(g, format!("take {k} out of group {}", show(g)), &by)
                        }));
                    }
                }
                // A new key: only a member of the group makes one, and is in
                // the group it makes the key for, as murk's own saves and
                // merges are.
                let aud = Aud::Group(g.clone());
                let label = aud.label();
                if let Some(env) = envelopes.groups.get(g.as_str())
                    && !known.holds(&label, &env.epoch, commits.get(&label))
                    && !inputs.iter().any(|x| x.waived(g))
                {
                    let mut by = makers(&|x| x.has_key(&aud, &env.epoch, commits.get(&label)));
                    if by.is_empty()
                        && let Some(f) = fallback
                    {
                        by.push(f);
                    }
                    let in_own = |x: &Input<'_>| {
                        x.groups
                            .and_then(|gs| gs.get(g.as_str()))
                            .is_none_or(|m| m.contains(x.maker_of(g)))
                    };
                    if let Err(why) = credit(&by, g, &in_own) {
                        return Err(why.unwrap_or_else(|| if single {
                            format!(
                                "{} gives group {} a new key, but its signer {} is not a member of {} {against}. Only a member of a group makes its key: whoever makes it can read every value stored in the group after it. Review the vault and run `murk trust`",
                                path.display(),
                                show(g),
                                inputs[0].signer,
                                show(g)
                            )
                        } else {
                            format!(
                                "{} would give group {g} a new key, made by {}, and no maker of it is a member of group {g} {against}. Only a member of a group makes its key: whoever makes it can read every value stored in the group after it. Load the branch that made that change first, so this machine judges it, or keep one side and make the other side's changes again",
                                path.display(),
                                names(&by),
                                g = show(g)
                            )
                        }));
                    }
                }
            }
            (None, None) => {}
        }
    }
    // The shared key: only a member of the vault as recorded here, not
    // recorded as removed, makes a new one.
    if let Some((r, _)) = removals {
        let label = Aud::Shared.label();
        let env = &envelopes.shared;
        if !known.holds(&label, &env.epoch, commits.get(&label)) {
            let mut by = makers(&|x| x.has_key(&Aud::Shared, &env.epoch, commits.get(&label)));
            if by.is_empty()
                && let Some(f) = fallback
            {
                by.push(f);
            }
            if !by
                .iter()
                .any(|x| r.trusted.contains(&x.signer) && !r.is_removed(&x.signer))
            {
                return Err(format!(
                    "{} gives the shared audience a new key, made by {}, and no maker of it is a member of the vault {against}. Only a member of an audience makes its key. Review the vault and run `murk trust`",
                    path.display(),
                    names(&by)
                ));
            }
        }
    }
    Ok(())
}
