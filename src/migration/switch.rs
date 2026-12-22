// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The switch (SPEC.md, Moving a 3.x vault to 4.0, M5): the 4.0 vault that
//! one member who handed over writes from the 3.x vault it loaded (the
//! **base**).
//!
//! Every refusal of M5 is decided here, before anything is written: a member
//! with no current statement, a group or a private value with no current
//! staging, a statement this machine cannot prove, a key in FILE that is not
//! the switcher's. The vault it builds keeps the base's id, name, repository,
//! creation time and policy; lists the new key of each member's statement
//! and nothing else; holds `shared` and the meta under a key the switcher
//! makes, each staged group envelope and value and each staged private value
//! byte for byte as signed; marks every value it carries (M15) as owed a
//! rotation; and records the move in `migrated`. [`crate::migration::publish`]
//! writes it.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::crypto::MurkIdentity;
use crate::handover::{self, Handover, Judge, Standing};
use crate::migration::records::MoveRecords;
use crate::migration::{self, Wrappable, judge};
use crate::pq;
use crate::types::{self, SecretEntry};
use crate::validate::terminal_text;
use crate::vault4::Member;
use crate::vault4::format::{
    self, Envelope, Envelopes, Meta4, Migrated, MigratedGroup, MigratedPrivate, Vault4,
};
use crate::vault4::seal::{self, Aud, AudienceKey, Slot};

/// Asks, at a terminal, whether the full pair (recipient, signer) of the
/// member named by the first argument matches what they gave out of band:
/// `None` when it cannot be asked, `Some(answer)` otherwise.
pub type Compare<'a> = &'a dyn Fn(&str, &str, &str) -> Option<bool>;

/// What `murk circle migrate --finish` takes besides the vault and the key
/// (SPEC.md, M5).
#[derive(Default)]
pub struct FinishOptions<'a> {
    /// `--delete-groups G…`: groups the switch deletes with their values.
    pub delete_groups: Vec<String>,
    /// `--drop-private R…`: members (a display name or a recipient) whose
    /// private values the switch drops.
    pub drop_private: Vec<String>,
    /// Pairs the switcher compared out of band, with `--pair`: a recipient
    /// fingerprint and a signer fingerprint.
    pub pairs: Vec<(String, String)>,
    /// The question of a pair at a terminal: `None` where none may be asked
    /// (`--yes`), so a statement the machine cannot prove is refused.
    pub compare: Option<Compare<'a>>,
}

/// A statement the switcher's machine cannot prove (SPEC.md, M4, What a
/// stager proves): the switch wraps to its new key only after the full pair
/// is compared at a terminal or given with `--pair`.
struct Unproven {
    /// The member's canonical old recipient.
    key: String,
    handover: Handover,
}

/// The refusal for a statement the machine cannot prove (SPEC.md, M4, What a
/// stager proves). `name` is the member's display name, already escaped for
/// the terminal.
pub fn unproven_text(name: &str, h: &Handover) -> String {
    format!(
        "{name}'s handover to recipient {} is not proven on this machine (no verifying key of {name}'s legacy key counts here). Compare the new pair (recipient {}, signer {}) with {name} and run again at a terminal, or pass --pair. Nothing was changed",
        h.new_fp, h.new_fp, h.signer_fp
    )
}

/// What the switch is built from, read once: who the members are, where each
/// stands, which statements count, and each group's members.
struct Basis<'a> {
    base: &'a types::Vault,
    murk: &'a types::Murk,
    /// The switcher's canonical legacy recipient.
    me: String,
    members: BTreeSet<String>,
    standings: Vec<(String, String, Standing)>,
    wrap: Wrappable,
    /// Group → canonical members that are recipients ([`migration::stage`]).
    groups: BTreeMap<String, BTreeSet<String>>,
}

impl<'a> Basis<'a> {
    fn read(
        base: &'a types::Vault,
        murk: &'a types::Murk,
        me: &MurkIdentity,
    ) -> Result<Self, String> {
        let me = crate::canonical_recipient(&me.pubkey_string().map_err(|e| e.to_string())?)
            .into_owned();
        let members = handover::members(base, murk);
        let standings = handover::standings(base, murk, &Judge::read(&base.vault_id));
        let wrap = migration::wrappable(&standings);
        let groups = migration::stage::group_members(&murk.groups, &members);
        Ok(Self {
            base,
            murk,
            me,
            members,
            standings,
            wrap,
            groups,
        })
    }

    /// The member's display name, escaped, with its short key.
    fn label(&self, key: &str) -> String {
        crate::trust::label(&self.murk.recipients, key)
    }

    /// The member's display name, escaped.
    fn name(&self, key: &str) -> String {
        terminal_text(&display_name(self.murk, key), false).into_owned()
    }

    /// The members whose statement is not one a stager may wrap to, each with
    /// why (SPEC.md, M5, a member with no current statement).
    fn without_statement(&self) -> Vec<String> {
        self.standings
            .iter()
            .filter(|(key, _, _)| !self.wrap.statements.contains_key(key))
            .map(|(key, _, standing)| {
                let who = format!(
                    "{} (recipient {})",
                    self.name(key),
                    crate::truncate_pubkey(key)
                );
                match standing {
                    Standing::CannotSign => format!("{who}, whose key cannot sign"),
                    Standing::Invalid(e) => format!(
                        "{who}, whose statement does not count ({})",
                        terminal_text(e, false)
                    ),
                    Standing::NotCurrent(h, why) => format!(
                        "{who}, whose statement is not current ({})",
                        terminal_text(
                            &why.message(&self.base.vault_id, h, &display_name(self.murk, key)),
                            false
                        )
                    ),
                    _ => who,
                }
            })
            .collect()
    }

    /// `--delete-groups`: the groups the vault holds.
    fn delete_groups(&self, named: &[String]) -> Result<BTreeSet<String>, String> {
        let mut out = BTreeSet::new();
        for g in named {
            if !self.groups.contains_key(g) {
                return Err(format!(
                    "--delete-groups {}: the vault has no group of that name. Nothing was changed",
                    crate::validate::show(g)
                ));
            }
            out.insert(g.clone());
        }
        Ok(out)
    }

    /// `--drop-private`: the member each name or key names, among those who
    /// hold private values and none that has a current staging (M5): a drop
    /// is for the values no one staged, never for ones their owner moved.
    fn drop_private(&self, named: &[String]) -> Result<BTreeSet<String>, String> {
        let owners: BTreeSet<String> = self
            .base
            .secrets
            .values()
            .flat_map(|e| e.private.keys())
            .map(|k| crate::canonical_recipient(k).into_owned())
            .filter(|k| self.members.contains(k))
            .collect();
        let report = self.report();
        let mut out = BTreeSet::new();
        for r in named {
            let by_key = crate::canonical_recipient(r);
            let hits: Vec<&String> = self
                .members
                .iter()
                .filter(|m| {
                    **m == by_key.as_ref() || display_name_exact(self.murk, m).as_deref() == Some(r)
                })
                .collect();
            let key = match hits.as_slice() {
                [one] => (*one).clone(),
                [] => {
                    return Err(format!(
                        "--drop-private {}: no member of the vault has that name or key. Nothing was changed",
                        crate::validate::show(r)
                    ));
                }
                _ => {
                    return Err(format!(
                        "--drop-private {}: more than one member has that name. Name the member by recipient. Nothing was changed",
                        crate::validate::show(r)
                    ));
                }
            };
            if !owners.contains(&key) {
                return Err(format!(
                    "--drop-private {}: {} holds no private value. Nothing was changed",
                    crate::validate::show(r),
                    self.name(&key)
                ));
            }
            let staged: Vec<String> = report
                .private
                .iter()
                .filter(|p| p.owner == key && p.state.is_current())
                .map(|p| terminal_text(&p.name, false).into_owned())
                .collect();
            if !staged.is_empty() {
                let who = self.name(&key);
                return Err(format!(
                    "--drop-private {}: {who} staged {} for the move, and the switch carries them. A drop is for private values no one staged. Ask {who} to remove them first, or leave --drop-private out. Nothing was changed",
                    crate::validate::show(r),
                    staged.join(", ")
                ));
            }
            out.insert(key);
        }
        Ok(out)
    }

    /// Where every group and private value stands, by the statements that
    /// count here.
    fn report(&self) -> migration::Report {
        migration::report(self.base, self.murk, &self.wrap.statements)
    }

    /// The refusals of M5 that ask a member to act: a member with no current
    /// statement, a group with no current staging, private values with no
    /// current staging. Names everything missing.
    fn refuse_missing(
        &self,
        delete: &BTreeSet<String>,
        dropped: &BTreeSet<String>,
    ) -> Result<(), String> {
        let mut said = Vec::new();
        let missing = self.without_statement();
        if !missing.is_empty() {
            said.push(format!(
                "these members have not handed over: {}. Ask each to run `murk circle migrate`. A member who lost their legacy key, or whose key cannot sign (erin, ssh-rsa …), cannot hand over: remove them with `murk circle revoke` before the switch, and authorize their post-quantum key bundle after it. Nothing was changed",
                missing.join(", ")
            ));
        }
        let report = self.report();
        for g in report
            .groups
            .iter()
            .filter(|g| !g.state.is_current() && !delete.contains(&g.group))
        {
            let name = terminal_text(&g.group, false);
            said.push(format!(
                "group {name} is not staged for the move. Ask a member of {name} ({}) to run `murk circle migrate`, or delete {name} and its values with --delete-groups {name}. Nothing was changed",
                g.members
                    .iter()
                    .map(|m| self.label(m))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        let mut owed: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for r in report
            .private
            .iter()
            .filter(|r| !r.state.is_current() && !dropped.contains(&r.owner))
        {
            owed.entry(&r.owner)
                .or_default()
                .push(terminal_text(&r.name, false).into_owned());
        }
        for (owner, names) in owed {
            let who = self.name(owner);
            said.push(format!(
                "{who} has not moved their private values ({}). Ask {who} to run `murk circle migrate`, or delete them with --drop-private {who} (the group or shared value then applies). Nothing was changed",
                names.join(", ")
            ));
        }
        if said.is_empty() {
            Ok(())
        } else {
            Err(said.join("\n"))
        }
    }

    /// The cuts of "Which 3.x records judge a move": no member's new key is
    /// given a vault this machine recorded them as removed from, and no group
    /// a key this machine recorded as leaving it.
    fn refuse_cuts(&self, records: &MoveRecords, delete: &BTreeSet<String>) -> Result<(), String> {
        let mut said = Vec::new();
        let removed: BTreeSet<&String> = self
            .members
            .iter()
            .filter(|m| records.removed_at(m).is_some())
            .collect();
        for m in &removed {
            said.push(format!(
                "the move hands {} over to recipient {}, but this machine recorded them as removed from the vault. Merge the branch that removed them into the branch that moves, and move again. Nothing was changed",
                self.label(m),
                self.wrap.statements[*m].new_fp
            ));
        }
        for (g, members) in self.groups.iter().filter(|(g, _)| !delete.contains(*g)) {
            for m in members.iter().filter(|m| !removed.contains(m)) {
                if let Some(refusal) = records.cut(g, m, &self.label(m)) {
                    said.push(refusal);
                }
            }
        }
        if said.is_empty() {
            Ok(())
        } else {
            Err(said.join("\n"))
        }
    }

    /// The pair of each other member's new key must not break rule 3 against
    /// a trust file of this machine (M6, step 3).
    fn refuse_pairs(&self) -> Result<(), String> {
        for m in self.members.iter().filter(|m| **m != self.me) {
            let h = &self.wrap.statements[m];
            if let Some(conflict) = handover::machine_pair_conflict(&h.new_fp, &h.signer_fp) {
                return Err(format!(
                    "the move hands {} over to recipient {}, but {conflict}. Nothing was changed",
                    self.label(m),
                    h.new_fp
                ));
            }
        }
        Ok(())
    }

    /// The statements of other members this machine cannot prove (M4, What a
    /// stager proves). A statement no recording on this machine accepted, or
    /// that the anchor's records do not prove.
    fn unproven(&self, records: &MoveRecords) -> Vec<Unproven> {
        self.members
            .iter()
            .filter(|m| **m != self.me)
            .filter_map(|m| {
                let h = self.wrap.statements.get(m)?;
                (self.wrap.unrecorded.contains(m)
                    || handover::prove(h, records, &self.groups).is_err())
                .then(|| Unproven {
                    key: m.clone(),
                    handover: h.clone(),
                })
            })
            .collect()
    }

    /// A statement this machine cannot prove is wrapped to only when the pair
    /// was given with `--pair`, or is compared at a terminal; a comparison
    /// binds the exact pair it compared. Returns the pairs this run compared
    /// (recipient fingerprint, signer fingerprint), for the switcher's own
    /// judgement of the switch before it publishes.
    fn compare_unproven(
        &self,
        records: &MoveRecords,
        opts: &FinishOptions<'_>,
    ) -> Result<Vec<(String, String)>, String> {
        let mut said = Vec::new();
        let mut compared = Vec::new();
        for u in self.unproven(records) {
            let (r, s) = (
                u.handover.new_fp.to_string(),
                u.handover.signer_fp.to_string(),
            );
            if opts.pairs.iter().any(|(pr, ps)| *pr == r && *ps == s) {
                compared.push((r, s));
                continue;
            }
            let name = self.name(&u.key);
            match opts
                .compare
                .and_then(|ask| ask(&self.label(&u.key), &r, &s))
            {
                Some(true) => compared.push((r, s)),
                Some(false) => {
                    return Err(format!(
                        "you did not confirm the pair of {}, so their handover is not proven on this machine. Nothing was changed",
                        self.label(&u.key)
                    ));
                }
                None => said.push(unproven_text(&name, &u.handover)),
            }
        }
        if said.is_empty() {
            Ok(compared)
        } else {
            Err(said.join("\n"))
        }
    }

    /// The key in FILE must be the new key of the switcher's statement.
    fn refuse_file(&self, me_new: &Member) -> Result<(), String> {
        let h = self
            .wrap
            .statements
            .get(&self.me)
            .ok_or("you have not handed over. Nothing was changed")?;
        if me_new.recipient_fp() != h.new_fp || me_new.signer_fp() != h.signer_fp {
            return Err(format!(
                "FILE holds recipient {}, but you handed over to recipient {}. Use that key. Nothing was changed",
                me_new.recipient_fp(),
                h.new_fp
            ));
        }
        Ok(())
    }
}

/// The base's display name for `key`: the name its meta gives, else the
/// short key that 3.x shows.
fn display_name(murk: &types::Murk, key: &str) -> String {
    display_name_exact(murk, key).unwrap_or_else(|| crate::truncate_pubkey(key))
}

/// The base's display name for `key`, if its meta gives one.
fn display_name_exact(murk: &types::Murk, key: &str) -> Option<String> {
    murk.recipients
        .iter()
        .find(|(k, _)| crate::same_recipient(k, key))
        .map(|(_, n)| n.clone())
        .filter(|n| !n.is_empty())
}

/// The pairs of other members the switcher's machine holds as independently
/// confirmed after M6 (SPEC.md, M6 step 4): the statement is proven by the
/// anchor's records and the anchor's entry for the legacy key has no adder.
fn confirmed(basis: &Basis<'_>, records: &MoveRecords) -> Vec<(String, Handover)> {
    let Some(anchor) = &records.anchor else {
        return Vec::new();
    };
    basis
        .members
        .iter()
        .filter(|m| **m != basis.me && !basis.wrap.unrecorded.contains(*m))
        .filter_map(|m| {
            let h = basis.wrap.statements.get(m)?;
            handover::prove(h, records, &basis.groups).ok()?;
            let held = (m.starts_with("ssh-ed25519 ") && anchor.trusted.contains(m))
                || anchor.signers.contains_key(m);
            (held && !anchor.added_by.contains_key(m)).then(|| (m.clone(), h.clone()))
        })
        .collect()
}

/// The switch [`build_switch`] made, with what this run compared.
pub struct Built {
    /// The signed 4.0 vault.
    pub switch: Vault4,
    /// Its meta.
    pub meta: Meta4,
    /// The pair (recipient fingerprint, signer fingerprint) of each statement
    /// this machine could not prove that this run compared, with `--pair` or
    /// at a terminal (SPEC.md, M4, What a stager proves). It holds for this
    /// run only: the switcher's own judgement of the switch counts it, and
    /// nothing is recorded for it (M6, step 6).
    pub compared: Vec<(String, String)>,
}

/// Build the switch: the signed 4.0 vault that moves `base`, the 3.x vault
/// `base_murk` was loaded from, to post-quantum keys, with its meta (SPEC.md,
/// M5). `me_legacy` is the switcher's legacy key, which loaded `base`;
/// `me_new` the post-quantum key in FILE, which makes the shared key and
/// signs. Refuses, naming everything missing, before anything is made; the
/// caller checks the result with `vault4::check_publish` before it
/// publishes.
pub fn build_switch(
    base: &types::Vault,
    base_murk: &types::Murk,
    records: &MoveRecords,
    me_legacy: &MurkIdentity,
    me_new: &Member,
    opts: &FinishOptions<'_>,
) -> Result<Built, String> {
    let basis = Basis::read(base, base_murk, me_legacy)?;
    let delete = basis.delete_groups(&opts.delete_groups)?;
    let dropped = basis.drop_private(&opts.drop_private)?;
    basis.refuse_missing(&delete, &dropped)?;
    // Every legacy key this machine's 3.x records hold in a group or a
    // deleted-group standing hands over or is removed first (SPEC.md, M6,
    // step 4): the switch would leave it unresolved here.
    if let Some(anchor) = &records.anchor {
        let held = judge::held_keys(Some(basis.members.clone()), anchor, records);
        judge::no_statement(&held, Some(&base_murk.recipients), records, |k| {
            basis.wrap.statements.contains_key(k)
        })?;
    }
    let base_fork = crate::trust::vault_fingerprint(base);
    if base_fork.is_empty() {
        return Err("the vault is not signed (its last save came from a key that cannot sign), so the move cannot name it as its base. Save it once with a key that can sign, commit it, then run `murk circle migrate --finish` again. Nothing was changed".into());
    }
    basis.refuse_cuts(records, &delete)?;
    basis.refuse_pairs()?;
    let compared = basis.compare_unproven(records, opts)?;
    basis.refuse_file(me_new)?;
    let (switch, meta) = assemble(&basis, records, me_new, &delete, &dropped, &base_fork)?;
    Ok(Built {
        switch,
        meta,
        compared,
    })
}

/// Make the vault, once every refusal has passed.
#[allow(clippy::too_many_lines)] // one step per field of the switch, in the order M5 gives them
fn assemble(
    basis: &Basis<'_>,
    records: &MoveRecords,
    me: &Member,
    delete: &BTreeSet<String>,
    dropped: &BTreeSet<String>,
    base_fork: &str,
) -> Result<(Vault4, Meta4), String> {
    let (base, murk) = (basis.base, basis.murk);
    let id = seal::unhex16(&base.vault_id)
        .ok_or("the vault has no vault id a post-quantum vault can keep")?;
    let migration = murk.migration.clone().unwrap_or_default();
    let statements = &basis.wrap.statements;
    let new_text = |old: &str| statements[old].new_fp.to_string();

    // The recipients: each member's new key, one each.
    let mut recipients: BTreeMap<String, age::pq::Recipient> = BTreeMap::new();
    for m in &basis.members {
        let r: age::pq::Recipient =
            statements[m].statement.new_recipient.parse().map_err(
                |_| "internal error: a verified statement names a post-quantum recipient",
            )?;
        recipients.insert(new_text(m), r);
    }
    let shared_fps: BTreeSet<[u8; 32]> = recipients
        .values()
        .map(|r| *pq::recipient_fingerprint(r).as_bytes())
        .collect();

    // `shared` and the meta, under a key and epoch the switcher makes.
    let shared = AudienceKey::generate(Aud::Shared, shared_fps, &me.fp)?;
    let to: Vec<age::pq::Recipient> = recipients.values().cloned().collect();
    let envelopes = Envelopes {
        shared: Envelope {
            epoch: seal::hex(shared.epoch()),
            wrap: STANDARD.encode(shared.wrap(&id, &to, &me.fp)?),
        },
        groups: basis
            .groups
            .keys()
            .filter(|g| !delete.contains(*g))
            .map(|g| {
                let s = migration
                    .groups
                    .get(g)
                    .ok_or_else(|| format!("internal error: group {g} has no staging"))?;
                Ok((
                    g.clone(),
                    Envelope {
                        epoch: s.epoch.clone(),
                        wrap: s.wrap.clone(),
                    },
                ))
            })
            .collect::<Result<_, String>>()?,
    };

    // The values: `shared` sealed again, every staged group value and
    // private value byte for byte as signed.
    let mut secrets = BTreeMap::new();
    let mut deleted_values = BTreeSet::new();
    for (name, entry) in &base.secrets {
        let mut out = SecretEntry::default();
        if !entry.shared.is_empty() {
            let plain = murk.values.get(name).ok_or_else(|| {
                format!(
                    "your key could not read the shared value {}, so it cannot move it",
                    crate::validate::show(name)
                )
            })?;
            out.shared = STANDARD.encode(shared.seal(&id, &Slot::Secret(name), plain.as_bytes()));
        }
        for g in entry
            .grouped
            .keys()
            .filter(|g| basis.groups.contains_key(*g))
        {
            if delete.contains(g) {
                deleted_values.insert(name.clone());
                continue;
            }
            let blob = migration
                .groups
                .get(g)
                .and_then(|s| s.values.get(name))
                .ok_or_else(|| format!("internal error: group {g} stages no {name}"))?;
            out.grouped.insert(g.clone(), blob.clone());
        }
        for owner in entry.private.keys() {
            let owner = crate::canonical_recipient(owner).into_owned();
            if !basis.members.contains(&owner) || dropped.contains(&owner) {
                continue;
            }
            let s = migration
                .private
                .get(&owner)
                .and_then(|v| v.get(name))
                .ok_or_else(|| format!("internal error: no staged private value {name}"))?;
            out.private.insert(new_text(&owner), s.blob.clone());
        }
        if !(out.shared.is_empty() && out.grouped.is_empty() && out.private.is_empty()) {
            secrets.insert(name.clone(), out);
        }
    }

    // The schema: every value the switch carries is owed a rotation (M15),
    // as is each value of a deleted group (M5); a mark the base already holds
    // stays.
    let now = crate::time::UtcTime::now().format();
    let mut schema = base.schema.clone();
    for name in secrets.keys().chain(&deleted_values) {
        schema
            .entry(name.clone())
            .or_default()
            .revoked_at
            .get_or_insert_with(|| now.clone());
    }

    // The meta: the base's names under the new keys, and its groups, each
    // old key replaced by its new key.
    let meta = Meta4 {
        recipients: basis
            .members
            .iter()
            .map(|m| (new_text(m), display_name(murk, m)))
            .collect(),
        groups: basis
            .groups
            .iter()
            .filter(|(g, _)| !delete.contains(*g))
            .map(|(g, members)| (g.clone(), members.iter().map(|m| new_text(m)).collect()))
            .collect(),
        grants: BTreeMap::new(),
        revoked_grants: BTreeMap::new(),
    };
    let meta_json = serde_json::to_vec(&meta).map_err(|e| format!("internal error: {e}"))?;

    // `bindings` as every 4.0 save writes them: the switcher's own entry and
    // the pairs this machine holds as independently confirmed.
    let mut bindings = BTreeMap::from([(
        me.recipient_fp().to_string(),
        STANDARD.encode(&me.verifying_key),
    )]);
    for (_, h) in confirmed(basis, records) {
        bindings.insert(h.new_fp.to_string(), STANDARD.encode(&h.statement.new_vk));
    }

    // `migrated`: the base, every current statement, each staging's maker
    // and signature, and what the switch deleted and dropped.
    let migrated = Migrated {
        base: base_fork.to_string(),
        base_generation: base.generation,
        handovers: basis
            .members
            .iter()
            .map(|m| {
                migration.handovers.get(m).cloned().ok_or_else(|| {
                    format!(
                        "internal error: no statement stored for {}",
                        crate::truncate_pubkey(m)
                    )
                })
            })
            .collect::<Result<_, String>>()?,
        groups: basis
            .groups
            .keys()
            .filter(|g| !delete.contains(*g))
            .filter_map(|g| migration.groups.get(g).map(|s| (g, s)))
            .map(|(g, s)| {
                (
                    g.clone(),
                    MigratedGroup {
                        by: s.by.clone(),
                        base: s.base.clone(),
                        sig: s.sig.clone(),
                    },
                )
            })
            .collect(),
        private: migration
            .private
            .iter()
            .filter(|(owner, _)| basis.members.contains(*owner) && !dropped.contains(*owner))
            .map(|(owner, values)| {
                (
                    new_text(owner),
                    values
                        .iter()
                        .filter(|(name, _)| secrets.contains_key(*name))
                        .map(|(name, s)| {
                            (
                                name.clone(),
                                MigratedPrivate {
                                    base: s.base.clone(),
                                    sig: s.sig.clone(),
                                },
                            )
                        })
                        .collect::<BTreeMap<_, _>>(),
                )
            })
            .filter(|(_, values)| !values.is_empty())
            .collect(),
        delete_groups: delete.iter().cloned().collect(),
        drop_private: dropped.iter().cloned().collect(),
    };

    let body = format::Body {
        version: format::VERSION.into(),
        created: base.created.clone(),
        vault_name: base.vault_name.clone(),
        repo: base.repo.clone(),
        vault_id: base.vault_id.clone(),
        generation: base.generation + 1,
        recipients: recipients.values().map(ToString::to_string).collect(),
        bindings,
        schema,
        policy: base.policy.clone(),
        envelopes,
        agents: BTreeMap::new(),
        secrets,
        meta: STANDARD.encode(shared.seal(&id, &Slot::Meta, &meta_json)),
        migrated: Some(migrated),
    };
    let mut switch = Vault4 { body, sig: None };
    switch.sign(&me.recipient_fp(), &me.seed.signing_key())?;
    Ok((switch, meta))
}

/// What the switch carries and drops, for the line that asks before it runs:
/// the groups and private values it carries, those it deletes and drops.
pub fn describe(switch: &Vault4) -> String {
    let Some(m) = &switch.body.migrated else {
        return String::new();
    };
    let mut parts = vec![format!("{} members", m.handovers.len())];
    if !m.groups.is_empty() {
        parts.push(format!("{} groups", m.groups.len()));
    }
    let private: usize = m.private.values().map(BTreeMap::len).sum();
    if private > 0 {
        parts.push(format!("{private} private values"));
    }
    if !m.delete_groups.is_empty() {
        parts.push(format!("deleting groups {}", m.delete_groups.join(", ")));
    }
    if !m.drop_private.is_empty() {
        parts.push(format!(
            "dropping the private values of {}",
            m.drop_private.len()
        ));
    }
    parts.join(", ")
}
