// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A machine that recorded a move meets another (SPEC.md, Moving a 3.x vault
//! to 4.0, M10).
//!
//! The first switch a machine records fixes the move ([`twice`]): a 4.0
//! vault at the id whose switch is another one is refused as tampering. The
//! one way past is the recovery from a recorded losing switch, made by
//! `murk trust` at a terminal. It judges the kept switch by the migration
//! judgement against the 3.x records that `pq-<vault id>.legacy` kept and the
//! cuts of every 3.x pin still on this machine ([`records`]), keeps every
//! negative predicate and every cut by legacy identity ([`kept_cuts`],
//! [`fold`], [`cuts_hold`]), and replaces what `migration` records
//! ([`accept`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::handover;
use crate::migration::judge::{self, Judged};
use crate::migration::records::MoveRecords;
use crate::pins::TrustPin;
use crate::pqtrust::{self, LegacyCopy, LegacyCut, MoveRecord, PqTrust};
use crate::validate::{show, show_key};
use crate::vault4::format::Vault4;
use crate::vault4::{self, Member, Opened, places};

/// The refusal of a 4.0 vault at an id whose move this machine recorded,
/// when the vault is another move (SPEC.md, M10, Two switches).
pub fn twice_message(id: &str, path: &Path, recorded: &MoveRecord) -> String {
    format!(
        "vault {id} moved to post-quantum keys twice (at generation {} on this machine, and again in {}). Keep one move: reset the other branch to before its move, merge it into the 3.x history of the branch that moved, and switch once. If this machine recorded the move that the team dropped, review the kept one with `murk trust` at a terminal",
        recorded.generation,
        path.display()
    )
}

/// How a 4.0 vault stands against the move this machine recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The vault carries the recorded move, or a later revision of it.
    Recorded,
    /// The vault is another move, or has no `migrated`.
    Another,
    /// A later revision whose switch murk could not look for in the git
    /// history (a history that is not there, cut short, as a shallow clone
    /// is, or longer than the walk reads): why. It is neither the recorded
    /// move nor another one, so it is never taken for the recorded one.
    Unjudged(String),
}

/// Whether the 4.0 vault `file` at `path` carries the move `recorded`
/// (SPEC.md, M10, Two switches): the same `migrated` and the same switch.
/// The vault is the switch itself when it is numbered one above the base;
/// a later revision's switch is found in the git history, as the lineage
/// check walks it, and only for a revision this machine has not accepted
/// yet. A switch that cannot be found fails closed: [`Standing::Unjudged`].
pub fn standing(path: &Path, file: &Vault4, records: &PqTrust, recorded: &MoveRecord) -> Standing {
    let Some(migrated) = file.body.migrated.as_ref() else {
        return Standing::Another;
    };
    if migrated.sha256_hex() != recorded.migrated_sha256 {
        return Standing::Another;
    }
    let fork = file.fork_fingerprint();
    if file.body.generation == migrated.base_generation + 1 {
        return if fork == recorded.switch {
            Standing::Recorded
        } else {
            Standing::Another
        };
    }
    if records.accepted_heads.iter().any(|h| h.fork == fork) {
        return Standing::Recorded;
    }
    match crate::migration::history::find(path, file, false) {
        Ok(found) if found.switch.fork_fingerprint() != recorded.switch => Standing::Another,
        Ok(_) => Standing::Recorded,
        Err(why) => Standing::Unjudged(match why {
            crate::migration::history::Missing::NoHistory => {
                "the vault is not in a git history murk reads".to_string()
            }
            crate::migration::history::Missing::NoSwitch => {
                "no revision of the vault in the first 1,000 of the history is its switch"
                    .to_string()
            }
            crate::migration::history::Missing::NoBase => {
                "the switch's commit has no 3.x revision of the path before it".to_string()
            }
        }),
    }
}

/// The refusal of a later revision whose switch could not be found in the git
/// history (SPEC.md, M10, Two switches): without it murk cannot tell the
/// recorded move from another one.
pub fn unjudged_message(id: &str, path: &Path, recorded: &MoveRecord, why: &str) -> String {
    format!(
        "{} is a later revision of vault {id}, which moved to post-quantum keys at generation {} on this machine, but murk cannot walk the git history to find its switch ({why}), so it cannot tell whether it carries that move or another one. Nothing was changed. Pull the full history (a shallow clone has no switch to find) and run the command again",
        path.display(),
        recorded.generation
    )
}

/// Refuse the 4.0 vault `file` at `path` when this machine recorded another
/// move for its id (SPEC.md, M10, Two switches).
pub fn twice(
    path: &Path,
    file: &Vault4,
    records: &PqTrust,
    recorded: &MoveRecord,
) -> Result<(), String> {
    match standing(path, file, records, recorded) {
        Standing::Recorded => Ok(()),
        Standing::Another => Err(twice_message(&file.body.vault_id, path, recorded)),
        Standing::Unjudged(why) => Err(unjudged_message(&file.body.vault_id, path, recorded, &why)),
    }
}

/// The cuts that bind the keys of a move, by legacy identity (SPEC.md, M10,
/// Recovery): what `migration.legacy_cuts` already holds, and each removal
/// and group removal of `records`, committed or pending, whose key the
/// recorded mapping takes from a legacy key. No recovery drops one.
pub fn kept_cuts(records: &PqTrust) -> BTreeSet<LegacyCut> {
    let Some(m) = &records.migration else {
        return BTreeSet::new();
    };
    let from: BTreeMap<&str, &str> = m
        .mapping
        .iter()
        .map(|e| (e.key.as_str(), e.legacy.as_str()))
        .collect();
    let mut out: BTreeSet<LegacyCut> = m.legacy_cuts.iter().cloned().collect();
    let mut add = |key: &str, scope: String, generation: u64| {
        if let Some(l) = from.get(key) {
            out.insert(LegacyCut {
                legacy: (*l).to_string(),
                scope,
                generation,
            });
        }
    };
    for r in &records.removed {
        add(&r.key, "vault".into(), r.at);
    }
    for r in &records.pending_removals {
        add(&r.key, "vault".into(), r.generation);
    }
    for r in &records.group_removals {
        add(&r.key, format!("group:{}", r.group), r.at);
    }
    for r in &records.pending_group_removals {
        add(&r.key, format!("group:{}", r.group), r.generation);
    }
    out
}

/// What a cut says in a message: where it applies.
pub fn scope_text(scope: &str) -> String {
    match scope.strip_prefix("group:") {
        Some(g) => format!("group {}", show(g)),
        None => "the vault".to_string(),
    }
}

/// The refusal of a kept move that gives the key `key` of the legacy key
/// `legacy` (`name` in the move) a place the legacy key was cut from
/// (SPEC.md, M10, Recovery).
pub fn cut_refusal(key: &str, name: Option<&str>, legacy: &str, scope: &str) -> String {
    let at = scope_text(scope);
    let who = name.map_or_else(
        || show_key(legacy),
        |n| format!("{} ({})", show(n), show_key(legacy)),
    );
    let short = name.map_or_else(|| show_key(legacy), show);
    // The argument `--re-add` reads: the legacy key, which this machine's
    // recorded move maps. A name is the kept switch's word and is no argument.
    let arg = show(legacy);
    format!(
        "the kept move gives recipient {key} ({who}, cut under an earlier move) the key of {at}, but this machine recorded {who}'s removal from {at}. Nothing was changed. Remove {short} from {at} on the kept branch, or re-add {short} on purpose with `murk trust --re-add {arg}`"
    )
}

/// The key `--re-add ARG` names in a recovery (SPEC.md, M10, Recovery): only
/// what this machine's own records name. A full recipient fingerprint is the
/// key; a legacy key that the move this machine recorded maps names the key
/// that move gave it. A name is no argument. Names come from the meta of the
/// kept switch, which is its maker's word: a switch could put one member's
/// name on another's key, and the person would lift a cut they did not name.
/// The caller shows each key it resolves.
pub fn resolve_readd(records: &PqTrust, arg: &str) -> Result<String, String> {
    if arg.starts_with("SHA256:") {
        return Ok(arg.to_string());
    }
    let mapped = records
        .migration
        .iter()
        .flat_map(|m| &m.mapping)
        .find(|e| crate::recipients::same_recipient(&e.legacy, arg));
    match mapped {
        Some(e) => Ok(e.key.clone()),
        None => Err(format!(
            "--re-add {}: a recovery takes the full recipient fingerprint of the key (`SHA256:…`), or the legacy key that the move this machine recorded maps to it. A name is not taken: the names in the kept switch are its own word. Nothing was changed",
            show(arg)
        )),
    }
}

/// Whether `key` is one a recovery's `--re-add` may name: this machine
/// recorded its removal from the vault or from a group, or the move it
/// recorded maps a legacy key to it. `records` has its pending removals
/// committed.
fn known_readd(records: &PqTrust, key: &str) -> Result<(), String> {
    let known = records.is_removed(key)
        || records.group_removals.iter().any(|r| r.key == key)
        || records
            .migration
            .as_ref()
            .is_some_and(|m| m.mapping.iter().any(|e| e.key == key));
    if known {
        Ok(())
    } else {
        Err(format!(
            "--re-add {key}: this machine recorded no removal of it, and no recorded move maps a legacy key to it. Nothing was changed"
        ))
    }
}

/// The kept switch's statements: new key → the legacy key it takes over.
fn kept_statements(file: &Vault4) -> BTreeMap<String, String> {
    use base64::Engine;
    let mut out = BTreeMap::new();
    for stored in file.body.migrated.iter().flat_map(|m| &m.handovers) {
        let parsed = base64::engine::general_purpose::STANDARD
            .decode(&stored.statement)
            .ok()
            .and_then(|b| handover::Statement::parse(&b).ok());
        if let Some(st) = parsed
            && let Ok(r) = st.new_recipient.parse::<age::pq::Recipient>()
        {
            out.insert(
                crate::pq::recipient_fingerprint(&r).to_string(),
                st.old_recipient,
            );
        }
    }
    out
}

/// What the `--re-add` of a recovery lifts, for the review to show before it
/// asks (SPEC.md, M10, Recovery).
#[derive(Clone, Debug, Default)]
pub struct Lifts {
    /// Each re-added key by the argument given, the key it names and the
    /// name the kept switch gives it, then what is lifted for it, and the
    /// chain of the move the cuts were recorded under.
    pub lines: Vec<String>,
    /// Whether anything is lifted: a removal or a cut.
    pub any: bool,
}

/// What `--re-add` lifts in a recovery: for each key in `readd` (the argument
/// given, the key it resolved to), its recorded removal from the vault, its
/// recorded removals from groups, and each cut by legacy identity of the
/// legacy key the recorded move maps to it ([`chain_lines`]). `names` are the
/// recipient names of the kept switch `file`, shown beside the key as its
/// word: the key is what is lifted.
pub fn lifts(
    records: &PqTrust,
    file: &Vault4,
    names: &BTreeMap<String, String>,
    readd: &[(String, String)],
) -> Result<Lifts, String> {
    let mut committed = records.clone();
    committed.commit_pending();
    let statements = kept_statements(file);
    let mut out = Lifts::default();
    for (arg, key) in readd {
        known_readd(&committed, key)?;
        let legacy: Vec<&str> = committed
            .migration
            .iter()
            .flat_map(|m| &m.mapping)
            .filter(|e| e.key == *key)
            .map(|e| e.legacy.as_str())
            .collect();
        // The name the kept switch gives the key, or the key it gives the
        // same legacy key.
        let name = names.get(key).or_else(|| {
            legacy.iter().find_map(|l| {
                statements
                    .iter()
                    .find(|(_, old)| crate::recipients::same_recipient(old, l))
                    .and_then(|(new, _)| names.get(new))
            })
        });
        let who = name.map_or_else(
            || "the kept switch gives it no name".to_string(),
            |n| format!("the kept switch names it {}", show(n)),
        );
        let from = if legacy.is_empty() {
            String::new()
        } else {
            format!(
                ", legacy key {}",
                legacy
                    .iter()
                    .map(|l| show_key(l))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        out.lines.push(format!(
            "--re-add {} lifts, for recipient {key} ({who}{from}):",
            show(arg)
        ));
        let mut lifted = Vec::new();
        for r in committed.removed.iter().filter(|r| r.key == *key) {
            lifted.push(format!(
                "  its removal from the vault, which this machine recorded at generation {}",
                r.at
            ));
        }
        for r in committed.group_removals.iter().filter(|r| r.key == *key) {
            lifted.push(format!(
                "  its removal from group {}, which this machine recorded at generation {}",
                show(&r.group),
                r.at
            ));
        }
        for line in chain_lines(&committed, &BTreeSet::from([key.clone()])) {
            lifted.push(format!("  {line}"));
        }
        if lifted.is_empty() {
            out.lines.push(
                "  nothing: this machine recorded no removal of it and no cut on its legacy key"
                    .to_string(),
            );
        } else {
            out.any = true;
            out.lines.extend(lifted);
        }
    }
    Ok(out)
}

// ── The recovery ──

/// What a recovery is judged by: this machine's 4.0 records for the id and
/// the 3.x records it kept at the first recording of its move.
#[derive(Clone, Debug)]
pub struct Kept {
    pub id: String,
    /// The records as the trust file holds them.
    pub disk: PqTrust,
    /// The records the kept move is judged by: [`Kept::disk`] with every
    /// pending removal committed and each key `--re-add` named no longer
    /// removed.
    pub records: PqTrust,
    /// The 3.x pins and sidecars of the first recording.
    pub legacy: LegacyCopy,
    /// Which of them is the anchor: the pin at the place this judges.
    pub anchor: usize,
    /// The state of every 3.x pin of the id when this was read.
    states: handover::PinStates,
}

/// The kept 3.x records of `id`: the pins the first recording of a move kept,
/// for the person to choose the anchor among when there are several. Refused
/// when no trust file accounts for the copy, or when the copy was kept for no
/// move that `records`, this machine's records, recorded.
pub fn legacy_of(id: &str, records: &PqTrust) -> Result<LegacyCopy, String> {
    pqtrust::read_kept_legacy(id, records)?.ok_or_else(|| {
        format!(
            "this machine kept no 3.x records of vault {id} (pq-{id}.legacy), so the kept move cannot be judged against them. Nothing was changed"
        )
    })
}

/// A line that shows the pin `lp` of the kept 3.x records, for choosing the
/// anchor: its counter, signers and branch marks, and whether it is the pin
/// that judged the first recording (`anchor`, the copy's own record of it).
pub fn describe_pin(index: usize, lp: &pqtrust::LegacyPin, anchor: Option<&str>) -> String {
    let pin = &lp.pin;
    let signers: Vec<String> = pin.signers.keys().map(|k| show_key(k)).collect();
    let marks: Vec<String> = pin
        .branches
        .iter()
        .map(|(b, n)| format!("{b} {n}"))
        .collect();
    format!(
        "{}. counter {}, signers {}, branch marks {}{}",
        index + 1,
        pin.generation,
        if signers.is_empty() {
            "none".to_string()
        } else {
            signers.join(", ")
        },
        if marks.is_empty() {
            "none".to_string()
        } else {
            marks.join(", ")
        },
        if anchor == Some(lp.file.as_str()) {
            ", the pin that judged the first recording"
        } else {
            ""
        }
    )
}

/// The recovery's inputs for the vault at `vault_path` (id `id`): this
/// machine's records, which must hold a recorded move, and its kept 3.x
/// records, with `anchor` the index of the pin that judges this place.
/// `readd` names the keys (recipient fingerprints) whose removal, and the
/// cuts by legacy identity under it, a deliberate `murk trust --re-add`
/// lifts before the kept move is judged. `shown` is the records the review
/// showed what `readd` lifts from, and the pins it asked the anchor of:
/// this reads them again, under the vault lock the caller holds, and refuses
/// when they are not those, so what is lifted is what was shown (SPEC.md,
/// M10: one snapshot of the records resolves, shows, judges and is compared).
pub fn kept(
    vault_path: &str,
    id: &str,
    anchor: usize,
    readd: &[String],
    shown: &PqTrust,
) -> Result<Kept, String> {
    let states = handover::pin_states_of(id);
    let disk = pqtrust::records_of(vault_path, id).ok_or_else(|| {
        format!(
            "this machine's trust records for vault {id} do not read, so a recorded move cannot be reviewed. Nothing was changed"
        )
    })?;
    if disk != *shown {
        return Err(
            "the records changed while you reviewed; run it again. Nothing was changed".into(),
        );
    }
    if disk.migration.is_none() {
        return Err(format!(
            "this machine recorded no move of vault {id}. Nothing was changed"
        ));
    }
    let legacy = legacy_of(id, &disk)?;
    if anchor >= legacy.pins.len() {
        return Err(format!(
            "this machine's kept 3.x records of vault {id} hold no pin to judge the move by. Nothing was changed"
        ));
    }
    let mut records = disk.clone();
    records.commit_pending();
    for key in readd {
        known_readd(&records, key)?;
        records.lift_removal(key);
        records.lift_legacy_cuts(key, None);
        let groups: Vec<String> = records
            .group_removals
            .iter()
            .map(|r| (r.group.clone(), r.key.clone()))
            .filter(|(_, k)| k == key)
            .map(|(g, _)| g)
            .chain(
                records
                    .migration
                    .iter()
                    .flat_map(|m| m.legacy_cuts.iter())
                    .filter_map(|c| c.scope.strip_prefix("group:").map(str::to_string)),
            )
            .collect();
        for g in groups {
            records.lift_group_removal(&g, key);
            records.lift_legacy_cuts(key, Some(&g));
        }
    }
    Ok(Kept {
        id: id.to_string(),
        disk,
        records,
        legacy,
        anchor,
        states,
    })
}

/// The 3.x records that judge a recovery (SPEC.md, M10): the kept copy's
/// pins, one of which is the anchor, and the cuts of every 3.x pin still on
/// this machine. A pin that is the marker of a 4.0 vault holds nothing.
pub(crate) fn records(id: &str, _vault_path: &str, k: &Kept) -> Result<MoveRecords, String> {
    let live = handover::read_pins_of(id)?;
    let mut pins: Vec<(String, TrustPin)> = k
        .legacy
        .pins
        .iter()
        .enumerate()
        .map(|(i, lp)| {
            let mut pin = lp.pin.clone();
            if let Some(s) = &lp.sidecar {
                pin.sidecar = s.clone();
            }
            (format!("pq-{id}.legacy[{}]", i + 1), pin)
        })
        .collect();
    pins.extend(live.into_iter().filter(|(_, pin)| !pqtrust::is_marker(pin)));
    if handover::pin_states_of(id) != k.states {
        return Err(changed(id));
    }
    let anchor = pins.get(k.anchor).map(|(_, p)| p.clone());
    let anchor_file = pins.get(k.anchor).map(|(n, _)| n.clone());
    Ok(MoveRecords {
        anchor_file,
        states: k.states.clone(),
        ..MoveRecords::from_pins(anchor, pins)
    })
}

fn changed(id: &str) -> String {
    format!(
        "this machine's records of vault {id} changed while the move was judged. Nothing was changed. Run the command again"
    )
}

/// This machine's records with the kept move recorded into them, for the
/// judgement to open the switch by (SPEC.md, M10): every record of `k`
/// stays, the kept move's keys take the standing their legacy keys have in
/// the 3.x records (`seeded`), and the cuts by legacy identity of every move
/// are kept. `map` is the kept move's mapping, legacy key to new key. Never
/// seeds a negative predicate again: `removed`, `group_removals`, the
/// pending removals, `deleted_groups` and `inherited_groups` are the
/// recorded ones.
pub(crate) fn fold(
    k: &Kept,
    seeded: &PqTrust,
    map: &BTreeMap<String, String>,
) -> Result<PqTrust, String> {
    let mut out = k.records.clone();
    for key in &seeded.trusted {
        if !out.is_removed(key) {
            out.trusted.insert(key.clone());
        }
    }
    out.ever_trusted.extend(seeded.ever_trusted.iter().cloned());
    for p in &seeded.pairs {
        out.record_pair(&p.recipient, &p.signer, p.added_by.as_deref())?;
    }
    for (g, members) in &seeded.groups {
        let add: Vec<String> = members
            .iter()
            .filter(|m| !out.is_removed(m) && !out.is_group_removed(g, m))
            .cloned()
            .collect();
        out.groups.entry(g.clone()).or_default().extend(add);
    }
    for (b, mark) in &seeded.branches {
        out.branches.entry(b.clone()).or_insert(*mark);
        out.branch_heads
            .entry(b.clone())
            .or_insert_with(|| pqtrust::NO_HEAD.to_string());
        if let Some(g) = seeded.groups_at_mark.get(b) {
            out.groups_at_mark
                .entry(b.clone())
                .or_insert_with(|| g.clone());
        }
    }
    for (g, at) in &seeded.groups_changed_at {
        out.groups_changed_at.entry(g.clone()).or_insert(*at);
    }
    out.generation = out.generation.max(seeded.generation);
    // The kept move replaces the recorded one; every cut stays.
    let mut m = seeded
        .migration
        .clone()
        .ok_or("internal error: the kept move was seeded with no `migration`")?;
    let mut cuts: BTreeMap<(String, String), u64> = BTreeMap::new();
    for c in kept_cuts(&k.records)
        .into_iter()
        .chain(m.legacy_cuts.drain(..))
    {
        let at = cuts.entry((c.legacy, c.scope)).or_insert(0);
        *at = (*at).max(c.generation);
    }
    m.legacy_cuts = cuts
        .into_iter()
        .map(|((legacy, scope), generation)| LegacyCut {
            legacy,
            scope,
            generation,
        })
        .collect();
    debug_assert!(m.mapping.iter().all(|e| map.get(&e.legacy) == Some(&e.key)));
    out.migration = Some(m);
    Ok(out)
}

/// The records the switch is opened by: [`fold`]'s, with the mark of the
/// branch checked out cleared, as `murk trust` judges a vault that may be a
/// rollback or a fork on purpose. Anything else is `seeded` as it is.
pub(crate) fn for_open(kept: Option<&Kept>, seeded: &PqTrust, path: &Path) -> PqTrust {
    let mut r = seeded.clone();
    if kept.is_some()
        && let Some(b) = vault4::branch_of(path)
    {
        r.branches.remove(&b);
        r.branch_heads.remove(&b);
    }
    r
}

/// The refusal of a kept move that contradicts a cut by legacy identity
/// (SPEC.md, M10, Recovery): under the kept move a cut on L applies to the
/// key the move maps from L, so a current recipient (for a cut from the
/// vault) or a member of the group (for a cut from a group) that is that
/// key is refused. A move that maps L to nothing satisfies the cut.
pub(crate) fn cuts_hold(
    k: &Kept,
    opened: &Opened,
    map: &BTreeMap<String, String>,
) -> Result<(), String> {
    for c in kept_cuts(&k.records) {
        let Some(key) = map.get(&c.legacy) else {
            continue;
        };
        let hit = match c.scope.strip_prefix("group:") {
            None => opened
                .header
                .recipients
                .iter()
                .any(|(r, _)| crate::pq::recipient_fingerprint(r).to_string() == *key),
            Some(g) => opened
                .meta
                .groups
                .get(g)
                .is_some_and(|members| members.contains(key)),
        };
        if hit {
            let name = opened.meta.recipients.get(key).map(String::as_str);
            return Err(cut_refusal(key, name, &c.legacy, &c.scope));
        }
    }
    Ok(())
}

/// What a deliberate `murk trust --re-add` of `keys` lifts under the move
/// this machine recorded (SPEC.md, M10, Recovery): the chain of the move, the
/// legacy key it maps to each re-added key, and each cut by that legacy
/// identity. Empty when this machine recorded no move or no cut is lifted.
pub fn chain_lines(records: &PqTrust, keys: &BTreeSet<String>) -> Vec<String> {
    let Some(m) = &records.migration else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for key in keys {
        for e in m.mapping.iter().filter(|e| e.key == *key) {
            for c in kept_cuts(records).iter().filter(|c| c.legacy == e.legacy) {
                lines.push(format!(
                    "re-adding {key} lifts the cut on {} from {}, which this machine recorded under the move made at generation {} (switch {}, from the 3.x revision {})",
                    show_key(&e.legacy),
                    scope_text(&c.scope),
                    m.generation,
                    m.switch,
                    m.base
                ));
            }
        }
    }
    lines
}

/// What the review of a recovery shows besides the judgement of the kept
/// move (SPEC.md, M10): every move this machine recorded, in order, and
/// each cut by legacy identity it recorded, with where the kept move maps it
/// and whether the person's `--re-add` lifts it. The cuts are those of the
/// records as they were before `--re-add` ([`Kept::disk`]), so a cut it lifts
/// is shown and marked, not gone.
pub fn recorded_lines(k: &Kept, kept_mapping: &[crate::pqtrust::Mapped]) -> Vec<String> {
    let mut before = k.disk.clone();
    before.commit_pending();
    let mut lines = Vec::new();
    if let Some(m) = &before.migration {
        lines.push(format!(
            "this machine recorded the move of vault {} made at generation {} (switch {}, from the 3.x revision {})",
            k.id, m.generation, m.switch, m.base
        ));
        for e in &m.mapping {
            lines.push(format!("  {} -> {}", show_key(&e.legacy), e.key));
        }
    }
    let cuts = kept_cuts(&before);
    let staying = kept_cuts(&k.records);
    if !cuts.is_empty() {
        lines.push(
            "cuts this machine recorded by legacy identity, which no recovery drops but a deliberate --re-add of the key they bind:"
                .into(),
        );
        for c in &cuts {
            let under = kept_mapping
                .iter()
                .find(|e| e.legacy == c.legacy)
                .map_or_else(
                    || {
                        "the move under review maps it to nothing: the cut stays, already satisfied"
                            .to_string()
                    },
                    |e| format!("the move under review maps it to {}", e.key),
                );
            let lifted = if staying.contains(c) {
                ""
            } else {
                "; your --re-add lifts it"
            };
            lines.push(format!(
                "  {} cut from {} at generation {}: {under}{lifted}",
                show_key(&c.legacy),
                scope_text(&c.scope),
                c.generation
            ));
        }
    }
    lines
}

/// Judge the kept switch `candidate` at `path` as a recovery from the move
/// `k` records (SPEC.md, M10): the migration judgement against the kept 3.x
/// records, with every hard check of M14, in `murk trust`'s mode.
pub fn review(
    path: &Path,
    candidate: &Vault4,
    me: &Member,
    retiring: Option<&crate::crypto::MurkIdentity>,
    k: &Kept,
) -> Result<Judged, String> {
    judge::judge_recovery(path, candidate, me, retiring, k)
}

/// Accept the reviewed kept move `judged`: replace what `migration` records
/// with the kept move's, keep every other record and every cut, and record
/// the switch as a current load on its branch (SPEC.md, M10: "Accepting
/// replaces `migration`'s switch, `migrated` and mapping with the reviewed
/// move's"). Under the lock set, the records must still be those the review
/// read. The caller holds the vault lock and asked a person.
pub fn accept(path: &Path, judged: &Judged, k: &Kept) -> Result<(), String> {
    let vault_path = path.to_string_lossy().into_owned();
    let id = &k.id;
    pqtrust::write_guard(&vault_path)?;
    let bytes = vault4::read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file = crate::vault4::format::parse(&bytes)?;
    let info = places::assess(path, &bytes, &file, Some(&k.disk), places::Cache::Write);
    let cleared = if info.read_only() {
        Some(places::decide(
            path,
            &info,
            &k.disk,
            places::NO_LINEAGE,
            vec![
                format!("list {} as a place of vault {id}", path.display()),
                "then review the kept move, and record it at every place of the vault".into(),
            ],
        )?)
    } else {
        info.cleared(id)
    };
    let at = cleared
        .as_ref()
        .map_or(pqtrust::At::Unlisted, pqtrust::At::Listing);
    let mut now = k.disk.clone();
    now.commit_pending();
    // What the kept switch file holds now, to put back when the records do
    // not get written: it still names the move this machine recorded.
    let prior = judged
        .uncommitted
        .then(|| crate::migration::publish::kept_file_bytes(id));
    let done = pqtrust::update(&vault_path, id, "trust", at, |txn| {
        if **txn != now || handover::pin_states_of(id) != k.states {
            return Err(changed(id));
        }
        **txn = judged.seeded.clone();
        vault4::record_recovery(txn, &judged.recording)?;
        // A cut from a group applies to the key the kept move maps from the
        // legacy key, in that group (SPEC.md, M10).
        let cuts: Vec<(String, String, u64)> = txn
            .migration
            .iter()
            .flat_map(|m| {
                m.legacy_cuts.iter().filter_map(|c| {
                    let g = c.scope.strip_prefix("group:")?;
                    let e = m.mapping.iter().find(|e| e.legacy == c.legacy)?;
                    Some((g.to_string(), e.key.clone(), c.generation))
                })
            })
            .collect();
        for (g, key, at) in cuts {
            txn.record_group_removal(&g, &key, at);
        }
        // A kept move that is the working file and not committed is kept by
        // its exact bytes, so `--resume` can bring it back (M13): after the
        // records are made, and put back when they are not written.
        if judged.uncommitted {
            crate::migration::publish::keep_switch(
                &judged.vault_path,
                id,
                (&judged.base_fork, &judged.base_commit),
                judged.recording.fork(),
                &judged.switch_bytes,
            )?;
        }
        Ok(())
    })
    .map_err(String::from);
    if done.is_err()
        && let Some(prior) = prior
    {
        crate::migration::publish::restore_kept(id, prior);
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqtrust::Mapped;

    const ID: &str = "00112233445566778899aabbccddeeff";
    const L: &str = "age1legacydave";
    const P: &str = "SHA256:dave";

    fn moved() -> PqTrust {
        let mut r = PqTrust::fresh(ID);
        r.migration = Some(MoveRecord {
            base: "0".repeat(32),
            generation: 3,
            migrated_sha256: "0".repeat(64),
            switch: "1".repeat(32),
            mapping: vec![Mapped {
                legacy: L.into(),
                key: P.into(),
            }],
            legacy_cuts: Vec::new(),
            unchecked: Vec::new(),
        });
        r
    }

    fn cuts(r: &PqTrust) -> Vec<(String, String)> {
        r.migration
            .iter()
            .flat_map(|m| m.legacy_cuts.iter())
            .map(|c| (c.legacy.clone(), c.scope.clone()))
            .collect()
    }

    /// A removal recorded under a move is kept by the legacy key the move
    /// mapped it from, from the vault, from a group and pending, and the
    /// cut outlives the mapping the next recovery replaces.
    #[test]
    fn a_removal_is_kept_by_legacy_identity() {
        let mut r = moved();
        r.record_removal(P, 4);
        r.record_group_removal("prod", P, 5);
        r.sync_legacy_cuts();
        assert_eq!(
            cuts(&r),
            vec![
                (L.to_string(), "group:prod".to_string()),
                (L.to_string(), "vault".to_string())
            ]
        );
        // The next move maps nobody: the cuts stay, and a removal of a key
        // that move does not map from a legacy key adds none.
        r.migration.as_mut().unwrap().mapping.clear();
        r.record_removal("SHA256:other", 6);
        r.sync_legacy_cuts();
        assert_eq!(cuts(&r).len(), 2);
    }

    /// The pin that judged the first recording is marked in the list a person
    /// chooses the anchor from.
    #[test]
    fn the_pin_that_judged_the_first_recording_is_marked() {
        let lp = pqtrust::LegacyPin {
            file: "a.json".into(),
            pin: TrustPin::default(),
            sidecar: None,
        };
        assert!(describe_pin(0, &lp, Some("a.json")).ends_with("judged the first recording"));
        assert!(!describe_pin(0, &lp, Some("b.json")).contains("first recording"));
        assert!(!describe_pin(0, &lp, None).contains("first recording"));
    }

    /// `--re-add` takes a key, never a name: a fingerprint is the key, a
    /// legacy key the recorded move maps names the key it gave it, and
    /// anything else, a name included, is refused.
    #[test]
    fn re_add_resolves_keys_from_the_records_and_no_name() {
        let r = moved();
        assert_eq!(resolve_readd(&r, P).unwrap(), P);
        assert_eq!(resolve_readd(&r, L).unwrap(), P);
        let name = resolve_readd(&r, "dave").unwrap_err();
        assert!(name.contains("A name is not taken"), "{name}");
        assert!(resolve_readd(&r, "age1someoneelse").is_err());
    }

    /// Only a deliberate re-add lifts a cut, and only the one it names.
    #[test]
    fn a_re_add_lifts_only_its_own_cut() {
        let mut r = moved();
        r.record_removal(P, 4);
        r.record_group_removal("prod", P, 5);
        r.sync_legacy_cuts();
        // A removal's own lift (a re-add by `circle authorize`) keeps the cut.
        r.lift_removal(P);
        r.sync_legacy_cuts();
        assert_eq!(cuts(&r).len(), 2);
        r.lift_group_removal("prod", P);
        r.lift_legacy_cuts(P, Some("prod"));
        r.sync_legacy_cuts();
        assert_eq!(cuts(&r), vec![(L.to_string(), "vault".to_string())]);
        r.lift_legacy_cuts(P, None);
        r.sync_legacy_cuts();
        assert_eq!(cuts(&r), Vec::<(String, String)>::new());
    }

    /// The cuts a recovery keeps are the recorded ones and those derived
    /// from pending removals, never fewer.
    #[test]
    fn pending_removals_count_as_cuts() {
        let mut r = moved();
        r.pending_removals.push(crate::pqtrust::PendingRemoval {
            key: P.into(),
            generation: 9,
            path: "/x/.murk".into(),
        });
        let kept = kept_cuts(&r);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept.iter().next().unwrap().generation, 9);
    }
}
