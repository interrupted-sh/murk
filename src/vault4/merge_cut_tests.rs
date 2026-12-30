// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The agent policy cut of a 4.0 keyed merge over every pair of side
//! changes, against an expected result worked out apart from the merge.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::super::changes::{Changes, next_members, next_revision};
use super::super::cut_tests::World;
use super::super::format::{GrantRecord, Meta4, Vault4};
use super::super::grant::NewGrant;
use super::super::seal::{Aud, Slot};
use super::super::{Member, b64d, check};
use super::{merge, open_side};
use crate::pq::{MemberSeed, fp_text};
use crate::types::{Policy, SchemaEntry, SecretEntry};

const LIVE: &str = "2999-01-01T00:00:00Z";

/// What one side does to the ancestor before the merge.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Act {
    Unchanged,
    /// `murk policy set --allow-tag keep` with this murk: the save cuts `A`.
    Tighten,
    /// The same policy written by a murk without the cut.
    TightenOld,
    /// `A` gets the tag `keep`.
    Retag,
    /// `A` gets a new shared value (and the grant's copy follows it).
    Value,
    /// `A` gets the tag `keep` and a new value in one save.
    RetagValue,
    /// `agent grant --renew`: a new key for `bot`, scope `A` and `B`.
    Renew,
    /// A renewal and a new value of `A` in one save.
    RenewValue,
    /// `agent revoke bot`.
    Revoke,
    /// The tighter policy written by a murk without the cut, which also
    /// sealed the grant's copy of `A` again (the same value, a new
    /// ciphertext).
    TightenOldReseal,
    /// `murk rm A`.
    Remove,
    /// The grant's `agents` record sealed again as it is (a new
    /// ciphertext, the same record).
    Reseal,
    /// `agent revoke bot` and the tighter policy in one save.
    RevokeTighten,
    /// `murk policy set --allow-tag other` with this murk: the save cuts
    /// both keys and removes the grant.
    PolicyOther,
    /// `A` gets a new value in group `ops`.
    GroupValue,
    /// `A`'s shared value moves into group `ops` (its shared value goes).
    ToGroup,
    /// `A`'s value in group `ops` moves into the shared tier.
    ToShared,
    /// A renewal with this murk, then the tighter policy written by a murk
    /// without the cut.
    RenewTightenOld,
    /// A new shared value of `A` written by a murk that leaves the grant's
    /// copies as they were.
    ValueOld,
    /// `agent grant --renew` over `A` alone (not in the matrix).
    RenewOnlyA,
    /// The grant's record, the same key and scope, written again with a
    /// longer time limit (365 days instead of 30; no murk command does
    /// that, an edit by hand does), then a new value of `A` (and the grant's
    /// copy follows it).
    LongerValue,
}

const ACTS: [Act; 20] = [
    Act::Unchanged,
    Act::Tighten,
    Act::TightenOld,
    Act::Retag,
    Act::Value,
    Act::RetagValue,
    Act::Renew,
    Act::RenewValue,
    Act::Revoke,
    Act::TightenOldReseal,
    Act::Remove,
    Act::PolicyOther,
    Act::Reseal,
    Act::RevokeTighten,
    Act::GroupValue,
    Act::ToGroup,
    Act::ToShared,
    Act::RenewTightenOld,
    Act::ValueOld,
    Act::LongerValue,
];

/// What `A` holds in the ancestor. `bot` holds `A` in its scope (with a
/// copy of the shared value) or, `stray`, only as a copy of its first value.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Layout {
    /// A shared value.
    Shared,
    /// A shared value and another value in group `ops`.
    SharedGroup,
    /// A shared value and the same value in group `ops`.
    SharedSameGroup,
    /// A shared value and a value in group `sec`, which `me` cannot read.
    SharedUnread,
    /// A value in group `ops` alone (only a stray copy can hold it).
    GroupOnly,
    /// A value in group `sec` alone.
    UnreadOnly,
}

/// Each layout, with `A` in the grant's scope (`false`) or held only as a
/// stray copy (`true`). A scope key needs a shared value.
const BASES: [(Layout, bool); 9] = [
    (Layout::Shared, false),
    (Layout::Shared, true),
    (Layout::SharedGroup, false),
    (Layout::SharedGroup, true),
    (Layout::SharedSameGroup, false),
    (Layout::SharedUnread, false),
    (Layout::SharedUnread, true),
    (Layout::GroupOnly, true),
    (Layout::UnreadOnly, true),
];

/// The audiences `A` can have a value in, by the label conflicts name.
const SLOTS: [&str; 4] = ["shared", "group:ops", "group:dev", "group:sec"];

/// `A`'s ciphertext in the slot labelled `label` of `e`.
fn slot<'e>(e: &'e SecretEntry, label: &str) -> Option<&'e String> {
    match label.strip_prefix("group:") {
        Some(g) => e.grouped.get(g),
        None => Some(&e.shared).filter(|b| !b.is_empty()),
    }
}

/// The plaintext of `A`'s ciphertext `blob` in slot `label`, when the
/// merging key reads it (`sec` it does not).
fn slot_plain(w: &World, label: &str, blob: &str) -> Option<String> {
    let aud = match label.strip_prefix("group:") {
        Some("sec") => return None,
        Some(g) => Aud::Group(g.into()),
        None => Aud::Shared,
    };
    let key = match &aud {
        Aud::Group(g) => &w.groups[g],
        _ => &w.shared,
    };
    let plain = key.open(&w.id, &Slot::Secret("A"), &b64d(blob)).unwrap();
    Some(String::from_utf8(plain.to_vec()).unwrap())
}

fn keep() -> Policy {
    Policy {
        agent_allow_tags: vec!["keep".into()],
    }
}

/// A side or the ancestor as the oracle sees it: what the merge reads,
/// opaque where it compares ciphertexts.
#[derive(Clone, Debug)]
struct Snap {
    policy: Option<Policy>,
    /// `A`'s schema entry without its rotation mark.
    entry_a: Option<SchemaEntry>,
    a_marked: bool,
    /// `A`'s values by slot: ciphertext, and plaintext when the merging key
    /// reads it.
    a: BTreeMap<String, (String, Option<String>)>,
    grant: Option<GrantRecord>,
    /// Grant copies: (secret, grant key) → ciphertext.
    copies: BTreeMap<(String, String), String>,
    agents: BTreeMap<String, String>,
    revoked: BTreeSet<String>,
}

fn snap(w: &World, v: &Vault4, meta: &Meta4) -> Snap {
    let members = [fp_text(&w.me.fp), fp_text(&w.other.fp)];
    let mut copies = BTreeMap::new();
    for (k, e) in &v.body.secrets {
        for (p, blob) in &e.private {
            if !members.contains(p) {
                copies.insert((k.clone(), p.clone()), blob.clone());
            }
        }
    }
    let a = v
        .body
        .secrets
        .get("A")
        .map(|e| {
            SLOTS
                .iter()
                .filter_map(|l| {
                    slot(e, l).map(|b| (l.to_string(), (b.clone(), slot_plain(w, l, b))))
                })
                .collect()
        })
        .unwrap_or_default();
    Snap {
        policy: v.body.policy.clone(),
        entry_a: v.body.schema.get("A").map(|e| SchemaEntry {
            revoked_at: None,
            ..e.clone()
        }),
        a_marked: v
            .body
            .schema
            .get("A")
            .is_some_and(|e| e.revoked_at.is_some()),
        a,
        grant: meta.grants.get("bot").cloned(),
        copies,
        agents: v.body.agents.clone(),
        revoked: meta.revoked_grants.keys().cloned().collect(),
    }
}

/// The three-way pick: the side that changed; `None` when both changed
/// differently.
fn pick3<T: PartialEq + Clone>(b: &T, o: &T, t: &T) -> Option<T> {
    if o == t || t == b {
        Some(o.clone())
    } else if o == b {
        Some(t.clone())
    } else {
        None
    }
}

/// A report on `bot`: the keys it says the grant lost, those it says are
/// owed, whether it says the grant is removed, and its way back (the keys
/// it names, its `--ttl`, and whether it renews).
type Report = (
    Vec<String>,
    Vec<String>,
    bool,
    Option<(Vec<String>, Option<String>, bool)>,
);

/// What the merge should give.
#[derive(Debug, PartialEq)]
struct Expect {
    grant: Option<(String, Vec<String>)>,
    copies: BTreeMap<(String, String), String>,
    /// `A`'s ciphertext by slot.
    a: BTreeMap<String, String>,
    a_marked: bool,
    report: Vec<Report>,
}

/// The expected merge of `b`, `o` and `t`, from the rules alone: each part
/// is picked three ways (the side that changed it; a conflict when both
/// changed it differently). Only the grant record, the copies, the report
/// and the debt of `A` follow the agent policy cut:
///
/// - The record is picked first, as it is; if both sides changed it, each
///   input's record is first cut to the keys the merged policy and tags
///   allow (none left: no record), and those are picked. The kept record is
///   the pick, cut; one left with no key is removed. A grant whose key a
///   side revoked is gone. The cut decided the record when the plain pick
///   does not give it, or when it is the ancestor's record, cut, and not the
///   ancestor's: then the inputs' `agents` records are no conflict.
/// - A side whose record of a grant the merge drops is the ancestor's
///   record, cut, changed nothing the merge loses.
/// - A copy of a key in the kept scope of a kept grant is picked by
///   ciphertext. Every other copy of a kept or cut grant goes, on every
///   input, without a conflict. A copy of a key no longer a grant's is a
///   conflict when a side changed it.
/// - The grant loses `A` (the report) when the merged rules forbid it, it
///   still has a value, the kept scope lacks it, and the three-way pick of
///   what the grant (by its key) holds of `A` on each input (in its scope,
///   its copy) holds it, or both sides changed that.
/// - `A` owes a rotation when it is lost and an input on which the grant
///   held it had the value that stands in the result; a mark a side carries
///   stays.
/// - The way back names the keys the grant keeps, then each key it lost
///   that some input's record of its key had in its scope and that holds a
///   shared value after the merge; there is none when no lost key is such.
///   It renews a grant the merge keeps and mints one the cut removed. Its
///   time limit is the shortest of the inputs' records of the key, in days,
///   at most 365: never longer than any of them.
///
/// From the product it takes only the conflict texts' field names, the
/// order in which the merge stops (members, grants and groups first, then
/// values, copies, records, schema and policy), and that a both-sides
/// re-seal of an `agents` record is a conflict unless the cut decided the
/// record. It decides everything else alone.
#[allow(clippy::many_single_char_names, clippy::too_many_lines)] // b, o, t: ancestor, ours, theirs; one rule after another
fn oracle(b: &Snap, o: &Snap, t: &Snap) -> Result<Expect, BTreeSet<String>> {
    let mut conflicts = BTreeSet::new();
    let policy = pick3(&b.policy, &o.policy, &t.policy);
    let entry_a = pick3(&b.entry_a, &o.entry_a, &t.entry_a);
    let rules_known = policy.is_some() && entry_a.is_some();
    let allowed = |k: &str| match (&policy, &entry_a) {
        (Some(Some(p)), Some(e)) if k == "A" => e
            .as_ref()
            .is_some_and(|e| e.tags.iter().any(|t| p.agent_allow_tags.contains(t))),
        // `B` carries `keep` on every input.
        (Some(Some(p)), _) => k == "B" && p.agent_allow_tags.iter().any(|t| t == "keep"),
        _ => true,
    };
    let cut = |g: &Option<GrantRecord>| -> Option<GrantRecord> {
        let g = g.as_ref()?;
        let scope: Vec<String> = g.scope.iter().filter(|k| allowed(k)).cloned().collect();
        (!scope.is_empty()).then(|| GrantRecord { scope, ..g.clone() })
    };
    let revoked: BTreeSet<&String> = o.revoked.iter().chain(&t.revoked).collect();
    let raw = pick3(&b.grant, &o.grant, &t.grant);
    let picked = match &raw {
        Some(g) => Some(g.clone()),
        None if rules_known => pick3(&cut(&b.grant), &cut(&o.grant), &cut(&t.grant)),
        None => None,
    };
    let Some(picked) = picked else {
        conflicts.insert("grants.bot".to_string());
        return Err(conflicts);
    };
    let picked = picked.filter(|g| !revoked.contains(&g.pubkey));
    let kept = if rules_known {
        cut(&picked)
    } else {
        picked.clone()
    };
    let base_cut = if rules_known { cut(&b.grant) } else { None };
    let decided_by_cut =
        raw.flatten() != kept || (kept.is_some() && kept != b.grant && kept == base_cut);
    // The grants the cut removes: the pick, when the cut leaves it nothing,
    // and any grant key an input holds that the merge does not keep and
    // whose record there the merged rules cut to nothing. Each is reported
    // as a removed grant.
    let kept_key = kept.as_ref().map(|g| g.pubkey.clone());
    let mut cut_away: Vec<GrantRecord> = Vec::new();
    if let Some(g) = picked.as_ref().filter(|_| kept.is_none()) {
        cut_away.push(g.clone());
    }
    if rules_known {
        for s in [o, t, b] {
            if let Some(g) = &s.grant
                && Some(&g.pubkey) != kept_key.as_ref()
                && cut(&s.grant).is_none()
                && !cut_away.iter().any(|c| c.pubkey == g.pubkey)
            {
                cut_away.push(g.clone());
            }
        }
    }
    let is_cut_away = |p: &String| cut_away.iter().any(|g| g.pubkey == *p);

    // Values, then copies, then records, then schema and policy.
    // Each value of `A` merges by ciphertext; its plaintext is the input's
    // that holds that ciphertext.
    let mut a: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for label in SLOTS {
        let get = |s: &Snap| s.a.get(label).cloned();
        match pick3(&get(b), &get(o), &get(t)) {
            Some(Some(v)) => {
                a.insert(label.to_string(), v);
            }
            Some(None) => {}
            None => {
                conflicts.insert(format!("secrets.A ({label})"));
            }
        }
    }
    let mut copies = BTreeMap::new();
    let keys: BTreeSet<&(String, String)> = b
        .copies
        .keys()
        .chain(o.copies.keys())
        .chain(t.copies.keys())
        .collect();
    for key in keys {
        let (k, p) = key;
        let (x, y, z) = (b.copies.get(key), o.copies.get(key), t.copies.get(key));
        let cut_grant = is_cut_away(p);
        match &kept {
            Some(g) if g.pubkey == *p && !g.scope.contains(k) => {}
            Some(g) if g.pubkey == *p => match pick3(&x, &y, &z) {
                Some(Some(v)) => {
                    copies.insert(key.clone(), v.clone());
                }
                Some(None) => {}
                None => {
                    conflicts.insert(format!("secrets.{k} (private {p})"));
                }
            },
            _ if cut_grant => {}
            _ => {
                if y != x && y.is_some() || z != x && z.is_some() {
                    conflicts.insert(format!("secrets.{k} (private {p})"));
                }
            }
        }
    }
    let agent_keys: BTreeSet<&String> = b
        .agents
        .keys()
        .chain(o.agents.keys())
        .chain(t.agents.keys())
        .collect();
    for p in agent_keys {
        let (x, y, z) = (b.agents.get(p), o.agents.get(p), t.agents.get(p));
        let is_kept = kept.as_ref().is_some_and(|g| g.pubkey == *p);
        if is_cut_away(p) {
            continue;
        }
        if !is_kept {
            let cut_only = |s: &Snap| {
                b.grant.as_ref().is_some_and(|g| g.pubkey == *p)
                    && base_cut.is_some()
                    && base_cut != b.grant
                    && s.grant == base_cut
            };
            let y = y.filter(|_| !cut_only(o));
            let z = z.filter(|_| !cut_only(t));
            if y != x && y.is_some() || z != x && z.is_some() {
                conflicts.insert(format!("agents.{p}"));
            }
            continue;
        }
        if !decided_by_cut && pick3(&x, &y, &z).is_none() {
            conflicts.insert(format!("agents.{p}"));
        }
    }
    if entry_a.is_none() {
        conflicts.insert("schema.A".into());
    }
    if policy.is_none() {
        conflicts.insert("policy".into());
    }
    if !conflicts.is_empty() {
        return Err(conflicts);
    }

    // The report and the debt, for each grant the merge keeps or the cut
    // removes. `B` never changes and always holds its shared value.
    let mut records: Vec<&GrantRecord> = picked.iter().collect();
    records.extend(
        cut_away
            .iter()
            .filter(|g| picked.as_ref().is_none_or(|p| p.pubkey != g.pubkey)),
    );
    let mut report: Vec<Report> = Vec::new();
    for g in records {
        let p = &g.pubkey;
        let records_of_key: Vec<&GrantRecord> = [b, o, t]
            .iter()
            .filter_map(|s| s.grant.as_ref())
            .filter(|r| r.pubkey == *p)
            .collect();
        let kept_here = kept.as_ref().filter(|k| k.pubkey == *p);
        let hold = |s: &Snap, key: &str| {
            (
                s.grant
                    .as_ref()
                    .is_some_and(|r| r.pubkey == *p && r.scope.iter().any(|k| k == key)),
                s.copies.get(&(key.to_string(), p.clone())).cloned(),
            )
        };
        let (mut lost, mut owed) = (Vec::new(), Vec::new());
        for key in ["A", "B"] {
            let live = key == "B" || !a.is_empty();
            let in_kept = kept_here.is_some_and(|k| k.scope.iter().any(|k| k == key));
            let would_hold = pick3(&hold(b, key), &hold(o, key), &hold(t, key))
                .is_none_or(|(in_scope, copy)| in_scope || copy.is_some());
            if allowed(key) || !live || in_kept || !would_hold {
                continue;
            }
            lost.push(key.to_string());
            if [b, o, t].iter().any(|s| {
                let (in_scope, copy) = hold(s, key);
                (in_scope || copy.is_some()) && (key == "B" || a_still_in_use(s, in_scope, &a))
            }) {
                owed.push(key.to_string());
            }
        }
        if !lost.is_empty() {
            let back: Vec<String> = lost
                .iter()
                .filter(|key| {
                    records_of_key.iter().any(|r| r.scope.contains(key))
                        && (*key == "B" || a.contains_key("shared"))
                })
                .cloned()
                .collect();
            let way_back = (!back.is_empty()).then(|| {
                let mut only: Vec<String> = kept_here.map(|k| k.scope.clone()).unwrap_or_default();
                only.extend(back);
                let days = records_of_key.iter().map(|r| days_of(r)).min();
                (only, days.map(|d| format!("{d}d")), kept_here.is_some())
            });
            report.push((lost, owed, kept_here.is_none(), way_back));
        }
    }
    report.sort();
    let owed_now = report
        .iter()
        .any(|(_, owed, ..)| owed.iter().any(|k| k == "A"));
    Ok(Expect {
        grant: kept.map(|g| (g.pubkey, g.scope)),
        copies,
        a: a.into_iter().map(|(l, (blob, _))| (l, blob)).collect(),
        // A mark stays with `A`'s schema entry: none when the merge drops it.
        a_marked: matches!(entry_a, Some(Some(_))) && (o.a_marked || t.a_marked || owed_now),
        report,
    })
}

/// The time limit of record `r` in whole days, at most 365. Every record
/// here runs a whole number of days.
fn days_of(r: &GrantRecord) -> i64 {
    let at = |t: &str| t.parse::<jiff::Timestamp>().unwrap().as_second();
    let secs = at(&r.expires_at) - at(&r.issued_at);
    assert_eq!(secs % 86_400, 0, "{r:?}");
    (secs / 86_400).min(365)
}

/// Whether a value of `A` the grant could have known on input `s` is still
/// in use in the merged values `after` (by slot: ciphertext, plaintext when
/// readable), so `A` owes a rotation. The grant could have known the shared
/// value, when `A` was in its scope there and held one; else every value
/// `A` held there, since nothing tells which one its copy holds. A known
/// value is in use when a readable value after the merge has its plaintext.
/// A known value nobody here can read is in use, since nothing tells it is
/// gone (the key still holds a value: it was cut). So is a known shared
/// value whose key lost its shared value while a group value it held there
/// is in use or unreadable. When `A` held nothing there, nothing tells
/// either: owed.
fn a_still_in_use(
    s: &Snap,
    in_scope: bool,
    after: &BTreeMap<String, (String, Option<String>)>,
) -> bool {
    let in_use = |plain: &Option<String>| match plain {
        None => true,
        Some(p) => after.values().any(|(_, q)| q.as_ref() == Some(p)),
    };
    let shared = s.a.get("shared");
    let groups: Vec<&Option<String>> =
        s.a.iter()
            .filter(|(l, _)| l.starts_with("group:"))
            .map(|(_, (_, p))| p)
            .collect();
    if in_scope && let Some((_, plain)) = shared {
        return in_use(plain)
            || (!after.contains_key("shared") && groups.iter().any(|p| in_use(p)));
    }
    s.a.is_empty() || s.a.values().any(|(_, p)| in_use(p))
}

/// The side `act` makes of the ancestor `(v, meta)`, saved by `w.me` with
/// this murk's save (or, for [`Act::TightenOld`], edited as an older murk
/// would write it). `seed` makes a renewal's key; `value` is the side's new
/// value of `A`.
#[allow(clippy::too_many_lines)] // one arm per side change
fn side(w: &World, v: &Vault4, meta: &Meta4, act: Act, seed: u8, value: &str) -> (Vault4, Meta4) {
    if act == Act::Unchanged {
        return (v.clone(), meta.clone());
    }
    if act == Act::Reseal {
        let mut v = v.clone();
        let g = meta.grants.get("bot").unwrap();
        v.body.agents.insert(
            fp_text(&w.bot.fp),
            super::super::changes::seal_agent_record(&w.id, w.bot.fp, &w.bot.recipient, "bot", g)
                .unwrap(),
        );
        v.body.generation += 1;
        v.sign(&w.me.recipient_fp(), &w.me.seed.signing_key())
            .unwrap();
        return (v, meta.clone());
    }
    if act == Act::ValueOld {
        let mut v = v.clone();
        v.body.secrets.get_mut("A").unwrap().shared = w.seal(&Aud::Shared, "A", value);
        v.body.generation += 1;
        v.sign(&w.me.recipient_fp(), &w.me.seed.signing_key())
            .unwrap();
        return (v, meta.clone());
    }
    if act == Act::LongerValue {
        let g = GrantRecord {
            issued_at: "2026-01-01T00:00:00Z".into(),
            ..meta.grants["bot"].clone()
        };
        let (v, meta) = w.file(&g, v.body.secrets.clone(), v.body.schema.clone());
        return side(w, &v, &meta, Act::Value, seed, value);
    }
    if act == Act::RenewTightenOld {
        let (mut v, meta) = side(w, v, meta, Act::Renew, seed, value);
        v.body.policy = Some(keep());
        v.body.generation += 1;
        v.sign(&w.me.recipient_fp(), &w.me.seed.signing_key())
            .unwrap();
        return (v, meta);
    }
    if matches!(act, Act::TightenOld | Act::TightenOldReseal) {
        let mut v = v.clone();
        v.body.policy = Some(keep());
        if act == Act::TightenOldReseal {
            let a = v.body.secrets.get_mut("A").unwrap();
            let first = SLOTS
                .iter()
                .find_map(|l| slot(a, l).map(|b| slot_plain(w, l, b)));
            if let Some(held) = first {
                let held = held.unwrap_or_else(|| "unread".into());
                a.private.insert(fp_text(&w.bot.fp), w.copy("A", &held));
            }
        }
        v.body.generation += 1;
        v.sign(&w.me.recipient_fp(), &w.me.seed.signing_key())
            .unwrap();
        return (v, meta.clone());
    }
    let o = w.open(v, meta);
    let mut c = Changes::of(&o);
    match act {
        Act::Tighten => c.policy = Some(keep()),
        Act::Retag => c.schema.get_mut("A").unwrap().tags = vec!["keep".into()],
        Act::Value => {
            c.values.insert("A".into(), Zeroizing::new(value.into()));
        }
        Act::RetagValue => {
            c.schema.get_mut("A").unwrap().tags = vec!["keep".into()];
            c.values.insert("A".into(), Zeroizing::new(value.into()));
        }
        Act::Renew | Act::RenewValue | Act::RenewOnlyA => {
            let key = Member::new(MemberSeed::from_bytes([seed; 32]));
            c.revoke_grants.insert("bot".into());
            c.grants.push(NewGrant {
                name: "bot".into(),
                recipient: key.recipient.clone(),
                record: GrantRecord {
                    pubkey: fp_text(&key.fp),
                    scope: if act == Act::RenewOnlyA {
                        vec!["A".into()]
                    } else {
                        vec!["A".into(), "B".into()]
                    },
                    issued_at: "2026-06-01T00:00:00Z".into(),
                    expires_at: LIVE.into(),
                    issuer: fp_text(&w.me.fp),
                    anchors: vec![w.me.pair_entry()],
                },
            });
            if act == Act::RenewValue {
                c.values.insert("A".into(), Zeroizing::new(value.into()));
            }
        }
        Act::Revoke => {
            c.revoke_grants.insert("bot".into());
        }
        Act::Remove => c.remove("A"),
        Act::GroupValue => {
            c.grouped
                .entry("A".into())
                .or_default()
                .insert("ops".into(), Zeroizing::new(format!("g-{value}")));
        }
        Act::ToGroup => {
            if let Some(v) = c.values.remove("A") {
                c.grouped
                    .entry("A".into())
                    .or_default()
                    .insert("ops".into(), v);
            }
        }
        Act::ToShared => {
            if let Some(v) = c.grouped.get_mut("A").and_then(|m| m.remove("ops")) {
                c.values.insert("A".into(), v);
            }
        }
        Act::RevokeTighten => {
            c.revoke_grants.insert("bot".into());
            c.policy = Some(keep());
        }
        Act::PolicyOther => {
            c.policy = Some(Policy {
                agent_allow_tags: vec!["other".into()],
            });
        }
        Act::Unchanged
        | Act::TightenOld
        | Act::TightenOldReseal
        | Act::Reseal
        | Act::ValueOld
        | Act::RenewTightenOld
        | Act::LongerValue => unreachable!(),
    }
    let mut next = next_members(&o, &c, None).unwrap();
    let _ = next.take_cut();
    next_revision(
        &o,
        &w.me,
        &c,
        next,
        v.body.bindings.clone(),
        v.body.generation + 1,
    )
    .unwrap()
}

/// The ancestor: `A` (tag `a`, values by `layout`) and `B` (tag `keep`, a
/// shared value), no policy, and the grant `bot` holding both, `A` in its
/// scope (with a copy of its shared value) or, `stray`, only as a copy of
/// its first value. The grant's time limit is 30 days.
fn ancestor(w: &World, layout: Layout, stray: bool) -> (Vault4, Meta4) {
    let scope: &[&str] = if stray { &["B"] } else { &["A", "B"] };
    let mut a = SecretEntry::default();
    let (shared, group) = match layout {
        Layout::Shared => (Some("v1"), None),
        Layout::SharedGroup => (Some("v1"), Some(("ops", "g1"))),
        Layout::SharedSameGroup => (Some("v1"), Some(("ops", "v1"))),
        Layout::SharedUnread => (Some("v1"), Some(("sec", "s1"))),
        Layout::GroupOnly => (None, Some(("ops", "g1"))),
        Layout::UnreadOnly => (None, Some(("sec", "s1"))),
    };
    if let Some(v) = shared {
        a.shared = w.seal(&Aud::Shared, "A", v);
    }
    if let Some((g, v)) = group {
        a.grouped
            .insert(g.into(), w.seal(&Aud::Group(g.into()), "A", v));
    }
    let held = shared.or(group.map(|(_, v)| v)).unwrap();
    a.private.insert(fp_text(&w.bot.fp), w.copy("A", held));
    let b = SecretEntry {
        shared: w.seal(&Aud::Shared, "B", "b"),
        private: BTreeMap::from([(fp_text(&w.bot.fp), w.copy("B", "b"))]),
        ..SecretEntry::default()
    };
    let schema = [("A", "a"), ("B", "keep")]
        .into_iter()
        .map(|(k, t)| {
            (
                k.to_string(),
                SchemaEntry {
                    tags: vec![t.into()],
                    ..SchemaEntry::default()
                },
            )
        })
        .collect();
    w.file(
        &GrantRecord {
            issued_at: "2998-12-02T00:00:00Z".into(),
            ..w.record(scope, LIVE)
        },
        BTreeMap::from([("A".into(), a), ("B".into(), b)]),
        schema,
    )
}

/// What the merge did, in the oracle's terms, or its conflicts by field.
#[allow(clippy::many_single_char_names)] // b, o, t: ancestor, ours, theirs
fn observe(
    w: &World,
    (bv, bm): &(Vault4, Meta4),
    (ov, _): &(Vault4, Meta4),
    (tv, _): &(Vault4, Meta4),
) -> Result<Expect, BTreeSet<String>> {
    let (bh, oh, th) = (
        check::header(bv).unwrap(),
        check::header(ov).unwrap(),
        check::header(tv).unwrap(),
    );
    let _ = bm;
    let base = (bv.clone(), check::header(bv).unwrap());
    let b = open_side("base", bv, &bh, &w.me).unwrap();
    let o = open_side("ours", ov, &oh, &w.me).unwrap();
    let t = open_side("theirs", tv, &th, &w.me).unwrap();
    let mut found = Vec::new();
    let Some(m) = merge(Some(&b), &o, &t, &base, &w.me, None, &mut found).unwrap() else {
        return Err(found
            .iter()
            .map(|c| c.split(": ").next().unwrap().to_string())
            .collect());
    };
    let members = [fp_text(&w.me.fp), fp_text(&w.other.fp)];
    let mut copies = BTreeMap::new();
    for (k, e) in &m.body.secrets {
        for (p, blob) in &e.private {
            if !members.contains(p) {
                copies.insert((k.clone(), p.clone()), blob.clone());
            }
        }
    }
    let a: BTreeMap<String, String> = m
        .body
        .secrets
        .get("A")
        .map(|e| {
            SLOTS
                .iter()
                .filter_map(|l| slot(e, l).map(|b| (l.to_string(), b.clone())))
                .collect()
        })
        .unwrap_or_default();
    // The merged file passes every load-time check.
    let mut signed = Vault4 {
        body: m.body.clone(),
        sig: None,
    };
    signed.body.generation = 3;
    signed
        .sign(&w.me.recipient_fp(), &w.me.seed.signing_key())
        .unwrap();
    super::check_publish(&signed, &m.meta).unwrap();
    for (p, blob) in &m.body.agents {
        let g = m.meta.grants.values().find(|g| g.pubkey == *p).unwrap();
        // A kept grant's record opens to the merged record.
        if *p == fp_text(&w.bot.fp) {
            let rec = super::super::seal::open_direct(
                &w.bot.seed.identity(),
                &super::super::seal::binding(
                    super::super::seal::FORMAT_DIRECT,
                    &w.id,
                    &Aud::Private(w.bot.fp),
                    None,
                    &Slot::GrantRecord,
                ),
                &STANDARD.decode(blob).unwrap(),
            )
            .unwrap()
            .unwrap();
            let rec = super::super::format::parse_agent_record(&rec).unwrap();
            assert_eq!(&rec.grant, g, "the merged agents record");
        }
    }
    let mut report: Vec<Report> = m
        .cut
        .iter()
        .filter(|c| c.grant == "bot")
        .map(|c| {
            (
                c.keys.clone(),
                c.owed.clone(),
                c.removed,
                c.way_back
                    .as_ref()
                    .map(|w| (w.only.clone(), w.ttl.clone(), w.renew)),
            )
        })
        .collect();
    report.sort();
    Ok(Expect {
        grant: m
            .meta
            .grants
            .get("bot")
            .map(|g| (g.pubkey.clone(), g.scope.clone())),
        copies,
        a,
        a_marked: m
            .body
            .schema
            .get("A")
            .is_some_and(|e| e.revoked_at.is_some()),
        report,
    })
}

/// Every pair of side changes, over every layout of `A`'s values, with `A`
/// in the grant's scope or held only as a copy, merged, against [`oracle`].
#[test]
fn the_policy_cut_over_every_pair_of_side_changes_in_a_4_0_merge() {
    let w = World::new();
    eprintln!("ROW PQ-AP-merge:matrix DECISIVE");
    let (mut clean, mut conflicted, mut wrong) = (0, 0, Vec::new());
    for (layout, stray) in BASES {
        let base = ancestor(&w, layout, stray);
        for ours in ACTS {
            for theirs in ACTS {
                let o = side(&w, &base.0, &base.1, ours, 41, "v-ours");
                let t = side(&w, &base.0, &base.1, theirs, 42, "v-theirs");
                let want = oracle(
                    &snap(&w, &base.0, &base.1),
                    &snap(&w, &o.0, &o.1),
                    &snap(&w, &t.0, &t.1),
                );
                let got = observe(&w, &base, &o, &t);
                match &want {
                    Ok(_) => clean += 1,
                    Err(_) => conflicted += 1,
                }
                if got != want {
                    wrong.push(format!(
                        "{layout:?}, stray {stray}, ours {ours:?}, theirs {theirs:?}:\n  got  {got:?}\n  want {want:?}"
                    ));
                }
            }
        }
    }
    eprintln!("4.0 merge mixes: {clean} clean, {conflicted} with conflicts");
    assert!(
        wrong.is_empty(),
        "{} of {} mixes:\n{}",
        wrong.len(),
        clean + conflicted,
        wrong.join("\n")
    );
}

/// The key a side's renewal with `seed` mints.
fn renewed(seed: u8) -> String {
    fp_text(&Member::new(MemberSeed::from_bytes([seed; 32])).fp)
}

/// The merge of `ours` and `theirs` over `base`, which must be clean.
fn merged(w: &World, base: &(Vault4, Meta4), ours: Act, theirs: Act) -> Expect {
    let o = side(w, &base.0, &base.1, ours, 41, "v-ours");
    let t = side(w, &base.0, &base.1, theirs, 42, "v-theirs");
    observe(w, base, &o, &t).unwrap_or_else(|c| panic!("{ours:?}/{theirs:?}: conflicts {c:?}"))
}

/// The keys a merge left copies of, by secret and grant key.
fn copy_keys(e: &Expect) -> Vec<(String, String)> {
    e.copies.keys().cloned().collect()
}

fn owned(v: &[&str]) -> Vec<String> {
    v.iter().map(ToString::to_string).collect()
}

/// Merges whose result is written out by hand, not worked out by the
/// oracle, so a wrong rule in both cannot hide. The ancestor holds `A` (tag
/// `a`) and `B` (tag `keep`) shared, and `bot` (key `k1`, a time limit of 30
/// days) holds both in its scope; "Tighten" is `policy set --allow-tag
/// keep`, which forbids `A`. A renewal's key (k2) has a time limit of 365
/// days. A cut against a renewal with a new value is row
/// PQ-AP-merge:renewed.
#[test]
fn merges_with_results_written_out() {
    let w = World::new();
    let k1 = fp_text(&w.bot.fp);
    let base = ancestor(&w, Layout::Shared, false);

    // A cut against a new value of A: ours already cut A, so the picked
    // record is ours' (B alone), but theirs' record still grants A and its
    // new copy is what the merge cuts. k1 keeps B, says it lost A, A is owed,
    // and the way back renews k1 over B and A, as the ancestor granted.
    let m = merged(&w, &base, Act::Tighten, Act::Value);
    assert_eq!(m.grant, Some((k1.clone(), owned(&["B"]))));
    assert_eq!(copy_keys(&m), vec![("B".to_string(), k1.clone())]);
    assert_eq!(
        m.report,
        vec![(
            owned(&["A"]),
            owned(&["A"]),
            false,
            Some((owned(&["B", "A"]), Some("30d".into()), true))
        )]
    );
    assert!(m.a_marked);

    // The same, where theirs also wrote k1's record again with 365 days: the
    // way back keeps the shorter limit of the ancestor's and ours' record.
    let m = merged(&w, &base, Act::Tighten, Act::LongerValue);
    assert_eq!(m.grant, Some((k1.clone(), owned(&["B"]))));
    assert_eq!(
        m.report,
        vec![(
            owned(&["A"]),
            owned(&["A"]),
            false,
            Some((owned(&["B", "A"]), Some("30d".into()), true))
        )]
    );

    // A cut against a renewal over the forbidden key alone: the renewed key
    // (k2) keeps nothing, so it is removed, says it lost A, and A is owed;
    // the way back mints it again over A.
    let m = merged(&w, &base, Act::Tighten, Act::RenewOnlyA);
    assert_eq!(m.grant, None);
    assert_eq!(copy_keys(&m), Vec::<(String, String)>::new());
    assert_eq!(
        m.report,
        vec![(
            owned(&["A"]),
            owned(&["A"]),
            true,
            Some((owned(&["A"]), Some("365d".into()), false))
        )]
    );
    assert!(m.a_marked);

    // A cut against a revoke: the grant is gone; the revoke and the cut
    // each reported on their side, and the merge says nothing. A stays owed.
    let m = merged(&w, &base, Act::Tighten, Act::Revoke);
    assert_eq!(m.grant, None);
    assert_eq!(copy_keys(&m), Vec::<(String, String)>::new());
    assert_eq!(m.report, Vec::new());
    assert!(m.a_marked);

    // The same cut on both sides: k1 keeps B and its copy, no conflict,
    // nothing more to report, A owed from the sides.
    let m = merged(&w, &base, Act::Tighten, Act::Tighten);
    assert_eq!(m.grant, Some((k1.clone(), owned(&["B"]))));
    assert_eq!(copy_keys(&m), vec![("B".to_string(), k1.clone())]);
    assert_eq!(m.report, Vec::new());
    assert!(m.a_marked);

    // The grant held only B. Ours tightens: nothing to cut, so ours owes
    // nothing. Theirs renews over A and B. The merge keeps the renewed key
    // (k2) with B only, says it lost A, and only the merge marks A owed, the
    // value unchanged or new.
    let base = only_b(&w);
    let k2 = renewed(42);
    for theirs in [Act::Renew, Act::RenewValue] {
        let m = merged(&w, &base, Act::Tighten, theirs);
        assert_eq!(m.grant, Some((k2.clone(), owned(&["B"]))), "{theirs:?}");
        assert_eq!(
            copy_keys(&m),
            vec![("B".to_string(), k2.clone())],
            "{theirs:?}"
        );
        assert_eq!(
            m.report,
            vec![(
                owned(&["A"]),
                owned(&["A"]),
                false,
                Some((owned(&["B", "A"]), Some("365d".into()), true))
            )],
            "{theirs:?}"
        );
        assert!(m.a_marked, "{theirs:?}");
    }
}

/// The ancestor of [`merges_with_results_written_out`] where `bot` holds
/// `B` alone, with no copy of `A`.
fn only_b(w: &World) -> (Vault4, Meta4) {
    let entry = |k: &str, v: &str, copy: bool| SecretEntry {
        shared: w.seal(&Aud::Shared, k, v),
        private: if copy {
            BTreeMap::from([(fp_text(&w.bot.fp), w.copy(k, v))])
        } else {
            BTreeMap::new()
        },
        ..SecretEntry::default()
    };
    let schema = [("A", "a"), ("B", "keep")]
        .into_iter()
        .map(|(k, t)| {
            (
                k.to_string(),
                SchemaEntry {
                    tags: vec![t.into()],
                    ..SchemaEntry::default()
                },
            )
        })
        .collect();
    w.file(
        &w.record(&["B"], LIVE),
        BTreeMap::from([
            ("A".into(), entry("A", "v1", false)),
            ("B".into(), entry("B", "b", true)),
        ]),
        schema,
    )
}
