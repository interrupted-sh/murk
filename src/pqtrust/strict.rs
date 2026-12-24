// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use super::{
    AcceptedHead, EpochRecord, GroupRemoval, Inherited, KIND, MAX_ACCEPTED_HEADS, MAX_INHERITED,
    MAX_NUMBER, MAX_PLACES, MAX_RETIRED, MarkEpoch, MoveRecord, PairRecord, PendingGroupRemoval,
    PendingRemoval, PlaceRecord, PqTrust, Removal, TRUST_FILE_VERSION, ValueRecord, canonical,
    value_audience,
};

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

pub(super) type R = Result<(), String>;

pub(super) fn fingerprint(s: &str, field: &str) -> R {
    s.parse::<crate::pq::Fingerprint>()
        .map(|_| ())
        .map_err(|e| format!("{field}: {e}"))
}

pub(super) fn hex(s: &str, len: usize, field: &str) -> R {
    if s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        Ok(())
    } else {
        Err(format!("{field}: not {len} lowercase hex characters"))
    }
}

pub(super) fn group_name(s: &str, field: &str) -> R {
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

pub(super) fn text(s: &str, field: &str) -> R {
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
