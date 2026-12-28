// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The merge driver for a 4.0 vault (SPEC.md, Merges in a 4.0 vault).
//!
//! An input set that mixes a 4.0 file with another kind is refused: a
//! keyless driver writes conflict markers that name each side's kind, a
//! keyed one writes nothing. A merge without a key exits 0 only when theirs
//! adds nothing to ours, and then leaves ours as it is. A keyed merge judges
//! both sides with this machine's trust records, merges the members, the
//! groups and every value three ways, and seals each value under the merged
//! membership of its audience:
//!
//! - an audience neither side rotated keeps its epoch, and its values merge
//!   by ciphertext;
//! - an audience one side rotated takes that side's epoch, and a value the
//!   other side changed is compared by plaintext and sealed again under it
//!   (marked `revoked_at` when the rotation removed a member);
//! - an audience both sides rotated gets a fresh key for the merged members.
//!
//! A merge with a conflict writes nothing and signs nothing: the working file
//! stays ours, and every conflict is named. A clean result is signed by the
//! merging key and published under the pin lock like a save, which records
//! the members it removes (rule 12) and its epochs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::format::GrantRecord;
use super::seal::{self, Aud, AudienceKey, Slot};
use super::{
    GroupRecords, Input, KnownKeys, MAX_GENERATION_STEP, Member, Meta4, Vault4, b64d, check,
    check_epochs, check_group_changes, check_groups, check_publish, epoch_records, format, fp_of,
    fp_text, json, judge_in, judge_signer, key_commits, place_for_write_at, publish_locked,
    registry, rename_with_pending, values,
};
use crate::pqtrust::{self, PqTrust};
use crate::types::{SchemaEntry, SecretEntry};
use crate::validate::show;

/// How a 4.0 merge ended.
#[derive(Debug)]
pub enum Outcome {
    /// The merged vault is written over the target. `policy_cut` is what
    /// to say about the grants the agent policy cut, to print once it is
    /// written.
    Merged { policy_cut: Vec<String> },
    /// Nothing was written: the working file is still ours. A keyless merge
    /// that found nothing of theirs to add exits 0 with it (`clean`).
    Kept { clean: bool, lines: Vec<String> },
}

/// A merge input's kind, from its header's `version` read leniently.
fn version_of(bytes: &[u8]) -> Option<String> {
    json::peek_version(bytes)
}

fn is_pq(bytes: &[u8]) -> bool {
    version_of(bytes).is_some_and(|v| format::is_pq_version(&v))
}

/// Whether any merge input is a 4.0 vault: the merge is then this
/// module's.
pub fn involves_pq(sides: &[&[u8]]) -> bool {
    sides.iter().any(|s| is_pq(s))
}

/// Whether every merge input whose header names a 4.x version is a 4.0
/// vault the strict reader parses. One that is not is an unreadable input,
/// which the driver refuses with conflict markers as for any other kind.
pub fn pq_sides_parse(sides: &[&[u8]]) -> bool {
    sides
        .iter()
        .all(|s| pq_side_read(s).is_none_or(|r| r.is_ok()))
}

/// How the strict 4.0 reader reads a merge input whose header names a 4.x
/// version: `Err` names the field it refuses. `None` for any other kind,
/// which the 3.x reader judges.
pub fn pq_side_read(bytes: &[u8]) -> Option<Result<(), String>> {
    is_pq(bytes).then(|| format::parse(bytes).map(|_| ()))
}

/// The label of a side's kind in a conflict marker (SPEC.md, Without a
/// key): `post-quantum vault, format V` or `vault format V`.
fn kind_label(bytes: &[u8]) -> String {
    match version_of(bytes) {
        Some(v) if format::is_pq_version(&v) => format!("post-quantum vault, format {v}"),
        Some(v) => format!("vault format {v}"),
        None => "vault format unknown".into(),
    }
}

/// A side's kind in prose (SPEC.md, M10): the post-quantum vault, or a 3.x
/// or 2.x vault with its format version.
fn kind_name(bytes: &[u8]) -> String {
    match version_of(bytes) {
        Some(v) if format::is_pq_version(&v) => format!("post-quantum vault (format {v})"),
        Some(v) => match v.split('.').next() {
            Some(major) if major.bytes().all(|b| b.is_ascii_digit()) && !major.is_empty() => {
                format!("{major}.x vault (format {v})")
            }
            _ => format!("vault of format {v}"),
        },
        None => "vault of unknown format".into(),
    }
}

/// The conflicted file of a merge whose inputs mix kinds: ours, the base
/// and theirs between markers that name each kind.
fn kind_markers(base: &[u8], ours: &[u8], theirs: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut part = |label: String, body: &[u8]| {
        out.extend_from_slice(label.as_bytes());
        out.push(b'\n');
        out.extend_from_slice(body);
        if !body.ends_with(b"\n") {
            out.push(b'\n');
        }
    };
    part(format!("<<<<<<< ours ({})", kind_label(ours)), ours);
    part(format!("||||||| base ({})", kind_label(base)), base);
    part("=======".into(), theirs);
    out.extend_from_slice(format!(">>>>>>> theirs ({})\n", kind_label(theirs)).as_bytes());
    out
}

/// The merging key: the post-quantum key `MURK_KEY` or `MURK_KEY_FILE`
/// names, or `None` (no key named, or one that cannot open a post-quantum
/// vault). A stored key is never looked for.
fn merging_key() -> Option<Member> {
    use age::secrecy::ExposeSecret;
    let key = crate::resolve_key().ok()?;
    super::seed_from_key_text(key.expose_secret())
        .ok()
        .map(Member::new)
}

/// Merge the three inputs of git's merge driver for the vault at
/// `vault_path`, writing a merged result or a conflicted file over `target`
/// (git's `%A`, which holds ours). `Err` refuses with nothing written.
pub fn run(
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
    vault_path: &str,
    target: &Path,
) -> Result<Outcome, String> {
    let me = merging_key();
    if !(is_pq(base) && is_pq(ours) && is_pq(theirs)) {
        let kinds = format!(
            "the merge inputs are of two vaults: ours is a {}, the base a {}, theirs a {}. A post-quantum vault is never merged with a 3.x or 2.x one: merge the 3.x branch before the move, or read its values with `murk salvage REV --retiring-key FILE` and add them again",
            kind_name(ours),
            kind_name(base),
            kind_name(theirs)
        );
        if me.is_some() {
            return Err(kinds);
        }
        let file = kind_markers(base, ours, theirs);
        if file.len() as u64 > super::WRITE_LIMIT {
            return Err(format!(
                "{kinds}\nthe conflicted file would be larger than the {} MiB that murk reads from git history, so it was not written; merge again with a key",
                super::WRITE_LIMIT >> 20
            ));
        }
        std::fs::write(target, file).map_err(|e| format!("writing {}: {e}", target.display()))?;
        return Ok(Outcome::Kept {
            clean: false,
            lines: vec![
                kinds,
                "the file holds both sides between conflict markers; it does not load".into(),
            ],
        });
    }
    let parse = |what: &str, bytes: &[u8]| -> Result<(Vault4, check::Header), String> {
        let v = format::parse(bytes).map_err(|e| format!("{what}: {e}"))?;
        let h = check::header(&v).map_err(|e| format!("{what}: {e}"))?;
        Ok((v, h))
    };
    let sides = [
        parse("base", base)?,
        parse("ours", ours)?,
        parse("theirs", theirs)?,
    ];
    let id = &sides[1].0.body.vault_id;
    if sides.iter().any(|(v, _)| v.body.vault_id != *id) {
        return Err("the merge inputs are different vaults (their vault ids differ)".into());
    }
    same_move(&sides)?;
    let Some(me) = me else {
        return keyless(&sides, target);
    };
    // A keyed merge records, so it judges the move first and records it when
    // this machine has not (SPEC.md, M6); the merge then goes on as a merge
    // on a machine that recorded the move.
    // Every refusal that needs no recording comes first, so a refused merge
    // records nothing: the move is judged, then the merge's own refusals are
    // made against the records the judged move would leave, and only then is
    // the move recorded.
    // The variable is read first, as a load reads it: entries for legacy
    // keys at a move are refused, and pair entries refuse a move this
    // machine has not recorded, before anything is judged or recorded
    // (SPEC.md, M12).
    let env_set = super::env_set(&sides[1].0)?;
    let pending = if sides[1].0.body.migrated.is_some() {
        judge_ours(vault_path, &sides[1].0, &me, env_set)?
    } else {
        None
    };
    if sides.iter().any(|(_, h)| h.grants.contains(&me.fp)) {
        return Err(super::grant::READ_ONLY.into());
    }
    let held = match &pending {
        Some(judged) => Some(judged.seeded.clone()),
        None => pqtrust::read(vault_path, id)?,
    };
    if let Some(r) = held
        && let Some(m) = &r.migration
    {
        for (side, _) in &sides[1..] {
            crate::migration::recover::twice(Path::new(vault_path), side, &r, m)?;
        }
    }
    if let Some(judged) = &pending {
        record_move(vault_path, judged)?;
    }
    keyed(&sides, ours, &me, vault_path, target)
}

/// The migration judgement in a keyed merge (SPEC.md, M6, `Mode::Merge`): on
/// a machine with 3.x records for the id and none for 4.0, the merge judges
/// ours as a load does and records the move, as a current load would. On a
/// machine that recorded a move, ours and theirs must carry it (M10, Two
/// switches); another move is refused, and a merge is no recovery. Under
/// `MURK_TRUSTED_SIGNERS` (`env_set`) a move this machine has not recorded is
/// refused as a load refuses it, before anything is judged (M12).
fn judge_ours(
    vault_path: &str,
    ours: &Vault4,
    me: &Member,
    env_set: bool,
) -> Result<Option<crate::migration::judge::Judged>, String> {
    let id = &ours.body.vault_id;
    let path = Path::new(vault_path);
    match crate::pqtrust::standing(vault_path, id)? {
        crate::pqtrust::Standing::Records => Ok(None),
        crate::pqtrust::Standing::NoAnchor(pins) => Err(super::no_anchor_message(path, id, &pins)),
        crate::pqtrust::Standing::Move => {
            if env_set {
                return Err(super::move_under_env(id));
            }
            let retiring = crate::env::retiring_identity()?;
            crate::migration::judge::judge_move(
                path,
                ours,
                me,
                retiring.as_ref(),
                crate::migration::judge::Mode::Merge,
            )
            .map(Some)
        }
    }
}

/// Record the move `judged` a keyed merge judged, as a current load would.
fn record_move(vault_path: &str, judged: &crate::migration::judge::Judged) -> Result<(), String> {
    let path = Path::new(vault_path);
    if let Some(why) = crate::migration::judge::record_judged(path, judged)? {
        return Err(format!(
            "the merge records the move to post-quantum keys first, and this machine could not record it ({why}). Nothing was changed"
        ));
    }
    Ok(())
}

/// The inputs of a merge carry one move from 3.x or none: base, ours and
/// theirs have the same `migrated`, byte for byte, or none of them has it.
/// Two moves never merge (SPEC.md, M10): their common ancestor is 3.x, so a
/// merge whose inputs disagree on `migrated` is no merge of one vault's
/// history. Refused before anything is judged, signed or written, with or
/// without a key.
fn same_move(sides: &[(Vault4, check::Header); 3]) -> Result<(), String> {
    let [(b, _), (o, _), (t, _)] = sides;
    if b.body.migrated == o.body.migrated && o.body.migrated == t.body.migrated {
        return Ok(());
    }
    let name = |v: &Vault4| {
        v.body.migrated.as_ref().map_or_else(
            || "none".to_string(),
            |m| format!("move {}", &m.sha256_hex()[..16]),
        )
    };
    Err(format!(
        "the merge inputs do not carry the same move from 3.x (`migrated`): base has {}, ours {}, theirs {}. Two moves to post-quantum keys never merge. Keep one move: reset the other branch to before its move, merge it into the 3.x history of the branch that moved, and switch once",
        name(b),
        name(o),
        name(t)
    ))
}

/// A merge without a key: exit 0 only when theirs' signed view is the
/// base's or ours', leaving ours as it is; otherwise exit 1 with the
/// conflicted file ([`write_conflicted`]).
fn keyless(sides: &[(Vault4, check::Header); 3], target: &Path) -> Result<Outcome, String> {
    let [(b, _), (o, _), (t, _)] = sides;
    if o.to_bytes().len() as u64 > super::WRITE_LIMIT {
        return Err(format!(
            "ours is larger than the {} MiB that murk reads from git history; merge again with a key",
            super::WRITE_LIMIT >> 20
        ));
    }
    let view = t.signed_message();
    if view == b.signed_message() || view == o.signed_message() {
        return Ok(Outcome::Kept {
            clean: true,
            lines: Vec::new(),
        });
    }
    let mut lines = vec![
        "theirs changed the post-quantum vault, which only a merge with a key can combine: every change is signed and sealed by a member".to_string(),
    ];
    lines.extend(write_conflicted(sides, target, "merge again with a key")?);
    lines.push(
        "to finish: set MURK_KEY or MURK_KEY_FILE to a member's post-quantum key, abort the merge (git merge --abort) and run it again".into(),
    );
    Ok(Outcome::Kept {
        clean: false,
        lines,
    })
}

/// Three-way pick by ciphertext of one slot: theirs' change when ours kept
/// the base's and `fits` takes theirs' blob, else ours'. A change of
/// theirs that is not picked is pushed to `lost` as `what`.
fn slot<'a>(
    b: Option<&'a String>,
    o: Option<&'a String>,
    t: Option<&'a String>,
    fits: impl Fn(&str) -> bool,
    lost: &mut Vec<String>,
    what: impl FnOnce() -> String,
) -> Option<&'a String> {
    let picked = if o == b && t != b && t.is_none_or(|t| fits(t)) {
        t
    } else {
        o
    };
    if t != b && picked != t {
        lost.push(what());
    }
    picked
}

/// The conflicted file of a 4.0 merge (SPEC.md, Conflicted files): ours with
/// the changes of theirs that merge by ciphertext and fit ours' envelopes
/// (a sealed value under ours' current epoch of its audience, a direct
/// seal, a schema entry ours kept), ours' header, envelopes, meta and
/// signature. It signs nothing: when anything of theirs got through, ours'
/// signature does not verify over it and it does not load. When nothing
/// did, the working file stays ours, byte for byte, and loads as ours.
/// Returns what to tell the user. A file over the write limit is not
/// written: the working file stays ours.
#[allow(clippy::many_single_char_names, clippy::too_many_lines)] // b, o, t: base, ours and theirs, in each three-way step
fn write_conflicted(
    sides: &[(Vault4, check::Header); 3],
    target: &Path,
    too_big: &str,
) -> Result<Vec<String>, String> {
    let [(b, _), (o, _), (t, _)] = sides;
    let mut body = o.body.clone();
    let epoch_of = |aud: &Aud| raw_epoch(o, aud).map(str::to_string);
    let under = |aud: Aud| {
        let want = epoch_of(&aud);
        move |blob: &str| {
            STANDARD
                .decode(blob)
                .ok()
                .and_then(|x| super::seal::blob_epoch(&x))
                .map(|e| super::seal::hex(&e))
                == want
        }
    };
    let names: BTreeSet<&String> = [b, o, t]
        .iter()
        .flat_map(|v| v.body.secrets.keys())
        .collect();
    let mut secrets = BTreeMap::new();
    let mut lost: Vec<String> = Vec::new();
    for name in names {
        let get = |v: &'_ Vault4| v.body.secrets.get(name).cloned().unwrap_or_default();
        let (eb, eo, et) = (get(b), get(o), get(t));
        let opt = |s: &String| Some(s).filter(|s| !s.is_empty()).cloned();
        let mut e = SecretEntry {
            shared: slot(
                opt(&eb.shared).as_ref(),
                opt(&eo.shared).as_ref(),
                opt(&et.shared).as_ref(),
                under(Aud::Shared),
                &mut lost,
                || format!("secrets.{} (shared)", show(name)),
            )
            .cloned()
            .unwrap_or_default(),
            ..SecretEntry::default()
        };
        let gs: BTreeSet<&String> = eb
            .grouped
            .keys()
            .chain(eo.grouped.keys())
            .chain(et.grouped.keys())
            .collect();
        for g in gs {
            if !o.body.envelopes.groups.contains_key(g) {
                continue;
            }
            if let Some(x) = slot(
                eb.grouped.get(g),
                eo.grouped.get(g),
                et.grouped.get(g),
                under(Aud::Group(g.clone())),
                &mut lost,
                || format!("secrets.{} (group {})", show(name), show(g)),
            ) {
                e.grouped.insert(g.clone(), x.clone());
            }
        }
        let ks: BTreeSet<&String> = eb
            .private
            .keys()
            .chain(eo.private.keys())
            .chain(et.private.keys())
            .collect();
        for k in ks {
            if let Some(x) = slot(
                eb.private.get(k),
                eo.private.get(k),
                et.private.get(k),
                |_| true,
                &mut lost,
                || format!("secrets.{} (private {k})", show(name)),
            ) {
                e.private.insert(k.clone(), x.clone());
            }
        }
        if !(e.shared.is_empty() && e.grouped.is_empty() && e.private.is_empty()) {
            secrets.insert(name.clone(), e);
        }
    }
    body.secrets = secrets;
    let ks: BTreeSet<&String> = [b, o, t]
        .iter()
        .flat_map(|v| v.body.schema.keys())
        .collect();
    let mut schema = BTreeMap::new();
    for k in ks {
        let (x, y, z) = (
            b.body.schema.get(k),
            o.body.schema.get(k),
            t.body.schema.get(k),
        );
        // A schema entry goes with its value: theirs' removal of a key does
        // not go through while the file still holds a value of it.
        let kept = if y == x { z } else { y };
        if let Some(e) = kept.or_else(|| y.filter(|_| body.secrets.contains_key(k))) {
            schema.insert(k.clone(), e.clone());
        }
    }
    body.schema = schema;
    let mut lines: Vec<String> = lost
        .into_iter()
        .map(|what| {
            format!(
                "{what}: theirs changed it, and the conflicted file keeps ours' (theirs' does not fit ours' envelopes, or ours changed it too); {RECOVER}"
            )
        })
        .collect();
    if body == o.body {
        lines.push(
            "nothing of theirs merged: the working file is still ours, unchanged, and theirs was NOT merged".into(),
        );
        return Ok(lines);
    }
    let file = Vault4 {
        body,
        sig: o.sig.clone(),
    };
    let bytes = file.to_bytes();
    if bytes.len() as u64 > super::WRITE_LIMIT {
        lines.push(format!(
            "the conflicted file would be larger than the {} MiB that murk reads from git history, so it was not written: the working file is still ours; {too_big}",
            super::WRITE_LIMIT >> 20
        ));
        return Ok(lines);
    }
    std::fs::write(target, bytes).map_err(|e| format!("writing {}: {e}", target.display()))?;
    lines.push(
        "the working file holds ours with the changes of theirs that merged; it carries ours' signature, so it does not load: do not commit it as it is".into(),
    );
    Ok(lines)
}

/// One merge input opened with the merging key.
struct Side<'a> {
    name: &'static str,
    v: &'a Vault4,
    h: &'a check::Header,
    meta: Meta4,
    keys: BTreeMap<Aud, AudienceKey>,
}

impl Side<'_> {
    /// Members of `shared` as recipient fingerprints.
    fn members(&self) -> BTreeSet<String> {
        self.h.shared.iter().map(fp_text).collect()
    }

    fn epoch(&self, aud: &Aud) -> Option<&str> {
        raw_epoch(self.v, aud)
    }

    fn envelope(&self, aud: &Aud) -> Option<&format::Envelope> {
        match aud {
            Aud::Shared => Some(&self.v.body.envelopes.shared),
            Aud::Group(g) => self.v.body.envelopes.groups.get(g),
            Aud::Private(_) => None,
        }
    }

    fn audience(&self, aud: &Aud) -> Option<BTreeSet<String>> {
        match aud {
            Aud::Shared => Some(self.members()),
            Aud::Group(g) => self.meta.groups.get(g).cloned(),
            Aud::Private(_) => None,
        }
    }

    /// The ciphertext of `name` in audience `aud`.
    fn blob(&self, aud: &Aud, name: &str) -> Option<&String> {
        raw_blob(self.v, aud, name)
    }

    /// The plaintext of `name` in `aud`, when this side's key for it is
    /// held. `Err(())` when the key is not held.
    fn plain(&self, aud: &Aud, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, ()> {
        let Some(blob) = self.blob(aud, name) else {
            return Ok(None);
        };
        let key = self.keys.get(aud).ok_or(())?;
        key.open(&self.v.vault_id(), &Slot::Secret(name), &b64d(blob))
            .map(Some)
            .map_err(|_| ())
    }
}

/// The epoch of `aud` in `v`, read without a key.
fn raw_epoch<'a>(v: &'a Vault4, aud: &Aud) -> Option<&'a str> {
    match aud {
        Aud::Shared => Some(&v.body.envelopes.shared.epoch),
        Aud::Group(g) => v.body.envelopes.groups.get(g).map(|e| e.epoch.as_str()),
        Aud::Private(_) => None,
    }
}

/// The ciphertext of `name` in audience `aud` of `v`, read without a key.
fn raw_blob<'a>(v: &'a Vault4, aud: &Aud, name: &str) -> Option<&'a String> {
    let e = v.body.secrets.get(name)?;
    match aud {
        Aud::Shared => Some(&e.shared).filter(|s| !s.is_empty()),
        Aud::Group(g) => e.grouped.get(g),
        Aud::Private(_) => None,
    }
}

/// The validated meta of `v` and its groups, opened with its `shared` key.
fn side_meta(
    name: &str,
    v: &Vault4,
    h: &check::Header,
    shared: &AudienceKey,
) -> Result<(Meta4, check::Groups), String> {
    let meta_plain = shared
        .open(&v.vault_id(), &Slot::Meta, &b64d(&v.body.meta))
        .map_err(|e| format!("{name}: the meta {e}: {}", check::TAMPERED))?;
    let meta = format::parse_meta(&meta_plain).map_err(|e| format!("{name}: {e}"))?;
    let groups = check::meta(v, h, &meta).map_err(|e| format!("{name}: {e}"))?;
    Ok((meta, groups))
}

/// The groups of the common ancestor `v`, read from its validated meta with
/// the merging key's `shared` key alone, so that no group envelope decides
/// whether they are read. Empty when the key cannot open the meta.
fn ancestor_groups(v: &Vault4, h: &check::Header, me: &Member) -> registry::GroupMap {
    let shared = AudienceKey::unwrap(
        &me.seed.identity(),
        &v.vault_id(),
        Aud::Shared,
        super::seal::unhex16(&v.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    );
    match shared {
        Ok(Some(k)) => side_meta("base", v, h, &k)
            .map(|(m, _)| m.groups)
            .unwrap_or_default(),
        _ => registry::GroupMap::new(),
    }
}

/// Open a side with the merging key: its meta (with the `shared` key) and
/// the keys of the groups the key is a member of.
fn open_side<'a>(
    name: &'static str,
    v: &'a Vault4,
    h: &'a check::Header,
    me: &Member,
) -> Result<Side<'a>, String> {
    let id = v.vault_id();
    let ident = me.seed.identity();
    let shared = super::unwrap_shared(v, h, &ident)
        .map_err(|e| format!("{name}: {e}"))?
        .ok_or_else(|| format!("{name}: your key is not a member of this revision"))?;
    let (meta, groups) = side_meta(name, v, h, &shared)?;
    let mut keys = BTreeMap::from([(Aud::Shared, shared)]);
    for (g, members) in &groups {
        if !members.contains(&me.fp) {
            continue;
        }
        let env = &v.body.envelopes.groups[g];
        let aud = Aud::Group(g.clone());
        if let Some(k) = AudienceKey::unwrap(
            &ident,
            &id,
            aud.clone(),
            super::seal::unhex16(&env.epoch).expect("checked"),
            &b64d(&env.wrap),
            members.clone(),
        )
        .map_err(|e| {
            format!(
                "{name}: the envelope of group {} {e}: {}",
                show(g),
                check::TAMPERED
            )
        })? {
            keys.insert(aud, k);
        }
    }
    Ok(Side {
        name,
        v,
        h,
        meta,
        keys,
    })
}

/// Whether the owner's private value in `blob` was written with its key
/// (V2): `None` for no value. Each distinct blob is opened once.
fn own_valid<'a>(
    judged: &mut BTreeMap<&'a String, bool>,
    blob: Option<&'a String>,
    own: &impl Fn(&str) -> bool,
) -> Option<bool> {
    let blob = blob?;
    Some(*judged.entry(blob).or_insert_with(|| own(blob)))
}

/// A three-way pick of equal-comparable values: the side that changed.
/// `None` when both changed differently.
fn pick<T: PartialEq + Clone>(b: &T, o: &T, t: &T) -> Option<T> {
    if o == t || t == b {
        Some(o.clone())
    } else if o == b {
        Some(t.clone())
    } else {
        None
    }
}

/// The recovery a conflict names (SPEC.md, Conflicted files).
const RECOVER: &str = "check out that side, read the value, and `murk add` it again after the merge; when that side lists or was signed by a key this machine recorded as removed, read it with `murk salvage`";

/// What the merge works out before it signs: the body and meta of the
/// result, the members it removes, and the conflicts.
struct Merged {
    body: format::Body,
    meta: Meta4,
    shared: BTreeSet<[u8; 32]>,
    groups: check::Groups,
    dropped: BTreeSet<String>,
    /// The input (1 ours, 2 theirs) each audience value of the result
    /// comes from, by audience label and name, before any re-seal.
    sources: BTreeMap<(String, String), usize>,
    /// The grants the agent policy cut, to report once the file is written.
    cut: Vec<crate::save::PolicyCut>,
}

/// Judge the inputs against `records` (rules 3, 4 and 10, and the side
/// checks of SPEC.md Keyed merge that "The rules of Merge apply" imports):
/// each side's signer counts here and is not removed, the ancestor is an
/// authority (its signer counts too), a side that lists a removed key is
/// accepted only when the ancestor lists it too, a side that changed the
/// vault is numbered above the ancestor, no side is more than
/// [`MAX_GENERATION_STEP`] above the higher of this machine's overall mark
/// and the ancestor's generation, and each side is the vault
/// `MURK_EXPECTED_VAULT` names.
fn judge_inputs(
    sides: &[(Vault4, check::Header); 3],
    me: &Member,
    records: Option<&PqTrust>,
    env: Option<&BTreeMap<String, String>>,
) -> Result<(), String> {
    let names = ["base", "ours", "theirs"];
    // Each side's signer is judged with the entries this machine believes
    // under the common ancestor's groups too (Registry entries: a merge judges
    // each side under the authority ancestor's groups), so an entry that
    // stopped counting at the ancestor makes no side count. An ancestor the
    // merging key cannot open adds no groups.
    let base_groups = ancestor_groups(&sides[0].0, &sides[0].1, me);
    for i in [1, 2] {
        let (v, h) = &sides[i];
        judge_signer(v, h, me, records, env, Path::new(names[i]), &base_groups)
            .map_err(|e| format!("{} is refused: {e}", names[i]))?;
    }
    let (bv, bh) = &sides[0];
    judge_signer(bv, bh, me, records, env, Path::new("base"), &registry::GroupMap::new()).map_err(|e| {
        format!(
            "the common ancestor is not an authority on what changed ({e}). Keep the branch that holds the revoke, `murk salvage` the other revision, and add its values again with the `murk add` command it prints"
        )
    })?;
    if let Some(r) = records {
        for i in [1, 2] {
            let h = &sides[i].1;
            for (_, f) in &h.recipients {
                let k = fp_text(f);
                if r.is_removed(&k) && !bh.lists(f) {
                    return Err(format!(
                        "{} lists {k}, which this machine recorded as removed from this vault, and the common ancestor does not",
                        names[i]
                    ));
                }
            }
        }
    }
    let base_generation = bv.body.generation;
    let mark = records.map_or(0, |r| r.generation).max(base_generation);
    let expected = crate::trust::env_expected_vault()?;
    for i in [1, 2] {
        let v = &sides[i].0;
        let found = v.body.generation;
        if found <= base_generation
            && (v.signed_message() != bv.signed_message() || v.sig != bv.sig)
        {
            return Err(format!(
                "{} is refused: rolled back: it changed the vault but its generation {found} is not above the common ancestor's {base_generation}",
                names[i]
            ));
        }
        if mark > 0 && found > mark.saturating_add(MAX_GENERATION_STEP) {
            return Err(format!(
                "{} is refused: its generation {found} jumps more than {MAX_GENERATION_STEP} past {mark}, the highest this machine accepted or the common ancestor's",
                names[i]
            ));
        }
        if let Some(m) = expected
            .as_ref()
            .and_then(|e| e.mismatch(&v.body.vault_id, found))
        {
            return Err(format!("{} is refused: {}", names[i], m.message(names[i])));
        }
    }
    Ok(())
}

/// The sides' groups before the merge (rule 9 under Trust in a 4.0 vault).
/// With this machine's records, a side that gives a key the key of a group
/// this machine recorded its removal from is refused, unless the ancestor
/// gave it too (a branch forked before the removal); every other group
/// change is judged on the result ([`judge_merge_groups`]). With no records
/// (a fresh machine), each side's change from the ancestor's groups is
/// judged as a load judges a change, by the side's signer.
fn judge_side_groups(
    sides: &[(Vault4, check::Header); 3],
    records: Option<&PqTrust>,
    base_groups: Option<&registry::GroupMap>,
    side_groups: &[registry::GroupMap; 2],
    commits: &[BTreeMap<String, String>; 3],
    branch: Option<&str>,
) -> Result<(), String> {
    if let Some(r) = records {
        // A key under an epoch this machine accepted with another key, in
        // the ancestor or a side, is judged before the merge (rules 5, 9).
        let empty = registry::GroupMap::new();
        let inputs = [
            Input {
                name: "the common ancestor",
                signer: fp_text(&sides[0].1.signer),
                groups: base_groups,
                envelopes: &sides[0].0.body.envelopes,
                commits: &commits[0],
                generation: None,
                fork: None,
                accepted: false,
                makers: BTreeMap::new(),
            },
            Input::of(
                "ours",
                &sides[1].1,
                side_groups.first().unwrap_or(&empty),
                &sides[1].0.body.envelopes,
                &commits[1],
            ),
            Input::of(
                "theirs",
                &sides[2].1,
                side_groups.get(1).unwrap_or(&empty),
                &sides[2].0.body.envelopes,
                &commits[2],
            ),
        ];
        let mut listed = sides[1].1.listed();
        listed.extend(sides[2].1.listed());
        super::check_replaced_keys(
            r,
            &GroupRecords::of(r, branch),
            &inputs,
            &listed,
            Path::new("the merge"),
            "on this machine",
        )?;
    }
    for (i, name) in [(1, "ours"), (2, "theirs")] {
        let groups = &side_groups[i - 1];
        let refusal = match (records, base_groups) {
            (Some(r), _) => groups.iter().find_map(|(g, members)| {
                members
                    .iter()
                    .find(|k| {
                        r.is_group_removed(g, k)
                            && !base_groups
                                .is_some_and(|b| b.get(g).is_some_and(|m| m.contains(*k)))
                    })
                    .map(|k| super::group_removed_listed(Path::new(name), g, k))
            }),
            (None, Some(b)) => check_group_changes(
                &GroupRecords::ancestor(b),
                None,
                groups,
                &sides[i].0.body.envelopes,
                &commits[i],
                &KnownKeys::of(None, &[(&sides[0].0.body.envelopes, &commits[0])], None),
                &[Input::of(
                    name,
                    &sides[i].1,
                    groups,
                    &sides[i].0.body.envelopes,
                    &commits[i],
                )],
                None,
                &sides[i].1.listed(),
                Path::new(name),
                "in the common ancestor",
                None,
            )
            .err(),
            (None, None) => None,
        };
        if let Some(e) = refusal {
            return Err(format!("{name} is refused: {e}"));
        }
    }
    Ok(())
}

/// Rule 9 under Trust in a 4.0 vault, for a keyed merge: the result's
/// groups judged against this machine's records by the one group judgement
/// ([`check_group_changes`]), with the ancestor, ours and theirs as the
/// inputs that made its changes and the merging key as the maker of a key
/// no input holds. The ancestor gives no authority of its own: what it
/// changed is judged by its signer's membership as recorded here.
fn judge_merge_groups(
    r: &PqTrust,
    sides: &[(Vault4, check::Header); 3],
    base_groups: Option<&registry::GroupMap>,
    side_groups: &[registry::GroupMap; 2],
    commits: &[BTreeMap<String, String>; 3],
    result_groups: &registry::GroupMap,
    result_envelopes: &format::Envelopes,
    result_commits: &BTreeMap<String, String>,
    result_listed: &BTreeSet<String>,
    merger: &check::Header,
    branch: Option<&str>,
    ours_accepted: bool,
) -> Result<(), String> {
    // Each input numbered by its own signed generation (rule 10, The group
    // bound and V7); ours unchanged from the vault accepted at the branch's
    // mark is an accepted contribution, not judged by them.
    let inputs = [
        Input {
            name: "the common ancestor",
            signer: fp_text(&sides[0].1.signer),
            groups: base_groups,
            envelopes: &sides[0].0.body.envelopes,
            commits: &commits[0],
            generation: Some(sides[0].0.body.generation),
            fork: Some(sides[0].0.fork_fingerprint()),
            accepted: false,
            makers: BTreeMap::new(),
        },
        Input::of(
            "ours",
            &sides[1].1,
            &side_groups[0],
            &sides[1].0.body.envelopes,
            &commits[1],
        )
        .numbered(
            sides[1].0.body.generation,
            sides[1].0.fork_fingerprint(),
            ours_accepted,
        ),
        Input::of(
            "theirs",
            &sides[2].1,
            &side_groups[1],
            &sides[2].0.body.envelopes,
            &commits[2],
        )
        .numbered(
            sides[2].0.body.generation,
            sides[2].0.fork_fingerprint(),
            false,
        ),
    ];
    let merged = Input::of(
        "the merge",
        merger,
        result_groups,
        result_envelopes,
        result_commits,
    );
    check_group_changes(
        &GroupRecords::of(r, branch),
        Some((r, None)),
        result_groups,
        result_envelopes,
        result_commits,
        &KnownKeys::of(Some(r), &[], branch),
        &inputs,
        Some(&merged),
        result_listed,
        Path::new("the merged vault"),
        "on this machine",
        Some((r, branch)),
    )
}

/// The keyed merge (SPEC.md, Format 4.0 and Removed members in a 4.0
/// merge).
#[allow(clippy::too_many_lines, clippy::many_single_char_names)] // judge, merge, sign, judge the result, publish; b, o, t: base, ours and theirs
fn keyed(
    sides: &[(Vault4, check::Header); 3],
    ours_bytes: &[u8],
    me: &Member,
    vault_path: &str,
    target: &Path,
) -> Result<Outcome, String> {
    let path = Path::new(vault_path);
    let id = sides[1].0.body.vault_id.clone();
    let env = super::env_pairs()?;
    let env = env.as_ref();
    let mut conflicts: Vec<String> = Vec::new();
    // A vault of another id at a pinned path is merged only after `murk
    // trust` at a terminal (rule 7).
    pqtrust::identity_gate(vault_path, &id)?;
    // A keyed merge is a 4.0 write: with no home directory, a read-only pin
    // directory or `MURK_NO_SIGNER_PIN` it is refused before its inputs are
    // judged, with the cause and the fix (rule 7, Every 4.0 write takes the
    // lock).
    pqtrust::write_guard(vault_path)?;
    // A merge writes at the vault's place as a save does (rule 7): at a new
    // place that failed the lineage check, the place decision first.
    let records = pqtrust::read(vault_path, &id)?;
    let info = super::places::assess(
        path,
        ours_bytes,
        &sides[1].0,
        records.as_ref(),
        super::places::Cache::Write,
    );
    let cleared = place_for_write_at(
        path,
        &info,
        &id,
        "merge the vault",
        "the members and group members the merge removes, and the revoked agent grants it writes",
    )?;
    let at = pqtrust::At::Listing(&cleared);
    // Each attempt replaces it, so the one published is the one reported.
    let cut = std::cell::RefCell::new(Vec::new());
    let result = publish_locked(path, target, &id, "merge", at, false, |token| {
        if token.file.as_deref() != Some(ours_bytes) {
            return Err(format!(
                "{} changed while murk was merging, so murk did not overwrite it. Nothing was written.",
                target.display()
            ));
        }
        let records = token.records.as_ref();
        judge_inputs(sides, me, records, env)?;
        let opened = [
            open_side("base", &sides[0].0, &sides[0].1, me).ok(),
            Some(open_side("ours", &sides[1].0, &sides[1].1, me)?),
            Some(open_side("theirs", &sides[2].0, &sides[2].1, me)?),
        ];
        let [b, o, t] = &opened;
        let (o, t) = (o.as_ref().expect("opened"), t.as_ref().expect("opened"));
        let b = b.as_ref();
        let side_groups = [o.meta.groups.clone(), t.meta.groups.clone()];
        let base_groups = b.map(|base| base.meta.groups.clone());
        let commits = sides.each_ref().map(|s| key_commits(&s.0, me));
        let branch = super::branch_of(path);
        judge_side_groups(
            sides,
            records,
            base_groups.as_ref(),
            &side_groups,
            &commits,
            branch.as_deref(),
        )?;
        let mut found = Vec::new();
        let Some(m) = merge(b, o, t, &sides[0], me, records, &mut found)? else {
            conflicts = found;
            return Err(CONFLICT.into());
        };
        let generation =
            o.v.body
                .generation
                .max(t.v.body.generation)
                .max(records.map_or(0, |r| r.generation))
                + 1;
        if generation > json::MAX_UINT {
            return Err("this vault's counter is at its limit; it can no longer be saved or merged on this machine. Make a new vault with `murk init --pq`".into());
        }
        let Merged {
            mut body,
            meta,
            shared,
            groups,
            dropped,
            sources,
            cut: merged_cut,
        } = m;
        *cut.borrow_mut() = merged_cut;
        body.generation = generation;
        let mut file = Vault4 { body, sig: None };
        file.sign(&me.recipient_fp(), &me.seed.signing_key())?;
        let bytes = check_publish(&file, &meta)?;
        let result_commits = key_commits(&file, me);
        let epochs = epoch_records(&file.body.envelopes, &shared, &groups, &result_commits);
        let place = token.place.clone();
        // The result, judged as a load on this machine would judge it
        // (SPEC.md, Keyed merge, The result): never sign what this machine
        // would refuse.
        let tombstones = meta.revoked_grants.clone();
        let tomb_meta = super::Meta4 {
            revoked_grants: tombstones.clone(),
            ..super::Meta4::default()
        };
        let result_groups = meta.groups;
        let members_after: BTreeSet<String> = shared.iter().map(fp_text).collect();
        let removals = super::Removals::between(
            &dropped.union(&members_after).cloned().collect(),
            base_groups.as_ref().unwrap_or(&result_groups),
            &members_after,
            &result_groups,
        );
        let (base_groups_judged, side_groups_judged, commits_judged, branch_judged) = (
            base_groups.clone(),
            side_groups.clone(),
            commits.clone(),
            branch.clone(),
        );
        let judge_result = move |records: Option<&PqTrust>| -> Result<(), String> {
            let h = check::header(&file)?;
            // A side's key was judged with its side, and the ancestor's
            // with the ancestor.
            let also = [0, 1, 2].map(|i| (&sides[i].0.body.envelopes, &commits_judged[i]));
            let listed: BTreeSet<String> = h.recipients.iter().map(|(_, f)| fp_text(f)).collect();
            let ours_accepted =
                records.is_some_and(|r| values::accepted_at_mark(r, &place, &sides[1].0));
            judge_in(&file, &h, me, records, env, &place, path)
                .and_then(|()| {
                    // Rule 10: a result that holds a grant, or lists a key,
                    // this machine holds as revoked.
                    super::grant::check_tombstones(
                        &h,
                        &super::grant::tombstoned(&tomb_meta, records),
                        false,
                        path,
                    )
                    .map(drop)
                })
                .and_then(|()| {
                    records.map_or(Ok(()), |r| {
                        judge_merge_groups(
                            r,
                            sides,
                            base_groups_judged.as_ref(),
                            &side_groups_judged,
                            &commits_judged,
                            &result_groups,
                            &file.body.envelopes,
                            &result_commits,
                            &listed,
                            &h,
                            branch_judged.as_deref(),
                            ours_accepted,
                        )
                    })
                })
                .and_then(|()| {
                    // Rule 14, V5: each value the result takes, judged by its
                    // source blob before any re-seal, against the record.
                    let Some(r) = records else { return Ok(()) };
                    let input = |i: usize, groups| values::MergeInput {
                        v: &sides[i].0,
                        signer: fp_text(&sides[i].1.signer),
                        groups,
                    };
                    let inputs = [
                        input(0, base_groups_judged.as_ref()),
                        input(1, Some(&side_groups_judged[0])),
                        input(2, Some(&side_groups_judged[1])),
                    ];
                    match values::merge_findings(
                        r,
                        &GroupRecords::of(r, branch_judged.as_deref()),
                        &place,
                        &inputs,
                        &file.body.secrets,
                        &result_groups,
                        &sources,
                        &fp_text(&me.fp),
                        &listed,
                        ours_accepted,
                    )
                    .into_iter()
                    .next()
                    {
                        Some(refusal) => Err(refusal),
                        None => Ok(()),
                    }
                })
                .and_then(|()| {
                    // Every change traced to a member; the result is still
                    // signed by the merging key, which every machine judges
                    // as the signer of those changes.
                    records.map_or(Ok(()), |r| {
                        check_groups(
                            r,
                            &result_groups,
                            &file.body.envelopes,
                            &result_commits,
                            &also,
                            &h,
                            path,
                        )
                        .map_err(|e| {
                            format!(
                                "{e}. The merge carries a group change that a member of the group made, but the merged vault is signed by you, and you are not a member of that group on this machine, so machines that record the group would refuse it. Ask a member of the group to make this merge; or, when this machine already records the branch that made the change, load that branch first, so the merge no longer changes the group here"
                            )
                        })
                    })
                })
                .and_then(|()| records.map_or(Ok(()), |r| check_epochs(r, &epochs)))
                .map_err(|e| {
                    format!("the merged vault would be refused here, so murk wrote nothing: {e}")
                })
        };
        judge_result(records)?;
        Ok((
            bytes,
            move |txn: &mut pqtrust::Txn, rename: &mut dyn FnMut() -> Result<(), String>| {
                let records = (!txn.is_fresh()).then_some(&**txn);
                judge_inputs(sides, me, records, env)?;
                judge_side_groups(
                    sides,
                    records,
                    base_groups.as_ref(),
                    &side_groups,
                    &commits,
                    branch.as_deref(),
                )?;
                judge_result(records)?;
                if generation <= txn.generation {
                    return Err(super::RETRY.into());
                }
                // A merge writes no pin (SPEC.md, Merge, What must hold):
                // the next load records the result, its marks, epochs,
                // groups and pairs. It records only what must not wait for
                // that load: the members it removes, by rule 12's pending
                // protocol, the keys it takes out of a group, likewise, and
                // the revoked-grant ids it writes.
                let mut next = (**txn).clone();
                removals.record(&mut next, generation);
                for (k, ids) in &tombstones {
                    next.revoked_grants_seen
                        .entry(k.clone())
                        .or_default()
                        .extend(ids.iter().cloned());
                }
                // Before anything is published: a trust file this merge
                // would grow past the size murk reads is refused here (rule
                // 14, The trust file's size).
                txn.ensure_fits(&next)?;
                rename_with_pending(txn, &removals, generation, path, rename)?;
                **txn = next;
                Ok(())
            },
        ))
    });
    match result {
        Ok(()) => {
            // The driver runs at the top of the work tree and `%P` is
            // relative to it: name the vault file by its absolute path, so
            // the line runs from any folder.
            let shown = std::path::absolute(vault_path)
                .map_or_else(|_| vault_path.to_string(), |p| p.display().to_string());
            Ok(Outcome::Merged {
                policy_cut: crate::save::policy_cut_lines(&cut.into_inner(), &shown),
            })
        }
        Err(e) if e == CONFLICT => {
            conflicts.extend(write_conflicted(
                sides,
                target,
                "the merged vault would be over the limit too",
            )?);
            Ok(Outcome::Kept {
                clean: false,
                lines: conflicts,
            })
        }
        Err(e) => Err(e),
    }
}

/// How the keyed merge stops on a conflict: no error to report, nothing
/// written.
const CONFLICT: &str = "internal: the merge has conflicts";

/// One audience of the result: its envelope and the key that seals its
/// values, or `None` when its values are carried as they are (a group the
/// merging key cannot open, which only one side touched).
struct Target {
    envelope: format::Envelope,
    key: Option<AudienceKey>,
}

/// Merge the opened sides. `Ok(None)` with `conflicts` filled when the
/// merge has a conflict.
#[allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::single_match_else,
    clippy::manual_let_else
)] // one step per part of the vault, in order; b, o, t: base, ours and theirs
fn merge(
    b: Option<&Side<'_>>,
    o: &Side<'_>,
    t: &Side<'_>,
    base: &(Vault4, check::Header),
    me: &Member,
    records: Option<&PqTrust>,
    conflicts: &mut Vec<String>,
) -> Result<Option<Merged>, String> {
    let id = o.v.vault_id();
    let empty = Meta4::default();
    let b_meta = b.map_or(&empty, |b| &b.meta);
    let b_members: BTreeSet<String> = base.1.shared.iter().map(fp_text).collect();

    // ── Members ──
    let (mo, mt) = (o.members(), t.members());
    let members = match pick(&b_members, &mo, &mt) {
        Some(m) => m,
        None => {
            conflicts.push(
                "recipients: both sides changed who is a member of this vault, so the merge cannot take either; keep the branch that holds a revoke and redo the other side's changes on it".into(),
            );
            return Ok(None);
        }
    };
    if let Some(r) = records
        && let Some(k) = members.iter().find(|k| r.is_removed(k))
    {
        conflicts.push(format!(
            "recipients: the merged vault would list {k}, which this machine recorded as removed from this vault. Merge the branch that removed {k}, or re-add it on purpose with `murk circle authorize` or `murk trust --re-add {k}`"
        ));
        return Ok(None);
    }
    let dropped: BTreeSet<String> = b_members
        .iter()
        .chain(&mo)
        .chain(&mt)
        .filter(|k| !members.contains(*k))
        .cloned()
        .collect();

    // ── Schema and policy ──
    // Picked first: the agent policy cut of the grants judges them by the
    // merged policy and tags. Their conflicts are listed where they were.
    let mut rule_conflicts: Vec<String> = Vec::new();
    let bare = |e: Option<&SchemaEntry>| {
        e.map(|e| SchemaEntry {
            revoked_at: None,
            ..e.clone()
        })
    };
    let mut schema = BTreeMap::new();
    let snames: BTreeSet<&String> = [b.map(|b| b.v), Some(o.v), Some(t.v)]
        .into_iter()
        .flatten()
        .flat_map(|v| v.body.schema.keys())
        .collect();
    for k in snames {
        let (x, y, z) = (
            base.0.body.schema.get(k),
            o.v.body.schema.get(k),
            t.v.body.schema.get(k),
        );
        match pick(&bare(x), &bare(y), &bare(z)) {
            Some(Some(mut e)) => {
                e.revoked_at = y
                    .and_then(|e| e.revoked_at.clone())
                    .or_else(|| z.and_then(|e| e.revoked_at.clone()));
                schema.insert(k.clone(), e);
            }
            Some(None) => {}
            None => rule_conflicts.push(format!("schema.{}: changed on both sides", show(k))),
        }
    }
    let policy = match pick(&base.0.body.policy, &o.v.body.policy, &t.v.body.policy) {
        Some(p) => p,
        None => {
            rule_conflicts.push("policy: changed on both sides".into());
            None
        }
    };
    // The rules the cut judges by, when both picked cleanly.
    let rules_known = rule_conflicts.is_empty();
    let allowed = |k: &String| crate::policy::agent_key_allowed(policy.as_ref(), &schema, k);

    // ── Grants ──
    // Both sides' ids and this machine's, less the ids it re-admitted
    // (rule 11): the set the grant pick judges and the result writes.
    let mut union = o.meta.revoked_grants.clone();
    for (k, ids) in &t.meta.revoked_grants {
        union
            .entry(k.clone())
            .or_default()
            .extend(ids.iter().cloned());
    }
    let mut revoked_grants = super::revoked_set(&union, records);
    let mut grants = BTreeMap::new();
    // A grant record with only the scope keys the merged policy and tags
    // allow; `None` when none is left.
    let cut_record = |g: Option<&GrantRecord>| -> Option<GrantRecord> {
        let g = g?;
        let scope: Vec<String> = g.scope.iter().filter(|k| allowed(k)).cloned().collect();
        (!scope.is_empty()).then(|| GrantRecord { scope, ..g.clone() })
    };
    // Each grant the merge keeps or the cut removes, as an input holds it,
    // with its name.
    let mut picked_grants: Vec<(String, GrantRecord)> = Vec::new();
    // The keys of the grants the cut removes.
    let mut removed_by_cut: BTreeSet<String> = BTreeSet::new();
    // The grants whose record the cut decided: no input's three-way pick
    // gives it as it is.
    let mut decided_by_cut: BTreeSet<String> = BTreeSet::new();
    let names: BTreeSet<&String> = b_meta
        .grants
        .keys()
        .chain(o.meta.grants.keys())
        .chain(t.meta.grants.keys())
        .collect();
    for name in names {
        let (gb, go, gt) = (
            b_meta.grants.get(name),
            o.meta.grants.get(name),
            t.meta.grants.get(name),
        );
        // The record is decided first. A side's own cut and the other
        // side's change meet as one change when each input is cut alike.
        let raw = pick(&gb, &go, &gt);
        let picked = match raw {
            Some(g) => Some(g.cloned()),
            None if rules_known => pick(&cut_record(gb), &cut_record(go), &cut_record(gt)),
            None => None,
        };
        match picked {
            Some(Some(g)) if !revoked_grants.contains_key(&g.pubkey) => {
                // A grant that trusts a removed member is revoked with them.
                let trusts_removed = g.anchors.iter().any(|a| {
                    a.split_whitespace()
                        .nth(1)
                        .is_some_and(|k| dropped.contains(k))
                });
                if trusts_removed {
                    continue;
                }
                let kept = if rules_known {
                    cut_record(Some(&g))
                } else {
                    Some(g.clone())
                };
                // The cut decided the record when no input's pick gives it,
                // or when the change the sides made is the cut itself (each
                // changed side holds the ancestor's record, cut).
                let is_cut_of_base = rules_known
                    && kept.is_some()
                    && gb.is_some_and(|gb| kept.as_ref() != Some(gb))
                    && kept == cut_record(gb);
                if raw.flatten() != kept.as_ref() || is_cut_of_base {
                    decided_by_cut.insert(name.clone());
                }
                match kept {
                    Some(kept) => {
                        grants.insert(name.clone(), kept);
                    }
                    // Left with no key: removed, with a revocation id, as a
                    // save removes it.
                    None => {
                        removed_by_cut.insert(g.pubkey.clone());
                        revoked_grants.entry(g.pubkey.clone()).or_insert_with(|| {
                            BTreeSet::from([super::seal::hex(&super::seal::os_random::<16>())])
                        });
                    }
                }
                // The way back names the record as an input holds it.
                let recorded = raw
                    .flatten()
                    .or_else(|| {
                        [go, gt, gb]
                            .into_iter()
                            .flatten()
                            .find(|x| cut_record(Some(x)).as_ref() == Some(&g))
                    })
                    .cloned()
                    .unwrap_or(g);
                picked_grants.push((name.clone(), recorded));
            }
            Some(_) => {}
            None => conflicts.push(format!(
                "grants.{}: both sides changed this agent grant",
                show(name)
            )),
        }
    }
    // A grant key that an input holds and the merge does not keep, whose
    // record the merged rules cut to nothing (a renewal the other side's
    // policy shuts out, say), goes as the cut removes a grant: with its
    // copies and record on every input, without a conflict, and with a
    // revocation id.
    if rules_known {
        let kept_keys: BTreeSet<&String> = grants.values().map(|g| &g.pubkey).collect();
        for meta in [Some(&o.meta), Some(&t.meta), b.map(|b| &b.meta)]
            .into_iter()
            .flatten()
        {
            for (name, g) in &meta.grants {
                if kept_keys.contains(&g.pubkey)
                    || removed_by_cut.contains(&g.pubkey)
                    || cut_record(Some(g)).is_some()
                {
                    continue;
                }
                removed_by_cut.insert(g.pubkey.clone());
                revoked_grants.entry(g.pubkey.clone()).or_insert_with(|| {
                    BTreeSet::from([super::seal::hex(&super::seal::os_random::<16>())])
                });
                picked_grants.push((name.clone(), g.clone()));
            }
        }
    }
    let grant_keys: BTreeSet<String> = grants.values().map(|g| g.pubkey.clone()).collect();
    // Each kept grant's scope, by its key: a copy of any other key is never
    // picked.
    let grant_scope: BTreeMap<&String, &Vec<String>> =
        grants.values().map(|g| (&g.pubkey, &g.scope)).collect();

    // ── Groups ──
    let mut groups_meta: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let gnames: BTreeSet<&String> = b_meta
        .groups
        .keys()
        .chain(o.meta.groups.keys())
        .chain(t.meta.groups.keys())
        .collect();
    for g in gnames {
        let (gb, go, gt) = (
            b_meta.groups.get(g),
            o.meta.groups.get(g),
            t.meta.groups.get(g),
        );
        if gb.is_none() && go.is_some() && gt.is_some() {
            conflicts.push(format!(
                "groups.{}: both sides created this group independently",
                show(g)
            ));
            continue;
        }
        let changed = |x: Option<&BTreeSet<String>>| x != gb;
        let merged = match (gb, go, gt) {
            (_, Some(x), Some(y)) if x == y => Some(x.clone()),
            (Some(b), Some(x), Some(y)) => {
                if changed(go) && changed(gt) && b.iter().any(|k| dropped.contains(k)) {
                    conflicts.push(format!(
                        "groups.{}: one side changed this group while the other removed one of its members from the vault",
                        show(g)
                    ));
                    continue;
                }
                // Members kept on both sides, and those either side added.
                Some(
                    x.iter()
                        .filter(|k| y.contains(*k) || !b.contains(*k))
                        .chain(y.iter().filter(|k| !b.contains(*k)))
                        .cloned()
                        .collect(),
                )
            }
            (Some(_), None, Some(_)) | (Some(_), Some(_), None) if changed(go) && changed(gt) => {
                conflicts.push(format!(
                    "groups.{}: one side deleted this group and the other changed its members",
                    show(g)
                ));
                continue;
            }
            (Some(_), _, _) => None,
            (None, x, y) => x.or(y).cloned(),
        };
        if let Some(m) = merged {
            if let Some(k) = m.iter().find(|k| !members.contains(*k)) {
                conflicts.push(format!(
                    "groups.{}: one side changed this group while the other removed {k} from the vault",
                    show(g)
                ));
                continue;
            }
            groups_meta.insert(g.clone(), m);
        }
    }
    if !conflicts.is_empty() {
        return Ok(None);
    }

    // ── Audiences ──
    let all =
        |set: &BTreeSet<String>| -> BTreeSet<[u8; 32]> { set.iter().map(|k| fp_of(k)).collect() };
    let shared_fps = all(&members);
    let mut groups: check::Groups = BTreeMap::new();
    for (g, m) in &groups_meta {
        groups.insert(g.clone(), all(m));
    }
    // Recipients, in ours' order with theirs' additions after.
    let mut recipients: Vec<age::pq::Recipient> = Vec::new();
    for (r, f) in o.h.recipients.iter().chain(t.h.recipients.iter()) {
        let k = fp_text(f);
        if (members.contains(&k) || grant_keys.contains(&k)) && !recipients.contains(r) {
            recipients.push(r.clone());
        }
    }
    let to = |set: &BTreeSet<[u8; 32]>| -> Vec<age::pq::Recipient> {
        recipients
            .iter()
            .filter(|r| set.contains(crate::pq::recipient_fingerprint(r).as_bytes()))
            .cloned()
            .collect()
    };
    let mut auds = vec![Aud::Shared];
    auds.extend(groups_meta.keys().map(|g| Aud::Group(g.clone())));
    let mut targets: BTreeMap<Aud, Target> = BTreeMap::new();
    let mut revoked_now: BTreeSet<String> = BTreeSet::new();
    let mut values: BTreeMap<(Aud, String), String> = BTreeMap::new();
    // Which input each value of the result comes from, before any re-seal:
    // 1 ours, 2 theirs (rule 14, V5 judges that source blob).
    let mut sources: BTreeMap<(String, String), usize> = BTreeMap::new();
    let index = |s: &Side<'_>| if std::ptr::eq(s, o) { 1 } else { 2 };
    let names: BTreeSet<String> = [b.map(|b| b.v), Some(o.v), Some(t.v)]
        .into_iter()
        .flatten()
        .flat_map(|v| v.body.secrets.keys().cloned())
        .collect();
    for aud in &auds {
        let want: BTreeSet<String> = match aud {
            Aud::Shared => members.clone(),
            Aud::Group(g) => groups_meta[g].clone(),
            Aud::Private(_) => unreachable!(),
        };
        let want_fps = all(&want);
        let eb = raw_epoch(&base.0, aud);
        let (eo, et) = (o.epoch(aud), t.epoch(aud));
        let (ao, at) = (o.audience(aud), t.audience(aud));
        let ab = b.and_then(|b| b.audience(aud));
        // Which side's envelope stands, if one does.
        let rotated_o = eo.is_some() && eo != eb;
        let rotated_t = et.is_some() && et != eb;
        let carry_from: Option<&Side<'_>> = match (eo, et) {
            (Some(x), Some(y)) if x == y => Some(o),
            (Some(_), None) => Some(o),
            (None, Some(_)) => Some(t),
            _ if rotated_o && !rotated_t => Some(o),
            _ if rotated_t && !rotated_o => Some(t),
            _ => None,
        };
        let label = aud.label();
        match carry_from {
            Some(s) => {
                let other = if std::ptr::eq(s, o) { t } else { o };
                if s.audience(aud).as_ref() != Some(&want) {
                    conflicts.push(format!(
                        "{label}: the merged members of this audience differ from {}'s, and only one side rotated it",
                        s.name
                    ));
                    continue;
                }
                // The values of the side that stands, and the other side's
                // changes re-sealed under its epoch.
                let removed_from = ab
                    .as_ref()
                    .is_some_and(|ab| ab.iter().any(|k| !want.contains(k)))
                    || other
                        .audience(aud)
                        .is_some_and(|a| a.iter().any(|k| !want.contains(k)));
                let same_epoch = other.epoch(aud) == s.epoch(aud);
                for name in &names {
                    let bb = raw_blob(&base.0, aud, name);
                    let sb = s.blob(aud, name);
                    let ob = other.blob(aud, name);
                    let other_changed = if same_epoch {
                        ob != sb && ob != bb
                    } else {
                        ob != bb
                    };
                    if !other_changed {
                        if let Some(blob) = sb {
                            values.insert((aud.clone(), name.clone()), blob.clone());
                            sources.insert((aud.label(), name.clone()), index(s));
                        }
                        continue;
                    }
                    if same_epoch {
                        // One epoch: a value merges by ciphertext.
                        if sb == bb {
                            if let Some(blob) = ob {
                                values.insert((aud.clone(), name.clone()), blob.clone());
                                sources.insert((aud.label(), name.clone()), index(other));
                            }
                        } else {
                            conflicts.push(format!(
                                "secrets.{} ({label}): changed on both sides; {RECOVER}",
                                show(name)
                            ));
                        }
                        continue;
                    }
                    // The other side changed it under the old epoch: compare
                    // by plaintext and seal it again under the standing one.
                    let (Some(bs), Ok(sp), Ok(op)) =
                        (b, s.plain(aud, name), other.plain(aud, name))
                    else {
                        conflicts.push(format!(
                            "secrets.{} ({label}): {} changed it under an epoch this key cannot re-seal; {RECOVER}",
                            show(name),
                            other.name
                        ));
                        continue;
                    };
                    let Ok(bp) = bs.plain(aud, name) else {
                        conflicts.push(format!(
                            "secrets.{} ({label}): this key cannot open the ancestor's epoch to compare it; {RECOVER}",
                            show(name)
                        ));
                        continue;
                    };
                    if sp != bp {
                        conflicts.push(format!(
                            "secrets.{} ({label}): changed on both sides; {RECOVER}",
                            show(name)
                        ));
                        continue;
                    }
                    let Some(key) = s.keys.get(aud) else {
                        conflicts.push(format!(
                            "secrets.{} ({label}): this key cannot re-seal it under {}'s epoch; {RECOVER}",
                            show(name),
                            s.name
                        ));
                        continue;
                    };
                    if let Some(op) = op {
                        let blob = key.seal(&id, &Slot::Secret(name), &op);
                        values.insert((aud.clone(), name.clone()), STANDARD.encode(blob));
                        sources.insert((aud.label(), name.clone()), index(other));
                        if removed_from {
                            revoked_now.insert(name.clone());
                        }
                    }
                }
                targets.insert(
                    aud.clone(),
                    Target {
                        envelope: s.envelope(aud).expect("the side holds it").clone(),
                        key: None,
                    },
                );
            }
            None => {
                // Both sides rotated: a fresh key for the merged members, made
                // only by a member who opens every epoch involved.
                let opens = |s: Option<&Side<'_>>| {
                    s.is_none_or(|s| s.epoch(aud).is_none() || s.keys.contains_key(aud))
                };
                if !want_fps.contains(&me.fp)
                    || !opens(b)
                    || !opens(Some(o))
                    || !opens(Some(t))
                    || b.is_none()
                {
                    conflicts.push(format!(
                        "{label}: both sides rotated this audience, and only a member of the merged audience who opens the ancestor's and both sides' epochs can give it a new key"
                    ));
                    continue;
                }
                let key = AudienceKey::generate(aud.clone(), want_fps.clone(), &me.fp)?;
                let wrap = key.wrap(&id, &to(&want_fps), &me.fp)?;
                let envelope = format::Envelope {
                    epoch: super::seal::hex(key.epoch()),
                    wrap: STANDARD.encode(wrap),
                };
                let held_more = |a: Option<BTreeSet<String>>| {
                    a.is_some_and(|a| a.iter().any(|k| !want.contains(k)))
                };
                for name in &names {
                    let plains = (
                        b.map_or(Ok(None), |b| b.plain(aud, name)),
                        o.plain(aud, name),
                        t.plain(aud, name),
                    );
                    let (Ok(bp), Ok(op), Ok(tp)) = plains else {
                        conflicts.push(format!(
                            "secrets.{} ({label}): this key cannot open it on every side; {RECOVER}",
                            show(name)
                        ));
                        continue;
                    };
                    let Some(v) = pick(&bp, &op, &tp) else {
                        conflicts.push(format!(
                            "secrets.{} ({label}): changed on both sides; {RECOVER}",
                            show(name)
                        ));
                        continue;
                    };
                    if let Some(v) = v {
                        let blob = key.seal(&id, &Slot::Secret(name), &v);
                        values.insert((aud.clone(), name.clone()), STANDARD.encode(blob));
                        let from_o = op.as_ref() == Some(&v);
                        sources.insert((aud.label(), name.clone()), if from_o { 1 } else { 2 });
                        if (from_o && held_more(ao.clone())) || (!from_o && held_more(at.clone())) {
                            revoked_now.insert(name.clone());
                        }
                    }
                }
                targets.insert(
                    aud.clone(),
                    Target {
                        envelope,
                        key: Some(key),
                    },
                );
            }
        }
    }
    // A group the merge deletes: the side that kept it must not have
    // changed its values.
    for g in b_meta
        .groups
        .keys()
        .chain(o.meta.groups.keys())
        .chain(t.meta.groups.keys())
    {
        if groups_meta.contains_key(g) {
            continue;
        }
        let aud = Aud::Group(g.clone());
        for name in &names {
            let bb = raw_blob(&base.0, &aud, name);
            for s in [o, t] {
                if s.blob(&aud, name).is_some() && s.blob(&aud, name) != bb {
                    conflicts.push(format!(
                        "secrets.{} (group:{}): {} changed it in a group the merge deletes; {RECOVER}",
                        show(name),
                        g,
                        s.name
                    ));
                }
            }
        }
    }

    // ── Private values and grant records: direct seals, by ciphertext ──
    let keep_private = |k: &String| members.contains(k) || grant_keys.contains(k);
    let mut private: BTreeMap<(String, String), String> = BTreeMap::new();
    let me_text = fp_text(&me.fp);
    let ident = me.seed.identity();
    let owner_key = me.seed.owner_key();
    for name in &names {
        let get = |s: Option<&Side<'_>>| -> BTreeMap<String, String> {
            s.and_then(|s| s.v.body.secrets.get(name))
                .map(|e| e.private.clone())
                .unwrap_or_default()
        };
        let (pb, po, pt) = (get(b), get(Some(o)), get(Some(t)));
        let ks: BTreeSet<&String> = pb.keys().chain(po.keys()).chain(pt.keys()).collect();
        for k in ks {
            let (x, y, z) = (pb.get(k), po.get(k), pt.get(k));
            // A copy of a key outside the merged scope of its grant, or of a
            // grant the cut removes, goes on every input, without a conflict.
            if removed_by_cut.contains(k)
                || grant_scope
                    .get(k)
                    .is_some_and(|scope| !scope.contains(name))
            {
                continue;
            }
            if !keep_private(k) {
                if y != x && y.is_some() || z != x && z.is_some() {
                    conflicts.push(format!(
                        "secrets.{} (private {k}): changed on a side for a key the merged vault no longer holds; {RECOVER}",
                        show(name)
                    ));
                }
                continue;
            }
            // The merging key's own private value is judged as its owner
            // reads it (V2): a value another key wrote is no value to merge.
            if *k == me_text {
                let mut judged = BTreeMap::new();
                let own = |blob: &str| {
                    let open = seal::open_own(&ident, &owner_key, &id, &me.fp, name, &b64d(blob));
                    matches!(open, Ok(Some(seal::Own::Value(_))))
                };
                let mut valid = |blob| own_valid(&mut judged, blob, &own);
                let (vy, vz) = (valid(y), valid(z));
                if vy == Some(false) || vz == Some(false) {
                    conflicts.push(format!(
                        "secrets.{} (private {k}): your private value on {} was not written with your key, so the merge cannot keep it; replace it on that side with `murk add {} --group me`, then merge again",
                        show(name),
                        match (vy, vz) {
                            (Some(false), Some(false)) => "both sides",
                            (Some(false), _) => "ours",
                            _ => "theirs",
                        },
                        show(name)
                    ));
                    continue;
                }
                if valid(x) == Some(false) {
                    // The ancestor is no evidence of absence: a side's
                    // removal does not agree with a side's repair.
                    if y == z {
                        if let Some(v) = y {
                            private.insert((name.clone(), k.clone()), v.clone());
                        }
                    } else {
                        conflicts.push(format!(
                            "secrets.{} (private {k}): the common ancestor's private value was not written with your key, and ours and theirs differ; replace it with `murk add {} --group me` on one side, then merge again",
                            show(name),
                            show(name)
                        ));
                    }
                    continue;
                }
            }
            match pick(&x, &y, &z) {
                Some(Some(v)) => {
                    private.insert((name.clone(), k.clone()), v.clone());
                }
                Some(None) => {}
                None => conflicts.push(format!(
                    "secrets.{} (private {k}): changed on both sides; {RECOVER}",
                    show(name)
                )),
            }
        }
    }
    let mut agents = BTreeMap::new();
    let aks: BTreeSet<&String> = [b.map(|b| b.v), Some(o.v), Some(t.v)]
        .into_iter()
        .flatten()
        .flat_map(|v| v.body.agents.keys())
        .collect();
    for k in aks {
        let (x, y, z) = (
            base.0.body.agents.get(k),
            o.v.body.agents.get(k),
            t.v.body.agents.get(k),
        );
        if removed_by_cut.contains(k) {
            continue;
        }
        if !grant_keys.contains(k) {
            // A side whose change to a grant the merge drops is the cut of
            // the ancestor's record changed nothing the merge loses.
            let record_of = |m: &Meta4| m.grants.values().find(|g| g.pubkey == *k).cloned();
            let base = record_of(b_meta);
            let base_cut = rules_known
                .then(|| cut_record(base.as_ref()))
                .flatten()
                .filter(|c| Some(c) != base.as_ref());
            let cut_only = |s: &Side<'_>| base_cut.is_some() && record_of(&s.meta) == base_cut;
            let y = y.filter(|_| !cut_only(o));
            let z = z.filter(|_| !cut_only(t));
            if y != x && y.is_some() || z != x && z.is_some() {
                conflicts.push(format!(
                    "agents.{k}: the record of a grant the merged vault no longer holds changed on a side; {RECOVER}"
                ));
            }
            continue;
        }
        let (name, record) = grants
            .iter()
            .find(|(_, g)| g.pubkey == *k)
            .expect("a grant key is a kept grant's");
        if !decided_by_cut.contains(name) {
            match pick(&x, &y, &z) {
                Some(Some(v)) => {
                    agents.insert(k.clone(), v.clone());
                }
                Some(None) => {}
                None => conflicts.push(format!("agents.{k}: changed on both sides")),
            }
            continue;
        }
        // A record the cut decided: the `agents` record the inputs that hold
        // it as it is agree on, else that record sealed again to the grant.
        let holding: BTreeSet<&String> = [Some(o), Some(t), b]
            .into_iter()
            .flatten()
            .filter(|s| s.meta.grants.get(name) == Some(record))
            .filter_map(|s| s.v.body.agents.get(k))
            .collect();
        let blob = match holding.first().filter(|_| holding.len() == 1) {
            Some(blob) => (*blob).clone(),
            None => {
                let gfp = fp_of(k);
                let to =
                    o.h.recipient(&gfp)
                        .or_else(|| t.h.recipient(&gfp))
                        .expect("a kept grant is a recipient of a side");
                super::changes::seal_agent_record(&id, gfp, to, name, record)?
            }
        };
        agents.insert(k.clone(), blob);
    }

    // ── The agent policy cut: what it takes, and the debt it leaves ──
    let mut cut = Vec::new();
    let mut owed_now: BTreeSet<String> = BTreeSet::new();
    if rules_known {
        let sides = Sides {
            b,
            o,
            t,
            base: &base.0,
        };
        for (name, g) in &picked_grants {
            let kept = grants.get(name).filter(|k| k.pubkey == g.pubkey);
            if let Some(c) = sides.cut(name, g, kept, &allowed, &values, &sources) {
                owed_now.extend(c.owed.iter().cloned());
                cut.push(c);
            }
        }
    }

    // ── Schema and policy, picked above ──
    conflicts.append(&mut rule_conflicts);
    let now = crate::time::UtcTime::now().format();
    for k in &revoked_now {
        if let Some(e) = schema.get_mut(k)
            && e.revoked_at.is_none()
        {
            e.revoked_at = Some(now.clone());
        }
    }
    for k in &owed_now {
        if let Some(e) = schema.get_mut(k)
            && e.revoked_at.is_none()
        {
            e.revoked_at = Some(now.clone());
        }
    }
    if !conflicts.is_empty() {
        return Ok(None);
    }

    // ── The result ──
    let mut secrets: BTreeMap<String, SecretEntry> = BTreeMap::new();
    for ((aud, name), blob) in values {
        let e = secrets.entry(name).or_default();
        match aud {
            Aud::Shared => e.shared = blob,
            Aud::Group(g) => {
                e.grouped.insert(g, blob);
            }
            Aud::Private(_) => {}
        }
    }
    for ((name, k), blob) in private {
        secrets.entry(name).or_default().private.insert(k, blob);
    }
    let mut names_meta = BTreeMap::new();
    for k in members.iter().chain(&grant_keys) {
        if let Some(n) = o
            .meta
            .recipients
            .get(k)
            .or_else(|| t.meta.recipients.get(k))
        {
            names_meta.insert(k.clone(), n.clone());
        }
    }
    let meta = Meta4 {
        recipients: names_meta,
        groups: groups_meta,
        grants,
        revoked_grants,
    };
    let shared_key = match targets.get(&Aud::Shared).and_then(|t| t.key.as_ref()) {
        Some(k) => k,
        None => {
            let side = if o.v.body.envelopes.shared == targets[&Aud::Shared].envelope {
                o
            } else {
                t
            };
            side.keys
                .get(&Aud::Shared)
                .expect("every member holds the shared key")
        }
    };
    let meta_json = serde_json::to_vec(&meta).map_err(|e| format!("internal error: {e}"))?;
    let meta_blob = STANDARD.encode(shared_key.seal(&id, &Slot::Meta, &meta_json));
    let mut envelopes = format::Envelopes {
        shared: targets[&Aud::Shared].envelope.clone(),
        groups: BTreeMap::new(),
    };
    for (aud, tg) in &targets {
        if let Aud::Group(g) = aud {
            envelopes.groups.insert(g.clone(), tg.envelope.clone());
        }
    }
    // The registry a save by this machine would write.
    let mut bindings = BTreeMap::new();
    for k in &members {
        let Some(signer) = records
            .and_then(|r| r.pair_of(k))
            .filter(|p| p.added_by.is_none() && !records.is_some_and(|r| r.is_removed(k)))
            .map(|p| p.signer.clone())
        else {
            continue;
        };
        if let Some(vk) = [o.v, t.v]
            .iter()
            .filter_map(|v| v.body.bindings.get(k))
            .find(|vk| crate::pq::signer_fingerprint(&b64d(vk)).to_string() == signer)
        {
            bindings.insert(k.clone(), vk.clone());
        }
    }
    bindings.insert(fp_text(&me.fp), STANDARD.encode(&me.verifying_key));
    let body = format::Body {
        version: format::VERSION.into(),
        created: o.v.body.created.clone(),
        vault_name: o.v.body.vault_name.clone(),
        repo: o.v.body.repo.clone(),
        vault_id: o.v.body.vault_id.clone(),
        generation: 0,
        recipients: recipients.iter().map(ToString::to_string).collect(),
        bindings,
        schema,
        policy,
        envelopes,
        agents,
        secrets,
        meta: meta_blob,
        // The inputs agree on it ([`same_move`]), so ours' is the result's,
        // byte for byte.
        migrated: o.v.body.migrated.clone(),
    };
    Ok(Some(Merged {
        body,
        meta,
        shared: shared_fps,
        groups,
        dropped,
        sources,
        cut,
    }))
}

/// The three inputs of a merge, for its agent policy cut.
struct Sides<'s, 'a> {
    b: Option<&'s Side<'a>>,
    o: &'s Side<'a>,
    t: &'s Side<'a>,
    /// The ancestor as read, for what `b` cannot open.
    base: &'s Vault4,
}

/// What a grant holds of one key on an input: the key is in the scope of
/// its record there, and the copy stored for it.
type Holding<'v> = (bool, Option<&'v String>);

impl Sides<'_, '_> {
    /// What grant `name` with key `pubkey` holds of `key` on input `v`, whose
    /// meta is `meta` (`None` when the merging key cannot open it).
    fn holding<'v>(
        v: &'v Vault4,
        meta: Option<&Meta4>,
        name: &str,
        pubkey: &str,
        key: &str,
    ) -> Holding<'v> {
        let in_scope = meta
            .and_then(|m| m.grants.get(name))
            .filter(|r| r.pubkey == pubkey)
            .is_some_and(|r| r.scope.iter().any(|k| k == key));
        (
            in_scope,
            v.body.secrets.get(key).and_then(|e| e.private.get(pubkey)),
        )
    }

    /// The policy cut of grant `name`, picked as `g` and kept as `kept`
    /// (`None`: the cut removes it), in a result whose values are `values`
    /// from the inputs `sources` names. The keys it loses are those the
    /// merged `allowed` forbids, that still hold a value, and that the merge
    /// would have given it without the cut: the three-way pick of what it
    /// holds of the key (scope and copy) holds it, or both sides changed
    /// that. A key a side already cut is that side's report. `None` when it
    /// loses nothing.
    fn cut(
        &self,
        name: &str,
        g: &GrantRecord,
        kept: Option<&GrantRecord>,
        allowed: &dyn Fn(&String) -> bool,
        values: &BTreeMap<(Aud, String), String>,
        sources: &BTreeMap<(String, String), usize>,
    ) -> Option<crate::save::PolicyCut> {
        let p = &g.pubkey;
        let kept_scope: Vec<String> = kept.map(|k| k.scope.clone()).unwrap_or_default();
        let inputs: [(Option<&Vault4>, Option<&Meta4>); 3] = [
            (Some(self.base), self.b.map(|b| &b.meta)),
            (Some(self.o.v), Some(&self.o.meta)),
            (Some(self.t.v), Some(&self.t.meta)),
        ];
        let hold = |i: usize, key: &str| -> Holding<'_> {
            let (v, meta) = inputs[i];
            Self::holding(v.expect("every input is read"), meta, name, p, key)
        };
        let mut candidates: BTreeSet<&String> = BTreeSet::new();
        for s in [self.o, self.t] {
            if let Some(r) = s.meta.grants.get(name).filter(|r| r.pubkey == *p) {
                candidates.extend(&r.scope);
            }
            candidates.extend(
                s.v.body
                    .secrets
                    .iter()
                    .filter(|(_, e)| e.private.contains_key(p))
                    .map(|(k, _)| k),
            );
        }
        let live = |key: &str| values.keys().any(|(_, n)| n == key);
        let lost: Vec<String> = candidates
            .into_iter()
            .filter(|k| !kept_scope.contains(k) && !allowed(k) && live(k))
            .filter(|k| {
                pick(&hold(0, k), &hold(1, k), &hold(2, k))
                    .is_none_or(|(in_scope, copy)| in_scope || copy.is_some())
            })
            .cloned()
            .collect();
        if lost.is_empty() {
            return None;
        }
        // The way back gives back what an input's record of this grant key
        // granted, not only the picked record: a side that already cut a
        // key leaves it out of the pick, while the other side's record still
        // grants it and its change is what the merge cuts.
        let records: Vec<(&[String], &str, &str)> = [
            self.b.map(|b| &b.meta),
            Some(&self.o.meta),
            Some(&self.t.meta),
        ]
        .into_iter()
        .flatten()
        .filter_map(|m| m.grants.get(name))
        .chain([g])
        .filter(|r| r.pubkey == *p)
        .map(|r| {
            (
                r.scope.as_slice(),
                r.issued_at.as_str(),
                r.expires_at.as_str(),
            )
        })
        .collect();
        let owed: Vec<String> = lost
            .iter()
            .filter(|k| {
                (0..3).any(|i| {
                    let (in_scope, copy) = hold(i, k);
                    (in_scope || copy.is_some()) && self.stands(i, k, in_scope, values, sources)
                })
            })
            .cloned()
            .collect();
        Some(crate::save::PolicyCut {
            grant: name.to_string(),
            way_back: crate::save::WayBack::for_records(
                &records,
                &kept_scope,
                &lost,
                kept.is_some(),
                |k| values.contains_key(&(Aud::Shared, k.clone())),
            ),
            removed: kept.is_none(),
            expired: false,
            keys: lost,
            owed,
        })
    }

    /// Whether a value the grant could have known of `key` on input `i` (0
    /// the ancestor, 1 ours, 2 theirs) still stands in the result
    /// ([`crate::debt`]). A group value the merging key cannot read stands:
    /// the key is one the cut took, so it holds a value in the result. An
    /// ancestor the merging key cannot open stands: nothing tells what it
    /// held.
    fn stands(
        &self,
        i: usize,
        key: &str,
        in_scope: bool,
        values: &BTreeMap<(Aud, String), String>,
        sources: &BTreeMap<(String, String), usize>,
    ) -> bool {
        let Some(side) = [self.b, Some(self.o), Some(self.t)][i] else {
            return true;
        };
        let groups_of = |s: &Side<'_>| -> Vec<String> {
            s.v.body
                .secrets
                .get(key)
                .map(|e| e.grouped.keys().cloned().collect())
                .unwrap_or_default()
        };
        let mut unread_group = false;
        let mut groups_at_load: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for g in groups_of(side) {
            match side.plain(&Aud::Group(g), key) {
                Ok(Some(v)) => groups_at_load.push(v),
                Ok(None) => {}
                Err(()) => unread_group = true,
            }
        }
        let shared_at_load = side.plain(&Aud::Shared, key).ok().flatten();
        // A result value, opened on the input it comes from.
        let after = |aud: &Aud| -> Option<Zeroizing<Vec<u8>>> {
            let from = match sources.get(&(aud.label(), key.to_string()))? {
                1 => self.o,
                _ => self.t,
            };
            from.plain(aud, key).ok().flatten()
        };
        let shared_after = values
            .contains_key(&(Aud::Shared, key.to_string()))
            .then(|| after(&Aud::Shared))
            .flatten();
        let groups_after: Vec<Zeroizing<Vec<u8>>> = values
            .keys()
            .filter(|(aud, n)| n == key && matches!(aud, Aud::Group(_)))
            .filter_map(|(aud, _)| after(aud))
            .collect();
        crate::debt::known_value_stands(
            &crate::debt::KeyValues {
                shared_at_load: shared_at_load.as_deref().map(Vec::as_slice),
                unread_shared: false,
                groups_at_load: groups_at_load.iter().map(|v| v.as_slice()).collect(),
                unread_group_carried: unread_group,
                shared_after: shared_after.as_deref().map(Vec::as_slice),
                groups_after: groups_after.iter().map(|v| v.as_slice()).collect(),
            },
            in_scope,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::MemberSeed;
    use super::super::writing::new_vault;
    use super::*;

    /// `base` carrying `moved` as its `migrated`, numbered `generation`, as
    /// `me` signs it.
    fn derive(
        me: &Member,
        base: &Vault4,
        moved: Option<&format::Migrated>,
        generation: u64,
    ) -> Vault4 {
        let mut v = base.clone();
        v.body.migrated = moved.cloned();
        v.body.generation = generation;
        v.sign(&me.recipient_fp(), &me.seed.signing_key()).unwrap();
        v
    }

    fn judged(v: &Vault4) -> (Vault4, check::Header) {
        (v.clone(), check::header(v).unwrap())
    }

    /// SPEC.md, M10: two moves never merge. Base, ours and theirs carry one
    /// `migrated`, byte for byte, or none; any other combination is refused,
    /// and the message says so.
    #[test]
    fn inputs_must_agree_on_migrated() {
        let me = Member::new(MemberSeed::from_bytes([22; 32]));
        let (root, _) = new_vault(&me, "alice", ".murk".into(), String::new()).unwrap();
        let first = format::sample_migrated(&root.body.vault_id, 1);
        let second = format::sample_migrated(&root.body.vault_id, 2);
        let none = derive(&me, &root, None, 5);
        let a = derive(&me, &root, Some(&first), 5);
        let b = derive(&me, &root, Some(&second), 5);
        let sides = |x: &Vault4, y: &Vault4, z: &Vault4| [judged(x), judged(y), judged(z)];
        same_move(&sides(&none, &none, &none)).unwrap();
        same_move(&sides(&a, &a, &a)).unwrap();
        for (x, y, z) in [
            (&none, &a, &a),
            (&a, &none, &a),
            (&a, &a, &none),
            (&none, &none, &a),
            (&a, &b, &a),
            (&a, &a, &b),
            (&b, &a, &a),
        ] {
            let err = same_move(&sides(x, y, z)).unwrap_err();
            assert!(err.contains("do not carry the same move from 3.x"), "{err}");
            assert!(err.contains("never merge"), "{err}");
        }
        // The same record agrees whatever the generation or signature.
        let later = derive(&me, &root, Some(&first), 6);
        same_move(&sides(&a, &later, &a)).unwrap();
    }

    /// A keyed merge result carries `migrated` byte for byte, and so does
    /// the conflicted file of a merge without a key (SPEC.md, M5).
    #[test]
    fn merge_results_carry_migrated() {
        let me = Member::new(MemberSeed::from_bytes([23; 32]));
        let (root, _) = new_vault(&me, "alice", ".murk".into(), String::new()).unwrap();
        let record = format::sample_migrated(&root.body.vault_id, 2);
        let json = serde_json::to_string(&record).unwrap();
        let base = derive(&me, &root, Some(&record), 5);

        // Keyed: the merged body holds ours' record, and the signed result
        // ends in it as it was.
        let sides = [judged(&base), judged(&base), judged(&base)];
        let (b, o, t) = (
            open_side("base", &sides[0].0, &sides[0].1, &me).unwrap(),
            open_side("ours", &sides[1].0, &sides[1].1, &me).unwrap(),
            open_side("theirs", &sides[2].0, &sides[2].1, &me).unwrap(),
        );
        let mut found = Vec::new();
        let merged = merge(Some(&b), &o, &t, &sides[0], &me, None, &mut found)
            .unwrap()
            .expect("a clean merge");
        assert_eq!(merged.body.migrated.as_ref(), Some(&record));
        let result = derive(
            &me,
            &Vault4 {
                body: merged.body,
                sig: None,
            },
            Some(&record),
            6,
        );
        let signed = String::from_utf8(result.signed_message()).unwrap();
        assert!(
            signed.ends_with(&format!(",\"migrated\":{json}}}")),
            "{signed}"
        );

        // Keyless: theirs adds a schema entry, so the driver writes the
        // conflicted file, which holds ours' `migrated`.
        let mut theirs = base.clone();
        theirs.body.schema.insert(
            "NEW".into(),
            SchemaEntry {
                description: "theirs".into(),
                ..SchemaEntry::default()
            },
        );
        let theirs = derive(&me, &theirs, Some(&record), 6);
        let dir = tempfile::Builder::new()
            .prefix("thr_w2ya4bdti3-migrated-")
            .tempdir()
            .unwrap();
        let target = dir.path().join(".murk");
        let sides = [judged(&base), judged(&base), judged(&theirs)];
        write_conflicted(&sides, &target, "merge again with a key").unwrap();
        let written = format::parse(&std::fs::read(&target).unwrap()).unwrap();
        assert!(written.body.schema.contains_key("NEW"));
        assert_eq!(written.body.migrated.as_ref(), Some(&record));
    }

    /// Row PQ-T-ancestor-groups:broken-envelope. The ancestor's groups come
    /// from its meta alone: an envelope of a group the merging key is in that
    /// does not open hides no group from the judgement of the side signers.
    #[test]
    fn row_pq_t_ancestor_groups_broken_envelope() {
        let me = Member::new(MemberSeed::from_bytes([21; 32]));
        let (mut v, mut meta) = new_vault(&me, "alice", ".murk".into(), String::new()).unwrap();
        let id = v.vault_id();
        let h = check::header(&v).unwrap();
        let shared = AudienceKey::unwrap(
            &me.seed.identity(),
            &id,
            Aud::Shared,
            seal::unhex16(&v.body.envelopes.shared.epoch).unwrap(),
            &b64d(&v.body.envelopes.shared.wrap),
            h.shared.clone(),
        )
        .unwrap()
        .unwrap();
        let members = BTreeSet::from([fp_text(&me.fp)]);
        meta.groups = BTreeMap::from([("dev".into(), members.clone()), ("prod".into(), members)]);
        let meta_json = serde_json::to_vec(&meta).unwrap();
        v.body.meta = STANDARD.encode(shared.seal(&id, &Slot::Meta, &meta_json));

        let prod =
            AudienceKey::generate(Aud::Group("prod".into()), BTreeSet::from([me.fp]), &me.fp)
                .unwrap();
        let prod_wrap = prod
            .wrap(&id, std::slice::from_ref(&me.recipient), &me.fp)
            .unwrap();
        v.body.envelopes.groups.insert(
            "prod".into(),
            format::Envelope {
                epoch: seal::hex(prod.epoch()),
                wrap: STANDARD.encode(prod_wrap),
            },
        );
        // dev's wrap is addressed to the merging key, but its payload is not
        // an audience key, so it does not open.
        let mut bad = Vec::new();
        let enc =
            age::Encryptor::with_recipients(std::iter::once(&me.recipient as &dyn age::Recipient))
                .unwrap();
        let mut w = enc.wrap_output(&mut bad).unwrap();
        std::io::Write::write_all(&mut w, b"not a key").unwrap();
        w.finish().unwrap();
        v.body.envelopes.groups.insert(
            "dev".into(),
            format::Envelope {
                epoch: "00".repeat(16),
                wrap: STANDARD.encode(bad),
            },
        );
        v.sign(&me.recipient_fp(), &me.seed.signing_key()).unwrap();

        let h = check::header(&v).unwrap();
        assert!(
            open_side("base", &v, &h, &me).is_err(),
            "control: dev's envelope does not open for the merging key"
        );
        eprintln!("ROW PQ-T-ancestor-groups:broken-envelope DECISIVE");
        assert_eq!(ancestor_groups(&v, &h, &me), meta.groups);
    }
}

#[cfg(test)]
#[path = "merge_cut_tests.rs"]
mod cut_tests;
