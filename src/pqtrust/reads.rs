// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::{
    FileState, Kind, Observed, Place, PqTrust, READ_LIMIT, WitnessState, collision_message,
    downgrade_message, files, identity_gate_message, loss_message, moved_downgrade_message,
    names_files, observe, observe_files, observe_id, other_kind_message, read_pin, read_regular,
    size_text, too_large_message, trust_limit,
};
use crate::trust::absolute;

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
    crate::git::tracked_vault_paths(&root)
        .into_iter()
        .filter(|p| *p != rel_self)
        .filter_map(|p| {
            let file = root.join(&p);
            let (pq, id) = vault_header(&file)?;
            Some((p, file, pq, id))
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

pub(super) fn judge_pq(
    vault_path: &str,
    vault_id: &str,
    o: &Observed,
) -> Result<Option<PqTrust>, String> {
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
pub(super) fn legacy_too_large(trust: &Path) -> String {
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
