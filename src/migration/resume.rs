// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk circle migrate --finish --resume` (SPEC.md, Moving a 3.x vault to
//! 4.0, M10, A recorded switch lost before its commit; M13).
//!
//! A switch is kept at `pq-<vault id>.switch`, by its exact signed bytes,
//! with the place and the base commit it was made from. When the working
//! file was lost before it was committed, `--resume` writes those bytes back
//! to the path. It never makes a new switch and never seeds the trust file
//! again. It runs only when:
//!
//! - the kept bytes are the switch this machine recorded
//!   (`migration.switch`);
//! - this machine has not accepted a later 4.0 revision of the id;
//! - the vault is at the place the kept switch names, with HEAD at its base
//!   commit and the file at the path the base's bytes or missing; and
//! - under the full lock set, the publication token is unchanged, the pinned
//!   identity at the path is the id, and no committed or pending cut
//!   contradicts the switch.
//!
//! Everywhere else it is refused and writes nothing.

use std::path::{Path, PathBuf};

use crate::git::HeadCommit;
use crate::migration::publish::{self, KeptSwitch, Token};
use crate::pqtrust::{self, At, Place, PqTrust};
use crate::vault4::{check, format};

/// What a resume wrote.
#[derive(Debug)]
pub struct Resumed {
    pub vault_id: String,
    pub generation: u64,
}

/// The refusal of a resume anywhere but at the place of the switch, with HEAD
/// at its base commit and the file as the base had it.
fn elsewhere(id: &str, kept: &KeptSwitch) -> String {
    format!(
        "the switch of vault {id} was made at {} from commit {}. Run --resume there, or review this vault with `murk trust`. Nothing was changed",
        kept.place().show(),
        kept.base_commit
    )
}

/// The vault id a resume is for: the id of the file at `vault_path` when
/// there is one, else the id of the one kept switch made at this place.
fn vault_id_of(vault_path: &str) -> Result<String, String> {
    if let Some((_, id)) = pqtrust::vault_header(Path::new(vault_path)) {
        return Ok(id);
    }
    let here = Place::of(vault_path);
    let Some(dir) = crate::pins::pin_dir() else {
        return Err("there is no usable home directory for this machine's trust records, so there is no kept switch to resume. Nothing was changed".into());
    };
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = name
            .strip_prefix("pq-")
            .and_then(|n| n.strip_suffix(".switch"))
            .filter(|id| pqtrust::names_files(id))
        else {
            continue;
        };
        if publish::read_kept(id).is_ok_and(|k| k.is_some_and(|k| k.place() == here)) {
            ids.push(id.to_string());
        }
    }
    match ids.as_slice() {
        [id] => Ok(id.clone()),
        [] => Err(format!(
            "{vault_path} does not exist, and this machine kept no switch made at this place. Nothing was changed"
        )),
        _ => Err(format!(
            "{vault_path} does not exist, and this machine kept the switches of more than one vault made at this place ({}). Restore the vault file from git, then run --resume again. Nothing was changed",
            ids.join(", ")
        )),
    }
}

/// The checks that need only the records (SPEC.md, M10): the kept bytes are
/// the recorded switch, and no later 4.0 revision was accepted.
fn recorded(
    vault_path: &str,
    id: &str,
    kept: &KeptSwitch,
    records: Option<&PqTrust>,
) -> Result<(), String> {
    let Some((r, m)) = records.and_then(|r| Some((r, r.migration.as_ref()?))) else {
        return Err(format!(
            "this machine recorded no move of vault {id}, so there is nothing to resume: the kept switch binds no one until a trust file records it. Run `murk circle migrate --finish` again. Nothing was changed"
        ));
    };
    if m.switch != kept.switch {
        return Err(format!(
            "the switch kept for vault {id} is not the one this machine recorded (it recorded {}, the kept one is {}). Review the vault with `murk trust` at a terminal. Nothing was changed",
            m.switch, kept.switch
        ));
    }
    // The kept bytes, which `read_kept` checked are the switch they name,
    // move the base this machine recorded.
    if m.base != kept.base {
        return Err(format!(
            "the switch kept for vault {id} moves another base than the one this machine recorded (it recorded {}, the kept one moves {}). Review the vault with `murk trust` at a terminal. Nothing was changed",
            m.base, kept.base
        ));
    }
    if r.generation > m.generation {
        return Err(format!(
            "this machine has accepted generation {} of vault {id} since the move. Restore that revision (`git log -- {vault_path}`) instead of the switch. Nothing was changed",
            r.generation
        ));
    }
    Ok(())
}

/// The place and the checkout: this place, HEAD at the base commit, and the
/// file the base's bytes or missing. `Err` carries the refusal.
fn at_place(vault_path: &str, id: &str, kept: &KeptSwitch) -> Result<(), String> {
    let no = || Err(elsewhere(id, kept));
    if Place::of(vault_path) != kept.place() {
        return no();
    }
    let abs = std::path::absolute(vault_path).map_err(|e| format!("{vault_path}: {e}"))?;
    match crate::git::head_commit_state(&abs) {
        Ok(HeadCommit::Commit(c)) if c == kept.base_commit => {}
        _ => return no(),
    }
    match std::fs::read(&abs) {
        Ok(bytes) => {
            if crate::git::vault_at_commit(&abs, &kept.base_commit).as_deref() != Some(&bytes) {
                return no();
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{vault_path}: {e}")),
    }
    Ok(())
}

/// Every committed and pending cut of this machine's records against the
/// kept switch (SPEC.md, M10): a recipient it lists, a member it gives a
/// group, and a cut by legacy identity under the recorded mapping.
fn cuts(id: &str, kept: &KeptSwitch, r: &PqTrust) -> Result<(), String> {
    let bytes = kept.switch_bytes()?;
    let file = format::parse(&bytes).map_err(|e| format!("the kept switch does not read: {e}"))?;
    let header =
        check::header(&file).map_err(|e| format!("the kept switch does not check: {e}"))?;
    let recipients: Vec<String> = header
        .recipients
        .iter()
        .map(|(r, _)| crate::pq::recipient_fingerprint(r).to_string())
        .collect();
    for key in &recipients {
        if r.is_removed(key) {
            return Err(format!(
                "the kept switch lists {key}, which this machine recorded as removed from vault {id}. Nothing was changed. Review the vault with `murk trust` at a terminal"
            ));
        }
    }
    // The groups as this machine recorded them with the switch: what the
    // trust file holds, since no later revision was accepted.
    for (group, members) in &r.groups {
        for key in members {
            if r.is_group_removed(group, key) {
                return Err(format!(
                    "the kept switch gives {key} the key of group {}, but this machine recorded {key} as removed from it. Nothing was changed. Review the vault with `murk trust` at a terminal",
                    crate::validate::show(group)
                ));
            }
        }
    }
    let Some(m) = &r.migration else {
        return Ok(());
    };
    for cut in crate::migration::recover::kept_cuts(r) {
        for entry in m.mapping.iter().filter(|e| e.legacy == cut.legacy) {
            let hit = match cut.scope.strip_prefix("group:") {
                None => recipients.contains(&entry.key),
                Some(g) => r.groups.get(g).is_some_and(|ms| ms.contains(&entry.key)),
            };
            if hit {
                return Err(crate::migration::recover::cut_refusal(
                    &entry.key,
                    None,
                    &cut.legacy,
                    &cut.scope,
                ));
            }
        }
    }
    Ok(())
}

/// Write the kept switch of the vault at `vault_path` back to the path
/// (SPEC.md, M10 and M13). The caller holds the 3.x vault lock.
pub fn resume(vault_path: &str) -> Result<Resumed, String> {
    let id = vault_id_of(vault_path)?;
    let kept = publish::read_kept(&id)?.ok_or_else(|| {
        format!(
            "this machine kept no switch of vault {id}, so there is nothing to resume. Nothing was changed"
        )
    })?;
    let first = pqtrust::records_of(vault_path, &id);
    recorded(vault_path, &id, &kept, first.as_ref())?;
    at_place(vault_path, &id, &kept)?;
    // The refusals that need no lock come before anything is staged next to
    // the vault: they are decided again under the lock set below.
    pqtrust::identity_gate(vault_path, &id)?;
    if let Some(r) = &first {
        cuts(&id, &kept, r)?;
    }
    let bytes = kept.switch_bytes()?;
    let path: PathBuf =
        std::path::absolute(vault_path).map_err(|e| format!("{vault_path}: {e}"))?;
    let token = Token::read(vault_path, &id, crate::handover::pin_states_of(&id))?;
    let staged = publish::stage(&path, &bytes)?;
    let mut staged = Some(staged);
    pqtrust::update(vault_path, &id, "load", At::Unlisted, |txn| {
        // The full lock set is held: judge again, on what it holds.
        let now = Token::read(vault_path, &id, crate::handover::pin_states_of(&id))?;
        if !token.same(&now) {
            return Err(publish::CHANGED.replace("--finish", "--finish --resume"));
        }
        recorded(vault_path, &id, &kept, Some(&**txn))?;
        at_place(vault_path, &id, &kept)?;
        pqtrust::identity_gate(vault_path, &id)?;
        cuts(&id, &kept, txn)?;
        let file = staged
            .take()
            .ok_or("internal error: the switch was written back twice")?;
        file.persist(&path)
            .map_err(|e| format!("cannot write {}: {}", path.display(), e.error))?;
        publish::sync_dir(&path);
        Ok(())
    })
    .map_err(String::from)?;
    let generation = pqtrust::records_of(vault_path, &id)
        .and_then(|r| r.migration)
        .map_or(0, |m| m.generation);
    Ok(Resumed {
        vault_id: id,
        generation,
    })
}
