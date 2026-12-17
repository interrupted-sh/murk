// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The publication of the switch (SPEC.md, Moving a 3.x vault to 4.0, M13).
//!
//! The switch publishes in these steps, under the switcher's 3.x vault lock
//! and the 4.0 lock set of the vault id (which holds the pin locks too):
//!
//! 1. read the publication token again and refuse when any part of it
//!    changed since the command started: HEAD, the bytes of the file at the
//!    path, the handover record, the records of every place and any 4.0
//!    record of the id ([`Token`]);
//! 2. keep the switch's exact signed bytes at `pq-<vault id>.switch`
//!    ([`keep_switch`]), by atomic replace; the stop point
//!    `migrate-before-rename` follows;
//! 3. rename the 4.0 file into place (stop point `rename`);
//! 4. to 6. the first recording of the move on this machine, as another
//!    machine's first load writes it: the kept 3.x records and the trust
//!    file, the witness, the pin marker.
//!
//! A kept switch that no trust file on this machine records (a stop before
//! step 4) is unfinished: the next `--finish` replaces it at step 2, and it
//! never binds a later attempt.

use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::crypto::MurkIdentity;
use crate::git::HeadCommit;
use crate::handover::PinStates;
use crate::migration::judge;
use crate::pqtrust::{self, Place};
use crate::vault4::Member;
use crate::vault4::format::{Meta4, Vault4};

/// The kept switch's version.
const KEPT_VERSION: u64 = 1;

/// The largest kept switch murk reads: the switch itself, in base64, and its
/// place.
const KEPT_LIMIT: u64 = 2 * crate::validate::MAX_VAULT_BYTES as u64;

/// The refusal when the publication token changed.
pub const CHANGED: &str = "the vault or this machine's records changed while the move was prepared. Run `murk circle migrate --finish` again. Nothing was changed";

/// The kept switch, `pq-<vault id>.switch` in the pin directory (SPEC.md,
/// Encodings): the place where the switch was made, the commit that holds its
/// base, and its exact bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptSwitch {
    pub v: u64,
    pub vault_id: String,
    /// The base's 3.x fork fingerprint: 32 hex characters.
    pub base: String,
    /// The commit that holds the base.
    pub base_commit: String,
    /// The repository's common git directory.
    pub repo: String,
    /// The vault's path in the checkout, `/`-separated.
    pub path: String,
    /// The switch's 4.0 fork fingerprint: 32 hex characters.
    pub switch: String,
    /// Base64 of the switch file.
    pub bytes: String,
}

impl KeptSwitch {
    /// The switch's exact bytes.
    pub fn switch_bytes(&self) -> Result<Vec<u8>, String> {
        STANDARD
            .decode(&self.bytes)
            .ok()
            .filter(|b| STANDARD.encode(b) == self.bytes)
            .ok_or_else(|| "the kept switch's bytes are not canonical padded base64".to_string())
    }

    /// The place the switch was made.
    pub fn place(&self) -> Place {
        Place {
            repo: Some(self.repo.clone()),
            path: self.path.clone(),
        }
    }

    /// Read a kept switch by the strict grammar: the form of every field,
    /// and that it names `vault_id`.
    pub fn parse(bytes: &[u8], vault_id: &str) -> Result<Self, String> {
        let k: Self = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let hex = |s: &str, n: usize| {
            s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        if k.v != KEPT_VERSION {
            return Err(format!("v: {} is not {KEPT_VERSION}", k.v));
        }
        if k.vault_id != vault_id {
            return Err("it names another vault id".into());
        }
        if !hex(&k.base, 32) || !hex(&k.switch, 32) {
            return Err("a fork fingerprint is not 32 lowercase hex characters".into());
        }
        if !matches!(k.base_commit.len(), 40 | 64)
            || !k
                .base_commit
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("base_commit is not a commit id".into());
        }
        // The kept bytes are the switch they say: its vault id, its fork
        // fingerprint and the base it replaced (SPEC.md, M10).
        let file = crate::vault4::format::parse(&k.switch_bytes()?)
            .map_err(|e| format!("the kept switch does not read: {e}"))?;
        if file.body.vault_id != vault_id {
            return Err("the kept bytes hold another vault id".into());
        }
        if file.fork_fingerprint() != k.switch {
            return Err("the kept bytes are not the switch whose fork fingerprint it names".into());
        }
        if file.body.migrated.as_ref().map(|m| m.base.as_str()) != Some(k.base.as_str()) {
            return Err("the kept bytes do not move the base it names".into());
        }
        Ok(k)
    }
}

/// The kept switch of `vault_id`: `pq-<id>.switch` in the pin directory.
pub fn switch_file(vault_id: &str) -> Option<PathBuf> {
    pqtrust::trust_file(vault_id).map(|p| p.with_extension("switch"))
}

/// Read the kept switch of `vault_id`: `None` when this machine keeps none,
/// an error when the file does not read by the grammar.
pub fn read_kept(vault_id: &str) -> Result<Option<KeptSwitch>, String> {
    let Some(file) = switch_file(vault_id) else {
        return Ok(None);
    };
    match pqtrust::read_regular(&file, KEPT_LIMIT) {
        Ok(None) => Ok(None),
        Ok(Some(bytes)) => KeptSwitch::parse(&bytes, vault_id)
            .map(Some)
            .map_err(|e| format!("{}: {e}", file.display())),
        Err(e) => Err(format!("cannot read {}: {e}", file.display())),
    }
}

/// The kept switch file of `vault_id` as it is now, to put back when what
/// replaced it did not get recorded (`None`: there is none).
pub fn kept_file_bytes(vault_id: &str) -> Option<Vec<u8>> {
    let file = switch_file(vault_id)?;
    pqtrust::read_regular(&file, KEPT_LIMIT).ok().flatten()
}

/// Put back what [`kept_file_bytes`] read, or remove the kept switch when
/// there was none. A failure to restore is only reported, never hidden:
/// the file then holds a switch no record names, which `--resume` refuses.
pub fn restore_kept(vault_id: &str, prior: Option<Vec<u8>>) {
    let Some(file) = switch_file(vault_id) else {
        return;
    };
    let restored = match prior {
        Some(bytes) => pqtrust::atomic_replace(&file, &bytes, "switch"),
        None => std::fs::remove_file(&file)
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(e)
                }
            })
            .map_err(|e| e.to_string()),
    };
    if let Err(e) = restored {
        eprintln!(
            "warn could not put back the kept switch {}: {e}",
            file.display()
        );
    }
}

/// Keep the exact bytes of the switch `switch_bytes` of vault `vault_id`,
/// made at the place of `vault_path` from the base `base_fork` at commit
/// `base_commit`, at `pq-<vault id>.switch`, by atomic replace (SPEC.md,
/// M13, step 2). A kept switch that already holds the same bytes is left as
/// it is. The caller holds the lock set of the id.
pub fn keep_switch(
    vault_path: &str,
    vault_id: &str,
    (base_fork, base_commit): (&str, &str),
    switch_fork: &str,
    switch_bytes: &[u8],
) -> Result<(), String> {
    let place = Place::of(vault_path);
    let repo = place
        .repo
        .ok_or("internal error: a switch is kept only for a vault in a git repository")?;
    let kept = KeptSwitch {
        v: KEPT_VERSION,
        vault_id: vault_id.to_string(),
        base: base_fork.to_string(),
        base_commit: base_commit.to_string(),
        repo,
        path: place.path,
        switch: switch_fork.to_string(),
        bytes: STANDARD.encode(switch_bytes),
    };
    let file = switch_file(vault_id)
        .ok_or_else(|| format!("internal error: vault id {vault_id} names no kept switch"))?;
    let mut bytes = serde_json::to_vec_pretty(&kept)
        .map_err(|e| format!("internal error: kept switch: {e}"))?;
    bytes.push(b'\n');
    if pqtrust::read_regular(&file, KEPT_LIMIT)
        .ok()
        .flatten()
        .is_some_and(|held| held == bytes)
    {
        return Ok(());
    }
    pqtrust::atomic_replace(&file, &bytes, "switch")
}

/// What the switch's publication is decided by (SPEC.md, M13, step 1): read
/// when the command starts, and again under the locks. Any difference
/// refuses.
#[derive(Debug)]
pub struct Token {
    head: Result<HeadCommit, String>,
    file: Option<Vec<u8>>,
    handovers: Option<Vec<u8>>,
    /// The state of every 3.x pin of the id ([`crate::handover::pin_states_of`]).
    pins: PinStates,
    /// The 4.0 records of the id: the trust file, the witness and the kept
    /// 3.x records.
    records: [Option<Vec<u8>>; 3],
}

impl Token {
    /// Read the token for the vault at `vault_path` with id `vault_id`.
    /// `pins` is the state of the 3.x pins the decision read
    /// ([`crate::migration::records::MoveRecords::states`]).
    pub fn read(vault_path: &str, vault_id: &str, pins: PinStates) -> Result<Self, String> {
        let abs = std::path::absolute(vault_path).map_err(|e| format!("{vault_path}: {e}"))?;
        let raw = |path: Option<PathBuf>| -> Result<Option<Vec<u8>>, String> {
            let Some(path) = path else {
                return Ok(None);
            };
            pqtrust::read_regular(&path, KEPT_LIMIT)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        Ok(Self {
            head: crate::git::head_commit_state(&abs),
            file: raw(Some(abs))?,
            handovers: raw(crate::handover::record_file(vault_id))?,
            pins,
            records: [
                raw(pqtrust::trust_file(vault_id))?,
                raw(pqtrust::witness_file(vault_id))?,
                raw(pqtrust::legacy_file(vault_id))?,
            ],
        })
    }

    /// Whether `other` is the same token. A HEAD that could not be decided
    /// never compares equal.
    pub(crate) fn same(&self, other: &Self) -> bool {
        let head = matches!((&self.head, &other.head), (Ok(a), Ok(b)) if a == b);
        head && self.file == other.file
            && self.handovers == other.handovers
            && self.pins == other.pins
            && self.records == other.records
    }
}

/// The base of a switch: the vault file as committed at HEAD.
pub struct Committed {
    /// The commit HEAD is at.
    pub commit: String,
    /// The vault file as that commit holds it.
    pub bytes: Vec<u8>,
}

/// The refusal for a vault file that is not the one committed at HEAD
/// (SPEC.md, M5).
pub fn uncommitted_text(vault_path: &str) -> String {
    format!(
        "the move switches a committed vault. Commit {vault_path} (or discard its changes), then run `murk circle migrate --finish` again. Nothing was changed"
    )
}

/// The base of the switch of the vault at `vault_path`: the file committed
/// at HEAD, which must be byte for byte the file at the path (SPEC.md, M5).
/// Refuses outside git, on an unborn branch, for a file git does not track
/// and for one that differs from HEAD's.
pub fn committed_base(vault_path: &str) -> Result<Committed, String> {
    let abs = std::path::absolute(vault_path).map_err(|e| format!("{vault_path}: {e}"))?;
    let commit = match crate::git::head_commit_state(&abs) {
        Err(e) => {
            return Err(format!(
                "murk cannot tell which commit is checked out at {vault_path}: {e}. Nothing was changed"
            ));
        }
        Ok(HeadCommit::NotARepo) => {
            return Err(format!(
                "the move switches a committed vault, and {vault_path} is not in a git repository: put the vault in a git repository and commit it, run `murk trust` there once (the vault's place changes), then run `murk circle migrate --finish`. Nothing was changed"
            ));
        }
        Ok(HeadCommit::Unborn) => return Err(uncommitted_text(vault_path)),
        Ok(HeadCommit::Commit(commit)) => commit,
    };
    let on_disk = std::fs::read(&abs).map_err(|e| format!("{vault_path}: {e}"))?;
    match crate::git::vault_at_commit(&abs, &commit) {
        Some(bytes) if bytes == on_disk => Ok(Committed { commit, bytes }),
        _ => Err(uncommitted_text(vault_path)),
    }
}

/// The switch, ready to publish.
pub struct Switching<'a> {
    /// The vault's path, as the command was given it.
    pub vault_path: &'a str,
    /// The base's 3.x fork fingerprint.
    pub base_fork: &'a str,
    /// The commit HEAD is at, which holds the base.
    pub base_commit: &'a str,
    /// The switch, signed, with its meta. [`publish`] checks it as every 4.0
    /// save is checked before anything is published: the strict reader, every
    /// load-time check and the write limit.
    pub switch: &'a Vault4,
    pub meta: &'a Meta4,
    /// The switcher's post-quantum key, and their legacy key, which opens the
    /// base for the comparison of M7.
    pub me: &'a Member,
    pub legacy: &'a MurkIdentity,
    /// The pairs this run compared, with `--pair` or at a terminal
    /// ([`crate::migration::switch::Built::compared`]): the machine's
    /// judgement of its own switch counts them as proof of those statements,
    /// for this run only.
    pub compared: &'a [(String, String)],
    /// The token read when the command started.
    pub token: Token,
}

fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    }
}

/// Write `bytes` to a temporary file next to `path`, fsynced, mode `0600`.
pub(crate) fn stage(path: &Path, bytes: &[u8]) -> Result<tempfile::NamedTempFile, String> {
    use std::io::Write;

    let io = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    let mut tmp = tempfile::NamedTempFile::new_in(dir_of(path)).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(io)?;
    }
    tmp.write_all(bytes).map_err(io)?;
    tmp.as_file().sync_all().map_err(io)?;
    Ok(tmp)
}

pub(crate) fn sync_dir(path: &Path) {
    if let Ok(d) = std::fs::File::open(dir_of(path)) {
        let _ = d.sync_all();
    }
}

/// The cause of a failure after the rename, as the failing write reported it,
/// without the sentences that write made for a state the rename has changed:
/// "Nothing was changed" and "Nothing was written", and its advice to forget
/// branches with `murk trust --forget-branch`. None holds with the 4.0 file at
/// the path.
fn cause_after_rename(why: &str) -> String {
    let kept: Vec<&str> = why
        .split(". ")
        .map(|s| s.trim().trim_end_matches('.'))
        .filter(|s| {
            !s.is_empty()
                && !matches!(*s, "Nothing was changed" | "Nothing was written")
                && !s.contains("--forget-branch")
        })
        .collect();
    kept.join(". ")
}

/// What a failure after the rename says (SPEC.md, M13, Each stop): the 4.0
/// file is at the path, whether this machine recorded the move, and how to
/// go on. Never "Nothing was changed" or "Nothing was written"
/// ([`cause_after_rename`]): the file at the path changed.
/// `compared_owners` names the owners of private values whose handover this
/// run proved only by comparing their pair ([`judge::Judged::compared_owners`]):
/// no load counts that comparison, so the next load refuses the switch and the
/// way on is a review at a terminal, or abandoning the move.
fn after_rename(vault_path: &str, vault_id: &str, why: &str, compared_owners: &[String]) -> String {
    let why = cause_after_rename(why);
    let why = why.as_str();
    let recorded = pqtrust::trust_file(vault_id).is_some_and(|f| f.exists());
    if recorded {
        format!(
            "the post-quantum vault is at {vault_path} and this machine recorded the move, but its last write failed: {why}. Commit {vault_path}. The next write on this machine restores what is missing (the witness, the pin marker)"
        )
    } else if compared_owners.is_empty() {
        format!(
            "the post-quantum vault is at {vault_path}, uncommitted, but this machine did not record the move: {why}. The next load of {vault_path} judges the switch against the committed base and records it; `git restore {vault_path}` abandons the move"
        )
    } else {
        format!(
            "the post-quantum vault is at {vault_path}, uncommitted, but this machine did not record the move: {why}. This run proved the handover of {} by comparing their pair, and no later load counts that comparison, so the next load of {vault_path} refuses the switch. Review the move with `murk trust` at a terminal on this machine, and compare their pair again; accepting records the move. Or run `git restore {vault_path}` to abandon the move, and then run `murk circle migrate --finish` again, giving their pair with `--pair` or comparing it at a terminal",
            compared_owners.join(", ")
        )
    }
}

/// Publish the switch in the steps of M13. The caller holds the 3.x vault
/// lock. Every refusal comes before the rename: the token, and this
/// machine's migration judgement of the switch, made in memory as of an
/// uncommitted working file over its committed base. A failure after the
/// rename says that the 4.0 file is at the path ([`after_rename`]).
pub fn publish(s: &Switching<'_>) -> Result<(), String> {
    let path = Path::new(s.vault_path);
    let id = s.switch.body.vault_id.as_str();
    let switch_fork = s.switch.fork_fingerprint();
    let bytes = crate::vault4::check_publish(s.switch, s.meta)?;
    let mut staged = Some(stage(path, &bytes)?);
    let renamed = std::cell::Cell::new(false);
    let compared_owners = std::cell::RefCell::new(Vec::new());
    pqtrust::update_move(s.vault_path, id, |txn| {
        // (1) The publication token, again, under the locks.
        let now = Token::read(s.vault_path, id, crate::handover::pin_states_of(id))?;
        if !s.token.same(&now) {
            return Err(CHANGED.into());
        }
        // This machine judges its own switch as another machine's first load
        // does, before anything is written.
        let judged =
            judge::judge_candidate(path, s.switch, &bytes, s.me, Some(s.legacy), s.compared)
                .map_err(|e| {
                    format!("this machine's migration judgement refuses the switch: {e}")
                })?;
        compared_owners.replace(judged.compared_owners.clone());
        // (2) The switch's exact bytes, kept.
        keep_switch(
            s.vault_path,
            id,
            (s.base_fork, s.base_commit),
            &switch_fork,
            &bytes,
        )?;
        pqtrust::stop_after("migrate-before-rename");
        // (3) The 4.0 file, renamed into place.
        let file = staged
            .take()
            .ok_or("internal error: the switch was renamed twice")?;
        file.persist(path)
            .map_err(|e| format!("cannot write {}: {}", path.display(), e.error))?;
        renamed.set(true);
        sync_dir(path);
        pqtrust::stop_after("rename");
        // (4) to (6) The first recording of the move: the kept 3.x records
        // and the trust file, the witness, the pin marker.
        judge::write_first_recording(txn, &judged)
    })
    .map_err(|e| {
        let why = String::from(e);
        if renamed.get() {
            after_rename(s.vault_path, id, &why, &compared_owners.borrow())
        } else {
            why
        }
    })
}
