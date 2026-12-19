// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The places of a 4.0 vault on this machine (SPEC.md rule 7 under Trust
//! in a 4.0 vault, First use at a place and The place decision).
//!
//! Every checkout of a vault id shares one trust file. A place the trust
//! file does not list is new: murk runs the **lineage check** there (the
//! vault file, or one of the first 1,000 revisions of its path, has a fork
//! fingerprint this machine accepted for the id), gives the first-use
//! notice, and
//!
//! - when the check passes, loads and writes as at any place, the first
//!   recording write listing the place;
//! - when it fails, loads read-only, and every write needs the **place
//!   decision**;
//! - when a check that reads this machine's records refuses the vault, asks
//!   the place decision too, and the refusal then stands.
//!
//! The place decision is asked only at an interactive terminal, outside
//! agent context and `MURK_STRICT`, without `--yes`, by the decider the
//! command line installs ([`set_decider`]). Everywhere else the command is
//! refused and writes nothing.

use std::path::Path;
use std::sync::OnceLock;

use super::format::{self, Vault4};
use crate::pqtrust::{self, LineageKey, Place, PqTrust};

/// The most revisions, and bytes, a lineage walk reads.
pub const LINEAGE_REVISIONS: usize = 1000;
pub const LINEAGE_BYTES: u64 = 64 * 1024 * 1024;

/// Where a vault stands among this machine's places for its id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// No trust file for the id: no places, nothing to decide.
    NoRecords,
    /// The trust file lists the place.
    Listed,
    /// A new place; `lineage` says whether the lineage check passed.
    New { lineage: bool },
}

/// The place of a vault and where it stands.
#[derive(Clone, Debug)]
pub struct PlaceInfo {
    pub place: Place,
    pub state: State,
}

/// Proof that a write may list its place in `places` (rule 7): the place
/// is listed already, passed the lineage check, has no records for the id
/// yet, or a person answered the place decision "same vault". Only this
/// module makes one ([`PlaceInfo::cleared`], [`decide`]), so a trust-file
/// write that skipped the check cannot list its place: it can only write
/// with [`crate::pqtrust::At::Unlisted`].
#[derive(Debug, Clone)]
pub struct Cleared {
    place: Place,
    vault_id: String,
    /// Made where the id had no records: it lists the place only when the
    /// write still finds none under the lock set.
    fresh_only: bool,
}

impl Cleared {
    /// The place the proof is for.
    pub(crate) fn place(&self) -> &Place {
        &self.place
    }

    /// The vault id the proof is for.
    pub(crate) fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// Whether it holds only while the id has no records.
    pub(crate) fn fresh_only(&self) -> bool {
        self.fresh_only
    }

    /// The proof for a write that makes the first records of `vault_id`
    /// (a new vault, a copy's new id): with no records there is nothing to
    /// decide, and the place is listed only if the write still finds none
    /// under the lock set.
    pub fn first_records(path: &Path, vault_id: &str) -> Self {
        Self {
            place: Place::of(&path.to_string_lossy()),
            vault_id: vault_id.to_string(),
            fresh_only: true,
        }
    }

    /// A proof for unit tests of the trust file, which exercise storage
    /// without a vault file.
    #[cfg(test)]
    pub(crate) fn for_tests(vault_path: &str, vault_id: &str) -> Self {
        Self {
            place: Place::of(vault_path),
            vault_id: vault_id.to_string(),
            fresh_only: false,
        }
    }
}

impl PlaceInfo {
    /// The proof that a write of vault `vault_id` may list this place:
    /// `None` at a new place that failed the lineage check, which needs
    /// [`decide`].
    pub fn cleared(&self, vault_id: &str) -> Option<Cleared> {
        let fresh_only = match self.state {
            State::New { lineage: false } => return None,
            State::NoRecords => true,
            State::Listed | State::New { lineage: true } => false,
        };
        Some(Cleared {
            place: self.place.clone(),
            vault_id: vault_id.to_string(),
            fresh_only,
        })
    }

    /// Whether the place is new.
    pub fn is_new(&self) -> bool {
        matches!(self.state, State::New { .. })
    }

    /// Whether this place is read-only until the place decision: new, and
    /// the lineage check failed.
    pub fn read_only(&self) -> bool {
        self.state == State::New { lineage: false }
    }
}

/// Whether the lineage check may cache a definitive failure in
/// `pq-<vault id>.lineage`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cache {
    /// Cache it: every command but the ones that write nothing.
    Write,
    /// Never write it: a command that writes nothing at all (`murk salvage`,
    /// `murk diff`) still reads a cached failure, and walks again otherwise.
    ReadOnly,
}

/// The lineage check of the vault `file` at `path`, whose bytes are
/// `bytes`, against `records` (rule 7): the working file, or one of the
/// first 1,000 revisions of its path from HEAD (64 MiB at most), has a fork
/// fingerprint in `accepted_heads`. A definitive failure is cached unless
/// `cache` is [`Cache::ReadOnly`]; a cached one is not walked again.
pub fn lineage(
    path: &Path,
    bytes: &[u8],
    file: &Vault4,
    records: &PqTrust,
    place: &Place,
    cache: Cache,
) -> bool {
    if records.accepted(&file.fork_fingerprint()) {
        return true;
    }
    let Some(repo) = place.repo.clone() else {
        return false;
    };
    let Ok(abs) = std::path::absolute(path) else {
        return false;
    };
    let Some(head) = crate::git::head_commit(&abs) else {
        return false;
    };
    let id = &records.vault_id;
    let key = LineageKey {
        repo,
        path: place.path.clone(),
        head,
        file_sha256: sha256_hex(bytes),
        heads_sha256: records.heads_sha256(),
    };
    if pqtrust::lineage_failed(id, &key) {
        return false;
    }
    match crate::git::lineage_walk(&abs, LINEAGE_REVISIONS, LINEAGE_BYTES, |b| {
        format::parse(b)
            .is_ok_and(|v| v.body.vault_id == *id && records.accepted(&v.fork_fingerprint()))
    }) {
        crate::git::LineageWalk::Found => true,
        crate::git::LineageWalk::NotFound { definitive } => {
            if definitive && cache == Cache::Write {
                pqtrust::cache_lineage_failure(&path.to_string_lossy(), id, key);
            }
            false
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Where the vault `file` at `path` (with `bytes`) stands for `records`,
/// and the first-use notice at a new place, given once per process. `cache`
/// says whether a definitive lineage failure is cached ([`lineage`]).
pub fn assess(
    path: &Path,
    bytes: &[u8],
    file: &Vault4,
    records: Option<&PqTrust>,
    cache: Cache,
) -> PlaceInfo {
    static NOTICED: OnceLock<()> = OnceLock::new();
    let place = Place::of(&path.to_string_lossy());
    let Some(r) = records else {
        return PlaceInfo {
            place,
            state: State::NoRecords,
        };
    };
    if r.lists(&place) {
        return PlaceInfo {
            place,
            state: State::Listed,
        };
    }
    let lineage = lineage(path, bytes, file, r, &place, cache);
    if NOTICED.set(()).is_ok() {
        eprintln!("notice {}", notice(path, r, &place, !lineage));
    }
    PlaceInfo {
        place,
        state: State::New { lineage },
    }
}

/// The other places of `r` than `place`, as people read them.
pub fn others(r: &PqTrust, place: &Place) -> Vec<String> {
    r.other_places(place).iter().map(Place::show).collect()
}

/// Every place of `r`, as people read them.
pub fn all(r: &PqTrust) -> Vec<String> {
    let mut v = r.places.clone();
    v.sort_by_key(|p| std::cmp::Reverse(p.seq));
    v.into_iter()
        .map(|p| {
            Place {
                repo: p.repo,
                path: p.path,
            }
            .show()
        })
        .collect()
}

fn list(places: &[String]) -> String {
    if places.is_empty() {
        "no other place".into()
    } else {
        places.join(", ")
    }
}

/// The first-use notice (rule 7, First use at a place).
pub fn notice(path: &Path, r: &PqTrust, place: &Place, read_only: bool) -> String {
    let p = path.display();
    let mut text = format!(
        "{p} is a new place for vault {} on this machine, which already holds its trust records from {} (counter {}). They apply here: removals, trusted signers and marks recorded at any of these places hold at {p}, and what {p} records holds at them. If {p} is a separate vault, stop and give it its own id with `murk init --pq --from-copy`",
        r.vault_id,
        list(&others(r, place)),
        r.generation
    );
    if read_only {
        use std::fmt::Write;
        let _ = write!(
            text,
            ". No revision of {p} matches a vault this machine accepted for this id, so murk reads it read-only: every record applies, and nothing is recorded until you say at a terminal whether it is the same vault"
        );
    }
    text
}

/// The question of the place decision.
pub struct Question {
    /// The new place, as given.
    pub path: String,
    pub vault_id: String,
    /// The known places, each with whether it still exists.
    pub known: Vec<(String, bool)>,
    /// The overall mark.
    pub counter: u64,
    /// The branch marks.
    pub marks: Vec<(String, u64)>,
    /// Why the decision is needed: a refusal, or the lineage check.
    pub reason: String,
    /// What the command would change in the records.
    pub changes: Vec<String>,
}

/// The answer to the place decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// P is the same vault as the one known at the other places.
    Same,
    /// P is a different vault that carries the same id.
    Different,
    /// The question cannot be asked here: no terminal, agent context,
    /// `MURK_STRICT` or `--yes`.
    CannotAsk,
}

type Decider = Box<dyn Fn(&Question) -> Answer + Send + Sync>;

static DECIDER: OnceLock<Decider> = OnceLock::new();

/// Install the place decision's question (the command line's, at the
/// terminal: `/dev/tty`, or the Windows console). Without one, the decision
/// cannot be asked.
pub fn set_decider(f: impl Fn(&Question) -> Answer + Send + Sync + 'static) {
    let _ = DECIDER.set(Box::new(f));
}

fn ask(q: &Question) -> Answer {
    if crate::hardening::agent_context() || crate::hardening::strict_mode() {
        return Answer::CannotAsk;
    }
    DECIDER.get().map_or(Answer::CannotAsk, |f| f(q))
}

/// The trust facts the question showed: the records without `seq`, the
/// places and the accepted heads, pending removals counted as committed.
fn facts(r: &PqTrust) -> PqTrust {
    let mut f = r.clone();
    f.commit_pending();
    f.seq = 0;
    f.places.clear();
    f.accepted_heads.clear();
    f
}

/// Ask the place decision for `path` (vault id `id`) at `info`'s place,
/// with `records` as read and `reason` the refusal or lineage failure that
/// makes it needed. On "same vault", list the place under the lock set,
/// refusing when a fact the question showed changed meanwhile, and return
/// the proof that later writes may list it: the caller then judges the
/// vault again as at a listed place. Any other answer refuses, and nothing
/// is written.
pub fn decide(
    path: &Path,
    info: &PlaceInfo,
    records: &PqTrust,
    reason: &str,
    changes: Vec<String>,
) -> Result<Cleared, String> {
    let p = path.display().to_string();
    let id = records.vault_id.clone();
    let others: Vec<String> = others(records, &info.place);
    let known = records
        .other_places(&info.place)
        .into_iter()
        .map(|pl| (pl.show(), pl.exists()))
        .collect();
    let q = Question {
        path: p.clone(),
        vault_id: id.clone(),
        known,
        counter: records.generation,
        marks: records
            .branches
            .iter()
            .map(|(b, n)| (b.clone(), *n))
            .collect(),
        reason: reason.to_string(),
        changes,
    };
    match ask(&q) {
        Answer::CannotAsk => Err(format!(
            "{p} is a new place for vault {id} on this machine, and {reason}. Nothing was changed. Run murk at a terminal to say whether {p} is the same vault as the one known at {}",
            list(&others)
        )),
        Answer::Different => Err(different(&p, &others)),
        Answer::Same => {
            let shown = facts(records);
            let cleared = Cleared {
                place: info.place.clone(),
                vault_id: id.clone(),
                fresh_only: false,
            };
            let at = pqtrust::At::Listing(&cleared);
            pqtrust::update(&path.to_string_lossy(), &id, "trust", at, |txn| {
                if facts(txn) == shown {
                    Ok(())
                } else {
                    Err(format!(
                        "the trust records for vault {id} changed while you were deciding; run the command again"
                    ))
                }
            })
            .map_err(String::from)?;
            Ok(cleared)
        }
    }
}

/// The refusal after the answer "different vault".
pub fn different(p: &str, others: &[String]) -> String {
    format!(
        "{p} is a separate vault that carries the id of a vault this machine already knows (at {}). Give it its own id with `murk init --pq --from-copy`",
        list(others)
    )
}

/// The reason given when a new place fails the lineage check.
pub const NO_LINEAGE: &str = "no revision there matches a vault this machine accepted for this id";

/// The note of a command that changes the trust records shared by every
/// place (rule 7, Changes reach every place): `None` with no other place.
pub fn changes_reach(r: &PqTrust, place: &Place) -> Option<String> {
    let others = others(r, place);
    (!others.is_empty()).then(|| {
        format!(
            "this changes the trust records of vault {} at every place on this machine: {}",
            r.vault_id,
            others.join(", ")
        )
    })
}
