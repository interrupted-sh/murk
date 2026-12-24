// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::path::{Path, PathBuf};

use super::reads::{collision, judge_pq};
use super::{
    FileState, Files, Kind, LegacyCopy, NO_HEAD, Observed, Place, PqTrust, WitnessState, closed,
    files, legacy_file, lock, lock_with, names_files, observe, observe_files, other_kind_message,
    pause, read_opt, stop_after, too_large_message, too_large_write_message, trust_limit,
    witness_bytes, write_legacy_once, write_refused,
};
use crate::pins::{self, TrustPin};
use crate::vault4::places;

// ── Writes ──

/// Why no 4.0 write can happen for `vault_path`, checked before anything is
/// written (rule 7, Every 4.0 write takes the lock): no home directory, a
/// read-only pin directory, or `MURK_NO_SIGNER_PIN`.
pub fn write_guard(vault_path: &str) -> Result<(), String> {
    if pins::pin_writes_off() {
        return Err(write_refused(
            "MURK_NO_SIGNER_PIN is set",
            "Unset MURK_NO_SIGNER_PIN",
        ));
    }
    let Some(pin) = pins::pin_path(vault_path) else {
        return Err(write_refused(
            "there is no usable home directory for its trust records, or git tracks a file in the trust pin directory",
            "Set HOME to a writable absolute directory outside any repository",
        ));
    };
    let dir = pin.parent().unwrap_or(Path::new("."));
    let existing = dir.ancestors().find(|d| d.exists()).unwrap_or(dir);
    if !pins::dir_writable(existing) {
        return Err(write_refused(
            &format!("the trust pin directory {} is read-only", dir.display()),
            &format!("Make {} writable", existing.display()),
        ));
    }
    Ok(())
}

/// The first recording of a move (SPEC.md, M6, M13): [`update`] for a vault
/// id this machine holds as 3.x and records no 4.0 file for yet. Takes the
/// 4.0 lock set of the id, hands `f` fresh records (the migration judgement
/// seeds them), lists the place, and writes in the order of M13: the kept 3.x
/// records, the trust file (stop point `pq-json`), the witness, then the pin
/// marker (stop point `pin`). Refuses when the machine already holds 4.0
/// records for the id.
pub fn update_move<T>(
    vault_path: &str,
    vault_id: &str,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    use UpdateError::{Refused, Unlocked, Unwritten};
    write_guard(vault_path).map_err(Unlocked)?;
    if let Some(refusal) = collision(vault_path, vault_id, true) {
        return Err(Refused(refusal));
    }
    let files = files(vault_path, vault_id).ok_or_else(|| {
        Unlocked(write_refused(
            "there is no usable home directory",
            "Set HOME to a writable absolute directory",
        ))
    })?;
    let cleared = places::Cleared::first_records(Path::new(vault_path), vault_id);
    let place = At::Listing(&cleared)
        .place(vault_path, vault_id)
        .map_err(Refused)?;
    // Every 3.x pin of the id is locked: the move replaces what they hold
    // (SPEC.md, M6, M13).
    let pins_of_id: Vec<PathBuf> = crate::handover::pin_states_of(vault_id)
        .keys()
        .filter_map(|name| pins::pin_dir().map(|d| d.join(name)))
        .collect();
    let held = lock_with(vault_path, vault_id, None, &pins_of_id, &files).map_err(Unlocked)?;
    let o = observe_files(held.read_files()).map_err(Refused)?;
    if o.kind_of(vault_id) == Some(Kind::Pq)
        || !matches!(o.file, FileState::Missing)
        || o.witness != WitnessState::Missing
    {
        return Err(Refused(format!(
            "this machine already holds post-quantum trust records for vault {vault_id}, so its move is not recorded again. Nothing was changed. Run the command again"
        )));
    }
    let target = held.write_files();
    let records = PqTrust::fresh(vault_id);
    let mut txn = Txn {
        before: records.clone(),
        records,
        fresh: true,
        trust: target.trust.clone().ok_or_else(|| {
            Unlocked(format!(
                "internal error: vault id {vault_id} names no post-quantum trust file"
            ))
        })?,
        on_disk: None,
        witness: target.witness.clone(),
        witness_last: true,
        legacy: None,
        listing: place.map(|(p, _)| p.clone()),
        replace_other: false,
        replaced: false,
    };
    let out = f(&mut txn).map_err(Refused)?;
    let mut records = std::mem::replace(&mut txn.records, PqTrust::fresh(vault_id));
    txn.settle(&mut records);
    txn.records = records;
    txn.write("pq-json").map_err(Unwritten)?;
    finish_marker(&o, &target, &txn.records, false).map_err(Unwritten)?;
    pause("MURK_TEST_PAUSE_AFTER_UNLOCK");
    Ok(out)
}

/// The records of one [`update`], under the lock set. Derefs to the
/// records; [`Txn::write`] replaces the trust file with them mid-way (rule
/// 12's pending removal before the vault rename).
#[allow(clippy::struct_excessive_bools)] // each a separate fact of this write
pub struct Txn {
    records: PqTrust,
    /// The records as the lock set found them (pending removals completed):
    /// what the write's own marks are measured against.
    before: PqTrust,
    fresh: bool,
    trust: PathBuf,
    on_disk: Option<Vec<u8>>,
    /// The witness to write before the first write of the trust file, when
    /// it is missing (or, in a recovery, unreadable).
    witness: Option<PathBuf>,
    /// Whether the witness comes after the trust file instead: the first
    /// recording of a move (SPEC.md, M13, Why this order).
    witness_last: bool,
    /// The kept 3.x records the first recording of a move writes, once,
    /// before its trust file: the file and its bytes.
    legacy: Option<(PathBuf, Vec<u8>)>,
    /// The place this write may list: only from a [`places::Cleared`]
    /// proof ([`At`]).
    listing: Option<Place>,
    /// Whether this write may replace a pin marker that names another
    /// post-quantum vault id ([`Txn::replace_other_marker`]).
    replace_other: bool,
    /// Whether the vault file this write records was already renamed into
    /// place ([`Txn::vault_replaced`]).
    replaced: bool,
}

impl Txn {
    /// Say that the vault file this write records is now renamed into place
    /// (the publication of a move, SPEC.md, M13). A refusal of the write that
    /// follows can no longer say that nothing was written or changed, or
    /// advise as if so: [`Txn::closing`] and the size check leave those
    /// sentences out and give the cause alone.
    pub fn vault_replaced(&mut self) {
        self.replaced = true;
    }

    /// The message of a refusal that changed nothing: `cause`, then
    /// `closing`, which says so and what to do about it ([`closed`]).
    pub fn closing(&self, cause: String, closing: &str) -> String {
        closed(cause, closing, self.replaced)
    }

    /// List the place this write may list (none for [`At::Unlisted`]) and
    /// mark `forks` as accepted now, for a write `f` makes itself before
    /// the update's own (`murk init --pq --from-copy`'s trust file before
    /// its rename).
    pub fn touch_now(&mut self, forks: &[String]) {
        let place = self.listing.clone();
        self.records.touch(place.as_ref(), forks);
    }
}

impl std::ops::Deref for Txn {
    type Target = PqTrust;
    fn deref(&self) -> &PqTrust {
        &self.records
    }
}

impl std::ops::DerefMut for Txn {
    fn deref_mut(&mut self) -> &mut PqTrust {
        &mut self.records
    }
}

impl Txn {
    /// Let this write replace a pin marker at the path that names another
    /// post-quantum vault id. Only a write that judged the vault by that
    /// id's records, or made the new id from it, does: `murk trust` (rule
    /// 9, N1) and `murk init --pq --from-copy`. Any other write leaves such
    /// a marker as it is, so the next `murk trust` still finds the old id.
    pub fn replace_other_marker(&mut self) {
        self.replace_other = true;
    }

    /// Whether the machine had no records for this vault when the lock was
    /// taken.
    pub fn is_fresh(&self) -> bool {
        self.fresh
    }

    /// Replace the trust file with the records as they are now, one atomic
    /// replace with the stop points `<point>.tmp-written` and
    /// `<point>.renamed`, then the stop point `<point>` itself. Writes
    /// nothing when the file already holds these bytes, and nothing, the
    /// witness included, when the file would be larger than the limit
    /// (rule 14, The trust file's size). The first write writes the witness
    /// first when it is missing (rule 7, The loss witness), durable before
    /// the trust file, with the stop point `witness` in a first trust.
    pub fn write(&mut self, point: &str) -> Result<(), String> {
        self.records.sync_legacy_cuts();
        let bytes = self.records.to_bytes()?;
        check_size(&self.records, bytes.len(), self.replaced)?;
        if !self.witness_last
            && let Some(w) = self.witness.take()
        {
            atomic_replace(&w, &witness_bytes(&self.records.vault_id)?, "witness")?;
            if self.fresh {
                stop_after("witness");
            }
        }
        if let Some((path, copy)) = self.legacy.take() {
            write_legacy_once(&path, &copy, self.on_disk.is_some())?;
        }
        if self.on_disk.as_deref() != Some(bytes.as_slice()) {
            atomic_replace(&self.trust, &bytes, point)?;
            self.on_disk = Some(bytes);
        }
        // A move's first recording stops after the trust file and before the
        // witness (M13: "trust file, no witness").
        stop_after(point);
        if self.witness_last
            && let Some(w) = self.witness.take()
        {
            atomic_replace(&w, &witness_bytes(&self.records.vault_id)?, "witness")?;
            stop_after("witness");
        }
        Ok(())
    }

    /// Keep the 3.x records `copy` holds at `pq-<id>.legacy` when this write
    /// writes the trust file, before it (SPEC.md, M6, The 3.x records stay),
    /// and write the witness after the trust file, not before it (M13).
    pub fn keep_legacy(&mut self, copy: &LegacyCopy) -> Result<(), String> {
        let path = legacy_file(&self.records.vault_id).ok_or_else(|| {
            format!(
                "internal error: vault id {} names no kept 3.x records",
                self.records.vault_id
            )
        })?;
        self.legacy = Some((path, copy.to_bytes()?));
        self.witness_last = true;
        Ok(())
    }

    /// Refuse, before anything is published (rule 14, The trust file's
    /// size), when the trust file would be larger than the limit with
    /// `records`, the records a publish is about to hold, and what every
    /// write adds to them (its place and its new heads). A publish calls it
    /// before it renames the vault into place: its trust file is written
    /// after.
    pub fn ensure_fits(&self, records: &PqTrust) -> Result<(), String> {
        let mut settled = records.clone();
        self.settle(&mut settled);
        let bytes = settled.canonical_in_place()?;
        check_size(&settled, bytes.len(), self.replaced)
    }

    /// What every write ends with, when `records` (the ones `f` changed)
    /// differ from the ones it found or list a new place: the place and the
    /// heads that are new are marked as touched. A write that lists no place
    /// adds no accepted head either (rule 7): a head is accepted only
    /// through a place that passed the lineage check or the place decision,
    /// so an unlisted write (`--unverify`, a write at a place this machine
    /// has not cleared) cannot widen the lineage check. Fresh records list
    /// nothing yet and keep their heads. A write touches its place when it
    /// records anything or lists the place for the first time (Encodings,
    /// `seq`): a keyed merge at a listed place that removes nobody leaves
    /// the file as it was.
    fn settle(&self, records: &mut PqTrust) {
        let listed = self.listing.as_ref();
        let heads = if listed.is_none() && !self.fresh {
            Vec::new()
        } else {
            new_heads(&self.before, records)
        };
        if *records != self.before || listed.is_some_and(|p| !self.before.lists(p)) {
            records.touch(listed, &heads);
        }
    }
}

/// Refuse the write of `records` as a file of `len` bytes when `len` is more
/// than the limit (rule 14, The trust file's size).
fn check_size(records: &PqTrust, len: usize, replaced: bool) -> Result<(), String> {
    let len = len as u64;
    if len > trust_limit() {
        return Err(too_large_write_message(records, len, replaced));
    }
    Ok(())
}

/// Why [`update`] changed nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    /// A trust decision: the records read under the lock refuse (a lost or
    /// unreadable trust file, the kind, a vault id collision, a corrupt
    /// pin), or the change itself refused.
    Refused(String),
    /// The records could not be locked, so nothing was read or judged
    /// under the lock: no usable home, a read-only pin directory,
    /// `MURK_NO_SIGNER_PIN`, a lock that could not be taken, or
    /// candidates that moved at every attempt.
    Unlocked(String),
    /// The records were read and judged under the lock, but writing the
    /// trust file, the witness or the pin failed.
    Unwritten(String),
}

impl UpdateError {
    /// The message, whatever the kind.
    pub fn message(&self) -> &str {
        match self {
            Self::Refused(m) | Self::Unlocked(m) | Self::Unwritten(m) => m,
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl From<UpdateError> for String {
    fn from(e: UpdateError) -> Self {
        match e {
            UpdateError::Refused(m) | UpdateError::Unlocked(m) | UpdateError::Unwritten(m) => m,
        }
    }
}

/// The fork fingerprints a write marked: the overall head and each branch
/// head that `after` holds and `before` did not.
fn new_heads(before: &PqTrust, after: &PqTrust) -> Vec<String> {
    let mut out = Vec::new();
    if after.head != before.head && after.head != NO_HEAD {
        out.push(after.head.clone());
    }
    for (b, h) in &after.branch_heads {
        if before.branch_heads.get(b) != Some(h) && h != NO_HEAD && !out.contains(h) {
            out.push(h.clone());
        }
    }
    out
}

/// Change the trust records of the 4.0 vault `vault_id` at `vault_path`.
///
/// Refuses before anything is written with no home directory, a read-only
/// pin directory or `MURK_NO_SIGNER_PIN` ([`write_guard`]). Takes the 4.0
/// lock set, reads the files again under it (the refusals of [`read`](super::read)
/// apply, so a lost file stays refused: its way out is [`recover`]),
/// commits any pending removal left by an earlier save (except for a load,
/// `point` `load`: a read never completes one), and hands `f` the records
/// (or fresh ones, [`Txn::is_fresh`]). When `f` succeeds, the place of
/// `vault_path` and every mark `f` set are touched ([`PqTrust::touch`]),
/// the trust file is replaced at `point` (see [`Txn::write`]; the witness
/// first when it is missing), and then the pin marker is written when it
/// changed; a save (`point` `pq-json`) stops at `pin` after it. When `f`
/// fails, nothing more is written. `f` runs under the lock set: it must not
/// take a lock (see [`pins::LOCK_ORDER`]). The error says whether the
/// records refused ([`UpdateError::Refused`], `f`'s own error included),
/// could not be locked and so were not judged ([`UpdateError::Unlocked`]),
/// or were judged but not written ([`UpdateError::Unwritten`]).
pub fn update<T>(
    vault_path: &str,
    vault_id: &str,
    point: &str,
    at: At<'_>,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    update_also(vault_path, vault_id, None, point, at, f)
}

/// [`update`], also holding the vault id lock of `also`, so that `f` reads
/// that id's records as no writer of it can change them: `murk trust` of a
/// vault id with no records here, whose keys the records of the id the pin
/// at its path names judge (rule 9, A new key in `murk trust`). The id
/// locks are taken with the rest of the set, in sorted order.
pub fn update_also<T>(
    vault_path: &str,
    vault_id: &str,
    also: Option<&str>,
    point: &str,
    at: At<'_>,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    use UpdateError::{Refused, Unlocked};
    write_guard(vault_path).map_err(Unlocked)?;
    if let Some(refusal) = collision(vault_path, vault_id, true) {
        return Err(Refused(refusal));
    }
    let files = files(vault_path, vault_id).ok_or_else(|| {
        Unlocked(write_refused(
            "there is no usable home directory",
            "Set HOME to a writable absolute directory",
        ))
    })?;
    let place = at.place(vault_path, vault_id).map_err(Refused)?;
    let out = update_locked(vault_path, vault_id, also, point, &files, place, f);
    pause("MURK_TEST_PAUSE_AFTER_UNLOCK");
    out
}

/// [`update`] from the lock set on: the pin it reads and writes comes only
/// from the candidates [`lock`] verified and holds. The lock set is
/// released on return.
/// Whether a trust-file write lists its place (rule 7, First use at a
/// place): only with the proof [`places::Cleared`] that the place may be
/// listed; [`At::Unlisted`] writes leave `places` as they are (`murk trust
/// --unverify`, which the place decision does not cover).
#[derive(Debug, Clone, Copy)]
pub enum At<'a> {
    Listing(&'a places::Cleared),
    Unlisted,
}

impl<'a> At<'a> {
    /// The place to list, with whether only a fresh write lists it; the
    /// proof must be for this path and id.
    fn place(self, vault_path: &str, vault_id: &str) -> Result<Option<(&'a Place, bool)>, String> {
        match self {
            At::Unlisted => Ok(None),
            At::Listing(c) if c.vault_id() == vault_id && *c.place() == Place::of(vault_path) => {
                Ok(Some((c.place(), c.fresh_only())))
            }
            At::Listing(_) => Err(format!(
                "internal error: the place proof is not for {vault_path} and vault id {vault_id}"
            )),
        }
    }
}

fn update_locked<T>(
    vault_path: &str,
    vault_id: &str,
    also: Option<&str>,
    point: &str,
    files: &Files,
    place: Option<(&Place, bool)>,
    f: impl FnOnce(&mut Txn) -> Result<T, String>,
) -> Result<T, UpdateError> {
    use UpdateError::{Refused, Unlocked, Unwritten};
    let held = lock(vault_path, vault_id, also, files).map_err(Unlocked)?;
    let o = observe_files(held.read_files()).map_err(Refused)?;
    let current = judge_pq(vault_path, vault_id, &o).map_err(Refused)?;
    let fresh = current.is_none();
    let mut records = current.unwrap_or_else(|| PqTrust::fresh(vault_id));
    // A read never completes a pending removal (rule 12): only a write that
    // holds the lock does. A load records only what it accepted.
    if point != "load" {
        records.commit_pending();
    }
    let target = held.write_files();
    let listed = place.and_then(|(p, fresh_only)| (!fresh_only || fresh).then_some(p));
    let mut txn = Txn {
        before: records.clone(),
        records,
        fresh,
        trust: target.trust.clone().ok_or_else(|| {
            Unlocked(format!(
                "internal error: vault id {vault_id} names no post-quantum trust file"
            ))
        })?,
        on_disk: o.file_bytes.clone(),
        witness: (o.witness == WitnessState::Missing)
            .then(|| target.witness.clone())
            .flatten(),
        witness_last: false,
        legacy: None,
        listing: listed.cloned(),
        replace_other: false,
        replaced: false,
    };
    let out = f(&mut txn).map_err(Refused)?;
    let mut records = std::mem::replace(&mut txn.records, PqTrust::fresh(vault_id));
    txn.settle(&mut records);
    txn.records = records;
    txn.write(point).map_err(Unwritten)?;
    finish_marker(&o, &target, &txn.records, txn.replace_other).map_err(Unwritten)?;
    Ok(out)
}

pub(super) fn lock_refusal(files: &Files, e: pins::LockError) -> String {
    let dir = files.pin.parent().unwrap_or(Path::new("."));
    if e.read_only() {
        write_refused(
            &format!("the trust pin directory {} is read-only", dir.display()),
            &format!("Make {} writable", dir.display()),
        )
    } else {
        e.into()
    }
}

/// Write the pin marker for `records` at `target` when the pin there does
/// not hold it, then the stop point `pin` (a save's step 4, a copy's last
/// write).
fn finish_marker(
    o: &Observed,
    target: &Files,
    records: &PqTrust,
    replace_other: bool,
) -> Result<(), String> {
    // A marker of another post-quantum vault id keeps the link to that id's
    // records (rule 9, N1) until a write that judged the vault by them.
    if !replace_other
        && o.pin
            .as_ref()
            .is_some_and(|p| p.marker && p.vault_id != records.vault_id && names_files(&p.vault_id))
    {
        stop_after("pin");
        return Ok(());
    }
    let marker = marker_bytes(records)?;
    let held = if target.pin == o.files.pin {
        o.pin_bytes.clone()
    } else {
        read_opt(&target.pin)?
    };
    if let Some(marker) = marker
        && held.as_deref() != Some(marker.as_slice())
    {
        if o.pin
            .as_ref()
            .is_some_and(|p| !p.vault_id.is_empty() && p.vault_id != records.vault_id)
        {
            eprintln!(
                "warn the trust pin {} named another vault id. murk replaces it with the marker of post-quantum vault {}",
                o.files.pin.display(),
                records.vault_id
            );
        }
        pins::write_pin_file(&target.pin, &marker)
            .map_err(|e| format!("cannot write trust pin {}: {e}", target.pin.display()))?;
    }
    stop_after("pin");
    Ok(())
}

/// The pin marker for `records`: the vault id and `ever_trusted` holding the
/// recipient fingerprints of the vault it recorded, every other field empty.
/// `None` when the records hold no recipient yet.
fn marker_bytes(records: &PqTrust) -> Result<Option<Vec<u8>>, String> {
    let mut keys = records.ever_trusted.clone();
    keys.extend(records.trusted.iter().cloned());
    if keys.is_empty() {
        return Ok(None);
    }
    let pin = TrustPin {
        v: pins::PIN_VERSION,
        vault_id: records.vault_id.clone(),
        ever_trusted: keys,
        ..TrustPin::default()
    };
    serde_json::to_vec_pretty(&pin)
        .map(Some)
        .map_err(|e| format!("trust pin: {e}"))
}

/// Rule 7's recovery for the 4.0 vault `vault_id` at `vault_path`: `murk
/// trust` reviewed the vault as on a fresh machine, at any place of the id.
/// Under the lock set, an unreadable trust file, or one naming another id,
/// is first kept at `pq-<id>.json.bad-<unix time>` (or `…-<n>`, the
/// smallest `n` from 1 that names no file; never overwriting), and the
/// directory fsynced (stop point `recovery-kept`). Then `f` builds the
/// records from fresh ones, and they are written at the point `trust`, the
/// witness first when it is missing or unreadable, then the marker. Nothing
/// is read from the old file. Refused when the records are readable for
/// the id (use [`update`]) and when rule 6 gives the id as 3.x.
pub fn recover(
    vault_path: &str,
    vault_id: &str,
    at: At<'_>,
    f: impl FnOnce(&mut Txn) -> Result<(), String>,
) -> Result<(), String> {
    write_guard(vault_path)?;
    if let Some(refusal) = collision(vault_path, vault_id, true) {
        return Err(refusal);
    }
    let files = files(vault_path, vault_id).ok_or_else(|| {
        write_refused(
            "there is no usable home directory",
            "Set HOME to a writable absolute directory",
        )
    })?;
    let place = at.place(vault_path, vault_id)?;
    let held = lock(vault_path, vault_id, None, &files)?;
    let o = observe_files(held.read_files())?;
    if o.kind_of(vault_id) == Some(Kind::Legacy) {
        return Err(other_kind_message(vault_path, vault_id, &o.files.pin));
    }
    if let FileState::Valid(t) = &o.file
        && t.vault_id == vault_id
    {
        return Err(format!(
            "internal error: the post-quantum trust records for {vault_path} are readable, so there is nothing to recover"
        ));
    }
    let trust = o
        .files
        .trust
        .clone()
        .ok_or_else(|| format!("internal error: vault id {vault_id} names no trust file"))?;
    match (&o.file_bytes, &o.file) {
        (Some(bytes), _) => {
            keep_bad(&trust, bytes)?;
            stop_after("recovery-kept");
        }
        // It exists but its bytes cannot be read (no permission, a
        // directory): they cannot be kept aside, so nothing replaces them.
        (None, FileState::TooLarge { bytes }) => {
            return Err(too_large_message(
                vault_id,
                &trust.display().to_string(),
                *bytes,
            ));
        }
        (None, FileState::Unreadable { error }) => {
            return Err(format!(
                "the post-quantum trust file {} cannot be read ({error}), so murk cannot keep its bytes before it writes a new one. Nothing was changed. Make the file readable, or move it out of the way yourself, then run `murk trust` again",
                trust.display()
            ));
        }
        (None, _) => {}
    }
    let target = held.write_files();
    let mut txn = Txn {
        records: PqTrust::fresh(vault_id),
        before: PqTrust::fresh(vault_id),
        fresh: true,
        trust,
        on_disk: None,
        witness: (o.witness != WitnessState::Valid(vault_id.to_string()))
            .then(|| target.witness.clone())
            .flatten(),
        witness_last: false,
        legacy: None,
        listing: place.map(|(p, _)| p.clone()),
        replace_other: false,
        replaced: false,
    };
    f(&mut txn)?;
    let heads = new_heads(&PqTrust::fresh(vault_id), &txn.records);
    txn.records.touch(place.map(|(p, _)| p), &heads);
    txn.write("trust")?;
    finish_marker(&o, &target, &txn.records, false)
}

/// Whether, in the loss state of `vault_id` at `vault_path`, this machine
/// evidently held trust records for the id: its trust file exists and does
/// not read for the id, or the pin at the path carries the marker for it
/// (written only after a trust file). A witness with no trust file and no
/// marker is also what a first trust that stopped before its trust file
/// leaves, so it alone is not such evidence (rule 7, Loss).
pub fn held_records(vault_path: &str, vault_id: &str) -> bool {
    observe(vault_path, vault_id)
        .ok()
        .flatten()
        .is_some_and(|o| !matches!(o.file, FileState::Missing) || o.marker_for(vault_id))
}

/// Whether the trust records of the vault id `vault_id` at `vault_path` are
/// in the loss state (what [`recover`] is for). A trust file that is too
/// large is never in it (rule 14, The trust file's size).
pub fn is_lost(vault_path: &str, vault_id: &str) -> bool {
    observe(vault_path, vault_id)
        .ok()
        .flatten()
        .is_some_and(|o| {
            o.kind_of(vault_id) != Some(Kind::Legacy)
                && !matches!(o.file, FileState::TooLarge { .. })
                && judge_pq(vault_path, vault_id, &o).is_err()
        })
}

/// Keep `bytes`, the trust file at `trust`, at `<trust>.bad-<unix time>`,
/// or `…-<n>` with the smallest `n` from 1 that names no existing file: a
/// hard link to the file when it still holds `bytes`, else (or where links
/// are not supported) a new file written and fsynced. Never overwrites.
/// Then fsyncs the directory.
fn keep_bad(trust: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let name = trust
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = trust.parent().unwrap_or(Path::new("."));
    let same_bytes = read_opt(trust)?.as_deref() == Some(bytes);
    for n in 0u64.. {
        let target = if n == 0 {
            dir.join(format!("{name}.bad-{time}"))
        } else {
            dir.join(format!("{name}.bad-{time}-{n}"))
        };
        let linked = if same_bytes {
            std::fs::hard_link(trust, &target)
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
        };
        match linked {
            Ok(()) => return fsync_dir(trust),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {}
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&target) {
            Ok(mut file) => {
                file.write_all(bytes)
                    .and_then(|()| file.sync_all())
                    .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
                return fsync_dir(trust);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("cannot write {}: {e}", target.display())),
        }
    }
    unreachable!("u64 names run out")
}

/// Replace `path` with `bytes` atomically: a `0600` temporary file next to
/// it, written and fsynced (stop point `<point>.tmp-written`), renamed over
/// `path` (stop point `<point>.renamed`), then the directory fsynced. A
/// symlink at `path` is refused.
pub(crate) fn atomic_replace(path: &Path, bytes: &[u8], point: &str) -> Result<(), String> {
    use std::io::Write;

    let fail = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "cannot write {}: it is a symlink — refusing to follow it",
            path.display()
        ));
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(fail)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(fail)?;
    }
    tmp.write_all(bytes).map_err(fail)?;
    tmp.as_file().sync_all().map_err(fail)?;
    stop_after(&format!("{point}.tmp-written"));
    tmp.persist(path).map_err(|e| fail(e.error))?;
    stop_after(&format!("{point}.renamed"));
    fsync_dir(path)
}

/// fsync the directory that holds `path`, so a rename or link in it is
/// durable. A no-op where directories cannot be opened (Windows).
fn fsync_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let dir = path.parent().unwrap_or(Path::new("."));
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("cannot sync {}: {e}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
