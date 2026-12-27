// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::format::{self, Vault4};
use super::seal::Slot;
use super::{
    MAX_GENERATION_STEP, Member, Opened, Place, accept_as, b64d, check, epoch_records, grant, json,
    judge_record_free, open_checked, place_of, places, read_file, registry, replace_groups,
    unwrap_shared, values,
};
use crate::pq::fp_text;
use crate::pqtrust::{self, EpochRecord, PqTrust};
use crate::validate::show;

/// `MURK_TRUSTED_SIGNERS` for a 4.0 vault (rule 8): pair entries
/// `pq SHA256:<recipient> SHA256:<signer>`, separated by commas or newlines,
/// as recipient → signer fingerprint. `None` only when unset: the variable is
/// read as in 3.x ([`crate::trust::env_trusted_signers`]), so a value that is
/// not valid text or names no entry is refused by name, never taken for
/// unset. Any other entry, or two pairs for one recipient, is an error. The
/// refusal offers to set or unset the variable.
pub fn env_pairs() -> Result<Option<BTreeMap<String, String>>, String> {
    read_pairs(&format!(
        "{SET_PAIRS}, or unset {}",
        crate::trust::TRUSTED_SIGNERS_VAR
    ))
}

/// [`env_pairs`] for a command that cannot run without the variable
/// (`murk verify --signature-only`): the refusal offers only to set it.
pub fn env_pairs_needed() -> Result<Option<BTreeMap<String, String>>, String> {
    read_pairs(SET_PAIRS)
}

/// The way on from a `MURK_TRUSTED_SIGNERS` a 4.0 vault cannot use.
const SET_PAIRS: &str = "set it to the trusted signers' pair entries (each signer runs `murk trust --print-key` to print theirs)";

/// Read `MURK_TRUSTED_SIGNERS` as [`env_pairs`] says, with `way_on` as the
/// last line of a refusal of the value.
fn read_pairs(way_on: &str) -> Result<Option<BTreeMap<String, String>>, String> {
    let var = crate::trust::TRUSTED_SIGNERS_VAR;
    let Some(raw) = crate::trust::trusted_signers_text(way_on)? else {
        return Ok(None);
    };
    let mut out = BTreeMap::new();
    for entry in crate::trust::signer_entries(&raw, way_on)? {
        let (r, s) = format::pair_entry(&json::Path::root().at(var), entry).map_err(|_| {
            format!(
                "{var}: {} is not a pair entry. A post-quantum vault takes `pq SHA256:<recipient> SHA256:<signer>` (`murk trust --print-key` prints yours)",
                show(&crate::recipients::truncate_pubkey(entry))
            )
        })?;
        if let Some(other) = out.insert(r.to_string(), s.to_string())
            && other != s.to_string()
        {
            return Err(format!("{var} names two signing keys for {r}"));
        }
    }
    Ok(Some(out))
}

/// Rule 10's refusal of a vault signed by `key`, a key this machine
/// recorded as removed (committed or pending).
pub fn signed_by_removed(path: &Path, key: &str) -> String {
    format!(
        "{} is signed by {key}, which this machine recorded as removed from this vault. A vault its key signed after the removal is never loaded here; re-add {key} on purpose with `murk circle authorize` or `murk trust --re-add {key}`. To read this revision's values, use `murk salvage` on it (`murk salvage REV`) and add them again with the command it prints",
        path.display()
    )
}

/// Judge the vault's signer (rules 2 to 4 under Trust in a 4.0 vault): a
/// signer this machine recorded as removed is refused, and so is a vault
/// whose entries contradict the pairs this machine pins (rule 3). Under
/// `MURK_TRUSTED_SIGNERS` the variable names the signers and their pairs, and
/// the pinned pairs only tell a forgery from an untrusted signer. Otherwise
/// the signer is the loading key, or a trusted recipient, not removed, whose
/// recorded pair counts by the vouching rule ([`registry::believed`]) and
/// names the key the signature verified under.
pub(super) fn judge_signer(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
    records: Option<&PqTrust>,
    env: Option<&BTreeMap<String, String>>,
    path: &Path,
    groups: &registry::GroupMap,
) -> Result<(), String> {
    let signer = fp_text(&h.signer);
    let signer_fp = h.signer_key.fingerprint().to_string();
    if let Some(r) = records {
        if r.is_removed(&signer) {
            return Err(signed_by_removed(path, &signer));
        }
        if let Some(other) = r.pair_with_signer(&signer_fp)
            && other.recipient != signer
        {
            return Err(format!(
                "signer {signer_fp} is paired with another recipient on this machine: {}",
                check::TAMPERED
            ));
        }
        for (k, vk) in &v.body.bindings {
            let s = crate::pq::signer_fingerprint(&b64d(vk)).to_string();
            if let Some(other) = r.pair_with_signer(&s)
                && other.recipient != *k
            {
                return Err(format!(
                    "the vault pairs {} with signer {s}, which this machine pins for another recipient: {}",
                    show(k),
                    check::TAMPERED
                ));
            }
        }
    }
    if h.signer == me.fp && h.signer_key.to_bytes() != me.verifying_key {
        return Err(format!(
            "the vault is signed as your key under a signing key that is not yours: {}",
            check::TAMPERED
        ));
    }
    let pinned = records.and_then(|r| r.pair_of(&signer));
    let forged = || {
        pinned.filter(|p| p.signer != signer_fp).map(|p| {
            format!(
                "the vault is signed as {signer} with signer {signer_fp}, but this machine pins signer {}: {}",
                p.signer,
                check::TAMPERED
            )
        })
    };
    if let Some(env) = env {
        let var = crate::trust::TRUSTED_SIGNERS_VAR;
        return match env.get(&signer) {
            Some(s) if *s == signer_fp => Ok(()),
            Some(s) => Err(format!(
                "the vault is signed as {signer} with signer {signer_fp}, but {var} names signer {s} for it: {}",
                check::TAMPERED
            )),
            None => Err(forged().unwrap_or_else(|| {
                format!(
                    "{} is signed by recipient {signer} (signer {signer_fp}), which {var} does not name",
                    path.display()
                )
            })),
        };
    }
    if h.signer == me.fp {
        return Ok(());
    }
    if let Some(e) = forged() {
        return Err(e);
    }
    let Some(r) = records else {
        return Err(format!(
            "{} is signed by recipient {signer} (signer {signer_fp}), whom this machine does not trust for this vault yet. Review the vault and run `murk trust`",
            path.display()
        ));
    };
    let believed = registry::believed_signer(r, &signer, groups).is_some_and(|s| s == signer_fp);
    if r.trusted.contains(&signer) && believed {
        return Ok(());
    }
    let why = match pinned {
        Some(p) if !believed => format!(
            "this machine holds that pair on {}'s word, which no longer counts, so it is unconfirmed here",
            p.added_by.as_deref().unwrap_or("another member's")
        ),
        Some(_) => "that recipient is not a trusted signer of this vault on this machine".into(),
        None => "this machine has not confirmed that signer's pair yet (unconfirmed)".into(),
    };
    Err(format!(
        "{} is signed by recipient {signer} (signer {signer_fp}): {why}. Check the pair with them out of band, review the vault and run `murk trust`",
        path.display()
    ))
}

/// Read and check a 4.0 file without a key: the strict reader, the header
/// checks and the signature.
pub fn read(path: &Path) -> Result<(Vault4, check::Header), String> {
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v = format::parse(&bytes)?;
    let h = check::header(&v)?;
    Ok((v, h))
}

/// `murk verify --signature-only` (SPEC.md, Signer registry in a 4.0 vault,
/// Signed saves carry the signer's entry): the vault at `path` read by the
/// strict reader with every header check, its signature verified under the
/// signer's own `bindings` entry, and that pair named in
/// `MURK_TRUSTED_SIGNERS`. Reads no key and no trust file. Returns the
/// signer's pair entry.
pub fn verify_signature_only(path: &Path) -> Result<String, String> {
    let (_, h) = read(path)?;
    let var = crate::trust::TRUSTED_SIGNERS_VAR;
    let env = env_pairs_needed()?.ok_or_else(|| {
        format!(
            "{var} is not set, so `murk verify --signature-only` has no signer to accept\n{SET_PAIRS}"
        )
    })?;
    let signer = fp_text(&h.signer);
    let signer_fp = h.signer_key.fingerprint().to_string();
    match env.get(&signer) {
        Some(s) if *s == signer_fp => Ok(format!("pq {signer} {signer_fp}")),
        Some(s) => Err(format!(
            "{} is signed as {signer} with signer {signer_fp}, but {var} names signer {s} for it: {}",
            path.display(),
            check::TAMPERED
        )),
        None => Err(format!(
            "{} is signed by recipient {signer} (signer {signer_fp}), which is not in {var}\nif this signer is a teammate, add their pair entry (they run `murk trust --print-key` to print it)",
            path.display()
        )),
    }
}

/// A 4.0 vault read, checked and judged against this machine's trust
/// records, before any key is used.
pub struct Preflight {
    pub(super) file: Vault4,
    pub(super) header: check::Header,
    pub(super) records: Option<PqTrust>,
    pub(super) place: places::PlaceInfo,
    /// A file with `migrated` at a vault id this machine holds as 3.x, with
    /// no 4.0 record: the migration judgement decides it (SPEC.md, M6).
    pub(super) pending_move: bool,
    /// Group → who made its key, for a switch whose groups' keys their
    /// stagers made.
    pub(super) makers: BTreeMap<String, String>,
    /// The keyed mode a move is judged in.
    pub(super) move_mode: crate::migration::judge::Mode,
    /// The pin file the person chose as the anchor of a move at a place that
    /// has none (SPEC.md, Which 3.x records judge a move).
    pub(super) anchor_file: Option<String>,
}

impl Preflight {
    /// Whether the vault is a switch to post-quantum keys this machine has
    /// not recorded, which the migration judgement decides (SPEC.md, M6).
    pub fn pending_move(&self) -> bool {
        self.pending_move
    }

    /// The vault file it read and checked.
    pub fn file(&self) -> &Vault4 {
        &self.file
    }

    /// Rule 10 on the header alone, as a load applies it where this machine
    /// holds records for the vault id: a vault that lists a key this machine
    /// recorded as removed (committed or pending) is refused. For a run whose
    /// key opens nothing of the vault (`murk salvage` with a legacy key that
    /// handed over to nothing), with [`preflight`]'s refusal of a removed
    /// signer.
    pub fn refuse_listed_removed(&self, path: &Path) -> Result<(), String> {
        let Some(r) = &self.records else {
            return Ok(());
        };
        match self
            .header
            .recipients
            .iter()
            .map(|(_, f)| fp_text(f))
            .find(|k| r.is_removed(k))
        {
            Some(removed) => Err(removed_listed(path, &removed, r)),
            None => Ok(()),
        }
    }

    /// The vault `file` (checked: `header`) judged against `records`, the
    /// records a move seeded, at a place with no 4.0 records yet: what the
    /// migration judgement opens the switch with.
    pub(crate) fn seeded(
        file: Vault4,
        header: check::Header,
        records: PqTrust,
        path: &Path,
        makers: BTreeMap<String, String>,
    ) -> Self {
        Self {
            file,
            header,
            records: Some(records),
            place: places::PlaceInfo {
                place: pqtrust::Place::of(&path.to_string_lossy()),
                state: places::State::NoRecords,
            },
            pending_move: false,
            makers,
            move_mode: crate::migration::judge::Mode::CurrentLoad,
            anchor_file: None,
        }
    }

    /// This vault judged as `murk trust` judges a move: it records on any
    /// branch, and goes on with no legacy key to a review of what it could
    /// not compare.
    #[must_use]
    pub fn for_trust(mut self) -> Self {
        self.move_mode = crate::migration::judge::Mode::Trust;
        self
    }
}

/// A revision of the vault at `path`, `file` (checked: `header`), read as
/// history ([`Reading::History`](super::Reading::History)): `records`, this machine's records for the
/// vault, judge it, at no place.
pub(crate) fn revision_preflight(
    records: Option<&PqTrust>,
    file: Vault4,
    header: check::Header,
    path: &Path,
) -> Preflight {
    Preflight {
        file,
        header,
        records: records.cloned(),
        place: places::PlaceInfo {
            place: pqtrust::Place::of(&path.to_string_lossy()),
            state: places::State::NoRecords,
        },
        pending_move: false,
        makers: BTreeMap::new(),
        move_mode: crate::migration::judge::Mode::CurrentLoad,
        anchor_file: None,
    }
}

/// The 4.0 vault `bytes`, read from `path`, for review ([`Reading::Review`](super::Reading::Review)):
/// the strict reader, this machine's records for its vault id (so rule 7's
/// loss rule refuses here, whatever a review would otherwise show) and the
/// header checks with the signature. Nothing else of the records judges it,
/// and a failed lineage check is not cached: the diff writes nothing.
pub(crate) fn review_preflight(path: &Path, bytes: &[u8]) -> Result<Preflight, String> {
    let file = format::parse(bytes)?;
    let records = pqtrust::read(&path.to_string_lossy(), &file.body.vault_id)?;
    let header = check::header(&file)?;
    let place = places::assess(
        path,
        bytes,
        &file,
        records.as_ref(),
        places::Cache::ReadOnly,
    );
    Ok(Preflight {
        file,
        header,
        records,
        place,
        pending_move: false,
        makers: BTreeMap::new(),
        move_mode: crate::migration::judge::Mode::CurrentLoad,
        anchor_file: None,
    })
}

/// The refusal for a 4.0 file at a vault id whose 3.x records are at other
/// places only (SPEC.md, Which 3.x records judge a move, A place with no
/// anchor).
pub fn no_anchor_message(path: &Path, id: &str, pins: &[String]) -> String {
    format!(
        "vault {id} has 3.x trust records on this machine ({}), but none for {}. Nothing was changed. Run `murk trust` at a terminal to choose which of them judge this move, or check out the 3.x base commit on a branch here and run `murk trust` there first",
        pins.join(", "),
        path.display()
    )
}

/// Read the 4.0 vault at `path` by the strict reader, apply this machine's
/// trust records for its vault id (kinds, loss: [`pqtrust::read`]) and check
/// its header and signature. Needs no key, so these refusals come before
/// any key or decryption error.
pub fn preflight(path: &Path) -> Result<Preflight, String> {
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    preflight_bytes(path, &bytes)
}

/// [`preflight`] of `bytes`, read from `path` by [`read_file`]: for a
/// command that works from the one snapshot it read itself, so that
/// everything it reports and records is about that file.
pub fn preflight_bytes(path: &Path, bytes: &[u8]) -> Result<Preflight, String> {
    preflight_at(path, bytes, None, false, places::Cache::Write)
}

/// [`preflight`] for a command that writes nothing at all (`murk salvage`):
/// the same checks, and at a new place whose lineage check fails it does not
/// cache the failure in `pq-<vault id>.lineage`.
pub fn preflight_unrecorded(path: &Path) -> Result<Preflight, String> {
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    preflight_bytes_unrecorded(path, &bytes)
}

/// [`preflight_unrecorded`] of `bytes`, read from `path` by [`read_file`]
/// (`murk diff`).
pub fn preflight_bytes_unrecorded(path: &Path, bytes: &[u8]) -> Result<Preflight, String> {
    preflight_at(path, bytes, None, false, places::Cache::ReadOnly)
}

/// [`preflight`] for `murk trust` of a switch (SPEC.md, M6 and M14), judged
/// in `murk trust`'s mode. With `anchor`, a place with no anchor is judged
/// with the pin file a person chose among the 3.x pins of the vault id
/// (SPEC.md, Which 3.x records judge a move, A place with no anchor). As in
/// 3.0, `MURK_TRUSTED_SIGNERS` does not decide `murk trust`: it is the
/// command that judges a move on a machine whose CI runs under the variable.
pub fn preflight_trust(path: &Path, anchor: Option<&str>) -> Result<Preflight, String> {
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(preflight_at(path, &bytes, anchor, true, places::Cache::Write)?.for_trust())
}

fn preflight_at(
    path: &Path,
    bytes: &[u8],
    chosen: Option<&str>,
    for_trust: bool,
    cache: places::Cache,
) -> Result<Preflight, String> {
    // The version first: a newer file says it needs a newer murk, whatever
    // else is wrong; then the variable's own form.
    let file = format::parse(bytes)?;
    let env_set = env_set(&file)?;
    // A vault of another id at a path whose pin names a post-quantum vault
    // loads only after `murk trust` at a terminal (rule 7).
    pqtrust::identity_gate(&path.to_string_lossy(), &file.body.vault_id)?;
    // A 4.0 file at an id this machine holds as 3.x is a move, judged by the
    // migration judgement when it carries `migrated` (rule 6, M6).
    let mut pending_move = false;
    match pqtrust::standing(&path.to_string_lossy(), &file.body.vault_id)? {
        // A load under `MURK_TRUSTED_SIGNERS` never runs the migration
        // judgement and writes nothing (SPEC.md, M12): the variable names
        // signers from outside the vault, and a machine that has not recorded
        // the move cannot judge it by them.
        pqtrust::Standing::Move if file.body.migrated.is_some() && env_set && !for_trust => {
            return Err(move_under_env(&file.body.vault_id));
        }
        pqtrust::Standing::Move if file.body.migrated.is_some() => pending_move = true,
        pqtrust::Standing::NoAnchor(pins)
            if file.body.migrated.is_some()
                && chosen.is_some_and(|c| pins.iter().any(|p| p == c)) =>
        {
            pending_move = true;
        }
        pqtrust::Standing::NoAnchor(pins) => {
            return Err(no_anchor_message(path, &file.body.vault_id, &pins));
        }
        _ => {}
    }
    let records = if pending_move {
        None
    } else {
        pqtrust::read(&path.to_string_lossy(), &file.body.vault_id)?
    };
    // The first switch a machine records fixes the move: a vault that is
    // another one is tampering (M10, Two switches), for every command.
    if let Some(r) = &records
        && let Some(m) = &r.migration
    {
        crate::migration::recover::twice(path, &file, r, m)?;
    }
    // Rule 10: a vault signed by a key this machine recorded as removed is
    // refused everywhere, before its other checks (a removed key that signs
    // a vault no longer listing it fails them too, as tampering).
    if let (Some(r), Some(sig)) = (&records, &file.sig)
        && r.is_removed(&sig.signer)
    {
        return Err(signed_by_removed(path, &sig.signer));
    }
    let header = check::header(&file)?;
    let place = places::assess(path, bytes, &file, records.as_ref(), cache);
    Ok(Preflight {
        file,
        header,
        records,
        place,
        pending_move,
        makers: BTreeMap::new(),
        move_mode: crate::migration::judge::Mode::CurrentLoad,
        anchor_file: chosen.map(str::to_string),
    })
}

/// Whether `MURK_TRUSTED_SIGNERS` holds pair entries for the 4.0 vault `file`.
/// Entries for legacy keys name no signer of a vault that moved to
/// post-quantum keys, and murk never maps them through `migrated` (SPEC.md,
/// M12): they refuse as [`legacy_signers_refusal`] says, a load and a keyed
/// merge alike.
pub(crate) fn env_set(file: &Vault4) -> Result<bool, String> {
    match env_pairs() {
        Ok(pairs) => Ok(pairs.is_some()),
        Err(e) => Err(legacy_signers_refusal(file).unwrap_or(e)),
    }
}

/// The refusal of a load or a keyed merge under `MURK_TRUSTED_SIGNERS` at a
/// move this machine has not recorded (SPEC.md, M12): the variable names
/// signers from outside the vault, so the move is not judged there and nothing
/// is recorded.
pub(crate) fn move_under_env(vault_id: &str) -> String {
    format!(
        "this machine holds 3.x trust records for vault {vault_id}, which moved to post-quantum keys, and a load or a merge under {} does not judge the move. Run `murk trust --retiring-key FILE` once at a terminal on this machine, or run CI on a runner that holds no trust records for vault {vault_id}, with pair entries. Nothing was changed",
        crate::trust::TRUSTED_SIGNERS_VAR,
    )
}

/// The refusal of a load under `MURK_TRUSTED_SIGNERS` entries for legacy
/// keys, at a vault that moved to post-quantum keys (SPEC.md, M12, CI and
/// `MURK_TRUSTED_SIGNERS`). `None` when the vault is no move or the variable
/// holds only pair entries.
fn legacy_signers_refusal(file: &Vault4) -> Option<String> {
    let migrated = file.body.migrated.as_ref()?;
    let var = crate::trust::TRUSTED_SIGNERS_VAR;
    let raw = crate::trust::trusted_signers_text("").ok()??;
    // Only a list of 3.x entries and nothing else: a mistyped pair entry,
    // or a list that mixes a pair with a 3.x entry, keeps its own error.
    let legacy = crate::trust::signer_entries(&raw, "")
        .ok()?
        .into_iter()
        .all(|e| {
            format::pair_entry(&json::Path::root().at(var), e).is_err()
                && crate::trust::parse_trusted_signer(e).is_ok()
        });
    legacy.then(|| {
        format!(
            "{var} names no post-quantum signer of vault {}, which moved to post-quantum keys at generation {}. Set pair entries: `murk trust --print-key` on each signer's machine prints theirs",
            file.body.vault_id,
            migrated.base_generation + 1
        )
    })
}

/// The check of `MURK_TRUSTED_SIGNERS` at the start of `murk trust` of the
/// 4.0 vault at `path`, before any of its paths (a move, a recovery, the
/// review) asks or writes anything (rule 8). As in 3.0, the variable does not
/// decide `murk trust`, but a value murk cannot use refuses it, as it refuses
/// a load: on a vault that moved, a list of entries for legacy keys only is
/// refused as [`legacy_signers_refusal`] says. The version first: a file
/// murk cannot read or parse (one from a newer murk included) is refused with
/// that error, before the variable, since a path of `murk trust` can ask
/// (which 3.x pin judges a move) before it parses the file.
pub fn trust_signers_usable(path: &Path) -> Result<(), String> {
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    env_set(&format::parse(&bytes)?).map(|_| ())
}

/// The display name each recipient of the 4.0 vault `v` has in its meta, by
/// recipient fingerprint, opened with `me`'s key: what a review that names
/// members by `--re-add NAME` reads. Reads no record and writes none.
pub fn recipient_names(
    path: &Path,
    v: &Vault4,
    me: &Member,
) -> Result<BTreeMap<String, String>, String> {
    let h = check::header(v)?;
    judge_record_free(v, &h, me, path)?;
    Ok(open_meta(v, &h, me)?.recipients)
}

/// The meta of `v` opened with `me`'s key: the names, the groups and the
/// grants. Reads no record and writes none: the review of a move reads the
/// switch's groups with it before it judges them (SPEC.md, M14).
pub(crate) fn open_meta(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
) -> Result<format::Meta4, String> {
    let id = v.vault_id();
    let shared = unwrap_shared(v, h, &me.seed.identity())?.ok_or_else(|| {
        format!(
            "your key ({}) is not a member of the switch, so murk cannot read it. Ask a member to authorize it with the bundle `murk init --pq` prints",
            me.recipient_fp().short()
        )
    })?;
    let plain = shared
        .open(&id, &Slot::Meta, &b64d(&v.body.meta))
        .map_err(|e| format!("the meta {e}: {}", check::TAMPERED))?;
    format::parse_meta(&plain)
}

/// Seed `r`'s value record with the values of the switch `v` that `me`
/// judges (SPEC.md, M9, The value record): the value record of rule 14
/// starts at the switch, and the switch changes no plaintext (M7), so no
/// value this machine saw replaced comes back through the move. A group's
/// values and a private value are judged by whoever made them, which the
/// migration judgement checked (M6, step 6).
pub(crate) fn seed_value_record(
    r: &mut PqTrust,
    v: &Vault4,
    groups: &registry::GroupMap,
    me: &Member,
) {
    let snap = values::snapshot(v, groups, &fp_text(&me.fp));
    values::record_fallback(r, &snap, &values::Fallback::All, false);
}

/// What the first recording of a moved vault takes from the switch it
/// accepted: the facts of a current load on its branch (SPEC.md, M6, "then
/// the switch, recorded as a current load on its branch"), kept as data so
/// that a machine that did not open the vault itself can write them.
#[derive(Clone)]
pub(crate) struct SwitchRecording {
    epochs: Vec<EpochRecord>,
    snap: values::Snapshot,
    groups: registry::GroupMap,
    shared: BTreeSet<[u8; 32]>,
    generation: u64,
    fork: String,
    mine: String,
    signer: String,
    place: Place,
}

impl SwitchRecording {
    /// The recording of the switch `o` that `me` opened at `path`.
    pub(crate) fn of(path: &Path, o: &Opened, me: &Member) -> Self {
        Self {
            epochs: epoch_records(
                &o.file.body.envelopes,
                &o.header.shared,
                &o.groups,
                &o.commits,
            ),
            snap: values::snapshot(&o.file, &o.meta.groups, &fp_text(&me.fp)),
            groups: o.meta.groups.clone(),
            shared: o.header.shared.clone(),
            generation: o.file.body.generation,
            fork: o.file.fork_fingerprint(),
            mine: fp_text(&me.fp),
            signer: me.signer_fp().to_string(),
            place: place_of(path),
        }
    }

    /// The switch's fork fingerprint.
    pub(crate) fn fork(&self) -> &str {
        &self.fork
    }
}

/// Record the switch as a current load on its branch gives the first 4.0
/// mark: the vault's epochs and key commitments (rule 5), the value record
/// of the switch (rule 14), its fork fingerprint, its generation, and the
/// groups the vault holds now (a group the switch deleted becomes a deleted
/// group). The trusted set and the registry are the seed's: the switch is not
/// a vault whose entries this machine takes on its signer's word.
pub(crate) fn record_switch(r: &mut PqTrust, rec: &SwitchRecording) -> Result<(), String> {
    accept_as(
        r,
        (&rec.mine, &rec.signer),
        &rec.shared,
        &rec.groups,
        &rec.epochs,
        rec.generation,
        &rec.place,
        &rec.fork,
        true,
        &rec.snap,
        &values::Fallback::All,
    )?;
    replace_groups(r, &rec.groups);
    Ok(())
}

/// Record the kept switch of a recovery from a recorded losing switch
/// (SPEC.md, M10) as `murk trust` at a terminal records a vault: the switch
/// as a current load on its branch, and the branch's mark and fork
/// fingerprint set to it even when they were above, as `murk trust` of an
/// earlier revision lowers a mark.
pub(crate) fn record_recovery(r: &mut PqTrust, rec: &SwitchRecording) -> Result<(), String> {
    record_switch(r, rec)?;
    if let Place::Branch(b) = &rec.place {
        r.branches.insert(b.clone(), rec.generation);
        r.branch_heads.insert(b.clone(), rec.fork.clone());
        values::record_branch(r, b, &rec.snap);
    }
    Ok(())
}

/// Open the 4.0 vault at `path` with `me`'s key: [`preflight`], then
/// [`open_checked`].
pub fn open(path: &Path, me: &Member) -> Result<Opened, String> {
    open_checked(path, preflight(path)?, me)
}

/// The keys `murk salvage` counts as removed when it reads a revision whose
/// recipients are `rev` against the vault at the path, whose recipients are
/// `current` at generation `current_generation` (SPEC.md, Salvaging a
/// revision from before a revoke, Removed members): the removals this
/// machine recorded, committed or pending; the removals the read-only load
/// of the current vault computes and does not commit (a trusted member that
/// a vault newer than every one this machine accepted no longer lists); and
/// every recipient of the revision that the current vault no longer lists.
/// So a salvage straight after pulling a revoke counts the revoked member
/// before any load has recorded the removal.
pub fn salvage_removed(
    records: &PqTrust,
    current: &BTreeSet<String>,
    current_generation: u64,
    rev: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut out = removed_keys(records, current, current_generation);
    out.extend(rev.difference(current).cloned());
    out
}

/// The keys this machine counts as removed from the vault whose current
/// recipients are `current`, at generation `current_generation`: the
/// removals it recorded, committed or pending, and the removals the
/// read-only load of that vault computes without committing (a trusted
/// member that a vault newer than every one this machine accepted no longer
/// lists). `murk diff` judges a revision by these (SPEC.md, Salvaging a
/// revision from before a revoke, The header diff).
pub fn removed_keys(
    records: &PqTrust,
    current: &BTreeSet<String>,
    current_generation: u64,
) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = records
        .removed
        .iter()
        .map(|r| r.key.clone())
        .chain(records.pending_removals.iter().map(|r| r.key.clone()))
        .collect();
    if current_generation > records.generation {
        out.extend(records.trusted.difference(current).cloned());
    }
    out
}

/// Rule 10's refusal of a vault that gives `key` the key of `group`, from
/// which this machine recorded its removal (committed or pending).
pub fn group_removed_listed(path: &Path, group: &str, key: &str) -> String {
    format!(
        "{} gives {key} the key of group {}, but this machine recorded {key} as removed from {}. Merge the branch that removed {key} from {} (the merge driver re-encrypts the group without {key}), or add {key} to {} again on purpose with `murk group add {} --member {key}` or `murk trust --re-add {key}`. To read this revision's values, use `murk salvage` on it (`murk salvage REV`) and add them again with the command it prints",
        path.display(),
        show(group),
        show(group),
        show(group),
        show(group),
        show(group)
    )
}

/// The keys a change takes out of a group while they stay members of the
/// vault (`members`): for each group held before and after, each key in it
/// before and not after. These are the removals from a group that rule 10
/// records (Removal from a group); a key that leaves the vault is a removal
/// from the vault instead, and a deleted group is judged as `deleted_groups`.
fn group_drops(
    before: &registry::GroupMap,
    after: &registry::GroupMap,
    members: &BTreeSet<String>,
) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (g, was) in before {
        if let Some(now) = after.get(g) {
            for k in was.difference(now) {
                if members.contains(k) {
                    out.insert((g.clone(), k.clone()));
                }
            }
        }
    }
    out
}

/// The removals a transition carries: the keys it takes out of the vault,
/// and the (group, key) pairs it takes out of a group while the key stays in
/// the vault (rule 10, and Removal from a group).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Removals {
    pub vault: BTreeSet<String>,
    pub groups: BTreeSet<(String, String)>,
}

impl Removals {
    /// The removals of a transition from `before` (members and groups) to
    /// `after`. Every entry point that accepts or writes a revision computes
    /// what it records with this one function: a load (current or the
    /// branch's next state), an own save and a keyed merge.
    pub(crate) fn between(
        before_members: &BTreeSet<String>,
        before_groups: &registry::GroupMap,
        after_members: &BTreeSet<String>,
        after_groups: &registry::GroupMap,
    ) -> Self {
        Self {
            vault: before_members.difference(after_members).cloned().collect(),
            groups: group_drops(before_groups, after_groups, after_members),
        }
    }

    /// Record them as committed in `r` at `generation`: the one place every
    /// entry point writes vault and group removals.
    pub(crate) fn record(&self, r: &mut PqTrust, generation: u64) {
        for k in &self.vault {
            r.record_removal(k, generation);
        }
        for (g, k) in &self.groups {
            r.record_group_removal(g, k, generation);
        }
    }
}

/// The members and groups a load on `place` measures the removals it
/// records from: on a branch this machine accepted, the vault accepted at
/// that branch's mark (`members_at_mark` and `groups_at_mark`); elsewhere,
/// and for the members of a current load (rule 10: "Keys that a current load
/// drops from `trusted`"), the trusted set and the recorded groups. Only
/// trusted keys count as removed by a load.
pub(super) fn load_baseline(
    r: &PqTrust,
    place: &Place,
    current: bool,
) -> (BTreeSet<String>, registry::GroupMap) {
    let branch = match place {
        Place::Branch(b) => Some(b),
        _ => None,
    };
    let members = match branch.and_then(|b| r.members_at_mark.get(b)) {
        Some(m) if !current => m.intersection(&r.trusted).cloned().collect(),
        _ => r.trusted.clone(),
    };
    let groups = branch
        .and_then(|b| r.groups_at_mark.get(b))
        .cloned()
        .unwrap_or_else(|| r.groups.clone());
    (members, groups)
}

/// Rule 10's refusal of a vault that lists `key`, a key this machine
/// recorded as removed (committed or pending).
pub fn removed_listed(path: &Path, key: &str, r: &PqTrust) -> String {
    let all = places::all(r);
    format!(
        "{} lists {key}, which this machine recorded as removed from this vault (this holds at every place of the vault on this machine: {}). Merge the branch that removed {key} (the merge driver removes {key} and re-encrypts), or re-add {key} on purpose with `murk circle authorize` or `murk trust --re-add {key}`. To read this revision's values, use `murk salvage` on it (`murk salvage REV`) and add them again with the command it prints",
        path.display(),
        if all.is_empty() {
            path.display().to_string()
        } else {
            all.join(", ")
        }
    )
}

/// Judge a checked vault for `me` against `records`, this machine's trust
/// records (`None` on a fresh machine): its signer, `me`'s membership, the
/// keys this machine recorded as removed, and the branch's rollback mark,
/// with the signers `MURK_TRUSTED_SIGNERS` names. A load runs it on the
/// records it read; a save runs it again on the records it holds under the
/// pin lock, just before it publishes.
pub(super) fn judge(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
    records: Option<&PqTrust>,
    place: &Place,
    path: &Path,
) -> Result<(), String> {
    judge_in(v, h, me, records, env_pairs()?.as_ref(), place, path)
}

/// [`judge`] with the variable's signers given (`None`: this machine's
/// records decide, as `murk trust` judges whether a vault already loads).
pub(super) fn judge_in(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
    records: Option<&PqTrust>,
    env: Option<&BTreeMap<String, String>>,
    place: &Place,
    path: &Path,
) -> Result<(), String> {
    judge_signer(v, h, me, records, env, path, &registry::GroupMap::new())?;
    if !h.lists(&me.fp) {
        return Err(format!(
            "your key ({}) is not a recipient of {}. Ask a member to authorize it with the bundle `murk init --pq` prints",
            me.recipient_fp().short(),
            path.display()
        ));
    }
    if h.grants.contains(&me.fp) && !grant::opens_meta(v, me) {
        return Err(format!(
            "an agent grant key cannot open this vault as a member: {}",
            grant::READ_ONLY
        ));
    }
    let generation = v.body.generation;
    if let Some(r) = &records {
        if let Some(removed) = h
            .recipients
            .iter()
            .map(|(_, f)| fp_text(f))
            .find(|k| r.is_removed(k))
        {
            return Err(removed_listed(path, &removed, r));
        }
        // Rollback: the branch's mark, or outside git the single highest
        // mark. A detached HEAD has none.
        let (mark, head, where_) = match place {
            Place::Branch(b) => (
                r.branches.get(b).copied().unwrap_or(0),
                r.branch_heads.get(b).map(String::as_str),
                "on this branch",
            ),
            Place::NotARepo => (r.generation, Some(r.head.as_str()), "here"),
            Place::Detached => (0, None, ""),
        };
        if generation < mark {
            return Err(format!(
                "vault rolled back: {} is at generation {generation}, below the {mark} this machine accepted {where_}",
                path.display()
            ));
        }
        // Counter: at most MAX_GENERATION_STEP above the overall mark.
        if r.generation > 0 && generation > r.generation.saturating_add(MAX_GENERATION_STEP) {
            return Err(format!(
                "{} is at generation {generation}, more than {MAX_GENERATION_STEP} above the {} this machine accepted. Review the vault and run `murk trust`",
                path.display(),
                r.generation
            ));
        }
        // Forks: another vault with the generation accepted at the mark.
        if mark > 0
            && generation == mark
            && let Some(head) = head
            && head != pqtrust::NO_HEAD
            && head != v.fork_fingerprint()
        {
            return Err(format!(
                "{} is a fork: it is at generation {generation}, the one this machine accepted {where_}, but it is another vault. Review it and run `murk trust`",
                path.display()
            ));
        }
    }
    // The expected vault, after this machine's own refusals.
    if let Some(mismatch) =
        crate::trust::env_expected_vault()?.and_then(|e| e.mismatch(&v.body.vault_id, generation))
    {
        return Err(mismatch.message(&path.to_string_lossy()));
    }
    Ok(())
}
