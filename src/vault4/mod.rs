// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Post-quantum vaults (format 4.0): the file, its strict reader, its
//! ciphertexts and signature, and a keyed open and save (SPEC.md,
//! "Post-quantum vaults (format 4.0)").
//!
//! A 4.0 file never reaches the 3.x code: [`is_pq_file`] routes it here, and
//! the 3.x parser refuses it. The trust records of a 4.0 vault live in
//! [`crate::pqtrust`]; this module reads them through [`crate::pqtrust::read`]
//! and records what a load or save accepted through
//! [`crate::pqtrust::update`].

pub mod bundle;
mod changes;
pub mod check;
pub mod copy;
pub mod diff;
mod forget;
pub mod format;
pub mod grant;
mod groups;
pub mod json;
mod judge;
pub mod members;
pub mod merge;
pub mod places;
mod record;
pub mod registry;
mod review;
pub mod salvage;
pub mod seal;
mod values;
mod writing;

pub(crate) use changes::check_publish;
pub use changes::{Changes, Confirmation};
use changes::{Next, next_members, next_revision, revoked_set};
pub use forget::{Forgetting, forget_branch};
use groups::{
    GroupRecords, Input, KnownKeys, check_group_changes, check_groups, check_groups_made_by,
    check_mark_only_deletions, check_replaced_keys, check_vault_values, vault_value_findings,
};
pub use judge::{
    Preflight, env_pairs, group_removed_listed, no_anchor_message, open, preflight,
    preflight_bytes, preflight_bytes_unrecorded, preflight_trust, preflight_unrecorded, read,
    recipient_names, removed_keys, removed_listed, salvage_removed, signed_by_removed,
    verify_signature_only,
};
use judge::{
    Removals, env_set, judge, judge_in, judge_signer, load_baseline, move_under_env,
    review_preflight,
};
pub(crate) use judge::{
    SwitchRecording, open_meta, record_recovery, record_switch, revision_preflight,
    seed_value_record,
};
use record::{accept, accept_as, record_load, record_vault, replace_groups};
pub use review::{Review, ReviewMember, Trusted, trust};
pub(crate) use values::{group_label, private_label};
use writing::{RETRY, publish_locked, read_target, rename_with_pending};
pub use writing::{create, save, save_grant_revoke, save_with};

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

pub use format::{Meta4, Vault4};
use seal::{Aud, AudienceKey, Slot};

use crate::pq::{Fingerprint, MemberSeed, SignatureContext, fp_text};
use crate::pqtrust::{self, EpochRecord, PqTrust};
use crate::validate::show;

/// The largest 4.0 file murk writes: the largest vault revision the history
/// check reads (`VAULT_BLOB_LIMIT`).
pub const WRITE_LIMIT: u64 = crate::git::VAULT_BLOB_LIMIT;

/// The prefix of a key bundle line.
pub const BUNDLE_PREFIX: &str = "murk-bundle-pq1 ";

/// Read a 4.0 vault file's bytes through the one opener for vault and
/// trust files, [`pqtrust::read_regular`]: opened without following a
/// symlink and without blocking (`O_NOFOLLOW | O_NONBLOCK` on Unix), the
/// opened descriptor a regular file (not a FIFO or a device) no larger than
/// the 64 MiB murk reads (`MAX_VAULT_BYTES`), all checked before any byte
/// is read, and the read capped one byte past the limit. Every read of a
/// 4.0 vault file goes through here.
pub fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    pqtrust::read_regular(path, crate::validate::MAX_VAULT_BYTES as u64)?
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
}

/// Whether the file at `path` is a 4.x vault (by its header's `version`,
/// read leniently), so it goes to this module's reader.
pub fn is_pq_file(path: &Path) -> bool {
    read_file(path)
        .ok()
        .and_then(|b| json::peek_version(&b))
        .is_some_and(|v| format::is_pq_version(&v))
}

/// The post-quantum member seed in key text: an `AGE-SECRET-KEY-PQ-1…`
/// line, after any comment lines (a grant key file's anchors).
pub fn seed_from_key_text(text: &str) -> Result<MemberSeed, String> {
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or("");
    if !line.starts_with("AGE-SECRET-KEY-PQ-1") {
        return Err(
            "this key is not post-quantum: a post-quantum vault opens only with an AGE-SECRET-KEY-PQ-1… key"
                .into(),
        );
    }
    MemberSeed::from_identity_str(line).map_err(|e| format!("invalid post-quantum key: {e}"))
}

/// The member whose key text is `text`, opening the vault at `path`: a key
/// that is not post-quantum is refused as `seed_from_key_text` refuses it,
/// except that a legacy key on a vault that moved to post-quantum keys gets
/// the refusal of M8 (SPEC.md, Retiring keys), which says where its holder's
/// new key is.
pub fn member_for(path: &Path, text: &str) -> Result<Member, String> {
    seed_from_key_text(text)
        .map(Member::new)
        .map_err(|e| crate::migration::judge::retired_key_refusal(path, text).unwrap_or(e))
}

/// The key `MURK_KEY` or `MURK_KEY_FILE` names, with a description of its
/// source, for `murk init --pq` to reuse.
pub fn env_key() -> Result<Option<(age::secrecy::SecretString, String)>, String> {
    Ok(crate::env::key_from_env_only()?.map(|(k, source)| (k, source.describe())))
}

/// The key stored on this machine for `vault_path` (here or in a sibling
/// worktree), for `murk init --pq` to reuse. Strict and agent mode never use
/// a stored key, so there a stored key is an error.
pub fn stored_key(vault_path: &str) -> Result<Option<age::secrecy::SecretString>, String> {
    let Some(path) = crate::env::discover_key_file(vault_path) else {
        return Ok(None);
    };
    if crate::hardening::strict_mode() {
        return Err([
            "a key for this vault is already stored on this machine",
            "strict mode (MURK_STRICT or MURK_AGENT) neither uses nor replaces stored keys",
            "set MURK_KEY_FILE to your key yourself, or run murk init --pq outside strict mode",
        ]
        .join("\n"));
    }
    crate::env::read_stored_key(&path).map(Some)
}

/// A member's key: the seed, its recipient and both fingerprints.
pub struct Member {
    pub seed: MemberSeed,
    pub recipient: age::pq::Recipient,
    pub fp: [u8; 32],
    pub verifying_key: Vec<u8>,
}

impl Member {
    pub fn new(seed: MemberSeed) -> Self {
        let recipient = seed.recipient();
        let fp = *crate::pq::recipient_fingerprint(&recipient).as_bytes();
        let verifying_key = seed.signing_key().verifying_key().to_bytes();
        Self {
            seed,
            recipient,
            fp,
            verifying_key,
        }
    }

    pub fn recipient_fp(&self) -> Fingerprint {
        Fingerprint::from_bytes(self.fp)
    }

    pub fn signer_fp(&self) -> Fingerprint {
        crate::pq::signer_fingerprint(&self.verifying_key)
    }

    /// The pair entry `pq <recipient fp> <signer fp>`.
    pub fn pair_entry(&self) -> String {
        format!("pq {} {}", self.recipient_fp(), self.signer_fp())
    }

    /// The key bundle line (SPEC.md, Authorizing a member): `murk-bundle-pq1 `
    /// and the base64 of the length-prefixed recipient, the verifying key and
    /// the ML-DSA-44 signature over them under the bundle context.
    pub fn bundle(&self) -> Result<String, String> {
        let recipient = self.recipient.to_string();
        let mut signed = SignatureContext::BUNDLE.as_str().as_bytes().to_vec();
        signed.push(0);
        let mut body = (recipient.len() as u64).to_be_bytes().to_vec();
        body.extend_from_slice(recipient.as_bytes());
        body.extend_from_slice(&self.verifying_key);
        signed.extend_from_slice(&body);
        let sig = self
            .seed
            .signing_key()
            .sign(SignatureContext::BUNDLE, &signed)?;
        body.extend_from_slice(&sig);
        Ok(format!("{BUNDLE_PREFIX}{}", STANDARD.encode(body)))
    }
}

fn b64d(text: &str) -> Vec<u8> {
    STANDARD
        .decode(text)
        .expect("the strict reader checked every base64 field")
}

fn fp_of(text: &str) -> [u8; 32] {
    *text
        .parse::<Fingerprint>()
        .expect("the reader checked every fingerprint")
        .as_bytes()
}

/// A 4.0 vault opened with a member's key.
pub struct Opened {
    /// The file as read.
    pub file: Vault4,
    /// What the header holds, checked.
    pub header: check::Header,
    /// The meta, as read.
    pub meta: Meta4,
    /// Group members, by recipient fingerprint.
    pub groups: check::Groups,
    /// The audience keys this member holds: `shared` and its groups.
    keys: BTreeMap<Aud, AudienceKey>,
    /// Shared values.
    pub values: BTreeMap<String, Zeroizing<String>>,
    /// Group values of the groups this member is in: key → group → value.
    pub grouped: BTreeMap<String, BTreeMap<String, Zeroizing<String>>>,
    /// This member's own private values.
    pub private: BTreeMap<String, Zeroizing<String>>,
    /// The private values this load did not judge, because the command
    /// replaces them (V2, The way out): a repair names exactly these. One
    /// that opens, and that rule 14 does not refuse, is still in `private`.
    pub repair: BTreeSet<String>,
    /// Warnings to show.
    pub warnings: Vec<String>,
    /// The commitments of the audience keys this member opened
    /// ([`key_commits`]), by audience label.
    pub commits: BTreeMap<String, String>,
    /// This machine's trust records as the load read them, and where the
    /// vault is checked out, for [`record_open`].
    records: Option<PqTrust>,
    git_place: Place,
    /// Where the vault stands among this machine's places for its id.
    pub place: places::PlaceInfo,
    /// The move this load judged, when the vault is a switch at an id this
    /// machine held as 3.x (SPEC.md, M6): [`record_open`] writes its first
    /// recording.
    pub(crate) judged: Option<Box<crate::migration::judge::Judged>>,
    /// The labels of `migration.unchecked` this load compared with their
    /// 3.x side before it opened any of their values (SPEC.md, M7):
    /// [`record_open`] takes them out of the list.
    pub(crate) compared_unchecked: Vec<String>,
}

impl Opened {
    /// The move this load judged, when the vault is a switch at an id this
    /// machine held as 3.x.
    pub fn judged_move(&self) -> Option<&crate::migration::judge::Judged> {
        self.judged.as_deref()
    }

    /// This machine's trust records as the load read them (`None` on a
    /// machine with no trust file for the vault id).
    pub fn records(&self) -> Option<&PqTrust> {
        self.records.as_ref()
    }

    /// The value of `key` this member reads: its private value, else its
    /// group value, else the shared value.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.private
            .get(key)
            .or_else(|| self.grouped.get(key).and_then(|g| g.values().next()))
            .or_else(|| self.values.get(key))
            .map(|v| v.as_str())
    }

    /// Every value this member reads, by key.
    pub fn resolved(&self) -> BTreeMap<String, Zeroizing<String>> {
        self.file
            .body
            .secrets
            .keys()
            .filter_map(|k| Some((k.clone(), Zeroizing::new(self.get(k)?.to_string()))))
            .collect()
    }

    /// Whether this member is in group `g`.
    pub fn in_group(&self, me: &Member, g: &str) -> bool {
        self.groups.get(g).is_some_and(|m| m.contains(&me.fp))
    }
}

/// The audiences of a vault with their members, epochs and key
/// commitments, as the trust file records them (rule 5). `commits` holds
/// the commitment of each audience the recording member opens, by label
/// ([`key_commits`]); an audience it does not open gets none.
fn epoch_records(
    envelopes: &format::Envelopes,
    shared: &BTreeSet<[u8; 32]>,
    groups: &check::Groups,
    commits: &BTreeMap<String, String>,
) -> Vec<EpochRecord> {
    let record = |aud: Aud, epoch: &str, members: String| {
        let label = aud.label();
        EpochRecord {
            key_sha256: commits.get(&label).cloned().unwrap_or_default(),
            audience: label,
            epoch: epoch.to_string(),
            members_sha256: members,
            current: true,
            replaced: false,
        }
    };
    let mut out = vec![record(
        Aud::Shared,
        &envelopes.shared.epoch,
        seal::members_hash(shared),
    )];
    for (g, env) in &envelopes.groups {
        out.push(record(
            Aud::Group(g.clone()),
            &env.epoch,
            seal::members_hash(groups.get(g).into_iter().flatten()),
        ));
    }
    out
}

/// The key commitment ([`AudienceKey::commitment`]) of each audience of `v`
/// that `me` opens, by audience label. An envelope `me` has no stanza in, or
/// one that does not open, gives none: the checks that refuse such a vault
/// run elsewhere.
pub(crate) fn key_commits(v: &Vault4, me: &Member) -> BTreeMap<String, String> {
    let id = v.vault_id();
    let ident = me.seed.identity();
    let auds = std::iter::once((Aud::Shared, &v.body.envelopes.shared)).chain(
        v.body
            .envelopes
            .groups
            .iter()
            .map(|(g, e)| (Aud::Group(g.clone()), e)),
    );
    let mut out = BTreeMap::new();
    for (aud, env) in auds {
        let Some(epoch) = seal::unhex16(&env.epoch) else {
            continue;
        };
        if let Ok(Some(key)) = AudienceKey::unwrap(
            &ident,
            &id,
            aud.clone(),
            epoch,
            &b64d(&env.wrap),
            BTreeSet::new(),
        ) {
            out.insert(aud.label(), key.commitment(&id));
        }
    }
    out
}

/// Rule 5: an epoch this machine holds with another member set.
fn check_epochs(records: &PqTrust, epochs: &[EpochRecord]) -> Result<(), String> {
    for e in epochs {
        if records.epochs.iter().any(|r| {
            r.audience == e.audience && r.epoch == e.epoch && r.members_sha256 != e.members_sha256
        }) {
            return Err(format!(
                "the {} epoch {} has another member set than this machine accepted: {}",
                e.audience,
                e.epoch,
                check::TAMPERED
            ));
        }
    }
    Ok(())
}

/// Where a vault is checked out, for the rollback marks (rule 6).
#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    /// Not in a git checkout: the single highest mark applies.
    NotARepo,
    /// On a branch: that branch's mark applies.
    Branch(String),
    /// A detached HEAD: no mark, and a load there is history.
    Detached,
}

/// The branch the vault at `path` is checked out on, if any.
pub(crate) fn branch_of(path: &Path) -> Option<String> {
    match place_of(path) {
        Place::Branch(b) => Some(b),
        _ => None,
    }
}

fn place_of(path: &Path) -> Place {
    let Ok(abs) = std::path::absolute(path) else {
        return Place::NotARepo;
    };
    match crate::git::head_state(&abs) {
        crate::git::HeadState::Branch(b) => Place::Branch(b),
        crate::git::HeadState::Detached => Place::Detached,
        crate::git::HeadState::NotARepo => Place::NotARepo,
    }
}

/// The most a `generation` may be above this machine's overall mark (rule
/// 9 under Trust, Counter).
const MAX_GENERATION_STEP: u64 = 1_000_000;

/// Open a vault [`preflight`] read with `me`'s key: judge its signer with
/// this machine's trust records, decrypt what `me` reads, and record what
/// the load accepted (when the records can be written; a read never refuses
/// because it cannot write them).
pub fn open_checked(path: &Path, pre: Preflight, me: &Member) -> Result<Opened, String> {
    let opened = open_unrecorded(path, pre, me)?;
    record_open(path, &opened, me)?;
    Ok(opened)
}

/// Record what the load of `o` accepted ([`record_load`]), for a command
/// that opened it with [`open_unrecorded`] and made its own refusals first,
/// so that a refused command writes nothing.
pub fn record_open(path: &Path, o: &Opened, me: &Member) -> Result<(), String> {
    // A new place that failed the lineage check is read-only: every record
    // applies, nothing is recorded (rule 7).
    if o.place.read_only() {
        return Ok(());
    }
    if let Some(judged) = &o.judged {
        return crate::migration::judge::record_first(path, judged);
    }
    record_load(path, o, me, o.records.as_ref(), &o.git_place, None)
}

/// [`record_open`] of a vault opened from `bytes`, the one read of the
/// file a command reports on (`murk verify`): under the lock set, before
/// anything is written, the file at `path` must still be those bytes, else
/// nothing is recorded and the load is refused. Without a lock (no records,
/// records that cannot be written, a read-only place) the file is compared
/// the same way and nothing is recorded either way.
pub fn record_open_unchanged(
    path: &Path,
    o: &Opened,
    me: &Member,
    bytes: &[u8],
) -> Result<(), String> {
    if o.place.read_only() {
        return unchanged(path, bytes);
    }
    if let Some(judged) = &o.judged {
        unchanged(path, bytes)?;
        return crate::migration::judge::record_first(path, judged);
    }
    record_load(path, o, me, o.records.as_ref(), &o.git_place, Some(bytes))
}

/// The words of [`record_open_unchanged`]'s refusal.
pub const CHANGED_WHILE_READ: &str = "changed while murk read it";

/// Refuse when the file at `path` no longer holds `bytes`.
fn unchanged(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if read_file(path).ok().as_deref() == Some(bytes) {
        Ok(())
    } else {
        Err(format!(
            "{} {CHANGED_WHILE_READ}, so nothing was recorded or reported\nrun the command again",
            path.display()
        ))
    }
}

/// [`open_checked`] without recording the load: judge and decrypt only.
/// The caller records it with [`record_open`] once its own checks pass.
pub fn open_unrecorded(path: &Path, pre: Preflight, me: &Member) -> Result<Opened, String> {
    open_repairing(path, pre, me, &[])
}

/// [`open_unrecorded`] for a command that replaces the private values named
/// in `repair` with values of its own: the load does not judge those (V2,
/// The way out), and reads one only to see that a write leaves it as it is.
/// Every other check stands.
pub fn open_repairing(
    path: &Path,
    pre: Preflight,
    me: &Member,
    repair: &[&str],
) -> Result<Opened, String> {
    open_reading(path, pre, me, repair, Reading::Current)
}

/// How a keyed open reads the vault it opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reading {
    /// A load: every check of Trust in a 4.0 vault.
    Current,
    /// A revision read as history, as `murk diff REF` reads one (SPEC.md,
    /// Historical revisions): its signer is one this machine's records
    /// trust, it lists no key they record as removed, and nothing else of
    /// the records applies (no mark, counter, fork, epoch, group or value
    /// check). A private value that fails the owner tag is skipped with a
    /// warning. Reads no place and records nothing.
    History,
    /// The vault at the path, read for review whatever this machine's
    /// records say about it, as `murk diff` reads the vault it reports on
    /// (SPEC.md, Trust, rule 1): every check that needs no record, and no
    /// other. It leaves out exactly the checks that read this machine's
    /// records (rule 10's removals, the marks, counter and fork, the epochs
    /// and group changes, rule 14, this machine's own tombstones, the place
    /// and the move judgement); every other refusal of a load stands
    /// ([`judge_record_free`], [`judge_config`], the vault's own tombstones,
    /// V2's owner tag). The caller says why a load refused it.
    Review,
    /// A revision read as history on a machine with no records for the
    /// vault and no `MURK_TRUSTED_SIGNERS`, as `murk diff REF` shows one with
    /// a warning: [`Reading::History`] without the trust of its signer.
    /// Tombstones are reported, not refused, and a private value that fails
    /// the owner tag is skipped with a warning.
    HistoryReview,
}

/// What a [`Reading::History`] read needs of `records` (SPEC.md, Historical
/// revisions): the signer of `v` is trusted, and `v` lists no removed key.
fn judge_history(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
    records: Option<&PqTrust>,
    path: &Path,
) -> Result<(), String> {
    let env = env_pairs()?;
    judge_signer(
        v,
        h,
        me,
        records,
        env.as_ref(),
        path,
        &registry::GroupMap::new(),
    )?;
    if let Some(r) = records
        && let Some(removed) = h
            .recipients
            .iter()
            .map(|(_, f)| fp_text(f))
            .find(|k| r.is_removed(k))
    {
        return Err(removed_listed(path, &removed, r));
    }
    Ok(())
}

/// [`open_repairing`] for a [`Reading`].
#[allow(clippy::too_many_lines)] // the steps of a keyed load, in order
pub(crate) fn open_reading(
    path: &Path,
    pre: Preflight,
    me: &Member,
    repair: &[&str],
    reading: Reading,
) -> Result<Opened, String> {
    let Preflight {
        file: v,
        header: h,
        records,
        place: info,
        pending_move,
        makers,
        move_mode,
        anchor_file,
    } = pre;
    if pending_move && reading == Reading::Current {
        // The migration judgement seeds this machine's records from its 3.x
        // ones and opens the switch under them (SPEC.md, M6).
        let retiring = crate::env::retiring_identity()?;
        return crate::migration::judge::open_move(
            path,
            v,
            h,
            me,
            retiring.as_ref(),
            move_mode,
            repair,
            &crate::migration::judge::Ctx {
                anchor_file,
                recovery: None,
                compared: &[],
            },
        );
    }
    let place = match reading {
        Reading::Current => place_of(path),
        Reading::History | Reading::Review | Reading::HistoryReview => Place::Detached,
    };
    // A refusal that reads no record comes first, at any place; one that
    // reads this machine's records at a new place needs the place decision
    // (rule 7, First use at a place).
    judge_record_free(&v, &h, me, path)?;
    match reading {
        Reading::Current => {
            if let Err(refusal) = judge(&v, &h, me, records.as_ref(), &place, path) {
                return at_new_place(path, me, &v, &info, records.as_ref(), repair, refusal);
            }
        }
        Reading::History => judge_history(&v, &h, me, records.as_ref(), path)?,
        Reading::Review => judge_config(&v, &h, me, path)?,
        Reading::HistoryReview => {}
    }

    let id = v.vault_id();
    let ident = me.seed.identity();
    let (shared_key, meta, groups) = open_shared_meta(&v, &h, me)?;
    // Rule 10, Revoked agent grants: with no records the vault's own
    // tombstones count; with records, this machine's too, less what it
    // re-admitted, through the place decision at a new place.
    let history = place == Place::Detached;
    let tomb_warning = if reading == Reading::Review {
        // The vault's own tombstones need no record: they refuse as a load
        // refuses them. What this machine's records add is reported.
        grant::check_tombstones(&h, &grant::tombstoned(&meta, None), false, path)?;
        grant::check_tombstones(&h, &grant::tombstoned(&meta, records.as_ref()), false, path)
            .unwrap_or_else(|refusal| Some(refusal.lines().next().unwrap_or_default().to_string()))
    } else {
        match grant::check_tombstones(
            &h,
            &grant::tombstoned(&meta, records.as_ref()),
            history,
            path,
        ) {
            Ok(w) => w,
            Err(refusal) if reading == Reading::HistoryReview => {
                Some(refusal.lines().next().unwrap_or_default().to_string())
            }
            Err(refusal) if records.is_some() => {
                return at_new_place(path, me, &v, &info, records.as_ref(), repair, refusal);
            }
            Err(refusal) => return Err(refusal),
        }
    };
    let mut keys = BTreeMap::new();
    for (g, members) in &groups {
        if !members.contains(&me.fp) {
            continue;
        }
        let env = &v.body.envelopes.groups[g];
        let aud = Aud::Group(g.clone());
        let key = AudienceKey::unwrap(
            &ident,
            &id,
            aud.clone(),
            seal::unhex16(&env.epoch).expect("checked"),
            &b64d(&env.wrap),
            members.clone(),
        )
        .map_err(|e| format!("the envelope of group {} {e}: {}", show(g), check::TAMPERED))?
        .ok_or_else(|| {
            format!(
                "the envelope of group {} has no stanza for you, a member: {}",
                show(g),
                check::TAMPERED
            )
        })?;
        keys.insert(aud, key);
    }
    keys.insert(Aud::Shared, shared_key);
    let commits: BTreeMap<String, String> = keys
        .iter()
        .map(|(aud, k)| (aud.label(), k.commitment(&id)))
        .collect();
    // Rules 5 and 9, before any value is opened: an audience whose epoch
    // this machine accepted with another member set is tampering, and a
    // group change (a new key included: another key under a known epoch,
    // or an epoch the audience had before) is judged. The load refuses;
    // recording the load afterwards decides nothing.
    if reading == Reading::Current
        && let Some(r) = &records
        && let Err(refusal) = check_epochs(
            r,
            &epoch_records(&v.body.envelopes, &h.shared, &groups, &commits),
        )
        .and_then(|()| {
            check_groups_made_by(
                r,
                &meta.groups,
                &v.body.envelopes,
                &commits,
                &[],
                &h,
                path,
                &makers,
            )
        })
    {
        return at_new_place(path, me, &v, &info, records.as_ref(), repair, refusal);
    }

    let me_text = fp_text(&me.fp);
    // An audience the move's first recording on this machine could not
    // compare is compared with its 3.x side before any of its values is
    // opened, whatever reads the vault (SPEC.md, M7, What the comparison
    // opens).
    let compared_unchecked = match records.as_ref().and_then(|r| r.migration.as_ref()) {
        Some(m) if !m.unchecked.is_empty() => {
            let labels = crate::migration::unchecked::opened_by(m, &me_text, |g| {
                groups.get(g).is_some_and(|ms| ms.contains(&me.fp))
            });
            if !labels.is_empty() {
                crate::migration::unchecked::compare(path, &v, me, m, &labels)
                    .map_err(|r| r.message().to_string())?;
            }
            labels
        }
        _ => Vec::new(),
    };
    let own = OwnPrivate::new(me, &ident, &v, &h, &meta, path);
    // A key that opens the meta loads as an operator even with an `agents`
    // entry; its own `scoped` entries are judged as private values unless
    // its trusted role here is an agent grant (V2, Whose entries are
    // judged): a grant record in this meta or this machine's records.
    let me_grant = meta.grants.values().any(|g| g.pubkey == me_text)
        || records
            .as_ref()
            .is_some_and(|r| r.grants.contains(&me_text));
    let mut values = BTreeMap::new();
    let mut grouped: BTreeMap<String, BTreeMap<String, Zeroizing<String>>> = BTreeMap::new();
    let mut private = BTreeMap::new();
    // The values of the names `repair` replaces that open: kept only when
    // nothing refuses them, below.
    let mut repaired = BTreeMap::new();
    // The private values a read for review could not open.
    let mut skipped = Vec::new();
    // The bytes move into the string without a copy; bytes that are not
    // UTF-8 are wiped on the way out.
    let text = |name: &str, mut bytes: Zeroizing<Vec<u8>>| -> Result<Zeroizing<String>, String> {
        String::from_utf8(std::mem::take(&mut *bytes))
            .map(Zeroizing::new)
            .map_err(|e| {
                drop(Zeroizing::new(e.into_bytes()));
                format!("secret {} is not UTF-8", show(name))
            })
    };
    for (name, entry) in &v.body.secrets {
        let slot = Slot::Secret(name);
        if !entry.shared.is_empty() {
            let plain = keys[&Aud::Shared]
                .open(&id, &slot, &b64d(&entry.shared))
                .map_err(|e| format!("secret {} {e}: {}", show(name), check::TAMPERED))?;
            values.insert(name.clone(), text(name, plain)?);
        }
        for (g, blob) in &entry.grouped {
            if let Some(key) = keys.get(&Aud::Group(g.clone())) {
                let plain = key
                    .open(&id, &slot, &b64d(blob))
                    .map_err(|e| format!("secret {} {e}: {}", show(name), check::TAMPERED))?;
                grouped
                    .entry(name.clone())
                    .or_default()
                    .insert(g.clone(), text(name, plain)?);
            }
        }
        // The loading operator's own entries are always judged (V2), whatever
        // the header claims about the key; only a repair skips one.
        if let Some(blob) = entry.private.get(&me_text)
            && !repair.contains(&name.as_str())
            && !me_grant
        {
            match own.open(name, blob).and_then(|plain| text(name, plain)) {
                Ok(value) => {
                    private.insert(name.clone(), value);
                }
                // A revision read as history shows what opens; the value
                // another key wrote is named, not shown. A load and a read
                // for review refuse it: V2 needs no record.
                Err(e) if matches!(reading, Reading::History | Reading::HistoryReview) => {
                    skipped.push(e.lines().next().unwrap_or_default().to_string());
                }
                Err(e) => return Err(e),
            }
        } else if repair.contains(&name.as_str())
            && !me_grant
            && let Some(blob) = entry.private.get(&me_text)
            && let Ok(plain) = own.open(name, blob)
            && let Ok(value) = text(name, plain)
        {
            repaired.insert(name.clone(), value);
        }
    }

    // Rule 14, after the owner tags of V2 and before any value is shown: a
    // replaced value put back (V3), and a value changed by a key that may
    // not change it (V4).
    if reading == Reading::Current
        && let Some(r) = &records
        && let Err(refusal) = check_vault_values(r, &v, &h, &meta, me, &place, repair)
    {
        return at_new_place(path, me, &v, &info, records.as_ref(), repair, refusal);
    }
    // A repair replaces the values it names without needing them to open or
    // to pass rule 14. One that opens and that rule 14 judges clean is read
    // like any other, so that a write of the same plaintext keeps its bytes
    // (SPEC.md, Commands on a 4.0 vault, Writes): the save re-seals only a
    // value it changes.
    if !repaired.is_empty()
        && records.as_ref().is_none_or(|r| {
            check_vault_values(r, &v, &h, &meta, me, &place, &[] as &[&str]).is_ok()
        })
    {
        private.extend(repaired);
    }

    let mut warnings: Vec<String> = tomb_warning.into_iter().chain(skipped).collect();
    if let Some(vk) = v.body.bindings.get(&me_text)
        && b64d(vk) != me.verifying_key
    {
        warnings.push(format!(
            "this vault pairs your key with a signing key that is not yours (signer {}). Your next save replaces it with your own; machines that pinned the other pair will refuse your saves",
            crate::pq::signer_fingerprint(&b64d(vk))
        ));
    }

    Ok(Opened {
        file: v,
        header: h,
        meta,
        groups,
        keys,
        values,
        grouped,
        private,
        repair: repair.iter().map(|k| (*k).to_string()).collect(),
        warnings,
        commits,
        records,
        git_place: place,
        place: info,
        judged: None,
        compared_unchecked,
    })
}

/// A member's own private values as the owner reads them (SPEC.md, Value
/// encryption, V2): the slot kind, the owner tag and the binding are
/// checked before a value is used.
pub(crate) struct OwnPrivate<'a> {
    ident: &'a age::pq::Identity,
    key: Zeroizing<[u8; 32]>,
    fp: [u8; 32],
    id: [u8; 16],
    path: &'a Path,
    signer: String,
}

impl<'a> OwnPrivate<'a> {
    /// The owner `me`'s view of `v`, whose meta is `meta` and whose signer
    /// the refusal names.
    pub(crate) fn new(
        me: &Member,
        ident: &'a age::pq::Identity,
        v: &Vault4,
        h: &check::Header,
        meta: &Meta4,
        path: &'a Path,
    ) -> Self {
        let signer = match meta.recipients.get(&fp_text(&h.signer)) {
            Some(name) => format!(
                "{} ({})",
                show(name),
                Fingerprint::from_bytes(h.signer).short()
            ),
            None => fp_text(&h.signer),
        };
        Self {
            ident,
            key: me.seed.owner_key(),
            fp: me.fp,
            id: v.vault_id(),
            path,
            signer,
        }
    }

    /// The value of the private slot `name` sealed in `blob`. A value
    /// another key wrote is refused as the owner's refusal of V2; a binding
    /// that differs from the place is tampering.
    pub(crate) fn open(&self, name: &str, blob: &str) -> Result<Zeroizing<Vec<u8>>, String> {
        match seal::open_own(self.ident, &self.key, &self.id, &self.fp, name, &b64d(blob))
            .map_err(|e| format!("secret {} {e}: {}", show(name), check::TAMPERED))?
        {
            Some(seal::Own::Value(plain)) => Ok(plain),
            Some(seal::Own::NotYours) => Err(format!(
                "your private value of {k} in {p} was not written with your key (the vault is signed by {s}): someone else wrote it. Nothing was changed. Run `murk add {k} --group me` to replace it with a value of your own, or ask {s} to revert the change",
                k = show(name),
                p = self.path.display(),
                s = self.signer
            )),
            None => Err(format!(
                "your private value of {} is not sealed to your key: {}",
                show(name),
                check::TAMPERED
            )),
        }
    }
}

/// The refusals of a load that read no record of this machine: `me` not a
/// recipient, an agent grant key, a vault signed as `me` under another
/// signing key. Given as at any place, with no place decision.
pub(crate) fn judge_record_free(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
    path: &Path,
) -> Result<(), String> {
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
    check::own_signing_key(h, me)
}

/// `ident`'s key to the `shared` audience of `v` (header `h`): `None` when
/// the envelope has no stanza for it, an error when it is tampered with.
/// Each caller words the `None` case itself.
fn unwrap_shared(
    v: &Vault4,
    h: &check::Header,
    ident: &age::pq::Identity,
) -> Result<Option<AudienceKey>, String> {
    AudienceKey::unwrap(
        ident,
        &v.vault_id(),
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .map_err(|e| format!("the shared envelope {e}: {}", check::TAMPERED))
}

/// The first reads of a keyed open, before any value: the `shared` key for
/// `me`, the meta it opens, read by the strict reader, and the group lists
/// the meta checks give.
fn open_shared_meta(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
) -> Result<(AudienceKey, Meta4, check::Groups), String> {
    let id = v.vault_id();
    let shared_key = unwrap_shared(v, h, &me.seed.identity())?.ok_or_else(|| {
        format!(
            "the shared envelope has no stanza for your key: {}",
            check::TAMPERED
        )
    })?;
    let meta_plain = shared_key
        .open(&id, &Slot::Meta, &b64d(&v.body.meta))
        .map_err(|e| format!("the meta {e}: {}", check::TAMPERED))?;
    let meta = format::parse_meta(&meta_plain)?;
    let groups = check::meta(v, h, &meta)?;
    Ok((shared_key, meta, groups))
}

/// The group lists of the revision `v` (header `h`) as a read as history
/// ([`Reading::History`]) finds them first, before it opens any value: its
/// record-free refusals, then this machine's (`records`), then the
/// `shared` key and the meta. `murk diff` reads them to find a removal from
/// a group (SPEC.md, The header diff); it opens nothing else of `v`.
pub(crate) fn history_groups(
    path: &Path,
    v: &Vault4,
    h: &check::Header,
    me: &Member,
    records: &PqTrust,
) -> Result<check::Groups, String> {
    judge_record_free(v, h, me, path)?;
    judge_history(v, h, me, Some(records), path)?;
    open_shared_meta(v, h, me).map(|(_, _, groups)| groups)
}

/// The refusals of a load that read no record of this machine but the
/// operator's own settings: `MURK_TRUSTED_SIGNERS`, when set, must name the
/// signer with its signing key, and `MURK_EXPECTED_VAULT`, when set, must
/// match the vault's id and generation. A load applies both in [`fn@judge`];
/// a read for review ([`Reading::Review`]) applies them here.
fn judge_config(v: &Vault4, h: &check::Header, me: &Member, path: &Path) -> Result<(), String> {
    if let Some(env) = env_pairs()? {
        judge_signer(v, h, me, None, Some(&env), path, &registry::GroupMap::new())?;
    }
    if let Some(mismatch) = crate::trust::env_expected_vault()?
        .and_then(|e| e.mismatch(&v.body.vault_id, v.body.generation))
    {
        return Err(mismatch.message(&path.to_string_lossy()));
    }
    Ok(())
}

/// A load refused by a check that reads this machine's records: at a new
/// place, the place decision is asked, and on "same vault" the place is
/// listed and the vault judged again as at a listed place (the refusal
/// then stands with its usual way forward). Elsewhere the refusal stands.
fn at_new_place(
    path: &Path,
    me: &Member,
    v: &Vault4,
    info: &places::PlaceInfo,
    records: Option<&PqTrust>,
    repair: &[&str],
    refusal: String,
) -> Result<Opened, String> {
    let Some(r) = records.filter(|_| info.is_new()) else {
        return Err(refusal);
    };
    // `MURK_EXPECTED_VAULT` names the vault the operator wants, whatever the
    // records say: its refusal is given as it is, not as a place decision.
    if let Some(mismatch) = crate::trust::env_expected_vault()?
        .and_then(|e| e.mismatch(&v.body.vault_id, v.body.generation))
    {
        return Err(mismatch.message(&path.to_string_lossy()));
    }
    places::decide(
        path,
        info,
        r,
        &format!("this machine's records refuse it: {refusal}"),
        vec![format!(
            "list {} as a place of vault {} (then the vault is judged again as at a known place)",
            path.display(),
            r.vault_id
        )],
    )?;
    open_repairing(path, preflight(path)?, me, repair)
}

/// The place decision a write at a new place needs when the lineage check
/// failed there (rule 7): asked before anything is staged. On "same vault"
/// the place is listed, and the write goes on as at a known place.
pub fn place_for_write(path: &Path, o: &Opened, what: &str) -> Result<places::Cleared, String> {
    place_for_write_at(
        path,
        &o.place,
        &o.file.body.vault_id,
        what,
        "the new counter and this branch's mark, the vault's members and pairs, and any removal it makes",
    )
}

/// [`place_for_write`] for a write that holds no [`Opened`] (a keyed merge):
/// `info` is where the vault `id` at `path` stands ([`places::assess`]).
pub(crate) fn place_for_write_at(
    path: &Path,
    info: &places::PlaceInfo,
    id: &str,
    what: &str,
    records: &str,
) -> Result<places::Cleared, String> {
    if let Some(cleared) = info.cleared(id) {
        return Ok(cleared);
    }
    let Some(r) = pqtrust::read(&path.to_string_lossy(), id)? else {
        return Ok(places::Cleared::first_records(path, id));
    };
    places::decide(
        path,
        info,
        &r,
        places::NO_LINEAGE,
        vec![
            format!("list {} as a place of vault {}", path.display(), r.vault_id),
            format!("{what}, recording at every place of the vault: {records}"),
        ],
    )
}

#[cfg(test)]
mod tests;
