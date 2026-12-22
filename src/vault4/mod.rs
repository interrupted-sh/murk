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
pub mod check;
pub mod copy;
pub mod diff;
mod forget;
pub mod format;
pub mod grant;
pub mod json;
pub mod members;
pub mod merge;
pub mod places;
pub mod registry;
mod review;
pub mod salvage;
pub mod seal;
mod values;

pub use forget::{Forgetting, forget_branch};
pub use review::{Review, ReviewMember, Trusted, trust};

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

pub use format::{Meta4, Vault4};
use seal::{Aud, AudienceKey, FORMAT_DIRECT, Slot};

use crate::pq::{Fingerprint, MemberSeed, SignatureContext};
use crate::pqtrust::{self, EpochRecord, PqTrust};
use crate::types::SchemaEntry;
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

fn fp_text(fp: &[u8; 32]) -> String {
    Fingerprint::from_bytes(*fp).to_string()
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

/// `MURK_TRUSTED_SIGNERS` for a 4.0 vault (rule 8): pair entries
/// `pq SHA256:<recipient> SHA256:<signer>`, separated by commas or newlines,
/// as recipient → signer fingerprint. `None` when unset or empty, as in 3.0.
/// Any other entry, or two pairs for one recipient, is an error.
pub fn env_pairs() -> Result<Option<BTreeMap<String, String>>, String> {
    let var = crate::trust::TRUSTED_SIGNERS_VAR;
    let Ok(raw) = std::env::var(var) else {
        return Ok(None);
    };
    let mut out = BTreeMap::new();
    for entry in raw
        .split([',', '\n'])
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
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
    Ok((!out.is_empty()).then_some(out))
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
fn judge_signer(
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
    let env = env_pairs()?.ok_or_else(|| {
        format!(
            "{var} is not set, so `murk verify --signature-only` has no signer to accept\nset it to the trusted signers' pair entries (each signer runs `murk trust --print-key` to print theirs)"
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
    file: Vault4,
    header: check::Header,
    records: Option<PqTrust>,
    place: places::PlaceInfo,
    /// A file with `migrated` at a vault id this machine holds as 3.x, with
    /// no 4.0 record: the migration judgement decides it (SPEC.md, M6).
    pending_move: bool,
    /// Group → who made its key, for a switch whose groups' keys their
    /// stagers made.
    makers: BTreeMap<String, String>,
    /// The keyed mode a move is judged in.
    move_mode: crate::migration::judge::Mode,
    /// The pin file the person chose as the anchor of a move at a place that
    /// has none (SPEC.md, Which 3.x records judge a move).
    anchor_file: Option<String>,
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

    /// Whether the migration judgement decides this vault.
    pub fn is_pending_move(&self) -> bool {
        self.pending_move
    }
}

/// A revision of the vault at `path`, `file` (checked: `header`), read as
/// history ([`Reading::History`]): `records`, this machine's records for the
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

/// The 4.0 vault `bytes`, read from `path`, for review ([`Reading::Review`]):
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
    let raw = std::env::var(var).ok()?;
    let legacy = raw
        .split([',', '\n'])
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .any(|e| format::pair_entry(&json::Path::root().at(var), e).is_err());
    legacy.then(|| {
        format!(
            "{var} names no post-quantum signer of vault {}, which moved to post-quantum keys at generation {}. Set pair entries: `murk trust --print-key` on each signer's machine prints theirs",
            file.body.vault_id,
            migrated.base_generation + 1
        )
    })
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
    let shared = AudienceKey::unwrap(
        &me.seed.identity(),
        &id,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .map_err(|e| format!("the shared envelope {e}: {}", check::TAMPERED))?
    .ok_or_else(|| {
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
fn load_baseline(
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
fn judge(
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
#[allow(clippy::too_many_lines)] // one step per rule a load applies, in order
fn judge_in(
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
    if h.signer == me.fp && h.signer_key.to_bytes() != me.verifying_key {
        return Err(format!(
            "the vault is signed as your key under a signing key that is not yours: {}",
            check::TAMPERED
        ));
    }
    Ok(())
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
    let shared_key = AudienceKey::unwrap(
        &me.seed.identity(),
        &id,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .map_err(|e| format!("the shared envelope {e}: {}", check::TAMPERED))?
    .ok_or_else(|| {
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
/// match the vault's id and generation. A load applies both in [`judge`];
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

/// Which record decides a group for a judgement (rule 9 under Trust in a
/// 4.0 vault, G2 to G4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// G at the judged branch's mark.
    Mark,
    /// The recorded groups (`groups`).
    Recorded,
    /// G's members at its deletion (`deleted_groups`), judged by rule 7.
    Deleted,
    /// Only other branches' marks hold G: the keys every one of them lists.
    Marks,
}

/// What this machine's records say about each group, for a judgement of a
/// vault checked out on a branch: "a member of the group as recorded here"
/// (rule 9 under Trust in a 4.0 vault, G1 to G9). Every judgement of group
/// standing reads it: a load, the locked re-judge, a save's judgement of the
/// revision it saves over (a save's own change is not judged by it), a
/// keyed merge, and `murk trust`'s review.
pub(crate) struct GroupRecords {
    /// For each group a record holds, the one record that decides it (G2:
    /// the first of the branch's mark, `groups` and `deleted_groups` that
    /// holds it, with no join; else G4), less the keys this machine counts
    /// as removed from the vault or from the group (G5, G5b).
    held: BTreeMap<String, (Held, BTreeSet<String>)>,
    /// G at each mark other than the judged branch's, less the same keys.
    others: BTreeMap<String, Vec<(String, BTreeSet<String>)>>,
    /// For each group, the standings earlier vault ids at a pinned path
    /// held for it (`inherited_groups`, rule 7, N1 on every id change), each
    /// less the same keys: a change to the group passes each that is not
    /// orphaned, whatever record G2 picks.
    inherited: BTreeMap<String, Vec<BTreeSet<String>>>,
    /// For each group decided by a mark, the recipients whose pair counts
    /// by the vouching rule but not when that record's members hold them
    /// too: a pair held on the word of someone outside the group gives no
    /// standing in it (G7). Worked out for the judgement only (G8).
    unvouched: registry::GroupMap,
}

impl GroupRecords {
    /// The records `r` for a vault on `branch` (`None`: a detached HEAD or
    /// outside git, which has no mark).
    pub(crate) fn of(r: &PqTrust, branch: Option<&str>) -> Self {
        let cut = |g: &str, m: &BTreeSet<String>| -> BTreeSet<String> {
            m.iter()
                .filter(|k| !r.is_removed(k) && !r.is_group_removed(g, k))
                .cloned()
                .collect()
        };
        let own = branch.and_then(|b| r.groups_at_mark.get(b));
        let mut others: BTreeMap<String, Vec<(String, BTreeSet<String>)>> = BTreeMap::new();
        for (b, groups) in &r.groups_at_mark {
            if Some(b.as_str()) == branch {
                continue;
            }
            for (g, m) in groups {
                others
                    .entry(g.clone())
                    .or_default()
                    .push((b.clone(), cut(g, m)));
            }
        }
        let names: BTreeSet<&String> = own
            .into_iter()
            .flat_map(BTreeMap::keys)
            .chain(r.groups.keys())
            .chain(r.deleted_groups.keys())
            .chain(others.keys())
            .collect();
        let mut held = BTreeMap::new();
        for g in names {
            let record = if let Some(m) = own.and_then(|o| o.get(g)) {
                (Held::Mark, cut(g, m))
            } else if let Some(m) = r.groups.get(g) {
                (Held::Recorded, m.clone())
            } else if let Some(m) = r.deleted_groups.get(g) {
                (Held::Deleted, cut(g, m))
            } else {
                let mut marks = others[g].iter().map(|(_, m)| m);
                let first = marks.next().cloned().unwrap_or_default();
                (
                    Held::Marks,
                    marks.fold(first, |acc, m| acc.intersection(m).cloned().collect()),
                )
            };
            held.insert(g.clone(), record);
        }
        let base = registry::believed(r, &registry::GroupMap::new());
        let mut unvouched = registry::GroupMap::new();
        for (g, (how, m)) in &held {
            if !matches!(how, Held::Mark | Held::Marks) {
                continue;
            }
            let extra = registry::GroupMap::from([(g.clone(), m.clone())]);
            let with = registry::believed(r, &extra);
            let out: BTreeSet<String> = base.difference(&with).cloned().collect();
            if !out.is_empty() {
                unvouched.insert(g.clone(), out);
            }
        }
        let inherited = r
            .inherited_groups
            .iter()
            .map(|(g, standings)| {
                (
                    g.clone(),
                    standings.iter().map(|s| cut(g, &s.members)).collect(),
                )
            })
            .collect();
        Self {
            held,
            others,
            inherited,
            unvouched,
        }
    }

    /// With no trust records: the groups of a keyed merge's common
    /// ancestor, which each side's change is judged against.
    pub(crate) fn ancestor(groups: &registry::GroupMap) -> Self {
        Self {
            held: groups
                .iter()
                .map(|(g, m)| (g.clone(), (Held::Recorded, m.clone())))
                .collect(),
            others: BTreeMap::new(),
            inherited: BTreeMap::new(),
            unvouched: registry::GroupMap::new(),
        }
    }

    /// The record a vault's group `g` is compared with (G2): the judged
    /// branch's mark or the recorded groups. A group decided by its members
    /// at deletion or by other branches' marks is compared with nothing:
    /// every member a vault gives it is judged as put in.
    fn compared(&self, g: &str) -> Option<&BTreeSet<String>> {
        self.held
            .get(g)
            .filter(|(how, _)| matches!(how, Held::Mark | Held::Recorded))
            .map(|(_, m)| m)
    }

    /// The groups [`GroupRecords::compared`] holds.
    fn compared_names(&self) -> impl Iterator<Item = &String> {
        self.held
            .iter()
            .filter(|(_, (how, _))| matches!(how, Held::Mark | Held::Recorded))
            .map(|(g, _)| g)
    }

    /// Each group these records hold with the record that decides it: G2's
    /// record, else, for a group only other branches' marks hold, G4's (a
    /// key every such mark lists), after the cuts of G5 and G5b. What an id
    /// change keeps of each group (rule 7, N1 on every id change).
    pub(crate) fn decided(&self) -> impl Iterator<Item = (&String, &BTreeSet<String>)> {
        self.held.iter().map(|(g, (_, m))| (g, m))
    }

    /// Every group these records compare a vault with (G2) that the vault's
    /// groups `groups` lack while a member of its record is still in
    /// `listed`: the deletions rule 9 judges, with that record and whether
    /// it is the judged branch's mark (else the recorded groups). A deletion
    /// of a group with no member left who is a recipient is not judged.
    /// The refusal of a deletion and `murk trust`'s review of it both read
    /// this, so the review shows every deletion a load refuses.
    pub(crate) fn judged_deletions<'a>(
        &'a self,
        groups: &'a registry::GroupMap,
        listed: &'a BTreeSet<String>,
    ) -> impl Iterator<Item = (&'a String, &'a BTreeSet<String>, bool)> + 'a {
        self.held.iter().filter_map(move |(g, (how, m))| {
            (matches!(how, Held::Mark | Held::Recorded)
                && !groups.contains_key(g)
                && m.iter().any(|k| listed.contains(k)))
            .then_some((g, m, *how == Held::Mark))
        })
    }

    /// Whether `signer` (the maker of a revision's change to `g`) may change
    /// group `g`: not recorded in `removals` as removed from the vault or
    /// from `g`, and a member by [`GroupRecords::standing`], else by
    /// `fallback`, the revision's own groups (when no record decides it).
    pub(crate) fn may_change(
        &self,
        removals: Option<&PqTrust>,
        g: &str,
        signer: &str,
        listed: &BTreeSet<String>,
        fallback: impl FnOnce() -> bool,
    ) -> bool {
        !removals.is_some_and(|r| r.is_removed(signer) || r.is_group_removed(g, signer))
            && self.standing(g, signer, listed).unwrap_or_else(fallback)
    }

    /// The record that decides group `g` (G2, else G4), after the cuts of
    /// G5 and G5b: [`GroupRecords::decided`] for one group.
    pub(crate) fn decides(&self, g: &str) -> Option<&BTreeSet<String>> {
        self.held.get(g).map(|(_, m)| m)
    }

    /// Group `g` at each mark other than the judged branch's, by branch,
    /// after the cuts of G5: what the review shows as another group of
    /// that name this machine knows.
    pub(crate) fn others(&self, g: &str) -> &[(String, BTreeSet<String>)] {
        self.others.get(g).map_or(&[], Vec::as_slice)
    }

    /// Whether every inherited standing of `g` that is not orphaned (a
    /// member of it is still in `listed`) lists `signer`, whatever G2 picks
    /// (rule 7, N1 on every id change). Two that share no member let no one
    /// pass.
    fn inherited_allow(&self, g: &str, signer: &str, listed: &BTreeSet<String>) -> bool {
        !self.inherited.get(g).is_some_and(|standings| {
            standings
                .iter()
                .any(|s| !s.contains(signer) && s.iter().any(|k| listed.contains(k)))
        })
    }

    /// The standings an id change keeps of each group these records hold
    /// (rule 7, N1 on every id change): the record that decides it by G2,
    /// or, for a group only other branches' marks hold, one standing per
    /// such mark (G4 asks for a key every one of them lists), each after
    /// the cuts of G5 and G5b, so each is orphaned on its own.
    pub(crate) fn kept(&self) -> impl Iterator<Item = (&String, Vec<&BTreeSet<String>>)> {
        self.held.iter().map(|(g, (how, m))| {
            let standings = if *how == Held::Marks {
                self.others(g).iter().map(|(_, m)| m).collect()
            } else {
                vec![m]
            };
            (g, standings)
        })
    }

    /// Whether `signer` may change group `g` by these records alone (G3,
    /// G4 and G7): a member the deciding record lists, whose pair, when it
    /// is held on another signer's word, counts with that record's members;
    /// for a group known only as deleted, one of its members at deletion,
    /// or anyone when none of them is in `listed` (rule 7). `None` when the
    /// records leave it to the revision: a group no record holds (G1), or a
    /// deleted group the signer may create again, is changed only by a
    /// member of the group it made.
    fn standing(&self, g: &str, signer: &str, listed: &BTreeSet<String>) -> Option<bool> {
        if !self.inherited_allow(g, signer, listed) {
            return Some(false);
        }
        let (how, m) = self.held.get(g)?;
        match how {
            Held::Deleted => {
                (!m.contains(signer) && m.iter().any(|k| listed.contains(k))).then_some(false)
            }
            _ => Some(
                m.contains(signer) && !self.unvouched.get(g).is_some_and(|u| u.contains(signer)),
            ),
        }
    }

    /// Whether `signer` of a revision whose groups are `own` is a member of
    /// group `g` as this machine records it, so may change it or make its
    /// key: not recorded as removed from the vault or from `g`, a member of
    /// `g` in `own` (`None`: a merge's ancestor the judge cannot read, whose
    /// own groups are not checked), and a member by
    /// [`GroupRecords::standing`]. `murk trust`'s review reads this, so it
    /// judges as a load does (G9).
    pub(crate) fn is_member(
        &self,
        r: &PqTrust,
        g: &str,
        signer: &str,
        own: Option<&registry::GroupMap>,
        listed: &BTreeSet<String>,
    ) -> bool {
        !r.is_removed(signer)
            && !r.is_group_removed(g, signer)
            && own.is_none_or(|gs| gs.get(g).is_some_and(|m| m.contains(signer)))
            && self.standing(g, signer, listed).unwrap_or(true)
    }
}

/// Rule 7 under Trust (and rule 9 under Trust in a 4.0 vault): a change to
/// a group's membership is signed by a member of that group as recorded
/// here ([`GroupRecords`]), a new group by one of its members. A group that
/// an accepted vault deleted is judged, when a vault holds it again, as a
/// change from its members at deletion, unless none of them is still a
/// recipient. Removing members who left the vault entirely is exempt, and
/// so is deleting a group with no member left who is a recipient. A new key
/// for a group (an epoch this machine did not accept for it, nor holds in
/// `also`) is a group change made only by a member of the group as
/// recorded here.
#[allow(clippy::too_many_arguments)] // the records, the judged vault, and where it is
fn check_groups(
    r: &PqTrust,
    groups: &registry::GroupMap,
    envelopes: &format::Envelopes,
    commits: &BTreeMap<String, String>,
    also: &[(&format::Envelopes, &BTreeMap<String, String>)],
    h: &check::Header,
    path: &Path,
) -> Result<(), String> {
    check_groups_made_by(
        r,
        groups,
        envelopes,
        commits,
        also,
        h,
        path,
        &BTreeMap::new(),
    )
}

/// [`check_groups`] for a switch, whose groups' keys were made by their
/// stagers, not by the switch's signer: `makers` names them by group.
#[allow(clippy::too_many_arguments)] // the records, the judged vault, where it is, who made its keys
fn check_groups_made_by(
    r: &PqTrust,
    groups: &registry::GroupMap,
    envelopes: &format::Envelopes,
    commits: &BTreeMap<String, String>,
    also: &[(&format::Envelopes, &BTreeMap<String, String>)],
    h: &check::Header,
    path: &Path,
    makers: &BTreeMap<String, String>,
) -> Result<(), String> {
    let listed: BTreeSet<String> = h.recipients.iter().map(|(_, f)| fp_text(f)).collect();
    let branch = branch_of(path);
    check_group_changes(
        &GroupRecords::of(r, branch.as_deref()),
        Some((r, None)),
        groups,
        envelopes,
        commits,
        &KnownKeys::of(Some(r), also, branch.as_deref()),
        &[Input::of("the vault", h, groups, envelopes, commits).made_by(makers)],
        None,
        &listed,
        path,
        "on this machine",
        None,
    )
}

/// Rule 14 (V3 and V4) for a vault `me` judges, checked out at `place`,
/// against this machine's records `r`: [`values::findings`] for the groups
/// `me` is in and its own private values, every refusal in one message.
/// The private values `repair` names (V2, The way out: `murk add K --group
/// me` replaces them) are not judged.
#[allow(clippy::too_many_arguments)] // the records, the judged vault, where it is, the repair
fn check_vault_values<S: AsRef<str>>(
    r: &PqTrust,
    v: &Vault4,
    h: &check::Header,
    meta: &Meta4,
    me: &Member,
    place: &Place,
    repair: &[S],
) -> Result<(), String> {
    let me_text = fp_text(&me.fp);
    let own = values::private_label(&me_text);
    // A key whose trusted role here is an agent grant has copies, not
    // private values: no owner writes them (V2, Whose entries are judged).
    let grant = meta.grants.values().any(|g| g.pubkey == me_text) || r.grants.contains(&me_text);
    let found: Vec<String> = vault_value_findings(r, v, h, meta, me, place)
        .into_iter()
        .filter(|f| !(grant && f.aud == own))
        .filter(|f| {
            f.aud != own
                || !f
                    .names
                    .iter()
                    .all(|n| repair.iter().any(|k| k.as_ref() == n))
        })
        .map(|f| f.line)
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    Err(found.join("; "))
}

/// Every line of rule 14 (V3 and V4) for a vault `me` judges at `place`:
/// what a load refuses, and what `murk trust` shows before it accepts
/// (V6). Names keys, audiences and the signer, never a value.
fn vault_value_findings(
    r: &PqTrust,
    v: &Vault4,
    h: &check::Header,
    meta: &Meta4,
    me: &Member,
    place: &Place,
) -> Vec<values::Finding> {
    let me_text = fp_text(&me.fp);
    let signer = fp_text(&h.signer);
    let listed: BTreeSet<String> = h.recipients.iter().map(|(_, f)| fp_text(f)).collect();
    let branch = match place {
        Place::Branch(b) => Some(b.as_str()),
        _ => None,
    };
    values::findings(
        r,
        &GroupRecords::of(r, branch),
        &values::snapshot(v, &meta.groups, &me_text),
        &values::Judged {
            signer: &signer,
            signer_name: meta.recipients.get(&signer).map(String::as_str),
            me: &me_text,
            groups: &meta.groups,
            listed: &listed,
        },
        place,
        false,
    )
}

/// N1 at a change of vault id (rule 7, N1 on every id change): a vault that
/// lacks a group the old id's records `r` hold only at other branches' marks
/// deletes it. The old id's standing for such a group is one standing per
/// mark that holds it (G4: a member is a key every such mark lists), each
/// after G5's cuts and orphaned on its own, as [`GroupRecords::kept`]
/// keeps them. The deletion passes only when its signer is in every one of
/// them that is not orphaned, and in every inherited standing; when every
/// mark is orphaned (none of the members, the union of the marks, is still a
/// recipient), anyone may. For the vault's own id such a group is only
/// absent from the branch, so [`check_groups`] leaves it.
pub(crate) fn check_mark_only_deletions(
    r: &PqTrust,
    groups: &registry::GroupMap,
    h: &check::Header,
    path: &Path,
) -> Result<(), String> {
    let listed: BTreeSet<String> = h.recipients.iter().map(|(_, f)| fp_text(f)).collect();
    mark_only_deletions(
        r,
        groups,
        &listed,
        &fp_text(&h.signer),
        branch_of(path).as_deref(),
        path,
    )
}

/// [`check_mark_only_deletions`] of a vault with recipients `listed` and
/// signer `signer`, checked out on `branch`.
pub(crate) fn mark_only_deletions(
    r: &PqTrust,
    groups: &registry::GroupMap,
    listed: &BTreeSet<String>,
    signer: &str,
    branch: Option<&str>,
    path: &Path,
) -> Result<(), String> {
    let records = GroupRecords::of(r, branch);
    for (g, (how, _)) in &records.held {
        if *how != Held::Marks || groups.contains_key(g) {
            continue;
        }
        let live: Vec<&BTreeSet<String>> = records
            .others(g)
            .iter()
            .map(|(_, m)| m)
            .filter(|m| m.iter().any(|k| listed.contains(k)))
            .collect();
        if live.is_empty() {
            continue;
        }
        let member = !r.is_removed(signer)
            && !r.is_group_removed(g, signer)
            && live.iter().all(|m| m.contains(signer))
            && records.inherited_allow(g, signer, listed)
            && !records.unvouched.get(g).is_some_and(|u| u.contains(signer));
        if !member {
            return Err(format!(
                "{} deletes group {}, which this machine records at other branches' marks, but its signer {signer} is not a member of {} there. A group is deleted only by one of its members. Review the vault and run `murk trust`",
                path.display(),
                show(g),
                show(g)
            ));
        }
    }
    Ok(())
}

/// The audience keys a judge holds already (rules 5 and 9): each audience's
/// current epoch this machine accepted and, on a branch, its epoch at the
/// branch's mark, each with its key commitment, and the epochs of the vaults
/// in `also` (a keyed merge's ancestor and sides, each judged on its own)
/// with the commitments the judge computed for them. A key is known only
/// under its epoch and, when the judge opens it, with the same commitment:
/// the same epoch with another key, an older epoch the audience had before,
/// or a record with no commitment, is a new key.
pub(crate) struct KnownKeys(BTreeMap<String, Vec<(String, Option<String>)>>);

impl KnownKeys {
    /// The keys known for a judgement of a vault checked out on `branch`.
    pub(crate) fn of(
        r: Option<&PqTrust>,
        also: &[(&format::Envelopes, &BTreeMap<String, String>)],
        branch: Option<&str>,
    ) -> Self {
        let mut known: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
        let filled = |k: &str| (!k.is_empty()).then(|| k.to_string());
        for e in r.into_iter().flat_map(|r| &r.epochs).filter(|e| e.current) {
            known
                .entry(e.audience.clone())
                .or_default()
                .push((e.epoch.clone(), filled(&e.key_sha256)));
        }
        let at_mark = r.zip(branch).and_then(|(r, b)| r.epochs_at_mark.get(b));
        for (label, m) in at_mark.into_iter().flatten() {
            known
                .entry(label.clone())
                .or_default()
                .push((m.epoch.clone(), filled(&m.key_sha256)));
        }
        for (env, commits) in also {
            let shared = (Aud::Shared.label(), &env.shared);
            let groups = env
                .groups
                .iter()
                .map(|(g, e)| (Aud::Group(g.clone()).label(), e));
            for (label, e) in std::iter::once(shared).chain(groups) {
                let commit = commits.get(&label).cloned();
                known
                    .entry(label)
                    .or_default()
                    .push((e.epoch.clone(), commit));
            }
        }
        Self(known)
    }

    /// Whether the key of audience `label` at `epoch`, with commitment
    /// `commit` when the judge opens it, is known. A judge that opens the
    /// key knows it only through a record that holds the same commitment:
    /// a record with none (made where the key could not be opened) never
    /// vouches for a key a member opens. A judge that cannot open the key
    /// compares epoch ids only.
    fn holds(&self, label: &str, epoch: &str, commit: Option<&String>) -> bool {
        self.0.get(label).is_some_and(|k| {
            k.iter().any(|(e, c)| {
                e == epoch
                    && match commit {
                        Some(mine) => c.as_ref() == Some(mine),
                        None => true,
                    }
            })
        })
    }
}

/// One revision whose group changes a judgement attributes: a vault a load
/// or a save judges, or a keyed merge's ancestor, ours or theirs.
pub(crate) struct Input<'a> {
    /// How the refusal names it.
    pub name: &'static str,
    /// Its signer's recipient fingerprint.
    pub signer: String,
    /// Its groups; `None` for an ancestor the merging key cannot read.
    pub groups: Option<&'a registry::GroupMap>,
    pub envelopes: &'a format::Envelopes,
    /// The commitments of the keys of its audiences the judge opens
    /// ([`key_commits`]).
    pub commits: &'a BTreeMap<String, String>,
    /// Its signed generation, for rule 10's group bound in a keyed merge
    /// (`None`: not judged by the bound, as a load's vault is not).
    pub generation: Option<u64>,
    /// Its fork fingerprint, for the fence revision of rule 10's group
    /// bound (`None` with no number).
    pub fork: Option<String>,
    /// Whether it is the vault this machine accepted at the branch's mark
    /// (ours, unchanged): an accepted contribution the bound and V7 do not
    /// judge.
    pub accepted: bool,
    /// Group → the recipient fingerprint of whoever made its key, when that
    /// is not the signer: a switch carries each group's envelope as its
    /// stager made it (SPEC.md, M4 and M6, step 6).
    pub makers: BTreeMap<String, String>,
}

impl<'a> Input<'a> {
    /// The vault `h` heads, with `groups`, `envelopes` and `commits`.
    pub(crate) fn of(
        name: &'static str,
        h: &check::Header,
        groups: &'a registry::GroupMap,
        envelopes: &'a format::Envelopes,
        commits: &'a BTreeMap<String, String>,
    ) -> Self {
        Self {
            name,
            signer: fp_text(&h.signer),
            groups: Some(groups),
            envelopes,
            commits,
            generation: None,
            fork: None,
            accepted: false,
            makers: BTreeMap::new(),
        }
    }

    /// This input with the makers of the keys of the groups `makers` names.
    /// A group with an empty maker is one whose maker a person accepted at a
    /// terminal, though it has no standing in the group on this machine
    /// (SPEC.md, M14): its new key is not judged by who made it.
    pub(crate) fn made_by(mut self, makers: &BTreeMap<String, String>) -> Self {
        self.makers.clone_from(makers);
        self
    }

    /// Whether a person accepted the maker of group `g`'s key.
    fn waived(&self, g: &str) -> bool {
        self.makers.get(g).is_some_and(String::is_empty)
    }

    /// Who may be credited with a change to group `g`: its stager when this
    /// input carries the group's envelope as one made it, else its signer.
    fn maker_of(&self, g: &str) -> &str {
        self.makers
            .get(g)
            .filter(|m| !m.is_empty())
            .unwrap_or(&self.signer)
    }

    /// This input judged by rule 10's group bound and V7 as the vault with
    /// `generation` and fork fingerprint `fork`, unless `accepted`.
    pub(crate) fn numbered(mut self, generation: u64, fork: String, accepted: bool) -> Self {
        self.generation = Some(generation);
        self.fork = Some(fork);
        self.accepted = accepted;
        self
    }

    /// Whether it holds the key of audience `aud` at `epoch` with commitment
    /// `commit` (an unknown commitment on either side matches the epoch).
    fn has_key(&self, aud: &Aud, epoch: &str, commit: Option<&String>) -> bool {
        let env = match aud {
            Aud::Shared => Some(&self.envelopes.shared),
            Aud::Group(g) => self.envelopes.groups.get(g),
            Aud::Private(_) => None,
        };
        let mine = self.commits.get(&aud.label());
        env.is_some_and(|e| e.epoch == epoch)
            && (mine.is_none() || commit.is_none() || mine == commit)
    }

    fn holds(&self, g: &str, k: &str) -> bool {
        self.groups
            .and_then(|gs| gs.get(g))
            .is_some_and(|m| m.contains(k))
    }
}

/// Rules 5 and 9: a key under an epoch this machine accepted with another
/// key (the trust file's key commitment), in any of `inputs`, is a new key
/// made by that input's signer, who must be a member of the audience as
/// recorded here (`records`) and not recorded as removed from it (a group),
/// or a member of the vault (`shared`). An input whose key the judge cannot
/// open is not judged here: a member of the audience judges it when it
/// opens it.
pub(crate) fn check_replaced_keys(
    r: &PqTrust,
    records: &GroupRecords,
    inputs: &[Input<'_>],
    listed: &BTreeSet<String>,
    path: &Path,
    against: &str,
) -> Result<(), String> {
    for x in inputs {
        for (label, commit) in x.commits {
            let (aud, epoch) = match label.strip_prefix("group:") {
                Some(g) => (
                    Aud::Group(g.to_string()),
                    x.envelopes.groups.get(g).map(|e| &e.epoch),
                ),
                None => (Aud::Shared, Some(&x.envelopes.shared.epoch)),
            };
            let Some(epoch) = epoch else { continue };
            let replaced = r.epochs.iter().any(|e| {
                e.audience == *label
                    && e.epoch == *epoch
                    && !e.key_sha256.is_empty()
                    && e.key_sha256 != *commit
            });
            if !replaced {
                continue;
            }
            let s = &x.signer;
            let maker = match &aud {
                Aud::Group(g) => records.is_member(r, g, s, x.groups, listed),
                _ => !r.is_removed(s) && r.trusted.contains(s),
            };
            if !maker {
                return Err(format!(
                    "{} carries another key for {} under epoch {epoch}, which this machine accepted with a different key: a new key, made by {} (signed by {s}), who is not a member of {} {against}. Only a member of an audience makes its key: whoever makes it can read every value stored under it after it. Review the vault and run `murk trust`",
                    path.display(),
                    aud.show(),
                    x.name,
                    aud.show()
                ));
            }
        }
    }
    Ok(())
}

/// The one group judgement every entry point runs (rules 7 and 9, and rule
/// 10 at group level). `groups` and `envelopes` are what is judged: a
/// loaded or saved vault, or a keyed merge's result. Every way they differ
/// from `records` (the groups as the judge holds them: this machine's
/// records, or with no records a merge's ancestor) — a member put in or
/// taken out, a group created or deleted, a key `known` does not hold —
/// traces to an input of `inputs` that made it, whose signer is a member of
/// the group in `records` ([`GroupRecords::standing`]) and, with `removals`,
/// not recorded as removed from it (a group no record knows: a member of
/// the group it made). With more than one input, the first is a keyed
/// merge's ancestor: it made a change when it has it (the sides carry it
/// from there), else the sides that have it made it; a new key no input
/// holds is `fallback`'s (the merging key). A member recorded as removed is
/// carried, and so are a member who is not in `listed` (left the vault) and
/// a group with no member left in `listed`, as rule 7 says. First, with
/// `removals`, a group that gives a key recorded as removed from it the
/// group's key is refused unless `held` (a merge's ancestor) gave it too.
/// `path` and `against` name the judged vault and the judge in the refusal.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)] // the judge's view, the judged groups, their makers; one step per kind of change
pub(crate) fn check_group_changes(
    records: &GroupRecords,
    removals: Option<(&PqTrust, Option<&registry::GroupMap>)>,
    groups: &registry::GroupMap,
    envelopes: &format::Envelopes,
    commits: &BTreeMap<String, String>,
    known: &KnownKeys,
    inputs: &[Input<'_>],
    fallback: Option<&Input<'_>>,
    listed: &BTreeSet<String>,
    path: &Path,
    against: &str,
    bound: Option<(&PqTrust, Option<&str>)>,
) -> Result<(), String> {
    if let Some((r, held)) = removals {
        for (g, members) in groups {
            if let Some(k) = members.iter().find(|k| {
                r.is_group_removed(g, k)
                    && !held.is_some_and(|b| b.get(g).is_some_and(|m| m.contains(*k)))
            }) {
                return Err(group_removed_listed(path, g, k));
            }
        }
    }
    let recorded_out = |g: &str, k: &str| {
        removals.is_some_and(|(r, _)| r.is_removed(k) || r.is_group_removed(g, k))
    };
    // Whether `x`'s signer may change group `g`.
    let may = |x: &Input<'_>, g: &str| {
        let s = x.maker_of(g);
        records.may_change(removals.map(|(r, _)| r), g, s, listed, || x.holds(g, s))
    };
    // Rule 10's group bound and V7, in a keyed merge: an input's change to
    // `g` counts only when the input is numbered above this machine's last
    // change to `g`, or is `g`'s fence revision (its fork fingerprint and
    // generation are the stamp's), and its epoch of `g` is not one this
    // machine saw replaced. An accepted, unchanged ours, and an input with
    // no number (the merging key's own fresh key), are not judged. `None`
    // when it counts; else why not.
    let numbered = |x: &Input<'_>, g: &str| -> Option<String> {
        let (r, branch) = bound?;
        let generation = x.generation.filter(|_| !x.accepted)?;
        let known = r.groups.contains_key(g)
            || r.deleted_groups.contains_key(g)
            || r.groups_at_mark.values().any(|m| m.contains_key(g));
        let mark = branch
            .and_then(|b| r.branches.get(b).copied())
            .unwrap_or(r.generation);
        let last = match r.groups_changed_at.get(g) {
            Some(n) => *n,
            None if known => mark,
            None => 0,
        };
        let fence = r.groups_changed_at.get(g) == Some(&generation)
            && x.fork.is_some()
            && r.groups_changed_by.get(g) == x.fork.as_ref();
        if generation <= last && !fence {
            return Some(format!(
                "the merge changes group {} from what this machine accepted, and no side that holds the change is numbered after this machine's last change to {} ({}, signed by {}, is at generation {generation}, not above {last}). Make the change again on top of the current state",
                show(g),
                show(g),
                x.name,
                x.signer
            ));
        }
        let label = format!("group:{g}");
        let epoch = x.envelopes.groups.get(g).map(|e| e.epoch.as_str())?;
        r.epochs
            .iter()
            .any(|e| e.audience == label && e.epoch == epoch && e.replaced)
            .then(|| {
                format!(
                    "the merge would bring back group {} as it was at epoch {epoch}, which this machine saw replaced. Merge the branch that replaced it first, or make the change again on top of it",
                    show(g)
                )
            })
    };
    // Whether one of `by` may make a change to `g` (with `also`, a further
    // test of the maker): `Some` with the refusal of the bound or V7 when
    // only they stop a member, `None` with no member at all.
    let credit = |by: &[&Input<'_>], g: &str, also: &dyn Fn(&Input<'_>) -> bool| {
        let mut stopped = None;
        for x in by.iter().filter(|x| may(x, g) && also(x)) {
            match numbered(x, g) {
                None => return Ok(()),
                Some(why) => stopped = stopped.or(Some(why)),
            }
        }
        Err(stopped)
    };
    // The inputs that made a change `has` describes.
    let makers = |has: &dyn Fn(&Input<'_>) -> bool| -> Vec<&Input<'_>> {
        match inputs {
            [ancestor, sides @ ..] if !sides.is_empty() && has(ancestor) => vec![ancestor],
            [_, sides @ ..] if !sides.is_empty() => sides.iter().filter(|x| has(x)).collect(),
            all => all.iter().filter(|x| has(x)).collect(),
        }
    };
    let single = inputs.len() == 1;
    let names = |by: &[&Input<'_>]| {
        if by.is_empty() {
            "no input of the merge".to_string()
        } else {
            by.iter()
                .map(|x| format!("{} (signed by {})", x.name, x.signer))
                .collect::<Vec<_>>()
                .join(" and ")
        }
    };
    let members_refused = |g: &str, what: String, by: &[&Input<'_>]| {
        if single {
            format!(
                "{} changes the members of group {}, but its signer {} is not a member of {} {against}. A group's members are changed only by one of its members. Review the vault and run `murk trust`",
                path.display(),
                show(g),
                inputs[0].signer,
                show(g)
            )
        } else {
            format!(
                "{} would {what}, a change {} made, and no signer of it is a member of group {} {against}. A group's members and key are changed only by one of its members. Load the branch that made that change first, so this machine judges it, or keep one side and make the other side's changes again",
                path.display(),
                names(by),
                show(g)
            )
        }
    };
    if let Some((r, _)) = removals {
        check_replaced_keys(r, records, inputs, listed, path, against)?;
    }
    let judged: BTreeSet<&String> = records
        .judged_deletions(groups, listed)
        .map(|(g, _, _)| g)
        .collect();
    let all_names: BTreeSet<&String> = records.compared_names().chain(groups.keys()).collect();
    for g in all_names {
        let (before, after) = (records.compared(g), groups.get(g));
        match (before, after) {
            (Some(_), None) => {
                if judged.contains(g) {
                    let by = makers(&|x| x.groups.is_some_and(|gs| !gs.contains_key(g.as_str())));
                    if let Err(why) = credit(&by, g, &|_| true) {
                        return Err(why.unwrap_or_else(|| {
                            members_refused(g, format!("delete group {}", show(g)), &by)
                        }));
                    }
                }
            }
            (b, Some(a)) => {
                let empty = BTreeSet::new();
                let b = b.unwrap_or(&empty);
                for k in a.difference(b) {
                    let by = makers(&|x| x.holds(g, k));
                    if let Err(why) = credit(&by, g, &|_| true) {
                        return Err(why.unwrap_or_else(|| {
                            members_refused(
                                g,
                                format!("give {k} the key of group {}", show(g)),
                                &by,
                            )
                        }));
                    }
                }
                for k in b.difference(a) {
                    if recorded_out(g, k) || !listed.contains(k) {
                        continue;
                    }
                    let by = makers(&|x| x.groups.is_some() && !x.holds(g, k));
                    if let Err(why) = credit(&by, g, &|_| true) {
                        return Err(why.unwrap_or_else(|| {
                            members_refused(g, format!("take {k} out of group {}", show(g)), &by)
                        }));
                    }
                }
                // A new key: only a member of the group makes one, and is in
                // the group it makes the key for, as murk's own saves and
                // merges are.
                let aud = Aud::Group(g.clone());
                let label = aud.label();
                if let Some(env) = envelopes.groups.get(g.as_str())
                    && !known.holds(&label, &env.epoch, commits.get(&label))
                    && !inputs.iter().any(|x| x.waived(g))
                {
                    let mut by = makers(&|x| x.has_key(&aud, &env.epoch, commits.get(&label)));
                    if by.is_empty()
                        && let Some(f) = fallback
                    {
                        by.push(f);
                    }
                    let in_own = |x: &Input<'_>| {
                        x.groups
                            .and_then(|gs| gs.get(g.as_str()))
                            .is_none_or(|m| m.contains(x.maker_of(g)))
                    };
                    if let Err(why) = credit(&by, g, &in_own) {
                        return Err(why.unwrap_or_else(|| if single {
                            format!(
                                "{} gives group {} a new key, but its signer {} is not a member of {} {against}. Only a member of a group makes its key: whoever makes it can read every value stored in the group after it. Review the vault and run `murk trust`",
                                path.display(),
                                show(g),
                                inputs[0].signer,
                                show(g)
                            )
                        } else {
                            format!(
                                "{} would give group {g} a new key, made by {}, and no maker of it is a member of group {g} {against}. Only a member of a group makes its key: whoever makes it can read every value stored in the group after it. Load the branch that made that change first, so this machine judges it, or keep one side and make the other side's changes again",
                                path.display(),
                                names(&by),
                                g = show(g)
                            )
                        }));
                    }
                }
            }
            (None, None) => {}
        }
    }
    // The shared key: only a member of the vault as recorded here, not
    // recorded as removed, makes a new one.
    if let Some((r, _)) = removals {
        let label = Aud::Shared.label();
        let env = &envelopes.shared;
        if !known.holds(&label, &env.epoch, commits.get(&label)) {
            let mut by = makers(&|x| x.has_key(&Aud::Shared, &env.epoch, commits.get(&label)));
            if by.is_empty()
                && let Some(f) = fallback
            {
                by.push(f);
            }
            if !by
                .iter()
                .any(|x| r.trusted.contains(&x.signer) && !r.is_removed(&x.signer))
            {
                return Err(format!(
                    "{} gives the shared audience a new key, made by {}, and no maker of it is a member of the vault {against}. Only a member of an audience makes its key. Review the vault and run `murk trust`",
                    path.display(),
                    names(&by)
                ));
            }
        }
    }
    Ok(())
}

/// Record a current keyed load in the trust file (SPEC.md, What a load
/// records): the vault's trusted recipients, groups and registry entries by
/// the vouching rule ([`record_vault`]), this member's own pair, the epochs
/// and the marks. A load is current when it is newer than every vault this
/// machine accepted, outside git or on a branch accepted here before. A load
/// on such a branch that is not current only raises the branch's mark (and
/// records the removals of the members its previous mark listed). A load
/// never gives a branch its first mark, and a load on a detached HEAD, on a
/// branch never accepted here, on a machine with no trust records, under
/// `MURK_TRUSTED_SIGNERS`, or while the trust file holds a pending removal
/// (rule 12: only the next write completes it) records nothing, nor does one
/// that would change nothing. Each of those still takes the pin lock and is
/// judged again on the records the lock holder reads, as a save's publish
/// step does: another process may have recorded a vault since this load read
/// them, and a transition those records refuse (its signer, a removal, the
/// rollback mark, a group change, an epoch, a lost trust file) fails the
/// load with that refusal, as in 3.0, and nothing is recorded. A load whose
/// records cannot be locked (the pin lock not taken, or its candidates
/// moving at every attempt) was not judged under the lock, so it fails too
/// and prints nothing. Only a load with no trust records, or whose records
/// cannot be written, takes no lock (a read never refuses because it cannot
/// write); a failure to write the trust file or the pin after the judgement
/// is a warning.
#[allow(clippy::too_many_lines)] // one step per rule a load applies, in order
fn record_load(
    path: &Path,
    o: &Opened,
    me: &Member,
    records: Option<&PqTrust>,
    place: &Place,
    expect: Option<&[u8]>,
) -> Result<(), String> {
    // Lock-free, as 3.0 is where it takes no pin lock: a machine with no
    // trust records (where a 4.0 load never writes the first ones), and a
    // machine whose records cannot be written (`MURK_NO_SIGNER_PIN`, no
    // usable home, a read-only pin directory). Those loads were judged
    // once, on the records they read.
    let lockless = || expect.map_or(Ok(()), |b| unchanged(path, b));
    let Some(r) = records else {
        return lockless();
    };
    if pqtrust::write_guard(&path.to_string_lossy()).is_err() {
        return lockless();
    }
    // Every other load takes the pin lock and is judged again on the
    // records the lock holder reads, as 3.0 re-assesses every trusted load
    // there, also one that records nothing: a load under
    // `MURK_TRUSTED_SIGNERS` (judged with the variable's pairs), on a
    // detached HEAD or a branch never accepted here, or one that would
    // change nothing. A refusal there fails the load; only a failure to
    // write the records is a warning. Such a load leaves the update with
    // `NOTHING_TO_RECORD`, so nothing is written.
    let env = env_pairs()?;
    let known = match place {
        Place::NotARepo => true,
        Place::Branch(b) => r.accepted_branch(b),
        Place::Detached => false,
    };
    let epochs = epoch_records(
        &o.file.body.envelopes,
        &o.header.shared,
        &o.groups,
        &o.commits,
    );
    let fork = o.file.fork_fingerprint();
    let generation = o.file.body.generation;
    let mark = match place {
        Place::Branch(b) => r.branches.get(b).copied().unwrap_or(0),
        _ => r.generation,
    };
    // A pending removal is completed only by the next write (rule 12), and a
    // read never writes the trust file around one: while one is pending, a
    // load is judged under the lock and records nothing.
    let records_something = env.is_none()
        && known
        && r.pending_removals.is_empty()
        && r.pending_group_removals.is_empty()
        && !(generation <= r.generation && mark >= generation)
        // A load that a repair opened (V2, The way out) records nothing: the
        // save that replaces the named values records the vault it writes.
        && o.repair.is_empty();
    // A key this machine recorded with no commitment (a load by a key
    // outside the audience), judged now by a member's load: the load
    // records its commitment even when it records nothing else.
    let fills = env.is_none() && epochs.iter().any(|e| fills_commitment(r, e));
    let mut verdict = None;
    let cleared = o.place.cleared(&o.file.body.vault_id);
    let at = cleared
        .as_ref()
        .map_or(pqtrust::At::Unlisted, pqtrust::At::Listing);
    let result = pqtrust::update(
        &path.to_string_lossy(),
        &o.file.body.vault_id,
        "load",
        at,
        |txn| {
            // The file the command read must still be at the path, checked
            // under the lock set, before anything is written.
            if let Some(b) = expect
                && let Err(e) = unchanged(path, b)
            {
                verdict = Some(Err(e.clone()));
                return Err(e);
            }
            let judged = if txn.is_fresh() {
                Err(format!(
                    "the trust records of {} were removed while it loaded. Run the command again",
                    path.display()
                ))
            } else {
                judge_in(
                    &o.file,
                    &o.header,
                    me,
                    Some(&**txn),
                    env.as_ref(),
                    place,
                    path,
                )
                .and_then(|()| {
                    check_groups(
                        txn,
                        &o.meta.groups,
                        &o.file.body.envelopes,
                        &o.commits,
                        &[],
                        &o.header,
                        path,
                    )
                })
                .and_then(|()| check_epochs(txn, &epochs))
                .and_then(|()| {
                    let repair: Vec<&String> = o.repair.iter().collect();
                    check_vault_values(txn, &o.file, &o.header, &o.meta, me, place, &repair)
                })
            };
            verdict = Some(judged.clone());
            judged?;
            // The audiences this load compared with their 3.x side leave
            // the list of unchecked ones (SPEC.md, M7), in this write.
            let cleared = env.is_none()
                && txn.pending_removals.is_empty()
                && txn.pending_group_removals.is_empty()
                && txn
                    .migration
                    .as_ref()
                    .is_some_and(|m| m.unchecked.iter().any(|l| o.compared_unchecked.contains(l)));
            if cleared && let Some(m) = txn.migration.as_mut() {
                m.unchecked.retain(|l| !o.compared_unchecked.contains(l));
            }
            if !records_something
                || !txn.pending_removals.is_empty()
                || !txn.pending_group_removals.is_empty()
            {
                if fills
                    && txn.pending_removals.is_empty()
                    && txn.pending_group_removals.is_empty()
                    && epochs.iter().any(|e| fills_commitment(txn, e))
                {
                    fill_commitments(txn, &epochs);
                    return Ok(());
                }
                if cleared {
                    return Ok(());
                }
                return Err(NOTHING_TO_RECORD.into());
            }
            let snap = values::snapshot(&o.file, &o.meta.groups, &fp_text(&me.fp));
            if generation > txn.generation {
                let stamps = values::group_changes(txn, place, &o.meta.groups, &epochs);
                record_vault(
                    txn,
                    me,
                    &o.header,
                    &o.file.body.bindings,
                    &o.meta,
                    generation,
                    place,
                    false,
                )?;
                accept(
                    txn,
                    me,
                    &o.header.shared,
                    &o.meta.groups,
                    &epochs,
                    generation,
                    place,
                    &fork,
                    false,
                    &snap,
                    &values::Fallback::All,
                )?;
                values::stamp(txn, &stamps, generation, &fork, true);
                Ok(())
            } else {
                // The branch's next state, though not current: it still
                // records the removals it carries from the vault accepted at
                // the branch's previous mark: the members that vault listed
                // and this one does not, and the keys it took out of a group
                // while they stay in the vault.
                if let Place::Branch(b) = place
                    && generation > txn.branches.get(b).copied().unwrap_or(0)
                    && txn.members_at_mark.contains_key(b)
                {
                    let listed: BTreeSet<String> = o
                        .header
                        .recipients
                        .iter()
                        .map(|(_, f)| fp_text(f))
                        .collect();
                    let (before_members, before_groups) = load_baseline(txn, place, false);
                    Removals::between(&before_members, &before_groups, &listed, &o.meta.groups)
                        .record(txn, generation);
                }
                // A next-state load that changes a group against the
                // branch's mark raises its stamp and names no fence
                // revision (rule 10, The group bound).
                if let Place::Branch(b) = place
                    && generation > txn.branches.get(b).copied().unwrap_or(0)
                {
                    let stamps = values::group_changes(txn, place, &o.meta.groups, &epochs);
                    values::stamp(txn, &stamps, generation, &fork, false);
                }
                advance_branch(
                    txn,
                    &o.header.shared,
                    &o.meta.groups,
                    &epochs,
                    generation,
                    place,
                    &fork,
                    false,
                    &snap,
                );
                Ok(())
            }
        },
    );
    match (verdict, result) {
        // The judgement under the lock refused, or the update stopped
        // before it because the records it read under the lock refuse (a
        // lost trust file, a collision, the kind): that refusal is the
        // load's, whatever the records say later.
        (Some(Err(refusal)), _) | (None, Err(pqtrust::UpdateError::Refused(refusal))) => {
            Err(refusal)
        }
        // The records could not be locked (the lock not taken, or its
        // candidates moving at every attempt), so this load, whose records
        // are writable, was never judged again under the lock: it fails
        // closed and prints nothing.
        (_, Err(pqtrust::UpdateError::Unlocked(e))) => Err(format!(
            "this load was not judged again under the lock of this machine's trust records, so murk shows nothing: {e}"
        )),
        (_, Ok(())) => Ok(()),
        (Some(Ok(())), Err(pqtrust::UpdateError::Refused(e))) if e == NOTHING_TO_RECORD => Ok(()),
        // The judged load could not be recorded: a read never refuses
        // because it cannot write. This includes `record_vault` or `accept`
        // failing after the judgement under the lock passed (this machine
        // already pins the loading key's own recipient to another signing
        // key, say): the vault was accepted on those records, so failing to
        // record it is a warning, not a refusal.
        (_, Err(e)) => {
            eprintln!("warn could not record this load in the trust file: {e}");
            Ok(())
        }
    }
}

/// How [`record_load`]'s update ends for a load that records nothing: no
/// error to report, and nothing written.
const NOTHING_TO_RECORD: &str = "nothing to record";

/// What recording an accepted vault (a current load, `murk trust`) does to
/// the trusted set, the groups and the registry, in the order of rule 4
/// under Trust in a 4.0 vault. The signature and the signer were judged
/// before. Then come the removals the vault carries: a vault newer than
/// every one this machine accepted records each trusted member it no longer
/// lists as removed (rule 10), before any entry is judged, so that the
/// removal of a voucher drops what they vouched for; its revoked grants'
/// ids are recorded as seen. Then the trusted set becomes the vault's
/// members, the signer's own pair is confirmed when `confirms_signer`
/// (`murk trust`), every pair held on a word that no longer counts is
/// dropped (judged with the groups as recorded before and the vault's
/// groups), the vault's entries are pinned on the signer's word where the
/// signer may vouch for them, and the vault's groups replace the recorded
/// ones, a deleted group's members kept.
#[allow(clippy::too_many_arguments)]
fn record_vault(
    r: &mut PqTrust,
    me: &Member,
    h: &check::Header,
    bindings: &BTreeMap<String, String>,
    meta: &Meta4,
    generation: u64,
    place: &Place,
    confirms_signer: bool,
) -> Result<(), String> {
    let groups = &meta.groups;
    let signer = fp_text(&h.signer);
    let members: BTreeSet<String> = h.shared.iter().map(fp_text).collect();
    if generation > r.generation {
        let (before_members, before_groups) = load_baseline(r, place, true);
        Removals::between(&before_members, &before_groups, &members, groups).record(r, generation);
    }
    for (k, ids) in &meta.revoked_grants {
        r.revoked_grants_seen
            .entry(k.clone())
            .or_default()
            .extend(ids.iter().cloned());
    }
    r.trusted = members;
    let trusted = r.trusted.clone();
    r.ever_trusted.extend(trusted);
    r.grants.extend(h.grants.iter().map(fp_text));
    if confirms_signer && h.signer != me.fp {
        registry::confirm(r, &signer, &h.signer_key.fingerprint().to_string(), false)?;
    }
    let dropped = registry::drop_unbelieved(r, groups);
    let entries: BTreeMap<String, String> = bindings
        .iter()
        .map(|(k, vk)| {
            (
                k.clone(),
                crate::pq::signer_fingerprint(&b64d(vk)).to_string(),
            )
        })
        .collect();
    registry::pin_entries(r, &entries, &signer, &fp_text(&me.fp), groups, &dropped)?;
    replace_groups(r, groups);
    Ok(())
}

/// The vault's groups replace the recorded ones. A recorded group the vault
/// no longer holds is kept in `deleted_groups` with its members, until a
/// vault holds a group of that name again.
fn replace_groups(r: &mut PqTrust, groups: &registry::GroupMap) {
    let old = std::mem::replace(&mut r.groups, groups.clone());
    for (g, members) in old {
        if !groups.contains_key(&g) {
            r.deleted_groups.insert(g, members);
        }
    }
    r.deleted_groups.retain(|g, _| !groups.contains_key(g));
}

/// The facts an accepted vault leaves in the trust file: this member's own
/// pair, the epochs, the overall mark and, outside git, its fork
/// fingerprint, and on a branch its mark, fork fingerprint and `members`
/// (the vault's `shared` audience), with the value record (rule 14): the
/// branch's from `snap` when its mark moves, and the fallback as `fallback`
/// says. Only `own` (an own save, `murk init`, `murk trust`) gives a branch
/// its first mark.
#[allow(clippy::too_many_arguments)]
fn accept(
    r: &mut PqTrust,
    me: &Member,
    members: &BTreeSet<[u8; 32]>,
    groups: &registry::GroupMap,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    own: bool,
    snap: &values::Snapshot,
    fallback: &values::Fallback<'_>,
) -> Result<(), String> {
    accept_as(
        r,
        (&fp_text(&me.fp), &me.signer_fp().to_string()),
        members,
        groups,
        epochs,
        generation,
        place,
        fork,
        own,
        snap,
        fallback,
    )
}

/// [`accept`] for the member whose recipient and signer fingerprints are
/// `(mine, signer)`.
#[allow(clippy::too_many_arguments)]
fn accept_as(
    r: &mut PqTrust,
    (mine, signer): (&str, &str),
    members: &BTreeSet<[u8; 32]>,
    groups: &registry::GroupMap,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    own: bool,
    snap: &values::Snapshot,
    fallback: &values::Fallback<'_>,
) -> Result<(), String> {
    r.record_pair(mine, signer, None)?;
    r.trusted.insert(mine.to_string());
    r.ever_trusted.insert(mine.to_string());
    record_epochs(r, epochs);
    if generation >= r.generation {
        r.generation = generation;
        r.head = fork.to_string();
    }
    // Whose line (rule 14, The fallback): decided by the mark before this
    // recording, so a first mark follows the rule of a place with no mark.
    let marked = matches!(place, Place::Branch(b) if r.accepted_branch(b));
    advance_branch(
        r, members, groups, epochs, generation, place, fork, own, snap,
    );
    values::record_fallback(r, snap, fallback, marked);
    Ok(())
}

/// Record the epochs of an accepted vault (rule 5): each becomes its
/// audience's current epoch; an epoch recorded before keeps its record and
/// takes the key commitment of the accepted vault when this machine opens
/// that key (a key judged new under a known epoch replaces the old one).
fn record_epochs(r: &mut PqTrust, epochs: &[EpochRecord]) {
    for e in epochs {
        for x in r.epochs.iter_mut().filter(|x| x.audience == e.audience) {
            x.current = x.epoch == e.epoch;
        }
        match r
            .epochs
            .iter_mut()
            .find(|x| x.audience == e.audience && x.epoch == e.epoch)
        {
            Some(x) => {
                if !e.key_sha256.is_empty() {
                    x.key_sha256.clone_from(&e.key_sha256);
                }
            }
            None => r.epochs.push(EpochRecord {
                current: true,
                ..e.clone()
            }),
        }
    }
}

/// Whether `e`, an epoch a member's accepted load opened, fills a record
/// this machine holds for it with no key commitment.
fn fills_commitment(r: &PqTrust, e: &EpochRecord) -> bool {
    !e.key_sha256.is_empty()
        && (r
            .epochs
            .iter()
            .any(|x| x.audience == e.audience && x.epoch == e.epoch && x.key_sha256.is_empty())
            || r.epochs_at_mark.values().any(|m| {
                m.get(&e.audience)
                    .is_some_and(|x| x.epoch == e.epoch && x.key_sha256.is_empty())
            }))
}

/// Give each record of `epochs` this machine holds with no key commitment
/// the commitment the accepted load computed (rule 5).
fn fill_commitments(r: &mut PqTrust, epochs: &[EpochRecord]) {
    for e in epochs.iter().filter(|e| !e.key_sha256.is_empty()) {
        for x in r
            .epochs
            .iter_mut()
            .filter(|x| x.audience == e.audience && x.epoch == e.epoch && x.key_sha256.is_empty())
        {
            x.key_sha256.clone_from(&e.key_sha256);
        }
        for m in r.epochs_at_mark.values_mut() {
            if let Some(x) = m.get_mut(&e.audience)
                && x.epoch == e.epoch
                && x.key_sha256.is_empty()
            {
                x.key_sha256.clone_from(&e.key_sha256);
            }
        }
    }
}

/// Raise the mark of the branch checked out to `generation` (a branch with
/// no mark only when `own`), with its fork fingerprint, members, groups,
/// epochs and value record (`snap`, rule 14). Each epoch of a group that the
/// old mark held and the new one does not (another epoch of the group, or
/// no group) is recorded as replaced (rule 10, V7).
#[allow(clippy::too_many_arguments)]
fn advance_branch(
    r: &mut PqTrust,
    members: &BTreeSet<[u8; 32]>,
    groups: &registry::GroupMap,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    own: bool,
    snap: &values::Snapshot,
) {
    if let Place::Branch(b) = place
        && (own || r.accepted_branch(b))
    {
        let mark = r.branches.entry(b.clone()).or_insert(0);
        if generation >= *mark {
            *mark = generation;
            r.branch_heads.insert(b.clone(), fork.to_string());
            r.members_at_mark
                .insert(b.clone(), members.iter().map(fp_text).collect());
            r.groups_at_mark.insert(b.clone(), groups.clone());
            let now: BTreeMap<String, pqtrust::MarkEpoch> = epochs
                .iter()
                .map(|e| {
                    (
                        e.audience.clone(),
                        pqtrust::MarkEpoch {
                            epoch: e.epoch.clone(),
                            key_sha256: e.key_sha256.clone(),
                        },
                    )
                })
                .collect();
            if let Some(old) = r.epochs_at_mark.insert(b.clone(), now.clone()) {
                for (aud, was) in old.iter().filter(|(a, _)| a.starts_with("group:")) {
                    if now.get(aud).is_some_and(|e| e.epoch == was.epoch) {
                        continue;
                    }
                    for e in r
                        .epochs
                        .iter_mut()
                        .filter(|e| e.audience == *aud && e.epoch == was.epoch)
                    {
                        e.replaced = true;
                    }
                }
            }
            values::record_branch(r, b, snap);
        }
    }
}

/// What a save changes: the new values and schema, against an [`Opened`],
/// and the membership changes that rotate an audience (SPEC.md, Membership
/// changes): every audience whose members differ after the save gets a new
/// key and epoch, and every value in it is sealed again.
pub struct Changes {
    pub values: BTreeMap<String, Zeroizing<String>>,
    pub grouped: BTreeMap<String, BTreeMap<String, Zeroizing<String>>>,
    pub private: BTreeMap<String, Zeroizing<String>>,
    pub schema: BTreeMap<String, SchemaEntry>,
    /// Keys deleted with every value, other recipients' included.
    pub removed: BTreeSet<String>,
    /// Recipients this save adds (`circle authorize`), with their display
    /// names.
    pub added: Vec<(age::pq::Recipient, String)>,
    /// The groups after this save, by recipient fingerprint.
    pub groups: registry::GroupMap,
    /// Verifying keys this save may publish besides the loaded vault's
    /// `bindings`: from a bundle, by recipient fingerprint.
    pub keys: BTreeMap<String, Vec<u8>>,
    /// Pairs this save confirms. They are recorded under the pin lock only
    /// once the vault file is in place, so a save that does not publish
    /// leaves no pair (SPEC.md, Unpublished authorize).
    pub confirm: Vec<Confirmation>,
    /// Keys this save adds back after this machine recorded their removal
    /// (rule 10: this machine's own `circle authorize` of the key).
    pub readd: BTreeSet<String>,
    /// Members this save removes from the vault (`circle revoke`), by
    /// recipient fingerprint: every audience that held them rotates, their
    /// private values go, and this machine records their removal (rule 12).
    pub revoked: BTreeSet<String>,
    /// Grants this save revokes, by grant name: their records, copies and
    /// recipients go, and each gets a revocation id.
    pub revoke_grants: BTreeSet<String>,
    /// Grants this save mints (`murk agent grant`): each key becomes a
    /// recipient outside every audience, with its record and a copy of each
    /// shared value in its scope, all direct seals to its key alone. A grant
    /// revoked in the same save (a renewal) goes first.
    pub grants: Vec<grant::NewGrant>,
    /// The agent policy the saved vault carries (`murk policy set` and
    /// `clear`); the loaded vault's policy unless a command changes it.
    pub policy: Option<crate::types::Policy>,
    /// Keys whose `revoked_at` this save clears: an explicit rotation
    /// (`murk rotate KEY`). Any other write keeps the marker.
    pub rotated: BTreeSet<String>,
}

/// A pair a save confirms independently (SPEC.md, Independent confirmation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmation {
    pub recipient: String,
    pub signer: String,
    /// A person compared the full pair at a terminal (SPEC.md, Verified
    /// pairs).
    pub verified: bool,
}

impl Changes {
    /// No change yet.
    pub fn of(o: &Opened) -> Self {
        Self {
            values: o.values.clone(),
            grouped: o.grouped.clone(),
            private: o.private.clone(),
            schema: o.file.body.schema.clone(),
            removed: BTreeSet::new(),
            added: Vec::new(),
            groups: o.meta.groups.clone(),
            keys: BTreeMap::new(),
            confirm: Vec::new(),
            readd: BTreeSet::new(),
            revoked: BTreeSet::new(),
            revoke_grants: BTreeSet::new(),
            grants: Vec::new(),
            policy: o.file.body.policy.clone(),
            rotated: BTreeSet::new(),
        }
    }

    /// Delete `key` everywhere: every value of it and its schema entry.
    pub fn remove(&mut self, key: &str) {
        self.values.remove(key);
        self.grouped.remove(key);
        self.private.remove(key);
        self.schema.remove(key);
        self.removed.insert(key.to_string());
    }
}

/// The grants a save keeps, as 3.0's `prune_grants` does: an expired grant
/// (or one with an unreadable expiry), and one none of whose scope keys
/// still has a shared value, is removed with its recipient, `agents`
/// record and copies, and gets a revocation id; a grant some of whose scope
/// keys left the shared tier keeps the others, and its record is sealed
/// again. An expired grant's scope keys whose value this save leaves
/// unchanged are owed a rotation.
struct Pruned {
    meta: Meta4,
    agents: BTreeMap<String, String>,
    recipients: Vec<String>,
    owed: Vec<String>,
}

/// The revoked-grant ids a save or keyed merge starts from: `held` (the
/// loaded vault's set, or the union of a merge's inputs) together with the
/// ids this machine saw (`revoked_grants_seen`), less the ids it re-admitted
/// (rule 11). A key left with no id has none: a revocation of it in this
/// write gets a new one.
pub(crate) fn revoked_set(
    held: &BTreeMap<String, BTreeSet<String>>,
    records: Option<&PqTrust>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = held.clone();
    if let Some(r) = records {
        for (k, ids) in &r.revoked_grants_seen {
            out.entry(k.clone())
                .or_default()
                .extend(ids.iter().cloned());
        }
        for (k, ids) in &r.readmitted_grants {
            if let Some(set) = out.get_mut(k) {
                set.retain(|i| !ids.contains(i));
            }
        }
    }
    out.retain(|_, set| !set.is_empty());
    out
}

fn prune_grants(
    o: &Opened,
    changes: &Changes,
    records: Option<&PqTrust>,
) -> Result<Pruned, String> {
    let id = o.file.vault_id();
    let now = crate::time::UtcTime::now();
    let mut meta = o.meta.clone();
    meta.revoked_grants = revoked_set(&o.meta.revoked_grants, records);
    let mut p = Pruned {
        meta,
        agents: o.file.body.agents.clone(),
        recipients: o.file.body.recipients.clone(),
        owed: Vec::new(),
    };
    for k in &changes.revoked {
        p.meta.recipients.remove(k);
        if let Some(r) = o.header.recipient(&fp_of(k)) {
            let r = r.to_string();
            p.recipients.retain(|x| *x != r);
        }
    }
    for (name, g) in &o.meta.grants {
        let expired = crate::time::UtcTime::parse(&g.expires_at).is_none_or(|e| e <= now);
        let revoked = changes.revoke_grants.contains(name);
        let kept: Vec<String> = g
            .scope
            .iter()
            .filter(|k| changes.values.contains_key(*k))
            .cloned()
            .collect();
        let gfp = fp_of(&g.pubkey);
        if expired || revoked || kept.is_empty() {
            p.meta.grants.remove(name);
            p.meta.recipients.remove(&g.pubkey);
            p.agents.remove(&g.pubkey);
            if let Some(r) = o.header.recipient(&gfp) {
                let r = r.to_string();
                p.recipients.retain(|x| *x != r);
            }
            p.meta
                .revoked_grants
                .entry(g.pubkey.clone())
                .or_insert_with(|| BTreeSet::from([seal::hex(&seal::os_random::<16>())]));
            if expired || revoked {
                p.owed.extend(
                    kept.into_iter()
                        .filter(|k| o.values.get(k) == changes.values.get(k)),
                );
            }
        } else if kept != g.scope {
            let mut record = g.clone();
            record.scope = kept;
            let to = o.header.recipient(&gfp).expect("a grant is a recipient");
            let json = serde_json::to_vec(&format::AgentRecord {
                name: name.clone(),
                grant: record.clone(),
            })
            .map_err(|e| format!("internal error: {e}"))?;
            let b = seal::binding(
                FORMAT_DIRECT,
                &id,
                &Aud::Private(gfp),
                None,
                &Slot::GrantRecord,
            );
            p.agents.insert(
                g.pubkey.clone(),
                STANDARD.encode(seal::direct_seal(to, &b, &json)?),
            );
            p.meta.grants.insert(name.clone(), record);
        }
    }
    mint_grants(&mut p, o, changes)?;
    Ok(p)
}

/// Add the grants `changes` mints to `p`, after the grants the save prunes
/// or revokes: each key a recipient, named `agent:<grant>` in the meta, with
/// its record and its own `agents` record sealed to it alone.
fn mint_grants(p: &mut Pruned, o: &Opened, changes: &Changes) -> Result<(), String> {
    let id = o.file.vault_id();
    for g in &changes.grants {
        let gfp = *crate::pq::recipient_fingerprint(&g.recipient).as_bytes();
        let k = fp_text(&gfp);
        if p.meta.grants.contains_key(&g.name) {
            return Err(format!(
                "grant already exists: {} — replace it with `murk agent grant --name {} --renew`",
                show(&g.name),
                show(&g.name)
            ));
        }
        if o.header.lists(&gfp) || p.meta.revoked_grants.contains_key(&k) {
            return Err(format!(
                "internal error: the new grant key {k} is already known to this vault"
            ));
        }
        let json = serde_json::to_vec(&format::AgentRecord {
            name: g.name.clone(),
            grant: g.record.clone(),
        })
        .map_err(|e| format!("internal error: {e}"))?;
        let b = seal::binding(
            FORMAT_DIRECT,
            &id,
            &Aud::Private(gfp),
            None,
            &Slot::GrantRecord,
        );
        p.agents.insert(
            k.clone(),
            STANDARD.encode(seal::direct_seal(&g.recipient, &b, &json)?),
        );
        p.meta.grants.insert(g.name.clone(), g.record.clone());
        p.meta.recipients.insert(k, grant::display_name(&g.name));
        p.recipients.push(g.recipient.to_string());
    }
    Ok(())
}

/// The members of every audience after a save, with the grants pruned
/// ([`prune_grants`]) and the meta it writes.
struct Next {
    pruned: Pruned,
    /// Every recipient after the save, members and grants, in stored order.
    recipients: Vec<age::pq::Recipient>,
    /// The `shared` audience: the recipients that are not grants.
    shared: BTreeSet<[u8; 32]>,
    /// Each group's members.
    groups: check::Groups,
}

/// Work out [`Next`] for `changes` on `o`: the grants pruned, the added
/// recipients appended with their names, and the groups replaced. A group
/// member must be a member of the vault and not a grant.
fn next_members(o: &Opened, changes: &Changes, records: Option<&PqTrust>) -> Result<Next, String> {
    let mut pruned = prune_grants(o, changes, records)?;
    let mut recipients: Vec<age::pq::Recipient> = o
        .header
        .recipients
        .iter()
        .filter(|(r, _)| pruned.recipients.contains(&r.to_string()))
        .map(|(r, _)| r.clone())
        .collect();
    for (r, name) in &changes.added {
        let fp = fp_text(crate::pq::recipient_fingerprint(r).as_bytes());
        if !recipients.contains(r) {
            recipients.push(r.clone());
            pruned.recipients.push(r.to_string());
        }
        pruned.meta.recipients.insert(fp, name.clone());
    }
    recipients.extend(changes.grants.iter().map(|g| g.recipient.clone()));
    let grants: BTreeSet<String> = pruned
        .meta
        .grants
        .values()
        .map(|g| g.pubkey.clone())
        .collect();
    let shared: BTreeSet<[u8; 32]> = recipients
        .iter()
        .map(|r| *crate::pq::recipient_fingerprint(r).as_bytes())
        .filter(|f| !grants.contains(&fp_text(f)))
        .collect();
    let mut groups = check::Groups::new();
    for (g, members) in &changes.groups {
        let set: BTreeSet<[u8; 32]> = members.iter().map(|k| fp_of(k)).collect();
        if !set.is_subset(&shared) {
            return Err(format!(
                "group {} would hold a key that is not a member of this vault",
                show(g)
            ));
        }
        groups.insert(g.clone(), set);
    }
    pruned.meta.groups = changes.groups.clone();
    Ok(Next {
        pruned,
        recipients,
        shared,
        groups,
    })
}

/// Build the next revision of `o` with `changes`, signed by `me`, at
/// `generation`, and its meta. An audience whose members the save changes
/// (SPEC.md, Membership changes) gets a fresh key and epoch made by `me`,
/// who must be in it, wrapped to its new members, and every value in it is
/// sealed again; a group the save deletes loses its envelope and values.
/// Otherwise every ciphertext whose value did not change is kept byte for
/// byte; changed values are sealed again under their audience's current
/// key; a grant's copy of a changed shared value is sealed again to the
/// grant alone.
#[allow(clippy::too_many_lines)] // one step per kind of ciphertext a secret holds
fn next_revision(
    o: &Opened,
    me: &Member,
    changes: &Changes,
    next: Next,
    bindings: BTreeMap<String, String>,
    generation: u64,
) -> Result<(Vault4, Meta4), String> {
    let id = o.file.vault_id();
    let me_text = fp_text(&me.fp);
    let old = &o.file.body;
    let Next {
        pruned,
        recipients,
        shared,
        groups,
    } = next;
    let to = |members: &BTreeSet<[u8; 32]>| -> Vec<age::pq::Recipient> {
        recipients
            .iter()
            .filter(|r| members.contains(crate::pq::recipient_fingerprint(r).as_bytes()))
            .cloned()
            .collect()
    };

    // Audiences whose members change get a fresh key, made by `me`.
    let mut fresh: BTreeMap<Aud, AudienceKey> = BTreeMap::new();
    let mut envelopes = format::Envelopes {
        shared: old.envelopes.shared.clone(),
        groups: BTreeMap::new(),
    };
    let mut rotate = |aud: Aud, members: &BTreeSet<[u8; 32]>| -> Result<format::Envelope, String> {
        if !members.contains(&me.fp) {
            return Err(format!(
                "you are not in {} after this change, so you cannot give it its new key",
                aud.show()
            ));
        }
        let key = AudienceKey::generate(aud.clone(), members.clone(), &me.fp)?;
        let wrap = key.wrap(&id, &to(members), &me.fp)?;
        let env = format::Envelope {
            epoch: seal::hex(key.epoch()),
            wrap: STANDARD.encode(wrap),
        };
        fresh.insert(aud, key);
        Ok(env)
    };
    if shared != o.header.shared {
        envelopes.shared = rotate(Aud::Shared, &shared)?;
    }
    for (g, members) in &groups {
        let aud = Aud::Group(g.clone());
        let env = match (o.groups.get(g), old.envelopes.groups.get(g)) {
            (Some(before), Some(env)) if before == members => env.clone(),
            (Some(_), _) if !o.keys.contains_key(&aud) => {
                return Err(format!(
                    "you are not a member of group {}, so you cannot change its members",
                    show(g)
                ));
            }
            _ => rotate(aud, members)?,
        };
        envelopes.groups.insert(g.clone(), env);
    }
    let key_of = |aud: &Aud| fresh.get(aud).or_else(|| o.keys.get(aud));
    let rotated = |aud: &Aud| fresh.contains_key(aud);
    let mut secrets = BTreeMap::new();
    let mut names: BTreeSet<&String> = old.secrets.keys().collect();
    names.extend(changes.schema.keys());
    names.extend(changes.values.keys());
    names.extend(changes.grouped.keys());
    names.extend(changes.private.keys());
    names.retain(|n| !changes.removed.contains(*n));
    for name in names {
        let slot = Slot::Secret(name);
        let before = old.secrets.get(name);
        let mut entry = crate::types::SecretEntry::default();
        match changes.values.get(name) {
            Some(v) if o.values.get(name) == Some(v) && !rotated(&Aud::Shared) => {
                entry.shared = before.map(|b| b.shared.clone()).unwrap_or_default();
            }
            Some(v) => {
                let key = key_of(&Aud::Shared).expect("every member holds the shared key");
                entry.shared = STANDARD.encode(key.seal(&id, &slot, v.as_bytes()));
            }
            None => {}
        }
        // Groups this member cannot read are carried as they were, while
        // the group stays with its key.
        if let Some(b) = before {
            for (g, blob) in &b.grouped {
                let aud = Aud::Group(g.clone());
                if !o.keys.contains_key(&aud) && groups.contains_key(g) && !rotated(&aud) {
                    entry.grouped.insert(g.clone(), blob.clone());
                }
            }
        }
        for (g, v) in changes.grouped.get(name).into_iter().flatten() {
            if !groups.contains_key(g) {
                continue;
            }
            let aud = Aud::Group(g.clone());
            let key =
                key_of(&aud).ok_or_else(|| format!("you are not a member of group {}", show(g)))?;
            let unchanged = o.grouped.get(name).and_then(|m| m.get(g)) == Some(v) && !rotated(&aud);
            let blob = match before.and_then(|b| b.grouped.get(g)) {
                Some(blob) if unchanged => blob.clone(),
                _ => STANDARD.encode(key.seal(&id, &slot, v.as_bytes())),
            };
            entry.grouped.insert(g.clone(), blob);
        }
        // Other recipients' private values are carried byte for byte.
        if let Some(b) = before {
            for (k, blob) in &b.private {
                if *k != me_text
                    && !o.header.grants.contains(&fp_of(k))
                    && !changes.revoked.contains(k)
                {
                    entry.private.insert(k.clone(), blob.clone());
                }
            }
        }
        if let Some(v) = changes.private.get(name) {
            let blob = match before.and_then(|b| b.private.get(&me_text)) {
                Some(blob) if o.private.get(name) == Some(v) => blob.clone(),
                // A member's own private value carries the owner tag (V2).
                _ => STANDARD.encode(seal::own_seal(
                    &me.recipient,
                    &me.seed.owner_key(),
                    &id,
                    name,
                    v.as_bytes(),
                )?),
            };
            entry.private.insert(me_text.clone(), blob);
        }
        // A grant's copy follows the shared value.
        for g in pruned.meta.grants.values() {
            if !g.scope.iter().any(|k| k == name) {
                continue;
            }
            let Some(v) = changes.values.get(name) else {
                continue;
            };
            let gfp = fp_of(&g.pubkey);
            let blob = match before.and_then(|b| b.private.get(&g.pubkey)) {
                Some(blob) if o.values.get(name) == Some(v) => blob.clone(),
                _ => {
                    let to = recipients
                        .iter()
                        .find(|r| crate::pq::recipient_fingerprint(r).as_bytes() == &gfp)
                        .expect("a grant is a recipient");
                    let b = seal::binding(FORMAT_DIRECT, &id, &Aud::Private(gfp), None, &slot);
                    STANDARD.encode(seal::direct_seal(to, &b, v.as_bytes())?)
                }
            };
            entry.private.insert(g.pubkey.clone(), blob);
        }
        if entry.shared.is_empty() && entry.grouped.is_empty() && entry.private.is_empty() {
            continue;
        }
        secrets.insert(name.clone(), entry);
    }

    // A write never clears `revoked_at` by replacing a value (SPEC.md,
    // Membership changes): only an explicit rotation does.
    let mut schema = changes.schema.clone();
    // A secret that keeps a value this save carries without opening it
    // (another member's private value, a group the saver is not in) keeps
    // its schema entry, with its lifecycle marks: the save cannot delete
    // that value, so it does not drop what the entry says about it.
    for name in secrets.keys() {
        if !schema.contains_key(name)
            && let Some(e) = old.schema.get(name)
        {
            schema.insert(name.clone(), e.clone());
        }
    }
    for (k, e) in &mut schema {
        if changes.rotated.contains(k) {
            continue;
        }
        if let Some(at) = old.schema.get(k).and_then(|o| o.revoked_at.clone()) {
            e.revoked_at = Some(at);
        }
    }
    let now = crate::time::UtcTime::now().format();
    for k in &pruned.owed {
        if let Some(e) = schema.get_mut(k) {
            e.revoked_at = Some(now.clone());
        }
    }

    let meta = if pruned.meta == o.meta && !rotated(&Aud::Shared) {
        old.meta.clone()
    } else {
        let json = serde_json::to_vec(&pruned.meta).map_err(|e| format!("internal error: {e}"))?;
        let key = key_of(&Aud::Shared).expect("every member holds the shared key");
        STANDARD.encode(key.seal(&id, &Slot::Meta, &json))
    };
    let body = format::Body {
        version: format::VERSION.into(),
        created: old.created.clone(),
        vault_name: old.vault_name.clone(),
        repo: old.repo.clone(),
        vault_id: old.vault_id.clone(),
        generation,
        recipients: pruned.recipients,
        bindings,
        schema,
        policy: changes.policy.clone(),
        envelopes,
        agents: pruned.agents,
        secrets,
        meta,
        // The record of a move from 3.x is never gained or lost: every save
        // carries it as it was (SPEC.md, M5).
        migrated: old.migrated.clone(),
    };
    let mut next = Vault4 { body, sig: None };
    next.sign(&me.recipient_fp(), &me.seed.signing_key())?;
    Ok((next, pruned.meta))
}

/// The checks before anything is published: the new file reads back by the
/// strict reader and passes every load-time check (the stanza rule of every
/// age file with its audience's count included), and fits the write limit.
pub(crate) fn check_publish(next: &Vault4, meta: &Meta4) -> Result<Vec<u8>, String> {
    let bytes = next.to_bytes();
    if bytes.len() as u64 > WRITE_LIMIT {
        return Err(format!(
            "the vault would be {} MiB, larger than the {} MiB that murk reads from git history. Nothing was written",
            bytes.len().div_ceil(1 << 20),
            WRITE_LIMIT >> 20
        ));
    }
    let back = format::parse(&bytes).map_err(|e| format!("internal error: {e}"))?;
    let h = check::header(&back).map_err(|e| format!("internal error: {e}"))?;
    check::meta(&back, &h, meta).map_err(|e| format!("internal error: {e}"))?;
    Ok(bytes)
}

/// A new vault file written next to its target and fsynced, not yet in
/// place. Dropping it deletes the file.
struct Staged(tempfile::NamedTempFile);

fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    }
}

/// Write `bytes` to a temporary file next to `path`, fsynced.
fn stage(path: &Path, bytes: &[u8]) -> Result<Staged, String> {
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
    Ok(Staged(tmp))
}

impl Staged {
    /// Rename the file over `path` (or, with `create_new`, only where no
    /// file is) and fsync the directory, with the stop points of a save
    /// around the rename.
    fn rename_into_place(self, path: &Path, create_new: bool) -> Result<(), String> {
        let io = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
        pqtrust::stop_after("before-rename");
        if create_new {
            self.0.persist_noclobber(path).map_err(|e| io(e.error))?;
        } else {
            self.0.persist(path).map_err(|e| io(e.error))?;
        }
        if let Ok(d) = std::fs::File::open(dir_of(path)) {
            let _ = d.sync_all();
        }
        pqtrust::stop_after("rename");
        Ok(())
    }
}

/// What a publish reads first and compares again under the pin lock
/// (SPEC.md, Publication and locks, step 1): this machine's records for the
/// vault id, the target file's bytes, the branch and the commit checked
/// out. The commit is read from git's files ([`crate::git::head_commit_state`]),
/// with git asked only where those files cannot tell (reftable); a commit
/// that cannot be resolved never compares equal.
struct Token {
    records: Option<PqTrust>,
    file: Option<Vec<u8>>,
    place: Place,
    commit: Result<crate::git::HeadCommit, String>,
}

fn commit_of(path: &Path) -> Result<crate::git::HeadCommit, String> {
    let abs = std::path::absolute(path).map_err(|e| e.to_string())?;
    crate::git::head_commit_state(&abs)
}

fn read_target(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match read_file(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn snapshot(path: &Path, target: &Path, vault_id: &str) -> Result<Token, String> {
    let records = pqtrust::read(&path.to_string_lossy(), vault_id)?;
    let file = read_target(target)?;
    Ok(Token {
        records,
        file,
        place: place_of(path),
        commit: commit_of(path),
    })
}

fn changed_on_disk(path: &Path) -> String {
    format!(
        "{} changed on disk while murk was saving, so murk did not overwrite it. Nothing was written.",
        path.display()
    )
}

/// Why a publish under the pin lock did not rename: start again from the
/// snapshot. Never shown: [`publish_locked`] retries on it.
const RETRY: &str = "internal: the trust state changed since the snapshot";

/// Most attempts of one publish.
const ATTEMPTS: u32 = 16;

/// Publish a vault file in the three steps of SPEC.md, Publication and
/// locks. `prepare` runs without the pin lock on a fresh [`Token`]: it makes
/// every trust decision against the token's records, builds and signs the
/// file, and returns its bytes and the step to run under the lock. The file
/// is then staged next to the target. Under the lock, inside one
/// [`pqtrust::update`]: the target file must still be the token's (else
/// nothing is written), and the records and the branch must still be the
/// token's (else start again, at most [`ATTEMPTS`] times). Then
/// `under_lock` judges again and records the acceptance on the records held
/// there, and renames the staged file into place with the function it is
/// given (a save that removes a key first writes its pending removal, rule
/// 12); the trust-file replace and the marker follow. Every refusal comes
/// before the rename, and the staged file is deleted with it. The trust
/// records, the branch and the commit are those of the vault at `path`; the
/// file written is `target` (the vault itself, or git's `%A` for a merge).
fn publish_locked<F, G>(
    path: &Path,
    target: &Path,
    vault_id: &str,
    point: &str,
    at: pqtrust::At<'_>,
    create_new: bool,
    mut prepare: F,
) -> Result<(), String>
where
    F: FnMut(&Token) -> Result<(Vec<u8>, G), String>,
    G: FnOnce(&mut pqtrust::Txn, &mut dyn FnMut() -> Result<(), String>) -> Result<(), String>,
{
    let path_str = path.to_string_lossy();
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            let cap = (25u64 << (attempt - 2).min(4)).min(400);
            std::thread::sleep(std::time::Duration::from_millis(rand::random_range(
                0..=cap,
            )));
        }
        let token = snapshot(path, target, vault_id)?;
        let (bytes, under_lock) = prepare(&token)?;
        let mut staged = Some(stage(target, &bytes)?);
        let result = pqtrust::update(&path_str, vault_id, point, at, |txn| {
            if read_target(target)? != token.file {
                return Err(changed_on_disk(target));
            }
            let same_records = match &token.records {
                None => txn.is_fresh(),
                Some(r) => {
                    // `update` commits pending removals before it hands over
                    // the records; a read counts them as committed too.
                    let mut r = r.clone();
                    r.commit_pending();
                    !txn.is_fresh() && r == **txn
                }
            };
            let same_commit = match (&token.commit, commit_of(path)) {
                (Ok(before), Ok(now)) => *before == now,
                _ => false,
            };
            if !same_records || !same_commit || place_of(path) != token.place {
                return Err(RETRY.into());
            }
            let mut rename = || match staged.take() {
                Some(s) => s.rename_into_place(target, create_new),
                None => Err("internal error: the staged vault was renamed twice".into()),
            };
            under_lock(txn, &mut rename)
        });
        match result {
            Err(pqtrust::UpdateError::Refused(e)) if e == RETRY => {}
            other => return other.map_err(String::from),
        }
    }
    Err(format!(
        "nothing was written: the trust state for {} changed {ATTEMPTS} times while murk was saving, because other murk processes on this machine (for example in other worktrees of this repository) were saving at the same time. Running the command again is safe.",
        path.display()
    ))
}

/// The registry a save by `me` writes (SPEC.md, What a save writes): for
/// each member after the save, the pair this machine confirmed
/// independently or this save confirms, with key bytes from the save's own
/// sources or the loaded vault's `bindings` that give exactly that pair,
/// plus `me`'s own. Never a pair held on another member's word, and never
/// one of a key recorded as removed that this save does not add back.
fn published_bindings(
    o: &Opened,
    me: &Member,
    r: Option<&PqTrust>,
    next: &Next,
    changes: &Changes,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for fp in &next.shared {
        let k = fp_text(fp);
        if *fp == me.fp || (r.is_some_and(|r| r.is_removed(&k)) && !changes.readd.contains(&k)) {
            continue;
        }
        let confirmed = changes
            .confirm
            .iter()
            .find(|c| c.recipient == k)
            .map(|c| c.signer.clone())
            .or_else(|| {
                r.and_then(|r| r.pair_of(&k))
                    .filter(|p| p.added_by.is_none())
                    .map(|p| p.signer.clone())
            });
        let Some(signer) = confirmed else {
            continue;
        };
        let found = changes
            .keys
            .get(&k)
            .cloned()
            .into_iter()
            .chain(o.file.body.bindings.get(&k).map(|vk| b64d(vk)))
            .find(|vk| crate::pq::signer_fingerprint(vk).to_string() == signer);
        if let Some(vk) = found {
            out.insert(k, STANDARD.encode(vk));
        }
    }
    out.insert(fp_text(&me.fp), STANDARD.encode(&me.verifying_key));
    out
}

/// What an own save records under the pin lock, once its checks passed and
/// before its rename (the trust file is written only after the rename): the
/// acceptance of the vault it writes ([`accept`]), the members it removed
/// (rule 12: whether or not they were trusted here, so a key this machine
/// consented to with `--re-add` is recorded too), the members it added as
/// trusted (and the removal records of keys it adds back, rule 10), the
/// revocation ids of the grants it revoked, the pairs it confirms, the pairs
/// a change of groups or a removal no longer lets count, and its groups.
#[allow(clippy::too_many_arguments)]
fn record_own_save(
    r: &mut PqTrust,
    me: &Member,
    changes: &Changes,
    shared: &BTreeSet<[u8; 32]>,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    tombstones: &BTreeMap<String, BTreeSet<String>>,
    removals: &Removals,
    saved: &values::Saved,
) -> Result<(), String> {
    // The groups this save changes against the records of its place (rule
    // 10, The group bound): one it changes against the file it saved over
    // is stamped with this save's generation and names it as the fence
    // revision; one it only carried, with the generation of that file and
    // no fence revision.
    let stamps = values::group_changes(r, place, &changes.groups, epochs);
    accept(
        r,
        me,
        shared,
        &changes.groups,
        epochs,
        generation,
        place,
        fork,
        true,
        &saved.snap,
        &values::Fallback::Only(&saved.changed),
    )?;
    let (made, carried): (BTreeSet<String>, BTreeSet<String>) =
        stamps.into_iter().partition(|g| saved.groups.contains(g));
    values::stamp(r, &made, generation, fork, true);
    values::stamp(r, &carried, saved.over, &saved.over_fork, false);
    // A key this save puts in a group from which this machine recorded its
    // removal is a deliberate re-add to that group (`group add --member`):
    // a save of a vault that already gave it the group's key was refused
    // before it got here.
    for (g, members) in &changes.groups {
        for k in members {
            r.lift_group_removal(g, k);
        }
    }
    removals.record(r, generation);
    for (added, _) in &changes.added {
        let k = fp_text(crate::pq::recipient_fingerprint(added).as_bytes());
        if r.is_removed(&k) && !changes.readd.contains(&k) {
            return Err(format!(
                "{k} is recorded as removed from this vault on this machine; only `murk circle authorize` adds it back"
            ));
        }
        r.trusted.insert(k.clone());
        r.ever_trusted.insert(k);
    }
    for k in &changes.readd {
        r.lift_removal(k);
    }
    for g in &changes.grants {
        r.grants.insert(fp_text(
            crate::pq::recipient_fingerprint(&g.recipient).as_bytes(),
        ));
    }
    for (k, ids) in tombstones {
        r.revoked_grants_seen
            .entry(k.clone())
            .or_default()
            .extend(ids.iter().cloned());
    }
    for c in &changes.confirm {
        registry::confirm(r, &c.recipient, &c.signer, c.verified)?;
    }
    registry::drop_unbelieved(r, &changes.groups);
    replace_groups(r, &changes.groups);
    Ok(())
}

/// Rule 12, under the pin lock: write the pending removal of each key
/// `changes` removes that is not recorded as removed yet (step 1), rename
/// the staged vault (step 2), and only when this running save sees its own
/// rename fail, withdraw the pending records it wrote. A save that removes
/// no key goes straight to the rename.
fn rename_with_pending(
    txn: &mut pqtrust::Txn,
    removals: &Removals,
    generation: u64,
    path: &Path,
    rename: &mut dyn FnMut() -> Result<(), String>,
) -> Result<(), String> {
    let pending: Vec<&String> = removals
        .vault
        .iter()
        .filter(|k| !txn.removed.iter().any(|r| r.key == **k))
        .collect();
    let pending_groups: Vec<&(String, String)> = removals
        .groups
        .iter()
        .filter(|(g, k)| {
            !txn.group_removals
                .iter()
                .any(|r| r.group == *g && r.key == *k)
        })
        .collect();
    if pending.is_empty() && pending_groups.is_empty() {
        return rename();
    }
    let at = std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    for k in &pending {
        txn.pending_removals.retain(|p| p.key != **k);
        txn.pending_removals.push(pqtrust::PendingRemoval {
            key: (*k).clone(),
            generation,
            path: at.clone(),
        });
    }
    for (g, k) in &pending_groups {
        txn.pending_group_removals
            .retain(|p| !(p.group == *g && p.key == *k));
        txn.pending_group_removals
            .push(pqtrust::PendingGroupRemoval {
                group: g.clone(),
                key: k.clone(),
                generation,
                path: at.clone(),
            });
    }
    txn.write("pending-removal")?;
    if let Err(e) = rename() {
        txn.pending_removals
            .retain(|p| !(pending.contains(&&p.key) && p.generation == generation));
        txn.pending_group_removals.retain(|p| {
            !(p.generation == generation
                && pending_groups
                    .iter()
                    .any(|(g, k)| *g == p.group && *k == p.key))
        });
        return match txn.write("pending-removal") {
            Ok(()) => Err(e),
            Err(w) => Err(format!(
                "{e}\nthe pending removal this save wrote could not be withdrawn ({w}): it counts as a removal until `murk trust --re-add`"
            )),
        };
    }
    Ok(())
}

/// Save `changes` to the vault `o` was opened from, as `me`, in the steps
/// of [`publish_locked`]: every trust decision (the vault at the path still
/// the one `o` was opened from, its signer, `me`'s membership, recorded
/// removals, the rollback mark, the epochs, the pairs the save confirms) is
/// made on the snapshot, the next revision is built, signed and staged
/// without the pin lock, and under it the decisions are made again on the
/// records held there before the rename. A revoke or acceptance recorded at
/// any point since the load is seen. The caller holds the vault lock.
pub fn save(path: &Path, o: &Opened, me: &Member, changes: &Changes) -> Result<(), String> {
    save_with(path, o, me, changes, || {})
}

/// [`save`] for a grant revoke: its replace of the trust file is the one
/// the stop points `grant-revoke.tmp-written` and `grant-revoke.renamed`
/// name.
pub fn save_grant_revoke(
    path: &Path,
    o: &Opened,
    me: &Member,
    changes: &Changes,
) -> Result<(), String> {
    save_at(path, o, me, changes, "grant-revoke", || {})
}

/// [`save`], running `before_lock` after each attempt has signed and before
/// it stages and takes the pin lock. For tests of what lands in between.
#[doc(hidden)]
pub fn save_with(
    path: &Path,
    o: &Opened,
    me: &Member,
    changes: &Changes,
    before_lock: impl FnMut(),
) -> Result<(), String> {
    save_at(path, o, me, changes, "pq-json", before_lock)
}

/// [`save_with`], with `point` naming the replace of the trust file after
/// the rename (for the stop hook).
#[allow(clippy::too_many_lines)] // judge, build, sign, stage, then judge and publish under the lock
fn save_at(
    path: &Path,
    o: &Opened,
    me: &Member,
    changes: &Changes,
    point: &str,
    mut before_lock: impl FnMut(),
) -> Result<(), String> {
    let cleared = place_for_write(path, o, "save the vault")?;
    let old_epochs = epoch_records(
        &o.file.body.envelopes,
        &o.header.shared,
        &o.groups,
        &o.commits,
    );
    let at = pqtrust::At::Listing(&cleared);
    publish_locked(
        path,
        path,
        &o.file.body.vault_id,
        point,
        at,
        false,
        |token| {
            let on_disk = token
                .file
                .as_deref()
                .map(format::parse)
                .transpose()?
                .ok_or_else(|| changed_on_disk(path))?;
            if on_disk.signed_message() != o.file.signed_message() || on_disk.sig != o.file.sig {
                return Err(changed_on_disk(path));
            }
            let records = token.records.as_ref();
            let place = token.place.clone();
            judge(&o.file, &o.header, me, records, &place, path)?;
            grant::check_tombstones(&o.header, &grant::tombstoned(&o.meta, records), false, path)?;
            let generation = o
                .file
                .body
                .generation
                .max(records.map_or(0, |r| r.generation))
                + 1;
            if generation > json::MAX_UINT {
                return Err("this vault's counter is at its limit; it can no longer be saved on this machine. Make a new vault with `murk init --pq`".into());
            }
            // The revoked-grant ids it writes: the loaded set, those this
            // machine saw, less those it re-admitted (rule 11).
            let next = next_members(o, changes, records)?;
            let shared = next.shared.clone();
            let groups = next.groups.clone();
            let bindings = published_bindings(o, me, records, &next, changes);
            let (file, meta) = next_revision(o, me, changes, next, bindings, generation)?;
            let bytes = check_publish(&file, &meta)?;
            let epochs = epoch_records(
                &file.body.envelopes,
                &shared,
                &groups,
                &key_commits(&file, me),
            );
            let fork = file.fork_fingerprint();
            let members_after: BTreeSet<String> = shared.iter().map(fp_text).collect();
            let members_before: BTreeSet<String> = o.header.shared.iter().map(fp_text).collect();
            let removals = Removals::between(
                &members_before,
                &o.meta.groups,
                &members_after,
                &changes.groups,
            );
            let tombstones: BTreeMap<String, BTreeSet<String>> = meta
                .revoked_grants
                .iter()
                .filter(|(k, ids)| o.meta.revoked_grants.get(*k) != Some(*ids))
                .map(|(k, ids)| (k.clone(), ids.clone()))
                .collect();
            let me_text = fp_text(&me.fp);
            let saved_snap = values::snapshot(&file, &changes.groups, &me_text);
            let saved = values::Saved {
                changed: values::changed(
                    &values::snapshot(&o.file, &o.meta.groups, &me_text),
                    &saved_snap,
                ),
                snap: saved_snap,
                groups: values::changed_groups(
                    &o.meta.groups,
                    &old_epochs,
                    &changes.groups,
                    &epochs,
                ),
                over: o.file.body.generation,
                over_fork: o.file.fork_fingerprint(),
            };
            let record = {
                let (epochs, place, removals) = (epochs.clone(), place.clone(), removals.clone());
                move |r: &mut PqTrust| {
                    record_own_save(
                        r,
                        me,
                        changes,
                        &shared,
                        &epochs,
                        generation,
                        &place,
                        &fork,
                        &tombstones,
                        &removals,
                        &saved,
                    )
                }
            };
            if let Some(r) = records {
                check_epochs(r, &old_epochs)?;
                check_epochs(r, &epochs)?;
                check_groups(
                    r,
                    &o.meta.groups,
                    &o.file.body.envelopes,
                    &o.commits,
                    &[],
                    &o.header,
                    path,
                )?;
                let repair: Vec<&String> = o.repair.iter().collect();
                check_vault_values(r, &o.file, &o.header, &o.meta, me, &place, &repair)?;
            }
            // What the save records must hold against the snapshot too, so a
            // refusal (a pair pinned otherwise, say) comes before anything is
            // staged.
            let mut trial =
                records.map_or_else(|| PqTrust::fresh(&o.file.body.vault_id), Clone::clone);
            record(&mut trial)?;
            let old_epochs = old_epochs.clone();
            before_lock();
            Ok((
                bytes,
                move |txn: &mut pqtrust::Txn, rename: &mut dyn FnMut() -> Result<(), String>| {
                    judge(
                        &o.file,
                        &o.header,
                        me,
                        (!txn.is_fresh()).then_some(&**txn),
                        &place,
                        path,
                    )?;
                    grant::check_tombstones(
                        &o.header,
                        &grant::tombstoned(&o.meta, (!txn.is_fresh()).then_some(&**txn)),
                        false,
                        path,
                    )?;
                    if !txn.is_fresh() {
                        check_groups(
                            txn,
                            &o.meta.groups,
                            &o.file.body.envelopes,
                            &o.commits,
                            &[],
                            &o.header,
                            path,
                        )?;
                        let repair: Vec<&String> = o.repair.iter().collect();
                        check_vault_values(txn, &o.file, &o.header, &o.meta, me, &place, &repair)?;
                    }
                    check_epochs(txn, &old_epochs)?;
                    check_epochs(txn, &epochs)?;
                    if generation <= txn.generation {
                        return Err(RETRY.into());
                    }
                    // What the save records is worked out before the pending
                    // removal is written, and replaces the records only after the
                    // rename: step 1 writes the pending removal alone.
                    let mut next = (**txn).clone();
                    record(&mut next)?;
                    // Before anything is published: a trust file this save
                    // would grow past the size murk reads is refused here
                    // (rule 14, The trust file's size).
                    txn.ensure_fits(&next)?;
                    rename_with_pending(txn, &removals, generation, path, rename)?;
                    **txn = next;
                    Ok(())
                },
            ))
        },
    )
}

/// The git remote URL for the header, without credentials.
fn repo_url() -> String {
    crate::git::git_command()
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| crate::init::sanitize_remote_url(s.trim()))
        .unwrap_or_default()
}

/// Make a new 4.0 vault at `path` with `me` as its only member, named
/// `name`, and record it as trusted. The file is created exclusively.
pub fn create(path: &Path, me: &Member, name: &str) -> Result<Vault4, String> {
    crate::validate::new_text(name, false).map_err(|why| format!("name {why}"))?;
    let vault_name = path.file_name().map_or_else(
        || crate::types::DEFAULT_VAULT_NAME.into(),
        |n| n.to_string_lossy().into_owned(),
    );
    crate::validate::new_text(&vault_name, false).map_err(|why| format!("vault name {why}"))?;
    let (v, meta) = new_vault(me, name, vault_name, repo_url())?;
    let bytes = check_publish(&v, &meta)?;
    let h = check::header(&v)?;
    let epochs = epoch_records(
        &v.body.envelopes,
        &h.shared,
        &check::Groups::new(),
        &key_commits(&v, me),
    );
    let fork = v.fork_fingerprint();
    let cleared = places::Cleared::first_records(path, &v.body.vault_id);
    let at = pqtrust::At::Listing(&cleared);
    publish_locked(path, path, &v.body.vault_id, "trust", at, true, |token| {
        if token.file.is_some() {
            return Err(format!(
                "{} appeared while murk init was running; it was left unchanged",
                path.display()
            ));
        }
        let place = token.place.clone();
        let (h, epochs, fork) = (&h, &epochs, &fork);
        let snap = values::snapshot(&v, &registry::GroupMap::new(), &fp_text(&me.fp));
        Ok((
            bytes.clone(),
            move |txn: &mut pqtrust::Txn, rename: &mut dyn FnMut() -> Result<(), String>| {
                accept(
                    txn,
                    me,
                    &h.shared,
                    &registry::GroupMap::new(),
                    epochs,
                    1,
                    &place,
                    fork,
                    true,
                    &snap,
                    &values::Fallback::All,
                )?;
                txn.ensure_fits(txn)?;
                rename()
            },
        ))
    })?;
    Ok(v)
}

/// A new signed vault with `me` as its only member, named `name`.
fn new_vault(
    me: &Member,
    name: &str,
    vault_name: String,
    repo: String,
) -> Result<(Vault4, Meta4), String> {
    let id_bytes: [u8; 16] = seal::os_random();
    let me_text = fp_text(&me.fp);
    let shared = AudienceKey::generate(Aud::Shared, BTreeSet::from([me.fp]), &me.fp)?;
    let wrap = shared.wrap(&id_bytes, std::slice::from_ref(&me.recipient), &me.fp)?;
    let meta = Meta4 {
        recipients: BTreeMap::from([(me_text.clone(), name.to_string())]),
        ..Meta4::default()
    };
    let meta_json = serde_json::to_vec(&meta).map_err(|e| format!("internal error: {e}"))?;
    let body = format::Body {
        version: format::VERSION.into(),
        created: crate::now_utc(),
        vault_name,
        repo,
        vault_id: seal::hex(&id_bytes),
        generation: 1,
        recipients: vec![me.recipient.to_string()],
        bindings: BTreeMap::from([(me_text, STANDARD.encode(&me.verifying_key))]),
        schema: BTreeMap::new(),
        policy: None,
        envelopes: format::Envelopes {
            shared: format::Envelope {
                epoch: seal::hex(shared.epoch()),
                wrap: STANDARD.encode(wrap),
            },
            groups: BTreeMap::new(),
        },
        agents: BTreeMap::new(),
        secrets: BTreeMap::new(),
        meta: STANDARD.encode(shared.seal(&id_bytes, &Slot::Meta, &meta_json)),
        migrated: None,
    };
    let mut v = Vault4 { body, sig: None };
    v.sign(&me.recipient_fp(), &me.seed.signing_key())?;
    Ok((v, meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    #[test]
    fn key_text_must_be_post_quantum() {
        let seed = MemberSeed::from_bytes([3; 32]);
        let text = format!("# murk-grant-id: ci\n{}\n", seed.identity_string().as_str());
        let back = seed_from_key_text(&text).unwrap();
        assert_eq!(back.as_bytes(), seed.as_bytes());
        let legacy = crate::crypto::generate_age_identity();
        let err = seed_from_key_text(legacy.to_string().expose_secret())
            .err()
            .unwrap();
        assert!(err.contains("not post-quantum"), "{err}");
    }

    /// The bundle line parses as SPEC.md says and its signature verifies
    /// only under the bundle context.
    #[test]
    fn bundle_is_signed_under_the_bundle_context() {
        let me = Member::new(MemberSeed::from_bytes([5; 32]));
        let line = me.bundle().unwrap();
        let body = STANDARD
            .decode(line.strip_prefix(BUNDLE_PREFIX).unwrap())
            .unwrap();
        let r = me.recipient.to_string();
        let len = usize::try_from(u64::from_be_bytes(body[..8].try_into().unwrap())).unwrap();
        assert_eq!(len, r.len());
        assert_eq!(&body[8..8 + len], r.as_bytes());
        let vk_end = 8 + len + crate::pq::PqVerifyingKey::LEN;
        assert_eq!(&body[8 + len..vk_end], me.verifying_key.as_slice());
        let sig = &body[vk_end..];
        assert_eq!(sig.len(), format::SIG_LEN);
        let mut msg = SignatureContext::BUNDLE.as_str().as_bytes().to_vec();
        msg.push(0);
        msg.extend_from_slice(&body[..vk_end]);
        let vk = crate::pq::PqVerifyingKey::from_bytes(&me.verifying_key).unwrap();
        assert!(vk.verify(SignatureContext::BUNDLE, &msg, sig));
        assert!(!vk.verify(SignatureContext::VAULT, &msg, sig));
    }

    const GA: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const GB: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
    const GC: &str = "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA";
    const GD: &str = "SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA";

    fn gsig(n: char) -> String {
        format!("SHA256:{}", n.to_string().repeat(42) + "A")
    }

    /// Records where A, B, C and D are trusted, A's pair is confirmed here
    /// and the others' are on A's word.
    fn group_records() -> PqTrust {
        let mut r = PqTrust::fresh("0123456789abcdef0123456789abcdef");
        r.trusted = [GA, GB, GC, GD].into_iter().map(String::from).collect();
        r.record_pair(GA, &gsig('a'), None).unwrap();
        for (k, c) in [(GB, 'b'), (GC, 'c'), (GD, 'd')] {
            r.record_pair(k, &gsig(c), Some(GA)).unwrap();
        }
        r
    }

    fn gset(keys: &[&str]) -> BTreeSet<String> {
        keys.iter().map(|k| (*k).to_string()).collect()
    }

    /// Whether the load's group judgement on `branch` accepts a revision
    /// signed by `signer` whose `g` is `members` under a key this machine
    /// never saw.
    fn load_accepts(r: &PqTrust, branch: &str, g: &str, signer: &str, members: &[&str]) -> bool {
        let env = |e: &str| format::Envelope {
            epoch: e.repeat(32),
            wrap: String::new(),
        };
        let envelopes = format::Envelopes {
            shared: env("1"),
            groups: BTreeMap::from([(g.to_string(), env("2"))]),
        };
        let groups = registry::GroupMap::from([(g.to_string(), gset(members))]);
        let commits = BTreeMap::new();
        let listed = gset(&[GA, GB, GC, GD]);
        let input = Input {
            name: "the vault",
            signer: signer.to_string(),
            groups: Some(&groups),
            envelopes: &envelopes,
            commits: &commits,
            generation: None,
            fork: None,
            accepted: false,
            makers: BTreeMap::new(),
        };
        check_group_changes(
            &GroupRecords::of(r, Some(branch)),
            Some((r, None)),
            &groups,
            &envelopes,
            &commits,
            &KnownKeys::of(Some(r), &[], Some(branch)),
            &[input],
            None,
            &listed,
            Path::new(".murk"),
            "on this machine",
            None,
        )
        .is_ok()
    }

    /// One row of the G9 table: what, the records, the branch, the group, the
    /// maker and the judged group's members.
    type Case<'a> = (&'a str, PqTrust, &'a str, &'a str, &'a str, Vec<&'a str>);

    /// Row PQ-T-group-mark-only:g9-table. `murk trust`'s review asks
    /// [`GroupRecords::is_member`] whether a new key's maker is a member of
    /// its group; for every case the answer is the load's verdict on that
    /// maker's new key (rule 9 under Trust in a 4.0 vault, G9): a group held
    /// only at a mark, a key listed only at another branch's mark of a group
    /// the recorded groups hold, a maker recorded as removed from the group,
    /// and a pair vouched from outside the group, each with a member who
    /// loads beside it.
    #[test]
    fn row_pq_t_group_mark_only_g9_table() {
        let mut cases: Vec<Case<'_>> = Vec::new();
        let mut mark_only = group_records();
        mark_only.groups_at_mark.insert(
            "feature".into(),
            registry::GroupMap::from([("g2".into(), gset(&[GA, GC]))]),
        );
        cases.push((
            "mark-only member",
            mark_only.clone(),
            "other",
            "g2",
            GC,
            vec![GA, GC],
        ));
        cases.push((
            "mark-only outsider",
            mark_only,
            "other",
            "g2",
            GB,
            vec![GA, GB, GC],
        ));
        let mut readd = group_records();
        readd.groups.insert("prod".into(), gset(&[GA, GC]));
        readd.groups_at_mark.insert(
            "feature".into(),
            registry::GroupMap::from([("prod".into(), gset(&[GA, GB, GC]))]),
        );
        cases.push((
            "recorded member",
            readd.clone(),
            "main",
            "prod",
            GC,
            vec![GA, GC],
        ));
        cases.push((
            "member only at another mark",
            readd,
            "main",
            "prod",
            GB,
            vec![GA, GB, GC],
        ));
        let mut removed = group_records();
        removed.groups.insert("prod".into(), gset(&[GA, GC]));
        removed.record_group_removal("prod", GC, 3);
        cases.push((
            "maker removed from the group",
            removed,
            "main",
            "prod",
            GC,
            vec![GA, GC],
        ));
        let mut vouched = group_records();
        vouched.pairs.retain(|p| p.recipient != GC);
        vouched.record_pair(GC, &gsig('c'), Some(GB)).unwrap();
        vouched.groups_at_mark.insert(
            "feature".into(),
            registry::GroupMap::from([("g2".into(), gset(&[GA, GC, GD]))]),
        );
        cases.push((
            "pair vouched from outside",
            vouched.clone(),
            "feature",
            "g2",
            GC,
            vec![GA, GC, GD],
        ));
        cases.push((
            "pair vouched by a member",
            vouched,
            "feature",
            "g2",
            GD,
            vec![GA, GC, GD],
        ));
        eprintln!("ROW PQ-T-group-mark-only:g9-table DECISIVE");
        let mut seen = BTreeSet::new();
        for (what, r, branch, g, signer, members) in &cases {
            let loads = load_accepts(r, branch, g, signer, members);
            let groups = registry::GroupMap::from([((*g).to_string(), gset(members))]);
            let member = GroupRecords::of(r, Some(branch)).is_member(
                r,
                g,
                signer,
                Some(&groups),
                &gset(&[GA, GB, GC, GD]),
            );
            assert_eq!(member, loads, "{what}: the review's answer is the load's");
            seen.insert(loads);
        }
        assert_eq!(seen.len(), 2, "the table has members and non-members");
    }

    /// Row PQ-T-group-mark-only:pending-timing. When the cut of a removal is
    /// written (rule 9 under Trust in a 4.0 vault, G5): a pending removal
    /// counts at every judgement; its cut is written when it commits or
    /// when a re-add lifts it, whichever comes first; a pending removal
    /// discarded after a failed rename cuts nothing.
    #[test]
    fn row_pq_t_group_mark_only_pending_timing() {
        let marked = || {
            let mut r = group_records();
            r.groups_at_mark.insert(
                "feature".into(),
                registry::GroupMap::from([("g2".into(), gset(&[GA, GB]))]),
            );
            r.deleted_groups.insert("g9".into(), gset(&[GA, GB]));
            r.pending_removals.push(pqtrust::PendingRemoval {
                key: GB.into(),
                generation: 4,
                path: "/v/.murk".into(),
            });
            r
        };
        let own = registry::GroupMap::from([("g2".into(), gset(&[GA, GB]))]);
        let listed = gset(&[GA, GB]);
        let member = |r: &PqTrust| {
            GroupRecords::of(r, Some("other")).is_member(r, "g2", GB, Some(&own), &listed)
        };
        let held = |r: &PqTrust| {
            r.groups_at_mark["feature"]["g2"].contains(GB)
                || r.deleted_groups.get("g9").is_some_and(|d| d.contains(GB))
        };
        let pending = marked();
        assert!(held(&pending), "the pending write cuts nothing yet");
        eprintln!("ROW PQ-T-group-mark-only:pending-timing DECISIVE");
        assert!(
            !member(&pending),
            "a pending removal counts at every judgement"
        );
        // (a) A re-add lifts the pending removal before any commit.
        let mut lifted = marked();
        lifted.lift_removal(GB);
        assert!(!lifted.is_removed(GB));
        assert!(!held(&lifted), "the lift cuts before it lifts");
        assert!(
            !member(&lifted),
            "the re-added key has no standing from the mark"
        );
        // (b) Its own save discards it after a failed rename.
        let mut discarded = marked();
        discarded.pending_removals.clear();
        assert!(
            held(&discarded) && member(&discarded),
            "a discarded removal cuts nothing"
        );
        // (c) A later write commits it.
        let mut committed = marked();
        committed.commit_pending();
        assert!(!held(&committed), "the commit cuts");
        committed.lift_removal(GB);
        assert!(
            !member(&committed),
            "a re-add after the commit restores nothing"
        );
    }

    /// A one-member vault with a shared value `DB` and a private value
    /// `MINE`, as murk writes it, with its member and meta.
    fn fixture() -> (Member, Vault4, Meta4) {
        let me = Member::new(MemberSeed::from_bytes([11; 32]));
        let (mut v, meta) = new_vault(&me, "alice", ".murk".into(), String::new()).unwrap();
        let id = v.vault_id();
        let key = AudienceKey::unwrap(
            &me.seed.identity(),
            &id,
            Aud::Shared,
            seal::unhex16(&v.body.envelopes.shared.epoch).unwrap(),
            &b64d(&v.body.envelopes.shared.wrap),
            BTreeSet::from([me.fp]),
        )
        .unwrap()
        .unwrap();
        let db = STANDARD.encode(key.seal(&id, &Slot::Secret("DB"), b"db-1"));
        let mine = STANDARD.encode(
            seal::own_seal(&me.recipient, &me.seed.owner_key(), &id, "MINE", b"mine").unwrap(),
        );
        v.body.secrets.insert(
            "DB".into(),
            crate::types::SecretEntry {
                shared: db,
                ..Default::default()
            },
        );
        v.body.secrets.insert(
            "MINE".into(),
            crate::types::SecretEntry {
                private: BTreeMap::from([(fp_text(&me.fp), mine)]),
                ..Default::default()
            },
        );
        v.sign(&me.recipient_fp(), &me.seed.signing_key()).unwrap();
        (me, v, meta)
    }

    fn resigned(mut v: Vault4, me: &Member) -> Vault4 {
        v.sign(&me.recipient_fp(), &me.seed.signing_key()).unwrap();
        v
    }

    fn refused(v: &Vault4, says: &str) {
        let err = check::header(v)
            .err()
            .unwrap_or_else(|| panic!("{says}: loaded"));
        assert!(err.contains(says), "{says}: {err}");
    }

    fn age_to(to: &[age::pq::Recipient], plain: &[u8]) -> String {
        let enc =
            age::Encryptor::with_recipients(to.iter().map(|r| r as &dyn age::Recipient)).unwrap();
        let mut out = Vec::new();
        let mut w = enc.wrap_output(&mut out).unwrap();
        w.write_all(plain).unwrap();
        w.finish().unwrap();
        STANDARD.encode(out)
    }

    /// SPEC.md, Load-time validation of a 4.0 vault: each check refuses a
    /// signed file that breaks it, and the unchanged file passes.
    #[test]
    fn load_time_validation_refuses_each_broken_rule() {
        let (me, v, meta) = fixture();
        let h = check::header(&v).unwrap();
        check::meta(&v, &h, &meta).unwrap();
        assert_eq!(h.signer, me.fp);
        let other = Member::new(MemberSeed::from_bytes([12; 32]));

        // A key that is not post-quantum.
        let mut x = v.clone();
        let legacy = crate::crypto::generate_age_identity()
            .to_public()
            .to_string();
        x.body.recipients.push(legacy);
        refused(&resigned(x, &me), "not post-quantum");

        // A value under an epoch that is not its audience's current one.
        let mut x = v.clone();
        let mut blob = b64d(&x.body.secrets["DB"].shared);
        blob[1..17].copy_from_slice(&[0xee; 16]);
        x.body.secrets.get_mut("DB").unwrap().shared = STANDARD.encode(blob);
        refused(&resigned(x, &me), "not the audience's current epoch");

        // A wrap with a stanza more than its audience.
        let mut x = v.clone();
        x.body.envelopes.shared.wrap =
            age_to(&[me.recipient.clone(), other.recipient.clone()], b"k");
        refused(&resigned(x, &me), "stanzas for an audience of 1");

        // A direct seal whose stanza is a p256 post-quantum (plugin) tag.
        let mut x = v.clone();
        let seal_text = &x.body.secrets["MINE"].private[&fp_text(&me.fp)];
        let file = String::from_utf8_lossy(&b64d(seal_text)).into_owned();
        let retagged = file.replacen("-> mlkem768x25519 ", "-> mlkem768p256tag ", 1);
        assert_ne!(file, retagged);
        x.body
            .secrets
            .get_mut("MINE")
            .unwrap()
            .private
            .insert(fp_text(&me.fp), STANDARD.encode(retagged));
        refused(&resigned(x, &me), "not post-quantum");

        // Signatures: another context, another view, none.
        let mut x = v.clone();
        let sig = me
            .seed
            .signing_key()
            .sign(SignatureContext::BUNDLE, &x.signed_message())
            .unwrap();
        x.sig.as_mut().unwrap().sig = STANDARD.encode(sig);
        refused(&x, "does not verify");
        let mut x = v.clone();
        x.sig.as_mut().unwrap().v = 2;
        refused(&x, check::TAMPERED);
        x.sig.as_mut().unwrap().v = 4;
        refused(&x, "newer murk");
        let mut x = v.clone();
        x.sig = None;
        refused(&x, "must be signed");
        let mut x = v.clone();
        x.body.generation += 1;
        refused(&x, "does not verify");

        // One verifying key for two recipients.
        let mut x = v.clone();
        x.body.recipients.push(other.recipient.to_string());
        x.body
            .bindings
            .insert(fp_text(&other.fp), STANDARD.encode(&me.verifying_key));
        refused(&resigned(x, &me), "same verifying key");

        // A live reference to a key that is not a recipient.
        let mut x = v.clone();
        x.body
            .bindings
            .insert(fp_text(&other.fp), STANDARD.encode(&other.verifying_key));
        refused(&resigned(x, &me), "not a recipient");
    }

    /// The checks once the meta is open: `agents` against the grants, and
    /// the group envelopes against the groups.
    #[test]
    fn meta_checks_refuse_a_grant_or_group_the_meta_does_not_hold() {
        let (me, v, meta) = fixture();
        let grant = Member::new(MemberSeed::from_bytes([13; 32]));
        let id = v.vault_id();
        let mut x = v.clone();
        x.body.recipients.push(grant.recipient.to_string());
        let b = seal::binding(
            FORMAT_DIRECT,
            &id,
            &Aud::Private(grant.fp),
            None,
            &Slot::GrantRecord,
        );
        x.body.agents.insert(
            fp_text(&grant.fp),
            STANDARD.encode(seal::direct_seal(&grant.recipient, &b, b"{}").unwrap()),
        );
        let x = resigned(x, &me);
        let h = check::header(&x).unwrap();
        let err = check::meta(&x, &h, &meta).unwrap_err();
        assert!(err.contains("not exactly the grants"), "{err}");

        let mut x = v.clone();
        x.body.envelopes.groups.insert(
            "prod".into(),
            format::Envelope {
                epoch: "00".repeat(16),
                wrap: age_to(std::slice::from_ref(&me.recipient), b"k"),
            },
        );
        let x = resigned(x, &me);
        let h = check::header(&x).unwrap();
        let err = check::meta(&x, &h, &meta).unwrap_err();
        assert!(err.contains("group envelopes"), "{err}");
    }

    /// `fixture()`'s vault `v`, opened by its member `me`.
    fn opened(me: &Member, v: &Vault4, meta: &Meta4) -> Opened {
        let h = check::header(v).unwrap();
        let groups = check::meta(v, &h, meta).unwrap();
        let id = v.vault_id();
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
        Opened {
            values: BTreeMap::from([("DB".into(), Zeroizing::new("db-1".to_string()))]),
            private: BTreeMap::from([("MINE".into(), Zeroizing::new("mine".to_string()))]),
            repair: BTreeSet::new(),
            grouped: BTreeMap::new(),
            keys: BTreeMap::from([(Aud::Shared, shared)]),
            file: v.clone(),
            header: h,
            meta: meta.clone(),
            groups,
            warnings: Vec::new(),
            commits: BTreeMap::new(),
            records: None,
            git_place: Place::NotARepo,
            place: places::PlaceInfo {
                place: pqtrust::Place {
                    repo: None,
                    path: "/x/.murk".into(),
                },
                state: places::State::NoRecords,
            },
            judged: None,
            compared_unchecked: Vec::new(),
        }
    }

    /// A vault with `migrated` signs and verifies, and a save carries
    /// `migrated` byte for byte, whether it adds, changes or removes a value
    /// (SPEC.md, M5).
    #[test]
    fn a_save_carries_migrated_byte_for_byte() {
        let (me, mut v, meta) = fixture();
        let moved = format::sample_migrated(&v.body.vault_id, 2);
        v.body.migrated = Some(moved.clone());
        v.body.generation = moved.base_generation + 1;
        let v = resigned(v, &me);
        check::header(&v).unwrap();
        assert_eq!(format::parse(&v.to_bytes()).unwrap(), v);

        // The signature covers it: a record that was changed or dropped
        // after signing does not verify.
        let mut changed = v.clone();
        changed.body.migrated.as_mut().unwrap().base_generation += 1;
        refused(&changed, "the vault signature does not verify");
        let mut dropped = v.clone();
        dropped.body.migrated = None;
        refused(&dropped, "the vault signature does not verify");
        // A vault `new_vault` makes (`murk init --pq`) has none.
        let (_, plain, _) = fixture();
        assert_eq!(plain.body.migrated, None);

        let o = opened(&me, &v, &meta);
        let bindings = v.body.bindings.clone();
        let json = serde_json::to_string(&moved).unwrap();
        let carried = |next: &Vault4| {
            assert_eq!(next.body.migrated.as_ref(), Some(&moved));
            // Byte for byte: the signed message ends in the record as it was.
            let msg = String::from_utf8(next.signed_message()).unwrap();
            assert!(msg.ends_with(&format!(",\"migrated\":{json}}}")), "{msg}");
            assert_eq!(
                format::parse(&next.to_bytes()).unwrap().body.migrated,
                Some(moved.clone())
            );
            check::header(next).unwrap();
        };
        let mut c = Changes::of(&o);
        c.values.insert("DB".into(), Zeroizing::new("db-2".into()));
        c.values.insert("NEW".into(), Zeroizing::new("n".into()));
        let next_m = next_members(&o, &c, None).unwrap();
        let (next, next_meta) = next_revision(&o, &me, &c, next_m, bindings.clone(), 6).unwrap();
        carried(&next);
        check_publish(&next, &next_meta).unwrap();

        let mut c = Changes::of(&o);
        c.remove("DB");
        let next_m = next_members(&o, &c, None).unwrap();
        let (next, next_meta) = next_revision(&o, &me, &c, next_m, bindings, 7).unwrap();
        carried(&next);
        check_publish(&next, &next_meta).unwrap();
    }

    /// A save keeps every ciphertext it does not change, seals a changed
    /// value under the current epoch, and the result passes every check.
    #[test]
    fn the_next_revision_keeps_unchanged_ciphertexts() {
        let (me, v, meta) = fixture();
        let o = opened(&me, &v, &meta);
        let id = v.vault_id();
        let mut c = Changes::of(&o);
        c.values.insert("NEW".into(), Zeroizing::new("n".into()));
        let bindings = v.body.bindings.clone();
        let next_m = next_members(&o, &c, None).unwrap();
        let (next, _) = next_revision(&o, &me, &c, next_m, bindings.clone(), 2).unwrap();
        assert_eq!(next.body.secrets["DB"], v.body.secrets["DB"]);
        assert_eq!(next.body.secrets["MINE"], v.body.secrets["MINE"]);
        assert_eq!(next.body.meta, v.body.meta);
        check_publish(&next, &meta).unwrap();
        let blob = b64d(&next.body.secrets["NEW"].shared);
        assert_eq!(
            &**o.keys[&Aud::Shared]
                .open(&id, &Slot::Secret("NEW"), &blob)
                .unwrap(),
            b"n"
        );

        let mut c = Changes::of(&o);
        c.remove("DB");
        let next_m = next_members(&o, &c, None).unwrap();
        let (next, _) = next_revision(&o, &me, &c, next_m, bindings, 3).unwrap();
        assert!(!next.body.secrets.contains_key("DB"));
        check_publish(&next, &meta).unwrap();
    }

    /// Salvage counts as removed a removal the read-only load of a just
    /// pulled revoke computes, and a revision's recipient the current vault
    /// no longer lists, besides the recorded and pending removals; a member
    /// still listed, or one dropped only by a vault this machine already
    /// accepted past, is not counted.
    #[test]
    fn salvage_counts_just_pulled_removals() {
        let k = |c: char| format!("SHA256:{}", c.to_string().repeat(43));
        let mut r = PqTrust::fresh("0123456789abcdef0123456789abcdef");
        r.generation = 5;
        r.trusted = [k('A'), k('B'), k('C')].into();
        r.removed.push(pqtrust::Removal { key: k('E'), at: 3 });
        r.pending_removals.push(pqtrust::PendingRemoval {
            key: k('F'),
            generation: 4,
            path: "/v/.murk".into(),
        });
        let current: BTreeSet<String> = [k('A'), k('B')].into();
        let rev: BTreeSet<String> = [k('A'), k('B'), k('C'), k('D')].into();
        let pulled = salvage_removed(&r, &current, 6, &rev);
        assert_eq!(pulled, [k('C'), k('D'), k('E'), k('F')].into());
        // Not newer than what this machine accepted: only the revision's
        // recipients the current vault lacks, and the recorded removals.
        let rev: BTreeSet<String> = [k('A'), k('B')].into();
        let seen = salvage_removed(&r, &current, 5, &rev);
        assert_eq!(seen, [k('E'), k('F')].into());
    }
}
