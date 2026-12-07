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

pub mod check;
pub mod format;
pub mod json;
mod review;
pub mod seal;

pub use review::{Review, ReviewMember, trust};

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
    /// Warnings to show.
    pub warnings: Vec<String>,
}

impl Opened {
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

/// The audiences of a vault with their members and epochs, as the trust
/// file records them (rule 5).
fn epoch_records(
    envelopes: &format::Envelopes,
    shared: &BTreeSet<[u8; 32]>,
    groups: &check::Groups,
) -> Vec<EpochRecord> {
    let mut out = vec![EpochRecord {
        audience: Aud::Shared.label(),
        epoch: envelopes.shared.epoch.clone(),
        members_sha256: seal::members_hash(shared),
    }];
    for (g, env) in &envelopes.groups {
        out.push(EpochRecord {
            audience: Aud::Group(g.clone()).label(),
            epoch: env.epoch.clone(),
            members_sha256: seal::members_hash(groups.get(g).into_iter().flatten()),
        });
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

/// Refuse a post-quantum load or save while `MURK_TRUSTED_SIGNERS` is set,
/// valid or not: this release does not judge 4.0 signers by it yet, and a
/// load under it must record no trust fact.
fn refuse_trusted_signers(path: &Path) -> Result<(), String> {
    if std::env::var_os(crate::trust::TRUSTED_SIGNERS_VAR).is_some() {
        return Err(format!(
            "{} is a post-quantum vault, and this murk does not support {} for post-quantum vaults yet. Nothing was read or written. Unset {} to use this machine's trust records",
            path.display(),
            crate::trust::TRUSTED_SIGNERS_VAR,
            crate::trust::TRUSTED_SIGNERS_VAR
        ));
    }
    Ok(())
}

/// Judge the vault's signer with this machine's records: the loading
/// member's own pair, or a recorded pair of a trusted, not removed
/// recipient. Registry entries other than the signer's are not judged here.
fn judge_signer(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
    records: Option<&PqTrust>,
    path: &Path,
) -> Result<(), String> {
    let signer = fp_text(&h.signer);
    let signer_fp = h.signer_key.fingerprint().to_string();
    if let Some(r) = records {
        if r.is_removed(&signer) {
            return Err(format!(
                "{} is signed by {signer}, which this machine recorded as removed from this vault",
                path.display()
            ));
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
    if h.signer == me.fp {
        if h.signer_key.to_bytes() != me.verifying_key {
            return Err(format!(
                "the vault is signed as your key under a signing key that is not yours: {}",
                check::TAMPERED
            ));
        }
        return Ok(());
    }
    let counts = records.is_some_and(|r| {
        r.trusted.contains(&signer) && r.pair_of(&signer).is_some_and(|p| p.signer == signer_fp)
    });
    if counts {
        return Ok(());
    }
    if let Some(p) = records.and_then(|r| r.pair_of(&signer))
        && p.signer != signer_fp
    {
        return Err(format!(
            "the vault is signed as {signer} with signer {signer_fp}, but this machine pins signer {}: {}",
            p.signer,
            check::TAMPERED
        ));
    }
    Err(format!(
        "{} is signed by recipient {signer} (signer {signer_fp}), whom this machine does not trust for this vault yet. Review the vault and run `murk trust`",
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

/// A 4.0 vault read, checked and judged against this machine's trust
/// records, before any key is used.
pub struct Preflight {
    file: Vault4,
    header: check::Header,
    records: Option<PqTrust>,
}

/// Read the 4.0 vault at `path` by the strict reader, apply this machine's
/// trust records for its vault id (kinds, loss: [`pqtrust::read`]) and check
/// its header and signature. Needs no key, so these refusals come before
/// any key or decryption error.
pub fn preflight(path: &Path) -> Result<Preflight, String> {
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The version first: a newer file says it needs a newer murk, with
    // MURK_TRUSTED_SIGNERS set too; the refusal is for a 4.0 file.
    let file = format::parse(&bytes)?;
    refuse_trusted_signers(path)?;
    let records = pqtrust::read(&path.to_string_lossy(), &file.body.vault_id)?;
    let header = check::header(&file)?;
    Ok(Preflight {
        file,
        header,
        records,
    })
}

/// Open the 4.0 vault at `path` with `me`'s key: [`preflight`], then
/// [`open_checked`].
pub fn open(path: &Path, me: &Member) -> Result<Opened, String> {
    open_checked(path, preflight(path)?, me)
}

/// Judge a checked vault for `me` against `records`, this machine's trust
/// records (`None` on a fresh machine): its signer, `me`'s membership, the
/// keys this machine recorded as removed, and the branch's rollback mark.
/// A load runs it on the records it read; a save runs it again on the
/// records it holds under the pin lock, just before it publishes.
#[allow(clippy::too_many_lines)] // one step per rule a load applies, in order
fn judge(
    v: &Vault4,
    h: &check::Header,
    me: &Member,
    records: Option<&PqTrust>,
    place: &Place,
    path: &Path,
) -> Result<(), String> {
    refuse_trusted_signers(path)?;
    judge_signer(v, h, me, records, path)?;
    if !h.lists(&me.fp) {
        return Err(format!(
            "your key ({}) is not a recipient of {}. Ask a member to authorize it with the bundle `murk init --pq` prints",
            me.recipient_fp().short(),
            path.display()
        ));
    }
    if h.grants.contains(&me.fp) {
        return Err("an agent grant key cannot open this vault as a member".into());
    }
    let generation = v.body.generation;
    if let Some(r) = &records {
        if let Some(removed) = h
            .recipients
            .iter()
            .map(|(_, f)| fp_text(f))
            .find(|k| r.is_removed(k))
        {
            return Err(format!(
                "{} lists {removed}, which this machine recorded as removed from this vault. Merge the branch that removed it, or re-add it on purpose with `murk circle authorize` or `murk trust --re-add`. To read this revision's values, use `murk salvage`",
                path.display()
            ));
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
#[allow(clippy::too_many_lines)] // the steps of a keyed load, in order
pub fn open_checked(path: &Path, pre: Preflight, me: &Member) -> Result<Opened, String> {
    let Preflight {
        file: v,
        header: h,
        records,
    } = pre;
    let place = place_of(path);
    judge(&v, &h, me, records.as_ref(), &place, path)?;

    let id = v.vault_id();
    let ident = me.seed.identity();
    let shared_key = AudienceKey::unwrap(
        &ident,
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
    let groups = check::meta(&v, &h, &meta)?;
    // Rule 5, before any value is opened: an audience whose epoch this
    // machine accepted with another member set is tampering. The load
    // refuses; recording the load afterwards decides nothing.
    if let Some(r) = &records {
        check_epochs(r, &epoch_records(&v.body.envelopes, &h.shared, &groups))?;
    }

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

    let me_text = fp_text(&me.fp);
    let mut values = BTreeMap::new();
    let mut grouped: BTreeMap<String, BTreeMap<String, Zeroizing<String>>> = BTreeMap::new();
    let mut private = BTreeMap::new();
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
        if let Some(blob) = entry.private.get(&me_text) {
            let b = seal::binding(FORMAT_DIRECT, &id, &Aud::Private(me.fp), None, &slot);
            let plain = seal::open_direct(&ident, &b, &b64d(blob))
                .map_err(|e| format!("secret {} {e}: {}", show(name), check::TAMPERED))?
                .ok_or_else(|| {
                    format!(
                        "your private value of {} is not sealed to your key: {}",
                        show(name),
                        check::TAMPERED
                    )
                })?;
            private.insert(name.clone(), text(name, plain)?);
        }
    }

    let mut warnings = Vec::new();
    if let Some(vk) = v.body.bindings.get(&me_text)
        && b64d(vk) != me.verifying_key
    {
        warnings.push(format!(
            "this vault pairs your key with a signing key that is not yours (signer {}). Your next save replaces it with your own; machines that pinned the other pair will refuse your saves",
            crate::pq::signer_fingerprint(&b64d(vk))
        ));
    }

    let opened = Opened {
        file: v,
        header: h,
        meta,
        groups,
        keys,
        values,
        grouped,
        private,
        warnings,
    };
    record_load(path, &opened, me, records.as_ref(), &place);
    Ok(opened)
}

/// Record a current keyed load in the trust file: this member's own pair,
/// the vault's epochs and the mark of a branch that has one (outside git,
/// the overall mark). A load never gives a branch its first mark, and a
/// load on a detached HEAD, on a branch never accepted here or on a machine
/// with no trust records is history and records nothing. Skipped too when
/// nothing would change, and when the records cannot be written (a read
/// never refuses because it cannot write). It decides nothing: every
/// refusal came before it.
fn record_load(path: &Path, o: &Opened, me: &Member, records: Option<&PqTrust>, place: &Place) {
    let Some(r) = records else {
        return;
    };
    let current = match place {
        Place::NotARepo => true,
        Place::Branch(b) => r.branches.contains_key(b),
        Place::Detached => false,
    };
    if !current {
        return;
    }
    let epochs = epoch_records(&o.file.body.envelopes, &o.header.shared, &o.groups);
    let fork = o.file.fork_fingerprint();
    let generation = o.file.body.generation;
    let mark = match place {
        Place::Branch(b) => r.branches.get(b).copied().unwrap_or(0),
        _ => r.generation,
    };
    let unchanged = r.pair_of(&fp_text(&me.fp)).is_some()
        && epochs.iter().all(|e| r.epochs.contains(e))
        && r.generation >= generation
        && mark >= generation;
    if unchanged || pqtrust::write_guard(&path.to_string_lossy()).is_err() {
        return;
    }
    let result = pqtrust::update(
        &path.to_string_lossy(),
        &o.file.body.vault_id,
        "load",
        |txn| {
            check_epochs(txn, &epochs)?;
            accept(txn, me, &o.header, &epochs, generation, place, &fork, false)
        },
    );
    if let Err(e) = result {
        eprintln!("warn could not record this load in the trust file: {e}");
    }
}

/// The facts an accepted vault leaves in the trust file: this member's own
/// pair, the epochs, the overall mark and, outside git, its fork
/// fingerprint, and on a branch its mark and fork fingerprint. Only `own`
/// (an own save, `murk init`, `murk trust`) gives a branch its first mark.
#[allow(clippy::too_many_arguments)]
fn accept(
    r: &mut PqTrust,
    me: &Member,
    h: &check::Header,
    epochs: &[EpochRecord],
    generation: u64,
    place: &Place,
    fork: &str,
    own: bool,
) -> Result<(), String> {
    let mine = fp_text(&me.fp);
    r.record_pair(&mine, &me.signer_fp().to_string(), None)?;
    r.trusted.insert(mine.clone());
    r.ever_trusted.insert(mine);
    for e in epochs {
        if !r.epochs.contains(e) {
            r.epochs.push(e.clone());
        }
    }
    if generation >= r.generation {
        r.generation = generation;
        r.head = fork.to_string();
    }
    if let Place::Branch(b) = place
        && (own || r.branches.contains_key(b))
    {
        let mark = r.branches.entry(b.clone()).or_insert(0);
        if generation >= *mark {
            *mark = generation;
            r.branch_heads.insert(b.clone(), fork.to_string());
            r.members_at_mark
                .insert(b.clone(), h.shared.iter().map(fp_text).collect());
        }
    }
    Ok(())
}

/// What a save changes: the new values and schema, against an [`Opened`].
pub struct Changes {
    pub values: BTreeMap<String, Zeroizing<String>>,
    pub grouped: BTreeMap<String, BTreeMap<String, Zeroizing<String>>>,
    pub private: BTreeMap<String, Zeroizing<String>>,
    pub schema: BTreeMap<String, SchemaEntry>,
    /// Keys deleted with every value, other recipients' included.
    pub removed: BTreeSet<String>,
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

fn prune_grants(o: &Opened, changes: &Changes) -> Result<Pruned, String> {
    let id = o.file.vault_id();
    let now = crate::time::UtcTime::now();
    let mut p = Pruned {
        meta: o.meta.clone(),
        agents: o.file.body.agents.clone(),
        recipients: o.file.body.recipients.clone(),
        owed: Vec::new(),
    };
    for (name, g) in &o.meta.grants {
        let expired = crate::time::UtcTime::parse(&g.expires_at).is_none_or(|e| e <= now);
        let kept: Vec<String> = g
            .scope
            .iter()
            .filter(|k| changes.values.contains_key(*k))
            .cloned()
            .collect();
        let gfp = fp_of(&g.pubkey);
        if expired || kept.is_empty() {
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
            if expired {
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
    Ok(p)
}

/// Build the next revision of `o` with `changes`, signed by `me`, at
/// `generation`, and its meta. Every ciphertext whose value did not change
/// is kept byte for byte; changed values are sealed again under their
/// audience's current key; a grant's copy of a changed shared value is
/// sealed again to the grant alone; grants are pruned ([`prune_grants`]).
#[allow(clippy::too_many_lines)] // one step per kind of ciphertext a secret holds
fn next_revision(
    o: &Opened,
    me: &Member,
    changes: &Changes,
    bindings: BTreeMap<String, String>,
    generation: u64,
) -> Result<(Vault4, Meta4), String> {
    let id = o.file.vault_id();
    let me_text = fp_text(&me.fp);
    let old = &o.file.body;
    let pruned = prune_grants(o, changes)?;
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
            Some(v) if o.values.get(name) == Some(v) => {
                entry.shared = before.map(|b| b.shared.clone()).unwrap_or_default();
            }
            Some(v) => {
                entry.shared = STANDARD.encode(o.keys[&Aud::Shared].seal(&id, &slot, v.as_bytes()));
            }
            None => {}
        }
        // Groups this member cannot read are carried as they were.
        if let Some(b) = before {
            for (g, blob) in &b.grouped {
                if !o.keys.contains_key(&Aud::Group(g.clone())) {
                    entry.grouped.insert(g.clone(), blob.clone());
                }
            }
        }
        for (g, v) in changes.grouped.get(name).into_iter().flatten() {
            let key = o
                .keys
                .get(&Aud::Group(g.clone()))
                .ok_or_else(|| format!("you are not a member of group {}", show(g)))?;
            let unchanged = o.grouped.get(name).and_then(|m| m.get(g)) == Some(v);
            let blob = match before.and_then(|b| b.grouped.get(g)) {
                Some(blob) if unchanged => blob.clone(),
                _ => STANDARD.encode(key.seal(&id, &slot, v.as_bytes())),
            };
            entry.grouped.insert(g.clone(), blob);
        }
        // Other recipients' private values are carried byte for byte.
        if let Some(b) = before {
            for (k, blob) in &b.private {
                if *k != me_text && !o.header.grants.contains(&fp_of(k)) {
                    entry.private.insert(k.clone(), blob.clone());
                }
            }
        }
        if let Some(v) = changes.private.get(name) {
            let blob = match before.and_then(|b| b.private.get(&me_text)) {
                Some(blob) if o.private.get(name) == Some(v) => blob.clone(),
                _ => {
                    let b = seal::binding(FORMAT_DIRECT, &id, &Aud::Private(me.fp), None, &slot);
                    STANDARD.encode(seal::direct_seal(&me.recipient, &b, v.as_bytes())?)
                }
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
                    let to = o.header.recipient(&gfp).expect("a grant is a recipient");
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
    for (k, e) in &mut schema {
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

    let meta = if pruned.meta == o.meta {
        old.meta.clone()
    } else {
        let json = serde_json::to_vec(&pruned.meta).map_err(|e| format!("internal error: {e}"))?;
        STANDARD.encode(o.keys[&Aud::Shared].seal(&id, &Slot::Meta, &json))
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
        policy: old.policy.clone(),
        envelopes: old.envelopes.clone(),
        agents: pruned.agents,
        secrets,
        meta,
    };
    let mut next = Vault4 { body, sig: None };
    next.sign(&me.recipient_fp(), &me.seed.signing_key())?;
    Ok((next, pruned.meta))
}

/// The checks before anything is published: the new file reads back by the
/// strict reader and passes every load-time check (the stanza rule of every
/// age file with its audience's count included), and fits the write limit.
fn check_publish(next: &Vault4, meta: &Meta4) -> Result<Vec<u8>, String> {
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

fn snapshot(path: &Path, vault_id: &str) -> Result<Token, String> {
    let records = pqtrust::read(&path.to_string_lossy(), vault_id)?;
    let file = read_target(path)?;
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
/// there, and only then is the staged file renamed into place; the
/// trust-file replace and the marker follow. Every refusal comes before the
/// rename, and the staged file is deleted with it.
fn publish_locked<F, G>(
    path: &Path,
    vault_id: &str,
    point: &str,
    create_new: bool,
    mut prepare: F,
) -> Result<(), String>
where
    F: FnMut(&Token) -> Result<(Vec<u8>, G), String>,
    G: FnOnce(&mut pqtrust::Txn) -> Result<(), String>,
{
    let path_str = path.to_string_lossy();
    for attempt in 1..=ATTEMPTS {
        if attempt > 1 {
            let cap = (25u64 << (attempt - 2).min(4)).min(400);
            std::thread::sleep(std::time::Duration::from_millis(rand::random_range(
                0..=cap,
            )));
        }
        let token = snapshot(path, vault_id)?;
        let (bytes, under_lock) = prepare(&token)?;
        let staged = stage(path, &bytes)?;
        let result = pqtrust::update(&path_str, vault_id, point, |txn| {
            if read_target(path)? != token.file {
                return Err(changed_on_disk(path));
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
            under_lock(txn)?;
            staged.rename_into_place(path, create_new)
        });
        match result {
            Err(e) if e == RETRY => {}
            other => return other,
        }
    }
    Err(format!(
        "nothing was written: the trust state for {} changed {ATTEMPTS} times while murk was saving, because other murk processes on this machine (for example in other worktrees of this repository) were saving at the same time. Running the command again is safe.",
        path.display()
    ))
}

/// The registry a save by `me` writes: the pairs this machine confirmed
/// independently whose key bytes the loaded vault holds, plus `me`'s own.
fn published_bindings(o: &Opened, me: &Member, r: Option<&PqTrust>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, vk) in &o.file.body.bindings {
        let fp = fp_of(k);
        if fp == me.fp || !o.header.shared.contains(&fp) {
            continue;
        }
        let signer = crate::pq::signer_fingerprint(&b64d(vk)).to_string();
        if r.and_then(|r| r.pair_of(k))
            .is_some_and(|p| p.added_by.is_none() && p.signer == signer)
            && !r.is_some_and(|r| r.is_removed(k))
        {
            out.insert(k.clone(), vk.clone());
        }
    }
    out.insert(fp_text(&me.fp), STANDARD.encode(&me.verifying_key));
    out
}

/// Save `changes` to the vault `o` was opened from, as `me`, in the steps
/// of [`publish_locked`]: every trust decision (the vault at the path still
/// the one `o` was opened from, its signer, `me`'s membership, recorded
/// removals, the rollback mark, the epochs) is made on the snapshot, the
/// next revision is built, signed and staged without the pin lock, and
/// under it the decisions are made again on the records held there before
/// the rename. A revoke or acceptance recorded at any point since the load
/// is seen. The caller holds the vault lock.
pub fn save(path: &Path, o: &Opened, me: &Member, changes: &Changes) -> Result<(), String> {
    save_with(path, o, me, changes, || {})
}

/// [`save`], running `before_lock` after each attempt has signed and before
/// it stages and takes the pin lock. For tests of what lands in between.
#[doc(hidden)]
pub fn save_with(
    path: &Path,
    o: &Opened,
    me: &Member,
    changes: &Changes,
    mut before_lock: impl FnMut(),
) -> Result<(), String> {
    let old_epochs = epoch_records(&o.file.body.envelopes, &o.header.shared, &o.groups);
    publish_locked(path, &o.file.body.vault_id, "pq-json", false, |token| {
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
        let generation = o
            .file
            .body
            .generation
            .max(records.map_or(0, |r| r.generation))
            + 1;
        if generation > json::MAX_UINT {
            return Err("this vault's counter is at its limit; it can no longer be saved on this machine. Make a new vault with `murk init --pq`".into());
        }
        let bindings = published_bindings(o, me, records);
        let (next, meta) = next_revision(o, me, changes, bindings, generation)?;
        let bytes = check_publish(&next, &meta)?;
        let epochs = epoch_records(&next.body.envelopes, &o.header.shared, &o.groups);
        if let Some(r) = records {
            check_epochs(r, &old_epochs)?;
            check_epochs(r, &epochs)?;
        }
        let fork = next.fork_fingerprint();
        let old_epochs = old_epochs.clone();
        before_lock();
        Ok((bytes, move |txn: &mut pqtrust::Txn| {
            judge(
                &o.file,
                &o.header,
                me,
                (!txn.is_fresh()).then_some(&**txn),
                &place,
                path,
            )?;
            check_epochs(txn, &old_epochs)?;
            check_epochs(txn, &epochs)?;
            if generation <= txn.generation {
                return Err(RETRY.into());
            }
            accept(txn, me, &o.header, &epochs, generation, &place, &fork, true)
        }))
    })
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
    refuse_trusted_signers(path)?;
    let (v, meta) = new_vault(me, name, vault_name, repo_url())?;
    let bytes = check_publish(&v, &meta)?;
    let h = check::header(&v)?;
    let epochs = epoch_records(&v.body.envelopes, &h.shared, &check::Groups::new());
    let fork = v.fork_fingerprint();
    publish_locked(path, &v.body.vault_id, "trust", true, |token| {
        if token.file.is_some() {
            return Err(format!(
                "{} appeared while murk init was running; it was left unchanged",
                path.display()
            ));
        }
        let place = token.place.clone();
        let (h, epochs, fork) = (&h, &epochs, &fork);
        Ok((bytes.clone(), move |txn: &mut pqtrust::Txn| {
            accept(txn, me, h, epochs, 1, &place, fork, true)
        }))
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
        let b = seal::binding(
            FORMAT_DIRECT,
            &id,
            &Aud::Private(me.fp),
            None,
            &Slot::Secret("MINE"),
        );
        let mine = STANDARD.encode(seal::direct_seal(&me.recipient, &b, b"mine").unwrap());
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

    /// A save keeps every ciphertext it does not change, seals a changed
    /// value under the current epoch, and the result passes every check.
    #[test]
    fn the_next_revision_keeps_unchanged_ciphertexts() {
        let (me, v, meta) = fixture();
        let h = check::header(&v).unwrap();
        let groups = check::meta(&v, &h, &meta).unwrap();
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
        let o = Opened {
            values: BTreeMap::from([("DB".into(), Zeroizing::new("db-1".to_string()))]),
            private: BTreeMap::from([("MINE".into(), Zeroizing::new("mine".to_string()))]),
            grouped: BTreeMap::new(),
            keys: BTreeMap::from([(Aud::Shared, shared)]),
            file: v.clone(),
            header: h,
            meta: meta.clone(),
            groups,
            warnings: Vec::new(),
        };
        let mut c = Changes::of(&o);
        c.values.insert("NEW".into(), Zeroizing::new("n".into()));
        let bindings = v.body.bindings.clone();
        let (next, _) = next_revision(&o, &me, &c, bindings.clone(), 2).unwrap();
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
        let (next, _) = next_revision(&o, &me, &c, bindings, 3).unwrap();
        assert!(!next.body.secrets.contains_key("DB"));
        check_publish(&next, &meta).unwrap();
    }
}
