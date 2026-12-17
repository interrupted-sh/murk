// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Handover statements and the handover record (SPEC.md, Moving a 3.x vault
//! to 4.0, M3).
//!
//! A member of a 3.x vault hands over from their legacy key L to a
//! post-quantum key P with a statement that both keys sign. The statement
//! lives in the 3.x meta under `migration.handovers`. It counts only when it
//! is current on the judging machine: the machine's handover record,
//! `pq-<vault id>.handovers` in the pin directory, holds every statement,
//! removal and re-add of L that this release recorded there, and what the
//! record covers of each 3.x pin of the id. Every write of a 3.x pin by this
//! release updates the record first, under the lock of the vault id
//! ([`on_pin_write`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pins::TrustPin;
use crate::pq::{self, PqVerifyingKey, SignatureContext};
use crate::types::{self, StoredHandover};

/// The statement's tag, and the ML-DSA-44 context string of `new_sig`.
pub const TAG: &str = "murk.handover.v1";

/// The one scheme this release writes and reads: an Ed25519 legacy
/// verifying key and an ML-DSA-44 new one.
pub const SCHEME: &str = "ed25519-mldsa44.v1";

/// The largest handover record murk reads.
const RECORD_LIMIT: u64 = 16 << 20;

// ── The statement ──

/// The fields of a handover statement (SPEC.md, M3, The statement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub vault_id: [u8; 16],
    /// The legacy recipient as murk prints it.
    pub old_recipient: String,
    /// The 32-byte Ed25519 verifying key of the legacy key.
    pub old_vk: [u8; 32],
    /// The post-quantum recipient, as age prints it.
    pub new_recipient: String,
    /// The 1,312-byte ML-DSA-44 verifying key.
    pub new_vk: Vec<u8>,
    /// The 3.x generation of the save that publishes the statement.
    pub generation: u64,
}

fn put_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn take_prefixed<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], String> {
    let (len, after) = rest
        .split_at_checked(8)
        .ok_or("a length prefix is cut short")?;
    let n = u64::from_be_bytes(len.try_into().map_err(|_| "a length prefix is cut short")?);
    let n = usize::try_from(n).map_err(|_| "a field length is out of range")?;
    let (field, after) = after.split_at_checked(n).ok_or("a field is cut short")?;
    *rest = after;
    Ok(field)
}

/// A legacy recipient a statement may name: an age X25519 key or an
/// `ssh-ed25519` key, in the spelling murk prints. For an `ssh-ed25519`
/// key, its Ed25519 verifying key.
fn legacy_recipient(text: &str) -> Result<Option<[u8; 32]>, String> {
    if crate::recipients::canonical_recipient(text) != text {
        return Err(format!(
            "its old recipient {} is not in the form murk prints",
            crate::validate::show_key(text)
        ));
    }
    match crate::crypto::parse_recipient(text) {
        Ok(crate::crypto::MurkRecipient::Age(_)) => Ok(None),
        Ok(crate::crypto::MurkRecipient::Ssh(_)) if text.starts_with("ssh-ed25519 ") => {
            let vk = crate::signing::ed25519_verifying_key_b64_from_ssh_recipient(text)?;
            let bytes = BASE64.decode(vk).map_err(|e| e.to_string())?;
            Ok(Some(bytes.try_into().map_err(|_| "not a 32-byte key")?))
        }
        _ => Err(format!(
            "its old recipient {} is not a key that can sign",
            crate::validate::show_key(text)
        )),
    }
}

impl Statement {
    /// The statement's bytes (SPEC.md, M3, The statement).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TAG.len() + 1 + 16 + 5 * 8 + 2_048 + 64);
        out.extend_from_slice(TAG.as_bytes());
        out.push(0);
        out.extend_from_slice(&self.vault_id);
        put_prefixed(&mut out, SCHEME.as_bytes());
        put_prefixed(&mut out, self.old_recipient.as_bytes());
        put_prefixed(&mut out, &self.old_vk);
        put_prefixed(&mut out, self.new_recipient.as_bytes());
        put_prefixed(&mut out, &self.new_vk);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out
    }

    /// Parse a statement and refuse it unless every field is canonical: a
    /// scheme other than [`SCHEME`] is "written by a newer murk"; a recipient
    /// not in the form murk (or age) prints, a verifying key that is not a
    /// key of its kind, or bytes after the generation are refused.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let mut rest = bytes
            .strip_prefix(TAG.as_bytes())
            .and_then(|r| r.strip_prefix(&[0u8]))
            .ok_or("it does not start with the tag murk.handover.v1")?;
        let (id, after) = rest
            .split_at_checked(16)
            .ok_or("its vault id is cut short")?;
        rest = after;
        let scheme = take_prefixed(&mut rest)?;
        if scheme != SCHEME.as_bytes() {
            return Err(format!(
                "its scheme {} was written by a newer murk",
                crate::validate::show(&String::from_utf8_lossy(scheme))
            ));
        }
        let old_recipient = std::str::from_utf8(take_prefixed(&mut rest)?)
            .map_err(|_| "its old recipient is not UTF-8")?
            .to_string();
        let old_vk: [u8; 32] = take_prefixed(&mut rest)?
            .try_into()
            .map_err(|_| "its old verifying key is not 32 bytes")?;
        crate::signing::checked_verifying_key(&old_vk)
            .map_err(|e| format!("its old verifying key is refused: {e}"))?;
        if let Some(in_recipient) = legacy_recipient(&old_recipient)?
            && in_recipient != old_vk
        {
            return Err("its old verifying key is not the key of its ssh-ed25519 recipient".into());
        }
        let new_recipient = std::str::from_utf8(take_prefixed(&mut rest)?)
            .map_err(|_| "its new recipient is not UTF-8")?
            .to_string();
        let parsed: age::pq::Recipient = new_recipient
            .parse()
            .map_err(|_| "its new recipient is not a post-quantum recipient")?;
        if parsed.to_string() != new_recipient {
            return Err("its new recipient is not in the form age prints".into());
        }
        let new_vk = take_prefixed(&mut rest)?.to_vec();
        if new_vk.len() != PqVerifyingKey::LEN || PqVerifyingKey::from_bytes(&new_vk).is_none() {
            return Err("its new verifying key is not a 1,312-byte ML-DSA-44 key".into());
        }
        let generation: [u8; 8] = rest
            .try_into()
            .map_err(|_| "its generation is not the last 8 bytes")?;
        Ok(Self {
            vault_id: id.try_into().map_err(|_| "its vault id is cut short")?,
            old_recipient,
            old_vk,
            new_recipient,
            new_vk,
            generation: u64::from_be_bytes(generation),
        })
    }
}

/// A statement whose fields and both signatures verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handover {
    pub statement: Statement,
    /// The SHA-256 of the statement's bytes, which the handover record keeps.
    pub digest: [u8; 32],
    pub new_fp: pq::Fingerprint,
    pub signer_fp: pq::Fingerprint,
}

impl Handover {
    pub fn old(&self) -> &str {
        &self.statement.old_recipient
    }

    pub fn generation(&self) -> u64 {
        self.statement.generation
    }

    /// The legacy verifying key, base64 as the pin keeps it.
    pub fn old_vk_b64(&self) -> String {
        BASE64.encode(self.statement.old_vk)
    }

    pub fn digest_hex(&self) -> String {
        hex(&self.digest)
    }
}

/// Make and sign the statement that hands `saver`'s legacy key over to the
/// post-quantum key `seed`, published by the save numbered `generation` of
/// vault `vault_id` (32 hex). Errors when `saver` cannot sign.
pub fn sign(
    vault_id: &str,
    generation: u64,
    saver: &crate::crypto::MurkIdentity,
    seed: &pq::MemberSeed,
) -> Result<StoredHandover, String> {
    let id = id_bytes(vault_id).ok_or("the vault has no vault id a post-quantum vault can keep")?;
    let old_key = saver.signing_key().ok_or("your key cannot sign")?;
    let old_vk: [u8; 32] = BASE64
        .decode(old_key.verifying_key())
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "the legacy verifying key is not 32 bytes")?;
    let old_recipient =
        crate::recipients::canonical_recipient(&saver.pubkey_string().map_err(|e| e.to_string())?)
            .into_owned();
    let new_key = seed.signing_key();
    let statement = Statement {
        vault_id: id,
        old_recipient,
        old_vk,
        new_recipient: seed.recipient().to_string(),
        new_vk: new_key.verifying_key().to_bytes(),
        generation,
    }
    .encode();
    let new_sig = new_key.sign(SignatureContext::HANDOVER, &statement)?;
    Ok(StoredHandover {
        old_sig: old_key.sign(&statement),
        new_sig: BASE64.encode(new_sig),
        statement: BASE64.encode(&statement),
    })
}

/// Verify the statement stored under `key` in the meta of vault `vault_id`
/// (32 hex): its fields ([`Statement::parse`]), that it names this vault and
/// `key`, `new_sig` under its new verifying key with the context
/// [`TAG`], and `old_sig` under its old verifying key.
pub fn verify(stored: &StoredHandover, key: &str, vault_id: &str) -> Result<Handover, String> {
    let decode = |field: &str, what: &str| {
        BASE64
            .decode(field)
            .map_err(|_| format!("its {what} is not base64"))
    };
    let bytes = decode(&stored.statement, "statement")?;
    let statement = Statement::parse(&bytes)?;
    if Some(statement.vault_id) != id_bytes(vault_id) {
        return Err("it names another vault id".into());
    }
    if statement.old_recipient != key {
        return Err("it is stored under another legacy key than it hands over".into());
    }
    let new_sig = decode(&stored.new_sig, "new signature")?;
    let new_vk = PqVerifyingKey::from_bytes(&statement.new_vk)
        .ok_or("its new verifying key is not an ML-DSA-44 key")?;
    if !new_vk.verify(SignatureContext::HANDOVER, &bytes, &new_sig) {
        return Err("the post-quantum key's signature does not verify".into());
    }
    if !crate::signing::verify(&BASE64.encode(statement.old_vk), &stored.old_sig, &bytes) {
        return Err("the legacy key's signature does not verify".into());
    }
    let recipient: age::pq::Recipient = statement
        .new_recipient
        .parse()
        .map_err(|_| "its new recipient is not a post-quantum recipient")?;
    Ok(Handover {
        digest: Sha256::digest(&bytes).into(),
        new_fp: pq::recipient_fingerprint(&recipient),
        signer_fp: new_vk.fingerprint(),
        statement,
    })
}

/// The 16 bytes of a vault id of 32 lowercase hex characters.
fn id_bytes(id: &str) -> Option<[u8; 16]> {
    if !crate::pqtrust::names_files(id) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&id[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

// ── The handover record ──

/// The handover record, `pq-<vault id>.handovers` (SPEC.md, Encodings),
/// read by the strict grammar.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub v: u64,
    pub vault_id: String,
    pub keys: BTreeMap<String, KeyRecord>,
    pub covered: BTreeMap<String, Covered>,
    pub incomplete: Vec<Gap>,
}

/// What the record holds for one legacy key.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub statements: Vec<Seen>,
    pub removed: Vec<u64>,
    pub readded: Vec<u64>,
}

/// A statement a recording accepted: its digest and generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    pub sha256: String,
    pub generation: u64,
}

/// What the record covers of one 3.x pin: its mark, its fork fingerprint
/// and the SHA-256 of the pin file's bytes followed by its sidecar's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Covered {
    pub generation: u64,
    pub fork: String,
    pub state_sha256: String,
}

/// A gap: a pin found past its `covered` entry, with the generation it was
/// found at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    pub pin: String,
    pub generation: u64,
}

impl Record {
    fn new(id: &str) -> Self {
        Self {
            v: 1,
            vault_id: id.to_string(),
            ..Self::default()
        }
    }

    /// Check what serde cannot: the version, the id, and the form of every
    /// digest, fingerprint and pin file name.
    fn check(&self, id: &str) -> Result<(), String> {
        let lower_hex = |s: &str, n: usize| {
            s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        if self.v != 1 {
            return Err(format!("v: {} is not 1", self.v));
        }
        if self.vault_id != id {
            return Err("it names another vault id".into());
        }
        for (key, k) in &self.keys {
            if crate::recipients::canonical_recipient(key) != key.as_str() {
                return Err("a legacy key is not in the form murk prints".into());
            }
            if k.statements.iter().any(|s| !lower_hex(&s.sha256, 64)) {
                return Err("a statement digest is not 64 hex characters".into());
            }
        }
        for (pin, c) in &self.covered {
            if !is_pin_name(pin) {
                return Err(format!(
                    "{} is not a pin file name",
                    crate::validate::show(pin)
                ));
            }
            if !(c.fork.is_empty() || lower_hex(&c.fork, 32)) || !lower_hex(&c.state_sha256, 64) {
                return Err("a covered entry is not in its form".into());
            }
        }
        if self.incomplete.iter().any(|g| !is_pin_name(&g.pin)) {
            return Err("an incomplete entry does not name a pin file".into());
        }
        Ok(())
    }

    fn add_gap(&mut self, pin: &str, generation: u64) {
        let gap = Gap {
            pin: pin.to_string(),
            generation,
        };
        if !self.incomplete.contains(&gap) {
            self.incomplete.push(gap);
        }
    }
}

/// `<16 hex>.json`: the name of a 3.x pin file.
fn is_pin_name(name: &str) -> bool {
    name.strip_suffix(".json")
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The handover record of vault id `id`: `pq-<id>.handovers`.
pub fn record_file(id: &str) -> Option<PathBuf> {
    crate::pqtrust::trust_file(id).map(|p| p.with_extension("handovers"))
}

/// The record as this machine holds it.
#[derive(Clone, Debug)]
pub enum RecordState {
    Missing,
    Valid(Record),
    /// The file exists and does not read: it is kept as it is, and every
    /// statement is judged not covered.
    Unreadable(String),
}

/// Read the handover record of `id` by the strict grammar.
pub fn read_record(id: &str) -> RecordState {
    let Some(path) = record_file(id) else {
        return RecordState::Missing;
    };
    match crate::pqtrust::read_regular(&path, RECORD_LIMIT) {
        Ok(None) => RecordState::Missing,
        Ok(Some(bytes)) => match serde_json::from_slice::<Record>(&bytes)
            .map_err(|e| e.to_string())
            .and_then(|r| r.check(id).map(|()| r))
        {
            Ok(r) => RecordState::Valid(r),
            Err(e) => RecordState::Unreadable(format!("{}: {e}", path.display())),
        },
        Err(e) => RecordState::Unreadable(format!("cannot read {}: {e}", path.display())),
    }
}

// ── The 3.x pins of an id ──

/// One 3.x pin of the id on this machine, as it is on disk.
struct PinState {
    name: String,
    /// The pin's overall mark; `None` for a pin that does not parse.
    generation: Option<u64>,
    fork: String,
    state: [u8; 32],
}

/// The SHA-256 of a pin file's bytes followed by its sidecar's.
fn state_of(pin: &[u8], sidecar: Option<&[u8]>) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(pin);
    if let Some(s) = sidecar {
        h.update(s);
    }
    h.finalize().into()
}

/// Every 3.x pin in the pin directory that records vault id `id`, or that
/// does not parse and names it.
fn pins_of(id: &str) -> Vec<PinState> {
    let Some(dir) = crate::pins::pin_dir() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_pin_name(&name) {
            continue;
        }
        let path = dir.join(&name);
        let Ok(Some(bytes)) = crate::pqtrust::read_regular(&path, RECORD_LIMIT) else {
            continue;
        };
        let parsed = serde_json::from_slice::<TrustPin>(&bytes).ok();
        let names_id = match &parsed {
            Some(p) => p.vault_id == id,
            None => bytes.windows(id.len()).any(|w| w == id.as_bytes()),
        };
        if !names_id {
            continue;
        }
        let sidecar = crate::pqtrust::read_regular(&crate::pins::sidecar_path(&path), RECORD_LIMIT)
            .ok()
            .flatten();
        out.push(PinState {
            name,
            generation: parsed.as_ref().map(|p| p.generation),
            fork: parsed.map(|p| p.head).unwrap_or_default(),
            state: state_of(&bytes, sidecar.as_deref()),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// The state of every pin of an id, by pin file name: what a reader of the
/// pins records, so that a publish can see a pin that changed, appeared or
/// went since ([`pin_states_of`]).
pub type PinStates = BTreeMap<String, [u8; 32]>;

/// The state of the handover record of an id: what a judgement of a move
/// read of it, so that a publish can see a recording that changed it since
/// ([`record_mark_of`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RecordMark {
    /// There is no record.
    #[default]
    Missing,
    /// The file exists and cannot be read at all.
    Unreadable,
    /// The SHA-256 of the file's bytes, which [`read_record`] judges.
    Bytes([u8; 32]),
}

/// The state of the handover record of `id` now. A judge that reads the
/// record takes this first, so a recording that changes the record between
/// the two differs from it at a publish.
pub(crate) fn record_mark_of(id: &str) -> RecordMark {
    let Some(path) = record_file(id) else {
        return RecordMark::Missing;
    };
    match crate::pqtrust::read_regular(&path, RECORD_LIMIT) {
        Ok(None) => RecordMark::Missing,
        Ok(Some(bytes)) => RecordMark::Bytes(Sha256::digest(&bytes).into()),
        Err(_) => RecordMark::Unreadable,
    }
}

/// What a save that stages for a move decided by (SPEC.md, M4, Which 3.x
/// records judge a move): the state of every 3.x pin of the vault id and of
/// the handover record, as they were before the save read them
/// ([`crate::migration::records::MoveRecords::cover`]). The save publishes
/// only while both are unchanged under the lock set of the id
/// ([`crate::pins::Snapshot::cover`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cover {
    pub pins: PinStates,
    pub record: RecordMark,
}

impl Cover {
    /// The state of the pins and the record of `id` now.
    pub(crate) fn now(id: &str) -> Self {
        Self {
            pins: pin_states_of(id),
            record: record_mark_of(id),
        }
    }
}

/// The state of every 3.x pin of `id` now (see [`state_of`]): its file name
/// and the SHA-256 of the pin and its sidecar. A pin that cannot be read at
/// all is left out, as [`pins_of`] leaves it.
pub(crate) fn pin_states_of(id: &str) -> PinStates {
    pins_of(id).into_iter().map(|p| (p.name, p.state)).collect()
}

/// The refusal for a pin of the id that does not read (SPEC.md, M14, Hard
/// refusals): the move cannot be checked against this machine's records.
fn unreadable_pin(id: &str, file: &str) -> String {
    format!(
        "the move cannot be checked against this machine's records for vault {id}: {file} does not read. Repair or restore it. Nothing was changed"
    )
}

/// Every 3.x pin in the pin directory that records vault id `id`, with its
/// sidecar, by file name: what "Which 3.x records judge a move" reads. A pin
/// that does not parse but names the id, or whose sidecar does not parse, is
/// an error for the id, never a missing record. Takes no lock: each file is
/// replaced by an atomic rename.
pub(crate) fn read_pins_of(id: &str) -> Result<Vec<(String, TrustPin)>, String> {
    let Some(dir) = crate::pins::pin_dir() else {
        return Ok(Vec::new());
    };
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", dir.display())),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_pin_name(&name) {
            continue;
        }
        let path = dir.join(&name);
        // A pin that cannot be read at all shows nothing of its id.
        let Ok(Some(bytes)) = crate::pqtrust::read_regular(&path, RECORD_LIMIT) else {
            continue;
        };
        match serde_json::from_slice::<TrustPin>(&bytes) {
            Ok(p) if p.vault_id != id => {}
            Ok(_) => {
                let pin =
                    crate::pins::read_pin_file(&path).map_err(|_| unreadable_pin(id, &name))?;
                out.push((name, pin));
            }
            Err(_) if bytes.windows(id.len()).any(|w| w == id.as_bytes()) => {
                return Err(unreadable_pin(id, &name));
            }
            Err(_) => {}
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

// ── Recording ──

/// What a recording observed of the vault it recorded.
#[derive(Clone, Debug)]
pub struct Observation {
    /// Whether the recording took the vault as current: a current load, an
    /// own save or `murk trust`. A history load adds nothing to the record.
    pub current: bool,
    /// The vault's generation.
    pub generation: u64,
    /// The vault's non-grant recipients, canonical.
    pub members: BTreeSet<String>,
    /// The handover statements of its authenticated meta.
    pub handovers: Option<types::Migration>,
}

impl Observation {
    /// What a recording of `vault`, read with the state `murk`, observes.
    pub fn of(vault: &types::Vault, murk: &types::Murk, current: bool) -> Self {
        Self {
            current,
            generation: vault.generation,
            members: members(vault, murk),
            handovers: murk.migration.clone(),
        }
    }
}

/// The non-grant recipients of `vault`, canonical.
pub fn members(vault: &types::Vault, murk: &types::Murk) -> BTreeSet<String> {
    members_without(vault, &murk.grants)
}

/// The recipients of `vault` that `grants` do not name, canonical.
pub fn members_without(
    vault: &types::Vault,
    grants: &BTreeMap<String, types::GrantEntry>,
) -> BTreeSet<String> {
    let grants: BTreeSet<String> = grants
        .values()
        .map(|g| crate::recipients::canonical_recipient(&g.pubkey).into_owned())
        .collect();
    vault
        .recipients
        .iter()
        .map(|r| crate::recipients::canonical_recipient(r).into_owned())
        .filter(|r| !grants.contains(r))
        .collect()
}

/// One write of a 3.x pin, as [`on_pin_write`] sees it.
pub(crate) struct PinWrite<'a> {
    /// The vault id whose lock the writer holds.
    pub id: &'a str,
    pub pin_file: &'a Path,
    /// The pin as it is now, under the lock.
    pub before: Option<&'a TrustPin>,
    /// The pin about to be written, and the state its bytes will have.
    pub after: &'a TrustPin,
    pub after_state: [u8; 32],
    pub observed: Option<&'a Observation>,
}

/// Update the handover record before a 3.x pin write (SPEC.md, M3, The
/// record is serialized and fails closed). The caller holds the lock of the
/// vault id and the pin's lock. An error says why the record was not
/// written; the caller warns and goes on with the 3.x command.
pub(crate) fn on_pin_write(w: &PinWrite<'_>) -> Result<(), String> {
    update_record(w).map_err(|e| {
        format!(
            "the handover record of vault {} was not updated: {e}. A move to post-quantum keys will ask the members this recording saw to hand over again",
            w.id
        )
    })
}

fn update_record(w: &PinWrite<'_>) -> Result<(), String> {
    let path = record_file(w.id).ok_or("there is no pin directory")?;
    let (mut record, fresh) = match read_record(w.id) {
        RecordState::Missing => (Record::new(w.id), true),
        RecordState::Valid(r) => (r, false),
        RecordState::Unreadable(e) => return Err(format!("{e}. It is kept as it is")),
    };
    let this = w
        .pin_file
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| is_pin_name(n))
        .ok_or("the pin file has no pin file name")?
        .to_string();
    note_gaps(&mut record, &pins_of(w.id), fresh);
    observe(&mut record, w);
    record.covered.insert(
        this,
        Covered {
            generation: w.after.generation,
            fork: w.after.head.clone(),
            state_sha256: hex(&w.after_state),
        },
    );
    #[cfg(any(test, feature = "test-hooks"))]
    crate::pqtrust::pause("MURK_TEST_PAUSE_HANDOVER_RECORD");
    let mut bytes = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    crate::pins::write_pin_file(&path, &bytes)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// A gap stays (SPEC.md, M3): every pin in `pins` past its `covered` entry
/// in `record` is added to `incomplete` at the generation it was found at,
/// then covered as it is now, so the gap is noted once and never erased by
/// a later recording. A `fresh` record (none existed) covers no pin yet.
fn note_gaps(record: &mut Record, pins: &[PinState], fresh: bool) {
    for p in pins {
        let covered = !fresh
            && record
                .covered
                .get(&p.name)
                .is_some_and(|c| c.state_sha256 == hex(&p.state));
        if !covered {
            record.add_gap(&p.name, p.generation.unwrap_or(u64::MAX));
            record.covered.insert(
                p.name.clone(),
                Covered {
                    generation: p.generation.unwrap_or(0),
                    fork: p.fork.clone(),
                    state_sha256: hex(&p.state),
                },
            );
        }
    }
}

/// The pins in `pins` past their `covered` entry in `record` now, as gaps
/// at their generation: what a judgement adds to `incomplete`.
fn live_gaps(record: &Record, pins: Vec<PinState>) -> Vec<Gap> {
    pins.into_iter()
        .filter(|p| {
            record
                .covered
                .get(&p.name)
                .is_none_or(|c| c.state_sha256 != hex(&p.state))
        })
        .map(|p| Gap {
            pin: p.name,
            generation: p.generation.unwrap_or(u64::MAX),
        })
        .collect()
}

/// Add what this recording records: every removal and re-add of a key that
/// the pin write records (the pin's `removed` before and after), whatever
/// the recording, since the pin holds it from now on; and, from a recording
/// that took the vault as current, each statement it accepts. A history
/// load accepts no statement (SPEC.md, M3).
fn observe(record: &mut Record, w: &PinWrite<'_>) {
    let before = w.before.filter(|b| b.vault_id == w.id).map(|b| &b.removed);
    let empty = BTreeMap::new();
    let before = before.unwrap_or(&empty);
    let push = |list: &mut Vec<u64>, g: u64| {
        if !list.contains(&g) {
            list.push(g);
            list.sort_unstable();
        }
    };
    for (key, at) in &w.after.removed {
        if before.get(key) != Some(at) {
            push(
                &mut record.keys.entry(key.clone()).or_default().removed,
                *at,
            );
        }
    }
    let readded_at = w.observed.map_or(w.after.generation, |o| o.generation);
    for key in before.keys() {
        if !w.after.removed.contains_key(key) {
            push(
                &mut record.keys.entry(key.clone()).or_default().readded,
                readded_at,
            );
        }
    }
    let Some(o) = w.observed.filter(|o| o.current) else {
        return;
    };
    let Some(migration) = &o.handovers else {
        return;
    };
    for (key, stored) in &migration.handovers {
        let Ok(h) = verify(stored, key, w.id) else {
            continue;
        };
        // Accepted only from a member of the recorded vault, never dated
        // after the vault that carries it, and signed by the legacy key
        // this machine holds for it.
        if !held(&h, w.after) || h.generation() > o.generation || !o.members.contains(h.old()) {
            continue;
        }
        let seen = Seen {
            sha256: h.digest_hex(),
            generation: h.generation(),
        };
        let k = record.keys.entry(key.clone()).or_default();
        if !k.statements.contains(&seen) {
            k.statements.push(seen);
        }
    }
}

/// Whether this machine holds the legacy verifying key that `h` names for
/// its legacy key L: the key in L itself for an `ssh-ed25519` recipient,
/// else the key `pin` pins for L. Neither the statement nor the vault's
/// signer registry alone ever proves it (SPEC.md, M4, What a stager
/// proves).
fn held(h: &Handover, pin: &TrustPin) -> bool {
    h.old().starts_with("ssh-ed25519 ") || pin.signers.get(h.old()) == Some(&h.old_vk_b64())
}

/// Why a statement is unproven on this machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unproven {
    /// This machine holds no 3.x trust record at the path being judged.
    NoAnchor,
    /// The anchor holds no verifying key for the legacy key, or another one
    /// than the statement names.
    KeyNotHeld,
    /// The anchor holds the key only on a word that does not count: an adder
    /// who is not trusted, is removed, has no proven key of their own, or is
    /// not a member of every group that holds the key.
    NotBelieved,
}

/// Prove `h` on this machine as step 3 of M6 does (SPEC.md, M4, What a
/// stager proves), for its verifying key: `h.old_sig` verifies under the
/// verifying key the anchor of `records` holds for the legacy key (for an
/// `ssh-ed25519` key, the key in it), independently confirmed or counting by
/// the vouching rule with an adder who is a member of every group that holds
/// it. A key that the statement or the vault's registry alone supplies never
/// proves it. `groups` are the vault's groups (group → canonical members),
/// the groups that hold a key besides those the anchor and its deleted
/// groups record. The caller checks that the statement is current
/// ([`Judge::currency`]) and the cuts of `records` apart.
pub fn prove(
    h: &Handover,
    records: &crate::migration::records::MoveRecords,
    groups: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), Unproven> {
    // An `ssh-ed25519` key is its own verifying key, which `verify` already
    // compared with the statement's.
    if h.old().starts_with("ssh-ed25519 ") {
        return Ok(());
    }
    let anchor = records.anchor.as_ref().ok_or(Unproven::NoAnchor)?;
    if anchor.signers.get(h.old()) != Some(&h.old_vk_b64()) {
        return Err(Unproven::KeyNotHeld);
    }
    if anchor.believed_keys(groups).contains(h.old()) {
        Ok(())
    } else {
        Err(Unproven::NotBelieved)
    }
}

// ── Current, not merely valid ──

/// This machine's records of an id that judge whether a statement is
/// current: the handover record, and each 3.x pin past its `covered` entry
/// now.
pub struct Judge {
    id: String,
    record: RecordState,
    live: Vec<Gap>,
}

/// Why a valid statement is not current here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotCurrent {
    /// A newer statement, one of the same generation with other bytes, or a
    /// removal or re-add of the key, at this generation.
    Stale { at: u64 },
    /// The record does not cover what these 3.x records hold.
    Uncovered { files: Vec<String> },
    /// No recording on this machine accepted the statement: it was never
    /// tied to the legacy verifying key this machine holds for its key.
    Unproven,
    /// This machine holds no handover record for the vault id yet.
    NoRecord,
    /// The handover record does not read; murk keeps it as it is.
    Unreadable { file: String, error: String },
}

impl Judge {
    /// Read the records of `id` (without a lock: each file is replaced by an
    /// atomic rename).
    pub fn read(id: &str) -> Self {
        let record = read_record(id);
        let live = match &record {
            RecordState::Valid(r) => live_gaps(r, pins_of(id)),
            _ => Vec::new(),
        };
        Self {
            id: id.to_string(),
            record,
            live,
        }
    }

    /// What is wrong with the record itself, for `--status` to say once: it
    /// is missing, or it does not read.
    pub fn record_problem(&self) -> Option<String> {
        match &self.record {
            RecordState::Valid(_) => None,
            RecordState::Missing => Some(format!(
                "this machine holds no handover record for vault {} yet: load the vault here with this murk. Every machine of the team should load the vault with this murk before the first handover, or the members who handed over before its first load hand over again",
                self.id
            )),
            RecordState::Unreadable(e) => Some(format!(
                "this machine's handover record does not read ({}). murk keeps it as it is, and no statement counts here. Move {} aside; the next load starts a new record, and then every member hands over again with `murk circle migrate --replace`",
                crate::validate::show(e),
                record_file(&self.id)
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            )),
        }
    }

    /// The members of `members` whose statement a recording on this machine
    /// accepted at a generation up to `generation`, with no removal or
    /// re-add of the key at or above that generation since. A vault that
    /// holds none of them lost its statements to a save that dropped them
    /// (SPEC.md, M4, Older murk). Empty when the record is missing or does
    /// not read.
    pub fn accepted_for(&self, members: &BTreeSet<String>, generation: u64) -> Vec<String> {
        let RecordState::Valid(r) = &self.record else {
            return Vec::new();
        };
        members
            .iter()
            .filter(|key| {
                r.keys.get(*key).is_some_and(|k| {
                    let newest = k
                        .statements
                        .iter()
                        .map(|s| s.generation)
                        .filter(|g| *g <= generation)
                        .max();
                    newest.is_some_and(|g| !k.removed.iter().chain(&k.readded).any(|at| *at >= g))
                })
            })
            .cloned()
            .collect()
    }

    /// Whether a recording on this machine accepted `h`: tied it to the
    /// legacy verifying key this machine holds for its key (see `held`).
    pub fn proven(&self, h: &Handover) -> bool {
        matches!(&self.record, RecordState::Valid(r) if r
            .keys
            .get(h.old())
            .is_some_and(|k| k.statements.iter().any(|s| s.sha256 == h.digest_hex())))
    }

    /// Whether `h` is current here (SPEC.md, M3, Current, not merely valid,
    /// and A gap stays).
    pub fn currency(&self, h: &Handover) -> Result<(), NotCurrent> {
        self.currency_with(h, true)
    }

    /// [`Judge::currency`] for the migration judgement, which takes a statement
    /// no recording accepted as unproven (SPEC.md, M6, step 3) and judges its
    /// proof apart: only a statement the record shows stale, or past a gap,
    /// is not current.
    pub fn currency_unproven_ok(&self, h: &Handover) -> Result<(), NotCurrent> {
        self.currency_with(h, false)
    }

    fn currency_with(&self, h: &Handover, require_proof: bool) -> Result<(), NotCurrent> {
        let record = match &self.record {
            RecordState::Valid(r) => r,
            RecordState::Missing => return Err(NotCurrent::NoRecord),
            RecordState::Unreadable(error) => {
                return Err(NotCurrent::Unreadable {
                    file: record_file(&self.id)
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    error: error.clone(),
                });
            }
        };
        let g = h.generation();
        let key = record.keys.get(h.old());
        if let Some(k) = key {
            let newest_cut = k
                .removed
                .iter()
                .chain(&k.readded)
                .filter(|at| **at >= g)
                .max();
            let newer = k
                .statements
                .iter()
                .filter(|s| s.generation > g)
                .map(|s| s.generation)
                .max();
            if let Some(at) = newest_cut.copied().max(newer) {
                return Err(NotCurrent::Stale { at });
            }
            if k.statements
                .iter()
                .any(|s| s.generation == g && s.sha256 != h.digest_hex())
            {
                return Err(NotCurrent::Stale { at: g });
            }
        }
        // A gap covers the statement: the record cannot exclude a removal,
        // a re-add or a replacement behind it (M3, A gap stays), whoever
        // held its key. This is judged before the proof, so no pair a member
        // compares or gives stands in for it (M4, What a stager proves).
        let files: Vec<String> = record
            .incomplete
            .iter()
            .chain(&self.live)
            .filter(|gap| g <= gap.generation)
            .map(|gap| gap.pin.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !files.is_empty() {
            return Err(NotCurrent::Uncovered { files });
        }
        // Proven: a recording here accepted it under the legacy key this
        // machine holds for L (see `held`).
        if require_proof && !self.proven(h) {
            return Err(NotCurrent::Unproven);
        }
        Ok(())
    }
}

impl NotCurrent {
    /// The refusal for the statement `h` of `name` (SPEC.md, M3).
    pub fn message(&self, id: &str, h: &Handover, name: &str) -> String {
        let who = format!(
            "{} ({})",
            crate::validate::show_key(h.old()),
            crate::validate::show(name)
        );
        match self {
            Self::Stale { at } => format!(
                "the move hands {who} over with a statement from generation {}, but this machine saw a newer statement for it, a statement of the same generation, or its removal or re-add, at generation {at}: that statement is not current. Ask {} to hand over again with --replace",
                h.generation(),
                crate::validate::show(name)
            ),
            Self::Uncovered { files } => format!(
                "this machine's handover record for vault {id} does not cover what its 3.x records hold ({}). Ask {who} to hand over again with `murk circle migrate --replace`",
                files.join(", ")
            ),
            Self::Unproven => format!(
                "no recording on this machine tied the statement for {who} to the signing key this machine holds for them (the statement names legacy signing key {}), so it does not count here. A current load of the vault records a statement {} made; one {} did not make never counts. {} can hand over with `murk circle migrate`",
                crate::signing::fingerprint(&h.old_vk_b64()).unwrap_or_default(),
                crate::validate::show(name),
                crate::validate::show(name),
                crate::validate::show(name)
            ),
            Self::NoRecord => format!(
                "this machine holds no handover record for vault {id}: it has not recorded the vault with this murk yet, so no statement counts here. Load the vault here; a statement from before this machine's first load then counts only after {who} hands over again with `murk circle migrate --replace`"
            ),
            Self::Unreadable { file, error } => format!(
                "this machine's handover record {file} does not read ({}), so no statement counts here, and murk keeps the file as it is. Move the file aside; the next load starts a new record, and then every member hands over again with `murk circle migrate --replace`",
                crate::validate::show(error)
            ),
        }
    }
}

// ── Where each member stands ──

/// Where one member of a 3.x vault stands in the move, on this machine.
pub enum Standing {
    /// A current statement.
    HandedOver(Handover),
    /// A valid statement that is not current here.
    NotCurrent(Handover, NotCurrent),
    /// A statement that does not verify.
    Invalid(String),
    /// No statement, and a key that can sign.
    Missing,
    /// A legacy key that cannot sign: it takes no part.
    CannotSign,
}

/// Every member of `vault` (canonical recipient, display name) and where
/// they stand, by the records `judge` read.
pub fn standings(
    vault: &types::Vault,
    murk: &types::Murk,
    judge: &Judge,
) -> Vec<(String, String, Standing)> {
    let empty = BTreeMap::new();
    let handovers = murk.migration.as_ref().map_or(&empty, |m| &m.handovers);
    members(vault, murk)
        .into_iter()
        .map(|key| {
            let name = murk
                .recipients
                .iter()
                .find(|(k, _)| crate::recipients::same_recipient(k, &key))
                .map(|(_, n)| n.clone())
                .unwrap_or_default();
            let standing = match handovers.get(&key) {
                Some(stored) => match verify(stored, &key, &vault.vault_id) {
                    Err(e) => Standing::Invalid(e),
                    Ok(h) if h.generation() > vault.generation => Standing::Invalid(format!(
                        "it is dated generation {}, after this vault's {}",
                        h.generation(),
                        vault.generation
                    )),
                    Ok(h) => match judge.currency(&h) {
                        Ok(()) => Standing::HandedOver(h),
                        Err(n) => Standing::NotCurrent(h, n),
                    },
                },
                None if can_sign(&key) => Standing::Missing,
                None => Standing::CannotSign,
            };
            (key, name, standing)
        })
        .collect()
}

/// The notice a load by this release gives while the vault's move is under
/// way and the loading key has no current statement (SPEC.md, M12, A member
/// who has not handed over). `None` with no move, or for a member who
/// handed over.
pub fn move_notice(vault: &types::Vault, murk: &types::Murk) -> Option<String> {
    murk.migration.as_ref()?;
    let me = murk
        .loaded_by
        .as_deref()
        .map(|k| crate::recipients::canonical_recipient(k).into_owned())?;
    let all = standings(vault, murk, &Judge::read(&vault.vault_id));
    let handed_over = |s: &Standing| matches!(s, Standing::HandedOver(_));
    if all.iter().any(|(k, _, s)| *k == me && handed_over(s)) {
        return None;
    }
    let n = all.iter().filter(|(_, _, s)| handed_over(s)).count();
    Some(format!(
        "vault {} is moving to post-quantum keys: {n} of {} members have handed over. Run `murk circle migrate`",
        vault.vault_id,
        all.len()
    ))
}

/// Why the post-quantum pair (`recipient`, `signer`) breaks rule 3 against a
/// trust file on this machine: a trust file pairs the signer with another
/// recipient, or the recipient with another signer, a removed member's pair
/// included (SPEC.md, M3, What murk refuses to publish). `None` when no
/// trust file does. A trust file that does not read is judged again by the
/// switch, and skipped here.
pub fn machine_pair_conflict(
    recipient: &pq::Fingerprint,
    signer: &pq::Fingerprint,
) -> Option<String> {
    let dir = crate::pins::pin_dir()?;
    let (r, s) = (recipient.to_string(), signer.to_string());
    for entry in std::fs::read_dir(&dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_trust_file = name
            .strip_prefix("pq-")
            .and_then(|n| n.strip_suffix(".json"))
            .is_some_and(crate::pqtrust::names_files);
        if !is_trust_file {
            continue;
        }
        let Ok(Some(bytes)) = crate::pqtrust::read_regular(&dir.join(&name), RECORD_LIMIT) else {
            continue;
        };
        let Ok(trust) = crate::pqtrust::parse(&bytes) else {
            continue;
        };
        for p in &trust.pairs {
            if p.signer == s && p.recipient != r {
                return Some(format!(
                    "signer {s} is paired with another recipient on this machine. One signing key never speaks for two recipients"
                ));
            }
            if p.recipient == r && p.signer != s {
                return Some(format!(
                    "recipient {r} is paired with another signer on this machine. A pinned pair is never replaced"
                ));
            }
        }
    }
    None
}

/// Whether a legacy recipient's key can sign a statement and a 3.x save: an
/// age X25519 key or an `ssh-ed25519` key.
pub fn can_sign(key: &str) -> bool {
    legacy_recipient(key).is_ok()
}

#[cfg(test)]
mod tests;
