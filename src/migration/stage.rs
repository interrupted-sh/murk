// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Staging what only some members can read (SPEC.md, Moving a 3.x vault to
//! 4.0, M4).
//!
//! While a vault is 3.x, a member of a group stages the group: a fresh
//! audience key and epoch, its wrap to the new keys of the group's members,
//! and each `grouped` value sealed under it. An owner stages each of their
//! private values as the direct seal of V2. Both are signed by the stager's
//! or owner's new key. A staging records the digest of what it was made
//! from (`base`), so anyone sees without a key that it is stale.
//!
//! Every digest and the signed messages are length-prefixed as the handover
//! statement is: 8 bytes big-endian, then the bytes. In a signed message,
//! the members hash, `base` and every SHA-256 are their raw 32 bytes, the
//! epoch its 16 bytes, fingerprints 32 bytes.
//!
//! "The 3.x ciphertext" a `base` digests is the ciphertext as the 3.x vault
//! stores it, the base64 text of the age file, hashed as UTF-8, as the
//! value record of the 3.x trust rules hashes it ([`ciphertext_digest`]).

use std::collections::{BTreeMap, BTreeSet};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use sha2::{Digest, Sha256};

use crate::handover::Handover;
use crate::pq::{self, MemberSeed, PqVerifyingKey, SignatureContext};
use crate::types::{self, GroupStaging, PrivateStaging};
use crate::vault4::format;
use crate::vault4::seal::{self, Aud, AudienceKey, Slot};

/// The tag of the digest a group staging records as its `base`.
pub const BASE_TAG: &str = "murk.migrate.group.v1";
/// The tag of a group staging's signed message, and its signature context.
pub const STAGE_TAG: &str = "murk.migrate.stage.v1";
/// The tag of a staged private value's signed message, and its signature
/// context.
pub const PRIVATE_TAG: &str = "murk.migrate.private.v1";
/// The tag of the digest of the statements a group staging was made for.
pub const STATEMENTS_TAG: &str = "murk.migrate.statements.v1";

fn put_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex(bytes: &[u8]) -> String {
    seal::hex(bytes)
}

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Canonical padded base64, as the 4.0 reader demands it: a text that does
/// not decode, or that decodes to bytes whose encoding differs, is refused.
fn b64(text: &str, what: &str) -> Result<Vec<u8>, String> {
    BASE64
        .decode(text)
        .ok()
        .filter(|bytes| BASE64.encode(bytes) == text)
        .ok_or_else(|| format!("its {what} is not canonical padded base64"))
}

/// The SHA-256 of a 3.x ciphertext as the vault stores it.
pub fn ciphertext_digest(stored: &str) -> [u8; 32] {
    sha256(stored.as_bytes())
}

/// The members of each group that a staging names: canonical keys, less the
/// agent grants (`members` is the vault's non-grant recipients,
/// [`crate::handover::members`]). One definition, so a stager, the vault that
/// holds the staging and every judge compute one `base`.
pub fn group_members(
    groups: &BTreeMap<String, Vec<String>>,
    members: &BTreeSet<String>,
) -> BTreeMap<String, BTreeSet<String>> {
    crate::trust::canonical_groups(groups)
        .into_iter()
        .map(|(g, m)| (g, m.into_iter().filter(|k| members.contains(k)).collect()))
        .collect()
}

/// The `grouped` ciphertexts of `group` in `secrets`, as stored: secret name
/// → ciphertext.
pub fn grouped_ciphertexts(
    secrets: &BTreeMap<String, types::SecretEntry>,
    group: &str,
) -> BTreeMap<String, String> {
    secrets
        .iter()
        .filter_map(|(name, e)| Some((name.clone(), e.grouped.get(group)?.clone())))
        .collect()
}

/// The `base` of a group staging (SPEC.md, M4, A group G): the SHA-256 of
/// [`BASE_TAG`], a zero byte, the length-prefixed group name, the old
/// recipients of the members, sorted and each length-prefixed, and, for each
/// `grouped` value of the group sorted by name, the length-prefixed name and
/// the SHA-256 of its 3.x ciphertext. `values` maps each secret name to its
/// stored ciphertext.
pub fn group_base(
    group: &str,
    members: &BTreeSet<String>,
    values: &BTreeMap<String, String>,
) -> [u8; 32] {
    let mut out = Vec::new();
    out.extend_from_slice(BASE_TAG.as_bytes());
    out.push(0);
    put_prefixed(&mut out, group.as_bytes());
    for m in members {
        put_prefixed(&mut out, m.as_bytes());
    }
    for (name, ct) in values {
        put_prefixed(&mut out, name.as_bytes());
        out.extend_from_slice(&ciphertext_digest(ct));
    }
    sha256(&out)
}

/// The `base` of a staged private value (SPEC.md, M4, A member's private
/// values): the SHA-256 of the 3.x ciphertext it encrypts again.
pub fn private_base(stored: &str) -> [u8; 32] {
    ciphertext_digest(stored)
}

/// The members hash of the new keys (SPEC.md, Encodings) as its raw 32
/// bytes.
pub fn members_hash<'a>(fps: impl IntoIterator<Item = &'a pq::Fingerprint>) -> [u8; 32] {
    let hash = seal::members_hash(fps.into_iter().map(pq::Fingerprint::as_bytes));
    unhex32(&hash).expect("a members hash is 64 lowercase hex characters")
}

/// The statements hash of a group staging (SPEC.md, M4, A group G): the
/// SHA-256 of [`STATEMENTS_TAG`], a zero byte, and for each member's current
/// statement, sorted by old recipient, the length-prefixed old recipient and
/// the SHA-256 of the statement (the digest the handover record keeps, 32
/// bytes). It ties a staging to the statements it was made for, not only to
/// the keys they name.
pub fn statements_hash<'a>(statements: impl IntoIterator<Item = &'a Handover>) -> [u8; 32] {
    let sorted: BTreeMap<&str, &[u8; 32]> = statements
        .into_iter()
        .map(|h| (h.old(), &h.digest))
        .collect();
    let mut out = Vec::new();
    out.extend_from_slice(STATEMENTS_TAG.as_bytes());
    out.push(0);
    for (old, digest) in sorted {
        put_prefixed(&mut out, old.as_bytes());
        out.extend_from_slice(digest);
    }
    sha256(&out)
}

/// The message a stager signs (SPEC.md, M4, A group G): [`STAGE_TAG`], a
/// zero byte, the vault id, the length-prefixed group name, the epoch, the
/// members hash of the new keys and the statements hash of the members'
/// statements, `base`, the SHA-256 of the wrap, and for each sealed value,
/// sorted by name, the length-prefixed name and the SHA-256 of the blob.
pub fn group_message(
    vault_id: &[u8; 16],
    group: &str,
    epoch: &[u8; 16],
    (members_hash, statements_hash): (&[u8; 32], &[u8; 32]),
    base: &[u8; 32],
    wrap: &[u8],
    values: &BTreeMap<String, Vec<u8>>,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(STAGE_TAG.as_bytes());
    out.push(0);
    out.extend_from_slice(vault_id);
    put_prefixed(&mut out, group.as_bytes());
    out.extend_from_slice(epoch);
    out.extend_from_slice(members_hash);
    out.extend_from_slice(statements_hash);
    out.extend_from_slice(base);
    out.extend_from_slice(&sha256(wrap));
    for (name, blob) in values {
        put_prefixed(&mut out, name.as_bytes());
        out.extend_from_slice(&sha256(blob));
    }
    out
}

/// The message an owner signs for a private value (SPEC.md, M4, A member's
/// private values): [`PRIVATE_TAG`], a zero byte, the vault id, the
/// length-prefixed old recipient, the owner's new recipient fingerprint and
/// signer fingerprint, the SHA-256 of the owner's statement, the
/// length-prefixed secret name, `base`, and the SHA-256 of the sealed blob.
pub fn private_message(
    vault_id: &[u8; 16],
    owner: &str,
    (recipient, signer): (&pq::Fingerprint, &pq::Fingerprint),
    statement: &[u8; 32],
    name: &str,
    (base, blob): (&[u8; 32], &[u8]),
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PRIVATE_TAG.as_bytes());
    out.push(0);
    out.extend_from_slice(vault_id);
    put_prefixed(&mut out, owner.as_bytes());
    out.extend_from_slice(recipient.as_bytes());
    out.extend_from_slice(signer.as_bytes());
    out.extend_from_slice(statement);
    put_prefixed(&mut out, name.as_bytes());
    out.extend_from_slice(base);
    out.extend_from_slice(&sha256(blob));
    out
}

fn vault_id_bytes(vault_id: &str) -> Result<[u8; 16], String> {
    seal::unhex16(vault_id)
        .ok_or_else(|| "the vault has no vault id a post-quantum vault can keep".to_string())
}

/// What a stager makes a group staging of.
pub struct GroupInput<'a> {
    /// The vault id, 32 hex characters.
    pub vault_id: &'a str,
    pub group: &'a str,
    /// Each member's old recipient → the statement that counts, the
    /// stager's included: the staging wraps to the statement's new key and
    /// is signed for the statement.
    pub members: &'a BTreeMap<String, Handover>,
    /// The stager's old recipient and new key.
    pub stager: (&'a str, &'a MemberSeed),
    /// Secret name → (its 3.x ciphertext as stored, its plaintext), for each
    /// `grouped` value of the group.
    pub values: &'a BTreeMap<String, (&'a str, &'a str)>,
}

/// Stage a group: a fresh audience key and epoch for `group` over the new
/// keys of its members, its wrap, each value sealed under it with the
/// binding of the vault id and the group, `base`, and the stager's
/// signature over the keys and the statements of the members.
pub fn make_group(input: &GroupInput<'_>) -> Result<GroupStaging, String> {
    let GroupInput {
        vault_id,
        group,
        members,
        stager: (stager_old, seed),
        values,
    } = input;
    let id = vault_id_bytes(vault_id)?;
    let recipients: Vec<age::pq::Recipient> = members
        .values()
        .map(|h| {
            h.statement
                .new_recipient
                .parse()
                .map_err(|_| "a statement's new recipient is not a post-quantum recipient")
        })
        .collect::<Result<_, _>>()?;
    let fps: BTreeSet<[u8; 32]> = members.values().map(|h| *h.new_fp.as_bytes()).collect();
    let stager_fp = *pq::recipient_fingerprint(&seed.recipient()).as_bytes();
    if members.get(*stager_old).map(|h| *h.new_fp.as_bytes()) != Some(stager_fp) {
        return Err(format!(
            "the stager {} is not a member of group {} under the key in use",
            crate::validate::show_key(stager_old),
            crate::validate::show(group)
        ));
    }
    let key = AudienceKey::generate(Aud::Group((*group).to_string()), fps, &stager_fp)?;
    let wrap = key.wrap(&id, &recipients, &stager_fp)?;
    let sealed: BTreeMap<String, Vec<u8>> = values
        .iter()
        .map(|(name, (_, plain))| {
            (
                name.clone(),
                key.seal(&id, &Slot::Secret(name), plain.as_bytes()),
            )
        })
        .collect();
    let old: BTreeSet<String> = members.keys().cloned().collect();
    let stored: BTreeMap<String, String> = values
        .iter()
        .map(|(name, (ct, _))| (name.clone(), (*ct).to_string()))
        .collect();
    let base = group_base(group, &old, &stored);
    let new_fps: Vec<&pq::Fingerprint> = members.values().map(|h| &h.new_fp).collect();
    let message = group_message(
        &id,
        group,
        key.epoch(),
        (&members_hash(new_fps), &statements_hash(members.values())),
        &base,
        &wrap,
        &sealed,
    );
    let sig = seed
        .signing_key()
        .sign(SignatureContext::MIGRATE_STAGE, &message)?;
    Ok(GroupStaging {
        by: (*stager_old).to_string(),
        epoch: hex(key.epoch()),
        wrap: BASE64.encode(&wrap),
        values: sealed
            .iter()
            .map(|(name, blob)| (name.clone(), BASE64.encode(blob)))
            .collect(),
        base: hex(&base),
        sig: BASE64.encode(sig),
    })
}

/// Stage one private value of the owner of `statement` (SPEC.md, M4, A
/// member's private values): the direct seal of V2 with the owner tag from
/// `owner`'s seed, `base` (the digest of `stored`, the 3.x ciphertext it
/// encrypts again), and the owner's signature, which also covers
/// `statement`, the owner's statement that counts. `owner`'s key must be the
/// one `statement` hands over to.
pub fn make_private(
    vault_id: &str,
    statement: &Handover,
    owner: &MemberSeed,
    (name, stored, plain): (&str, &str, &str),
) -> Result<PrivateStaging, String> {
    let id = vault_id_bytes(vault_id)?;
    let recipient = owner.recipient();
    let (recipient_fp, signer_fp) = (
        pq::recipient_fingerprint(&recipient),
        owner.signing_key().verifying_key().fingerprint(),
    );
    if (&recipient_fp, &signer_fp) != (&statement.new_fp, &statement.signer_fp) {
        return Err(format!(
            "the key in use is not the key {} handed over to",
            crate::validate::show_key(statement.old())
        ));
    }
    let blob = seal::own_seal(&recipient, &owner.owner_key(), &id, name, plain.as_bytes())?;
    let base = private_base(stored);
    let message = private_message(
        &id,
        statement.old(),
        (&recipient_fp, &signer_fp),
        &statement.digest,
        name,
        (&base, &blob),
    );
    let sig = owner
        .signing_key()
        .sign(SignatureContext::MIGRATE_PRIVATE, &message)?;
    Ok(PrivateStaging {
        blob: BASE64.encode(&blob),
        base: hex(&base),
        sig: BASE64.encode(sig),
    })
}

fn verifying_key(h: &Handover) -> Result<PqVerifyingKey, String> {
    PqVerifyingKey::from_bytes(&h.statement.new_vk)
        .ok_or_else(|| "the statement's new verifying key is not an ML-DSA-44 key".into())
}

/// Check the form of a group staging and its signature under the stager's
/// new key, over the members hash of `members`' new keys and the statements
/// hash of `members`: the statements the staging must name. Errors name what
/// is wrong. A staging made for an earlier statement of a member fails here,
/// as its signed hashes differ, also when the later statement names the same
/// pair.
pub fn verify_group(
    vault_id: &str,
    group: &str,
    s: &GroupStaging,
    stager: &Handover,
    members: &[&Handover],
) -> Result<(), String> {
    let id = vault_id_bytes(vault_id)?;
    let epoch = seal::unhex16(&s.epoch).ok_or("its epoch is not 32 lowercase hex characters")?;
    let base = unhex32(&s.base).ok_or("its base is not 64 lowercase hex characters")?;
    let wrap = b64(&s.wrap, "wrap")?;
    seal::check_stanzas(&wrap, members.len()).map_err(|e| format!("its wrap has {e}"))?;
    let mut sealed = BTreeMap::new();
    for (name, blob) in &s.values {
        let bytes = b64(blob, "sealed value")?;
        if seal::blob_epoch(&bytes) != Some(epoch) {
            return Err(format!(
                "its value {} is not sealed under its epoch",
                crate::validate::show(name)
            ));
        }
        sealed.insert(name.clone(), bytes);
    }
    let sig = b64(&s.sig, "signature")?;
    let hashes = (
        members_hash(members.iter().map(|h| &h.new_fp)),
        statements_hash(members.iter().copied()),
    );
    let message = group_message(
        &id,
        group,
        &epoch,
        (&hashes.0, &hashes.1),
        &base,
        &wrap,
        &sealed,
    );
    if verifying_key(stager)?.verify(SignatureContext::MIGRATE_STAGE, &message, &sig) {
        Ok(())
    } else {
        Err("its signature does not verify under its stager's new key for the members, statements, base and values it names".into())
    }
}

/// Check the form of a staged private value and its signature under the
/// owner's new key, over the owner's statement.
pub fn verify_private(
    vault_id: &str,
    owner: &Handover,
    name: &str,
    s: &PrivateStaging,
) -> Result<(), String> {
    let id = vault_id_bytes(vault_id)?;
    let base = unhex32(&s.base).ok_or("its base is not 64 lowercase hex characters")?;
    let blob = b64(&s.blob, "sealed value")?;
    seal::check_stanzas(&blob, 1).map_err(|e| format!("its blob has {e}"))?;
    let sig = b64(&s.sig, "signature")?;
    let message = private_message(
        &id,
        owner.old(),
        (&owner.new_fp, &owner.signer_fp),
        &owner.digest,
        name,
        (&base, &blob),
    );
    if verifying_key(owner)?.verify(SignatureContext::MIGRATE_PRIVATE, &message, &sig) {
        Ok(())
    } else {
        Err("its signature does not verify under its owner's new key for the statement they handed over with".into())
    }
}

/// The 3.x vault that holds the stagings, as a judge reads it.
#[derive(Clone, Copy)]
pub struct Held<'a> {
    pub vault_id: &'a str,
    /// Group → canonical members, as [`group_members`] gives them.
    pub groups: &'a BTreeMap<String, BTreeSet<String>>,
    /// The vault's ciphertexts, as stored.
    pub secrets: &'a BTreeMap<String, types::SecretEntry>,
    /// Old recipient → the statements that count: each verified, and of a
    /// member. A judge on a machine passes the ones its handover record
    /// accepts; a save, the ones the meta holds.
    pub statements: &'a BTreeMap<String, Handover>,
}

/// Whether `s`, the staging of `group`, is current in the vault `held`
/// (SPEC.md, M4, Current or stale; The members a staging names): every member
/// of the group has a statement that counts, `s.base` is the digest over the
/// vault's group and values, and the stager's signature verifies over the
/// members hash of the members' current new keys. Errors say why not.
pub fn is_current_group(held: &Held<'_>, group: &str, s: &GroupStaging) -> Result<(), String> {
    let members = held.groups.get(group).ok_or("the group no longer exists")?;
    let mut statements = Vec::with_capacity(members.len());
    for m in members {
        statements.push(held.statements.get(m).ok_or_else(|| {
            format!(
                "member {} has no statement that counts",
                crate::truncate_pubkey(m)
            )
        })?);
    }
    let values = grouped_ciphertexts(held.secrets, group);
    if hex(&group_base(group, members, &values)) != s.base || s.values.keys().ne(values.keys()) {
        return Err("the members or values of the group changed".into());
    }
    let stager = members
        .contains(&s.by)
        .then(|| held.statements.get(&s.by))
        .flatten()
        .ok_or("its stager is not a member of the group")?;
    verify_group(held.vault_id, group, s, stager, &statements)
        .map_err(|e| format!("a member's statement changed: {e}"))
}

/// Whether `s`, the staging of `owner`'s private value `name`, is current in
/// the vault `held`: the owner has a statement that counts, the vault holds
/// the owner's value of `name`, `s.base` is its digest, and the owner's
/// signature verifies.
pub fn is_current_private(
    held: &Held<'_>,
    owner: &str,
    name: &str,
    s: &PrivateStaging,
) -> Result<(), String> {
    let statement = held
        .statements
        .get(owner)
        .ok_or("its owner has no statement that counts")?;
    let stored = held
        .secrets
        .get(name)
        .and_then(|e| {
            e.private
                .iter()
                .find(|(k, _)| crate::recipients::same_recipient(k, owner))
        })
        .map(|(_, ct)| ct)
        .ok_or("the vault holds no such private value of its owner")?;
    if hex(&private_base(stored)) != s.base {
        return Err("the value changed".into());
    }
    verify_private(held.vault_id, statement, name, s)
}

/// The owners, by new recipient fingerprint, whose personal override of
/// `name` in the moved vault `body` is a still-exposed carried override
/// (SPEC.md, M15): the vault's `migrated.private[owner][name]` staging
/// verifies, under the owner's statement of `migrated`, over the owner's
/// ciphertext of `name` in `secrets`. The staging signs the SHA-256 of the
/// blob the switch carried, and a save keeps the bytes of every value it does
/// not change, so the signature verifies while the owner has not written a
/// new value of `name`, and stops verifying with the owner's first write of it
/// or when it is removed. Empty for a vault that was not moved.
pub fn exposed_overrides(body: &format::Body, name: &str) -> Vec<String> {
    let (Some(migrated), Some(entry)) = (&body.migrated, body.secrets.get(name)) else {
        return Vec::new();
    };
    migrated
        .private
        .iter()
        .filter_map(|(owner, values)| {
            let mp = values.get(name)?;
            let blob = entry.private.get(owner)?;
            let statement = migrated.handovers.iter().find_map(|stored| {
                let bytes = BASE64.decode(&stored.statement).ok()?;
                let parsed = crate::handover::Statement::parse(&bytes).ok()?;
                let recipient: age::pq::Recipient = parsed.new_recipient.parse().ok()?;
                (pq::recipient_fingerprint(&recipient).to_string() == *owner)
                    .then(|| {
                        crate::handover::verify(stored, &parsed.old_recipient, &body.vault_id)
                    })?
                    .ok()
            })?;
            let staged = PrivateStaging {
                blob: blob.clone(),
                base: mp.base.clone(),
                sig: mp.sig.clone(),
            };
            verify_private(&body.vault_id, &statement, name, &staged)
                .is_ok()
                .then(|| owner.clone())
        })
        .collect()
}

/// Where one staging stands in a vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// Current: the switch takes it.
    Current,
    /// Present and not current, with why.
    Stale(String),
    /// Not staged.
    Missing,
}

impl State {
    pub fn is_current(&self) -> bool {
        matches!(self, Self::Current)
    }
}

/// The state of the staging of `group` in `migration`.
pub fn group_state(held: &Held<'_>, migration: Option<&types::Migration>, group: &str) -> State {
    match migration.and_then(|m| m.groups.get(group)) {
        None => State::Missing,
        Some(s) => match is_current_group(held, group, s) {
            Ok(()) => State::Current,
            Err(why) => State::Stale(why),
        },
    }
}

/// The state of the staging of `owner`'s private value `name` in
/// `migration`.
pub fn private_state(
    held: &Held<'_>,
    migration: Option<&types::Migration>,
    owner: &str,
    name: &str,
) -> State {
    match migration.and_then(|m| m.private.get(owner)?.get(name)) {
        None => State::Missing,
        Some(s) => match is_current_private(held, owner, name, s) {
            Ok(()) => State::Current,
            Err(why) => State::Stale(why),
        },
    }
}

#[cfg(test)]
mod tests;
