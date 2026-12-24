// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The ciphertexts of a 4.0 vault (SPEC.md, Audiences and envelope keys,
//! Value encryption, Encodings).
//!
//! - An **audience key** ([`AudienceKey`]) belongs to `shared` or to one
//!   group. Only [`AudienceKey::generate`] and [`AudienceKey::unwrap`] make
//!   one, each for one member set, and [`AudienceKey::wrap`] wraps it only to
//!   exactly that set, which must hold the saving key. There is no way to add
//!   a stanza to an existing wrap.
//! - A **sealed value** is XChaCha20-Poly1305 under the audience key, with
//!   the value's binding as associated data.
//! - A **direct seal** ([`direct_seal`]) is an age file to exactly one
//!   recipient whose plaintext is the binding and the value.
//! - A member's **own private value** ([`own_seal`], [`open_own`]) is a
//!   direct seal with slot kind `0x04` whose plaintext is the binding, the
//!   owner tag and the value (V2). Only the owner's key makes the tag.

use std::collections::BTreeSet;
use std::io::{Read, Write};

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use zeroize::Zeroizing;

use crate::pq::Fingerprint;

/// The format byte of a sealed blob.
pub const FORMAT_SEALED: u8 = 0x04;
/// The format byte of a direct seal.
pub const FORMAT_DIRECT: u8 = 0x05;
/// Domain tag of a ciphertext's binding.
pub const SEAL_TAG: &str = "murk.vault.seal.v1";
/// Domain tag of a wrap's plaintext.
pub const ENVELOPE_TAG: &str = "murk.vault.envelope.v1";
/// The derivation context of an audience's AEAD key.
pub const AEAD_KDF: &str = "murk.vault.audience.xchacha20poly1305.v1";
/// The only stanza tag a 4.0 vault stores, besides one GREASE stanza.
pub const PQ_TAG: &str = "mlkem768x25519";

/// Length of a sealed blob before its ciphertext: format, epoch, nonce.
const SEALED_HEADER: usize = 1 + 16 + 24;

/// Bytes from the operating system's random number generator.
pub fn os_random<const N: usize>() -> [u8; N] {
    use rand::TryRng;
    let mut out = [0u8; N];
    rand::rngs::SysRng
        .try_fill_bytes(&mut out)
        .expect("the operating system's random number generator failed");
    out
}

/// An audience: who may read a ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aud {
    Shared,
    Group(String),
    /// One recipient (a member or an agent grant), by recipient fingerprint.
    Private([u8; 32]),
}

impl Aud {
    fn kind(&self) -> u8 {
        match self {
            Aud::Shared => 0x01,
            Aud::Group(_) => 0x02,
            Aud::Private(_) => 0x03,
        }
    }

    fn name(&self) -> &[u8] {
        match self {
            Aud::Shared => &[],
            Aud::Group(g) => g.as_bytes(),
            Aud::Private(fp) => fp,
        }
    }

    /// The kind byte and the length-prefixed name, as the binding and the
    /// envelope plaintext carry it.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.kind());
        length_prefixed(out, self.name());
    }

    /// `shared` or `group:<name>`, as the trust file names an audience.
    pub fn label(&self) -> String {
        match self {
            Aud::Shared => "shared".into(),
            Aud::Group(g) => format!("group:{g}"),
            Aud::Private(fp) => format!("private:{}", Fingerprint::from_bytes(*fp)),
        }
    }

    /// The audience as error text names it.
    pub fn show(&self) -> String {
        match self {
            Aud::Shared => "shared".into(),
            Aud::Group(g) => format!("group {}", crate::validate::show(g)),
            Aud::Private(fp) => format!("private to {}", Fingerprint::from_bytes(*fp)),
        }
    }
}

/// What a ciphertext holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot<'a> {
    Secret(&'a str),
    Meta,
    GrantRecord,
    /// A member's own private value (V2).
    Own(&'a str),
}

impl Slot<'_> {
    fn kind(&self) -> u8 {
        match self {
            Slot::Secret(_) => 0x01,
            Slot::Meta => 0x02,
            Slot::GrantRecord => 0x03,
            Slot::Own(_) => 0x04,
        }
    }

    fn name(&self) -> &[u8] {
        match self {
            Slot::Secret(n) | Slot::Own(n) => n.as_bytes(),
            Slot::Meta | Slot::GrantRecord => &[],
        }
    }
}

fn length_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The binding of a ciphertext: the tag, a zero byte, the format byte, the
/// vault id, the audience, the length-prefixed epoch (empty for a direct
/// seal), the slot kind and the length-prefixed secret name.
pub fn binding(
    format: u8,
    vault_id: &[u8; 16],
    aud: &Aud,
    epoch: Option<&[u8; 16]>,
    slot: &Slot<'_>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEAL_TAG.len() + 80 + slot.name().len());
    out.extend_from_slice(SEAL_TAG.as_bytes());
    out.push(0);
    out.push(format);
    out.extend_from_slice(vault_id);
    aud.encode(&mut out);
    length_prefixed(&mut out, epoch.map_or(&[][..], |e| &e[..]));
    out.push(slot.kind());
    length_prefixed(&mut out, slot.name());
    out
}

/// The epoch a sealed blob names in its first 17 bytes, when it starts with
/// the sealed format byte.
pub fn blob_epoch(blob: &[u8]) -> Option<[u8; 16]> {
    if blob.first() != Some(&FORMAT_SEALED) {
        return None;
    }
    blob.get(1..17)?.try_into().ok()
}

/// The members hash of an epoch: SHA-256 of `murk.members.v1`, a zero byte
/// and the members' recipient fingerprints sorted bytewise, as 64 hex
/// characters.
pub fn members_hash<'a>(members: impl IntoIterator<Item = &'a [u8; 32]>) -> String {
    use sha2::{Digest, Sha256};
    let sorted: BTreeSet<&[u8; 32]> = members.into_iter().collect();
    let mut h = Sha256::new();
    h.update(b"murk.members.v1");
    h.update([0u8]);
    for fp in sorted {
        h.update(fp);
    }
    hex(&h.finalize())
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("writing to a String cannot fail");
    }
    s
}

/// 32 lowercase hex characters as 16 bytes.
pub fn unhex16(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// An age file to `to`, one stanza each.
fn age_encrypt(to: &[age::pq::Recipient], plain: &[u8]) -> Result<Vec<u8>, String> {
    let recipients = to.iter().map(|r| r as &dyn age::Recipient);
    let enc = age::Encryptor::with_recipients(recipients).map_err(|e| format!("age: {e}"))?;
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).map_err(|e| format!("age: {e}"))?;
    w.write_all(plain).map_err(|e| format!("age: {e}"))?;
    w.finish().map_err(|e| format!("age: {e}"))?;
    Ok(out)
}

/// The plaintext of an age file `id` opens: `Ok(None)` when no stanza is
/// for `id`, `Err` when the file is malformed or fails to decrypt.
pub(crate) fn age_decrypt(
    id: &age::pq::Identity,
    file: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let dec = age::Decryptor::new_buffered(file).map_err(|e| format!("not an age file: {e}"))?;
    let mut reader = match dec.decrypt(std::iter::once(id as &dyn age::Identity)) {
        Ok(r) => r,
        Err(age::DecryptError::NoMatchingKeys) => return Ok(None),
        Err(e) => return Err(format!("does not decrypt: {e}")),
    };
    // The plaintext is shorter than the file, so the buffer never grows and
    // leaves no unwiped copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(file.len()));
    reader
        .read_to_end(&mut out)
        .map_err(|e| format!("does not decrypt: {e}"))?;
    Ok(Some(out))
}

/// The number of `mlkem768x25519` stanzas of an age file, when it obeys the
/// stanza rule of a 4.0 vault: an age v1 file whose other stanzas are at
/// most one tag ending in `-grease`. The p256 post-quantum tags are plugin
/// recipients and refused.
pub fn pq_stanzas(file: &[u8]) -> Result<usize, String> {
    let tags = crate::quantum::header_stanza_tags(file).ok_or("not an age v1 file")?;
    let grease = tags.iter().filter(|t| t.ends_with("-grease")).count();
    if grease > 1 {
        return Err(format!("{grease} GREASE stanzas"));
    }
    if let Some(other) = tags
        .iter()
        .find(|t| *t != PQ_TAG && !t.ends_with("-grease"))
    {
        return Err(format!(
            "a stanza of kind {} ({}), which is not post-quantum ({PQ_TAG})",
            crate::validate::show(other),
            crate::quantum::key_kind(other)
        ));
    }
    Ok(tags.len() - grease)
}

/// Check an age file by the stanza rule with `count` post-quantum stanzas,
/// the size of its audience.
pub fn check_stanzas(file: &[u8], count: usize) -> Result<(), String> {
    let pq = pq_stanzas(file)?;
    if pq != count {
        return Err(format!("{pq} {PQ_TAG} stanzas for an audience of {count}"));
    }
    Ok(())
}

/// A direct seal: an age file to exactly one recipient whose plaintext is
/// the binding followed by the value.
pub fn direct_seal(
    to: &age::pq::Recipient,
    binding: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, String> {
    let mut plain = Zeroizing::new(Vec::with_capacity(binding.len() + value.len()));
    plain.extend_from_slice(binding);
    plain.extend_from_slice(value);
    age_encrypt(std::slice::from_ref(to), &plain)
}

/// Open a direct seal with `id` and compare its binding with `binding`, the
/// binding of the place it is read from. `Ok(None)` when it is not to `id`.
pub fn open_direct(
    id: &age::pq::Identity,
    binding: &[u8],
    file: &[u8],
) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let Some(plain) = age_decrypt(id, file)? else {
        return Ok(None);
    };
    match plain.strip_prefix(binding) {
        Some(value) => Ok(Some(Zeroizing::new(value.to_vec()))),
        None => Err("is bound to another vault, recipient, slot or secret name".into()),
    }
}

/// The owner tag of V2: BLAKE3 in keyed mode, with `owner_key`, over the
/// binding (slot kind `0x04`) followed by the value.
fn owner_tag(owner_key: &[u8; 32], binding: &[u8], value: &[u8]) -> blake3::Hash {
    let mut h = blake3::Hasher::new_keyed(owner_key);
    h.update(binding);
    h.update(value);
    h.finalize()
}

/// A member's own private value (V2): a direct seal to `to`, whose
/// plaintext is the binding with slot kind `0x04`, the owner tag made with
/// `owner_key` ([`crate::pq::MemberSeed::owner_key`]) and the value. Only the
/// owner's key writes one.
pub fn own_seal(
    to: &age::pq::Recipient,
    owner_key: &[u8; 32],
    vault_id: &[u8; 16],
    name: &str,
    value: &[u8],
) -> Result<Vec<u8>, String> {
    let fp = *crate::pq::recipient_fingerprint(to).as_bytes();
    let b = binding(
        FORMAT_DIRECT,
        vault_id,
        &Aud::Private(fp),
        None,
        &Slot::Own(name),
    );
    let tag = owner_tag(owner_key, &b, value);
    let mut plain = Zeroizing::new(Vec::with_capacity(b.len() + 32 + value.len()));
    plain.extend_from_slice(&b);
    plain.extend_from_slice(tag.as_bytes());
    plain.extend_from_slice(value);
    age_encrypt(std::slice::from_ref(to), &plain)
}

/// What the owner finds in a private slot sealed to its key.
pub enum Own {
    /// The owner's key wrote it: the value.
    Value(Zeroizing<Vec<u8>>),
    /// Another key wrote it (V2): a direct seal with slot kind `0x01`, which
    /// anyone with the public key writes, or one with slot kind `0x04` whose
    /// owner tag does not verify.
    NotYours,
}

/// Open the private value `name` of the owner `id` (whose recipient
/// fingerprint is `fp`) in `file`, and check its slot kind, its owner tag
/// and its binding before the value is used. `Ok(None)` when the file is
/// not to `id`; `Err` when its binding differs from its place in any other
/// field, which is tampering.
pub fn open_own(
    id: &age::pq::Identity,
    owner_key: &[u8; 32],
    vault_id: &[u8; 16],
    fp: &[u8; 32],
    name: &str,
    file: &[u8],
) -> Result<Option<Own>, String> {
    let Some(plain) = age_decrypt(id, file)? else {
        return Ok(None);
    };
    let aud = Aud::Private(*fp);
    let own = binding(FORMAT_DIRECT, vault_id, &aud, None, &Slot::Own(name));
    if let Some(rest) = plain.strip_prefix(own.as_slice()) {
        let Some((tag, value)) = rest.split_at_checked(32) else {
            return Ok(Some(Own::NotYours));
        };
        let tag: [u8; 32] = tag.try_into().expect("32 bytes");
        if owner_tag(owner_key, &own, value) != blake3::Hash::from_bytes(tag) {
            return Ok(Some(Own::NotYours));
        }
        return Ok(Some(Own::Value(Zeroizing::new(value.to_vec()))));
    }
    let secret = binding(FORMAT_DIRECT, vault_id, &aud, None, &Slot::Secret(name));
    if plain.starts_with(&secret) {
        return Ok(Some(Own::NotYours));
    }
    Err("is bound to another vault, recipient, slot or secret name".into())
}

/// A key of `shared` or of one group, with its epoch and the members it was
/// made or unwrapped for. Only [`AudienceKey::generate`] and
/// [`AudienceKey::unwrap`] construct one.
pub struct AudienceKey {
    key: Zeroizing<[u8; 32]>,
    epoch: [u8; 16],
    aud: Aud,
    members: BTreeSet<[u8; 32]>,
}

impl AudienceKey {
    /// A fresh key and epoch for `aud` with `members`, made by `maker`, who
    /// must be one of them.
    pub fn generate(
        aud: Aud,
        members: BTreeSet<[u8; 32]>,
        maker: &[u8; 32],
    ) -> Result<Self, String> {
        if !members.contains(maker) {
            return Err(format!(
                "internal error: a new key for {} must be made by one of its members",
                aud.show()
            ));
        }
        Ok(Self {
            key: Zeroizing::new(os_random()),
            epoch: os_random(),
            aud,
            members,
        })
    }

    /// Unwrap the envelope of `aud` at `epoch` with `id`, for the audience
    /// `members`. `Ok(None)` when the wrap has no stanza for `id`; an error
    /// when it decrypts to another vault id, audience or epoch (tampering).
    pub fn unwrap(
        id: &age::pq::Identity,
        vault_id: &[u8; 16],
        aud: Aud,
        epoch: [u8; 16],
        wrap: &[u8],
        members: BTreeSet<[u8; 32]>,
    ) -> Result<Option<Self>, String> {
        let Some(plain) = age_decrypt(id, wrap)? else {
            return Ok(None);
        };
        let mut expect = Vec::new();
        expect.extend_from_slice(ENVELOPE_TAG.as_bytes());
        expect.push(0);
        expect.extend_from_slice(vault_id);
        aud.encode(&mut expect);
        expect.extend_from_slice(&epoch);
        let key = plain
            .strip_prefix(expect.as_slice())
            .and_then(|k| <[u8; 32]>::try_from(k).ok())
            .ok_or("holds another vault id, audience or epoch than its place")?;
        Ok(Some(Self {
            key: Zeroizing::new(key),
            epoch,
            aud,
            members,
        }))
    }

    /// The commitment to this key that the trust file records with its
    /// epoch (rule 5): SHA-256 of `murk.epoch.key.v1`, a zero byte, the vault
    /// id, the audience (as in the binding), the epoch and the key, in hex.
    /// Every member that opens the envelope computes the same value.
    pub fn commitment(&self, vault_id: &[u8; 16]) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"murk.epoch.key.v1\0");
        h.update(vault_id);
        let mut aud = Vec::new();
        self.aud.encode(&mut aud);
        h.update(&aud);
        h.update(self.epoch);
        h.update(self.key.as_slice());
        hex(&h.finalize())
    }

    pub fn epoch(&self) -> &[u8; 16] {
        &self.epoch
    }

    pub fn aud(&self) -> &Aud {
        &self.aud
    }

    pub fn members(&self) -> &BTreeSet<[u8; 32]> {
        &self.members
    }

    /// The wrap of this key to `to`: refused unless `to` is exactly the
    /// member set the key was made or unwrapped for, and holds `saver`.
    pub fn wrap(
        &self,
        vault_id: &[u8; 16],
        to: &[age::pq::Recipient],
        saver: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        let fps: BTreeSet<[u8; 32]> = to
            .iter()
            .map(|r| *crate::pq::recipient_fingerprint(r).as_bytes())
            .collect();
        if fps.len() != to.len() || fps != self.members {
            return Err(format!(
                "internal error: the key of {} is wrapped only to the members it was made for",
                self.aud.show()
            ));
        }
        if !fps.contains(saver) {
            return Err(format!(
                "internal error: the key of {} is wrapped only by one of its members",
                self.aud.show()
            ));
        }
        let mut plain = Zeroizing::new(Vec::new());
        plain.extend_from_slice(ENVELOPE_TAG.as_bytes());
        plain.push(0);
        plain.extend_from_slice(vault_id);
        self.aud.encode(&mut plain);
        plain.extend_from_slice(&self.epoch);
        plain.extend_from_slice(&*self.key);
        age_encrypt(to, &plain)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        let aead = Zeroizing::new(blake3::derive_key(AEAD_KDF, &self.key[..]));
        XChaCha20Poly1305::new((&*aead).into())
    }

    /// The binding of a value of this audience in `slot`.
    pub fn binding(&self, vault_id: &[u8; 16], slot: &Slot<'_>) -> Vec<u8> {
        binding(FORMAT_SEALED, vault_id, &self.aud, Some(&self.epoch), slot)
    }

    /// Seal `value` for `slot`: the format byte, the epoch, a fresh nonce
    /// and the AEAD output, with the binding as associated data.
    pub fn seal(&self, vault_id: &[u8; 16], slot: &Slot<'_>, value: &[u8]) -> Vec<u8> {
        let nonce: [u8; 24] = os_random();
        let aad = self.binding(vault_id, slot);
        let ct = self
            .cipher()
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: value,
                    aad: &aad,
                },
            )
            .expect("XChaCha20-Poly1305 seals any value murk stores");
        let mut out = Vec::with_capacity(SEALED_HEADER + ct.len());
        out.push(FORMAT_SEALED);
        out.extend_from_slice(&self.epoch);
        out.extend_from_slice(&nonce);
        out.extend(ct);
        out
    }

    /// Open a sealed blob read from `slot`. Fails when it names another
    /// epoch or format, or does not authenticate under this place's binding.
    pub fn open(
        &self,
        vault_id: &[u8; 16],
        slot: &Slot<'_>,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if blob_epoch(blob) != Some(self.epoch) || blob.len() < SEALED_HEADER + 16 {
            return Err("is not sealed under its audience's current epoch".into());
        }
        let nonce: [u8; 24] = blob[17..SEALED_HEADER].try_into().expect("24 bytes");
        let aad = self.binding(vault_id, slot);
        self.cipher()
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &blob[SEALED_HEADER..],
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| "does not decrypt in its place".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq<const N: usize>(from: u8) -> [u8; N] {
        std::array::from_fn(|i| from + u8::try_from(i).unwrap())
    }

    /// SPEC.md, Encodings: the binding of a shared value `DB`.
    #[test]
    fn binding_matches_the_spec_vector() {
        let b = binding(
            FORMAT_SEALED,
            &seq(0),
            &Aud::Shared,
            Some(&seq(0x10)),
            &Slot::Secret("DB"),
        );
        let want = concat!(
            "6d75726b2e7661756c742e7365616c2e7631",
            "00",
            "04",
            "000102030405060708090a0b0c0d0e0f",
            "01",
            "0000000000000000",
            "0000000000000010",
            "101112131415161718191a1b1c1d1e1f",
            "01",
            "0000000000000002",
            "4442"
        );
        assert_eq!(hex(&b), want);
    }

    /// SPEC.md, Encodings: the members hash of two members.
    #[test]
    fn members_hash_matches_the_spec_vector() {
        assert_eq!(
            members_hash([&[2u8; 32], &[1u8; 32]]),
            "31d06be6a459c106ceaae2ab8405c1dd5b027dbf87921f0cf8745a789fa86e53"
        );
    }

    fn member() -> (age::pq::Identity, age::pq::Recipient, [u8; 32]) {
        let id = age::pq::Identity::generate();
        let r = id.to_public();
        let fp = *crate::pq::recipient_fingerprint(&r).as_bytes();
        (id, r, fp)
    }

    #[test]
    fn a_wrap_goes_only_to_the_key_s_members_and_opens_only_in_place() {
        let (ida, ra, fa) = member();
        let (idb, rb, fb) = member();
        let (_, rc, _) = member();
        let id = seq(0);
        let key = AudienceKey::generate(Aud::Shared, BTreeSet::from([fa, fb]), &fa).unwrap();
        assert!(
            AudienceKey::generate(Aud::Shared, BTreeSet::from([fb]), &fa).is_err(),
            "a key made by a non-member"
        );
        assert!(
            key.wrap(&id, std::slice::from_ref(&ra), &fa).is_err(),
            "a member left out"
        );
        assert!(
            key.wrap(&id, &[ra.clone(), rb.clone(), rc], &fa).is_err(),
            "a member added"
        );
        let wrap = key.wrap(&id, &[ra.clone(), rb.clone()], &fa).unwrap();
        check_stanzas(&wrap, 2).unwrap();
        assert!(check_stanzas(&wrap, 1).is_err());

        let members = BTreeSet::from([fa, fb]);
        let got = AudienceKey::unwrap(&idb, &id, Aud::Shared, *key.epoch(), &wrap, members.clone())
            .unwrap()
            .expect("bob holds a stanza");
        let blob = key.seal(&id, &Slot::Secret("DB"), b"v");
        assert_eq!(&**got.open(&id, &Slot::Secret("DB"), &blob).unwrap(), b"v");
        assert!(got.open(&id, &Slot::Secret("DC"), &blob).is_err());
        assert!(got.open(&seq(1), &Slot::Secret("DB"), &blob).is_err());
        assert!(got.open(&id, &Slot::Meta, &blob).is_err());
        let mut wrong_format = blob.clone();
        wrong_format[0] = FORMAT_DIRECT;
        assert!(got.open(&id, &Slot::Secret("DB"), &wrong_format).is_err());

        // A wrap moved to another audience's place, or read at another epoch.
        let g = Aud::Group("prod".into());
        assert!(AudienceKey::unwrap(&ida, &id, g, *key.epoch(), &wrap, members.clone()).is_err());
        assert!(AudienceKey::unwrap(&ida, &id, Aud::Shared, seq(9), &wrap, members).is_err());
        // Not a member: no stanza.
        let (idc, _, _) = member();
        assert!(
            AudienceKey::unwrap(&idc, &id, Aud::Shared, *key.epoch(), &wrap, BTreeSet::new())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_direct_seal_opens_only_for_its_recipient_and_place() {
        let (ida, ra, fa) = member();
        let (idb, _, _) = member();
        let id = seq(0);
        let b = binding(
            FORMAT_DIRECT,
            &id,
            &Aud::Private(fa),
            None,
            &Slot::Secret("K"),
        );
        let file = direct_seal(&ra, &b, b"secret").unwrap();
        check_stanzas(&file, 1).unwrap();
        assert_eq!(&**open_direct(&ida, &b, &file).unwrap().unwrap(), b"secret");
        assert!(open_direct(&idb, &b, &file).unwrap().is_none());
        let other = binding(
            FORMAT_DIRECT,
            &id,
            &Aud::Private(fa),
            None,
            &Slot::Secret("L"),
        );
        assert!(open_direct(&ida, &other, &file).is_err());
    }

    fn own_value(
        id: &age::pq::Identity,
        key: &[u8; 32],
        fp: &[u8; 32],
        name: &str,
        file: &[u8],
    ) -> Result<Option<Own>, String> {
        open_own(id, key, &seq(0), fp, name, file)
    }

    /// SPEC.md, Encodings: the plaintext of a member's own private value is
    /// the binding with slot kind `0x04`, the owner tag and the value.
    #[test]
    fn an_own_value_has_the_v2_layout_and_opens_only_with_its_owner_s_tag() {
        let (ida, ra, fa) = member();
        let (_, rb, _) = member();
        let key: [u8; 32] = seq(40);
        let other_key: [u8; 32] = seq(80);
        let file = own_seal(&ra, &key, &seq(0), "K", b"secret").unwrap();
        check_stanzas(&file, 1).unwrap();
        let plain = age_decrypt(&ida, &file).unwrap().unwrap();
        let b = binding(
            FORMAT_DIRECT,
            &seq(0),
            &Aud::Private(fa),
            None,
            &Slot::Own("K"),
        );
        let mut tagged = b.clone();
        tagged.extend_from_slice(b"secret");
        let mut want = b.clone();
        want.extend_from_slice(blake3::keyed_hash(&key, &tagged).as_bytes());
        want.extend_from_slice(b"secret");
        assert_eq!(*plain, want);
        assert_eq!(b[b.len() - 8 - 1 - 1], 0x04, "the slot kind of the binding");
        assert!(
            matches!(own_value(&ida, &key, &fa, "K", &file), Ok(Some(Own::Value(v))) if &**v == b"secret")
        );

        // Another key's tag, a slot kind of a grant's copy, a missing tag
        // and a cut tag: not written with the owner's key.
        let by_other = own_seal(&ra, &other_key, &seq(0), "K", b"secret").unwrap();
        assert!(matches!(
            own_value(&ida, &key, &fa, "K", &by_other),
            Ok(Some(Own::NotYours))
        ));
        let copy_binding = binding(
            FORMAT_DIRECT,
            &seq(0),
            &Aud::Private(fa),
            None,
            &Slot::Secret("K"),
        );
        let as_copy = direct_seal(&ra, &copy_binding, b"secret").unwrap();
        assert!(matches!(
            own_value(&ida, &key, &fa, "K", &as_copy),
            Ok(Some(Own::NotYours))
        ));
        let untagged = direct_seal(&ra, &b, b"secret").unwrap();
        assert!(matches!(
            own_value(&ida, &key, &fa, "K", &untagged),
            Ok(Some(Own::NotYours))
        ));
        let short = direct_seal(&ra, &b, &[7; 31]).unwrap();
        assert!(matches!(
            own_value(&ida, &key, &fa, "K", &short),
            Ok(Some(Own::NotYours))
        ));

        // A seal to another key is not the owner's; a binding that differs
        // from the place in any other field is tampering.
        let to_other = own_seal(&rb, &key, &seq(0), "K", b"secret").unwrap();
        assert!(matches!(
            own_value(&ida, &key, &fa, "K", &to_other),
            Ok(None)
        ));
        assert!(own_value(&ida, &key, &fa, "L", &file).is_err());
        assert!(open_own(&ida, &key, &seq(1), &fa, "K", &file).is_err());
        let grant_record = binding(
            FORMAT_DIRECT,
            &seq(0),
            &Aud::Private(fa),
            None,
            &Slot::GrantRecord,
        );
        let as_record = direct_seal(&ra, &grant_record, b"secret").unwrap();
        assert!(own_value(&ida, &key, &fa, "K", &as_record).is_err());
    }
}
