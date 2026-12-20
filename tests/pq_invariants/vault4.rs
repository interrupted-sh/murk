// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A 4.0 vault file as the test side sees it, and the crypto a member's own
//! code would use on it: audience seals, direct seals, wraps, the signed
//! message and the signature (SPEC.md lines 935-1114).
//!
//! Two uses:
//!
//! - **Ground truth.** [`readers`] opens every ciphertext of a file with each
//!   given key straight through age and XChaCha20-Poly1305, without murk, so
//!   an oracle compares who *can* read each ciphertext with who *should*.
//! - **Forgery.** A malicious trusted member writes vaults with their own
//!   code: [`Vault4::sign`] re-signs an edited file, [`seal`], [`direct_seal`]
//!   and [`wrap`] write ciphertexts that bypass every check murk's save makes.
//!
//! Where SPEC.md leaves an encoding open, the choice made here is named in a
//! comment and listed in the harness's module docs.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use sha2::{Digest, Sha256};

use super::json::Json;
use super::keys::{self, Fp, Member, SigningKey};

/// The format byte of a sealed blob (SPEC.md line 1044).
pub const FORMAT_SEALED: u8 = 0x04;
/// The format byte of a direct seal (SPEC.md line 1048).
pub const FORMAT_DIRECT: u8 = 0x05;
/// Domain tag of a ciphertext's binding (SPEC.md line 1046).
pub const SEAL_TAG: &str = "murk.vault.seal.v1";
/// Domain tag of a wrap's plaintext (SPEC.md line 1012).
pub const ENVELOPE_TAG: &str = "murk.vault.envelope.v1";
/// AEAD key derivation context (SPEC.md line 1042).
pub const AEAD_KDF: &str = "murk.vault.audience.xchacha20poly1305.v1";
/// The prefix of the signed message of view 3 (SPEC.md line 1107).
pub const SIG_V3_PREFIX: &[u8] = b"murk.vault.sig.v3\n";
/// The post-quantum stanza tag (SPEC.md line 897).
pub const PQ_TAG: &str = "mlkem768x25519";
/// The largest 4.0 file murk writes: `VAULT_BLOB_LIMIT` (SPEC.md line 1254).
pub const BLOB_LIMIT: usize = 8 * 1024 * 1024;

/// An audience (SPEC.md line 1004).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aud {
    Shared,
    Group(String),
    Private(Fp),
}

impl Aud {
    fn kind(&self) -> u8 {
        match self {
            Self::Shared => 0x01,
            Self::Group(_) => 0x02,
            Self::Private(_) => 0x03,
        }
    }

    fn name(&self) -> Vec<u8> {
        match self {
            Self::Shared => Vec::new(),
            Self::Group(g) => g.as_bytes().to_vec(),
            Self::Private(fp) => fp.0.to_vec(),
        }
    }

    /// The audience as the binding and the wrap carry it: the kind byte,
    /// then the length-prefixed name.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.kind()];
        out.extend(keys::length_prefixed(&self.name()));
        out
    }

    pub fn label(&self) -> String {
        match self {
            Self::Shared => "shared".to_string(),
            Self::Group(g) => format!("group:{g}"),
            Self::Private(fp) => format!("private:{}", fp.short()),
        }
    }
}

/// The slot of a ciphertext (SPEC.md, Value encryption, binding field 5).
///
/// `Secret` is a secret value (kind `0x01`); `Own` is a member's own private
/// value (kind `0x04`, V2). A `scoped` entry holds one or the other, and the
/// file says which: a grant's copy is `Secret`, a member's private value is
/// `Own`. A [`Place::Direct`] names a `scoped` entry as `Secret` for both,
/// and [`Vault4::binding_at`] reads the kind from the file (see
/// [`Vault4::scoped_slot`]).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Slot {
    Secret(String),
    Meta,
    GrantRecord,
    Own(String),
}

impl Slot {
    fn kind(&self) -> u8 {
        match self {
            Self::Secret(_) => 0x01,
            Self::Meta => 0x02,
            Self::GrantRecord => 0x03,
            Self::Own(_) => 0x04,
        }
    }

    fn name(&self) -> &[u8] {
        match self {
            Self::Secret(n) | Self::Own(n) => n.as_bytes(),
            Self::Meta | Self::GrantRecord => &[],
        }
    }
}

/// The binding of a ciphertext (SPEC.md lines 1046-1053). SPEC.md
/// length-prefixes "each variable field": the audience name, the epoch (empty
/// for a direct seal) and the secret name. The format byte, the vault id, the
/// audience kind and the slot kind are fixed-width and written bare.
pub fn binding(
    format: u8,
    vault_id: &[u8; 16],
    aud: &Aud,
    epoch: Option<&[u8; 16]>,
    slot: &Slot,
) -> Vec<u8> {
    let mut out = SEAL_TAG.as_bytes().to_vec();
    out.push(0);
    out.push(format);
    out.extend_from_slice(vault_id);
    out.extend(aud.encode());
    out.extend(keys::length_prefixed(epoch.map_or(&[][..], |e| &e[..])));
    out.push(slot.kind());
    out.extend(keys::length_prefixed(slot.name()));
    out
}

/// The length of the binding at the start of a direct seal's plaintext, or
/// `None` when its length fields do not fit the plaintext. Every addition
/// of a 64-bit length is checked.
pub fn binding_len(plain: &[u8]) -> Option<usize> {
    let mut at = SEAL_TAG.len() + 1 + 1 + 16 + 1;
    let field = |at: &mut usize| -> Option<()> {
        let end = at.checked_add(8)?;
        let len =
            usize::try_from(u64::from_be_bytes(plain.get(*at..end)?.try_into().ok()?)).ok()?;
        *at = end.checked_add(len)?;
        (*at <= plain.len()).then_some(())
    };
    field(&mut at)?; // audience name
    field(&mut at)?; // epoch
    at = at.checked_add(1)?; // slot kind
    field(&mut at)?; // secret name
    Some(at)
}

/// The AEAD key of an audience key (SPEC.md line 1042).
pub fn aead_key(key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(AEAD_KDF, key)
}

/// A sealed blob: the format byte, the epoch, a fresh nonce and the AEAD
/// output, with the binding as associated data (SPEC.md lines 1044-1055).
pub fn seal(key: &[u8; 32], epoch: &[u8; 16], binding: &[u8], value: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(&aead_key(key).into());
    let nonce: [u8; 24] = rand::random();
    let ct = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: value,
                aad: binding,
            },
        )
        .expect("XChaCha20-Poly1305 seals a short value");
    let mut out = vec![FORMAT_SEALED];
    out.extend_from_slice(epoch);
    out.extend_from_slice(&nonce);
    out.extend(ct);
    out
}

/// The epoch a sealed blob names in its first 17 bytes.
pub fn blob_epoch(blob: &[u8]) -> Option<[u8; 16]> {
    (blob.first() == Some(&FORMAT_SEALED)).then_some(())?;
    blob.get(1..17)?.try_into().ok()
}

/// Open a sealed blob with an audience key and the binding of the place it
/// is read from.
pub fn open(key: &[u8; 32], binding: &[u8], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.first() != Some(&FORMAT_SEALED) || blob.len() < 41 {
        return None;
    }
    let cipher = XChaCha20Poly1305::new(&aead_key(key).into());
    let nonce: [u8; 24] = blob[17..41].try_into().ok()?;
    cipher
        .decrypt(
            &nonce.into(),
            Payload {
                msg: &blob[41..],
                aad: binding,
            },
        )
        .ok()
}

/// An age file to `to`, which may list several recipients.
pub fn age_encrypt(to: &[age::pq::Recipient], plain: &[u8]) -> Vec<u8> {
    let recipients: Vec<&dyn age::Recipient> =
        to.iter().map(|r| r as &dyn age::Recipient).collect();
    let enc =
        age::Encryptor::with_recipients(recipients.into_iter()).expect("at least one recipient");
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).expect("age writes to memory");
    w.write_all(plain).expect("age writes to memory");
    w.finish().expect("age writes to memory");
    out
}

/// The plaintext of an age file, when `id` opens it.
pub fn age_decrypt(id: &age::pq::Identity, file: &[u8]) -> Option<Vec<u8>> {
    let dec = age::Decryptor::new(file).ok()?;
    let mut reader = dec
        .decrypt(std::iter::once(id as &dyn age::Identity))
        .ok()?;
    let mut out = Vec::new();
    reader.read_to_end(&mut out).ok()?;
    Some(out)
}

/// A direct seal: an age file to one recipient whose plaintext is the
/// binding followed by the value (SPEC.md line 1055).
pub fn direct_seal(to: &age::pq::Recipient, binding: &[u8], value: &[u8]) -> Vec<u8> {
    let mut plain = binding.to_vec();
    plain.extend_from_slice(value);
    age_encrypt(std::slice::from_ref(to), &plain)
}

/// The binding and value of a direct seal `id` opens.
pub fn open_direct(id: &age::pq::Identity, file: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let plain = age_decrypt(id, file)?;
    let n = binding_len(&plain)?;
    Some((plain[..n].to_vec(), plain[n..].to_vec()))
}

/// The owner tag of V2 (SPEC.md, Value encryption, Encodings): the 32-byte
/// BLAKE3 keyed hash, with `owner`'s owner key, of the binding of a member's
/// own private value followed by its value.
pub fn owner_tag(owner: &Member, binding: &[u8], value: &[u8]) -> [u8; 32] {
    let mut tagged = binding.to_vec();
    tagged.extend_from_slice(value);
    *blake3::keyed_hash(&owner.owner_key(), &tagged).as_bytes()
}

/// A member's own private value as `owner`'s own code writes it (V2): a
/// direct seal to `owner` whose plaintext is the binding (slot kind `0x04`),
/// the owner tag and the value.
pub fn own_seal(owner: &Member, binding: &[u8], value: &[u8]) -> Vec<u8> {
    let mut plain = binding.to_vec();
    plain.extend_from_slice(&owner_tag(owner, binding, value));
    plain.extend_from_slice(value);
    age_encrypt(std::slice::from_ref(&owner.recipient()), &plain)
}

/// A wrap's plaintext (SPEC.md line 1012).
pub fn envelope_plaintext(
    vault_id: &[u8; 16],
    aud: &Aud,
    epoch: &[u8; 16],
    key: &[u8; 32],
) -> Vec<u8> {
    let mut out = ENVELOPE_TAG.as_bytes().to_vec();
    out.push(0);
    out.extend_from_slice(vault_id);
    out.extend(aud.encode());
    out.extend_from_slice(epoch);
    out.extend_from_slice(key);
    out
}

/// A wrap of `key` to `to`, one stanza each.
pub fn wrap(
    to: &[age::pq::Recipient],
    vault_id: &[u8; 16],
    aud: &Aud,
    epoch: &[u8; 16],
    key: &[u8; 32],
) -> Vec<u8> {
    age_encrypt(to, &envelope_plaintext(vault_id, aud, epoch, key))
}

/// What a wrap holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unwrapped {
    pub vault_id: [u8; 16],
    pub audience: Vec<u8>,
    pub epoch: [u8; 16],
    pub key: [u8; 32],
}

/// Open a wrap with `id`.
pub fn unwrap(id: &age::pq::Identity, file: &[u8]) -> Option<Unwrapped> {
    let plain = age_decrypt(id, file)?;
    parse_envelope(&plain)
}

/// The fields of a wrap's plaintext, with every 64-bit length addition
/// checked.
pub fn parse_envelope(plain: &[u8]) -> Option<Unwrapped> {
    let rest = plain
        .strip_prefix(ENVELOPE_TAG.as_bytes())?
        .strip_prefix(&[0u8])?;
    let vault_id = rest.get(..16)?.try_into().ok()?;
    let name_len = usize::try_from(u64::from_be_bytes(rest.get(17..25)?.try_into().ok()?)).ok()?;
    let aud_end = name_len.checked_add(25)?;
    let epoch_end = aud_end.checked_add(16)?;
    let key_end = epoch_end.checked_add(32)?;
    let audience = rest.get(16..aud_end)?.to_vec();
    let epoch = rest.get(aud_end..epoch_end)?.try_into().ok()?;
    let key = rest.get(epoch_end..key_end)?.try_into().ok()?;
    (rest.len() == key_end).then_some(())?;
    Some(Unwrapped {
        vault_id,
        audience,
        epoch,
        key,
    })
}

/// The stanza tags of an age file's header.
pub fn stanzas(file: &[u8]) -> Option<Vec<String>> {
    murk_cli::quantum::header_stanza_tags(file)
}

/// Whether an age file has only `mlkem768x25519` stanzas besides at most one
/// GREASE stanza, and `count` of them (SPEC.md lines 997 and 1325).
pub fn stanzas_ok(file: &[u8], count: usize) -> Result<(), String> {
    let tags = stanzas(file).ok_or("not an age v1 file")?;
    let grease = tags.iter().filter(|t| t.ends_with("-grease")).count();
    let pq = tags.iter().filter(|t| *t == PQ_TAG).count();
    if grease > 1 {
        return Err(format!("{grease} GREASE stanzas"));
    }
    if pq + grease != tags.len() {
        return Err(format!("a stanza that is not {PQ_TAG}: {tags:?}"));
    }
    if pq != count {
        return Err(format!("{pq} {PQ_TAG} stanzas for an audience of {count}"));
    }
    Ok(())
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn unb64(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

pub fn hex16(text: &str) -> Option<[u8; 16]> {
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

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where a ciphertext sits in a 4.0 file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    /// The `wrap` of an audience's envelope.
    Wrap(Aud),
    /// A value sealed with an audience key: `secrets.*.shared`,
    /// `secrets.*.grouped.*` or `meta`.
    Sealed(Aud, Slot),
    /// A direct seal: `secrets.*.scoped.*` or `agents.*`.
    Direct(Fp, Slot),
}

impl Place {
    pub fn label(&self) -> String {
        match self {
            Self::Wrap(a) => format!("wrap {}", a.label()),
            Self::Sealed(a, Slot::Secret(n)) => format!("{n} ({})", a.label()),
            Self::Sealed(a, s) => format!("{s:?} ({})", a.label()),
            Self::Direct(fp, Slot::Secret(n) | Slot::Own(n)) => {
                format!("{n} (private {})", fp.short())
            }
            Self::Direct(fp, s) => format!("{s:?} (private {})", fp.short()),
        }
    }

    /// The audience whose members may read this ciphertext.
    pub fn audience(&self) -> Aud {
        match self {
            Self::Wrap(a) | Self::Sealed(a, _) => a.clone(),
            Self::Direct(fp, _) => Aud::Private(*fp),
        }
    }
}

/// The decrypted meta of a 4.0 vault, as far as the oracles need it. Field
/// names follow SPEC.md line 972 and the 3.0 meta: `recipients`, `groups`,
/// `grants` (name → record with `pubkey`, `issuer`, `anchors`) and
/// `revoked_grants`.
#[derive(Clone, Debug, Default)]
pub struct Meta {
    pub names: BTreeMap<String, String>,
    pub groups: BTreeMap<String, BTreeSet<String>>,
    pub grant_keys: BTreeSet<String>,
    pub grants: BTreeMap<String, serde_json::Value>,
    pub revoked_grants: BTreeSet<String>,
    pub raw: serde_json::Value,
}

impl Meta {
    fn from_json(raw: serde_json::Value) -> Self {
        let names = raw["recipients"]
            .as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let groups = raw["groups"]
            .as_object()
            .map(|o| {
                o.iter()
                    .map(|(g, m)| {
                        let members = m
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default();
                        (g.clone(), members)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let grants: BTreeMap<String, serde_json::Value> = raw["grants"]
            .as_object()
            .map(|o| o.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        let grant_keys = grants
            .values()
            .filter_map(|g| g["pubkey"].as_str().map(str::to_string))
            .collect();
        let revoked_grants = raw["revoked_grants"]
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        Self {
            names,
            groups,
            grant_keys,
            grants,
            revoked_grants,
            raw,
        }
    }
}

/// A 4.0 vault file.
#[derive(Clone, Debug)]
pub struct Vault4 {
    pub json: Json,
}

impl Vault4 {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let json = Json::parse(bytes)?;
        Ok(Self { json })
    }

    /// The file as murk writes it: pretty JSON and a final newline.
    pub fn bytes(&self) -> Vec<u8> {
        self.json.pretty()
    }

    pub fn version(&self) -> Option<&str> {
        self.json.get("version")?.as_str()
    }

    /// Whether the header says 4.x.
    pub fn is_pq(&self) -> bool {
        self.version().is_some_and(|v| v.starts_with("4."))
    }

    pub fn vault_id(&self) -> Option<[u8; 16]> {
        hex16(self.json.get("vault_id")?.as_str()?)
    }

    pub fn generation(&self) -> u64 {
        self.json
            .get("generation")
            .and_then(Json::as_u64)
            .unwrap_or(0)
    }

    pub fn recipients(&self) -> Vec<String> {
        self.json
            .get("recipients")
            .map(Json::strings)
            .unwrap_or_default()
    }

    /// The recipient fingerprint of each listed key that parses as `age1pq1…`.
    pub fn recipient_fps(&self) -> BTreeSet<String> {
        self.recipients()
            .iter()
            .filter(|r| r.starts_with("age1pq1"))
            .map(|r| keys::recipient_fp(r).to_string())
            .collect()
    }

    /// `bindings`: recipient fingerprint → verifying key (base64).
    pub fn bindings(&self) -> BTreeMap<String, String> {
        self.json
            .get("bindings")
            .map(|b| {
                b.entries()
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The pair (recipient fp, signer fp) of each `bindings` entry.
    pub fn pairs(&self) -> BTreeMap<String, String> {
        self.bindings()
            .into_iter()
            .map(|(r, vk)| {
                let s = unb64(&vk).map_or_else(String::new, |vk| keys::signer_fp(&vk).to_string());
                (r, s)
            })
            .collect()
    }

    /// Set the `bindings` entry of `recipient` to `vk`, keeping the map
    /// sorted as murk serializes it.
    pub fn set_binding(&mut self, recipient: &Fp, vk: &[u8]) {
        if self.json.get("bindings").is_none() {
            self.json.set("bindings", Json::obj());
        }
        if let Some(b) = self.json.get_mut("bindings") {
            b.set(&recipient.to_string(), Json::str(b64(vk)));
            b.sort_keys();
        }
    }

    /// Remove the `bindings` entry of `recipient`.
    pub fn drop_binding(&mut self, recipient: &Fp) {
        if let Some(b) = self.json.get_mut("bindings") {
            b.remove(&recipient.to_string());
        }
    }

    /// The envelope of an audience: its epoch and wrap.
    pub fn envelope(&self, aud: &Aud) -> Option<([u8; 16], Vec<u8>)> {
        let env = match aud {
            Aud::Shared => self.json.at(&["envelopes", "shared"])?,
            Aud::Group(g) => self.json.at(&["envelopes", "groups", g])?,
            Aud::Private(_) => return None,
        };
        Some((
            hex16(env.get("epoch")?.as_str()?)?,
            unb64(env.get("wrap")?.as_str()?)?,
        ))
    }

    /// Every envelope in the file.
    pub fn envelopes(&self) -> Vec<(Aud, [u8; 16], Vec<u8>)> {
        let mut out = Vec::new();
        if let Some((e, w)) = self.envelope(&Aud::Shared) {
            out.push((Aud::Shared, e, w));
        }
        if let Some(groups) = self.json.at(&["envelopes", "groups"]) {
            for (g, _) in groups.entries() {
                let aud = Aud::Group(g.clone());
                if let Some((e, w)) = self.envelope(&aud) {
                    out.push((aud, e, w));
                }
            }
        }
        out
    }

    /// Every ciphertext in the file, by place.
    pub fn ciphertexts(&self) -> Vec<(Place, Vec<u8>)> {
        let mut out: Vec<(Place, Vec<u8>)> = self
            .envelopes()
            .into_iter()
            .map(|(a, _, w)| (Place::Wrap(a), w))
            .collect();
        if let Some(meta) = self.json.get("meta").and_then(Json::as_str).and_then(unb64) {
            out.push((Place::Sealed(Aud::Shared, Slot::Meta), meta));
        }
        if let Some(agents) = self.json.get("agents") {
            for (k, v) in agents.entries() {
                if let (Some(fp), Some(blob)) = (Fp::parse(k), v.as_str().and_then(unb64)) {
                    out.push((Place::Direct(fp, Slot::GrantRecord), blob));
                }
            }
        }
        if let Some(secrets) = self.json.get("secrets") {
            for (name, entry) in secrets.entries() {
                let slot = Slot::Secret(name.clone());
                if let Some(blob) = entry
                    .get("shared")
                    .and_then(Json::as_str)
                    .filter(|s| !s.is_empty())
                    .and_then(unb64)
                {
                    out.push((Place::Sealed(Aud::Shared, slot.clone()), blob));
                }
                if let Some(grouped) = entry.get("grouped") {
                    for (g, v) in grouped.entries() {
                        if let Some(blob) = v.as_str().and_then(unb64) {
                            out.push((Place::Sealed(Aud::Group(g.clone()), slot.clone()), blob));
                        }
                    }
                }
                if let Some(scoped) = entry.get("scoped") {
                    for (k, v) in scoped.entries() {
                        if let (Some(fp), Some(blob)) = (Fp::parse(k), v.as_str().and_then(unb64)) {
                            out.push((Place::Direct(fp, slot.clone()), blob));
                        }
                    }
                }
            }
        }
        out
    }

    /// The slot a `scoped` entry of secret `name` for `fp` has in this
    /// file: a grant's copy (a key of `agents`) is a secret value, kind
    /// `0x01`; every other recipient's is that member's own private value,
    /// kind `0x04` with the owner tag (V2).
    pub fn scoped_slot(&self, fp: &Fp, name: &str) -> Slot {
        let grant = self
            .json
            .get("agents")
            .is_some_and(|a| a.get(&fp.to_string()).is_some());
        if grant {
            Slot::Secret(name.to_string())
        } else {
            Slot::Own(name.to_string())
        }
    }

    /// The binding a ciphertext at `place` must carry in this file.
    pub fn binding_at(&self, place: &Place) -> Option<Vec<u8>> {
        let id = self.vault_id()?;
        Some(match place {
            Place::Wrap(_) => return None,
            Place::Sealed(aud, slot) => {
                let (epoch, _) = self.envelope(aud)?;
                binding(FORMAT_SEALED, &id, aud, Some(&epoch), slot)
            }
            Place::Direct(fp, Slot::Secret(n) | Slot::Own(n)) => binding(
                FORMAT_DIRECT,
                &id,
                &Aud::Private(*fp),
                None,
                &self.scoped_slot(fp, n),
            ),
            Place::Direct(fp, slot) => binding(FORMAT_DIRECT, &id, &Aud::Private(*fp), None, slot),
        })
    }

    /// The audience key `who` gets from the envelope of `aud`, checked
    /// against the envelope's place.
    pub fn audience_key(&self, aud: &Aud, who: &Member) -> Option<[u8; 32]> {
        let (epoch, wrap) = self.envelope(aud)?;
        let u = unwrap(&who.identity(), &wrap)?;
        (u.vault_id == self.vault_id()? && u.audience == aud.encode() && u.epoch == epoch)
            .then_some(u.key)
    }

    /// The plaintext of the ciphertext at `place` for `who`, through the
    /// envelope this file holds and the binding of the place.
    pub fn open_as(&self, place: &Place, blob: &[u8], who: &Member) -> Option<Vec<u8>> {
        match place {
            Place::Wrap(aud) => self.audience_key(aud, who).map(|k| k.to_vec()),
            Place::Sealed(aud, _) => {
                let key = self.audience_key(aud, who)?;
                let (epoch, _) = self.envelope(aud)?;
                (blob_epoch(blob)? == epoch).then_some(())?;
                open(&key, &self.binding_at(place)?, blob)
            }
            Place::Direct(fp, slot) => {
                let (bound, value) = open_direct(&who.identity(), blob)?;
                (bound == self.binding_at(place)?).then_some(())?;
                match slot {
                    Slot::Secret(n) | Slot::Own(n)
                        if matches!(self.scoped_slot(fp, n), Slot::Own(_)) =>
                    {
                        // A member's own private value: the owner tag of V2
                        // follows the binding, made with the owner's key.
                        let (tag, value) = value.split_at_checked(32)?;
                        (owner_tag(who, &bound, value) == tag).then(|| value.to_vec())
                    }
                    _ => Some(value),
                }
            }
        }
    }

    /// The meta, read by `who`.
    pub fn meta(&self, who: &Member) -> Option<Meta> {
        let blob = unb64(self.json.get("meta")?.as_str()?)?;
        let plain = self.open_as(&Place::Sealed(Aud::Shared, Slot::Meta), &blob, who)?;
        Some(Meta::from_json(serde_json::from_slice(&plain).ok()?))
    }

    /// `sig`: the signer's recipient fingerprint, the view and the signature.
    pub fn sig(&self) -> Option<(String, u64, Vec<u8>)> {
        let sig = self.json.get("sig")?;
        Some((
            sig.get("signer")?.as_str()?.to_string(),
            sig.get("v")?.as_u64()?,
            unb64(sig.get("sig")?.as_str()?)?,
        ))
    }

    /// Rewrite the file as the canonical document of the signed message
    /// (SPEC.md, Encodings, "The signed message"), with `sig` last when there
    /// is one: what murk writes, pretty-printed.
    pub fn canonicalize(&mut self) {
        let sig = self.json.get("sig").cloned();
        let mut doc = canonical(&self.json);
        if let Some(sig) = sig {
            doc.set("sig", sig);
        }
        self.json = doc;
    }

    /// The signed message of view 3 (SPEC.md, Encodings): the domain tag and
    /// the compact JSON of the canonical document of the vault without `sig`,
    /// whatever order or omissions the file itself has.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut msg = SIG_V3_PREFIX.to_vec();
        msg.extend(canonical(&self.json).compact());
        msg
    }

    /// The fork fingerprint: the first 16 bytes of the SHA-256 of the signed
    /// message (SPEC.md line 1112).
    pub fn fork_fp(&self) -> [u8; 16] {
        Sha256::digest(self.signed_message())[..16]
            .try_into()
            .expect("16 of 32 bytes")
    }

    /// Whether the signature verifies under the file's own `bindings` entry
    /// for its signer.
    pub fn signature_verifies(&self) -> bool {
        let Some((signer, v, sig)) = self.sig() else {
            return false;
        };
        let Some(vk) = self.bindings().get(&signer).and_then(|b| unb64(b)) else {
            return false;
        };
        v == 3 && keys::verify(&vk, keys::CTX_VAULT, &self.signed_message(), &sig)
    }

    /// Sign the file as `signer` (a recipient fingerprint) with `key`, under
    /// `context` (the vault context unless a row tests another). The file is
    /// put in murk's order first, so its bytes are what murk would write.
    pub fn sign_with(&mut self, signer: &Fp, key: &SigningKey, context: &str) {
        self.json.remove("sig");
        self.canonicalize();
        let sig = key.sign(context, &self.signed_message());
        let mut s = Json::obj();
        s.set("signer", Json::str(signer.to_string()));
        s.set("v", Json::num(3));
        s.set("sig", Json::str(b64(&sig)));
        self.json.set("sig", s);
    }

    /// Sign as `who` with their own key, as their own code would.
    pub fn sign(&mut self, who: &Member) {
        self.sign_with(&who.recipient_fp(), &who.signing_key(), keys::CTX_VAULT);
    }

    pub fn strip_sig(&mut self) {
        self.json.remove("sig");
    }

    /// The shared audience: the recipients that are not grants, by recipient
    /// fingerprint (SPEC.md line 993).
    pub fn shared_audience(&self, meta: &Meta) -> BTreeSet<String> {
        self.recipient_fps()
            .into_iter()
            .filter(|fp| !meta.grant_keys.contains(fp))
            .collect()
    }

    /// The members an audience has in this revision, by recipient
    /// fingerprint.
    pub fn audience_members(&self, aud: &Aud, meta: &Meta) -> BTreeSet<String> {
        match aud {
            Aud::Shared => self.shared_audience(meta),
            Aud::Group(g) => meta.groups.get(g).cloned().unwrap_or_default(),
            Aud::Private(fp) => BTreeSet::from([fp.to_string()]),
        }
    }

    /// The secrets a file holds under each place kind, for listings.
    pub fn secret_names(&self) -> BTreeSet<String> {
        self.json
            .get("secrets")
            .map(|s| s.entries().iter().map(|(k, _)| k.clone()).collect())
            .unwrap_or_default()
    }

    /// The `revoked_at` marker of a schema entry.
    pub fn revoked_at(&self, name: &str) -> Option<String> {
        self.json
            .at(&["schema", name, "revoked_at"])
            .and_then(Json::as_str)
            .map(str::to_string)
    }
}

/// Who opens each ciphertext of `vault`, among `who`, by place label. Opens
/// through the file's own envelopes and bindings, without murk.
pub fn readers(vault: &Vault4, who: &[&Member]) -> BTreeMap<Place, BTreeSet<String>> {
    vault
        .ciphertexts()
        .into_iter()
        .map(|(place, blob)| {
            let names = who
                .iter()
                .filter(|m| vault.open_as(&place, &blob, m).is_some())
                .map(|m| m.recipient_fp().to_string())
                .collect();
            (place, names)
        })
        .collect()
}

/// Whether `who` opens `blob` with an audience key `key` it kept from
/// earlier, under any binding: key material retained from before a removal
/// (SPEC.md line 1316, property 2a). The binding does not matter for the
/// question, so the AEAD is opened against the binding of each place the
/// blob could have come from.
pub fn opens_with_retained(vault: &Vault4, place: &Place, blob: &[u8], key: &[u8; 32]) -> bool {
    let Some(id) = vault.vault_id() else {
        return false;
    };
    let Some(epoch) = blob_epoch(blob) else {
        return false;
    };
    match place {
        Place::Sealed(aud, slot) => open(
            key,
            &binding(FORMAT_SEALED, &id, aud, Some(&epoch), slot),
            blob,
        )
        .is_some(),
        _ => false,
    }
}

/// The top-level fields of the signed message, in order (SPEC.md, Encodings).
const TOP_ORDER: [&str; 14] = [
    "version",
    "created",
    "vault_name",
    "repo",
    "vault_id",
    "generation",
    "recipients",
    "bindings",
    "schema",
    "policy",
    "envelopes",
    "agents",
    "secrets",
    "meta",
];

/// A schema entry's fields, in 3.0's order.
const SCHEMA_ORDER: [&str; 8] = [
    "description",
    "example",
    "tags",
    "created",
    "updated",
    "rotation_interval_days",
    "expires_at",
    "revoked_at",
];

fn is_empty(v: &Json) -> bool {
    match v {
        Json::Null => true,
        Json::Str(s) => s.is_empty(),
        Json::Arr(a) => a.is_empty(),
        Json::Obj(o) => o.is_empty(),
        _ => false,
    }
}

/// A map with its keys sorted by their UTF-8 bytes, each value through `f`.
fn sorted_map(v: &Json, f: impl Fn(&Json) -> Json) -> Json {
    let mut fields: Vec<(String, Json)> =
        v.entries().iter().map(|(k, x)| (k.clone(), f(x))).collect();
    fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Json::Obj(fields)
}

/// A struct with `order`'s fields that `keep` keeps, in that order.
fn ordered(
    v: &Json,
    order: &[&str],
    keep: impl Fn(&str, &Json) -> bool,
    f: impl Fn(&str, &Json) -> Json,
) -> Json {
    Json::Obj(
        order
            .iter()
            .filter_map(|k| {
                v.get(k)
                    .filter(|x| keep(k, x))
                    .map(|x| (k.to_string(), f(k, x)))
            })
            .collect(),
    )
}

/// The canonical document of the signed message of `file` (its `sig`
/// dropped): the field order, the omissions and the sorted maps of SPEC.md's
/// "The signed message". A field the order does not know goes last, in file
/// order, so a forged unknown field is still signed over.
pub fn canonical(file: &Json) -> Json {
    let top_keep = |k: &str, x: &Json| match k {
        "repo" | "agents" => !is_empty(x),
        "policy" => !matches!(x, Json::Null),
        _ => true,
    };
    let mut doc = ordered(file, &TOP_ORDER, top_keep, |k, x| match k {
        "bindings" | "agents" => sorted_map(x, Json::clone),
        "schema" => sorted_map(x, |e| {
            ordered(
                e,
                &SCHEMA_ORDER,
                // Optional fields are omitted only when unset (`null` or
                // absent), so a set empty string stays; `tags` only when
                // not empty (SPEC.md, Encodings).
                |k, x| match k {
                    "description" => true,
                    "tags" => !is_empty(x),
                    _ => !matches!(x, Json::Null),
                },
                |_, x| x.clone(),
            )
        }),
        "envelopes" => ordered(
            x,
            &["shared", "groups"],
            |k, g| k == "shared" || !is_empty(g),
            |k, e| {
                let envelope =
                    |e: &Json| ordered(e, &["epoch", "wrap"], |_, _| true, |_, x| x.clone());
                if k == "groups" {
                    sorted_map(e, envelope)
                } else {
                    envelope(e)
                }
            },
        ),
        "secrets" => sorted_map(x, |e| {
            let mut entry = ordered(
                e,
                &["shared", "scoped", "grouped"],
                |k, x| k == "shared" || !is_empty(x),
                |k, x| {
                    if k == "shared" {
                        x.clone()
                    } else {
                        sorted_map(x, Json::clone)
                    }
                },
            );
            if entry.get("shared").is_none() {
                let mut with = Json::obj();
                with.set("shared", Json::str(""));
                for (k, v) in entry.entries() {
                    with.set(k, v.clone());
                }
                entry = with;
            }
            entry
        }),
        _ => x.clone(),
    });
    for (k, x) in file.entries() {
        if k != "sig" && !TOP_ORDER.contains(&k.as_str()) {
            doc.set(k, x.clone());
        }
    }
    doc
}

/// The members hash of an epoch (SPEC.md, Encodings): SHA-256 of
/// `murk.members.v1`, a zero byte and the members' 32-byte recipient
/// fingerprints sorted bytewise, as 64 hex characters.
pub fn members_hash(members: &[Fp]) -> String {
    let mut fps: Vec<[u8; 32]> = members.iter().map(|f| f.0).collect();
    fps.sort_unstable();
    let mut h = Sha256::new();
    h.update(b"murk.members.v1");
    h.update([0u8]);
    for fp in &fps {
        h.update(fp);
    }
    to_hex(&h.finalize())
}
