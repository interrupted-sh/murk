// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The 4.0 file: its types, the strict reader, the canonical signed message,
//! the file bytes and the ML-DSA-44 signature (SPEC.md, File layout, Version,
//! Encodings, Signatures in a 4.0 vault).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Serialize;
use sha2::{Digest, Sha256};

use super::json::{self, Fields, Path, Value};
use crate::pq::{Fingerprint, PqVerifyingKey, SignatureContext};
use crate::types::{Policy, SchemaEntry, SecretEntry, StoredHandover};
use crate::validate::show;

/// The version a 4.0 vault carries.
pub const VERSION: &str = "4.0";
/// The signed view of a 4.0 vault.
pub const SIG_VIEW: u64 = 3;
/// The prefix of the signed message of view 3.
pub const SIG_PREFIX: &[u8] = b"murk.vault.sig.v3\n";
/// Length of an ML-DSA-44 signature.
pub const SIG_LEN: usize = 2420;

/// The envelope of `shared` or of one group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Envelope {
    /// 32 lowercase hex characters.
    pub epoch: String,
    /// Base64 of the wrap, an age file.
    pub wrap: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Envelopes {
    pub shared: Envelope,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, Envelope>,
}

/// `sig`: the signer's recipient fingerprint, the view and the signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Sig {
    pub signer: String,
    pub v: u64,
    pub sig: String,
}

/// `migrated.groups[G]`: who staged the group's envelope and values in 3.x,
/// the digest the staging signed and the staging signature (SPEC.md, Moving
/// a 3.x vault to 4.0, M4 and M5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigratedGroup {
    /// The stager's legacy recipient, as murk prints it.
    pub by: String,
    /// The staging's base digest: 64 lowercase hex characters.
    pub base: String,
    /// Base64 ML-DSA-44 signature of the staging, under the stager's new key.
    pub sig: String,
}

/// `migrated.private[R][K]`: the base digest and signature of one private
/// value the owner (new recipient fingerprint `R`) staged for the move.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MigratedPrivate {
    /// The staged value's base digest: 64 lowercase hex characters.
    pub base: String,
    /// Base64 ML-DSA-44 signature of the staging, under the owner's new key.
    pub sig: String,
}

/// `migrated`: the record of the move from 3.x that made this vault (SPEC.md,
/// Moving a 3.x vault to 4.0, M5). Only a vault moved with `murk circle
/// migrate` has it; every later save and keyed merge carries it byte for
/// byte. The fields serialize in the order the SPEC gives, all always
/// present.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Migrated {
    /// The base's 3.x fork fingerprint: 32 lowercase hex characters.
    pub base: String,
    /// The base's generation. The vault is numbered above it.
    pub base_generation: u64,
    /// Each current statement of the base, as stored in the 3.x meta, sorted
    /// strictly by old recipient.
    pub handovers: Vec<StoredHandover>,
    /// Group → its staging, for each group whose staged envelope and values
    /// the switch carries.
    pub groups: BTreeMap<String, MigratedGroup>,
    /// New recipient fingerprint → private value name → its staging.
    pub private: BTreeMap<String, BTreeMap<String, MigratedPrivate>>,
    /// Groups the switch deleted, sorted, each once.
    pub delete_groups: Vec<String>,
    /// Old recipients whose private values the switch dropped, sorted, each
    /// once.
    pub drop_private: Vec<String>,
}

impl Migrated {
    /// The SHA-256 of the canonical (compact) JSON of the record, as 64
    /// lowercase hex characters: `migration.migrated_sha256` of the trust
    /// file (SPEC.md, Encodings).
    pub fn sha256_hex(&self) -> String {
        let json = serde_json::to_vec(self).expect("a migrated record serializes");
        super::seal::hex(&Sha256::digest(json))
    }
}

/// Every field of a 4.0 vault but `sig`, in the order of the signed message.
/// Maps are `BTreeMap`s, so their keys serialize sorted by their UTF-8 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Body {
    pub version: String,
    pub created: String,
    pub vault_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub repo: String,
    pub vault_id: String,
    pub generation: u64,
    pub recipients: Vec<String>,
    /// Recipient fingerprint → base64 ML-DSA-44 verifying key.
    pub bindings: BTreeMap<String, String>,
    pub schema: BTreeMap<String, SchemaEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
    pub envelopes: Envelopes,
    /// Grant recipient fingerprint → base64 direct seal of its record.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub agents: BTreeMap<String, String>,
    /// `scoped` is keyed by recipient fingerprint.
    pub secrets: BTreeMap<String, SecretEntry>,
    pub meta: String,
    /// The record of the move from 3.x, last in the signed message; absent
    /// from every vault that was not moved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub migrated: Option<Migrated>,
}

/// A 4.0 vault file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vault4 {
    pub body: Body,
    pub sig: Option<Sig>,
}

#[derive(Serialize)]
struct File<'a> {
    #[serde(flatten)]
    body: &'a Body,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: &'a Option<Sig>,
}

impl Vault4 {
    /// The signed message of view 3: the prefix and the compact JSON of the
    /// vault without `sig`.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut msg = SIG_PREFIX.to_vec();
        serde_json::to_writer(&mut msg, &self.body).expect("a vault serializes");
        msg
    }

    /// The fork fingerprint: the first 16 bytes of the SHA-256 of the signed
    /// message, as 32 hex characters.
    pub fn fork_fingerprint(&self) -> String {
        super::seal::hex(&Sha256::digest(self.signed_message())[..16])
    }

    /// The file as murk writes it: pretty JSON, `sig` last, a final newline.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = serde_json::to_vec_pretty(&File {
            body: &self.body,
            sig: &self.sig,
        })
        .expect("a vault serializes");
        out.push(b'\n');
        out
    }

    /// Sign as `signer` (a recipient fingerprint) with `key`.
    pub fn sign(
        &mut self,
        signer: &Fingerprint,
        key: &crate::pq::PqSigningKey,
    ) -> Result<(), String> {
        let sig = key.sign(SignatureContext::VAULT, &self.signed_message())?;
        self.sig = Some(Sig {
            signer: signer.to_string(),
            v: SIG_VIEW,
            sig: STANDARD.encode(sig),
        });
        Ok(())
    }

    /// The vault id as bytes. The reader checked its form.
    pub fn vault_id(&self) -> [u8; 16] {
        super::seal::unhex16(&self.body.vault_id).expect("a read vault has a valid id")
    }
}

/// Whether a file with `version` goes to this reader: major 4, and every
/// later major, which this reader refuses as written by a newer murk.
pub fn is_pq_version(version: &str) -> bool {
    version
        .split('.')
        .next()
        .and_then(|m| m.parse::<u32>().ok())
        .is_some_and(|m| m >= 4)
}

/// The version check of SPEC.md, Version: only `4.0`; a later minor of 4
/// and any major above 4 come from a newer murk.
pub fn check_version(v: &str) -> Result<(), String> {
    if v == VERSION {
        return Ok(());
    }
    let mut parts = v.split('.');
    let major = parts.next().unwrap_or("");
    let numeric = |s: &str| {
        !s.is_empty()
            && s.len() <= 9
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0'))
    };
    let rest: Vec<&str> = parts.collect();
    let well_formed =
        numeric(major) && (1..=2).contains(&rest.len()) && rest.iter().all(|p| numeric(p));
    if well_formed && major.parse::<u32>().is_ok_and(|m| m >= 4) {
        return Err(format!(
            "this vault was written by a newer murk: vault version {}. This murk reads vault \
             versions 2.x, 3.x and 4.0. Upgrade murk to read it",
            show(v)
        ));
    }
    Err(format!("unsupported vault version: {}", show(v)))
}

/// Decode canonical padded base64: a value whose re-encoding differs (no
/// padding, non-zero padding bits, whitespace) is refused.
pub fn b64(path: &Path, text: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(text)
        .ok()
        .filter(|bytes| STANDARD.encode(bytes) == text)
        .ok_or_else(|| path.err("not canonical padded base64"))
}

/// A full recipient fingerprint.
pub fn fp(path: &Path, text: &str) -> Result<Fingerprint, String> {
    Fingerprint::from_str(text).map_err(|_| {
        path.err(format!(
            "{} is not a full fingerprint (SHA256: and 43 base64 characters)",
            show(text)
        ))
    })
}

/// A pair entry: `pq <recipient fingerprint> <signer fingerprint>`.
pub fn pair_entry(path: &Path, text: &str) -> Result<(Fingerprint, Fingerprint), String> {
    let mut parts = text.split(' ');
    let (Some("pq"), Some(r), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(path.err(format!(
            "{} is not a pair entry (pq SHA256:<recipient> SHA256:<signer>)",
            show(text)
        )));
    };
    Ok((fp(path, r)?, fp(path, s)?))
}

fn strings(path: &Path, v: &Value) -> Result<Vec<String>, String> {
    v.arr(path)?
        .iter()
        .map(|x| x.str(path).map(str::to_string))
        .collect()
}

fn schema_entry(path: &Path, v: &Value) -> Result<SchemaEntry, String> {
    let f = v.fields(
        path,
        &[
            "description",
            "example",
            "tags",
            "created",
            "updated",
            "rotation_interval_days",
            "expires_at",
            "revoked_at",
        ],
    )?;
    let days = f
        .get("rotation_interval_days")
        .map(|d| {
            let p = f.path("rotation_interval_days");
            u32::try_from(d.uint(&p)?).map_err(|_| p.err("out of range"))
        })
        .transpose()?;
    Ok(SchemaEntry {
        description: f.string("description")?,
        example: f.opt_string("example")?,
        tags: f
            .get("tags")
            .map(|t| strings(&f.path("tags"), t))
            .transpose()?
            .unwrap_or_default(),
        created: f.opt_string("created")?,
        updated: f.opt_string("updated")?,
        rotation_interval_days: days,
        expires_at: f.opt_string("expires_at")?,
        revoked_at: f.opt_string("revoked_at")?,
    })
}

fn envelope(path: &Path, v: &Value) -> Result<Envelope, String> {
    let f = v.fields(path, &["epoch", "wrap"])?;
    let epoch = f.string("epoch")?;
    if super::seal::unhex16(&epoch).is_none() {
        return Err(f.path("epoch").err("not 32 lowercase hex characters"));
    }
    let wrap = f.string("wrap")?;
    b64(&f.path("wrap"), &wrap)?;
    Ok(Envelope { epoch, wrap })
}

/// A map of string values, each checked by `check`.
fn string_map(
    path: &Path,
    v: &Value,
    check: impl Fn(&Path, &str, &str) -> Result<(), String>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (k, x) in v.map(path)? {
        let p = path.at(k);
        let s = x.str(&p)?;
        check(&p, k, s)?;
        out.insert(k.clone(), s.to_string());
    }
    Ok(out)
}

/// The members of the object `v`, which must be exactly the fields `order`,
/// each present once, in that order: the grammar of `migrated`.
fn exact_fields<'v, const N: usize>(
    path: &Path,
    v: &'v Value,
    order: [&str; N],
) -> Result<[&'v Value; N], String> {
    let members = v.map(path)?;
    if let Some((k, _)) = members.iter().find(|(k, _)| !order.contains(&k.as_str())) {
        return Err(path.at(k).err("unknown field"));
    }
    if let Some(name) = order
        .iter()
        .find(|name| !members.iter().any(|(k, _)| k == **name))
    {
        return Err(path.at(name).err("missing"));
    }
    // Keys are unique, all known and all present: a permutation of `order`.
    for ((k, _), name) in members.iter().zip(order) {
        if k.as_str() != name {
            return Err(path.at(k).err(format!(
                "out of order: the fields are {} in that order",
                order.join(", ")
            )));
        }
    }
    Ok(std::array::from_fn(|i| &members[i].1))
}

/// `len` lowercase hex characters.
fn lower_hex(path: &Path, text: &str, len: usize) -> Result<(), String> {
    if text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(path.err(format!("not {len} lowercase hex characters")))
    }
}

/// A string field holding canonical padded base64.
fn b64_field(path: &Path, v: &Value) -> Result<String, String> {
    let s = v.str(path)?;
    b64(path, s)?;
    Ok(s.to_string())
}

/// A legacy recipient in the form murk prints.
fn old_recipient(path: &Path, text: &str) -> Result<(), String> {
    if crate::recipients::canonical_recipient(text) == text
        && crate::crypto::parse_recipient(text).is_ok()
    {
        Ok(())
    } else {
        Err(path.err(format!(
            "{} is not a legacy recipient in the form murk prints",
            show(text)
        )))
    }
}

/// An array of strings, each checked by `check`, sorted strictly ascending
/// by their UTF-8 bytes (so each once).
fn sorted_strings(
    path: &Path,
    v: &Value,
    check: impl Fn(&Path, &str) -> Result<(), String>,
) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for x in v.arr(path)? {
        let s = x.str(path)?;
        check(path, s)?;
        if out.last().is_some_and(|last| last.as_str() >= s) {
            return Err(path.err(format!(
                "{} is out of order or listed twice: the list is sorted, each entry once",
                show(s)
            )));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

/// One stored handover statement: the SPEC's three fields, the statement a
/// canonical handover. Its old recipient is returned for the order check.
fn stored_handover(path: &Path, v: &Value) -> Result<(StoredHandover, String), String> {
    let [statement, old_sig, new_sig] = exact_fields(path, v, ["statement", "old_sig", "new_sig"])?;
    let statement_path = path.at("statement");
    let statement = b64_field(&statement_path, statement)?;
    let parsed = crate::handover::Statement::parse(&b64(&statement_path, &statement)?)
        .map_err(|e| statement_path.err(format!("not a canonical handover statement: {e}")))?;
    let stored = StoredHandover {
        statement,
        old_sig: b64_field(&path.at("old_sig"), old_sig)?,
        new_sig: b64_field(&path.at("new_sig"), new_sig)?,
    };
    Ok((stored, parsed.old_recipient))
}

/// Read `migrated` by the strict grammar: exactly the fields of SPEC.md M5 in
/// its order, canonical hex and base64, `handovers` sorted strictly by old
/// recipient, `delete_groups` and `drop_private` sorted and unique.
fn migrated(path: &Path, v: &Value) -> Result<Migrated, String> {
    let [
        base,
        base_generation,
        handovers,
        groups,
        private,
        delete_groups,
        drop_private,
    ] = exact_fields(
        path,
        v,
        [
            "base",
            "base_generation",
            "handovers",
            "groups",
            "private",
            "delete_groups",
            "drop_private",
        ],
    )?;
    let base_path = path.at("base");
    let base = base.str(&base_path)?.to_string();
    lower_hex(&base_path, &base, 32)?;
    let base_generation = base_generation.uint(&path.at("base_generation"))?;

    let hp = path.at("handovers");
    let mut stored = Vec::new();
    let mut last_old: Option<String> = None;
    for (i, x) in handovers.arr(&hp)?.iter().enumerate() {
        let ep = hp.at(&i.to_string());
        let (s, old) = stored_handover(&ep, x)?;
        if last_old.as_ref().is_some_and(|l| *l >= old) {
            return Err(ep.err(format!(
                "the statement for {} is out of order or a second one for the same key: statements are sorted by old recipient, one each",
                show(&old)
            )));
        }
        last_old = Some(old);
        stored.push(s);
    }

    let gp = path.at("groups");
    let mut group_map = BTreeMap::new();
    for (name, x) in groups.map(&gp)? {
        let p = gp.at(name);
        crate::validate::group_name(&gp.show(), name)?;
        let [by, base, sig] = exact_fields(&p, x, ["by", "base", "sig"])?;
        let (by_path, base_path) = (p.at("by"), p.at("base"));
        let by = by.str(&by_path)?;
        old_recipient(&by_path, by)?;
        let base = base.str(&base_path)?;
        lower_hex(&base_path, base, 64)?;
        group_map.insert(
            name.clone(),
            MigratedGroup {
                by: by.to_string(),
                base: base.to_string(),
                sig: b64_field(&p.at("sig"), sig)?,
            },
        );
    }

    let pp = path.at("private");
    let mut private_map = BTreeMap::new();
    for (owner, values) in private.map(&pp)? {
        let op = pp.at(owner);
        fp(&op, owner)?;
        let mut by_name = BTreeMap::new();
        for (k, x) in values.map(&op)? {
            let p = op.at(k);
            crate::validate::key_name(&op.show(), k)?;
            let [base, sig] = exact_fields(&p, x, ["base", "sig"])?;
            let base_path = p.at("base");
            let base = base.str(&base_path)?;
            lower_hex(&base_path, base, 64)?;
            by_name.insert(
                k.clone(),
                MigratedPrivate {
                    base: base.to_string(),
                    sig: b64_field(&p.at("sig"), sig)?,
                },
            );
        }
        private_map.insert(owner.clone(), by_name);
    }

    Ok(Migrated {
        base,
        base_generation,
        handovers: stored,
        groups: group_map,
        private: private_map,
        delete_groups: sorted_strings(&path.at("delete_groups"), delete_groups, |p, s| {
            crate::validate::group_name(&p.show(), s)
        })?,
        drop_private: sorted_strings(&path.at("drop_private"), drop_private, old_recipient)?,
    })
}

fn secret_entry(path: &Path, v: &Value) -> Result<SecretEntry, String> {
    let f = v.fields(path, &["shared", "scoped", "grouped"])?;
    let shared = f.string("shared")?;
    if !shared.is_empty() {
        b64(&f.path("shared"), &shared)?;
    }
    let fp_b64 = |p: &Path, k: &str, s: &str| {
        fp(p, k)?;
        b64(p, s).map(|_| ())
    };
    let group_b64 = |p: &Path, k: &str, s: &str| {
        crate::validate::group_name(&p.show(), k)?;
        b64(p, s).map(|_| ())
    };
    Ok(SecretEntry {
        shared,
        private: f
            .get("scoped")
            .map(|s| string_map(&f.path("scoped"), s, fp_b64))
            .transpose()?
            .unwrap_or_default(),
        grouped: f
            .get("grouped")
            .map(|g| string_map(&f.path("grouped"), g, group_b64))
            .transpose()?
            .unwrap_or_default(),
    })
}

/// Read a 4.0 vault by the strict grammar: two equal keys, an unknown field,
/// a number or base64 spelling other than the one murk writes, or a value of
/// the wrong type is refused, naming the field. The version is checked
/// first, so a file from a newer murk says so.
#[allow(clippy::too_many_lines)] // one step per top-level field of the file
pub fn parse(bytes: &[u8]) -> Result<Vault4, String> {
    if bytes.len() > crate::validate::MAX_VAULT_BYTES {
        return Err(format!(
            "the vault is larger than the {} MiB murk reads",
            crate::validate::MAX_VAULT_BYTES >> 20
        ));
    }
    // A newer murk's file says so, whatever else it holds: its version is
    // read leniently before the strict grammar runs.
    if let Some(v) = json::peek_version(bytes) {
        check_version(&v)?;
    }
    let doc = json::parse(bytes)?;
    let root = Path::root();
    let f = doc.fields(
        &root,
        &[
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
            "migrated",
            "sig",
        ],
    )?;
    let version = f.string("version")?;
    check_version(&version)?;
    let vault_id = f.string("vault_id")?;
    if super::seal::unhex16(&vault_id).is_none() {
        return Err(f.path("vault_id").err("not 32 lowercase hex characters"));
    }
    let generation = f.need("generation")?.uint(&f.path("generation"))?;
    if generation == 0 {
        return Err(f.path("generation").err("must be at least 1"));
    }
    let bindings = string_map(&f.path("bindings"), f.need("bindings")?, |p, k, s| {
        fp(p, k)?;
        let vk = b64(p, s)?;
        if vk.len() == PqVerifyingKey::LEN {
            Ok(())
        } else {
            Err(p.err(format!(
                "a verifying key of {} bytes, not {}",
                vk.len(),
                PqVerifyingKey::LEN
            )))
        }
    })?;
    let mut schema = BTreeMap::new();
    let sp = f.path("schema");
    for (k, v) in f.need("schema")?.map(&sp)? {
        schema.insert(k.clone(), schema_entry(&sp.at(k), v)?);
    }
    let policy = f
        .get("policy")
        .map(|v| {
            let p = f.path("policy");
            let pf = v.fields(&p, &["agent_allow_tags"])?;
            Ok::<_, String>(Policy {
                agent_allow_tags: pf
                    .get("agent_allow_tags")
                    .map(|t| strings(&pf.path("agent_allow_tags"), t))
                    .transpose()?
                    .unwrap_or_default(),
            })
        })
        .transpose()?;
    let ep = f.path("envelopes");
    let ef = f.need("envelopes")?.fields(&ep, &["shared", "groups"])?;
    let mut groups = BTreeMap::new();
    if let Some(g) = ef.get("groups") {
        let gp = ef.path("groups");
        for (name, v) in g.map(&gp)? {
            crate::validate::group_name(&gp.show(), name)?;
            groups.insert(name.clone(), envelope(&gp.at(name), v)?);
        }
    }
    let envelopes = Envelopes {
        shared: envelope(&ef.path("shared"), ef.need("shared")?)?,
        groups,
    };
    let agents = f
        .get("agents")
        .map(|a| {
            string_map(&f.path("agents"), a, |p, k, s| {
                fp(p, k)?;
                b64(p, s).map(|_| ())
            })
        })
        .transpose()?
        .unwrap_or_default();
    let mut secrets = BTreeMap::new();
    let secp = f.path("secrets");
    for (k, v) in f.need("secrets")?.map(&secp)? {
        secrets.insert(k.clone(), secret_entry(&secp.at(k), v)?);
    }
    let meta = f.string("meta")?;
    b64(&f.path("meta"), &meta)?;
    let migrated = f
        .get("migrated")
        .map(|m| migrated(&f.path("migrated"), m))
        .transpose()?;
    let sig = f.get("sig").map(|s| sig(&f.path("sig"), s)).transpose()?;
    Ok(Vault4 {
        body: Body {
            version,
            created: f.string("created")?,
            vault_name: f.string("vault_name")?,
            repo: f.opt_string("repo")?.unwrap_or_default(),
            vault_id,
            generation,
            recipients: strings(&f.path("recipients"), f.need("recipients")?)?,
            bindings,
            schema,
            policy,
            envelopes,
            agents,
            secrets,
            meta,
            migrated,
        },
        sig,
    })
}

fn sig(path: &Path, v: &Value) -> Result<Sig, String> {
    let f: Fields<'_> = v.fields(path, &["signer", "v", "sig"])?;
    let s = Sig {
        signer: f.string("signer")?,
        v: f.need("v")?.uint(&f.path("v"))?,
        sig: f.string("sig")?,
    };
    b64(&f.path("sig"), &s.sig)?;
    Ok(s)
}

// ── The meta, grant records and `agents` records ──

/// A grant record (`grants` in the meta, `grant` in an `agents` record).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GrantRecord {
    /// The grant's recipient fingerprint.
    pub pubkey: String,
    pub scope: Vec<String>,
    pub issued_at: String,
    pub expires_at: String,
    /// The issuer's recipient fingerprint.
    pub issuer: String,
    /// Pair entries, in the order written to the key file.
    pub anchors: Vec<String>,
}

/// A grant's own `agents` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentRecord {
    pub name: String,
    pub grant: GrantRecord,
}

/// The meta plaintext of a 4.0 vault.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Meta4 {
    /// Recipient fingerprint → display name.
    pub recipients: BTreeMap<String, String>,
    /// Group → its members' recipient fingerprints, sorted.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, BTreeSet<String>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub grants: BTreeMap<String, GrantRecord>,
    /// Revoked grant recipient fingerprint → revocation ids.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub revoked_grants: BTreeMap<String, BTreeSet<String>>,
}

fn grant_record(path: &Path, v: &Value) -> Result<GrantRecord, String> {
    let f = v.fields(
        path,
        &[
            "pubkey",
            "scope",
            "issued_at",
            "expires_at",
            "issuer",
            "anchors",
        ],
    )?;
    let g = GrantRecord {
        pubkey: f.string("pubkey")?,
        scope: strings(&f.path("scope"), f.need("scope")?)?,
        issued_at: f.string("issued_at")?,
        expires_at: f.string("expires_at")?,
        issuer: f.string("issuer")?,
        anchors: strings(&f.path("anchors"), f.need("anchors")?)?,
    };
    fp(&f.path("pubkey"), &g.pubkey)?;
    fp(&f.path("issuer"), &g.issuer)?;
    for a in &g.anchors {
        pair_entry(&f.path("anchors"), a)?;
    }
    for k in &g.scope {
        crate::validate::key_name(&f.path("scope").show(), k)?;
    }
    crate::validate::timestamp(&f.path("issued_at").show(), &g.issued_at)?;
    crate::validate::timestamp(&f.path("expires_at").show(), &g.expires_at)?;
    Ok(g)
}

/// Read the meta plaintext by the strict grammar (fields in any order;
/// empty maps written out are accepted).
pub fn parse_meta(bytes: &[u8]) -> Result<Meta4, String> {
    let doc = json::parse(bytes).map_err(|e| format!("meta: {e}"))?;
    let root = Path::root().at("meta");
    let f = doc.fields(&root, &["recipients", "groups", "grants", "revoked_grants"])?;
    let mut m = Meta4::default();
    let rp = f.path("recipients");
    for (k, v) in f.need("recipients")?.map(&rp)? {
        let p = rp.at(k);
        fp(&p, k)?;
        let name = v.str(&p)?;
        crate::validate::free_text(&p.show(), name)?;
        m.recipients.insert(k.clone(), name.to_string());
    }
    if let Some(g) = f.get("groups") {
        let gp = f.path("groups");
        for (name, members) in g.map(&gp)? {
            let p = gp.at(name);
            crate::validate::group_name(&gp.show(), name)?;
            let mut set = BTreeSet::new();
            for x in members.arr(&p)? {
                let s = x.str(&p)?;
                fp(&p, s)?;
                if !set.insert(s.to_string()) {
                    return Err(p.err(format!("{} listed twice", show(s))));
                }
            }
            m.groups.insert(name.clone(), set);
        }
    }
    if let Some(g) = f.get("grants") {
        let gp = f.path("grants");
        for (name, v) in g.map(&gp)? {
            if crate::grants::validate_grant_name(name).is_err() {
                return Err(gp.at(name).err("invalid grant name"));
            }
            m.grants
                .insert(name.clone(), grant_record(&gp.at(name), v)?);
        }
    }
    if let Some(r) = f.get("revoked_grants") {
        let rp = f.path("revoked_grants");
        for (k, ids) in r.map(&rp)? {
            let p = rp.at(k);
            fp(&p, k)?;
            let mut set = BTreeSet::new();
            for x in ids.arr(&p)? {
                let s = x.str(&p)?;
                if super::seal::unhex16(s).is_none() {
                    return Err(p.err("a revocation id is not 32 lowercase hex characters"));
                }
                set.insert(s.to_string());
            }
            m.revoked_grants.insert(k.clone(), set);
        }
    }
    Ok(m)
}

/// Read a grant's `agents` record by the strict grammar.
pub fn parse_agent_record(bytes: &[u8]) -> Result<AgentRecord, String> {
    let doc = json::parse(bytes).map_err(|e| format!("agents record: {e}"))?;
    let root = Path::root().at("agents record");
    let f = doc.fields(&root, &["name", "grant"])?;
    Ok(AgentRecord {
        name: f.string("name")?,
        grant: grant_record(&f.path("grant"), f.need("grant")?)?,
    })
}

/// A `migrated` record for tests: `handovers` real statements for vault
/// `vault_id` (32 hex), sorted by old recipient; one staged group, one
/// staged private value, a deleted group and a dropped private owner. The
/// stagings' signatures are placeholders: the reader checks their form only.
#[cfg(test)]
pub(crate) fn sample_migrated(vault_id: &str, handovers: usize) -> Migrated {
    let sig = STANDARD.encode([1u8, 2, 3]);
    let mut stored: Vec<(String, StoredHandover)> = (0..handovers)
        .map(|i| {
            let old = crate::crypto::MurkIdentity::Age(crate::crypto::generate_age_identity());
            let seed = crate::pq::MemberSeed::from_bytes([40 + u8::try_from(i).unwrap(); 32]);
            let text =
                crate::recipients::canonical_recipient(&old.pubkey_string().unwrap()).into_owned();
            (
                text,
                crate::handover::sign(vault_id, 4, &old, &seed).unwrap(),
            )
        })
        .collect();
    stored.sort_by(|a, b| a.0.cmp(&b.0));
    let owner =
        crate::pq::recipient_fingerprint(&crate::pq::MemberSeed::from_bytes([40; 32]).recipient())
            .to_string();
    let mut dropped = vec![
        crate::crypto::generate_age_identity()
            .to_public()
            .to_string(),
        crate::crypto::generate_age_identity()
            .to_public()
            .to_string(),
    ];
    dropped.sort();
    Migrated {
        base: "ab".repeat(16),
        base_generation: 4,
        groups: BTreeMap::from([(
            "dev".to_string(),
            MigratedGroup {
                by: stored[0].0.clone(),
                base: "cd".repeat(32),
                sig: sig.clone(),
            },
        )]),
        private: BTreeMap::from([(
            owner,
            BTreeMap::from([(
                "MINE".to_string(),
                MigratedPrivate {
                    base: "ef".repeat(32),
                    sig,
                },
            )]),
        )]),
        handovers: stored.into_iter().map(|s| s.1).collect(),
        delete_groups: vec!["old".into(), "prod".into()],
        drop_private: dropped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> Vault4 {
        let mut schema = BTreeMap::new();
        schema.insert(
            "DB".to_string(),
            SchemaEntry {
                description: "tab\there \u{e9}".into(),
                ..SchemaEntry::default()
            },
        );
        let mut secrets = BTreeMap::new();
        secrets.insert(
            "DB".to_string(),
            SecretEntry {
                shared: "AAEC".into(),
                ..SecretEntry::default()
            },
        );
        Vault4 {
            body: Body {
                version: VERSION.into(),
                created: "2026-12-06T00:00:00Z".into(),
                vault_name: ".murk".into(),
                repo: String::new(),
                vault_id: "000102030405060708090a0b0c0d0e0f".into(),
                generation: 1,
                recipients: vec!["age1pq1example".into()],
                bindings: BTreeMap::from([(
                    "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".to_string(),
                    "AAEC".to_string(),
                )]),
                schema,
                policy: None,
                envelopes: Envelopes {
                    shared: Envelope {
                        epoch: "101112131415161718191a1b1c1d1e1f".into(),
                        wrap: "AAEC".into(),
                    },
                    groups: BTreeMap::new(),
                },
                agents: BTreeMap::new(),
                secrets,
                meta: "AAEC".into(),
                migrated: None,
            },
            sig: None,
        }
    }

    /// The example with a verifying key the reader accepts.
    fn readable() -> Vault4 {
        let mut v = example();
        let seed = crate::pq::MemberSeed::from_bytes([7; 32]);
        let vk = seed.signing_key().verifying_key().to_bytes();
        v.body
            .bindings
            .values_mut()
            .for_each(|b| *b = STANDARD.encode(&vk));
        v
    }

    /// The readable example with a `migrated` record.
    fn moved() -> Vault4 {
        let mut v = readable();
        v.body.migrated = Some(sample_migrated(&v.body.vault_id, 2));
        v
    }

    /// The file of `v`, which has no `migrated`, with `text` as its
    /// `migrated`, written as is.
    fn file_with(v: &Vault4, text: &str) -> Vec<u8> {
        assert!(v.body.migrated.is_none());
        let bytes = String::from_utf8(v.to_bytes()).unwrap();
        let end = bytes.rfind("\n}").unwrap();
        format!("{},\"migrated\":{text}\n}}\n", &bytes[..end]).into_bytes()
    }

    /// `m` as the compact JSON murk writes, read in a vault.
    fn read_migrated(m: &Migrated) -> Result<Vault4, String> {
        parse(&file_with(&readable(), &serde_json::to_string(m).unwrap()))
    }

    fn migrated_refused(m: &Migrated, says: &str) {
        let err = read_migrated(m).unwrap_err();
        assert!(err.contains(says), "{says}: {err}");
    }

    fn text_refused(text: &str, says: &str) {
        let err = parse(&file_with(&readable(), text)).unwrap_err();
        assert!(err.contains(says), "{says}: {err}");
    }

    /// SPEC.md, Encodings: the positive vector of the signed message and its
    /// fork fingerprint.
    #[test]
    fn signed_message_matches_the_spec_vector() {
        let v = example();
        let want = "{\"version\":\"4.0\",\"created\":\"2026-12-06T00:00:00Z\",\"vault_name\":\".murk\",\"vault_id\":\"000102030405060708090a0b0c0d0e0f\",\"generation\":1,\"recipients\":[\"age1pq1example\"],\"bindings\":{\"SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\":\"AAEC\"},\"schema\":{\"DB\":{\"description\":\"tab\\there \u{e9}\"}},\"envelopes\":{\"shared\":{\"epoch\":\"101112131415161718191a1b1c1d1e1f\",\"wrap\":\"AAEC\"}},\"secrets\":{\"DB\":{\"shared\":\"AAEC\"}},\"meta\":\"AAEC\"}";
        let mut expect = SIG_PREFIX.to_vec();
        expect.extend_from_slice(want.as_bytes());
        assert_eq!(v.signed_message(), expect);
        assert_eq!(v.fork_fingerprint(), "96b26d679faa00cc5afbd5a8075ca698");
    }

    /// The file round-trips through the strict reader, and the signed message
    /// does not depend on the file's whitespace or key order.
    #[test]
    fn file_bytes_read_back() {
        let mut v = example();
        v.sig = Some(Sig {
            signer: "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
            v: 3,
            sig: "AAEC".into(),
        });
        // The example's binding is too short to be a verifying key.
        let err = parse(&v.to_bytes()).unwrap_err();
        assert!(err.contains("bindings"), "{err}");
        let seed = crate::pq::MemberSeed::from_bytes([7; 32]);
        let vk = seed.signing_key().verifying_key().to_bytes();
        v.body
            .bindings
            .values_mut()
            .for_each(|b| *b = STANDARD.encode(&vk));
        let bytes = v.to_bytes();
        assert!(bytes.ends_with(b"}\n"));
        let back = parse(&bytes).unwrap();
        assert_eq!(back, v);
        // Compact, with sig first: the same signed message.
        let compact = String::from_utf8(bytes).unwrap();
        let value: serde_json::Value = serde_json::from_str(&compact).unwrap();
        let reordered = serde_json::to_vec(&value).unwrap();
        assert_eq!(
            parse(&reordered).unwrap().signed_message(),
            v.signed_message()
        );
    }

    /// SPEC.md, Encodings: `migrated` comes last in the signed message, after
    /// `meta`, as the compact JSON of its fields in the order of M5; a vault
    /// without it is the SPEC's vector, unchanged.
    #[test]
    fn migrated_is_last_in_the_signed_message() {
        let plain = readable();
        assert!(
            !String::from_utf8(plain.signed_message())
                .unwrap()
                .contains("migrated")
        );
        let v = moved();
        let m = v.body.migrated.clone().unwrap();
        let json = serde_json::to_string(&m).unwrap();
        let mut want = plain.signed_message();
        assert_eq!(want.pop(), Some(b'}'));
        want.extend_from_slice(format!(",\"migrated\":{json}}}").as_bytes());
        assert_eq!(v.signed_message(), want);
        assert_ne!(v.fork_fingerprint(), plain.fork_fingerprint());

        let at: Vec<usize> = [
            "{\"base\":\"",
            ",\"base_generation\":4,",
            ",\"handovers\":[{\"statement\":\"",
            ",\"groups\":{\"dev\":{\"by\":\"",
            ",\"private\":{\"SHA256:",
            ",\"delete_groups\":[\"old\",\"prod\"]",
            ",\"drop_private\":[\"age1",
        ]
        .iter()
        .map(|part| json.find(part).unwrap_or_else(|| panic!("{part}: {json}")))
        .collect();
        assert!(at.windows(2).all(|w| w[0] < w[1]), "{at:?}: {json}");
        // Each handover is its statement and both signatures, in this order.
        assert!(json.contains("\",\"old_sig\":\""));
        assert!(json.contains("\",\"new_sig\":\""));
    }

    /// The file round-trips through the strict reader with `migrated` after
    /// `meta` and before `sig`, and the signed message survives it.
    #[test]
    fn migrated_round_trips() {
        let mut v = moved();
        v.sig = Some(Sig {
            signer: "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into(),
            v: 3,
            sig: "AAEC".into(),
        });
        let bytes = v.to_bytes();
        let text = String::from_utf8(bytes.clone()).unwrap();
        let (meta, migrated, sig) = (
            text.find("\"meta\"").unwrap(),
            text.find("\"migrated\"").unwrap(),
            text.find("\"sig\": {").unwrap(),
        );
        assert!(meta < migrated && migrated < sig, "{text}");
        let back = parse(&bytes).unwrap();
        assert_eq!(back, v);
        assert_eq!(back.signed_message(), v.signed_message());
        // Nothing of it is read for a vault without it.
        assert_eq!(parse(&readable().to_bytes()).unwrap().body.migrated, None);
    }

    /// The hash the trust file keeps is the SHA-256 of the compact JSON of
    /// `migrated` that the signed message holds.
    #[test]
    fn migrated_hash_is_the_sha256_of_its_canonical_json() {
        let v = moved();
        let m = v.body.migrated.clone().unwrap();
        let msg = v.signed_message();
        let json_at = msg
            .windows(12)
            .position(|w| w == b",\"migrated\":")
            .unwrap()
            + 12;
        let in_message = &msg[json_at..msg.len() - 1];
        let want = super::super::seal::hex(&Sha256::digest(in_message));
        assert_eq!(m.sha256_hex(), want);
        assert_eq!(m.sha256_hex().len(), 64);
        let mut other = m.clone();
        other.drop_private.pop();
        assert_ne!(other.sha256_hex(), m.sha256_hex());
    }

    /// SPEC.md, M5 and Encodings: the reader takes the fields exactly as M5
    /// gives them, in that order, each present, and nothing else.
    #[test]
    fn migrated_reads_exact_fields_in_order() {
        let m = moved().body.migrated.unwrap();
        assert_eq!(read_migrated(&m).unwrap().body.migrated, Some(m.clone()));
        let t = serde_json::to_string(&m).unwrap();

        // Two fields swapped.
        let (head, rest) = t.split_once(",\"delete_groups\":").unwrap();
        let (del, drop) = rest.split_once(",\"drop_private\":").unwrap();
        let drop = drop.strip_suffix('}').unwrap();
        let swapped = format!("{head},\"drop_private\":{drop},\"delete_groups\":{del}}}");
        text_refused(&swapped, "migrated.drop_private: out of order");
        // A field missing, and an unknown one.
        text_refused(
            &format!("{head},\"drop_private\":{drop}}}"),
            "migrated.delete_groups: missing",
        );
        text_refused(
            &format!("{head},\"delete_groups\":{del}}}"),
            "migrated.drop_private: missing",
        );
        text_refused(
            &format!("{},\"extra\":1}}", t.strip_suffix('}').unwrap()),
            "migrated.extra: unknown field",
        );
        // Not an object.
        text_refused("null", "migrated");
        text_refused("[]", "migrated");
        // The nested records: a handover, a group and a private value.
        let first = &m.handovers[0];
        let one = serde_json::to_string(first).unwrap();
        let swapped_handover = format!(
            "{{\"old_sig\":{},\"statement\":{},\"new_sig\":{}}}",
            serde_json::to_string(&first.old_sig).unwrap(),
            serde_json::to_string(&first.statement).unwrap(),
            serde_json::to_string(&first.new_sig).unwrap()
        );
        text_refused(
            &t.replacen(&one, &swapped_handover, 1),
            "migrated.handovers.0.old_sig: out of order",
        );
        let no_sig = format!(
            "{{\"statement\":{},\"old_sig\":{}}}",
            serde_json::to_string(&first.statement).unwrap(),
            serde_json::to_string(&first.old_sig).unwrap()
        );
        text_refused(
            &t.replacen(&one, &no_sig, 1),
            "migrated.handovers.0.new_sig: missing",
        );
        let extra = one.replacen('}', ",\"x\":1}", 1);
        text_refused(
            &t.replacen(&one, &extra, 1),
            "migrated.handovers.0.x: unknown field",
        );
        let group = serde_json::to_string(&m.groups["dev"]).unwrap();
        text_refused(
            &t.replacen(&group, &group.replacen('}', ",\"x\":1}", 1), 1),
            "migrated.groups.dev.x: unknown field",
        );
        let (by, sig) = (&m.groups["dev"].by, &m.groups["dev"].sig);
        let base = &m.groups["dev"].base;
        let reordered = format!("{{\"base\":\"{base}\",\"by\":\"{by}\",\"sig\":\"{sig}\"}}");
        text_refused(
            &t.replacen(&group, &reordered, 1),
            "migrated.groups.dev.base: out of order",
        );
        let value = serde_json::to_string(&m.private.values().next().unwrap()["MINE"]).unwrap();
        text_refused(
            &t.replacen(&value, &value.replacen("\"sig\"", "\"sg\"", 1), 1),
            "unknown field",
        );
        text_refused(
            &t.replacen(&value, &value.replacen('}', ",\"x\":1}", 1), 1),
            "MINE.x: unknown field",
        );
    }

    /// `moved()`'s record with `f` applied, which the reader must refuse
    /// naming `says`.
    fn edit_refused(says: &str, f: impl Fn(&mut Migrated)) {
        let mut m = moved().body.migrated.unwrap();
        f(&mut m);
        migrated_refused(&m, says);
    }

    fn mine(m: &mut Migrated) -> &mut MigratedPrivate {
        m.private
            .values_mut()
            .next()
            .unwrap()
            .get_mut("MINE")
            .unwrap()
    }

    /// `base` is 32 lowercase hex characters; `handovers` hold canonical
    /// statements and base64 signatures, sorted strictly by old recipient.
    #[test]
    fn migrated_refuses_a_bad_base_or_handover() {
        edit_refused("migrated.base", |c| c.base = c.base.to_uppercase());
        edit_refused("migrated.base", |c| {
            c.base.pop();
        });
        edit_refused("migrated.base", |c| c.base = "ab".repeat(32));
        edit_refused("out of order", |c| c.handovers.swap(0, 1));
        edit_refused("out of order or a second one", |c| {
            c.handovers[1] = c.handovers[0].clone();
        });
        edit_refused("not a canonical handover statement", |c| {
            c.handovers[0].statement = STANDARD.encode(b"not a statement");
        });
        edit_refused("migrated.handovers.0.statement", |c| {
            c.handovers[0].statement = "AAEC=".into();
        });
        edit_refused("old_sig", |c| c.handovers[1].old_sig = "AQI".into());
        edit_refused("new_sig", |c| c.handovers[1].new_sig = "AR==".into());
    }

    /// A group is a valid name; its stager a legacy recipient as murk prints
    /// it; `base` 64 lowercase hex characters; `sig` base64.
    #[test]
    fn migrated_refuses_a_bad_group_record() {
        edit_refused("invalid group name", |c| {
            let g = c.groups.remove("dev").unwrap();
            c.groups.insert("bad name".into(), g);
        });
        edit_refused("migrated.groups.dev.by", |c| {
            c.groups.get_mut("dev").unwrap().by = "alice".into();
        });
        edit_refused("migrated.groups.dev.by", |c| {
            let by = c.groups["dev"].by.to_uppercase();
            c.groups.get_mut("dev").unwrap().by = by;
        });
        edit_refused("migrated.groups.dev.base", |c| {
            c.groups.get_mut("dev").unwrap().base.pop();
        });
        edit_refused("migrated.groups.dev.base", |c| {
            c.groups.get_mut("dev").unwrap().base = "AB".repeat(32);
        });
        edit_refused("migrated.groups.dev.sig", |c| {
            c.groups.get_mut("dev").unwrap().sig = "AQI".into();
        });
    }

    /// A private value's owner is a full recipient fingerprint and its name
    /// a key name.
    #[test]
    fn migrated_refuses_a_bad_private_record() {
        edit_refused("not a full fingerprint", |c| {
            let v = c.private.pop_first().unwrap().1;
            c.private.insert("alice".into(), v);
        });
        edit_refused("invalid key name", |c| {
            let owner = c.private.values_mut().next().unwrap();
            let v = owner.remove("MINE").unwrap();
            owner.insert("1bad".into(), v);
        });
        edit_refused("MINE.base", |c| mine(c).base.push('0'));
        edit_refused("MINE.sig", |c| mine(c).sig = "AQI".into());
    }

    /// `delete_groups` and `drop_private` are sorted, each entry once and
    /// well formed; the other fields have their one number and string form.
    #[test]
    fn migrated_refuses_bad_lists_and_spellings() {
        edit_refused("out of order or listed twice", |c| {
            c.delete_groups = vec!["prod".into(), "old".into()];
        });
        edit_refused("out of order or listed twice", |c| {
            c.delete_groups = vec!["old".into(), "old".into()];
        });
        edit_refused("invalid group name", |c| {
            c.delete_groups = vec!["bad name".into()];
        });
        edit_refused("out of order or listed twice", |c| c.drop_private.reverse());
        edit_refused("out of order or listed twice", |c| {
            c.drop_private.push(c.drop_private[1].clone());
        });
        edit_refused("not a legacy recipient in the form murk prints", |c| {
            c.drop_private = vec!["alice".into()];
        });
        edit_refused("not a legacy recipient in the form murk prints", |c| {
            c.drop_private[0] = c.drop_private[0].to_uppercase();
        });
        // The wrong type, and the number spelling of `base_generation`.
        let m = moved().body.migrated.unwrap();
        let t = serde_json::to_string(&m).unwrap();
        for spelling in ["\"4\"", "04", "4.0"] {
            text_refused(
                &t.replacen(
                    "\"base_generation\":4",
                    &format!("\"base_generation\":{spelling}"),
                    1,
                ),
                "base_generation",
            );
        }
        let groups = serde_json::to_string(&m.groups).unwrap();
        text_refused(&t.replacen(&groups, "[]", 1), "migrated.groups");
        // Two equal keys.
        let dup = t.replacen(
            "\"groups\":{",
            "\"groups\":{\"dev\":{\"by\":\"x\",\"base\":\"x\",\"sig\":\"x\"},",
            1,
        );
        text_refused(&dup, "duplicate key");
    }

    #[test]
    fn versions() {
        assert!(check_version("4.0").is_ok());
        for newer in ["4.1", "5.0", "4.0.1"] {
            assert!(
                check_version(newer).unwrap_err().contains("newer murk"),
                "{newer}"
            );
        }
        assert!(check_version("4").unwrap_err().contains("unsupported"));
    }

    #[test]
    fn base64_must_be_canonical() {
        let p = Path::root().at("k");
        assert_eq!(b64(&p, "YQ==").unwrap(), b"a");
        for bad in ["YQ", "YR==", "Y Q==", "YQ==\n"] {
            assert!(b64(&p, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn meta_reads_strictly_in_any_order() {
        let fpa = "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let text = format!(
            r#"{{"groups":{{}},"recipients":{{"{fpa}":"alice"}},"grants":{{"ci":{{"anchors":["pq {fpa} {fpa}"],"pubkey":"{fpa}","scope":["DB"],"issued_at":"2026-12-06T00:00:00Z","expires_at":"2026-12-06T02:00:00Z","issuer":"{fpa}"}}}}}}"#
        );
        let m = parse_meta(text.as_bytes()).unwrap();
        assert_eq!(m.recipients[fpa], "alice");
        assert_eq!(m.grants["ci"].anchors.len(), 1);
        let canonical = serde_json::to_string(&m).unwrap();
        assert!(canonical.starts_with(r#"{"recipients":"#));
        assert!(!canonical.contains("groups"));

        let extra = text.replacen(r#""groups":{}"#, r#""groups":{},"mac":"x""#, 1);
        assert!(parse_meta(extra.as_bytes()).unwrap_err().contains("mac"));
        let rec = format!(
            r#"{{"name":"a","grant":{{"pubkey":"{fpa}","scope":[],"issued_at":"2026-12-06T00:00:00Z","expires_at":"2026-12-06T02:00:00Z","issuer":"{fpa}","anchors":[]}},"extra":true}}"#
        );
        assert!(
            parse_agent_record(rec.as_bytes())
                .unwrap_err()
                .contains("extra")
        );
    }
}
