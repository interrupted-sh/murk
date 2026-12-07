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
use crate::types::{Policy, SchemaEntry, SecretEntry};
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
            },
            sig: None,
        }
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
