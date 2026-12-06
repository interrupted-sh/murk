// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The strict reader grammar of a 4.0 vault and its trust files (SPEC.md
//! lines 1073-1095, "Strict reading"), as an oracle: every file murk accepts
//! or writes must pass it, and every byte vector of SPEC.md lines 1086-1095
//! must fail it with the field named.
//!
//! Parsing keeps every key of an object in order ([`Json`]), so two equal
//! keys after escape decoding are still both there to be found. serde_json
//! already refuses a byte-order mark, a leading zero, a lone surrogate and
//! invalid UTF-8; the rest is checked here.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};

use super::json::Json;

/// The largest number the grammar allows: 2^53 - 1.
pub const MAX_NUMBER: u64 = (1 << 53) - 1;

/// The fields that may hold a number (SPEC.md line 1080).
const NUMBER_FIELDS: [&str; 3] = ["generation", "v", "rotation_interval_days"];

type R = Result<(), String>;

/// Parse `bytes` by the grammar: JSON with no duplicate key at any depth and
/// every number an unsigned integer up to 2^53 - 1 in a number field.
pub fn parse(bytes: &[u8]) -> Result<Json, String> {
    let json: Json = serde_json::from_slice(bytes).map_err(|e| format!("not strict JSON: {e}"))?;
    walk(&json, "")?;
    Ok(json)
}

fn walk(v: &Json, path: &str) -> R {
    match v {
        Json::Obj(fields) => {
            for (i, (k, child)) in fields.iter().enumerate() {
                if fields[..i].iter().any(|(earlier, _)| earlier == k) {
                    return Err(format!("{path}: duplicate key {k:?}"));
                }
                walk(child, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        Json::Arr(items) => items
            .iter()
            .enumerate()
            .try_for_each(|(i, x)| walk(x, &format!("{path}[{i}]"))),
        Json::Num(n) => {
            let last = path.rsplit('.').next().unwrap_or_default();
            if !NUMBER_FIELDS.contains(&last) {
                return Err(format!("{path}: a number where none is allowed"));
            }
            match n.as_u64() {
                Some(x) if x <= MAX_NUMBER => Ok(()),
                _ => Err(format!(
                    "{path}: {n} is not an unsigned integer up to 2^53 - 1"
                )),
            }
        }
        _ => Ok(()),
    }
}

fn obj<'a>(v: &'a Json, path: &str) -> Result<&'a [(String, Json)], String> {
    match v {
        Json::Obj(fields) => Ok(fields),
        _ => Err(format!("{path}: not an object")),
    }
}

/// An object with fixed fields: every field listed, every required one there.
fn fixed<'a>(
    v: &'a Json,
    path: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a [(String, Json)], String> {
    let fields = obj(v, path)?;
    for (k, _) in fields {
        if !required.contains(&k.as_str()) && !optional.contains(&k.as_str()) {
            return Err(format!("{path}: unknown field {k:?}"));
        }
    }
    for r in required {
        if !fields.iter().any(|(k, _)| k == r) {
            return Err(format!("{path}: missing field {r:?}"));
        }
    }
    Ok(fields)
}

fn string<'a>(v: &'a Json, path: &str) -> Result<&'a str, String> {
    v.as_str().ok_or_else(|| format!("{path}: not a string"))
}

fn number(v: &Json, path: &str) -> R {
    v.as_u64()
        .map(|_| ())
        .ok_or_else(|| format!("{path}: not a number"))
}

fn strings(v: &Json, path: &str) -> Result<Vec<String>, String> {
    v.as_array()
        .ok_or_else(|| format!("{path}: not a list"))?
        .iter()
        .enumerate()
        .map(|(i, x)| string(x, &format!("{path}[{i}]")).map(str::to_string))
        .collect()
}

/// Standard base64 with padding, no whitespace, zero padding bits: its
/// re-encoding is itself (SPEC.md line 1083).
pub fn base64(text: &str, path: &str) -> R {
    match STANDARD.decode(text) {
        Ok(bytes) if STANDARD.encode(&bytes) == text => Ok(()),
        _ => Err(format!("{path}: not canonical padded base64")),
    }
}

/// `SHA256:` and exactly 43 characters of unpadded standard base64 with zero
/// padding bits.
pub fn fingerprint(text: &str, path: &str) -> R {
    let b64 = text
        .strip_prefix("SHA256:")
        .ok_or_else(|| format!("{path}: {text:?} is not a fingerprint"))?;
    match STANDARD_NO_PAD.decode(b64) {
        Ok(bytes)
            if b64.len() == 43 && bytes.len() == 32 && STANDARD_NO_PAD.encode(&bytes) == b64 =>
        {
            Ok(())
        }
        _ => Err(format!(
            "{path}: {text:?} is not a canonical 43-character fingerprint"
        )),
    }
}

/// Lowercase hex of `len` characters.
pub fn hex(text: &str, len: usize, path: &str) -> R {
    if text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(format!("{path}: not {len} lowercase hex characters"))
    }
}

fn map_of(v: &Json, path: &str, each: impl Fn(&str, &Json, &str) -> R) -> R {
    for (k, x) in obj(v, path)? {
        each(k, x, &format!("{path}.{k}"))?;
    }
    Ok(())
}

fn fp_to_b64(v: &Json, path: &str) -> R {
    map_of(v, path, |k, x, p| {
        fingerprint(k, p)?;
        base64(string(x, p)?, p)
    })
}

/// A 4.0 vault file by the grammar: SPEC.md lines 935-974 for the layout,
/// lines 1073-1084 for the rules, and `version` exactly `4.0` (line 978).
pub fn check_vault(bytes: &[u8]) -> R {
    let v = parse(bytes)?;
    fixed(
        &v,
        "vault",
        &[
            "version",
            "created",
            "vault_name",
            "vault_id",
            "generation",
            "recipients",
            "bindings",
            "schema",
            "envelopes",
            "secrets",
            "meta",
            "sig",
        ],
        &["repo", "policy", "agents"],
    )?;
    let at = |k: &str| v.get(k).expect("a required field checked above");
    let version = string(at("version"), "version")?;
    if version != "4.0" {
        return Err(format!(
            "version: {version:?} is not 4.0 (a newer murk, or not a 4.0 vault)"
        ));
    }
    string(at("created"), "created")?;
    string(at("vault_name"), "vault_name")?;
    hex(string(at("vault_id"), "vault_id")?, 32, "vault_id")?;
    number(at("generation"), "generation")?;
    strings(at("recipients"), "recipients")?;
    if let Some(repo) = v.get("repo") {
        string(repo, "repo")?;
    }
    fp_to_b64(at("bindings"), "bindings")?;
    map_of(at("schema"), "schema", |_, e, p| {
        let fields = fixed(
            e,
            p,
            &["description"],
            &[
                "example",
                "tags",
                "created",
                "updated",
                "rotation_interval_days",
                "expires_at",
                "revoked_at",
            ],
        )?;
        for (k, x) in fields {
            let fp = format!("{p}.{k}");
            match k.as_str() {
                "tags" => {
                    let _ = strings(x, &fp)?;
                }
                "rotation_interval_days" => number(x, &fp)?,
                _ => {
                    let _ = string(x, &fp)?;
                }
            }
        }
        Ok(())
    })?;
    if let Some(policy) = v.get("policy") {
        let fields = fixed(policy, "policy", &[], &["agent_allow_tags"])?;
        for (k, x) in fields {
            strings(x, &format!("policy.{k}"))?;
        }
    }
    let envelopes = at("envelopes");
    fixed(envelopes, "envelopes", &["shared"], &["groups"])?;
    let envelope = |e: &Json, p: &str| -> R {
        fixed(e, p, &["epoch", "wrap"], &[])?;
        hex(
            string(e.get("epoch").expect("checked"), p)?,
            32,
            &format!("{p}.epoch"),
        )?;
        base64(
            string(e.get("wrap").expect("checked"), p)?,
            &format!("{p}.wrap"),
        )
    };
    envelope(
        envelopes.get("shared").expect("checked"),
        "envelopes.shared",
    )?;
    if let Some(groups) = envelopes.get("groups") {
        map_of(groups, "envelopes.groups", |_, e, p| envelope(e, p))?;
    }
    if let Some(agents) = v.get("agents") {
        fp_to_b64(agents, "agents")?;
    }
    map_of(at("secrets"), "secrets", |_, e, p| {
        fixed(e, p, &["shared"], &["scoped", "grouped"])?;
        let shared = string(e.get("shared").expect("checked"), &format!("{p}.shared"))?;
        if !shared.is_empty() {
            base64(shared, &format!("{p}.shared"))?;
        }
        if let Some(scoped) = e.get("scoped") {
            fp_to_b64(scoped, &format!("{p}.scoped"))?;
        }
        if let Some(grouped) = e.get("grouped") {
            map_of(grouped, &format!("{p}.grouped"), |_, x, q| {
                base64(string(x, q)?, q)
            })?;
        }
        Ok(())
    })?;
    base64(string(at("meta"), "meta")?, "meta")?;
    let sig = at("sig");
    fixed(sig, "sig", &["signer", "v", "sig"], &[])?;
    fingerprint(
        string(sig.get("signer").expect("checked"), "sig.signer")?,
        "sig.signer",
    )?;
    number(sig.get("v").expect("checked"), "sig.v")?;
    base64(
        string(sig.get("sig").expect("checked"), "sig.sig")?,
        "sig.sig",
    )
}

/// A grant record (the meta's `grants` entry, SPEC.md line 1133): all six
/// fields, in any order.
fn grant_record(v: &Json, path: &str) -> R {
    let fields = fixed(
        v,
        path,
        &[
            "pubkey",
            "scope",
            "issued_at",
            "expires_at",
            "issuer",
            "anchors",
        ],
        &[],
    )?;
    for (k, x) in fields {
        let p = format!("{path}.{k}");
        match k.as_str() {
            "pubkey" | "issuer" => fingerprint(string(x, &p)?, &p)?,
            "scope" | "anchors" => {
                let _ = strings(x, &p)?;
            }
            _ => {
                let _ = string(x, &p)?;
            }
        }
    }
    Ok(())
}

/// The meta plaintext (SPEC.md lines 1125-1133): fields in any order, empty
/// maps allowed.
pub fn check_meta(bytes: &[u8]) -> R {
    let v = parse(bytes)?;
    fixed(
        &v,
        "meta",
        &["recipients"],
        &["groups", "grants", "revoked_grants"],
    )?;
    map_of(
        v.get("recipients").expect("checked"),
        "meta.recipients",
        |k, x, p| {
            fingerprint(k, p)?;
            string(x, p).map(|_| ())
        },
    )?;
    if let Some(g) = v.get("groups") {
        map_of(g, "meta.groups", |_, x, p| {
            strings(x, p)?.iter().try_for_each(|m| fingerprint(m, p))
        })?;
    }
    if let Some(g) = v.get("grants") {
        map_of(g, "meta.grants", |_, x, p| grant_record(x, p))?;
    }
    if let Some(r) = v.get("revoked_grants") {
        map_of(r, "meta.revoked_grants", |k, x, p| {
            fingerprint(k, p)?;
            strings(x, p).map(|_| ())
        })?;
    }
    Ok(())
}

/// A grant's own `agents` record: `{"name": …, "grant": {…}}` (SPEC.md line
/// 1133).
pub fn check_agents_record(bytes: &[u8]) -> R {
    let v = parse(bytes)?;
    fixed(&v, "agents record", &["name", "grant"], &[])?;
    string(v.get("name").expect("checked"), "agents record.name")?;
    grant_record(v.get("grant").expect("checked"), "agents record.grant")
}

fn trust_header(v: &Json, file: &str) -> R {
    match v.get("v").and_then(Json::as_u64) {
        Some(1) => {}
        _ => return Err(format!("{file}.v: not 1")),
    }
    hex(
        string(
            v.get("vault_id").ok_or(format!("{file}: no vault_id"))?,
            file,
        )?,
        32,
        &format!("{file}.vault_id"),
    )
}

fn sorted(list: &[String], path: &str) -> R {
    if list.windows(2).all(|w| w[0] < w[1]) {
        Ok(())
    } else {
        Err(format!("{path}: not sorted"))
    }
}

/// `<hash>.pq.json` (SPEC.md lines 1137-1153). Lists of strings must be
/// sorted; SPEC.md does not say by which key a list of objects is sorted,
/// so `pairs` and `epochs` are not checked for order.
pub fn check_pq_file(bytes: &[u8]) -> R {
    let v = parse(bytes)?;
    fixed(
        &v,
        "pq.json",
        &["v", "vault_id", "kind", "pairs", "removed", "epochs"],
        &["readmitted_grants"],
    )?;
    trust_header(&v, "pq.json")?;
    if string(v.get("kind").expect("checked"), "pq.json.kind")? != "4.0" {
        return Err("pq.json.kind: not \"4.0\"".into());
    }
    for (i, pair) in v
        .get("pairs")
        .and_then(Json::as_array)
        .ok_or("pq.json.pairs: not a list")?
        .iter()
        .enumerate()
    {
        let p = format!("pq.json.pairs[{i}]");
        fixed(pair, &p, &["recipient", "signer", "added_by"], &[])?;
        fingerprint(string(pair.get("recipient").expect("checked"), &p)?, &p)?;
        fingerprint(string(pair.get("signer").expect("checked"), &p)?, &p)?;
        match pair.get("added_by").expect("checked") {
            Json::Null => {}
            x => fingerprint(string(x, &p)?, &p)?,
        }
    }
    let removed = strings(v.get("removed").expect("checked"), "pq.json.removed")?;
    removed
        .iter()
        .try_for_each(|r| fingerprint(r, "pq.json.removed"))?;
    sorted(&removed, "pq.json.removed")?;
    for (i, e) in v
        .get("epochs")
        .and_then(Json::as_array)
        .ok_or("pq.json.epochs: not a list")?
        .iter()
        .enumerate()
    {
        let p = format!("pq.json.epochs[{i}]");
        fixed(e, &p, &["audience", "epoch", "members_sha256"], &[])?;
        let aud = string(e.get("audience").expect("checked"), &p)?;
        if aud != "shared"
            && !aud
                .strip_prefix("group:")
                .is_some_and(|g| !g.is_empty() && !g.contains(':'))
        {
            return Err(format!(
                "{p}.audience: {aud:?} is neither shared nor group:<name>"
            ));
        }
        hex(
            string(e.get("epoch").expect("checked"), &p)?,
            32,
            &format!("{p}.epoch"),
        )?;
        hex(
            string(e.get("members_sha256").expect("checked"), &p)?,
            64,
            &format!("{p}.members_sha256"),
        )?;
    }
    if let Some(r) = v.get("readmitted_grants") {
        map_of(r, "pq.json.readmitted_grants", |k, x, p| {
            fingerprint(k, p)?;
            let ids = strings(x, p)?;
            ids.iter().try_for_each(|id| hex(id, 32, p))?;
            sorted(&ids, p)
        })?;
    }
    Ok(())
}

/// `<hash>.kind.json` (SPEC.md lines 1155-1162).
pub fn check_kind_file(bytes: &[u8]) -> R {
    let v = parse(bytes)?;
    fixed(
        &v,
        "kind.json",
        &["v", "vault_id", "kind"],
        &["pending_removals"],
    )?;
    trust_header(&v, "kind.json")?;
    let kind = string(v.get("kind").expect("checked"), "kind.json.kind")?;
    if kind != "4.0" && kind != "3" {
        return Err(format!(
            "kind.json.kind: {kind:?} is neither \"4.0\" nor \"3\""
        ));
    }
    if let Some(list) = v.get("pending_removals") {
        for (i, r) in list
            .as_array()
            .ok_or("kind.json.pending_removals: not a list")?
            .iter()
            .enumerate()
        {
            let p = format!("kind.json.pending_removals[{i}]");
            fixed(
                r,
                &p,
                &["key", "generation", "branch", "commit", "path"],
                &[],
            )?;
            fingerprint(string(r.get("key").expect("checked"), &p)?, &p)?;
            number(r.get("generation").expect("checked"), &p)?;
            for k in ["branch", "commit", "path"] {
                string(r.get(k).expect("checked"), &p)?;
            }
        }
    }
    Ok(())
}
