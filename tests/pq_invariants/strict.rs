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

/// The fields that may hold a number (SPEC.md, Encodings): `generation`,
/// `sig.v`, `rotation_interval_days`, and the trust file's `v`,
/// `generation`, `seq` (the file's and each place's and head's), removal
/// `at`, branch marks (the values of `branches`) and the values of
/// `groups_changed_at` (rule 10, The group bound).
const NUMBER_FIELDS: [&str; 5] = ["generation", "v", "rotation_interval_days", "at", "seq"];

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
            let mut segments = path.rsplit('.');
            let last = segments.next().unwrap_or_default();
            let parent = segments.next().unwrap_or_default();
            if !NUMBER_FIELDS.contains(&last)
                && parent != "branches"
                && parent != "groups_changed_at"
            {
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

/// A list sorted by the canonical JSON of its elements, with no two equal
/// elements and, when `key` names a field, no two elements with the same
/// value there (SPEC.md, Encodings, "The 4.0 trust file").
fn sorted_unique(list: &[Json], key: Option<&str>, path: &str) -> R {
    let canon: Vec<Vec<u8>> = list.iter().map(Json::compact).collect();
    if !canon.windows(2).all(|w| w[0] < w[1]) {
        return Err(format!(
            "{path}: not sorted by canonical JSON, or two equal elements"
        ));
    }
    if let Some(k) = key {
        let mut keys: Vec<Vec<u8>> = list
            .iter()
            .filter_map(|e| e.get(k))
            .map(Json::compact)
            .collect();
        let n = keys.len();
        keys.sort();
        keys.dedup();
        if keys.len() != n {
            return Err(format!("{path}: two elements with the same {k}"));
        }
    }
    Ok(())
}

fn list<'a>(v: &'a Json, path: &str) -> Result<&'a [Json], String> {
    v.as_array().ok_or_else(|| format!("{path}: not a list"))
}

fn fp_list(v: &Json, path: &str) -> R {
    let items = list(v, path)?;
    for (i, x) in items.iter().enumerate() {
        fingerprint(string(x, path)?, &format!("{path}[{i}]"))?;
    }
    sorted_unique(items, None, path)
}

fn hex_list(v: &Json, path: &str, len: usize) -> R {
    let items = list(v, path)?;
    for x in items {
        hex(string(x, path)?, len, path)?;
    }
    sorted_unique(items, None, path)
}

/// One value record of rule 14 under audience `label` (`group:<name>` or
/// `private:<recipient fingerprint>`): `values` (name → 32 hex, or `""` for
/// an absent name) and `retired` (name → 1 to 256 distinct 32-hex digests,
/// oldest first: the one list kept in the order written).
fn value_record(label: &str, v: &Json, path: &str) -> R {
    match (label.strip_prefix("group:"), label.strip_prefix("private:")) {
        (Some(g), _) if !g.is_empty() && !g.contains(':') => {}
        (_, Some(fp)) => fingerprint(fp, path)?,
        _ => {
            return Err(format!(
                "{path}: {label:?} is neither group:<name> nor private:<recipient>"
            ));
        }
    }
    fixed(v, path, &["values", "retired"], &[])?;
    map_of(
        v.get("values").expect("checked"),
        &format!("{path}.values"),
        |_, d, p| {
            let d = string(d, p)?;
            if d.is_empty() { Ok(()) } else { hex(d, 32, p) }
        },
    )?;
    map_of(
        v.get("retired").expect("checked"),
        &format!("{path}.retired"),
        |_, l, p| {
            let items = list(l, p)?;
            if items.is_empty() || items.len() > 256 {
                return Err(format!("{p}: {} digests, not 1 to 256", items.len()));
            }
            let mut seen = std::collections::BTreeSet::new();
            for x in items {
                let d = string(x, p)?;
                hex(d, 32, p)?;
                if !seen.insert(d.to_string()) {
                    return Err(format!("{p}: two equal digests"));
                }
            }
            Ok(())
        },
    )
}

/// The one 4.0 trust file, `pq-<vault id>.json` (SPEC.md, Encodings): every
/// field present, unknown fields refused, lists sorted by canonical JSON
/// with no duplicate element or key.
pub fn check_pq_file(bytes: &[u8]) -> R {
    let v = parse(bytes)?;
    const FIELDS: [&str; 34] = [
        "v",
        "vault_id",
        "kind",
        "seq",
        "places",
        "accepted_heads",
        "trusted",
        "ever_trusted",
        "grants",
        "groups",
        "pairs",
        "removed",
        "pending_removals",
        "group_removals",
        "pending_group_removals",
        "generation",
        "branches",
        "head",
        "branch_heads",
        "members_at_mark",
        "groups_at_mark",
        "epochs_at_mark",
        "epochs",
        "values_at_mark",
        "values",
        "retired_forgotten",
        "groups_changed_at",
        "groups_changed_by",
        "deleted_groups",
        "inherited_groups",
        "revoked_grants_seen",
        "readmitted_grants",
        "grants_live_on",
        "migration",
    ];
    fixed(&v, "pq.json", &FIELDS, &[])?;
    let at = |k: &str| v.get(k).expect("a required field checked above");
    trust_header(&v, "pq.json")?;
    if string(at("kind"), "pq.json.kind")? != "4.0" {
        return Err("pq.json.kind: not \"4.0\"".into());
    }
    number(at("seq"), "pq.json.seq")?;
    let places = list(at("places"), "pq.json.places")?;
    for (i, pl) in places.iter().enumerate() {
        let p = format!("pq.json.places[{i}]");
        fixed(pl, &p, &["repo", "path", "seq"], &[])?;
        match pl.get("repo").expect("checked") {
            Json::Null => {}
            x => {
                string(x, &p)?;
            }
        }
        string(pl.get("path").expect("checked"), &p)?;
        number(pl.get("seq").expect("checked"), &format!("{p}.seq"))?;
    }
    sorted_unique(places, None, "pq.json.places")?;
    if places.len() > 64 {
        return Err("pq.json.places: more than 64 entries".into());
    }
    let heads = list(at("accepted_heads"), "pq.json.accepted_heads")?;
    for (i, h) in heads.iter().enumerate() {
        let p = format!("pq.json.accepted_heads[{i}]");
        fixed(h, &p, &["fork", "seq"], &[])?;
        hex(
            string(h.get("fork").expect("checked"), &p)?,
            32,
            &format!("{p}.fork"),
        )?;
        number(h.get("seq").expect("checked"), &format!("{p}.seq"))?;
    }
    sorted_unique(heads, Some("fork"), "pq.json.accepted_heads")?;
    if heads.len() > 1024 {
        return Err("pq.json.accepted_heads: more than 1024 entries".into());
    }
    for k in ["trusted", "ever_trusted", "grants"] {
        fp_list(at(k), &format!("pq.json.{k}"))?;
    }
    for k in ["groups", "deleted_groups", "members_at_mark"] {
        map_of(at(k), &format!("pq.json.{k}"), |_, x, p| fp_list(x, p))?;
    }
    // Each group's inherited standings: 1 to 16 objects of a `from` vault id
    // and its members, sorted by canonical JSON with no two equal (rule 7,
    // N1 on every id change; Encodings, `inherited_groups`).
    map_of(
        at("inherited_groups"),
        "pq.json.inherited_groups",
        |_, x, p| {
            let standings = list(x, p)?;
            if standings.is_empty() || standings.len() > 16 {
                return Err(format!("{p}: {} standings, not 1 to 16", standings.len()));
            }
            for (i, s) in standings.iter().enumerate() {
                let q = format!("{p}[{i}]");
                fixed(s, &q, &["from", "members"], &[])?;
                let field = |k: &str| s.get(k).expect("a field checked above");
                hex(
                    string(field("from"), &format!("{q}.from"))?,
                    32,
                    &format!("{q}.from"),
                )?;
                fp_list(field("members"), &format!("{q}.members"))?;
            }
            sorted_unique(standings, None, p)
        },
    )?;
    map_of(at("groups_at_mark"), "pq.json.groups_at_mark", |_, x, p| {
        map_of(x, p, |_, y, q| fp_list(y, q))
    })?;
    map_of(at("epochs_at_mark"), "pq.json.epochs_at_mark", |_, x, p| {
        map_of(x, p, |label, y, q| {
            if label != "shared"
                && !label
                    .strip_prefix("group:")
                    .is_some_and(|g| !g.is_empty() && !g.contains(':'))
            {
                return Err(format!("{q}: {label:?} is neither shared nor group:<name>"));
            }
            fixed(y, q, &["epoch", "key_sha256"], &[])?;
            hex(string(y.get("epoch").expect("checked"), q)?, 32, q)?;
            let key = string(y.get("key_sha256").expect("checked"), q)?;
            if key.is_empty() {
                Ok(())
            } else {
                hex(key, 64, q)
            }
        })
    })?;
    let pairs = list(at("pairs"), "pq.json.pairs")?;
    for (i, pair) in pairs.iter().enumerate() {
        let p = format!("pq.json.pairs[{i}]");
        fixed(
            pair,
            &p,
            &["recipient", "signer", "added_by", "verified"],
            &[],
        )?;
        fingerprint(string(pair.get("recipient").expect("checked"), &p)?, &p)?;
        fingerprint(string(pair.get("signer").expect("checked"), &p)?, &p)?;
        match pair.get("added_by").expect("checked") {
            Json::Null => {}
            x => fingerprint(string(x, &p)?, &p)?,
        }
        if !matches!(pair.get("verified"), Some(Json::Bool(_))) {
            return Err(format!("{p}.verified: not true or false"));
        }
    }
    sorted_unique(pairs, Some("recipient"), "pq.json.pairs")?;
    let removed = list(at("removed"), "pq.json.removed")?;
    for (i, r) in removed.iter().enumerate() {
        let p = format!("pq.json.removed[{i}]");
        fixed(r, &p, &["key", "at"], &[])?;
        fingerprint(string(r.get("key").expect("checked"), &p)?, &p)?;
        number(r.get("at").expect("checked"), &format!("{p}.at"))?;
    }
    sorted_unique(removed, Some("key"), "pq.json.removed")?;
    let pending = list(at("pending_removals"), "pq.json.pending_removals")?;
    for (i, r) in pending.iter().enumerate() {
        let p = format!("pq.json.pending_removals[{i}]");
        fixed(r, &p, &["key", "generation", "path"], &[])?;
        fingerprint(string(r.get("key").expect("checked"), &p)?, &p)?;
        number(
            r.get("generation").expect("checked"),
            &format!("{p}.generation"),
        )?;
        string(r.get("path").expect("checked"), &p)?;
    }
    sorted_unique(pending, Some("key"), "pq.json.pending_removals")?;
    let grouped = list(at("group_removals"), "pq.json.group_removals")?;
    for (i, r) in grouped.iter().enumerate() {
        let p = format!("pq.json.group_removals[{i}]");
        fixed(r, &p, &["group", "key", "at"], &[])?;
        string(r.get("group").expect("checked"), &p)?;
        fingerprint(string(r.get("key").expect("checked"), &p)?, &p)?;
        number(r.get("at").expect("checked"), &format!("{p}.at"))?;
    }
    sorted_unique(grouped, None, "pq.json.group_removals")?;
    let pending_grouped = list(
        at("pending_group_removals"),
        "pq.json.pending_group_removals",
    )?;
    for (i, r) in pending_grouped.iter().enumerate() {
        let p = format!("pq.json.pending_group_removals[{i}]");
        fixed(r, &p, &["group", "key", "generation", "path"], &[])?;
        string(r.get("group").expect("checked"), &p)?;
        fingerprint(string(r.get("key").expect("checked"), &p)?, &p)?;
        number(
            r.get("generation").expect("checked"),
            &format!("{p}.generation"),
        )?;
        string(r.get("path").expect("checked"), &p)?;
    }
    sorted_unique(pending_grouped, None, "pq.json.pending_group_removals")?;
    number(at("generation"), "pq.json.generation")?;
    map_of(at("branches"), "pq.json.branches", |_, x, p| number(x, p))?;
    hex(string(at("head"), "pq.json.head")?, 32, "pq.json.head")?;
    map_of(at("branch_heads"), "pq.json.branch_heads", |_, x, p| {
        hex(string(x, p)?, 32, p)
    })?;
    let epochs = list(at("epochs"), "pq.json.epochs")?;
    for (i, e) in epochs.iter().enumerate() {
        let p = format!("pq.json.epochs[{i}]");
        fixed(
            e,
            &p,
            &[
                "audience",
                "epoch",
                "members_sha256",
                "key_sha256",
                "current",
                "replaced",
            ],
            &[],
        )?;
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
        let key = string(e.get("key_sha256").expect("checked"), &p)?;
        if !key.is_empty() {
            hex(key, 64, &format!("{p}.key_sha256"))?;
        }
        if !matches!(e.get("current"), Some(Json::Bool(_))) {
            return Err(format!("{p}.current: not a boolean"));
        }
        if !matches!(e.get("replaced"), Some(Json::Bool(_))) {
            return Err(format!("{p}.replaced: not a boolean"));
        }
    }
    sorted_unique(epochs, Some("epoch"), "pq.json.epochs")?;
    let mut current = std::collections::BTreeSet::new();
    for e in epochs {
        if matches!(e.get("current"), Some(Json::Bool(true)))
            && !current.insert(string(
                e.get("audience").expect("checked"),
                "pq.json.epochs",
            )?)
        {
            return Err("pq.json.epochs: two current epochs for one audience".into());
        }
    }
    // The value record of rule 14: branch → audience → record, and the
    // fallback, audience → record (Encodings, `values_at_mark`, `values`).
    map_of(at("values_at_mark"), "pq.json.values_at_mark", |_, x, p| {
        map_of(x, p, value_record)
    })?;
    map_of(at("values"), "pq.json.values", value_record)?;
    // The retirements of forgotten branches: branch → audience → name → 1 or
    // more distinct 32-hex digests, none empty (Encodings,
    // `retired_forgotten`).
    map_of(
        at("retired_forgotten"),
        "pq.json.retired_forgotten",
        |_, x, p| {
            if obj(x, p)?.is_empty() {
                return Err(format!("{p}: no audiences"));
            }
            map_of(x, p, |label, y, q| {
                if !label.starts_with("group:") && !label.starts_with("private:") {
                    return Err(format!("{q}: {label:?} is not an audience"));
                }
                if obj(y, q)?.is_empty() {
                    return Err(format!("{q}: no names"));
                }
                map_of(y, q, |_, l, r| {
                    let items = list(l, r)?;
                    if items.is_empty() {
                        return Err(format!("{r}: no digests"));
                    }
                    let mut seen = std::collections::BTreeSet::new();
                    for d in items {
                        let d = string(d, r)?;
                        hex(d, 32, r)?;
                        if !seen.insert(d.to_string()) {
                            return Err(format!("{r}: two equal digests"));
                        }
                    }
                    Ok(())
                })
            })
        },
    )?;
    let stamped = at("groups_changed_at");
    map_of(stamped, "pq.json.groups_changed_at", |g, x, p| {
        if g.is_empty() || g.contains(':') {
            return Err(format!("{p}: {g:?} is not a group name"));
        }
        number(x, p)
    })?;
    // Each fence revision is a fork fingerprint of a group with a stamp
    // (Encodings, `groups_changed_by`).
    map_of(
        at("groups_changed_by"),
        "pq.json.groups_changed_by",
        |g, x, p| {
            if stamped.get(g).is_none() {
                return Err(format!("{p}: a fence revision for a group with no stamp"));
            }
            hex(string(x, p)?, 32, p)
        },
    )?;
    for k in ["revoked_grants_seen", "readmitted_grants"] {
        map_of(at(k), &format!("pq.json.{k}"), |key, x, p| {
            fingerprint(key, p)?;
            hex_list(x, p, 32)
        })?;
    }
    map_of(
        at("grants_live_on"),
        "pq.json.grants_live_on",
        |key, x, p| {
            fingerprint(key, p)?;
            map_of(x, p, |_, sha, q| string(sha, q).map(|_| ()))
        },
    )?;
    // `migration`: `null`, or the move this machine recorded (Encodings).
    let migration = at("migration");
    if matches!(migration, Json::Null) {
        return Ok(());
    }
    fixed(
        migration,
        "pq.json.migration",
        &[
            "base",
            "generation",
            "migrated_sha256",
            "switch",
            "mapping",
            "legacy_cuts",
        ],
        // Read as empty in a file written before it existed (Encodings).
        &["unchecked"],
    )?;
    let m = |k: &str| migration.get(k).expect("a required field checked above");
    hex(
        string(m("base"), "pq.json.migration.base")?,
        32,
        "pq.json.migration.base",
    )?;
    number(m("generation"), "pq.json.migration.generation")?;
    hex(
        string(m("migrated_sha256"), "pq.json.migration.migrated_sha256")?,
        64,
        "pq.json.migration.migrated_sha256",
    )?;
    hex(
        string(m("switch"), "pq.json.migration.switch")?,
        32,
        "pq.json.migration.switch",
    )?;
    let mapping = list(m("mapping"), "pq.json.migration.mapping")?;
    for (i, e) in mapping.iter().enumerate() {
        let p = format!("pq.json.migration.mapping[{i}]");
        let f = fixed(e, &p, &["legacy", "key"], &[])?;
        for (k, x) in f {
            match k.as_str() {
                "key" => fingerprint(string(x, &p)?, &p)?,
                _ => string(x, &p).map(|_| ())?,
            }
        }
    }
    sorted_unique(mapping, Some("legacy"), "pq.json.migration.mapping")?;
    let cuts = list(m("legacy_cuts"), "pq.json.migration.legacy_cuts")?;
    for (i, c) in cuts.iter().enumerate() {
        let p = format!("pq.json.migration.legacy_cuts[{i}]");
        let f = fixed(c, &p, &["legacy", "scope", "generation"], &[])?;
        for (k, x) in f {
            match k.as_str() {
                "generation" => number(x, &p)?,
                _ => string(x, &p).map(|_| ())?,
            }
        }
    }
    sorted_unique(cuts, None, "pq.json.migration.legacy_cuts")?;
    // `unchecked`: the audiences the first recording could not compare, by
    // label (`group:<name>` or `private:<recipient fingerprint>`).
    let Some(unchecked) = migration.get("unchecked") else {
        return Ok(());
    };
    let labels = list(unchecked, "pq.json.migration.unchecked")?;
    for (i, l) in labels.iter().enumerate() {
        let p = format!("pq.json.migration.unchecked[{i}]");
        let label = string(l, &p)?;
        match (label.strip_prefix("group:"), label.strip_prefix("private:")) {
            (Some(g), _) if !g.is_empty() && !g.contains(':') => {}
            (_, Some(fp)) => fingerprint(fp, &p)?,
            _ => return Err(format!("{p}: {label:?} is not an audience label")),
        }
    }
    sorted_unique(labels, None, "pq.json.migration.unchecked")
}
