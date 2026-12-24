// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Agent grants of a 4.0 vault (SPEC.md, Agent grants in a 4.0 vault): the
//! key file a mint writes, with its anchor, and the grant load.
//!
//! A grant never opens the meta. Its record (`agents[<grant fingerprint>]`)
//! and each `scoped` copy are direct seals to its key alone. A grant load
//! reads no trust record: it trusts the vault only by its signature, checked
//! against the pairs its key file names (and `MURK_TRUSTED_SIGNERS`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use zeroize::Zeroizing;

use super::format::{self, AgentRecord, GrantRecord, Vault4};
use super::seal::{self, Aud, FORMAT_DIRECT, Slot};
use super::{Member, Meta4, b64d, check, fp_text, json, read_file};
use crate::agents::{ANCHOR_PREFIX, GRANT_EXPIRES_PREFIX, GRANT_ID_PREFIX};
use crate::pq::MemberSeed;
use crate::pqtrust::PqTrust;
use crate::time::UtcTime;
use crate::validate::show;

/// A grant a save mints: its name, its fresh key and its record.
pub struct NewGrant {
    pub name: String,
    pub recipient: age::pq::Recipient,
    pub record: GrantRecord,
}

/// The display name a grant's key gets in the meta.
pub fn display_name(name: &str) -> String {
    format!("agent:{name}")
}

/// The anchor of a grant `me` mints into a vault whose members after the
/// save are `members` (SPEC.md, The key file and its anchor): the pair of
/// every trusted signer this machine believes, then `me`'s own. A removed
/// key, a grant key and a key that is not a member after the save are left
/// out, and so is a member whose pair does not count here.
pub fn anchors(r: Option<&PqTrust>, me: &Member, members: &BTreeSet<[u8; 32]>) -> Vec<String> {
    let mine = fp_text(&me.fp);
    let member_texts: BTreeSet<String> = members.iter().map(fp_text).collect();
    let mut out: Vec<String> = Vec::new();
    if let Some(r) = r {
        let believed = super::registry::believed(r, &BTreeMap::new());
        for p in &r.pairs {
            if p.recipient == mine
                || !believed.contains(&p.recipient)
                || !r.trusted.contains(&p.recipient)
                || r.is_removed(&p.recipient)
                || r.grants.contains(&p.recipient)
                || !member_texts.contains(&p.recipient)
            {
                continue;
            }
            out.push(format!("pq {} {}", p.recipient, p.signer));
        }
    }
    out.sort();
    out.dedup();
    out.push(me.pair_entry());
    out
}

/// The text of a grant's key file: one anchor line per pair, the grant's
/// name and expiry, then the key.
pub fn key_file_text(
    anchors: &[String],
    name: &str,
    expires_at: &str,
    seed: &MemberSeed,
) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::new());
    for a in anchors {
        text.push_str(ANCHOR_PREFIX);
        text.push(' ');
        text.push_str(a);
        text.push('\n');
    }
    text.push_str(&crate::agents::grant_lines(name, expires_at));
    text.push_str(&seed.identity_string());
    text.push('\n');
    text
}

/// Whether `key_text` is a grant key file: it carries an anchor line or a
/// grant id or expiry line.
pub fn is_grant_key_text(key_text: &str) -> bool {
    key_text.lines().map(str::trim).any(|l| {
        l.starts_with(ANCHOR_PREFIX)
            || l.starts_with(GRANT_ID_PREFIX)
            || l.starts_with(GRANT_EXPIRES_PREFIX)
    })
}

/// The pairs a key file's anchor lines name, as (recipient, signer)
/// fingerprints. A line that is not a pair entry is refused, never skipped.
pub fn key_file_anchor(key_text: &str) -> Result<BTreeSet<(String, String)>, String> {
    let mut out = BTreeSet::new();
    for line in key_text.lines() {
        let Some(entry) = line.trim().strip_prefix(ANCHOR_PREFIX) else {
            continue;
        };
        let entry = entry.trim();
        let (r, s) = format::pair_entry(&json::Path::root().at("grant key file"), entry)
            .map_err(|_| {
                format!(
                    "grant key file: {} is not a pair entry (`pq SHA256:<recipient> SHA256:<signer>`): a post-quantum vault's grant trusts signers only by their pair. Ask the operator to re-mint the grant",
                    show(&crate::recipients::truncate_pubkey(entry))
                )
            })?;
        out.insert((r.to_string(), s.to_string()));
    }
    Ok(out)
}

/// What a grant load read: the grant's own record (its expiry the earlier of
/// the record's and the key file's) and the values of its scope.
pub struct GrantLoad {
    pub name: String,
    pub record: GrantRecord,
    /// The vault as read.
    pub file: Vault4,
    /// The values of the grant's scope it holds a copy of, by key.
    pub values: BTreeMap<String, Zeroizing<String>>,
    pub warnings: Vec<String>,
}

/// Whether the key `me` holds is a grant of the 4.0 vault at `path`: the
/// file's `agents` names it. The file is read leniently here; the load reads
/// it strictly.
pub fn names_grant(path: &Path, me: &Member) -> bool {
    read_file(path)
        .ok()
        .and_then(|b| format::parse(&b).ok())
        .is_some_and(|v| names(&v, me))
}

/// Whether the vault `v`'s `agents` names the key `me` holds.
pub fn names(v: &Vault4, me: &Member) -> bool {
    v.body.agents.contains_key(&fp_text(&me.fp))
}

/// The keys tombstoned for a vault whose meta is `meta` (rule 10 under
/// Trust, Revoked agent grants): each with a revocation id, in the vault's
/// `revoked_grants` or in this machine's `revoked_grants_seen` (`r`), that
/// this machine's `readmitted_grants` does not hold for it. With no records
/// only the vault's own set counts.
pub fn tombstoned(meta: &Meta4, r: Option<&PqTrust>) -> BTreeMap<String, BTreeSet<String>> {
    let mut ids: BTreeMap<String, BTreeSet<String>> = meta.revoked_grants.clone();
    if let Some(r) = r {
        for (k, seen) in &r.revoked_grants_seen {
            ids.entry(k.clone())
                .or_default()
                .extend(seen.iter().cloned());
        }
        for (k, readmitted) in &r.readmitted_grants {
            if let Some(set) = ids.get_mut(k) {
                set.retain(|id| !readmitted.contains(id));
            }
        }
    }
    ids.retain(|_, set| !set.is_empty());
    ids
}

/// Rule 10's refusal of a vault (header `h`) that lists a key in
/// `tombstoned`: as a plain recipient, on every load; as a grant (an
/// `agents` entry, which the meta's grant records match), on every load but
/// a history load (`history`), which loads with the returned warning.
pub fn check_tombstones(
    h: &check::Header,
    tombstoned: &BTreeMap<String, BTreeSet<String>>,
    history: bool,
    path: &Path,
) -> Result<Option<String>, String> {
    let mut warning = None;
    for (_, fp) in &h.recipients {
        let k = fp_text(fp);
        let Some(ids) = tombstoned.get(&k) else {
            continue;
        };
        let ids = ids.iter().cloned().collect::<Vec<_>>().join(", ");
        if !h.grants.contains(fp) {
            return Err(format!(
                "{} lists {k} as a recipient, but {k} is an agent grant key this machine holds as revoked (revocation ids {ids}). A revoked grant key never comes back: {}. To re-admit it on purpose, run `murk trust --re-add {k}`",
                path.display(),
                check::TAMPERED
            ));
        }
        if history {
            warning = Some(format!(
                "{} holds a grant for {k}, which this machine holds as revoked (revocation ids {ids}). It was read as history. A save, a merge or `murk trust` that keeps this grant is refused.",
                path.display()
            ));
            continue;
        }
        return Err(format!(
            "{} holds agent grant key {k}, which this machine holds as revoked (revocation ids {ids}): a revoked grant never comes back. Check out a revision without it, or re-admit the key on purpose with `murk trust --re-add {k}`",
            path.display()
        ));
    }
    Ok(warning)
}

/// Whether `me` opens the `shared` envelope of `v`, and so the meta: such a
/// key loads as an operator, even with an `agents` entry (SPEC.md, A grant
/// load).
pub fn opens_meta(v: &Vault4, me: &Member) -> bool {
    base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &v.body.envelopes.shared.wrap,
    )
    .is_ok_and(|wrap| matches!(seal::age_decrypt(&me.seed.identity(), &wrap), Ok(Some(_))))
}

/// The refusal of a write by a grant key.
pub const READ_ONLY: &str = "agent grants are read-only; ask the operator to make this change";

/// A grant load of the vault at `path` with the grant key `me`, whose key
/// file is `key_text` (SPEC.md, A grant load, and Agent grants in a 4.0
/// vault), in order, before anything is handed out: the strict read and
/// the header checks; the anchor (the key file's pairs and
/// `MURK_TRUSTED_SIGNERS`, refused when empty); the signature, whose signer
/// must be a recipient in the anchor whose `bindings` entry has the
/// anchor's signer fingerprint, and which must verify under that key;
/// `MURK_EXPECTED_VAULT`; the grant's own record, bound to its place, for
/// the grant the key file names, within the earlier of both expiries; and
/// only then the copies of its scope, each bound to its place. No trust
/// record is read or written.
#[allow(clippy::too_many_lines)] // the steps of a grant load, in order
pub fn load(path: &Path, me: &Member, key_text: &str) -> Result<GrantLoad, String> {
    let bytes = read_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v = format::parse(&bytes)?;
    let env = super::env_pairs()?;
    let bound = crate::agents::grant_from_key_text(key_text)?;

    // 1. Anchor.
    let mut anchor = key_file_anchor(key_text)?;
    anchor.extend(env.into_iter().flatten());
    if anchor.is_empty() {
        return Err(
            "this grant key names no trusted signers, so murk can't check the vault it reads: ask the operator to re-mint the grant (`murk agent grant --renew`), or set MURK_TRUSTED_SIGNERS"
                .into(),
        );
    }

    // 2. Signature: the header checks verify it under the signer's own
    // `bindings` entry, whose signer fingerprint the anchor must name for
    // that recipient. Nothing else inside the vault is read for this.
    let h = check::header(&v)?;
    let signer = fp_text(&h.signer);
    let signer_fp = h.signer_key.fingerprint().to_string();
    if !anchor.contains(&(signer.clone(), signer_fp.clone())) {
        if anchor.iter().any(|(r, _)| *r == signer) {
            return Err(format!(
                "refusing to read: {} is signed as {signer} with signer {signer_fp}, but this grant's key file names another signer for that recipient: {}",
                path.display(),
                check::TAMPERED
            ));
        }
        return Err(format!(
            "refusing to read: {} is signed by recipient {signer} (signer {signer_fp}), which is not a trusted signer in this grant's key file or MURK_TRUSTED_SIGNERS. If the operator's signer changed, ask them to re-mint the grant",
            path.display()
        ));
    }
    if let Some(mismatch) = crate::trust::env_expected_vault()?
        .and_then(|e| e.mismatch(&v.body.vault_id, v.body.generation))
    {
        return Err(mismatch.message(&path.to_string_lossy()));
    }

    // 3. Record.
    let me_text = fp_text(&me.fp);
    let Some(blob) = v.body.agents.get(&me_text) else {
        let which = bound
            .id
            .as_deref()
            .map_or_else(String::new, |id| format!(" ({id})"));
        return Err(format!(
            "refusing to read: this grant key{which} has no grant in {}: it was revoked, renewed or it expired. Ask the operator for a new grant",
            path.display()
        ));
    };
    let id = v.vault_id();
    let ident = me.seed.identity();
    let at = |slot: &Slot<'_>| seal::binding(FORMAT_DIRECT, &id, &Aud::Private(me.fp), None, slot);
    let corrupt = |e: String| format!("your agent grant record {e}: {}", check::TAMPERED);
    let plain = seal::open_direct(&ident, &at(&Slot::GrantRecord), &b64d(blob))
        .map_err(corrupt)?
        .ok_or_else(|| corrupt("is not sealed to your key".into()))?;
    let AgentRecord { name, mut grant } = format::parse_agent_record(&plain)?;
    if grant.pubkey != me_text || crate::grants::validate_grant_name(&name).is_err() {
        return Err(corrupt("names another key or an invalid grant".into()));
    }
    if let Some(want) = &bound.id
        && *want != name
    {
        return Err(format!(
            "refusing to read: this key file is for grant {want}, but the vault's record for its key is grant {name} — ask the operator to re-mint the grant"
        ));
    }
    let now = UtcTime::now();
    let record_expiry = UtcTime::parse(&grant.expires_at);
    match record_expiry {
        Some(e) if e > now => {}
        _ => {
            return Err(format!(
                "grant {name} expired {} — renew with `murk agent grant --renew` or close it with `murk agent revoke {name}`",
                grant.expires_at
            ));
        }
    }
    let mut warnings = Vec::new();
    match bound.expires {
        Some(exp) => {
            let exp_text = exp.format();
            if exp <= now {
                return Err(format!(
                    "grant {name} expired {exp_text} (its key file's expiry) — renew with `murk agent grant --renew` or close it with `murk agent revoke {name}`"
                ));
            }
            if record_expiry.is_some_and(|rec| rec > exp) {
                grant.expires_at = exp_text;
            }
        }
        None => warnings.push(format!(
            "this key file carries no expiry, so grant {name} is bounded only by the vault's record: ask the operator to re-mint it (`murk agent grant --renew`)"
        )),
    }

    // 4. Values: only the copies of its scope.
    let scope: BTreeSet<&str> = grant.scope.iter().map(String::as_str).collect();
    let mut values = BTreeMap::new();
    for (key, entry) in &v.body.secrets {
        let Some(blob) = entry.private.get(&me_text) else {
            continue;
        };
        if !scope.contains(key.as_str()) {
            continue;
        }
        let bad = |e: String| format!("secret {} {e}: {}", show(key), check::TAMPERED);
        let mut plain = seal::open_direct(&ident, &at(&Slot::Secret(key)), &b64d(blob))
            .map_err(bad)?
            .ok_or_else(|| bad("is not sealed to your key".into()))?;
        let text = String::from_utf8(std::mem::take(&mut *plain)).map_err(|e| {
            drop(Zeroizing::new(e.into_bytes()));
            format!("secret {} is not UTF-8", show(key))
        })?;
        values.insert(key.clone(), Zeroizing::new(text));
    }
    Ok(GrantLoad {
        name,
        record: grant,
        file: v,
        values,
        warnings,
    })
}
