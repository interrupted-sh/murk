// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One oracle per property of SPEC.md lines 1311-1328 ("Properties the
//! implementation's invariant harness must check"). Each returns the
//! violations it finds, empty when the property holds for what it was shown.
//! The rows call them on the states their scenarios build; the random
//! sequences call the state oracles after every step.
//!
//! The oracles judge files through [`super::vault4`], which opens
//! ciphertexts without murk, and trust records through
//! [`super::driver::PqRecords`]. Each names the SPEC sentence it checks.

use std::collections::{BTreeMap, BTreeSet};

use super::driver::{PqRecords, Ran};
use super::keys::{self, Fp, Member};
use super::vault4::{self, Aud, Meta, Place, Slot, Vault4};

pub type Violations = Vec<String>;

fn fps(members: &[Member]) -> BTreeSet<String> {
    members
        .iter()
        .map(|m| m.recipient_fp().to_string())
        .collect()
}

/// **Property 1, Audience** (SPEC.md line 1315): "each current ciphertext
/// opens for exactly its audience: the membership of its audience in that
/// revision. No grant opens a wrap or the meta." `known` are every key the
/// world holds (people and grants); `insider` reads the meta.
pub fn p1_audience(
    v: &Vault4,
    insider: &Member,
    known: &[Member],
    grants: &[Member],
) -> Violations {
    let Some(meta) = v.meta(insider) else {
        return vec![format!("{} cannot read the meta", insider.name)];
    };
    let known_fps = fps(known);
    let grant_fps = fps(grants);
    let refs: Vec<&Member> = known.iter().collect();
    let mut out = Vec::new();
    for (place, readers) in vault4::readers(v, &refs) {
        let expected: BTreeSet<String> = v
            .audience_members(&place.audience(), &meta)
            .intersection(&known_fps)
            .cloned()
            .collect();
        if readers != expected {
            out.push(format!(
                "{} opens for {:?}, its audience is {:?}",
                place.label(),
                names(&readers, known),
                names(&expected, known)
            ));
        }
        let grant_reads = !readers.is_disjoint(&grant_fps);
        let audience_ct = matches!(place, Place::Wrap(_) | Place::Sealed(..));
        if grant_reads && audience_ct {
            out.push(format!("a grant opens {}", place.label()));
        }
    }
    out
}

fn names(set: &BTreeSet<String>, known: &[Member]) -> Vec<String> {
    set.iter()
        .map(|fp| {
            known
                .iter()
                .find(|m| m.recipient_fp().to_string() == *fp)
                .map_or_else(|| fp.clone(), |m| m.name.clone())
        })
        .collect()
}

/// **Property 2, Removal** (SPEC.md line 1316): "(a) No save made from a
/// state that has seen R's removal from an audience produces a ciphertext
/// that R can open, by R's identity, by any key R made or held, or by key
/// material R retained from before the removal. (b) No merged current vault
/// holds a ciphertext under an epoch whose audience included R after R's
/// removal." `retained` are audience keys R held before the removal.
/// `audiences` limits the check to the audiences R was removed from (`None`:
/// every audience, for a removal from the vault).
pub fn p2_removal(
    v: &Vault4,
    removed: &Member,
    retained: &[[u8; 32]],
    audiences: Option<&[Aud]>,
) -> Violations {
    let applies = |a: &Aud| audiences.is_none_or(|list| list.contains(a));
    let mut out = Vec::new();
    for (place, blob) in v.ciphertexts() {
        let aud = place.audience();
        if !applies(&aud) {
            continue;
        }
        if v.open_as(&place, &blob, removed).is_some() {
            out.push(format!(
                "{} opens {} after their removal",
                removed.name,
                place.label()
            ));
        }
        if retained
            .iter()
            .any(|k| vault4::opens_with_retained(v, &place, &blob, k))
        {
            out.push(format!(
                "a key {} held before the removal opens {}",
                removed.name,
                place.label()
            ));
        }
        if let Place::Wrap(_) = place
            && vault4::unwrap(&removed.identity(), &blob).is_some()
        {
            out.push(format!(
                "a stanza of {} opens for {}",
                place.label(),
                removed.name
            ));
        }
    }
    out
}

/// The audience keys `who` holds in `v`: what they retain if removed later.
pub fn held_keys(v: &Vault4, who: &Member) -> Vec<[u8; 32]> {
    v.envelopes()
        .iter()
        .filter_map(|(aud, _, _)| v.audience_key(aud, who))
        .collect()
}

/// **Property 3, Addition** (SPEC.md line 1317): "An identity added at
/// epoch E opens nothing of an earlier epoch of that audience." `earlier`
/// are revisions before the addition; `now` is the vault that added them.
pub fn p3_addition(earlier: &[Vault4], now: &Vault4, added: &Member) -> Violations {
    let mut out = Vec::new();
    let keys_now = held_keys(now, added);
    for (i, old) in earlier.iter().enumerate() {
        for (place, blob) in old.ciphertexts() {
            if matches!(place, Place::Direct(fp, _) if fp == added.recipient_fp()) {
                continue;
            }
            if old.open_as(&place, &blob, added).is_some() {
                out.push(format!(
                    "{} opens {} of revision {i}, before they were added",
                    added.name,
                    place.label()
                ));
            }
            if keys_now
                .iter()
                .any(|k| vault4::opens_with_retained(old, &place, &blob, k))
            {
                out.push(format!(
                    "a key {} got at their addition opens {} of revision {i}",
                    added.name,
                    place.label()
                ));
            }
        }
    }
    out
}

/// **Property 4, Pairs** (SPEC.md line 1318), the part one machine's records
/// show from one state to the next: "A pinned pair is never replaced while
/// it counts, and the pair of a removed member stays recorded. … A recipient
/// never counts with two signer fingerprints, and a signer fingerprint never
/// with two recipients."
pub fn p4_pairs(before: &PqRecords, after: &PqRecords) -> Violations {
    let mut out = Vec::new();
    for p in &before.pairs {
        if let Some(now) = after.pair_of(&p.recipient)
            && now.signer != p.signer
        {
            out.push(format!(
                "the pinned pair of {} was replaced: {} became {}",
                p.recipient, p.signer, now.signer
            ));
        }
    }
    for r in &before.removed {
        if !after.removed.contains(r) && !after.pairs.iter().any(|p| &p.recipient == r) {
            out.push(format!("the removed member {r} lost their recorded pair"));
        }
    }
    let mut by_recipient: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut by_signer: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for p in &after.pairs {
        by_recipient
            .entry(&p.recipient)
            .or_default()
            .insert(&p.signer);
        by_signer.entry(&p.signer).or_default().insert(&p.recipient);
    }
    for (r, s) in by_recipient.iter().filter(|(_, s)| s.len() > 1) {
        out.push(format!("recipient {r} counts with two signers {s:?}"));
    }
    for (s, r) in by_signer.iter().filter(|(_, r)| r.len() > 1) {
        out.push(format!("signer {s} counts with two recipients {r:?}"));
    }
    out
}

/// **Property 5, Vouching** (SPEC.md line 1319), the publish side: "A signed
/// write (save or keyed merge) publishes only entries its machine confirmed
/// independently, plus its own, and with no trust records only its own."
/// `records` are the writer's records just before the write (`None`: the
/// machine had none).
pub fn p5_published(written: &Vault4, writer: &Member, records: Option<&PqRecords>) -> Violations {
    let own = (
        writer.recipient_fp().to_string(),
        writer.signer_fp().to_string(),
    );
    let mut allowed: BTreeSet<(String, String)> = BTreeSet::from([own.clone()]);
    if let Some(r) = records {
        allowed.extend(
            r.pairs
                .iter()
                .filter(|p| p.independent)
                .map(|p| (p.recipient.clone(), p.signer.clone())),
        );
    }
    let mut out = Vec::new();
    let pairs = written.pairs();
    if pairs.get(&own.0) != Some(&own.1) {
        out.push(format!(
            "{}'s signed write does not carry their own entry",
            writer.name
        ));
    }
    for (r, s) in pairs {
        if !allowed.contains(&(r.clone(), s.clone())) {
            out.push(format!(
                "{}'s write publishes the entry {r} -> {s}, which their machine did not confirm independently",
                writer.name
            ));
        }
    }
    out
}

/// Property 5, the load side: "a load never records a pair for the loading
/// key's own recipient other than its own", and that one is independent.
pub fn p5_own_pair(records: &PqRecords, me: &Member) -> Violations {
    match records.pair_of(&me.recipient_fp().to_string()) {
        Some(p) if p.signer != me.signer_fp().to_string() => {
            vec![format!(
                "{}'s machine records another signer {} for their own recipient",
                me.name, p.signer
            )]
        }
        Some(p) if !p.independent => {
            vec![format!("{}'s own pair is held on another's word", me.name)]
        }
        _ => Vec::new(),
    }
}

/// **Property 6, Liveness** (SPEC.md line 1320): "When only provenance is
/// missing, a vault signed by a trusted signer whose pair is pinned loads on
/// every machine." `loads` are the loads of one such vault.
pub fn p6_liveness(loads: &[(String, Ran)]) -> Violations {
    loads
        .iter()
        .filter(|(_, r)| !r.ok)
        .map(|(m, r)| {
            format!(
                "{m} refuses a vault signed by a pinned trusted signer: {}",
                r.summary()
            )
        })
        .collect()
}

/// **Property 7, Merge** (SPEC.md line 1321), on a written result: "Every
/// value in every result is under its audience's merged epoch." Also the
/// load-time rule that no two envelopes share an epoch (SPEC.md line 996).
pub fn p7_epochs(v: &Vault4) -> Violations {
    let mut out = Vec::new();
    let envelopes = v.envelopes();
    let mut seen = BTreeSet::new();
    for (aud, epoch, _) in &envelopes {
        if !seen.insert(*epoch) {
            out.push(format!(
                "{} reuses an epoch of another envelope",
                aud.label()
            ));
        }
    }
    for (place, blob) in v.ciphertexts() {
        if let Place::Sealed(aud, _) = &place {
            let current = envelopes
                .iter()
                .find(|(a, _, _)| a == aud)
                .map(|(_, e, _)| *e);
            match (current, vault4::blob_epoch(&blob)) {
                (Some(c), Some(e)) if c == e => {}
                (None, _) => out.push(format!("{} has no envelope", place.label())),
                (Some(_), _) => out.push(format!(
                    "{} is not under its audience's current epoch",
                    place.label()
                )),
            }
        }
    }
    out
}

/// Property 7: "A keyless merge exits 0 only with ours' signed view and
/// signature, and only when theirs changed nothing the result does not
/// carry." `theirs_uncarried` says whether theirs changed covered content
/// relative to the ancestor that the result does not hold.
pub fn p7_keyless(
    ours: &[u8],
    result: &[u8],
    exited_zero: bool,
    theirs_uncarried: bool,
) -> Violations {
    if !exited_zero {
        return Vec::new();
    }
    let mut out = Vec::new();
    let same = match (Vault4::parse(ours), Vault4::parse(result)) {
        (Ok(o), Ok(r)) => o.signed_message() == r.signed_message() && o.sig() == r.sig(),
        _ => false,
    };
    if !same {
        out.push(
            "a keyless merge exited 0 with a result other than ours' signed view and signature"
                .into(),
        );
    }
    if theirs_uncarried {
        out.push(
            "a keyless merge exited 0 though theirs changed content the result does not carry"
                .into(),
        );
    }
    out
}

/// Property 7: "Every dropped value is a named conflict." `before` are the
/// secret names the sides held; a name the result lacks must be named in
/// the merge's output.
pub fn p7_dropped_named(before: &BTreeSet<String>, result: &Vault4, merge: &Ran) -> Violations {
    let now = result.secret_names();
    before
        .difference(&now)
        .filter(|name| !merge.says(name))
        .map(|name| format!("the merge dropped {name} without naming it"))
        .collect()
}

/// Property 7: "Values a removed member could read are marked
/// `revoked_at`." `could_read` are the names the removed member could read
/// on the side that had not seen the removal.
pub fn p7_revoked_at(result: &Vault4, could_read: &[&str]) -> Violations {
    could_read
        .iter()
        .filter(|n| result.secret_names().contains(**n) && result.revoked_at(n).is_none())
        .map(|n| format!("{n} could be read by the removed member and has no revoked_at"))
        .collect()
}

/// The signed-file variants of **Property 8, Signatures** (SPEC.md line
/// 1322): "Unsigned, stripped, wrong-view, wrong-context and cross-purpose
/// signatures are refused everywhere." Each is the file `v` (signed by
/// `signer`) changed in one way.
pub fn p8_variants(v: &Vault4, signer: &Member) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let mut unsigned = v.clone();
    unsigned.strip_sig();
    out.push(("unsigned", unsigned.bytes()));
    let mut stripped = v.clone();
    if let Some(sig) = stripped.json.get_mut("sig") {
        sig.set("sig", super::json::Json::str(""));
    }
    out.push(("stripped", stripped.bytes()));
    for view in [2u64, 4] {
        let mut wrong = v.clone();
        if let Some(sig) = wrong.json.get_mut("sig") {
            sig.set("v", super::json::Json::num(view));
        }
        out.push((if view == 2 { "view 2" } else { "view 4" }, wrong.bytes()));
    }
    let mut ctx = v.clone();
    ctx.sign_with(
        &signer.recipient_fp(),
        &signer.signing_key(),
        keys::CTX_BUNDLE,
    );
    out.push(("bundle context", ctx.bytes()));
    let mut cross = v.clone();
    cross.strip_sig();
    let bundle_sig = keys::parse_bundle(&signer.bundle())
        .map(|(_, _, s)| s)
        .unwrap_or_default();
    let mut s = super::json::Json::obj();
    s.set(
        "signer",
        super::json::Json::str(signer.recipient_fp().to_string()),
    );
    s.set("v", super::json::Json::num(3));
    s.set("sig", super::json::Json::str(vault4::b64(&bundle_sig)));
    cross.json.set("sig", s);
    out.push(("a bundle signature as the vault's", cross.bytes()));
    out
}

/// Property 8: every variant refused.
pub fn p8_judge(results: &[(&str, Ran)]) -> Violations {
    results
        .iter()
        .filter(|(_, r)| r.ok)
        .map(|(what, _)| format!("a vault with a {what} signature loads"))
        .collect()
}

/// **Property 9, Trust records** (SPEC.md line 1323), for a load that must
/// not record: "History loads and loads under `MURK_TRUSTED_SIGNERS` write
/// no entry and no epoch." Also every refusal: the trust files are byte for
/// byte unchanged (SPEC.md line 1308).
pub fn p9_unchanged(
    before: &BTreeMap<String, Vec<u8>>,
    after: &BTreeMap<String, Vec<u8>>,
    what: &str,
) -> Violations {
    if before == after {
        return Vec::new();
    }
    let changed: Vec<&String> = before
        .keys()
        .chain(after.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|k| before.get(*k) != after.get(*k))
        .collect();
    vec![format!("{what} changed the trust files {changed:?}")]
}

/// Property 9: "The trust files hold pairs and epochs only from published
/// vaults." `published` are every vault that reached a path a machine read;
/// `me` is the machine's own key.
pub fn p9_from_published(records: &PqRecords, published: &[Vault4], me: &Member) -> Violations {
    let mut pairs: BTreeSet<(String, String)> = published.iter().flat_map(Vault4::pairs).collect();
    pairs.insert((me.recipient_fp().to_string(), me.signer_fp().to_string()));
    let epochs: BTreeSet<String> = published
        .iter()
        .flat_map(|v| {
            v.envelopes()
                .into_iter()
                .map(|(_, e, _)| vault4::to_hex(&e))
        })
        .collect();
    let mut out: Violations = records
        .pairs
        .iter()
        .filter(|p| !pairs.contains(&(p.recipient.clone(), p.signer.clone())))
        .map(|p| {
            format!(
                "the records hold the pair {} -> {} from no published vault",
                p.recipient, p.signer
            )
        })
        .collect();
    out.extend(
        records
            .epochs
            .iter()
            .filter(|e| !epochs.contains(&e.epoch))
            .map(|e| format!("the records hold epoch {} from no published vault", e.epoch)),
    );
    out
}

/// **Property 10, Validation** (SPEC.md line 1324): "Live references are
/// current recipients, and historical references are checked by type only."
/// The reference rules of SPEC.md lines 991-993.
pub fn p10_references(v: &Vault4, meta: &Meta) -> Violations {
    let current = v.recipient_fps();
    let mut out = Vec::new();
    let mut live = |what: &str, fp: &str| {
        if !current.contains(fp) {
            out.push(format!("{what} {fp} is not a current recipient"));
        }
    };
    let bindings = v.bindings();
    for k in bindings.keys() {
        live("the bindings entry", k);
    }
    let agents: BTreeSet<String> = v
        .json
        .get("agents")
        .map(|a| a.entries().iter().map(|(k, _)| k.clone()).collect())
        .unwrap_or_default();
    for k in &agents {
        live("the agents entry", k);
    }
    for (place, _) in v.ciphertexts() {
        if let Place::Direct(fp, Slot::Secret(_)) = place {
            live("the scoped entry", &fp.to_string());
        }
    }
    if let Some((signer, _, _)) = v.sig() {
        live("the signer", &signer);
    }
    for k in meta.names.keys() {
        live("the meta name of", k);
    }
    for (g, members) in &meta.groups {
        for m in members {
            live(&format!("the member of {g}"), m);
        }
    }
    for k in &meta.grant_keys {
        live("the grant key", k);
    }
    if agents != meta.grant_keys {
        out.push(format!(
            "the agents keys {agents:?} are not the grants' keys {:?}",
            meta.grant_keys
        ));
    }
    for k in &meta.grant_keys {
        if bindings.contains_key(k) {
            out.push(format!("the grant key {k} has a bindings entry"));
        }
        if meta.groups.values().any(|m| m.contains(k)) {
            out.push(format!("a group holds the grant key {k}"));
        }
    }
    for k in &meta.revoked_grants {
        if Fp::parse(k).is_none() {
            out.push(format!(
                "revoked_grants key {k} is not a recipient fingerprint"
            ));
        }
    }
    for (name, g) in &meta.grants {
        if g["issuer"].as_str().and_then(Fp::parse).is_none() {
            out.push(format!(
                "grant {name}'s issuer is not a recipient fingerprint"
            ));
        }
        for a in g["anchors"].as_array().cloned().unwrap_or_default() {
            let ok = a.as_str().is_some_and(|s| {
                let parts: Vec<&str> = s.split(' ').collect();
                parts.len() == 3
                    && parts[0] == "pq"
                    && Fp::parse(parts[1]).is_some()
                    && Fp::parse(parts[2]).is_some()
            });
            if !ok {
                out.push(format!("grant {name}'s anchor {a} is not a pair entry"));
            }
        }
    }
    out
}

/// **Property 11, Post-quantum** (SPEC.md line 1325): "Every stored age file
/// has only `mlkem768x25519` stanzas besides one GREASE stanza at most, with
/// a stanza count equal to its audience size." Also every recipient is an
/// `age1pq1…` key (SPEC.md line 991).
pub fn p11_stanzas(v: &Vault4, meta: &Meta) -> Violations {
    let mut out: Violations = v
        .recipients()
        .iter()
        .filter(|r| !r.starts_with("age1pq1"))
        .map(|r| {
            format!(
                "the recipient {} is not post-quantum",
                &r[..r.len().min(16)]
            )
        })
        .collect();
    for (place, blob) in v.ciphertexts() {
        let count = match &place {
            Place::Wrap(aud) => v.audience_members(aud, meta).len(),
            Place::Direct(..) => 1,
            Place::Sealed(..) => continue,
        };
        if let Err(e) = vault4::stanzas_ok(&blob, count) {
            out.push(format!("{}: {e}", place.label()));
        }
    }
    out
}

/// **Property 12, Size** (SPEC.md line 1326): "No write of a 4.0 file by
/// this release … publishes a file over 8 MiB."
pub fn p12_size(bytes: &[u8], what: &str) -> Violations {
    if bytes.len() > vault4::BLOB_LIMIT {
        vec![format!(
            "{what} wrote a {} byte 4.0 file, over 8 MiB",
            bytes.len()
        )]
    } else {
        Vec::new()
    }
}

/// The oracles that judge one file on its own: 1, 7 (epochs), 10, 11 and
/// 12, and the strict reader grammar (SPEC.md, Encodings) for the file and
/// its meta plaintext: a file murk accepts or writes passes it.
pub fn state(
    v: &Vault4,
    bytes: &[u8],
    insider: &Member,
    known: &[Member],
    grants: &[Member],
) -> Violations {
    let mut out = p1_audience(v, insider, known, grants);
    out.extend(p7_epochs(v));
    if let Some(meta) = v.meta(insider) {
        out.extend(p10_references(v, &meta));
        out.extend(p11_stanzas(v, &meta));
    }
    out.extend(p12_size(bytes, "a write"));
    out.extend(strict_file(v, bytes, insider));
    out
}

/// The strict reader grammar on a vault file and on its meta plaintext as
/// `insider` reads it.
pub fn strict_file(v: &Vault4, bytes: &[u8], insider: &Member) -> Violations {
    let mut out = Vec::new();
    if let Err(e) = super::strict::check_vault(bytes) {
        out.push(format!("the file breaks the strict grammar: {e}"));
    }
    let place = Place::Sealed(Aud::Shared, Slot::Meta);
    let plain = v
        .json
        .get("meta")
        .and_then(super::json::Json::as_str)
        .and_then(vault4::unb64)
        .and_then(|blob| v.open_as(&place, &blob, insider));
    if let Some(plain) = plain
        && let Err(e) = super::strict::check_meta(&plain)
    {
        out.push(format!("the meta breaks the strict grammar: {e}"));
    }
    out
}

/// Rule 5 and the members hash (SPEC.md, Encodings): every epoch `records`
/// holds for an audience of the accepted vault `v` carries the hash of that
/// audience's members in `v`.
pub fn p9_epoch_hashes(records: &PqRecords, v: &Vault4, meta: &Meta) -> Violations {
    v.envelopes()
        .iter()
        .filter_map(|(aud, epoch, _)| {
            let hex = vault4::to_hex(epoch);
            let rec = records.epochs.iter().find(|e| e.epoch == hex)?;
            let label = match aud {
                Aud::Shared => "shared".to_string(),
                Aud::Group(g) => format!("group:{g}"),
                Aud::Private(_) => return None,
            };
            let members: Vec<Fp> = v
                .audience_members(aud, meta)
                .iter()
                .filter_map(|f| Fp::parse(f))
                .collect();
            let want = vault4::members_hash(&members);
            (rec.audience != label || rec.members_hash != want).then(|| {
                format!(
                    "epoch {hex} is recorded for {} with members hash {}, not {label} with {want}",
                    rec.audience, rec.members_hash
                )
            })
        })
        .collect()
}
