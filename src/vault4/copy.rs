// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `murk init --pq --from-copy`: give a copy of a post-quantum vault that
//! carries the id of a vault this machine already knows its own new id
//! (SPEC.md rule 7 under Trust in a 4.0 vault, Giving a copy its own id).
//!
//! The old id's records only narrow what is copied, read without a lock,
//! and nothing is written to them: a key they hold as removed (or pending
//! removal) refuses the copy unless `--re-add K` names it, and a grant key
//! reused as a member refuses it outright, and so does a personal override of
//! the operator's that the move from 3.x carried and that they have not
//! written a new value of since (SPEC.md, M15). The new vault keeps the
//! recipients, groups, schema (with its `revoked_at` marks), every `shared`
//! and group value and the operator's own private values, under new keys,
//! a new random vault id, generation 1, signed by the operator. Other
//! members' private values and every grant are not carried.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::format::{self, Meta4, Vault4};
use super::seal::{self, Aud, AudienceKey, Slot};
use super::{
    Member, OwnPrivate, accept, b64d, check, check_publish, epoch_records, fp_text, places,
    publish_locked, read_file, registry,
};
use crate::pqtrust::{self, PqTrust};
use crate::validate::show;

/// Plain values by secret name.
type Values = BTreeMap<String, Zeroizing<Vec<u8>>>;

/// One key the old id's records name, as the review shows it.
pub struct OldFact {
    pub key: String,
    pub name: Option<String>,
    pub fact: String,
}

/// What the review of a copy shows before it is given its own id.
pub struct CopyReview {
    pub old_id: String,
    pub generation: u64,
    /// The signer's full pair.
    pub signer: (String, String),
    pub signer_name: Option<String>,
    /// Every member with their full pair, when the copy has an entry.
    pub members: Vec<super::ReviewMember>,
    /// What the old id's records say about the keys the copy lists.
    pub old_facts: Vec<OldFact>,
    /// The agent grants the copy holds, which the new vault drops.
    pub dropped_grants: Vec<String>,
    /// The removed keys `--re-add` keeps in the new vault, each with the name
    /// the copy gives it: the copy's own word, shown beside the key.
    pub re_add: Vec<(String, Option<String>)>,
    /// Each value the old id's value judgement refuses (rule 14, judged as a
    /// load of the old id here would judge it): the review asks about each
    /// on its own, and a value not kept is not copied (rule 7, From a copy).
    pub values: Vec<String>,
}

/// Refuse with the place decision's gates: agent context, `MURK_STRICT`,
/// `--yes` or no terminal.
pub fn gates(yes: bool, terminal: bool) -> Result<(), String> {
    let why = if crate::hardening::agent_context() {
        Some("in agent context")
    } else if crate::hardening::strict_mode() {
        Some("under MURK_STRICT")
    } else if yes {
        Some("with --yes")
    } else if !terminal {
        Some("without a terminal")
    } else {
        None
    };
    why.map_or(Ok(()), |w| {
        Err(format!(
            "murk init --pq --from-copy needs a review at a terminal, so it does not run {w}. Nothing was changed"
        ))
    })
}

/// `murk init --pq --from-copy` of the 4.0 vault at `path`, as `me`. The
/// caller holds the vault lock and has checked [`gates`]. `confirm` sees
/// the review; on yes the new vault is written: the new id's witness, then
/// its trust file as a first trust does, then the vault renamed into place
/// only while the file at `path` still has the bytes reviewed, then the
/// marker of `path`'s pin. Returns the new vault id.
#[allow(clippy::too_many_lines)] // one step per rule of the copy, in order
pub fn from_copy(
    path: &Path,
    me: &Member,
    re_add: &[String],
    confirm: impl FnOnce(&CopyReview) -> Option<Vec<bool>>,
) -> Result<String, String> {
    let p = path.display().to_string();
    let path_str = path.to_string_lossy().into_owned();
    let reviewed = read_file(path).map_err(|e| format!("{p}: {e}"))?;
    let v = format::parse(&reviewed)?;
    let h = check::header(&v)?;
    let old_id = v.body.vault_id.clone();

    // The old id's records, read-only and with no lock: in their loss state
    // there is nothing to narrow with, so the copy is refused.
    if pqtrust::is_lost(&path_str, &old_id) {
        return Err(format!(
            "this machine's trust records for vault {old_id} are missing or cannot be read, so murk cannot check {p} against them. Run `murk trust` at a place of vault {old_id} to recover them, then run `murk init --pq --from-copy` here again"
        ));
    }
    let records = pqtrust::read(&path_str, &old_id)?;

    if !h.lists(&me.fp) || h.grants.contains(&me.fp) {
        return Err(format!(
            "your key ({}) is not a member of {p}, so murk cannot copy it",
            me.recipient_fp().short()
        ));
    }
    // The operator's own personal override that the move from 3.x carried
    // and that they have not written a new value of is still exposed in 3.x
    // history (SPEC.md, M15). The copy would seal it again under a new id,
    // where nothing records that it is that value, so a later rotation of the
    // key's other values could clear the mark the copy carries. Refused before
    // the review.
    let mine = fp_text(&me.fp);
    let exposed: Vec<String> = v
        .body
        .secrets
        .keys()
        .filter(|name| crate::migration::stage::exposed_overrides(&v.body, name).contains(&mine))
        .map(|name| show(name))
        .collect();
    if !exposed.is_empty() {
        return Err(format!(
            "your personal override of {} in {p} is still the value the move from 3.x carried, which 3.x history exposes, and a copy would seal it again under a new vault id, where nothing records that. Nothing was changed. Write a new value of each (`murk add KEY --group me`) or remove it (`murk rm KEY`, which removes every value of KEY you can read), then run `murk init --pq --from-copy` again",
            exposed.join(", ")
        ));
    }
    let id = v.vault_id();
    let ident = me.seed.identity();
    let shared_key = AudienceKey::unwrap(
        &ident,
        &id,
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).expect("checked"),
        &b64d(&v.body.envelopes.shared.wrap),
        h.shared.clone(),
    )
    .map_err(|e| format!("the shared envelope {e}: {}", check::TAMPERED))?
    .ok_or_else(|| {
        format!(
            "the shared envelope has no stanza for your key: {}",
            check::TAMPERED
        )
    })?;
    let meta_plain = shared_key
        .open(&id, &Slot::Meta, &b64d(&v.body.meta))
        .map_err(|e| format!("the meta {e}: {}", check::TAMPERED))?;
    let meta = format::parse_meta(&meta_plain)?;
    let groups = check::meta(&v, &h, &meta)?;

    // Every audience must open with this key.
    let mut closed = Vec::new();
    for (g, members) in &groups {
        if !members.contains(&me.fp) {
            let ask = members
                .iter()
                .next()
                .map(|m| {
                    let k = fp_text(m);
                    meta.recipients.get(&k).cloned().unwrap_or(k)
                })
                .unwrap_or_default();
            closed.push(format!("group {} (ask {})", show(g), show(&ask)));
        }
    }
    if !closed.is_empty() {
        return Err(format!(
            "your key cannot open every audience of {p}, so a copy would lose their values: {}. Nothing was changed. Ask a member of each to run `murk init --pq --from-copy`",
            closed.join(", ")
        ));
    }
    // An audience the move's first recording on this machine could not
    // compare is compared with its 3.x side first, as a load compares it
    // (SPEC.md, M7): the copy would carry its values under a new vault id,
    // where nothing lists it any more. A change, and an audience no legacy
    // key this run holds opens, refuse with the load's words.
    if let Some(m) = records.as_ref().and_then(|r| r.migration.as_ref()) {
        let labels = crate::migration::unchecked::opened_by(m, &mine, |g| {
            groups.get(g).is_some_and(|ms| ms.contains(&me.fp))
        });
        if !labels.is_empty() {
            crate::migration::unchecked::compare(path, &v, me, m, &labels)
                .map_err(|r| r.message().to_string())?;
        }
    }

    let name_of = |k: &str| meta.recipients.get(k).cloned();
    let listed: Vec<String> = h.recipients.iter().map(|(_, f)| fp_text(f)).collect();
    let grant_keys: BTreeSet<String> = h.grants.iter().map(fp_text).collect();
    let signer = fp_text(&h.signer);
    let signer_fp = h.signer_key.fingerprint().to_string();

    let mut readd = BTreeSet::new();
    for name in re_add {
        let k = super::review::key_arg(name, &h)?;
        if !records.as_ref().is_some_and(|r| r.is_removed(&k)) {
            return Err(format!(
                "--re-add {}: {k} is not recorded as removed from vault {old_id} on this machine",
                show(name)
            ));
        }
        if !h.recipients.iter().any(|(_, f)| fp_text(f) == k) {
            return Err(format!(
                "--re-add {}: {p} does not list {k}, so there is nothing to keep",
                show(name)
            ));
        }
        readd.insert(k);
    }

    // A tombstoned key still listed, or a grant key reused as a member:
    // refused, with no override.
    for k in &listed {
        if meta.revoked_grants.contains_key(k) {
            return Err(format!(
                "{p} lists {k}, which its own revoked grants tombstone. A revoked grant key never comes back. Nothing was changed"
            ));
        }
        if !grant_keys.contains(k)
            && records
                .as_ref()
                .is_some_and(|r| r.grants.contains(k) || r.revoked_grants_seen.contains_key(k))
        {
            return Err(format!(
                "{p} lists {k} as a member, but this machine holds it as an agent grant key of vault {old_id}. A grant key never becomes a member. Nothing was changed"
            ));
        }
    }
    // A removed key listed or signing: only with --re-add.
    if let Some(r) = &records {
        for k in listed
            .iter()
            .filter(|k| !grant_keys.contains(*k))
            .chain(std::iter::once(&signer))
        {
            if r.is_removed(k) && !readd.contains(k) {
                return Err(format!(
                    "{p} lists {k}, which this machine recorded as removed from vault {old_id}. A copy does not lift a removal: name it with --re-add {k} to keep {k} in the new vault, or remove {k} from the copy first"
                ));
            }
        }
    }

    let fact_of = |r: &PqTrust, k: &str| -> Option<String> {
        if r.removed.iter().any(|x| x.key == k) {
            Some("recorded as removed".into())
        } else if r.pending_removals.iter().any(|x| x.key == k) {
            Some("recorded as pending removal".into())
        } else if r.revoked_grants_seen.contains_key(k) {
            Some("a revoked agent grant".into())
        } else if r.grants.contains(k) {
            Some("an agent grant".into())
        } else if r.trusted.contains(k) {
            Some("a trusted member".into())
        } else {
            None
        }
    };
    // The old id's value judgement (rule 14), before anything is re-sealed.
    let refused_values = records
        .as_ref()
        .map(|r| super::vault_value_findings(r, &v, &h, &meta, me, &super::place_of(path)))
        .unwrap_or_default();
    let review = CopyReview {
        old_id: old_id.clone(),
        generation: v.body.generation,
        signer: (signer.clone(), signer_fp.clone()),
        signer_name: name_of(&signer),
        members: h
            .recipients
            .iter()
            .filter(|(_, f)| h.shared.contains(f))
            .map(|(_, f)| {
                let k = fp_text(f);
                super::ReviewMember {
                    signer: v
                        .body
                        .bindings
                        .get(&k)
                        .map(|vk| crate::pq::signer_fingerprint(&b64d(vk)).to_string()),
                    name: name_of(&k),
                    recipient: k,
                }
            })
            .collect(),
        old_facts: records
            .as_ref()
            .map(|r| {
                listed
                    .iter()
                    .filter_map(|k| {
                        Some(OldFact {
                            key: k.clone(),
                            name: name_of(k),
                            fact: fact_of(r, k)?,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
        dropped_grants: meta
            .grants
            .iter()
            .map(|(name, g)| format!("{name} ({})", g.pubkey))
            .chain(
                grant_keys
                    .iter()
                    .filter(|k| !meta.grants.values().any(|g| g.pubkey == **k))
                    .cloned(),
            )
            .collect(),
        re_add: readd.iter().map(|k| (k.clone(), name_of(k))).collect(),
        values: refused_values.iter().map(|f| f.line.clone()).collect(),
    };
    let Some(keep) = confirm(&review) else {
        return Err("not copied; nothing was written".into());
    };
    // A value the old id's judgement refuses is copied only when the review
    // kept it, each asked on its own (rule 7, From a copy).
    let skip: BTreeSet<(String, String)> = refused_values
        .iter()
        .zip(keep.iter().copied().chain(std::iter::repeat(false)))
        .filter(|(_, kept)| !kept)
        .flat_map(|(f, _)| f.names.iter().map(|n| (f.aud.clone(), n.clone())))
        .collect();
    let skipped = |aud: String, name: &str| skip.contains(&(aud, name.to_string()));

    // The values this key opens.
    let mut group_keys = BTreeMap::new();
    for (g, members) in &groups {
        let env = &v.body.envelopes.groups[g];
        let key = AudienceKey::unwrap(
            &ident,
            &id,
            Aud::Group(g.clone()),
            seal::unhex16(&env.epoch).expect("checked"),
            &b64d(&env.wrap),
            members.clone(),
        )
        .map_err(|e| format!("the envelope of group {} {e}: {}", show(g), check::TAMPERED))?
        .ok_or_else(|| format!("group {} has no stanza for you", show(g)))?;
        group_keys.insert(g.clone(), key);
    }
    let me_text = fp_text(&me.fp);
    let own = OwnPrivate::new(me, &ident, &v, &h, &meta, path);
    let mut shared_values: Values = BTreeMap::new();
    let mut grouped: BTreeMap<String, Values> = BTreeMap::new();
    let mut private: Values = BTreeMap::new();
    for (name, entry) in &v.body.secrets {
        let slot = Slot::Secret(name);
        if !entry.shared.is_empty() {
            let plain = shared_key
                .open(&id, &slot, &b64d(&entry.shared))
                .map_err(|e| format!("secret {} {e}: {}", show(name), check::TAMPERED))?;
            shared_values.insert(name.clone(), plain);
        }
        for (g, blob) in &entry.grouped {
            if skipped(super::values::group_label(g), name) {
                continue;
            }
            let plain = group_keys[g]
                .open(&id, &slot, &b64d(blob))
                .map_err(|e| format!("secret {} {e}: {}", show(name), check::TAMPERED))?;
            grouped
                .entry(name.clone())
                .or_default()
                .insert(g.clone(), plain);
        }
        if let Some(blob) = entry.private.get(&me_text)
            && !skipped(super::values::private_label(&me_text), name)
        {
            private.insert(name.clone(), own.open(name, blob)?);
        }
    }

    // The new vault.
    let new_id: [u8; 16] = seal::os_random();
    let members = h.shared.clone();
    let recipients: Vec<age::pq::Recipient> = h
        .recipients
        .iter()
        .filter(|(_, f)| members.contains(f))
        .map(|(r, _)| r.clone())
        .collect();
    let to = |set: &BTreeSet<[u8; 32]>| -> Vec<age::pq::Recipient> {
        recipients
            .iter()
            .filter(|r| set.contains(crate::pq::recipient_fingerprint(r).as_bytes()))
            .cloned()
            .collect()
    };
    let new_shared = AudienceKey::generate(Aud::Shared, members.clone(), &me.fp)?;
    let mut envelopes = format::Envelopes {
        shared: format::Envelope {
            epoch: seal::hex(new_shared.epoch()),
            wrap: STANDARD.encode(new_shared.wrap(&new_id, &to(&members), &me.fp)?),
        },
        groups: BTreeMap::new(),
    };
    let mut new_groups = BTreeMap::new();
    for (g, set) in &groups {
        let key = AudienceKey::generate(Aud::Group(g.clone()), set.clone(), &me.fp)?;
        envelopes.groups.insert(
            g.clone(),
            format::Envelope {
                epoch: seal::hex(key.epoch()),
                wrap: STANDARD.encode(key.wrap(&new_id, &to(set), &me.fp)?),
            },
        );
        new_groups.insert(g.clone(), key);
    }
    let mut secrets = BTreeMap::new();
    for name in v.body.secrets.keys() {
        let slot = Slot::Secret(name);
        let mut entry = crate::types::SecretEntry::default();
        if let Some(val) = shared_values.get(name) {
            entry.shared = STANDARD.encode(new_shared.seal(&new_id, &slot, val));
        }
        for (g, val) in grouped.get(name).into_iter().flatten() {
            entry.grouped.insert(
                g.clone(),
                STANDARD.encode(new_groups[g].seal(&new_id, &slot, val)),
            );
        }
        if let Some(val) = private.get(name) {
            entry.private.insert(
                me_text.clone(),
                STANDARD.encode(seal::own_seal(
                    &me.recipient,
                    &me.seed.owner_key(),
                    &new_id,
                    name,
                    val,
                )?),
            );
        }
        if entry.shared.is_empty() && entry.grouped.is_empty() && entry.private.is_empty() {
            continue;
        }
        secrets.insert(name.clone(), entry);
    }
    let member_texts: BTreeSet<String> = members.iter().map(fp_text).collect();
    let new_meta = Meta4 {
        recipients: meta
            .recipients
            .iter()
            .filter(|(k, _)| member_texts.contains(*k))
            .map(|(k, n)| (k.clone(), n.clone()))
            .collect(),
        groups: meta.groups.clone(),
        grants: BTreeMap::new(),
        revoked_grants: BTreeMap::new(),
    };
    let meta_json = serde_json::to_vec(&new_meta).map_err(|e| format!("internal error: {e}"))?;
    // `bindings`: the operator's own entry and the pair this review
    // confirmed (the signer's), each with no `added_by` in the records.
    let mut bindings = BTreeMap::from([(me_text.clone(), STANDARD.encode(&me.verifying_key))]);
    let confirm_signer = signer != me_text && member_texts.contains(&signer);
    if confirm_signer && let Some(vk) = v.body.bindings.get(&signer) {
        bindings.insert(signer.clone(), vk.clone());
    }
    let body = format::Body {
        version: format::VERSION.into(),
        created: crate::now_utc(),
        vault_name: v.body.vault_name.clone(),
        repo: v.body.repo.clone(),
        vault_id: seal::hex(&new_id),
        generation: 1,
        recipients: recipients.iter().map(ToString::to_string).collect(),
        bindings,
        schema: v.body.schema.clone(),
        policy: v.body.policy.clone(),
        envelopes,
        agents: BTreeMap::new(),
        secrets,
        meta: STANDARD.encode(new_shared.seal(&new_id, &Slot::Meta, &meta_json)),
        // A copy has a new random vault id, which no statement of a move
        // names: it never carries `migrated`, and never makes one.
        migrated: None,
    };
    let mut next = Vault4 { body, sig: None };
    next.sign(&me.recipient_fp(), &me.seed.signing_key())?;
    let bytes = check_publish(&next, &new_meta)?;
    let nh = check::header(&next)?;
    let ngroups = check::meta(&next, &nh, &new_meta)?;
    let epochs = epoch_records(
        &next.body.envelopes,
        &nh.shared,
        &ngroups,
        &super::key_commits(&next, me),
    );
    let fork = next.fork_fingerprint();
    let new_id_text = next.body.vault_id.clone();

    // Under the vault lock (the caller's) and the new id's lock set: the
    // witness, the trust file, the rename only while the file at the path
    // still has the reviewed bytes, then the marker.
    let p = p.as_str();
    let cleared = places::Cleared::first_records(path, &new_id_text);
    let at = crate::pqtrust::At::Listing(&cleared);
    publish_locked(path, path, &new_id_text, "trust", at, false, |token| {
        if token.file.as_deref() != Some(reviewed.as_slice()) {
            return Err(changed(p));
        }
        let place = token.place.clone();
        let (nh, epochs, fork, new_meta) = (&nh, &epochs, &fork, &new_meta);
        let (signer, signer_fp, reviewed) = (&signer, &signer_fp, &reviewed);
        let snap = super::values::snapshot(&next, &new_meta.groups, &fp_text(&me.fp));
        Ok((
            bytes.clone(),
            move |txn: &mut pqtrust::Txn, rename: &mut dyn FnMut() -> Result<(), String>| {
                if !txn.is_fresh() {
                    return Err(format!(
                        "internal error: the new vault id {} already has trust records",
                        txn.vault_id
                    ));
                }
                txn.replace_other_marker();
                txn.trusted = nh.shared.iter().map(fp_text).collect();
                let trusted = txn.trusted.clone();
                txn.ever_trusted.extend(trusted);
                if confirm_signer {
                    registry::confirm(txn, signer, signer_fp, false)?;
                }
                accept(
                    txn,
                    me,
                    &nh.shared,
                    &new_meta.groups,
                    epochs,
                    1,
                    &place,
                    fork,
                    true,
                    &snap,
                    &super::values::Fallback::All,
                )?;
                txn.groups = new_meta.groups.clone();
                txn.touch_now(std::slice::from_ref(fork));
                txn.write("trust")?;
                if super::read_target(path)?.as_deref() != Some(reviewed.as_slice()) {
                    return Err(changed(p));
                }
                rename()
            },
        ))
    })?;
    Ok(new_id_text)
}

fn changed(p: &str) -> String {
    format!(
        "{p} changed between the review and the copy: it was left with its new bytes, and only the new vault id's witness and trust file may have been written. Review it again"
    )
}
