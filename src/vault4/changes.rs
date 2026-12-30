// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::format::{self, Meta4, Vault4};
use super::seal::{self, Aud, AudienceKey, FORMAT_DIRECT, Slot};
use super::{Member, Opened, WRITE_LIMIT, check, cut, fp_of, grant, registry};
use crate::pq::fp_text;
use crate::pqtrust::PqTrust;
use crate::types::SchemaEntry;
use crate::validate::show;

/// What a save changes: the new values and schema, against an [`Opened`],
/// and the membership changes that rotate an audience (SPEC.md, Membership
/// changes): every audience whose members differ after the save gets a new
/// key and epoch, and every value in it is sealed again.
pub struct Changes {
    pub values: BTreeMap<String, Zeroizing<String>>,
    pub grouped: BTreeMap<String, BTreeMap<String, Zeroizing<String>>>,
    pub private: BTreeMap<String, Zeroizing<String>>,
    pub schema: BTreeMap<String, SchemaEntry>,
    /// Keys deleted with every value, other recipients' included.
    pub removed: BTreeSet<String>,
    /// Recipients this save adds (`circle authorize`), with their display
    /// names.
    pub added: Vec<(age::pq::Recipient, String)>,
    /// The groups after this save, by recipient fingerprint.
    pub groups: registry::GroupMap,
    /// Verifying keys this save may publish besides the loaded vault's
    /// `bindings`: from a bundle, by recipient fingerprint.
    pub keys: BTreeMap<String, Vec<u8>>,
    /// Pairs this save confirms. They are recorded under the pin lock only
    /// once the vault file is in place, so a save that does not publish
    /// leaves no pair (SPEC.md, Unpublished authorize).
    pub confirm: Vec<Confirmation>,
    /// Keys this save adds back after this machine recorded their removal
    /// (rule 10: this machine's own `circle authorize` of the key).
    pub readd: BTreeSet<String>,
    /// Members this save removes from the vault (`circle revoke`), by
    /// recipient fingerprint: every audience that held them rotates, their
    /// private values go, and this machine records their removal (rule 12).
    pub revoked: BTreeSet<String>,
    /// Grants this save revokes, by grant name: their records, copies and
    /// recipients go, and each gets a revocation id.
    pub revoke_grants: BTreeSet<String>,
    /// Grants this save mints (`murk agent grant`): each key becomes a
    /// recipient outside every audience, with its record and a copy of each
    /// shared value in its scope, all direct seals to its key alone. A grant
    /// revoked in the same save (a renewal) goes first.
    pub grants: Vec<grant::NewGrant>,
    /// The agent policy the saved vault carries (`murk policy set` and
    /// `clear`); the loaded vault's policy unless a command changes it.
    pub policy: Option<crate::types::Policy>,
    /// Keys whose `revoked_at` this save clears: an explicit rotation
    /// (`murk rotate KEY`). Any other write keeps the marker.
    pub rotated: BTreeSet<String>,
}

/// A pair a save confirms independently (SPEC.md, Independent confirmation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Confirmation {
    pub recipient: String,
    pub signer: String,
    /// A person compared the full pair at a terminal (SPEC.md, Verified
    /// pairs).
    pub verified: bool,
}

impl Changes {
    /// No change yet.
    pub fn of(o: &Opened) -> Self {
        Self {
            values: o.values.clone(),
            grouped: o.grouped.clone(),
            private: o.private.clone(),
            schema: o.file.body.schema.clone(),
            removed: BTreeSet::new(),
            added: Vec::new(),
            groups: o.meta.groups.clone(),
            keys: BTreeMap::new(),
            confirm: Vec::new(),
            readd: BTreeSet::new(),
            revoked: BTreeSet::new(),
            revoke_grants: BTreeSet::new(),
            grants: Vec::new(),
            policy: o.file.body.policy.clone(),
            rotated: BTreeSet::new(),
        }
    }

    /// Delete `key` everywhere: every value of it and its schema entry.
    #[cfg(test)]
    pub fn remove(&mut self, key: &str) {
        self.values.remove(key);
        self.grouped.remove(key);
        self.private.remove(key);
        self.schema.remove(key);
        self.removed.insert(key.to_string());
    }
}

/// The grants a save keeps, as 3.0's `prune_grants` does: an expired grant
/// (or one with an unreadable expiry), and one none of whose scope keys
/// still has a shared value or is allowed by the agent policy, is removed
/// with its recipient, `agents` record and copies, and gets a revocation id;
/// a grant some of whose scope keys left the shared tier or the policy keeps
/// the others, and its record is sealed again. A grant's copies follow its
/// scope ([`next_revision`]), so a key the policy cut loses its copy, and so
/// does a copy outside the scope. A key the policy cut, and a key an expired
/// grant kept, owes a rotation while a value the grant could have known
/// still stands ([`crate::debt`]); a revoked grant's kept keys owe one when
/// this save leaves their shared value unchanged.
struct Pruned {
    meta: Meta4,
    agents: BTreeMap<String, String>,
    recipients: Vec<String>,
    owed: Vec<String>,
    /// The grants the agent policy cut, to report once the file is written.
    cut: Vec<crate::save::PolicyCut>,
}

/// The revoked-grant ids a save or keyed merge starts from: `held` (the
/// loaded vault's set, or the union of a merge's inputs) together with the
/// ids this machine saw (`revoked_grants_seen`), less the ids it re-admitted
/// (rule 11). A key left with no id has none: a revocation of it in this
/// write gets a new one.
pub(crate) fn revoked_set(
    held: &BTreeMap<String, BTreeSet<String>>,
    records: Option<&PqTrust>,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out = held.clone();
    if let Some(r) = records {
        for (k, ids) in &r.revoked_grants_seen {
            out.entry(k.clone())
                .or_default()
                .extend(ids.iter().cloned());
        }
        for (k, ids) in &r.readmitted_grants {
            if let Some(set) = out.get_mut(k) {
                set.retain(|i| !ids.contains(i));
            }
        }
    }
    out.retain(|_, set| !set.is_empty());
    out
}

fn prune_grants(
    o: &Opened,
    changes: &Changes,
    records: Option<&PqTrust>,
) -> Result<Pruned, String> {
    let id = o.file.vault_id();
    let now = crate::time::UtcTime::now();
    let mut meta = o.meta.clone();
    meta.revoked_grants = revoked_set(&o.meta.revoked_grants, records);
    let mut p = Pruned {
        meta,
        agents: o.file.body.agents.clone(),
        recipients: o.file.body.recipients.clone(),
        owed: Vec::new(),
        cut: Vec::new(),
    };
    for k in &changes.revoked {
        p.meta.recipients.remove(k);
        if let Some(r) = o.header.recipient(&fp_of(k)) {
            let r = r.to_string();
            p.recipients.retain(|x| *x != r);
        }
    }
    let shared_after = |k: &String| changes.values.contains_key(k);
    for (name, g) in &o.meta.grants {
        let expired = crate::time::UtcTime::parse(&g.expires_at).is_none_or(|e| e <= now);
        let revoked = changes.revoke_grants.contains(name);
        // A revoked grant (a revoke, or a renewal's old key) goes whole, with
        // the revoke's own debt: no policy cut is reported for it.
        let shut = if revoked {
            BTreeSet::new()
        } else {
            cut::shut_out(
                g,
                &o.file.body.secrets,
                shared_after,
                changes.policy.as_ref(),
                &changes.schema,
            )
        };
        let kept: Vec<String> = g
            .scope
            .iter()
            .filter(|k| shared_after(k) && !shut.contains(*k))
            .cloned()
            .collect();
        let gfp = fp_of(&g.pubkey);
        let stands = |k: &String| {
            crate::debt::known_value_stands(&cut::saved_values(o, changes, k), g.scope.contains(k))
        };
        // A copy of a key with no value left (removed in this save, say)
        // goes without a word: no rotation could settle it.
        let lost: Vec<String> = shut
            .iter()
            .filter(|k| cut::live_after(o, changes, k))
            .cloned()
            .collect();
        if !lost.is_empty() {
            let owed: Vec<String> = lost.iter().filter(|k| stands(k)).cloned().collect();
            p.owed.extend(owed.iter().cloned());
            p.cut.push(crate::save::PolicyCut {
                grant: name.clone(),
                way_back: crate::save::WayBack::for_records(
                    &[(&g.scope, &g.issued_at, &g.expires_at)],
                    &kept,
                    &lost,
                    !(expired || kept.is_empty()),
                    shared_after,
                ),
                removed: kept.is_empty(),
                expired: !kept.is_empty() && expired,
                keys: lost,
                owed,
            });
        }
        if expired || revoked || kept.is_empty() {
            p.meta.grants.remove(name);
            p.meta.recipients.remove(&g.pubkey);
            p.agents.remove(&g.pubkey);
            if let Some(r) = o.header.recipient(&gfp) {
                let r = r.to_string();
                p.recipients.retain(|x| *x != r);
            }
            p.meta
                .revoked_grants
                .entry(g.pubkey.clone())
                .or_insert_with(|| BTreeSet::from([seal::hex(&seal::os_random::<16>())]));
            if revoked {
                p.owed.extend(
                    kept.into_iter()
                        .filter(|k| o.values.get(k) == changes.values.get(k)),
                );
            } else if expired {
                p.owed.extend(kept.into_iter().filter(|k| stands(k)));
            }
        } else if kept != g.scope {
            let mut record = g.clone();
            record.scope = kept;
            let to = o.header.recipient(&gfp).expect("a grant is a recipient");
            p.agents.insert(
                g.pubkey.clone(),
                seal_agent_record(&id, gfp, to, name, &record)?,
            );
            p.meta.grants.insert(name.clone(), record);
        }
    }
    mint_grants(&mut p, o, changes)?;
    Ok(p)
}

/// Add the grants `changes` mints to `p`, after the grants the save prunes
/// or revokes: each key a recipient, named `agent:<grant>` in the meta, with
/// its record and its own `agents` record sealed to it alone.
fn mint_grants(p: &mut Pruned, o: &Opened, changes: &Changes) -> Result<(), String> {
    let id = o.file.vault_id();
    for g in &changes.grants {
        let gfp = *crate::pq::recipient_fingerprint(&g.recipient).as_bytes();
        let k = fp_text(&gfp);
        if p.meta.grants.contains_key(&g.name) {
            return Err(format!(
                "grant already exists: {} — replace it with `murk agent grant --name {} --renew`",
                show(&g.name),
                show(&g.name)
            ));
        }
        if o.header.lists(&gfp) || p.meta.revoked_grants.contains_key(&k) {
            return Err(format!(
                "internal error: the new grant key {k} is already known to this vault"
            ));
        }
        p.agents.insert(
            k.clone(),
            seal_agent_record(&id, gfp, &g.recipient, &g.name, &g.record)?,
        );
        p.meta.grants.insert(g.name.clone(), g.record.clone());
        p.meta.recipients.insert(k, grant::display_name(&g.name));
        p.recipients.push(g.recipient.to_string());
    }
    Ok(())
}

/// The `agents` record of the grant `name` (`record`, key `gfp`) of vault
/// `id`, sealed to the grant key `to` alone, in base64.
pub(super) fn seal_agent_record(
    id: &[u8; 16],
    gfp: [u8; 32],
    to: &age::pq::Recipient,
    name: &str,
    record: &format::GrantRecord,
) -> Result<String, String> {
    let json = serde_json::to_vec(&format::AgentRecord {
        name: name.to_string(),
        grant: record.clone(),
    })
    .map_err(|e| format!("internal error: {e}"))?;
    let b = seal::binding(
        FORMAT_DIRECT,
        id,
        &Aud::Private(gfp),
        None,
        &Slot::GrantRecord,
    );
    Ok(STANDARD.encode(seal::direct_seal(to, &b, &json)?))
}

/// The members of every audience after a save, with the grants pruned
/// ([`prune_grants`]) and the meta it writes.
pub(super) struct Next {
    pruned: Pruned,
    /// Every recipient after the save, members and grants, in stored order.
    recipients: Vec<age::pq::Recipient>,
    /// The `shared` audience: the recipients that are not grants.
    pub(super) shared: BTreeSet<[u8; 32]>,
    /// Each group's members.
    pub(super) groups: check::Groups,
}

impl Next {
    /// The grants the agent policy cut in this save, taken out to report
    /// once the file is written.
    pub(super) fn take_cut(&mut self) -> Vec<crate::save::PolicyCut> {
        std::mem::take(&mut self.pruned.cut)
    }
}

/// Work out [`Next`] for `changes` on `o`: the grants pruned, the added
/// recipients appended with their names, and the groups replaced. A group
/// member must be a member of the vault and not a grant.
pub(super) fn next_members(
    o: &Opened,
    changes: &Changes,
    records: Option<&PqTrust>,
) -> Result<Next, String> {
    let mut pruned = prune_grants(o, changes, records)?;
    let mut recipients: Vec<age::pq::Recipient> = o
        .header
        .recipients
        .iter()
        .filter(|(r, _)| pruned.recipients.contains(&r.to_string()))
        .map(|(r, _)| r.clone())
        .collect();
    for (r, name) in &changes.added {
        let fp = fp_text(crate::pq::recipient_fingerprint(r).as_bytes());
        if !recipients.contains(r) {
            recipients.push(r.clone());
            pruned.recipients.push(r.to_string());
        }
        pruned.meta.recipients.insert(fp, name.clone());
    }
    recipients.extend(changes.grants.iter().map(|g| g.recipient.clone()));
    let grants: BTreeSet<String> = pruned
        .meta
        .grants
        .values()
        .map(|g| g.pubkey.clone())
        .collect();
    let shared: BTreeSet<[u8; 32]> = recipients
        .iter()
        .map(|r| *crate::pq::recipient_fingerprint(r).as_bytes())
        .filter(|f| !grants.contains(&fp_text(f)))
        .collect();
    let mut groups = check::Groups::new();
    for (g, members) in &changes.groups {
        let set: BTreeSet<[u8; 32]> = members.iter().map(|k| fp_of(k)).collect();
        if !set.is_subset(&shared) {
            return Err(format!(
                "group {} would hold a key that is not a member of this vault",
                show(g)
            ));
        }
        groups.insert(g.clone(), set);
    }
    pruned.meta.groups = changes.groups.clone();
    Ok(Next {
        pruned,
        recipients,
        shared,
        groups,
    })
}

/// Build the next revision of `o` with `changes`, signed by `me`, at
/// `generation`, and its meta. An audience whose members the save changes
/// (SPEC.md, Membership changes) gets a fresh key and epoch made by `me`,
/// who must be in it, wrapped to its new members, and every value in it is
/// sealed again; a group the save deletes loses its envelope and values.
/// Otherwise every ciphertext whose value did not change is kept byte for
/// byte; changed values are sealed again under their audience's current
/// key; a grant's copy of a changed shared value is sealed again to the
/// grant alone.
#[allow(clippy::too_many_lines)] // one step per kind of ciphertext a secret holds
pub(super) fn next_revision(
    o: &Opened,
    me: &Member,
    changes: &Changes,
    next: Next,
    bindings: BTreeMap<String, String>,
    generation: u64,
) -> Result<(Vault4, Meta4), String> {
    let id = o.file.vault_id();
    let me_text = fp_text(&me.fp);
    let old = &o.file.body;
    let Next {
        pruned,
        recipients,
        shared,
        groups,
    } = next;
    let to = |members: &BTreeSet<[u8; 32]>| -> Vec<age::pq::Recipient> {
        recipients
            .iter()
            .filter(|r| members.contains(crate::pq::recipient_fingerprint(r).as_bytes()))
            .cloned()
            .collect()
    };

    // Audiences whose members change get a fresh key, made by `me`.
    let mut fresh: BTreeMap<Aud, AudienceKey> = BTreeMap::new();
    let mut envelopes = format::Envelopes {
        shared: old.envelopes.shared.clone(),
        groups: BTreeMap::new(),
    };
    let mut rotate = |aud: Aud, members: &BTreeSet<[u8; 32]>| -> Result<format::Envelope, String> {
        if !members.contains(&me.fp) {
            return Err(format!(
                "you are not in {} after this change, so you cannot give it its new key",
                aud.show()
            ));
        }
        let key = AudienceKey::generate(aud.clone(), members.clone(), &me.fp)?;
        let wrap = key.wrap(&id, &to(members), &me.fp)?;
        let env = format::Envelope {
            epoch: seal::hex(key.epoch()),
            wrap: STANDARD.encode(wrap),
        };
        fresh.insert(aud, key);
        Ok(env)
    };
    if shared != o.header.shared {
        envelopes.shared = rotate(Aud::Shared, &shared)?;
    }
    for (g, members) in &groups {
        let aud = Aud::Group(g.clone());
        let env = match (o.groups.get(g), old.envelopes.groups.get(g)) {
            (Some(before), Some(env)) if before == members => env.clone(),
            (Some(_), _) if !o.keys.contains_key(&aud) => {
                return Err(format!(
                    "you are not a member of group {}, so you cannot change its members",
                    show(g)
                ));
            }
            _ => rotate(aud, members)?,
        };
        envelopes.groups.insert(g.clone(), env);
    }
    let key_of = |aud: &Aud| fresh.get(aud).or_else(|| o.keys.get(aud));
    let rotated = |aud: &Aud| fresh.contains_key(aud);
    let mut secrets = BTreeMap::new();
    let mut names: BTreeSet<&String> = old.secrets.keys().collect();
    names.extend(changes.schema.keys());
    names.extend(changes.values.keys());
    names.extend(changes.grouped.keys());
    names.extend(changes.private.keys());
    names.retain(|n| !changes.removed.contains(*n));
    for name in names {
        let slot = Slot::Secret(name);
        let before = old.secrets.get(name);
        let mut entry = crate::types::SecretEntry::default();
        match changes.values.get(name) {
            Some(v) if o.values.get(name) == Some(v) && !rotated(&Aud::Shared) => {
                entry.shared = before.map(|b| b.shared.clone()).unwrap_or_default();
            }
            Some(v) => {
                let key = key_of(&Aud::Shared).expect("every member holds the shared key");
                entry.shared = STANDARD.encode(key.seal(&id, &slot, v.as_bytes()));
            }
            None => {}
        }
        // Groups this member cannot read are carried as they were, while
        // the group stays with its key.
        if let Some(b) = before {
            for (g, blob) in &b.grouped {
                let aud = Aud::Group(g.clone());
                if !o.keys.contains_key(&aud) && groups.contains_key(g) && !rotated(&aud) {
                    entry.grouped.insert(g.clone(), blob.clone());
                }
            }
        }
        for (g, v) in changes.grouped.get(name).into_iter().flatten() {
            if !groups.contains_key(g) {
                continue;
            }
            let aud = Aud::Group(g.clone());
            let key =
                key_of(&aud).ok_or_else(|| format!("you are not a member of group {}", show(g)))?;
            let unchanged = o.grouped.get(name).and_then(|m| m.get(g)) == Some(v) && !rotated(&aud);
            let blob = match before.and_then(|b| b.grouped.get(g)) {
                Some(blob) if unchanged => blob.clone(),
                _ => STANDARD.encode(key.seal(&id, &slot, v.as_bytes())),
            };
            entry.grouped.insert(g.clone(), blob);
        }
        // Other recipients' private values are carried byte for byte.
        if let Some(b) = before {
            for (k, blob) in &b.private {
                if *k != me_text
                    && !o.header.grants.contains(&fp_of(k))
                    && !changes.revoked.contains(k)
                {
                    entry.private.insert(k.clone(), blob.clone());
                }
            }
        }
        if let Some(v) = changes.private.get(name) {
            let blob = match before.and_then(|b| b.private.get(&me_text)) {
                Some(blob) if o.private.get(name) == Some(v) => blob.clone(),
                // A member's own private value carries the owner tag (V2).
                _ => STANDARD.encode(seal::own_seal(
                    &me.recipient,
                    &me.seed.owner_key(),
                    &id,
                    name,
                    v.as_bytes(),
                )?),
            };
            entry.private.insert(me_text.clone(), blob);
        }
        // A grant's copy follows the shared value.
        for g in pruned.meta.grants.values() {
            if !g.scope.iter().any(|k| k == name) {
                continue;
            }
            let Some(v) = changes.values.get(name) else {
                continue;
            };
            let gfp = fp_of(&g.pubkey);
            let blob = match before.and_then(|b| b.private.get(&g.pubkey)) {
                Some(blob) if o.values.get(name) == Some(v) => blob.clone(),
                _ => {
                    let to = recipients
                        .iter()
                        .find(|r| crate::pq::recipient_fingerprint(r).as_bytes() == &gfp)
                        .expect("a grant is a recipient");
                    let b = seal::binding(FORMAT_DIRECT, &id, &Aud::Private(gfp), None, &slot);
                    STANDARD.encode(seal::direct_seal(to, &b, v.as_bytes())?)
                }
            };
            entry.private.insert(g.pubkey.clone(), blob);
        }
        if entry.shared.is_empty() && entry.grouped.is_empty() && entry.private.is_empty() {
            continue;
        }
        secrets.insert(name.clone(), entry);
    }

    // A write never clears `revoked_at` by replacing a value (SPEC.md,
    // Membership changes): only an explicit rotation does.
    let mut schema = changes.schema.clone();
    // A secret that keeps a value this save carries without opening it
    // (another member's private value, a group the saver is not in) keeps
    // its schema entry, with its lifecycle marks: the save cannot delete
    // that value, so it does not drop what the entry says about it.
    for name in secrets.keys() {
        if !schema.contains_key(name)
            && let Some(e) = old.schema.get(name)
        {
            schema.insert(name.clone(), e.clone());
        }
    }
    for (k, e) in &mut schema {
        if changes.rotated.contains(k) {
            continue;
        }
        if let Some(at) = old.schema.get(k).and_then(|o| o.revoked_at.clone()) {
            e.revoked_at = Some(at);
        }
    }
    let now = crate::time::UtcTime::now().format();
    for k in &pruned.owed {
        if let Some(e) = schema.get_mut(k) {
            e.revoked_at = Some(now.clone());
        }
    }

    let meta = if pruned.meta == o.meta && !rotated(&Aud::Shared) {
        old.meta.clone()
    } else {
        let json = serde_json::to_vec(&pruned.meta).map_err(|e| format!("internal error: {e}"))?;
        let key = key_of(&Aud::Shared).expect("every member holds the shared key");
        STANDARD.encode(key.seal(&id, &Slot::Meta, &json))
    };
    let body = format::Body {
        version: format::VERSION.into(),
        created: old.created.clone(),
        vault_name: old.vault_name.clone(),
        repo: old.repo.clone(),
        vault_id: old.vault_id.clone(),
        generation,
        recipients: pruned.recipients,
        bindings,
        schema,
        policy: changes.policy.clone(),
        envelopes,
        agents: pruned.agents,
        secrets,
        meta,
        // The record of a move from 3.x is never gained or lost: every save
        // carries it as it was (SPEC.md, M5).
        migrated: old.migrated.clone(),
    };
    let mut next = Vault4 { body, sig: None };
    next.sign(&me.recipient_fp(), &me.seed.signing_key())?;
    Ok((next, pruned.meta))
}

/// The checks before anything is published: the new file reads back by the
/// strict reader and passes every load-time check (the stanza rule of every
/// age file with its audience's count included), and fits the write limit.
pub(crate) fn check_publish(next: &Vault4, meta: &Meta4) -> Result<Vec<u8>, String> {
    let bytes = next.to_bytes();
    if bytes.len() as u64 > WRITE_LIMIT {
        return Err(format!(
            "the vault would be {} MiB, larger than the {} MiB that murk reads from git history. Nothing was written",
            bytes.len().div_ceil(1 << 20),
            WRITE_LIMIT >> 20
        ));
    }
    let back = format::parse(&bytes).map_err(|e| format!("internal error: {e}"))?;
    let h = check::header(&back).map_err(|e| format!("internal error: {e}"))?;
    check::meta(&back, &h, meta).map_err(|e| format!("internal error: {e}"))?;
    Ok(bytes)
}
