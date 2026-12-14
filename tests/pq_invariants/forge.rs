// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A member's own code writing 4.0 vaults, and a keyless repo writer editing
//! them: the forgeries the rows need, built on the test side as
//! `trust_invariants`' forge helpers build 3.0 ones.
//!
//! [`Build`] writes a whole 4.0 file from people, groups, grants and values,
//! following SPEC.md's layout (lines 937-974). The oracles' own checks run on
//! such files with no murk involved, so a broken oracle shows up today. The
//! edit helpers change a file murk wrote (a malicious trusted member's
//! changes: a planted registry entry, a re-signed meta, a ciphertext moved
//! to another place) and re-sign it.

use std::collections::BTreeMap;

use super::json::Json;
use super::keys::{Fp, Member};
use super::vault4::{self, Aud, Place, Slot, Vault4, b64};

/// A whole 4.0 vault, as compliant murk would write it.
#[derive(Clone, Debug)]
pub struct Build {
    pub vault_id: [u8; 16],
    pub generation: u64,
    pub members: Vec<Member>,
    pub groups: BTreeMap<String, Vec<Member>>,
    /// Grants: name, key, scope (shared value names), issuer.
    pub grants: Vec<(String, Member, Vec<String>, Member)>,
    pub shared: Vec<(String, String)>,
    pub grouped: Vec<(String, String, String)>,
    pub private: Vec<(Member, String, String)>,
}

impl Build {
    pub fn new(members: &[Member]) -> Self {
        Self {
            vault_id: rand::random(),
            generation: 1,
            members: members.to_vec(),
            groups: BTreeMap::new(),
            grants: Vec::new(),
            shared: Vec::new(),
            grouped: Vec::new(),
            private: Vec::new(),
        }
    }

    pub fn group(mut self, g: &str, members: &[Member]) -> Self {
        self.groups.insert(g.to_string(), members.to_vec());
        self
    }

    pub fn shared(mut self, k: &str, v: &str) -> Self {
        self.shared.push((k.into(), v.into()));
        self
    }

    pub fn grouped(mut self, g: &str, k: &str, v: &str) -> Self {
        self.grouped.push((g.into(), k.into(), v.into()));
        self
    }

    pub fn private(mut self, who: &Member, k: &str, v: &str) -> Self {
        self.private.push((who.clone(), k.into(), v.into()));
        self
    }

    pub fn grant(mut self, name: &str, key: &Member, scope: &[&str], issuer: &Member) -> Self {
        self.grants.push((
            name.into(),
            key.clone(),
            scope.iter().map(|s| s.to_string()).collect(),
            issuer.clone(),
        ));
        self
    }

    /// The file, signed by `signer` (a member).
    pub fn file(&self, signer: &Member) -> Vault4 {
        let id = self.vault_id;
        let mut recipients: Vec<Member> = self.members.clone();
        recipients.extend(self.grants.iter().map(|(_, k, _, _)| k.clone()));
        let mut j = Json::obj();
        j.set("version", Json::str("4.0"));
        j.set("created", Json::str("2026-12-05T00:00:00Z"));
        j.set("vault_name", Json::str(".murk"));
        j.set("vault_id", Json::str(vault4::to_hex(&id)));
        j.set("generation", Json::num(self.generation));
        j.set(
            "recipients",
            Json::Arr(
                recipients
                    .iter()
                    .map(|m| Json::str(m.recipient_str()))
                    .collect(),
            ),
        );
        let mut bindings = Json::obj();
        for m in &self.members {
            bindings.set(
                &m.recipient_fp().to_string(),
                Json::str(m.verifying_key_b64()),
            );
        }
        j.set("bindings", bindings);
        j.set("schema", Json::obj());

        let shared_key: [u8; 32] = rand::random();
        let shared_epoch: [u8; 16] = rand::random();
        let shared_to: Vec<_> = self.members.iter().map(Member::recipient).collect();
        let mut envelopes = Json::obj();
        envelopes.set(
            "shared",
            envelope(&shared_to, &id, &Aud::Shared, &shared_epoch, &shared_key),
        );
        let mut group_keys = BTreeMap::new();
        let mut groups_json = Json::obj();
        for (g, members) in &self.groups {
            let key: [u8; 32] = rand::random();
            let epoch: [u8; 16] = rand::random();
            let to: Vec<_> = members.iter().map(Member::recipient).collect();
            groups_json.set(g, envelope(&to, &id, &Aud::Group(g.clone()), &epoch, &key));
            group_keys.insert(g.clone(), (key, epoch));
        }
        if !self.groups.is_empty() {
            envelopes.set("groups", groups_json);
        }
        j.set("envelopes", envelopes);

        let mut agents = Json::obj();
        for (name, key, scope, issuer) in &self.grants {
            // A grant's own record: `{"name": …, "grant": {its grants entry}}`
            // (SPEC.md, Encodings, "The meta plaintext").
            let mut record = Json::obj();
            record.set("name", Json::str(name.clone()));
            record.set("grant", grant_entry(key, scope, issuer));
            let record = record.compact();
            let b = vault4::binding(
                vault4::FORMAT_DIRECT,
                &id,
                &Aud::Private(key.recipient_fp()),
                None,
                &Slot::GrantRecord,
            );
            let blob = vault4::direct_seal(&key.recipient(), &b, &record);
            agents.set(&key.recipient_fp().to_string(), Json::str(b64(&blob)));
        }
        if !self.grants.is_empty() {
            j.set("agents", agents);
        }

        let mut secrets = Json::obj();
        let entry = |secrets: &mut Json, k: &str| {
            if secrets.get(k).is_none() {
                let mut e = Json::obj();
                e.set("shared", Json::str(""));
                secrets.set(k, e);
            }
        };
        for (k, v) in &self.shared {
            entry(&mut secrets, k);
            let b = vault4::binding(
                vault4::FORMAT_SEALED,
                &id,
                &Aud::Shared,
                Some(&shared_epoch),
                &Slot::Secret(k.clone()),
            );
            let blob = vault4::seal(&shared_key, &shared_epoch, &b, v.as_bytes());
            if let Some(e) = secrets.get_mut(k) {
                e.set("shared", Json::str(b64(&blob)));
            }
            for (_, gk, _, _) in self.grants.iter().filter(|(_, _, s, _)| s.contains(k)) {
                scoped(&mut secrets, &id, k, gk, v);
            }
        }
        for (g, k, v) in &self.grouped {
            entry(&mut secrets, k);
            let (key, epoch) = group_keys[g];
            let b = vault4::binding(
                vault4::FORMAT_SEALED,
                &id,
                &Aud::Group(g.clone()),
                Some(&epoch),
                &Slot::Secret(k.clone()),
            );
            let blob = vault4::seal(&key, &epoch, &b, v.as_bytes());
            if let Some(e) = secrets.get_mut(k) {
                if e.get("grouped").is_none() {
                    e.set("grouped", Json::obj());
                }
                if let Some(gr) = e.get_mut("grouped") {
                    gr.set(g, Json::str(b64(&blob)));
                }
            }
        }
        for (who, k, v) in &self.private {
            entry(&mut secrets, k);
            own_private(&mut secrets, &id, k, who, v);
        }
        // Signing puts the maps in murk's order (`Vault4::canonicalize`).
        j.set("secrets", secrets);

        // The meta as murk writes it (SPEC.md, Encodings): `recipients`,
        // `groups`, `grants`, `revoked_grants` in that order, maps sorted,
        // member lists sorted, every map but `recipients` omitted when empty.
        let mut meta = Json::obj();
        let mut names: Vec<(String, Json)> = self
            .members
            .iter()
            .map(|m| (m.recipient_fp().to_string(), Json::str(m.name.clone())))
            .collect();
        names.sort_by(|a, b| a.0.cmp(&b.0));
        meta.set("recipients", Json::Obj(names));
        if !self.groups.is_empty() {
            let groups = self
                .groups
                .iter()
                .map(|(g, ms)| {
                    let mut fps: Vec<String> =
                        ms.iter().map(|m| m.recipient_fp().to_string()).collect();
                    fps.sort();
                    (
                        g.clone(),
                        Json::Arr(fps.into_iter().map(Json::str).collect()),
                    )
                })
                .collect();
            meta.set("groups", Json::Obj(groups));
        }
        if !self.grants.is_empty() {
            let mut grants: Vec<(String, Json)> = self
                .grants
                .iter()
                .map(|(n, k, scope, issuer)| (n.clone(), grant_entry(k, scope, issuer)))
                .collect();
            grants.sort_by(|a, b| a.0.cmp(&b.0));
            meta.set("grants", Json::Obj(grants));
        }
        let b = vault4::binding(
            vault4::FORMAT_SEALED,
            &id,
            &Aud::Shared,
            Some(&shared_epoch),
            &Slot::Meta,
        );
        let blob = vault4::seal(&shared_key, &shared_epoch, &b, &meta.compact());
        j.set("meta", Json::str(b64(&blob)));
        let mut v = Vault4 { json: j };
        v.sign(signer);
        v
    }
}

/// A grant's `grants` entry (SPEC.md, Encodings): all six fields, in the
/// order murk writes them.
pub fn grant_entry(key: &Member, scope: &[String], issuer: &Member) -> Json {
    let mut scope = scope.to_vec();
    scope.sort();
    let mut e = Json::obj();
    e.set("pubkey", Json::str(key.recipient_fp().to_string()));
    e.set(
        "scope",
        Json::Arr(scope.into_iter().map(Json::str).collect()),
    );
    e.set("issued_at", Json::str("2026-12-05T00:00:00Z"));
    e.set("expires_at", Json::str("2099-01-01T00:00:00Z"));
    e.set("issuer", Json::str(issuer.recipient_fp().to_string()));
    e.set("anchors", Json::Arr(vec![Json::str(issuer.pair_entry())]));
    e
}

fn envelope(
    to: &[age::pq::Recipient],
    id: &[u8; 16],
    aud: &Aud,
    epoch: &[u8; 16],
    key: &[u8; 32],
) -> Json {
    let mut e = Json::obj();
    e.set("epoch", Json::str(vault4::to_hex(epoch)));
    e.set(
        "wrap",
        Json::str(b64(&vault4::wrap(to, id, aud, epoch, key))),
    );
    e
}

/// A grant's copy of a shared value: a direct seal to the grant's key, slot
/// kind `0x01`, no owner tag (SPEC.md, Value encryption, V2, Not covered).
fn scoped(secrets: &mut Json, id: &[u8; 16], k: &str, who: &Member, v: &str) {
    let b = vault4::binding(
        vault4::FORMAT_DIRECT,
        id,
        &Aud::Private(who.recipient_fp()),
        None,
        &Slot::Secret(k.to_string()),
    );
    let blob = vault4::direct_seal(&who.recipient(), &b, v.as_bytes());
    set_scoped(secrets, k, who, &blob);
}

/// A member's own private value as that member's own code writes it: slot
/// kind `0x04` and the owner tag (V2).
fn own_private(secrets: &mut Json, id: &[u8; 16], k: &str, who: &Member, v: &str) {
    let b = vault4::binding(
        vault4::FORMAT_DIRECT,
        id,
        &Aud::Private(who.recipient_fp()),
        None,
        &Slot::Own(k.to_string()),
    );
    let blob = vault4::own_seal(who, &b, v.as_bytes());
    set_scoped(secrets, k, who, &blob);
}

fn set_scoped(secrets: &mut Json, k: &str, who: &Member, blob: &[u8]) {
    if let Some(e) = secrets.get_mut(k) {
        if e.get("scoped").is_none() {
            e.set("scoped", Json::obj());
        }
        if let Some(s) = e.get_mut("scoped") {
            s.set(&who.recipient_fp().to_string(), Json::str(b64(blob)));
        }
    }
}

/// Rewrite the meta of `v` with `edit`, sealed again under the same shared
/// key and epoch by `who` (who must read it), and re-sign as `who`: a
/// trusted member's own code changing the names, groups or grants.
pub fn edit_meta(
    v: &mut Vault4,
    who: &Member,
    edit: impl FnOnce(&mut serde_json::Value),
) -> Result<(), String> {
    let id = v.vault_id().ok_or("no vault id")?;
    let key = v
        .audience_key(&Aud::Shared, who)
        .ok_or("cannot open shared")?;
    let (epoch, _) = v.envelope(&Aud::Shared).ok_or("no shared envelope")?;
    let mut meta = v.meta(who).ok_or("cannot read the meta")?.raw;
    edit(&mut meta);
    let b = vault4::binding(
        vault4::FORMAT_SEALED,
        &id,
        &Aud::Shared,
        Some(&epoch),
        &Slot::Meta,
    );
    v.json.set(
        "meta",
        Json::str(b64(&vault4::seal(
            &key,
            &epoch,
            &b,
            meta.to_string().as_bytes(),
        ))),
    );
    v.sign(who);
    Ok(())
}

/// Plant a registry entry pairing `recipient` with `key`'s verifying key and
/// sign as `signer` with their own key: the round-1 attack of SPEC.md line
/// 1163, a member binding someone else to a key the member holds.
pub fn plant_entry(v: &mut Vault4, recipient: &Fp, key: &super::keys::SigningKey, signer: &Member) {
    v.set_binding(recipient, &key.verifying_key());
    v.sign(signer);
}

/// Re-sign `v` as `recipient` under a signing key the forger holds (and has
/// planted as that recipient's entry).
pub fn sign_as(v: &mut Vault4, recipient: &Fp, key: &super::keys::SigningKey) {
    v.sign_with(recipient, key, super::keys::CTX_VAULT);
}

/// Set the base64 text at a place of `v` (a keyless repo writer's edit).
pub fn set_place(v: &mut Vault4, place: &Place, blob: &[u8]) -> Result<(), String> {
    let text = Json::str(b64(blob));
    let target = match place {
        Place::Wrap(Aud::Shared) => v.json.at_mut(&["envelopes", "shared"]).map(|e| ("wrap", e)),
        Place::Wrap(Aud::Group(g)) => v
            .json
            .at_mut(&["envelopes", "groups", g])
            .map(|e| ("wrap", e)),
        Place::Sealed(_, Slot::Meta) => {
            v.json.set("meta", text);
            return Ok(());
        }
        Place::Sealed(Aud::Shared, Slot::Secret(n)) => {
            v.json.at_mut(&["secrets", n]).map(|e| ("shared", e))
        }
        Place::Sealed(Aud::Group(g), Slot::Secret(n)) => v
            .json
            .at_mut(&["secrets", n, "grouped"])
            .map(|e| (g.as_str(), e)),
        Place::Direct(fp, Slot::GrantRecord) => {
            let key = fp.to_string();
            return v
                .json
                .get_mut("agents")
                .map(|a| a.set(&key, text))
                .ok_or_else(|| "no agents".to_string());
        }
        Place::Direct(fp, Slot::Secret(n) | Slot::Own(n)) => {
            let key = fp.to_string();
            return v
                .json
                .at_mut(&["secrets", n, "scoped"])
                .map(|s| s.set(&key, text))
                .ok_or_else(|| format!("no scoped entry for {n}"));
        }
        _ => None,
    };
    let (field, obj) = target.ok_or_else(|| format!("no place {}", place.label()))?;
    let field = field.to_string();
    obj.set(&field, text);
    Ok(())
}

/// A murk 3.x vault written by murk itself (`murk init` with a legacy key),
/// re-numbered to `vault_id`, `generation` and `vault_name`, its MAC and
/// signature in order again: the file a legacy key's holder writes for an
/// id taken from a 4.0 vault. Returns the bytes.
pub fn legacy_vault_with_id(
    vault_id: &str,
    generation: u64,
    vault_name: &str,
) -> Result<Vec<u8>, String> {
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (secret, _) = crate::common::init_vault(dir.path());
    let path = dir.path().join("test.murk");
    let path_text = path.to_str().ok_or("a path that is text")?;
    let mut vault = murk_cli::read_vault(path_text).map_err(|e| e.to_string())?;
    vault.vault_id = vault_id.to_string();
    vault.generation = generation;
    vault.vault_name = vault_name.to_string();
    let identity = murk_cli::crypto::parse_identity(&secret).map_err(|e| e.to_string())?;
    crate::common::forgery::reseal(&mut vault, &identity);
    murk_cli::vault::write(&path, &vault).map_err(|e| e.to_string())?;
    std::fs::read(&path).map_err(|e| e.to_string())
}
