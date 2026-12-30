// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The agent policy cut of a 4.0 save over every mix of values (see
//! [`crate::debt::mixes`]), against the same written rule the 3.x save is
//! held to.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::changes::{Changes, next_members, next_revision, seal_agent_record};
use super::format::{self, GrantRecord, Meta4, Vault4};
use super::seal::{self, Aud, AudienceKey, FORMAT_DIRECT, Slot};
use super::{Member, Opened, Place, b64d, check, places};
use crate::debt::mixes::{Held, Mix, Mode, SharedAtLoad, Val, Values, debt_oracle, every_mix};
use crate::pq::{MemberSeed, fp_text};
use crate::types::{Policy, SchemaEntry, SecretEntry};

const EXPIRED: &str = "2026-01-01T00:00:00Z";
const LIVE: &str = "2999-01-01T00:00:00Z";

/// A vault with two members and a grant: `me` (the writer, in groups `ops`
/// and `dev`), `other` (alone in group `sec`, which `me` cannot read, with a
/// private value of `A`), and the grant `bot` for `A` and `B`. Its audience
/// keys are kept to seal each mix's values.
pub(super) struct World {
    pub(super) me: Member,
    pub(super) other: Member,
    pub(super) bot: Member,
    pub(super) id: [u8; 16],
    pub(super) shared: AudienceKey,
    pub(super) groups: BTreeMap<String, AudienceKey>,
    pub(super) file: Vault4,
    pub(super) meta: Meta4,
}

impl World {
    pub(super) fn new() -> Self {
        let me = Member::new(MemberSeed::from_bytes([31; 32]));
        let other = Member::new(MemberSeed::from_bytes([32; 32]));
        let bot = Member::new(MemberSeed::from_bytes([33; 32]));
        let id: [u8; 16] = seal::os_random();
        let both = BTreeSet::from([me.fp, other.fp]);
        let shared = AudienceKey::generate(Aud::Shared, both, &me.fp).unwrap();
        let shared_wrap = shared
            .wrap(
                &id,
                &[me.recipient.clone(), other.recipient.clone()],
                &me.fp,
            )
            .unwrap();
        let mut groups = BTreeMap::new();
        let mut envelopes = BTreeMap::new();
        let mut meta_groups = BTreeMap::new();
        for (g, m) in [("ops", &me), ("dev", &me), ("sec", &other)] {
            let key =
                AudienceKey::generate(Aud::Group(g.into()), BTreeSet::from([m.fp]), &m.fp).unwrap();
            let wrap = key
                .wrap(&id, std::slice::from_ref(&m.recipient), &m.fp)
                .unwrap();
            envelopes.insert(
                g.to_string(),
                format::Envelope {
                    epoch: seal::hex(key.epoch()),
                    wrap: STANDARD.encode(wrap),
                },
            );
            meta_groups.insert(g.to_string(), BTreeSet::from([fp_text(&m.fp)]));
            groups.insert(g.to_string(), key);
        }
        let meta = Meta4 {
            recipients: BTreeMap::from([
                (fp_text(&me.fp), "me".into()),
                (fp_text(&other.fp), "other".into()),
                (fp_text(&bot.fp), "agent:bot".into()),
            ]),
            groups: meta_groups,
            grants: BTreeMap::new(),
            revoked_grants: BTreeMap::new(),
        };
        let body = format::Body {
            version: format::VERSION.into(),
            created: "2026-06-01T00:00:00Z".into(),
            vault_name: ".murk".into(),
            repo: String::new(),
            vault_id: seal::hex(&id),
            generation: 1,
            recipients: [&me, &other, &bot]
                .iter()
                .map(|m| m.recipient.to_string())
                .collect(),
            bindings: [&me, &other]
                .iter()
                .map(|m| (fp_text(&m.fp), STANDARD.encode(&m.verifying_key)))
                .collect(),
            schema: BTreeMap::new(),
            policy: None,
            envelopes: format::Envelopes {
                shared: format::Envelope {
                    epoch: seal::hex(shared.epoch()),
                    wrap: STANDARD.encode(shared_wrap),
                },
                groups: envelopes,
            },
            agents: BTreeMap::new(),
            secrets: BTreeMap::new(),
            meta: String::new(),
            migrated: None,
        };
        Self {
            me,
            other,
            bot,
            id,
            shared,
            groups,
            file: Vault4 { body, sig: None },
            meta,
        }
    }

    /// The grant `bot`'s record with `scope`, expiring at `expires`.
    pub(super) fn record(&self, scope: &[&str], expires: &str) -> GrantRecord {
        GrantRecord {
            pubkey: fp_text(&self.bot.fp),
            scope: scope.iter().map(ToString::to_string).collect(),
            issued_at: "2026-01-01T00:00:00Z".into(),
            expires_at: expires.into(),
            issuer: fp_text(&self.me.fp),
            anchors: vec![self.me.pair_entry()],
        }
    }

    /// `value` sealed in audience `aud` for secret `name`.
    pub(super) fn seal(&self, aud: &Aud, name: &str, value: &str) -> String {
        let key = match aud {
            Aud::Shared => &self.shared,
            Aud::Group(g) => &self.groups[g],
            Aud::Private(_) => unreachable!(),
        };
        STANDARD.encode(key.seal(&self.id, &Slot::Secret(name), value.as_bytes()))
    }

    /// `value` as the grant's copy of `name`.
    pub(super) fn copy(&self, name: &str, value: &str) -> String {
        let b = seal::binding(
            FORMAT_DIRECT,
            &self.id,
            &Aud::Private(self.bot.fp),
            None,
            &Slot::Secret(name),
        );
        STANDARD.encode(seal::direct_seal(&self.bot.recipient, &b, value.as_bytes()).unwrap())
    }

    /// The signed file with grant record `grant`, `secrets` and `schema`,
    /// and its meta.
    pub(super) fn file(
        &self,
        grant: &GrantRecord,
        secrets: BTreeMap<String, SecretEntry>,
        schema: BTreeMap<String, SchemaEntry>,
    ) -> (Vault4, Meta4) {
        let mut meta = self.meta.clone();
        meta.grants.insert("bot".into(), grant.clone());
        let mut v = self.file.clone();
        v.body.agents = BTreeMap::from([(
            fp_text(&self.bot.fp),
            seal_agent_record(&self.id, self.bot.fp, &self.bot.recipient, "bot", grant).unwrap(),
        )]);
        v.body.secrets = secrets;
        v.body.schema = schema;
        let json = serde_json::to_vec(&meta).unwrap();
        v.body.meta = STANDARD.encode(self.shared.seal(&self.id, &Slot::Meta, &json));
        v.sign(&self.me.recipient_fp(), &self.me.seed.signing_key())
            .unwrap();
        (v, meta)
    }

    /// `v` opened by `me`, with the plaintexts it reads.
    pub(super) fn open(&self, v: &Vault4, meta: &Meta4) -> Opened {
        let h = check::header(v).unwrap();
        let groups = check::meta(v, &h, meta).unwrap();
        let ident = self.me.seed.identity();
        let unwrap = |aud: Aud, env: &format::Envelope, members: BTreeSet<[u8; 32]>| {
            AudienceKey::unwrap(
                &ident,
                &self.id,
                aud,
                seal::unhex16(&env.epoch).unwrap(),
                &b64d(&env.wrap),
                members,
            )
            .unwrap()
        };
        let mut keys = BTreeMap::new();
        keys.insert(
            Aud::Shared,
            unwrap(Aud::Shared, &v.body.envelopes.shared, h.shared.clone()).unwrap(),
        );
        for (g, env) in &v.body.envelopes.groups {
            if let Some(k) = unwrap(Aud::Group(g.clone()), env, groups[g].clone()) {
                keys.insert(Aud::Group(g.clone()), k);
            }
        }
        let text = |b: Zeroizing<Vec<u8>>| Zeroizing::new(String::from_utf8(b.to_vec()).unwrap());
        let mut values = BTreeMap::new();
        let mut grouped: BTreeMap<String, BTreeMap<String, Zeroizing<String>>> = BTreeMap::new();
        let mut private = BTreeMap::new();
        for (name, e) in &v.body.secrets {
            let slot = Slot::Secret(name);
            if !e.shared.is_empty() {
                let plain = keys[&Aud::Shared]
                    .open(&self.id, &slot, &b64d(&e.shared))
                    .unwrap();
                values.insert(name.clone(), text(plain));
            }
            for (g, blob) in &e.grouped {
                if let Some(k) = keys.get(&Aud::Group(g.clone())) {
                    let plain = k.open(&self.id, &slot, &b64d(blob)).unwrap();
                    grouped
                        .entry(name.clone())
                        .or_default()
                        .insert(g.clone(), text(plain));
                }
            }
            if let Some(blob) = e.private.get(&fp_text(&self.me.fp))
                && let Ok(Some(seal::Own::Value(plain))) = seal::open_own(
                    &ident,
                    &self.me.seed.owner_key(),
                    &self.id,
                    &self.me.fp,
                    name,
                    &b64d(blob),
                )
            {
                private.insert(name.clone(), text(plain));
            }
        }
        Opened {
            file: v.clone(),
            header: h,
            meta: meta.clone(),
            groups,
            keys,
            values,
            grouped,
            private,
            repair: BTreeSet::new(),
            warnings: Vec::new(),
            commits: BTreeMap::new(),
            records: None,
            git_place: Place::NotARepo,
            place: places::PlaceInfo {
                place: crate::pqtrust::Place {
                    repo: None,
                    path: "/x/.murk".into(),
                },
                state: places::State::NoRecords,
            },
            judged: None,
            compared_unchecked: Vec::new(),
        }
    }

    /// `other`'s own private value of `name`.
    pub(super) fn others_private(&self, name: &str) -> String {
        STANDARD.encode(
            seal::own_seal(
                &self.other.recipient,
                &self.other.seed.owner_key(),
                &self.id,
                name,
                b"others",
            )
            .unwrap(),
        )
    }
}

/// The plaintext the 4.0 mix stores for `v`: a readable value as it is; a
/// value the writer cannot read lives in group `sec`.
fn plain(v: &Val) -> &'static str {
    match v {
        Val::Plain(p) => p,
        Val::Unread(_) => "unread group value",
    }
}

/// Tags: `A` carries `a`, `B` carries `keep`; the cut's policy allows `keep`.
fn schema() -> BTreeMap<String, SchemaEntry> {
    [("A", "a"), ("B", "keep")]
        .into_iter()
        .map(|(k, t)| {
            (
                k.to_string(),
                SchemaEntry {
                    tags: vec![t.to_string()],
                    ..SchemaEntry::default()
                },
            )
        })
        .collect()
}

/// Build the 4.0 vault and the save for `m`, run it, check what holds for
/// every mix, and return whether it reported a cut of `A` and whether `A`
/// owes a rotation. The copy a scoped grant holds is of the shared value
/// (else of a value the key holds); a copy outside the scope holds the
/// first value the key holds.
#[allow(clippy::many_single_char_names)] // the mix's four value sets, as the oracle names them
fn run(w: &World, m: Mix, (sl, gl, sa, ga): &Values) -> (bool, bool) {
    let expires = if m.mode == Mode::Expired {
        EXPIRED
    } else {
        LIVE
    };
    let scope: &[&str] = if m.held == Held::CopyOutsideScope {
        &["B"]
    } else {
        &["A", "B"]
    };
    let record = w.record(scope, expires);
    let group_names = ["ops", "dev"];
    let mut a = SecretEntry::default();
    if let Some(v) = sl {
        a.shared = w.seal(&Aud::Shared, "A", plain(v));
    }
    let mut readable = gl.iter().filter(|v| matches!(v, Val::Plain(_)));
    for (g, v) in group_names.iter().zip(&mut readable) {
        a.grouped
            .insert((*g).into(), w.seal(&Aud::Group((*g).into()), "A", plain(v)));
    }
    if gl.contains(&Val::Unread("group")) {
        a.grouped.insert(
            "sec".into(),
            w.seal(&Aud::Group("sec".into()), "A", "unread group value"),
        );
    }
    if m.held != Held::ScopeWithoutCopy {
        let held = sl.iter().chain(gl).next().map_or("x", plain);
        a.private.insert(fp_text(&w.bot.fp), w.copy("A", held));
    }
    let others = w.others_private("A");
    a.private.insert(fp_text(&w.other.fp), others.clone());
    let b = SecretEntry {
        shared: w.seal(&Aud::Shared, "B", "b"),
        private: BTreeMap::from([(fp_text(&w.bot.fp), w.copy("B", "b"))]),
        ..SecretEntry::default()
    };
    let (v, meta) = w.file(
        &record,
        BTreeMap::from([("A".into(), a), ("B".into(), b)]),
        schema(),
    );
    let o = w.open(&v, &meta);

    let mut c = Changes::of(&o);
    if m.mode == Mode::Cut {
        c.policy = Some(Policy {
            agent_allow_tags: vec!["keep".into()],
        });
    }
    c.values.remove("A");
    if let Some(v) = sa {
        c.values
            .insert("A".into(), Zeroizing::new(plain(v).to_string()));
    }
    let after: BTreeMap<String, Zeroizing<String>> = group_names
        .iter()
        .zip(ga.iter().filter(|v| matches!(v, Val::Plain(_))))
        .map(|(g, v)| ((*g).to_string(), Zeroizing::new(plain(v).to_string())))
        .collect();
    c.grouped.insert("A".into(), after);

    let mut next = next_members(&o, &c, None).unwrap();
    let cut = next.take_cut();
    let bindings = v.body.bindings.clone();
    let (saved, saved_meta) = next_revision(&o, &w.me, &c, next, bindings, 2).unwrap();
    super::check_publish(&saved, &saved_meta).unwrap();

    // Every mix: another member's private value stays byte for byte, and a
    // grant keeps a copy only of a key of its scope.
    let gk = fp_text(&w.bot.fp);
    assert_eq!(
        saved.body.secrets["A"].private.get(&fp_text(&w.other.fp)),
        Some(&others),
        "{m:?}"
    );
    let scope_after: BTreeSet<&String> = saved_meta
        .grants
        .get("bot")
        .map(|g| g.scope.iter().collect())
        .unwrap_or_default();
    for (k, e) in &saved.body.secrets {
        if e.private.contains_key(&gk) {
            assert!(
                scope_after.contains(k),
                "{m:?}: a copy of {k} outside the scope"
            );
        }
    }
    let owed = saved.body.schema["A"].revoked_at.is_some();
    let reported = cut.iter().find(|c| c.keys.iter().any(|k| k == "A"));
    if let Some(r) = reported {
        assert_eq!(r.owed.iter().any(|k| k == "A"), owed, "{m:?}");
        assert!(
            !scope_after.contains(&"A".to_string()),
            "{m:?}: A stays in the scope"
        );
    }
    (reported.is_some(), owed)
}

/// The rotation debt of a 4.0 save over every mix the 3.x save is judged
/// on, against the same oracle. A shared value the writer cannot read does
/// not exist in a 4.0 vault (every member is in `shared`), so those mixes
/// are left out; so are the mixes [`Mix::values`] calls impossible.
#[test]
fn the_rotation_debt_over_every_mix_in_a_4_0_save() {
    let w = World::new();
    eprintln!("ROW PQ-AP-debt:save DECISIVE");
    eprintln!("ROW PQ-AP-debt:expired DECISIVE");
    let (mut judged, mut not_judged, mut wrong) = (0, 0, Vec::new());
    for m in every_mix() {
        if m.shared_at_load == SharedAtLoad::Unread {
            continue;
        }
        let Some(values) = m.values() else { continue };
        let (cut, owed) = run(&w, m, &values);
        if let Some(want) = debt_oracle(m, &values) {
            judged += 1;
            if owed != want || (m.mode == Mode::Cut && !cut) {
                wrong.push(format!("{m:?}: cut {cut}, owed {owed}, want owed {want}"));
            }
        } else {
            not_judged += 1;
            if owed || cut {
                wrong.push(format!("{m:?}: cut {cut}, owed {owed}, want neither"));
            }
        }
    }
    eprintln!("4.0 save mixes: {judged} judged, {not_judged} not judged");
    assert!(
        judged > 250 && not_judged > 30,
        "{judged} judged, {not_judged} not"
    );
    assert!(
        wrong.is_empty(),
        "{} of {} mixes:\n{}",
        wrong.len(),
        judged + not_judged,
        wrong.join("\n")
    );
}

/// A policy cut of an expired grant that keeps a key: the report says the
/// grant is past its time limit (it is removed for that, not for the cut),
/// and its way back mints it again rather than renewing it.
#[test]
fn a_cut_of_an_expired_grant_says_it_is_past_its_time_limit() {
    let w = World::new();
    let entry = |k: &str, v: &str| SecretEntry {
        shared: w.seal(&Aud::Shared, k, v),
        private: BTreeMap::from([(fp_text(&w.bot.fp), w.copy(k, v))]),
        ..SecretEntry::default()
    };
    let (v, meta) = w.file(
        &w.record(&["A", "B"], EXPIRED),
        BTreeMap::from([("A".into(), entry("A", "a")), ("B".into(), entry("B", "b"))]),
        schema(),
    );
    let o = w.open(&v, &meta);
    let mut c = Changes::of(&o);
    c.policy = Some(Policy {
        agent_allow_tags: vec!["keep".into()],
    });
    let mut next = next_members(&o, &c, None).unwrap();
    let cut = next.take_cut();
    let (saved, saved_meta) =
        next_revision(&o, &w.me, &c, next, v.body.bindings.clone(), 2).unwrap();
    assert!(
        !saved_meta.grants.contains_key("bot"),
        "the expired grant goes"
    );
    assert!(saved.body.schema["A"].revoked_at.is_some());
    assert!(saved.body.schema["B"].revoked_at.is_some());
    let lines = crate::save::policy_cut_lines(&cut, "pq.murk");
    assert_eq!(
        lines[0],
        "◆ grant bot lost A: the agent policy does not allow it; the grant is past its time limit, so it is removed"
    );
    assert!(
        lines.iter().any(|l| l.contains(
            "issue a new grant with `murk agent grant --name=bot --only B --only A --vault=pq.murk`"
        )),
        "{lines:?}"
    );
}
