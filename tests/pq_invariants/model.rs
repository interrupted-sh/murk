// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Random sequences over the 4.0 model (SPEC.md line 1525), seeded and
//! shrunk with proptest, run as row `PQ-model`: pending, so it runs only
//! with `MURK_ROWS=pending` until 4.0 lands.
//!
//! Each case starts from a team (alice, bob, carol, each on their own
//! machine) and runs up to [`MAX_STEPS`] steps drawn from: value saves to
//! every tier, removals, authorizations (dave from his bundle), revokes,
//! group membership changes, grant mint and revoke, topic branches, keyed
//! and keyless merges, pulls and pushes, `murk trust`, loads on a pinned
//! machine, a CI load under `MURK_TRUSTED_SIGNERS`, a history load, `murk
//! salvage` of an older revision, and a malicious trusted member's forgeries
//! (a planted registry entry, a value sealed under a stale epoch, a group
//! value widened to `shared`).
//!
//! After every step the harness checks, on every machine:
//!
//! - **What murk accepts holds every file-level property** (1, 7, 10, 11,
//!   12): when a keyed load of a machine's working vault succeeds, that file
//!   passes [`oracles::state`]. A forgery murk accepts fails here.
//! - **Writes** (property 5 and 12): a save or keyed merge that succeeded
//!   publishes only the writer's own entry and the entries its machine
//!   confirmed independently before the write, and is at most 8 MiB.
//! - **Pairs** (property 4): no machine's records replace a pinned pair,
//!   lose a removed member's pair, or pair one key two ways.
//! - **Records** (property 9): a CI load and a history load leave the trust
//!   files as they were.
//! - **Removal** (property 2): once a revoke of R succeeded on a machine,
//!   that machine writes no vault that lists R, on any branch, and refuses
//!   every keyed load of a vault that lists R, until R is authorized again
//!   there (SPEC.md, Trust in a 4.0 vault, rule 10: removals apply on every
//!   branch). Every later write on a branch that holds the revoke also opens
//!   nothing for R, by R's identity or by an audience key R held before,
//!   until R is authorized again.
//! - **Salvage** (property 2): `murk salvage` of an older revision, run on a
//!   terminal (SPEC.md line 1378: its commit-prefix question reads the
//!   terminal) with `--unattributed`, may be refused, and changes no trust
//!   file, no vault byte and no git ref.
//! - **Authorize** (SPEC.md lines 1222-1224, steps 6 to 8): a `--yes`
//!   authorize of a recipient whose pair its machine holds only on another
//!   signer's word is refused; with a matching `--pair` it is not refused for
//!   that; a success records the pair as independently confirmed and leaves
//!   its verified flag as it was.
//! - **Refusals change nothing**: a refused command leaves the working vault
//!   byte for byte as it was.
//!
//! `MURK_PQ_CASES` sets the number of cases (default 4), `MURK_PQ_SEED`
//! replays a run.

use std::collections::BTreeMap;

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed, TestCaseError, TestRunner};

use super::driver::{self, Confirm, Evidence, Ran};
use super::forge;
use super::keys::{Member, SigningKey};
use super::oracles;
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::World;
use crate::common::machines::Machine;
use crate::common::rows::check;

/// The people with a machine each; dave starts outside the vault.
const PEOPLE: [&str; 4] = ["alice", "bob", "carol", "dave"];
const KEYS: [&str; 3] = ["K1", "K2", "K3"];
const GROUP: &str = "prod";
/// The longest sequence.
const MAX_STEPS: usize = 12;

#[derive(Clone, Copy, Debug)]
struct P(usize);

impl P {
    fn name(self) -> &'static str {
        PEOPLE[self.0]
    }
}

#[derive(Clone, Copy, Debug)]
enum Tier {
    Shared,
    Group,
    Me,
}

#[derive(Clone, Copy, Debug)]
enum Forgery {
    /// Plant an entry pairing another member with a key the forger holds,
    /// and sign as that member with it.
    PlantEntry,
    /// Seal a shared value under an epoch that is not the current one.
    StaleEpoch,
    /// Move the group value under the shared key.
    Widen,
}

#[derive(Clone, Debug)]
enum Op {
    Save { who: P, key: usize, tier: Tier },
    Rm { who: P, key: usize },
    Authorize { by: P, whom: P, pair: bool },
    Revoke { by: P, whom: P },
    GroupAdd { by: P, member: P, interactive: bool },
    GroupRm { by: P, member: P },
    Grant { by: P, key: usize },
    GrantRevoke { by: P },
    Topic { who: P },
    Main { who: P },
    Merge { who: P, keyed: bool },
    Pull { who: P },
    Push { who: P },
    Trust { who: P },
    CiLoad,
    HistoryLoad { who: P },
    Salvage { who: P },
    Forge { by: P, kind: Forgery },
}

fn p() -> impl Strategy<Value = P> {
    (0..PEOPLE.len()).prop_map(P)
}

fn k() -> impl Strategy<Value = usize> {
    0..KEYS.len()
}

fn op() -> BoxedStrategy<Op> {
    let tier = prop_oneof![3 => Just(Tier::Shared), 1 => Just(Tier::Group), 1 => Just(Tier::Me)];
    let forgery = prop_oneof![
        Just(Forgery::PlantEntry),
        Just(Forgery::StaleEpoch),
        Just(Forgery::Widen)
    ];
    prop_oneof![
        5 => (p(), k(), tier).prop_map(|(who, key, tier)| Op::Save { who, key, tier }),
        1 => (p(), k()).prop_map(|(who, key)| Op::Rm { who, key }),
        2 => (p(), p(), any::<bool>()).prop_map(|(by, whom, pair)| Op::Authorize { by, whom, pair }),
        2 => (p(), p()).prop_map(|(by, whom)| Op::Revoke { by, whom }),
        2 => (p(), p(), any::<bool>()).prop_map(|(by, member, interactive)| Op::GroupAdd { by, member, interactive }),
        1 => (p(), p()).prop_map(|(by, member)| Op::GroupRm { by, member }),
        1 => (p(), k()).prop_map(|(by, key)| Op::Grant { by, key }),
        1 => p().prop_map(|by| Op::GrantRevoke { by }),
        1 => p().prop_map(|who| Op::Topic { who }),
        1 => p().prop_map(|who| Op::Main { who }),
        2 => (p(), any::<bool>()).prop_map(|(who, keyed)| Op::Merge { who, keyed }),
        3 => p().prop_map(|who| Op::Pull { who }),
        3 => p().prop_map(|who| Op::Push { who }),
        1 => p().prop_map(|who| Op::Trust { who }),
        1 => Just(Op::CiLoad),
        1 => p().prop_map(|who| Op::HistoryLoad { who }),
        1 => p().prop_map(|who| Op::Salvage { who }),
        1 => (p(), forgery).prop_map(|(by, kind)| Op::Forge { by, kind }),
    ]
    .boxed()
}

/// A removal the oracle follows: who was removed, on which machine the
/// revoke succeeded (so that machine recorded it), the commit of the revoke,
/// and the audience keys they held just before.
struct Removal {
    who: Member,
    machine: &'static str,
    commit: String,
    retained: Vec<[u8; 32]>,
}

/// One case's world and what the oracles remember of it.
struct Case {
    w: World,
    removals: Vec<Removal>,
    step: usize,
}

fn fail(msg: impl Into<String>) -> TestCaseError {
    TestCaseError::fail(msg.into())
}

impl Case {
    fn new() -> Result<Self, String> {
        let mut w = World::team(&PEOPLE[..3])?;
        w.machine("dave", "dave")?;
        w.machine("ci", "carol")?;
        Ok(Self {
            w,
            removals: Vec::new(),
            step: 0,
        })
    }

    fn known(&self) -> Vec<Member> {
        let mut all: Vec<Member> = PEOPLE.iter().map(|n| self.w.key(n)).collect();
        all.extend(self.grants());
        all
    }

    fn grants(&self) -> Vec<Member> {
        PEOPLE.iter().filter_map(|n| self.w.grant_key(n)).collect()
    }

    /// Every pinned machine's records, by machine.
    fn records(&self) -> BTreeMap<&'static str, driver::PqRecords> {
        PEOPLE
            .iter()
            .filter_map(|n| driver::pq_records(self.w.m(n)).map(|r| (*n, r)))
            .collect()
    }

    /// Run one step and check the invariants after it.
    fn play(&mut self, op: &Op) -> Result<(), TestCaseError> {
        self.step += 1;
        let records_before = self.records();
        let files_before: BTreeMap<&str, Vec<u8>> =
            PEOPLE.iter().map(|n| (*n, self.w.m(n).vault())).collect();
        let authorized = match op {
            Op::Authorize { whom, .. } => Some(self.w.key(whom.name())),
            _ => None,
        };
        let wrote = self.apply(op)?;
        if let Some((who, ran)) = &wrote {
            let m = self.w.m(who);
            let changed = m.vault() != files_before[who];
            if matches!(op, Op::Trust { .. }) && changed {
                return Err(fail(format!(
                    "step {}: murk trust rewrote a 4.0 vault (SPEC.md, Trust in a 4.0 vault, rule 1: it never re-signs one)",
                    self.step
                )));
            }
            if ran.ok && changed {
                self.judge_write(who, records_before.get(who), authorized.as_ref())?;
            } else if !ran.ok && changed && !ran.stopped() {
                return Err(fail(format!(
                    "step {}: {op:?} was refused but changed the vault",
                    self.step
                )));
            }
        }
        let after = self.records();
        if let (Op::Authorize { whom, pair, .. }, Some((who, ran))) = (op, &wrote) {
            self.judge_authorize(
                whom.name(),
                *pair,
                ran,
                records_before.get(who),
                after.get(who),
            )?;
        }
        for (m, before) in &records_before {
            if let Some(now) = after.get(m) {
                let v = oracles::p4_pairs(before, now);
                if !v.is_empty() {
                    return Err(fail(format!("step {}: {m}'s records: {v:?}", self.step)));
                }
            }
        }
        self.judge_accepted()
    }

    /// Property 5 and 12 on a write `who` made, and property 2 for every
    /// removal: a machine that recorded one writes no vault that lists the
    /// key, and a write on a branch that holds the revoke opens nothing for it.
    fn judge_write(
        &self,
        who: &str,
        records: Option<&driver::PqRecords>,
        authorized: Option<&Member>,
    ) -> Result<(), TestCaseError> {
        let bytes = self.w.m(who).vault();
        let Ok(v) = Vault4::parse(&bytes) else {
            return Err(fail(format!(
                "step {}: {who} wrote a file that is not JSON",
                self.step
            )));
        };
        let mut found = oracles::p12_size(&bytes, who);
        // `circle authorize` chooses the new member's key from the bundle and
        // holds that pair as independently confirmed (step 8), so the pair it
        // publishes for them counts as confirmed before the write.
        let with_new = authorized.map(|m| with_authorized_pair(records, m));
        found.extend(oracles::p5_published(
            &v,
            &self.w.key(who),
            with_new.as_ref().or(records),
        ));
        let head = self.w.head(who).unwrap_or_default();
        for r in &self.removals {
            let lists = v
                .recipient_fps()
                .contains(&r.who.recipient_fp().to_string());
            if r.machine == who && lists {
                found.push(format!(
                    "{who} wrote a vault that lists {}, whose removal it recorded and has not undone",
                    r.who.name
                ));
                continue;
            }
            let holds = self
                .w
                .m(who)
                .git(&["merge-base", "--is-ancestor", &r.commit, &head])
                .status
                .success();
            if holds && !lists {
                found.extend(oracles::p2_removal(&v, &r.who, &r.retained, None));
            }
        }
        if found.is_empty() {
            Ok(())
        } else {
            Err(fail(format!(
                "step {}: {who}'s write: {found:?}",
                self.step
            )))
        }
    }

    /// An authorize of `whom` by a machine whose records were `before` and are
    /// `after` (see [`authorize_faults`]).
    fn judge_authorize(
        &self,
        whom: &str,
        pair: bool,
        ran: &Ran,
        before: Option<&driver::PqRecords>,
        after: Option<&driver::PqRecords>,
    ) -> Result<(), TestCaseError> {
        let fp = self.w.key(whom).recipient_fp().to_string();
        let found = authorize_faults(
            whom,
            pair,
            ran.ok,
            ran.says("cannot vouch for it"),
            before.and_then(|r| r.pair_of(&fp)),
            after.and_then(|r| r.pair_of(&fp)),
        );
        if found.is_empty() {
            Ok(())
        } else {
            Err(fail(format!(
                "step {}: authorize of {whom}: {found:?} ({})",
                self.step,
                ran.summary()
            )))
        }
    }

    /// Every file a keyed load accepts on a machine passes the file-level
    /// oracles, and no machine accepts a vault that lists a key whose removal
    /// it recorded.
    fn judge_accepted(&self) -> Result<(), TestCaseError> {
        let known = self.known();
        let grants = self.grants();
        for n in PEOPLE {
            let m = self.w.m(n);
            if !driver::load(m).ok {
                continue;
            }
            let bytes = m.vault();
            let Ok(v) = Vault4::parse(&bytes) else {
                return Err(fail(format!(
                    "step {}: {n} accepts a file that is not JSON",
                    self.step
                )));
            };
            let listed: Vec<&str> = self
                .removals
                .iter()
                .filter(|r| {
                    r.machine == n
                        && v.recipient_fps()
                            .contains(&r.who.recipient_fp().to_string())
                })
                .map(|r| r.who.name.as_str())
                .collect();
            if !listed.is_empty() {
                return Err(fail(format!(
                    "step {}: {n} accepts a vault that lists {listed:?}, whose removal it recorded and has not undone (SPEC.md rule 10)",
                    self.step
                )));
            }
            let mut found = oracles::state(&v, &bytes, &self.w.key(n), &known, &grants);
            match (driver::pq_records_checked(m), v.meta(&self.w.key(n))) {
                (Some(Err(e)), _) => {
                    found.push(format!("its <hash>.pq.json breaks the grammar: {e}"))
                }
                (Some(Ok(records)), Some(meta)) => {
                    found.extend(oracles::p9_epoch_hashes(&records, &v, &meta));
                }
                _ => {}
            }
            if !found.is_empty() {
                return Err(fail(format!(
                    "step {}: {n} accepts a vault that breaks: {found:?}",
                    self.step
                )));
            }
        }
        Ok(())
    }

    /// Apply `op`. Returns the machine and outcome of a command that murk
    /// itself ran and that may write the vault; a write is judged only when
    /// the file changed. A merge counts only when git ran the murk driver
    /// (both sides changed the vault), never a fast-forward or a trivial
    /// merge that takes one side's file as it is.
    fn apply(&mut self, op: &Op) -> Result<Option<(&'static str, Ran)>, TestCaseError> {
        let w = &self.w;
        let ok =
            |r: Result<(), String>| r.map_err(|e| fail(format!("step {}: {op:?}: {e}", self.step)));
        Ok(match op {
            Op::Save { who, key, tier } => {
                let group = match tier {
                    Tier::Shared => Some("everyone"),
                    Tier::Group => Some(GROUP),
                    Tier::Me => Some("me"),
                };
                let value = format!("s{}-{}", self.step, KEYS[*key]);
                let ran = driver::add(w.m(who.name()), KEYS[*key], &value, group);
                if ran.ok {
                    ok(w.commit(who.name(), "save").map(|_| ()))?;
                }
                Some((who.name(), ran))
            }
            Op::Rm { who, key } => {
                let ran = driver::rm(w.m(who.name()), KEYS[*key]);
                if ran.ok {
                    ok(w.commit(who.name(), "rm").map(|_| ()))?;
                }
                Some((who.name(), ran))
            }
            Op::Authorize { by, whom, pair } => {
                let Ok(bundle) = w.bundle_of(whom.name()) else {
                    return Ok(None);
                };
                let m = w.m(by.name());
                let ran = if *pair {
                    authorize_yes_pair(m, &bundle, whom.name(), &w.key(whom.name()))
                } else {
                    driver::authorize(m, &bundle, whom.name(), &Confirm::Yes)
                };
                if ran.ok {
                    ok(w.commit(by.name(), "authorize").map(|_| ()))?;
                    let fp = w.key(whom.name()).recipient_fp();
                    self.removals
                        .retain(|r| !(r.machine == by.name() && r.who.recipient_fp() == fp));
                }
                Some((by.name(), ran))
            }
            Op::Revoke { by, whom } => {
                let before = Vault4::parse(&w.m(by.name()).vault()).ok();
                let ran = driver::revoke(w.m(by.name()), whom.name(), &driver::Revoke::default());
                if ran.ok {
                    ok(w.commit(by.name(), "revoke").map(|_| ()))?;
                    let commit = w.head(by.name()).unwrap_or_default();
                    let who = w.key(whom.name());
                    let retained = before
                        .map(|v| oracles::held_keys(&v, &who))
                        .unwrap_or_default();
                    self.removals.push(Removal {
                        who,
                        machine: by.name(),
                        commit,
                        retained,
                    });
                }
                Some((by.name(), ran))
            }
            Op::GroupAdd {
                by,
                member,
                interactive,
            } => {
                let confirm = if *interactive {
                    Confirm::Interactive
                } else {
                    Confirm::Yes
                };
                let m = w.m(by.name());
                let has = w
                    .vault(by.name())
                    .ok()
                    .and_then(|v| v.meta(&w.key(by.name())))
                    .is_some_and(|meta| meta.groups.contains_key(GROUP));
                let ran = if has {
                    driver::group_add(m, GROUP, member.name(), &confirm)
                } else {
                    driver::group_create(m, GROUP)
                };
                if ran.ok {
                    ok(w.commit(by.name(), "group").map(|_| ()))?;
                }
                Some((by.name(), ran))
            }
            Op::GroupRm { by, member } => {
                let ran = driver::group_rm_member(w.m(by.name()), GROUP, member.name());
                if ran.ok {
                    ok(w.commit(by.name(), "group rm").map(|_| ()))?;
                }
                Some((by.name(), ran))
            }
            Op::Grant { by, key } => {
                let ran = driver::grant(
                    w.m(by.name()),
                    by.name(),
                    &[KEYS[*key]],
                    &w.grant_file(by.name()),
                    true,
                );
                if ran.ok {
                    ok(w.commit(by.name(), "grant").map(|_| ()))?;
                }
                Some((by.name(), ran))
            }
            Op::GrantRevoke { by } => {
                let ran = driver::grant_revoke(w.m(by.name()), by.name());
                if ran.ok {
                    ok(w.commit(by.name(), "grant revoke").map(|_| ()))?;
                }
                Some((by.name(), ran))
            }
            Op::Topic { who } => {
                ok(w.branch(who.name(), "topic"))?;
                None
            }
            Op::Main { who } => {
                ok(w.checkout(who.name(), "main"))?;
                None
            }
            Op::Merge { who, keyed } => {
                let other = if w
                    .git(who.name(), &["rev-parse", "--abbrev-ref", "HEAD"])
                    .unwrap_or_default()
                    == "main"
                {
                    "origin/topic"
                } else {
                    "origin/main"
                };
                let _ = w.fetch(who.name());
                let mach = w.m(who.name());
                let ours = mach.vault();
                let head = w.head(who.name()).unwrap_or_default();
                let base = w
                    .git(who.name(), &["merge-base", "HEAD", other])
                    .unwrap_or_default();
                let (ancestor, theirs) = (mach.vault_at(&base), mach.vault_at(other));
                let driver_runs =
                    !base.is_empty() && ancestor != ours && ancestor != theirs && ours != theirs;
                let merged = if *keyed {
                    w.merge(who.name(), other)
                } else {
                    w.merge_keyless(who.name(), other)
                };
                if !*keyed && driver_runs {
                    let v = oracles::p7_keyless(&ours, &merged.file, merged.clean(), false);
                    if !v.is_empty() && merged.file != ours {
                        return Err(fail(format!("step {}: keyless merge: {v:?}", self.step)));
                    }
                }
                if merged.conflicted {
                    ok(w.reset_to(who.name(), &head))?;
                    None
                } else {
                    let ran = merged.git.clone();
                    // A keyless merge publishes no signature of its own, and
                    // a merge the driver did not run is no write by murk.
                    (*keyed && driver_runs).then_some((who.name(), ran))
                }
            }
            Op::Pull { who } => {
                let head = w.head(who.name()).unwrap_or_default();
                if w.pull(who.name()).is_err() {
                    ok(w.reset_to(who.name(), &head))?;
                }
                None
            }
            Op::Push { who } => {
                let _ = w.push(who.name());
                None
            }
            Op::Trust { who } => {
                let ran = driver::trust(w.m(who.name()));
                Some((who.name(), ran))
            }
            Op::CiLoad => {
                ok(w.wipe_trust("ci"))?;
                let _ = w.pull("ci");
                let before = driver::trust_files(w.m("ci"));
                let entries: Vec<String> =
                    PEOPLE[..3].iter().map(|n| w.key(n).pair_entry()).collect();
                let _ = driver::load_trusting(w.m("ci"), &entries);
                let v =
                    oracles::p9_unchanged(&before, &driver::trust_files(w.m("ci")), "a CI load");
                if !v.is_empty() {
                    return Err(fail(format!("step {}: {v:?}", self.step)));
                }
                None
            }
            Op::HistoryLoad { who } => {
                let head = w.head(who.name()).unwrap_or_default();
                let branch = w
                    .git(who.name(), &["rev-parse", "--abbrev-ref", "HEAD"])
                    .unwrap_or_default();
                if w.checkout(who.name(), "HEAD~1").is_ok() {
                    let before = driver::trust_files(w.m(who.name()));
                    let _ = driver::load(w.m(who.name()));
                    let v = oracles::p9_unchanged(
                        &before,
                        &driver::trust_files(w.m(who.name())),
                        "a history load",
                    );
                    let back = if branch == "HEAD" { head } else { branch };
                    ok(w.checkout(who.name(), &back))?;
                    if !v.is_empty() {
                        return Err(fail(format!("step {}: {v:?}", self.step)));
                    }
                }
                None
            }
            Op::Salvage { who } => {
                let name = who.name();
                // an older revision: the parent of HEAD, else HEAD itself
                let rev = if w
                    .git(name, &["rev-parse", "-q", "--verify", "HEAD~1"])
                    .is_ok()
                {
                    "HEAD~1"
                } else {
                    "HEAD"
                };
                let Ok(commit) = w.git(name, &["rev-parse", rev]) else {
                    return Ok(None);
                };
                let m = w.m(name);
                let refs = |w: &World| {
                    w.git(name, &["for-each-ref", "--format=%(refname) %(objectname)"])
                        .unwrap_or_default()
                };
                let (vault, trust, ref_list) = (m.vault(), driver::trust_files(m), refs(w));
                // The review question wants the first 12 characters of the
                // commit, typed at the terminal the run is on. The run may be
                // refused (no verified pair, a vault this key cannot open);
                // then it only has to write nothing.
                let ran = driver::salvage(
                    m,
                    &commit,
                    &Evidence::Unattributed,
                    commit.get(..12).unwrap_or_default(),
                    false,
                    None,
                );
                let moved = oracles::p9_unchanged(&trust, &driver::trust_files(m), "murk salvage");
                if m.vault() != vault || !moved.is_empty() || refs(w) != ref_list {
                    return Err(fail(format!(
                        "step {}: murk salvage of {rev} on {name} ({}) wrote something: vault changed {}, {moved:?}, refs changed {}",
                        self.step,
                        ran.summary(),
                        m.vault() != vault,
                        refs(w) != ref_list
                    )));
                }
                None
            }
            Op::Forge { by, kind } => {
                let Ok(mut v) = w.vault(by.name()) else {
                    return Ok(None);
                };
                let me = w.key(by.name());
                if v.meta(&me).is_none() {
                    return Ok(None);
                }
                let done = match kind {
                    Forgery::PlantEntry => {
                        let victim = PEOPLE.iter().map(|n| w.key(n)).find(|m| {
                            m.name != me.name
                                && v.bindings().contains_key(&m.recipient_fp().to_string())
                        });
                        victim.is_some_and(|x| {
                            let rogue = SigningKey::rogue(&format!("{}-as-{}", me.name, x.name));
                            forge::plant_entry(&mut v, &x.recipient_fp(), &rogue, &me);
                            forge::sign_as(&mut v, &x.recipient_fp(), &rogue);
                            true
                        })
                    }
                    Forgery::StaleEpoch => stale_epoch(&mut v, &me),
                    Forgery::Widen => widen(&mut v, &me),
                };
                if done {
                    let head = w.head(by.name()).unwrap_or_default();
                    let branch = w
                        .git(by.name(), &["rev-parse", "--abbrev-ref", "HEAD"])
                        .unwrap_or_default();
                    match w.publish(by.name(), &v.bytes(), "forged") {
                        Ok(()) => {
                            let _ = w.m(by.name()).git(&["reset", "-q", "--hard", "HEAD~1"]);
                        }
                        // The forger's clone went back to before an earlier
                        // forgery, so it sits behind the remote and the push
                        // is rejected. A forger with push access puts the
                        // forgery on the remote's tip instead; the clone is
                        // then left as it was.
                        Err(_) if branch != "HEAD" => {
                            let me = by.name();
                            ok(w.reset_to(me, &head))?;
                            ok(w.fetch(me))?;
                            let tip = format!("origin/{branch}");
                            ok(w.git(me, &["checkout", "-q", "--detach", &tip]).map(|_| ()))?;
                            ok(w.put(me, &v.bytes()))?;
                            ok(w.commit(me, "forged").map(|_| ()))?;
                            let to = format!("HEAD:{branch}");
                            ok(w.git(me, &["push", "-q", "origin", &to]).map(|_| ()))?;
                            ok(w.checkout(me, &branch))?;
                            ok(w.reset_to(me, &head))?;
                        }
                        Err(e) => ok(Err::<(), _>(e))?,
                    }
                }
                None
            }
        })
    }
}

/// `records` with the pair `m` was authorized under added: independently
/// confirmed (SPEC.md line 1224, step 8) and unverified.
fn with_authorized_pair(records: Option<&driver::PqRecords>, m: &Member) -> driver::PqRecords {
    let mut records = records.cloned().unwrap_or_default();
    records.pairs.push(driver::PairRecord {
        recipient: m.recipient_fp().to_string(),
        signer: m.signer_fp().to_string(),
        independent: true,
        added_by: None,
        verified: false,
    });
    records
}

/// What an authorize of `whom` got wrong (SPEC.md lines 1222-1224, steps 6 to
/// 8). `pair` says it ran under `--yes` with a matching `--pair`, `ran_ok`
/// that it succeeded, `cannot_vouch` that its refusal says `--yes` cannot
/// vouch for the recipient's pair, `held` the pair the machine held for them
/// before and `now` the pair it holds after. Under `--yes` without a matching
/// `--pair` it must be refused when the machine held the pair only on another
/// signer's word (step 7); with one it must not be refused for that. A
/// success holds the pair as independently confirmed (step 8) and, as a
/// headless command leaves it, with the verified flag the machine held before:
/// only a person's answer at a terminal sets or clears it. Nothing wrong:
/// empty.
fn authorize_faults(
    whom: &str,
    pair: bool,
    ran_ok: bool,
    cannot_vouch: bool,
    held: Option<&driver::PairRecord>,
    now: Option<&driver::PairRecord>,
) -> Vec<String> {
    let mut found = Vec::new();
    if ran_ok {
        if !pair && held.is_some_and(|h| !h.independent) {
            found.push(format!(
                "`--yes` without a matching `--pair` succeeded for {whom}, whose pair its machine holds only on another signer's word (step 7)"
            ));
        }
        match now {
            None => found.push(format!(
                "the authorize recorded no pair for {whom} (step 8)"
            )),
            Some(now) => {
                if !now.independent {
                    found.push(format!(
                        "the authorize left {whom}'s pair on another signer's word instead of independently confirmed (step 8)"
                    ));
                }
                if now.verified != held.is_some_and(|h| h.verified) {
                    found.push(format!(
                        "the headless authorize changed {whom}'s verified flag, which only a person's answer at a terminal sets or clears"
                    ));
                }
            }
        }
    } else if pair && cannot_vouch {
        found.push(format!(
            "a matching `--pair` under `--yes` was refused as `--yes` alone for {whom} (step 7)"
        ));
    }
    found
}

/// The authorize judgement follows steps 6 to 8: `--yes` alone over a pair held
/// on another signer's word must be refused, a matching `--pair` must not be
/// refused for that, and a success is independently confirmed with the
/// verified flag as it was. An earlier model judged none of it, and its
/// publish oracle flagged the pair every authorize publishes for the new
/// member.
#[test]
fn authorize_oracle_follows_the_spec_steps() {
    let pair = |independent: bool, verified: bool| driver::PairRecord {
        recipient: "SHA256:r".into(),
        signer: "SHA256:s".into(),
        independent,
        added_by: (!independent).then(|| "SHA256:y".to_string()),
        verified,
    };
    let (word, own, checked) = (pair(false, false), pair(true, false), pair(true, true));
    // step 7: `--yes` alone succeeded over a pair held on another's word
    assert!(!authorize_faults("dave", false, true, false, Some(&word), Some(&own)).is_empty());
    // ... and refused, as it must be
    assert!(authorize_faults("dave", false, false, true, Some(&word), Some(&word)).is_empty());
    // a matching `--pair` over the same pair succeeds as independently confirmed
    assert!(authorize_faults("dave", true, true, false, Some(&word), Some(&own)).is_empty());
    // ... and is not refused as `--yes` alone
    assert!(!authorize_faults("dave", true, false, true, Some(&word), Some(&word)).is_empty());
    // step 8: a success that leaves the pair on another's word, or none
    assert!(!authorize_faults("dave", true, true, false, Some(&word), Some(&word)).is_empty());
    assert!(!authorize_faults("dave", false, true, false, None, None).is_empty());
    // a headless authorize sets no verified flag and clears none
    assert!(!authorize_faults("dave", false, true, false, None, Some(&checked)).is_empty());
    assert!(!authorize_faults("dave", false, true, false, Some(&checked), Some(&own)).is_empty());
    assert!(
        authorize_faults("dave", false, true, false, Some(&checked), Some(&checked)).is_empty()
    );
    // a recipient this machine never held is recorded independently confirmed
    assert!(authorize_faults("dave", false, true, false, None, Some(&own)).is_empty());
}

/// The pair an authorize publishes for the new member counts as confirmed
/// before the write: the publish oracle flags it from the machine's earlier
/// records and accepts it with [`with_authorized_pair`].
#[test]
fn authorize_publishes_the_pair_it_chose() {
    let (alice, bob, dave) = (
        Member::new("alice"),
        Member::new("bob"),
        Member::new("dave"),
    );
    let v = forge::Build::new(&[alice.clone(), bob.clone(), dave.clone()]).file(&alice);
    let before = driver::PqRecords {
        kind: "4.0".into(),
        pairs: vec![driver::PairRecord {
            recipient: bob.recipient_fp().to_string(),
            signer: bob.signer_fp().to_string(),
            independent: true,
            added_by: None,
            verified: false,
        }],
        ..Default::default()
    };
    assert!(!oracles::p5_published(&v, &alice, Some(&before)).is_empty());
    let after = with_authorized_pair(Some(&before), &dave);
    assert!(oracles::p5_published(&v, &alice, Some(&after)).is_empty());
}

// ── CLI surface to move into driver.rs ──

/// `murk circle authorize <bundle> --name <name> --yes --pair <recipient fp>
/// <signer fp>`, headless, with `key`'s own pair typed: under `--yes` a
/// matching `--pair` makes the pair independently confirmed and leaves it
/// unverified (SPEC.md line 1223, step 7).
fn authorize_yes_pair(m: &Machine, bundle: &str, name: &str, key: &Member) -> Ran {
    let (recipient, signer) = (key.recipient_fp().to_string(), key.signer_fp().to_string());
    driver::murk(
        m,
        &[
            "circle",
            "authorize",
            bundle,
            "--name",
            name,
            "--yes",
            "--pair",
            &recipient,
            &signer,
        ],
    )
}

/// Seal a shared value under a fresh epoch that is not the envelope's, as a
/// member's own code can.
fn stale_epoch(v: &mut Vault4, me: &Member) -> bool {
    let (Some(id), Some(key)) = (v.vault_id(), v.audience_key(&Aud::Shared, me)) else {
        return false;
    };
    let stale: [u8; 16] = rand::random();
    let b = vault4::binding(
        vault4::FORMAT_SEALED,
        &id,
        &Aud::Shared,
        Some(&stale),
        &Slot::Secret("K1".into()),
    );
    let place = Place::Sealed(Aud::Shared, Slot::Secret("K1".into()));
    if forge::set_place(v, &place, &vault4::seal(&key, &stale, &b, b"stale")).is_err() {
        return false;
    }
    v.sign(me);
    true
}

/// Put a value under the shared key in place of a group value.
fn widen(v: &mut Vault4, me: &Member) -> bool {
    let (Some(id), Some(key), Some((epoch, _))) = (
        v.vault_id(),
        v.audience_key(&Aud::Shared, me),
        v.envelope(&Aud::Shared),
    ) else {
        return false;
    };
    let Some((place, _)) = v
        .ciphertexts()
        .into_iter()
        .find(|(p, _)| matches!(p, Place::Sealed(Aud::Group(_), Slot::Secret(_))))
    else {
        return false;
    };
    let Place::Sealed(_, slot) = &place else {
        return false;
    };
    let b = vault4::binding(vault4::FORMAT_SEALED, &id, &Aud::Shared, Some(&epoch), slot);
    if forge::set_place(v, &place, &vault4::seal(&key, &epoch, &b, b"widened")).is_err() {
        return false;
    }
    v.sign(me);
    true
}

fn cases() -> u32 {
    std::env::var("MURK_PQ_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(4)
}

fn seed() -> u64 {
    std::env::var("MURK_PQ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(rand::random)
}

/// The random sequences over the 4.0 model. Shrinking keeps the shortest
/// sequence that still breaks an invariant; the seed replays it.
///
/// Mutant: any of the property rows' mutants (PQ-P1 to PQ-P12); each makes
/// some sequence break its oracle here, and the soak finds it.
#[test]
fn row_pq_model_random_sequences() {
    check("PQ-model", |p| {
        // The setup control: a team on a 4.0 vault can be made at all.
        Case::new()?;
        let seed = seed();
        p.note(format!("MURK_PQ_SEED={seed} MURK_PQ_CASES={}", cases()));
        p.reached();
        let config = Config {
            cases: cases(),
            rng_seed: RngSeed::Fixed(seed),
            failure_persistence: None,
            ..Config::default()
        };
        let mut runner = TestRunner::new(config);
        let result = runner.run(&prop::collection::vec(op(), 1..=MAX_STEPS), |ops| {
            let mut case = Case::new().map_err(|e| TestCaseError::reject(format!("setup: {e}")))?;
            for op in &ops {
                case.play(op)?;
            }
            Ok(())
        });
        p.target(
            result.is_ok(),
            match &result {
                Ok(()) => "every random sequence keeps every invariant".to_string(),
                Err(e) => format!("a random sequence breaks an invariant (seed {seed}): {e}"),
            },
        );
        Ok(())
    });
}
