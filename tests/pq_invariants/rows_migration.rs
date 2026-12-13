// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows for moving a 3.x vault to 4.0 (SPEC.md, Post-quantum vaults,
//! "Moving a 3.x vault to 4.0", M1 to M15). One row per property.
//!
//! Every row starts from a 3.x team that murk builds and loads today: a
//! founder runs `murk init` with a legacy age key and authorizes the others,
//! and each member's machine accepts the vault with `murk trust --yes`. Each
//! person also has the post-quantum key the harness made for them
//! (`World::person`), which the rows hand over to with
//! `murk circle migrate --to-key FILE`. So every row reaches its decisive
//! step on today's murk, and its target fails there, because
//! `murk circle migrate` does not exist yet.
//!
//! The move is the change under test, so it runs after `reached()`: a step of
//! the move that fails is a target that fails, never a broken setup.

use std::collections::BTreeMap;
use std::path::PathBuf;

use age::secrecy::ExposeSecret;

use super::driver::{self, Ran};
use super::forge::{self, Build};
use super::keys;
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::{World, write_key};
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check, not_applicable};

/// The handover statement's tag and context string (M3).
const HANDOVER: &str = "murk.handover.v1";

/// A legacy key: its secret and its recipient string.
#[derive(Clone)]
struct Legacy {
    secret: String,
    pubkey: String,
}

impl Legacy {
    fn generate() -> Self {
        let id = murk_cli::crypto::generate_age_identity();
        Self {
            secret: id.to_string().expose_secret().to_string(),
            pubkey: id.to_public().to_string(),
        }
    }

    /// The Ed25519 verifying key this legacy key signs 3.x saves with.
    fn verifying_key_b64(&self) -> Option<String> {
        murk_cli::crypto::parse_identity(&self.secret)
            .ok()?
            .signing_key()
            .map(|k| k.verifying_key())
    }

    /// A `MURK_TRUSTED_SIGNERS` entry for this key, as 3.x reads it.
    fn trusted_signer_entry(&self) -> Option<String> {
        Some(format!("{}:{}", self.pubkey, self.verifying_key_b64()?))
    }
}

/// A 3.x team on a shared remote, each person with a legacy key on their
/// machine and a post-quantum key on file.
struct Team {
    w: World,
    legacy: BTreeMap<String, Legacy>,
}

impl Team {
    /// `names[0]` makes a 3.x vault with `murk init` and authorizes everyone
    /// else; every machine pulls and accepts it with `murk trust --yes`.
    fn new(names: &[&str]) -> Result<Self, String> {
        let mut w = World::new()?;
        let mut legacy = BTreeMap::new();
        for name in names {
            w.person(name)?;
            let key = Legacy::generate();
            write_key(&legacy_path(&w, name), &key.secret)?;
            legacy.insert(name.to_string(), key);
        }
        let founder = names.first().ok_or("a team needs a founder")?;
        legacy_machine(&mut w, founder)?;
        driver::murk_in(w.m(founder), &["init"], &format!("{founder}\n"))
            .need(&format!("{founder}: murk init"))?;
        let _ = std::fs::remove_file(w.m(founder).dir.join(".env"));
        driver::murk(w.m(founder), &["setup-merge-driver"]).need("setup-merge-driver")?;
        w.git(founder, &["checkout", "-q", "-B", "main"])?;
        w.commit(founder, "init")?;
        w.git(founder, &["push", "-q", "-u", "origin", "main"])?;
        for name in &names[1..] {
            let pubkey = legacy[*name].pubkey.clone();
            driver::murk(
                w.m(founder),
                &["circle", "authorize", &pubkey, "--name", name],
            )
            .need(&format!("{founder} authorizes {name}"))?;
            w.commit_push(founder, &format!("authorize {name}"))?;
        }
        for name in &names[1..] {
            legacy_machine(&mut w, name)?;
            w.pull(name)?;
            driver::murk(w.m(name), &["trust", "--yes"]).need(&format!("{name}: murk trust"))?;
        }
        for name in names {
            w.pull(name)?;
            driver::load(w.m(name)).need(&format!("{name} loads the 3.x vault"))?;
        }
        Ok(Self { w, legacy })
    }

    fn m(&self, name: &str) -> &Machine {
        self.w.m(name)
    }

    /// The file of `name`'s post-quantum key, which the harness made.
    fn pq_file(&self, name: &str) -> PathBuf {
        self.w.key_file(name).expect("every team member has a key")
    }

    fn pq(&self, name: &str) -> keys::Member {
        self.w.key(name)
    }

    /// `murk circle migrate --to-key FILE --yes`: hand over and stage.
    fn hand_over(&self, name: &str) -> Ran {
        let file = self.pq_file(name).display().to_string();
        driver::murk(
            self.m(name),
            &["circle", "migrate", "--to-key", &file, "--yes"],
        )
    }

    /// `name` pulls, hands over, commits and pushes. Returns the run.
    fn hand_over_and_push(&self, name: &str) -> Ran {
        if let Err(e) = self.w.pull(name) {
            return failed(e);
        }
        let ran = self.hand_over(name);
        if ran.ok
            && let Err(e) = self.w.commit_push(name, &format!("{name} hands over"))
        {
            return failed(e);
        }
        ran
    }

    /// `murk circle migrate --finish --to-key FILE --yes` with `extra`.
    fn finish(&self, name: &str, extra: &[&str]) -> Ran {
        let file = self.pq_file(name).display().to_string();
        let mut args = vec!["circle", "migrate", "--finish", "--to-key", &file, "--yes"];
        args.extend_from_slice(extra);
        driver::murk(self.m(name), &args)
    }

    /// The whole move: every member in `names` hands over, each runs the
    /// command again to stage what the others' handovers made stageable,
    /// and `by` switches, commits and pushes. Every step is a target.
    fn move_all(&self, p: &mut Probe, names: &[&str], by: &str) -> bool {
        for round in ["hands over", "stages"] {
            for name in names {
                let ran = self.hand_over_and_push(name);
                p.target(ran.ok, format!("{name} {round}: {}", ran.summary()));
                if !ran.ok {
                    return false;
                }
            }
        }
        if let Err(e) = self.w.pull(by) {
            p.target(false, format!("{by} pulls before the switch: {e}"));
            return false;
        }
        let ran = self.finish(by, &[]);
        p.target(
            ran.ok,
            format!("{by} switches the vault: {}", ran.summary()),
        );
        if !ran.ok {
            return false;
        }
        let pushed = self.w.commit_push(by, "move to post-quantum keys");
        p.target(pushed.is_ok(), format!("{by} pushes the switch"));
        pushed.is_ok()
    }

    /// From now on `name` runs murk with their post-quantum key, as M8 asks.
    fn use_pq(&mut self, name: &str) {
        let mut m = self.m(name).clone();
        m.key_file = self.pq_file(name);
        self.w.adopt(name, m);
    }

    fn vault(&self, name: &str) -> Result<Vault4, String> {
        Vault4::parse(&self.m(name).vault())
    }

    /// Whether `name`'s pin directory holds a post-quantum trust file.
    fn has_pq_records(&self, name: &str) -> bool {
        driver::trust_files(self.m(name))
            .keys()
            .any(|k| k.starts_with("pq-"))
    }
}

/// A clone named `name` run with `name`'s legacy key, with the merge driver
/// configured as `murk setup-merge-driver` configures it.
fn legacy_machine(w: &mut World, name: &str) -> Result<(), String> {
    let m = Machine::clone(w.root.path(), name, &legacy_path(w, name));
    w.adopt(name, m);
    w.git(name, &["config", "merge.murk.name", "murk vault merge"])?;
    w.git(
        name,
        &[
            "config",
            "merge.murk.driver",
            "murk merge-driver -- %O %A %B %P",
        ],
    )
    .map(|_| ())
}

fn legacy_path(w: &World, name: &str) -> PathBuf {
    w.root
        .path()
        .join("keys")
        .join(format!("{name}.legacy.key"))
}

fn failed(stderr: String) -> Ran {
    Ran {
        ok: false,
        code: None,
        stdout: String::new(),
        stderr,
    }
}

fn header_str(v: &Vault4, field: &str) -> Option<String> {
    v.json.get(field)?.as_str().map(str::to_string)
}

/// The fields of a handover statement (M3), parsed from its bytes.
struct Statement {
    vault_id: [u8; 16],
    scheme: String,
    old_recipient: String,
    old_vk: Vec<u8>,
    new_recipient: String,
    new_vk: Vec<u8>,
}

fn take_prefixed<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_at_checked(8)?;
    let n = usize::try_from(u64::from_be_bytes(len.try_into().ok()?)).ok()?;
    let (field, rest) = rest.split_at_checked(n)?;
    *bytes = rest;
    Some(field)
}

fn parse_statement(bytes: &[u8]) -> Option<Statement> {
    let mut rest = bytes
        .strip_prefix(HANDOVER.as_bytes())?
        .strip_prefix(&[0u8])?;
    let (id, after) = rest.split_at_checked(16)?;
    rest = after;
    let scheme = String::from_utf8(take_prefixed(&mut rest)?.to_vec()).ok()?;
    let old_recipient = String::from_utf8(take_prefixed(&mut rest)?.to_vec()).ok()?;
    let old_vk = take_prefixed(&mut rest)?.to_vec();
    let new_recipient = String::from_utf8(take_prefixed(&mut rest)?.to_vec()).ok()?;
    let new_vk = take_prefixed(&mut rest)?.to_vec();
    (rest.len() == 8).then_some(Statement {
        vault_id: id.try_into().ok()?,
        scheme,
        old_recipient,
        old_vk,
        new_recipient,
        new_vk,
    })
}

/// The handovers of a 4.0 vault's `migrated` field: (statement, old_sig,
/// new_sig) bytes.
fn handovers(v: &Vault4) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let Some(list) = v
        .json
        .at(&["migrated", "handovers"])
        .and_then(|h| h.as_array())
    else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|h| {
            let field = |k: &str| h.get(k)?.as_str().and_then(vault4::unb64);
            Some((field("statement")?, field("old_sig")?, field("new_sig")?))
        })
        .collect()
}

/// M1: `murk circle migrate` is the one way to 4.0, it keeps the vault id
/// and continues the counter, and `--from-copy` refuses a 3.x vault naming
/// it.
#[test]
fn row_pq_m1_one_way_same_id() {
    check("PQ-M1", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
        t.w.commit_push("alice", "DB")?;
        t.w.pull("bob")?;
        let before = t.vault("bob")?;
        let id = header_str(&before, "vault_id").ok_or("the 3.x vault has an id")?;
        let generation = before.generation();
        p.require(
            driver::load(t.m("bob"))
                .values()
                .get("DB")
                .map(String::as_str)
                == Some("postgres://one"),
            "bob reads DB from the 3.x vault",
        )?;
        p.reached();
        let copy = driver::murk(t.m("bob"), &["init", "--pq", "--from-copy"]);
        p.note(format!("--from-copy on 3.x: {}", copy.summary()));
        p.target(
            copy.refused() && copy.says("murk circle migrate"),
            "`murk init --pq --from-copy` refuses a 3.x vault and names `murk circle migrate`",
        );
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        let after = t.vault("alice")?;
        p.target(after.is_pq(), "the vault at the path is a 4.0 vault");
        p.target(
            header_str(&after, "vault_id").as_deref() == Some(id.as_str()),
            "the 4.0 vault keeps the 3.x vault id",
        );
        p.target(
            after.generation() == generation + 1,
            format!(
                "the switch is numbered {} (base + 1), not {}",
                generation + 1,
                after.generation()
            ),
        );
        t.use_pq("bob");
        t.w.pull("bob")?;
        let loaded = driver::load(t.m("bob"));
        p.target(
            loaded.ok && loaded.values().get("DB").map(String::as_str) == Some("postgres://one"),
            format!(
                "bob reads DB with his post-quantum key: {}",
                loaded.summary()
            ),
        );
        t.use_pq("alice");
        let again = t.hand_over("alice");
        p.target(
            again.refused() && again.says("already a post-quantum vault"),
            "`murk circle migrate` on a 4.0 vault is refused",
        );
        Ok(())
    });
}

/// M2: any member starts, nothing switches until every member took part,
/// and agent context is refused.
#[test]
fn row_pq_m2_who_takes_part() {
    check("PQ-M2", |p| {
        let t = Team::new(&["alice", "bob"])?;
        let bytes = t.m("alice").vault();
        p.reached();
        let file = t.pq_file("alice").display().to_string();
        let agent = driver::murk_env(
            t.m("alice"),
            &["circle", "migrate", "--to-key", &file, "--yes"],
            &[("MURK_AGENT", "1")],
        );
        p.target(
            agent.refused() && agent.says("binds your identity to a new key"),
            format!("agent context is refused: {}", agent.summary()),
        );
        p.target(
            t.m("alice").vault() == bytes,
            "the refusal leaves the vault byte for byte",
        );
        let started = t.hand_over_and_push("alice");
        p.target(
            started.ok,
            format!("alice starts the move: {}", started.summary()),
        );
        t.w.pull("bob")?;
        let seen = driver::load(t.m("bob"));
        p.target(
            seen.ok && seen.says("1 of 2 members have handed over"),
            format!(
                "bob still loads the 3.x vault and is told the move is under way: {}",
                seen.summary()
            ),
        );
        p.target(
            !t.has_pq_records("bob"),
            "starting writes no post-quantum trust file on bob's machine",
        );
        t.w.pull("alice")?;
        let before = t.m("alice").vault();
        let early = t.finish("alice", &[]);
        p.target(
            early.refused() && early.says("have not handed over") && early.says("bob"),
            format!("the switch waits for bob: {}", early.summary()),
        );
        p.target(
            t.m("alice").vault() == before,
            "the refused switch writes nothing",
        );
        Ok(())
    });
}

/// M3: the handover statement's encoding and signatures, one post-quantum
/// key per legacy key, and `--replace`.
#[test]
fn row_pq_m3_handover_statement() {
    check("PQ-M3", |p| {
        let t = Team::new(&["alice", "bob"])?;
        p.reached();
        let first = t.hand_over_and_push("alice");
        p.target(first.ok, format!("alice hands over: {}", first.summary()));
        t.w.pull("bob")?;
        let alices = t.pq_file("alice").display().to_string();
        let taken = driver::murk(
            t.m("bob"),
            &["circle", "migrate", "--to-key", &alices, "--yes"],
        );
        p.target(
            taken.refused() && taken.says("already alice's post-quantum key"),
            format!(
                "bob cannot hand over to alice's new key: {}",
                taken.summary()
            ),
        );
        let other = t.w.root.path().join("keys").join("alice-second.key");
        let other = other.display().to_string();
        let replace = driver::murk(
            t.m("alice"),
            &["circle", "migrate", "--to-key", &other, "--yes"],
        );
        p.target(
            replace.refused() && replace.says("--replace"),
            format!("a second handover needs --replace: {}", replace.summary()),
        );
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        let v = t.vault("alice")?;
        let id = v.vault_id().ok_or("the 4.0 vault has an id")?;
        let list = handovers(&v);
        p.target(
            list.len() == 2,
            format!("`migrated` holds 2 statements, not {}", list.len()),
        );
        for (statement, old_sig, new_sig) in &list {
            let Some(s) = parse_statement(statement) else {
                p.target(false, "a statement parses by the encoding of M3");
                continue;
            };
            let who = t
                .legacy
                .iter()
                .find(|(_, k)| k.pubkey == s.old_recipient)
                .map(|(n, _)| n.clone())
                .unwrap_or_default();
            p.target(
                !who.is_empty(),
                format!("{} is a member's legacy key", s.old_recipient),
            );
            p.target(
                s.vault_id == id,
                format!("{who}'s statement names the vault id"),
            );
            p.target(
                s.scheme == "ed25519-mldsa44.v1",
                format!("{who}'s scheme is ed25519-mldsa44.v1"),
            );
            if who.is_empty() {
                continue;
            }
            let pq = t.pq(&who);
            p.target(
                s.new_recipient == pq.recipient_str() && s.new_vk == pq.verifying_key(),
                format!("{who}'s statement names their post-quantum key and its verifying key"),
            );
            p.target(
                keys::verify(&s.new_vk, HANDOVER, statement, new_sig),
                format!("{who}'s new key signed the statement with context {HANDOVER}"),
            );
            p.target(
                !keys::verify(&s.new_vk, keys::CTX_VAULT, statement, new_sig),
                format!("{who}'s new signature does not verify as a vault signature"),
            );
            let old_vk = vault4::b64(&s.old_vk);
            p.target(
                t.legacy[&who].verifying_key_b64().as_deref() == Some(old_vk.as_str()),
                format!("{who}'s statement carries the Ed25519 key of their legacy key"),
            );
            p.target(
                murk_cli::signing::verify(&old_vk, &vault4::b64(old_sig), statement),
                format!("{who}'s legacy key signed the statement"),
            );
        }
        Ok(())
    });
}

/// M4: a group is staged by its member once its members handed over, a
/// staging goes stale when the group changes, and the switch refuses a stale
/// one.
#[test]
fn row_pq_m4_staging() {
    check("PQ-M4", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        driver::murk(t.m("alice"), &["group", "create", "prod"]).need("alice creates prod")?;
        driver::murk(t.m("alice"), &["group", "add", "prod", "--member", "bob"])
            .need("alice adds bob to prod")?;
        driver::add(t.m("alice"), "P1", "one", Some("prod")).need("alice adds P1 to prod")?;
        t.w.commit_push("alice", "prod")?;
        for who in ["bob", "carol"] {
            t.w.pull(who)?;
            driver::load(t.m(who)).need(&format!("{who} loads prod"))?;
        }
        p.reached();
        for who in ["alice", "bob"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
        }
        t.w.pull("alice")?;
        let changed = driver::add(t.m("alice"), "P1", "two", Some("prod"));
        p.require(
            changed.ok,
            format!("alice changes P1 in 3.x: {}", changed.summary()),
        )?;
        t.w.commit_push("alice", "P1 two")?;
        let carol = t.hand_over_and_push("carol");
        p.target(carol.ok, format!("carol hands over: {}", carol.summary()));
        t.w.pull("carol")?;
        let stale = t.finish("carol", &[]);
        p.target(
            stale.refused() && stale.says("group prod"),
            format!(
                "the switch refuses prod's stale staging: {}",
                stale.summary()
            ),
        );
        let restage = t.hand_over_and_push("bob");
        p.target(
            restage.ok,
            format!("bob stages prod again: {}", restage.summary()),
        );
        t.w.pull("carol")?;
        let done = t.finish("carol", &[]);
        p.target(
            done.ok,
            format!(
                "carol, outside prod, switches the vault: {}",
                done.summary()
            ),
        );
        if !done.ok {
            return Ok(());
        }
        t.w.commit_push("carol", "switch")?;
        let v = t.vault("carol")?;
        let by = v
            .json
            .at(&["migrated", "groups", "prod", "by"])
            .and_then(|b| b.as_str())
            .map(str::to_string);
        p.target(
            by.as_deref() == Some(t.legacy["bob"].pubkey.as_str()),
            "`migrated` names bob, a member of prod, as its stager",
        );
        let pq_carol = t.pq("carol");
        p.target(
            v.audience_key(&Aud::Group("prod".into()), &pq_carol)
                .is_none(),
            "carol's new key cannot open prod",
        );
        t.use_pq("alice");
        t.w.pull("alice")?;
        let read = driver::load(t.m("alice"));
        p.target(
            read.values().get("P1").map(String::as_str) == Some("two"),
            format!(
                "alice reads P1's latest value in the 4.0 vault: {}",
                read.summary()
            ),
        );
        Ok(())
    });
}

/// M5: the switch waits for every member, carries private values its owner
/// staged, drops grants and is signed by the switcher's new key.
#[test]
fn row_pq_m5_switch() {
    check("PQ-M5", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        driver::add(t.m("alice"), "K", "shared", None).need("alice adds K")?;
        t.w.commit_push("alice", "K")?;
        t.w.pull("bob")?;
        driver::add(t.m("bob"), "K", "bob-own", Some("me")).need("bob adds his own K")?;
        t.w.commit_push("bob", "bob's K")?;
        p.reached();
        for who in ["alice", "carol"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
        }
        t.w.pull("alice")?;
        let before = t.m("alice").vault();
        let early = t.finish("alice", &[]);
        p.target(
            early.refused() && early.says("bob") && early.says("have not handed over"),
            format!("the switch names bob: {}", early.summary()),
        );
        p.target(
            t.m("alice").vault() == before,
            "the refused switch writes nothing",
        );
        let bob = t.hand_over_and_push("bob");
        p.target(
            bob.ok,
            format!(
                "bob hands over and stages his private value: {}",
                bob.summary()
            ),
        );
        t.w.pull("alice")?;
        let done = t.finish("alice", &[]);
        p.target(done.ok, format!("alice switches: {}", done.summary()));
        if !done.ok {
            return Ok(());
        }
        t.w.commit_push("alice", "switch")?;
        let v = t.vault("alice")?;
        let want: std::collections::BTreeSet<String> = ["alice", "bob", "carol"]
            .iter()
            .map(|n| t.pq(n).recipient_str())
            .collect();
        let got: std::collections::BTreeSet<String> = v.recipients().into_iter().collect();
        p.target(got == want, "the recipients are exactly the three new keys");
        p.target(
            v.sig().map(|(s, _, _)| s) == Some(t.pq("alice").recipient_fp().to_string()),
            "the switch is signed by alice's new key",
        );
        p.target(
            v.json.get("agents").is_none(),
            "the switch carries no agent grant",
        );
        p.target(
            v.json.get("migrated").is_some(),
            "the switch has `migrated`",
        );
        t.use_pq("bob");
        t.w.pull("bob")?;
        let read = driver::load(t.m("bob"));
        p.target(
            read.values().get("K").map(String::as_str) == Some("bob-own"),
            format!("bob reads his own K: {}", read.summary()),
        );
        Ok(())
    });
}

/// M6: a machine with 3.x records takes the switch without a review, and
/// each new key gets exactly its legacy key's standing.
#[test]
fn row_pq_m6_continuity() {
    check("PQ-M6", |p| {
        let mut t = Team::new(&["alice", "bob", "carol"])?;
        p.reached();
        if !t.move_all(p, &["alice", "bob", "carol"], "alice") {
            return Ok(());
        }
        t.use_pq("carol");
        t.w.pull("carol")?;
        let loaded = driver::load(t.m("carol"));
        p.target(
            loaded.ok,
            format!(
                "carol's machine takes the switch with no review: {}",
                loaded.summary()
            ),
        );
        let Some(records) = driver::pq_json(t.m("carol")) else {
            p.target(false, "carol's machine has a post-quantum trust file");
            return Ok(());
        };
        let trusted: Vec<String> = records["trusted"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        for who in ["alice", "bob", "carol"] {
            let fp = t.pq(who).recipient_fp().to_string();
            p.target(
                trusted.contains(&fp),
                format!("{who}'s new key is trusted on carol's machine"),
            );
        }
        let added_by = |who: &str| {
            let fp = t.pq(who).recipient_fp().to_string();
            records["pairs"]
                .as_array()
                .and_then(|a| a.iter().find(|e| e["recipient"] == fp.as_str()))
                .map(|e| e["added_by"].as_str().map(str::to_string))
        };
        p.target(
            added_by("alice") == Some(None),
            "alice's pair is independent on carol's machine, as her legacy entry was",
        );
        p.target(
            added_by("bob") == Some(Some(t.pq("alice").recipient_fp().to_string())),
            "bob's pair is held on alice's new key's word, as his legacy entry was on alice's",
        );
        p.target(
            !records["migration"].is_null(),
            "carol's trust file records the move",
        );
        Ok(())
    });
}

/// M7: a switch whose value differs from its base is refused by a member
/// who opens it, and records nothing.
#[test]
fn row_pq_m7_keys_only() {
    check("PQ-M7", |p| {
        let t = Team::new(&["alice", "bob"])?;
        driver::add(t.m("alice"), "DB", "postgres://one", None).need("alice adds DB")?;
        t.w.commit_push("alice", "DB")?;
        t.w.pull("bob")?;
        driver::load(t.m("bob")).need("bob loads DB")?;
        p.reached();
        for round in ["hands over", "stages"] {
            for who in ["alice", "bob"] {
                let ran = t.hand_over_and_push(who);
                p.target(ran.ok, format!("{who} {round}: {}", ran.summary()));
            }
        }
        t.w.pull("alice")?;
        let done = t.finish("alice", &[]);
        p.target(done.ok, format!("alice switches: {}", done.summary()));
        if !done.ok {
            return Ok(());
        }
        // alice's own code changes DB in the switch itself and signs it.
        let mut v = t.vault("alice")?;
        let alice = t.pq("alice");
        let place = Place::Sealed(Aud::Shared, Slot::Secret("DB".into()));
        let (Some(key), Some((epoch, _)), Some(binding)) = (
            v.audience_key(&Aud::Shared, &alice),
            v.envelope(&Aud::Shared),
            v.binding_at(&place),
        ) else {
            p.target(false, "the switch has a shared envelope alice opens");
            return Ok(());
        };
        forge::set_place(
            &mut v,
            &place,
            &vault4::seal(&key, &epoch, &binding, b"postgres://evil"),
        )?;
        v.sign(&alice);
        t.w.publish("alice", &v.bytes(), "switch with another DB")?;
        t.w.pull("bob")?;
        let files = driver::trust_files(t.m("bob"));
        let mut bob = t.m("bob").clone();
        bob.key_file = t.pq_file("bob");
        let loaded = driver::load(&bob);
        p.target(
            loaded.refused() && loaded.says("a move changes keys only"),
            format!("bob's machine refuses the changed DB: {}", loaded.summary()),
        );
        p.target(
            !loaded.stdout.contains("postgres://evil"),
            "the refusal shows no value",
        );
        p.target(
            driver::trust_files(&bob) == files,
            "the refusal records nothing",
        );
        Ok(())
    });
}

/// M8: retired keys sign and read nothing in 4.0, are not recorded as
/// removed, and no handover is taken after the switch.
#[test]
fn row_pq_m8_retiring_keys() {
    check("PQ-M8", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        t.w.pull("bob")?;
        let old = driver::load(t.m("bob"));
        p.target(
            old.refused() && old.says("handed over to recipient") && old.says("MURK_KEY_FILE"),
            format!(
                "bob's legacy key is refused with a pointer to his new key: {}",
                old.summary()
            ),
        );
        let late = t.hand_over("bob");
        p.target(
            late.refused(),
            format!("no handover after the switch: {}", late.summary()),
        );
        t.use_pq("bob");
        driver::load(t.m("bob")).need("bob loads with his new key")?;
        let removed = driver::pq_json(t.m("bob"))
            .and_then(|r| r["removed"].as_array().map(Vec::len))
            .unwrap_or(usize::MAX);
        p.target(removed == 0, "no retired key is recorded as removed");
        let v = t.vault("bob")?;
        let legacy: Vec<&String> = t.legacy.values().map(|k| &k.pubkey).collect();
        p.target(
            v.recipients().iter().all(|r| !legacy.contains(&r)),
            "no legacy key is a recipient of the 4.0 vault",
        );
        Ok(())
    });
}

/// M9: a removed member's handover never carries into 4.0, on a stale
/// branch either, and a removal drops the member's statement.
#[test]
fn row_pq_m9_removals() {
    check("PQ-M9", |p| {
        let t = Team::new(&["alice", "bob", "carol"])?;
        p.reached();
        for who in ["alice", "bob", "carol"] {
            let ran = t.hand_over_and_push(who);
            p.target(ran.ok, format!("{who} hands over: {}", ran.summary()));
        }
        t.w.pull("bob")?;
        t.w.git("bob", &["push", "-q", "origin", "HEAD:stale"])?;
        t.w.pull("alice")?;
        driver::murk(t.m("alice"), &["circle", "revoke", "bob"])
            .need("alice revokes bob in 3.x")?;
        t.w.commit_push("alice", "revoke bob")?;
        t.w.pull("carol")?;
        driver::load(t.m("carol")).need("carol records bob's removal")?;
        let stale = t.finish("bob", &[]);
        p.note(format!(
            "bob's switch on the stale branch: {}",
            stale.summary()
        ));
        if stale.ok {
            t.w.git("bob", &["commit", "-qam", "stale switch"])?;
            t.w.git("bob", &["push", "-q", "origin", "HEAD:stale"])?;
        }
        t.w.fetch("carol")?;
        let main = t.w.head("carol")?;
        t.w.checkout("carol", "origin/stale")?;
        let mut carol = t.m("carol").clone();
        carol.key_file = t.pq_file("carol");
        let files = driver::trust_files(&carol);
        let refused = driver::load(&carol);
        p.target(
            stale.ok && refused.refused(),
            format!(
                "a switch that hands removed bob over is refused: {}",
                refused.summary()
            ),
        );
        p.target(
            driver::trust_files(&carol) == files,
            "the refusal records nothing",
        );
        t.w.checkout("carol", &main)?;
        t.w.pull("alice")?;
        let done = t.finish("alice", &[]);
        p.target(
            done.ok,
            format!("alice switches main without bob: {}", done.summary()),
        );
        if done.ok {
            let v = t.vault("alice")?;
            p.target(
                !v.recipients().contains(&t.pq("bob").recipient_str()),
                "bob's new key is not a recipient: the revoke dropped his statement",
            );
        }
        Ok(())
    });
}

/// M10: after the switch a 3.x branch neither loads nor merges, and a
/// second switch on another branch is refused.
#[test]
fn row_pq_m10_branches() {
    check("PQ-M10", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        p.reached();
        for round in ["hands over", "stages"] {
            for who in ["alice", "bob"] {
                let ran = t.hand_over_and_push(who);
                p.target(ran.ok, format!("{who} {round}: {}", ran.summary()));
            }
        }
        t.w.pull("bob")?;
        t.w.git("bob", &["push", "-q", "origin", "HEAD:side"])?;
        t.w.git("bob", &["push", "-q", "origin", "HEAD:other"])?;
        t.w.pull("alice")?;
        let done = t.finish("alice", &[]);
        p.target(done.ok, format!("alice switches main: {}", done.summary()));
        if !done.ok {
            return Ok(());
        }
        t.w.commit_push("alice", "switch")?;
        // bob switches `other` too.
        t.w.git("bob", &["checkout", "-q", "-B", "other", "origin/other"])?;
        let second = t.finish("bob", &[]);
        p.note(format!("bob's second switch: {}", second.summary()));
        if second.ok {
            t.w.commit("bob", "second switch")?;
            t.w.git("bob", &["push", "-q", "origin", "other"])?;
        }
        t.use_pq("alice");
        driver::load(t.m("alice")).need("alice records the switch")?;
        let head = t.w.head("alice")?;
        t.w.fetch("alice")?;
        t.w.checkout("alice", "origin/side")?;
        let side = driver::load(t.m("alice"));
        p.target(
            side.refused() && side.says("moved to post-quantum keys") && side.says("salvage"),
            format!("a 3.x branch is refused after the move: {}", side.summary()),
        );
        t.w.checkout("alice", "origin/other")?;
        let twice = driver::load(t.m("alice"));
        p.target(
            second.ok && twice.refused() && twice.says("twice"),
            format!("a second switch is refused: {}", twice.summary()),
        );
        t.w.checkout("alice", &head)?;
        t.w.git("alice", &["checkout", "-q", "-B", "main"])?;
        let merged = t.w.merge("alice", "origin/side");
        p.target(
            !merged.clean(),
            "a merge of the 3.x branch into the 4.0 branch is not clean",
        );
        p.target(
            Vault4::parse(&t.m("alice").vault()).is_ok_and(|v| v.is_pq()),
            "the working vault stays the 4.0 vault",
        );
        Ok(())
    });
}

/// M11: at a path pinned to a 3.x vault, a post-quantum vault of another
/// id needs `murk trust` at a terminal.
#[test]
fn row_pq_m11_other_id_at_a_3x_path() {
    check("PQ-M11", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        let alice = t.pq("alice");
        let other = Build::new(std::slice::from_ref(&alice))
            .shared("DB", "planted")
            .file(&alice);
        t.w.put("alice", &other.bytes())?;
        t.use_pq("alice");
        let files = driver::trust_files(t.m("alice"));
        p.reached();
        let taken = driver::trust(t.m("alice"));
        p.target(
            taken.refused() && taken.says("names 3.x vault"),
            format!(
                "`murk trust --yes` refuses another post-quantum vault at a 3.x path: {}",
                taken.summary()
            ),
        );
        let loaded = driver::load(t.m("alice"));
        p.target(loaded.refused(), "a load refuses it too");
        p.target(!loaded.stdout.contains("planted"), "and shows no value");
        p.target(
            driver::trust_files(t.m("alice")) == files,
            "nothing is recorded",
        );
        Ok(())
    });
}

/// M12: CI with legacy `MURK_TRUSTED_SIGNERS` entries is refused after the
/// switch, and a fresh machine's review shows the handovers.
#[test]
fn row_pq_m12_what_others_see() {
    check("PQ-M12", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        let entries: Vec<String> = ["alice", "bob"]
            .iter()
            .filter_map(|n| t.legacy[*n].trusted_signer_entry())
            .collect();
        t.w.machine("ci", "bob")?;
        let before = driver::murk_env(
            t.m("ci"),
            &["export", "--json"],
            &[
                ("MURK_TRUSTED_SIGNERS", &entries.join("\n")),
                (
                    "MURK_KEY_FILE",
                    &legacy_path(&t.w, "bob").display().to_string(),
                ),
            ],
        );
        p.require(
            before.ok,
            format!(
                "CI loads the 3.x vault under legacy entries: {}",
                before.summary()
            ),
        )?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        t.w.pull("ci")?;
        let after = driver::murk_env(
            t.m("ci"),
            &["export", "--json"],
            &[("MURK_TRUSTED_SIGNERS", &entries.join("\n"))],
        );
        p.target(
            after.refused()
                && after.says("names no post-quantum signer")
                && after.says("pair entries"),
            format!(
                "CI with legacy entries is refused after the move: {}",
                after.summary()
            ),
        );
        p.target(
            driver::trust_files(t.m("ci")).is_empty(),
            "the CI load writes nothing",
        );
        t.w.machine("fresh", "bob")?;
        let review = driver::trust(t.m("fresh"));
        p.target(
            review.ok && review.says(&t.legacy["alice"].pubkey),
            format!(
                "a fresh machine's review shows alice's legacy key in the handovers: {}",
                review.summary()
            ),
        );
        Ok(())
    });
}

/// M13: a switch stopped before its rename leaves the 3.x state; one
/// stopped after it leaves a 4.0 vault that the next load records.
#[test]
fn row_pq_m13_stops() {
    const ID: &str = "PQ-M13";
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            ID,
            "needs test-hooks (the stop hook, to stop the switch at each step)",
        );
        return;
    }
    check(ID, |p| {
        let mut worlds = Vec::new();
        for _ in 0..2 {
            let t = Team::new(&["alice", "bob"])?;
            worlds.push(t);
        }
        p.reached();
        for (t, point) in worlds.iter_mut().zip(["migrate-before-rename", "rename"]) {
            for round in ["hands over", "stages"] {
                for who in ["alice", "bob"] {
                    let ran = t.hand_over_and_push(who);
                    p.target(ran.ok, format!("{point}: {who} {round}: {}", ran.summary()));
                }
            }
            t.w.pull("alice")?;
            let base = t.m("alice").vault();
            let file = t.pq_file("alice").display().to_string();
            let stopped = driver::murk_env(
                t.m("alice"),
                &["circle", "migrate", "--finish", "--to-key", &file, "--yes"],
                &[(driver::STOP_VAR, point)],
            );
            p.target(
                stopped.stopped(),
                format!("the switch stops at {point}: {}", stopped.summary()),
            );
            p.target(
                !t.has_pq_records("alice"),
                format!("{point}: no post-quantum trust file yet"),
            );
            if point == "migrate-before-rename" {
                p.target(
                    t.m("alice").vault() == base,
                    "before the rename the 3.x vault is unchanged",
                );
                p.target(
                    driver::load(t.m("alice")).ok,
                    "and still loads with the legacy key",
                );
            } else {
                p.target(
                    Vault4::parse(&t.m("alice").vault()).is_ok_and(|v| v.is_pq()),
                    "after the rename the path holds the 4.0 vault",
                );
                t.use_pq("alice");
                let next = driver::load(t.m("alice"));
                p.target(
                    next.ok,
                    format!(
                        "the next load runs the migration judgement: {}",
                        next.summary()
                    ),
                );
                p.target(t.has_pq_records("alice"), "and records the move");
            }
        }
        Ok(())
    });
}

/// M14: a switch whose base this machine cannot find needs `murk trust` at
/// a terminal.
#[test]
fn row_pq_m14_review() {
    check("PQ-M14", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        p.reached();
        for round in ["hands over", "stages"] {
            for who in ["alice", "bob"] {
                let ran = t.hand_over_and_push(who);
                p.target(ran.ok, format!("{who} {round}: {}", ran.summary()));
            }
        }
        t.w.pull("alice")?;
        let done = t.finish("alice", &[]);
        p.target(done.ok, format!("alice switches: {}", done.summary()));
        if !done.ok {
            return Ok(());
        }
        // The switch is published on a branch with no 3.x history.
        t.w.git("alice", &["checkout", "-q", "--orphan", "moved"])?;
        t.w.commit("alice", "moved")?;
        t.w.git("alice", &["push", "-q", "origin", "moved"])?;
        t.use_pq("bob");
        t.w.fetch("bob")?;
        t.w.git("bob", &["checkout", "-q", "-B", "moved", "origin/moved"])?;
        let files = driver::trust_files(t.m("bob"));
        let load = driver::load(t.m("bob"));
        p.target(
            load.refused() && load.says("cannot judge"),
            format!("bob's machine cannot find the base: {}", load.summary()),
        );
        let yes = driver::trust(t.m("bob"));
        p.target(
            yes.refused(),
            format!("`murk trust --yes` does not take it: {}", yes.summary()),
        );
        p.target(
            driver::trust_files(t.m("bob")) == files,
            "the refusals record nothing",
        );
        let review = driver::trust_interactive(t.m("bob"), false);
        p.target(
            review.ok,
            format!("`murk trust` at a terminal takes it: {}", review.summary()),
        );
        p.target(driver::load(t.m("bob")).ok, "and the vault then loads");
        Ok(())
    });
}

/// M15: the switch marks every carried value as owed a rotation, and only
/// a rotation clears it.
#[test]
fn row_pq_m15_history_exposed() {
    check("PQ-M15", |p| {
        let mut t = Team::new(&["alice", "bob"])?;
        for k in ["DB", "API"] {
            driver::add(t.m("alice"), k, "v", None).need(&format!("alice adds {k}"))?;
        }
        t.w.commit_push("alice", "values")?;
        p.reached();
        if !t.move_all(p, &["alice", "bob"], "alice") {
            return Ok(());
        }
        let v = t.vault("alice")?;
        for k in ["DB", "API"] {
            p.target(
                v.revoked_at(k).is_some(),
                format!("{k} is owed a rotation after the move"),
            );
        }
        t.use_pq("alice");
        let doctor = driver::doctor(t.m("alice"));
        p.target(
            doctor.says("DB"),
            format!("`murk doctor` reports DB: {}", doctor.summary()),
        );
        driver::add(t.m("alice"), "DB", "w", None).need("alice writes DB again")?;
        p.target(
            t.vault("alice")?.revoked_at("DB").is_some(),
            "a plain write does not clear the mark",
        );
        driver::add_rotated(t.m("alice"), "DB", "x").need("alice rotates DB")?;
        let after = t.vault("alice")?;
        p.target(
            after.revoked_at("DB").is_none(),
            "`murk add --rotated` clears DB's mark",
        );
        p.target(after.revoked_at("API").is_some(), "API stays owed");
        Ok(())
    });
}
