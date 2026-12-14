// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Post-quantum (4.0) loads and saves against this machine's trust records
//! and the environment: `MURK_EXPECTED_VAULT`, `MURK_TRUSTED_SIGNERS`,
//! rollback outside git, the counter-jump limit and forks, `murk trust`
//! after a lost trust file, grant pruning on save, `murk rm` and other
//! members' overrides, `murk get` on a terminal, and the strict reader's
//! cost. Each test is a refusal or a behaviour the first 4.0 build lacked.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use assert_fs::TempDir;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use murk_cli::pq::MemberSeed;
use murk_cli::vault4::format::{self, AgentRecord, Envelope, GrantRecord, Vault4};
use murk_cli::vault4::seal::{self, Aud, AudienceKey, FORMAT_DIRECT, Slot};
use murk_cli::vault4::{self as v4, Member};

mod common;
use common::{murk, murk_bin};

const VAULT: &str = "pq.murk";

fn unb64(s: &str) -> Vec<u8> {
    STANDARD.decode(s).unwrap()
}

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run(dir: &Path, key: &str, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Out {
    let mut cmd = murk(dir, key);
    cmd.args(args).args(["--vault", VAULT]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let o = cmd.write_stdin(stdin.to_string()).output().unwrap();
    Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

fn export(dir: &Path, key: &str, env: &[(&str, &str)]) -> Out {
    run(dir, key, &["export", "--json"], env, "")
}

fn add(dir: &Path, key: &str, name: &str, value: &str) {
    let o = run(dir, key, &["add", name], &[], &format!("{value}\n"));
    assert!(o.ok, "add {name}: {}", o.stderr);
}

/// A one-member vault made by `murk init --pq`, with `DB` set.
fn vault(dir: &Path) -> (String, Member) {
    let seed = MemberSeed::from_bytes([41; 32]);
    let key = seed.identity_string().to_string();
    let o = run(dir, &key, &["init", "--pq"], &[], "alice\n");
    assert!(o.ok, "init: {}", o.stderr);
    add(dir, &key, "DB", "db-1");
    (key, Member::new(seed))
}

fn read_vault(dir: &Path) -> Vault4 {
    format::parse(&fs::read(dir.join(VAULT)).unwrap()).unwrap()
}

/// Sign `v` as `me` and put it at the vault path.
fn publish(dir: &Path, mut v: Vault4, me: &Member) -> Vec<u8> {
    v.sign(&me.recipient_fp(), &me.seed.signing_key()).unwrap();
    let bytes = v.to_bytes();
    fs::write(dir.join(VAULT), &bytes).unwrap();
    bytes
}

/// The trust files in `dir`'s home, by name, with their bytes.
fn trust_files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let pins = dir.join(".config/murk/signer-pins");
    let Ok(entries) = fs::read_dir(&pins) else {
        return BTreeMap::new();
    };
    entries
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .map(|p| {
            let b = fs::read(&p).unwrap();
            (p, b)
        })
        .collect()
}

fn pq_json(dir: &Path) -> PathBuf {
    trust_files(dir)
        .into_keys()
        .find(|p| {
            let n = p.to_string_lossy();
            let n = n.rsplit(['/', '\\']).next().unwrap_or_default();
            n.starts_with("pq-") && n.ends_with(".json")
        })
        .expect("a trust file")
}

fn shared_key(v: &Vault4, me: &Member, members: BTreeSet<[u8; 32]>) -> AudienceKey {
    AudienceKey::unwrap(
        &me.seed.identity(),
        &v.vault_id(),
        Aud::Shared,
        seal::unhex16(&v.body.envelopes.shared.epoch).unwrap(),
        &unb64(&v.body.envelopes.shared.wrap),
        members,
    )
    .unwrap()
    .unwrap()
}

/// Add `other` as a member of `v`: a fresh shared key for both, the meta
/// and every shared value sealed again under it. Returns the new key.
fn add_member(v: &mut Vault4, me: &Member, other: &Member) -> AudienceKey {
    let id = v.vault_id();
    let old = shared_key(v, me, BTreeSet::from([me.fp]));
    let both = BTreeSet::from([me.fp, other.fp]);
    let new = AudienceKey::generate(Aud::Shared, both, &me.fp).unwrap();
    v.body.recipients.push(other.recipient.to_string());
    v.body.envelopes.shared = Envelope {
        epoch: seal::hex(new.epoch()),
        wrap: STANDARD.encode(
            new.wrap(
                &id,
                &[me.recipient.clone(), other.recipient.clone()],
                &me.fp,
            )
            .unwrap(),
        ),
    };
    let meta = old.open(&id, &Slot::Meta, &unb64(&v.body.meta)).unwrap();
    v.body.meta = STANDARD.encode(new.seal(&id, &Slot::Meta, &meta));
    for (name, e) in &mut v.body.secrets {
        if !e.shared.is_empty() {
            let plain = old
                .open(&id, &Slot::Secret(name), &unb64(&e.shared))
                .unwrap();
            e.shared = STANDARD.encode(new.seal(&id, &Slot::Secret(name), &plain));
        }
    }
    v.body.generation += 1;
    new
}

fn direct(to: &Member, id: &[u8; 16], slot: &Slot<'_>, value: &[u8]) -> String {
    let b = seal::binding(FORMAT_DIRECT, id, &Aud::Private(to.fp), None, slot);
    STANDARD.encode(seal::direct_seal(&to.recipient, &b, value).unwrap())
}

// ── High 1: MURK_EXPECTED_VAULT ──

#[test]
fn murk_expected_vault_holds_for_every_load_and_save() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (key, _) = vault(dir);
    let v = read_vault(dir);
    let id = v.body.vault_id.clone();
    let g = v.body.generation;
    let right = format!("{id}:{g}");
    assert!(export(dir, &key, &[("MURK_EXPECTED_VAULT", &right)]).ok);
    let other_id = format!("{}:0", "ab".repeat(16));
    let floor = format!("{id}:{}", g + 1);
    for (value, says) in [
        (other_id.as_str(), "is not the vault"),
        (floor.as_str(), "is older than"),
        ("", "MURK_EXPECTED_VAULT"),
        ("nonsense", "MURK_EXPECTED_VAULT"),
    ] {
        let before = fs::read(dir.join(VAULT)).unwrap();
        let o = export(dir, &key, &[("MURK_EXPECTED_VAULT", value)]);
        assert!(!o.ok, "{value:?}: loaded");
        assert!(o.stderr.contains(says), "{value:?}: {}", o.stderr);
        assert!(o.stdout.is_empty(), "{value:?}: a value was printed");
        let o = run(
            dir,
            &key,
            &["add", "X"],
            &[("MURK_EXPECTED_VAULT", value)],
            "x\n",
        );
        assert!(!o.ok, "{value:?}: saved");
        assert_eq!(fs::read(dir.join(VAULT)).unwrap(), before);
    }
}

// ── High 2: MURK_TRUSTED_SIGNERS ──

/// Under `MURK_TRUSTED_SIGNERS` the variable names the signers of a 4.0
/// vault by pair entry, and a load under it records no trust fact. Another
/// signer fingerprint for the signer, a signer it does not name and an entry
/// that is not a pair entry are refused, by a load and a save, and change
/// nothing.
#[test]
fn murk_trusted_signers_names_the_signers_of_a_4_0_vault() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (key, me) = vault(dir);
    let before = fs::read(dir.join(VAULT)).unwrap();
    let files = trust_files(dir);
    let other = Member::new(MemberSeed::from_bytes([44; 32]));
    let wrong_signer = format!("pq {} {}", me.recipient_fp(), other.signer_fp());
    for value in [wrong_signer, other.pair_entry(), "garbage".to_string()] {
        let env = [("MURK_TRUSTED_SIGNERS", value.as_str())];
        let o = export(dir, &key, &env);
        assert!(!o.ok, "{value:?}: loaded");
        assert!(o.stdout.is_empty());
        let o = run(dir, &key, &["add", "X"], &env, "x\n");
        assert!(!o.ok, "{value:?}: saved");
        assert_eq!(fs::read(dir.join(VAULT)).unwrap(), before);
        assert_eq!(trust_files(dir), files, "trust facts recorded");
    }
    let entry = me.pair_entry();
    let o = export(dir, &key, &[("MURK_TRUSTED_SIGNERS", entry.as_str())]);
    assert!(o.ok, "{}", o.stderr);
    assert_eq!(
        trust_files(dir),
        files,
        "a load under the variable records nothing"
    );
    assert!(export(dir, &key, &[]).ok);
}

/// `murk init --pq` and `murk trust` are not loads: they make this
/// machine's own trust decision with `MURK_TRUSTED_SIGNERS` set, even to a
/// pair that would refuse a load, and record it.
#[test]
fn init_and_trust_record_their_own_decision_under_murk_trusted_signers() {
    let other = Member::new(MemberSeed::from_bytes([44; 32])).pair_entry();
    let env = [("MURK_TRUSTED_SIGNERS", other.as_str())];

    let made = TempDir::new().unwrap();
    let made = made.path();
    let key = MemberSeed::from_bytes([41; 32])
        .identity_string()
        .to_string();
    let o = run(made, &key, &["init", "--pq"], &env, "alice\n");
    assert!(o.ok, "init: {}", o.stderr);
    assert!(
        trust_files(made).keys().any(|p| {
            let n = p.to_string_lossy();
            let n = n.rsplit(['/', '\\']).next().unwrap_or_default();
            n.starts_with("pq-") && n.ends_with(".json")
        }),
        "murk init --pq records the new vault"
    );
    assert!(export(made, &key, &[]).ok);

    // Another machine of alice's, with no trust records.
    let fresh = TempDir::new().unwrap();
    let fresh = fresh.path();
    fs::copy(made.join(VAULT), fresh.join(VAULT)).unwrap();
    assert!(
        !export(fresh, &key, &env).ok,
        "control: a load under the variable refuses"
    );
    let o = run(fresh, &key, &["trust", "--yes"], &env, "");
    assert!(o.ok, "trust: {}", o.stderr);
    assert!(
        trust_files(fresh).keys().any(|p| {
            let n = p.to_string_lossy();
            let n = n.rsplit(['/', '\\']).next().unwrap_or_default();
            n.starts_with("pq-") && n.ends_with(".json")
        }),
        "murk trust records its decision"
    );
    assert!(
        export(fresh, &key, &[]).ok,
        "the vault loads after murk trust"
    );
}

/// A `MURK_TRUSTED_SIGNERS` value that is not of the variable's form
/// refuses `murk trust`, as in 3.0, and nothing is recorded.
#[test]
fn murk_trust_refuses_an_invalid_murk_trusted_signers() {
    let made = TempDir::new().unwrap();
    let made = made.path();
    let (key, _) = vault(made);
    let fresh = TempDir::new().unwrap();
    let fresh = fresh.path();
    fs::copy(made.join(VAULT), fresh.join(VAULT)).unwrap();
    let o = run(
        fresh,
        &key,
        &["trust", "--yes"],
        &[("MURK_TRUSTED_SIGNERS", "garbage")],
        "",
    );
    assert!(!o.ok, "murk trust accepted an invalid variable");
    assert!(o.stderr.contains("MURK_TRUSTED_SIGNERS"), "{}", o.stderr);
    assert!(trust_files(fresh).is_empty(), "nothing is recorded");
}

/// The pin locks and lock files in `dir`'s pin directory.
#[cfg(unix)]
fn lock_files(dir: &Path) -> Vec<PathBuf> {
    let pins = dir.join(".config/murk/signer-pins");
    let Ok(entries) = fs::read_dir(&pins) else {
        return Vec::new();
    };
    entries
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "lock"))
        .collect()
}

/// The loads that 3.0 judges without its pin lock stay lock-free in a 4.0
/// vault: a machine with no trust records under `MURK_TRUSTED_SIGNERS` (a
/// CI runner), `MURK_NO_SIGNER_PIN`, and a read-only pin directory. Each
/// loads, and none leaves a lock file.
#[cfg(unix)]
#[test]
fn lock_free_load_modes_take_no_pin_lock_and_still_load() {
    use std::os::unix::fs::PermissionsExt;

    let made = TempDir::new().unwrap();
    let made = made.path();
    let (key, me) = vault(made);

    let ci = TempDir::new().unwrap();
    let ci = ci.path();
    fs::copy(made.join(VAULT), ci.join(VAULT)).unwrap();
    let entry = me.pair_entry();
    let o = export(ci, &key, &[("MURK_TRUSTED_SIGNERS", entry.as_str())]);
    assert!(o.ok, "CI load: {}", o.stderr);
    assert!(!o.stdout.is_empty());
    assert!(lock_files(ci).is_empty(), "the CI load took a pin lock");
    assert!(trust_files(ci).is_empty(), "the CI load wrote trust files");

    for lock in lock_files(made) {
        fs::remove_file(lock).unwrap();
    }
    let o = export(made, &key, &[("MURK_NO_SIGNER_PIN", "1")]);
    assert!(o.ok, "MURK_NO_SIGNER_PIN load: {}", o.stderr);
    assert!(
        lock_files(made).is_empty(),
        "a load under MURK_NO_SIGNER_PIN took a pin lock"
    );

    let pins = made.join(".config/murk/signer-pins");
    let mode = fs::metadata(&pins).unwrap().permissions().mode();
    fs::set_permissions(&pins, fs::Permissions::from_mode(0o555)).unwrap();
    let o = export(made, &key, &[]);
    let locks = lock_files(made);
    fs::set_permissions(&pins, fs::Permissions::from_mode(mode)).unwrap();
    assert!(o.ok, "read-only pin directory load: {}", o.stderr);
    assert!(
        locks.is_empty(),
        "a load with a read-only pin directory took a pin lock"
    );

    // Control: a load with writable records takes the pin lock.
    assert!(export(made, &key, &[]).ok);
    assert!(!lock_files(made).is_empty(), "control: no pin lock taken");
}

// ── High 3 and M1: rollback outside git, counter jump, forks ──

#[test]
fn outside_git_the_overall_mark_counter_and_fork_apply() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (key, me) = vault(dir);
    let older = fs::read(dir.join(VAULT)).unwrap();
    add(dir, &key, "DB", "db-2");
    assert!(export(dir, &key, &[]).ok);
    let current = fs::read(dir.join(VAULT)).unwrap();

    // An own-signed older revision put back.
    fs::write(dir.join(VAULT), &older).unwrap();
    let o = export(dir, &key, &[]);
    assert!(!o.ok && o.stderr.contains("rolled back"), "{}", o.stderr);
    assert!(o.stdout.is_empty());

    // A counter far above the mark.
    let mut v = format::parse(&current).unwrap();
    v.body.generation += 1_000_001;
    publish(dir, v, &me);
    let o = export(dir, &key, &[]);
    assert!(
        !o.ok && o.stderr.contains("more than 1000000 above"),
        "{}",
        o.stderr
    );

    // Another vault at the generation accepted at the mark.
    let mut v = format::parse(&current).unwrap();
    v.body.schema.get_mut("DB").unwrap().description = "forked".into();
    publish(dir, v, &me);
    let o = export(dir, &key, &[]);
    assert!(!o.ok && o.stderr.contains("fork"), "{}", o.stderr);

    fs::write(dir.join(VAULT), &current).unwrap();
    assert!(export(dir, &key, &[]).ok);
}

/// A load on a branch never accepted here gives it no mark: only an own
/// save does.
#[test]
fn a_load_never_gives_a_branch_its_first_mark() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let git = |args: &[&str]| {
        let o = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("HOME", dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?}");
    };
    git(&["init", "-q", "-b", "main"]);
    let (key, _) = vault(dir);
    git(&["checkout", "-q", "-b", "feature"]);
    assert!(export(dir, &key, &[]).ok);
    let records: serde_json::Value =
        serde_json::from_slice(&fs::read(pq_json(dir)).unwrap()).unwrap();
    assert!(records["branches"].get("main").is_some());
    assert!(records["branches"].get("feature").is_none(), "{records}");
    add(dir, &key, "DB", "db-2");
    let records: serde_json::Value =
        serde_json::from_slice(&fs::read(pq_json(dir)).unwrap()).unwrap();
    assert!(records["branches"].get("feature").is_some());
}

// ── M4: murk trust after a lost trust file, and on a fresh machine ──

#[test]
fn murk_trust_recovers_a_lost_trust_file_and_trusts_on_a_fresh_machine() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (key, _) = vault(dir);
    fs::remove_file(pq_json(dir)).unwrap();
    let o = export(dir, &key, &[]);
    assert!(!o.ok && o.stderr.contains("murk trust"), "{}", o.stderr);
    let o = run(dir, &key, &["trust", "--yes"], &[], "");
    assert!(o.ok, "{}", o.stderr);
    assert!(o.stderr.contains("are lost"), "{}", o.stderr);
    let o = export(dir, &key, &[]);
    assert!(o.ok && o.stdout.contains("db-1"), "{}", o.stderr);

    // Both files gone: a fresh machine. `murk trust` asks, and as for 3.x
    // only a terminal answers: piped stdin is refused and writes nothing.
    let pins = dir.join(".config/murk/signer-pins");
    fs::remove_dir_all(&pins).unwrap();
    let o = run(dir, &key, &["trust"], &[], "y\n");
    assert!(!o.ok);
    assert!(o.stderr.contains("needs confirmation"), "{}", o.stderr);
    assert!(trust_files(dir).keys().all(|p| !{
        let n = p.to_string_lossy();
        let n = n.rsplit(['/', '\\']).next().unwrap_or_default();
        n.starts_with("pq-") && n.ends_with(".json")
    }));
    let o = run(dir, &key, &["trust", "--yes"], &[], "");
    assert!(o.ok, "{}", o.stderr);
    assert!(o.stderr.contains("recipient SHA256:") && o.stderr.contains("signer    SHA256:"));
    add(dir, &key, "DB", "db-2");
}

// ── M5: grant pruning on save ──

#[test]
fn a_save_prunes_expired_grants_and_narrows_scopes() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (key, me) = vault(dir);
    let expired = Member::new(MemberSeed::from_bytes([42; 32]));
    let narrowed = Member::new(MemberSeed::from_bytes([43; 32]));
    let mut v = read_vault(dir);
    let id = v.vault_id();
    let shared = shared_key(&v, &me, BTreeSet::from([me.fp]));
    let mut meta =
        format::parse_meta(&shared.open(&id, &Slot::Meta, &unb64(&v.body.meta)).unwrap()).unwrap();
    // GONE has a schema entry but no shared value.
    v.body.schema.insert("GONE".into(), Default::default());
    for (name, g, expires, scope) in [
        ("old", &expired, "2020-01-01T00:00:00Z", vec!["DB"]),
        ("ci", &narrowed, "2099-01-01T00:00:00Z", vec!["DB", "GONE"]),
    ] {
        let record = GrantRecord {
            pubkey: g.recipient_fp().to_string(),
            scope: scope.iter().map(|s| (*s).to_string()).collect(),
            issued_at: "2019-01-01T00:00:00Z".into(),
            expires_at: expires.into(),
            issuer: me.recipient_fp().to_string(),
            anchors: vec![me.pair_entry()],
        };
        let rec = serde_json::to_vec(&AgentRecord {
            name: name.into(),
            grant: record.clone(),
        })
        .unwrap();
        v.body.recipients.push(g.recipient.to_string());
        v.body.agents.insert(
            g.recipient_fp().to_string(),
            direct(g, &id, &Slot::GrantRecord, &rec),
        );
        v.body.secrets.get_mut("DB").unwrap().private.insert(
            g.recipient_fp().to_string(),
            direct(g, &id, &Slot::Secret("DB"), b"db-1"),
        );
        meta.grants.insert(name.into(), record);
    }
    v.body.meta =
        STANDARD.encode(shared.seal(&id, &Slot::Meta, &serde_json::to_vec(&meta).unwrap()));
    v.body.generation += 1;
    publish(dir, v, &me);
    assert!(export(dir, &key, &[]).ok, "the vault with grants loads");

    add(dir, &key, "OTHER", "o");
    let v = read_vault(dir);
    let meta =
        format::parse_meta(&shared.open(&id, &Slot::Meta, &unb64(&v.body.meta)).unwrap()).unwrap();
    let gone = expired.recipient_fp().to_string();
    assert!(!meta.grants.contains_key("old"), "the expired grant stayed");
    assert!(meta.revoked_grants.contains_key(&gone));
    assert!(!v.body.recipients.contains(&expired.recipient.to_string()));
    assert!(!v.body.agents.contains_key(&gone));
    assert!(!v.body.secrets["DB"].private.contains_key(&gone));
    assert!(
        v.body.schema["DB"].revoked_at.is_some(),
        "DB owes a rotation"
    );
    assert_eq!(meta.grants["ci"].scope, vec!["DB".to_string()]);
    let rec = unb64(&v.body.agents[&narrowed.recipient_fp().to_string()]);
    let b = seal::binding(
        FORMAT_DIRECT,
        &id,
        &Aud::Private(narrowed.fp),
        None,
        &Slot::GrantRecord,
    );
    let plain = seal::open_direct(&narrowed.seed.identity(), &b, &rec)
        .unwrap()
        .unwrap();
    let rec = format::parse_agent_record(&plain).unwrap();
    assert_eq!(rec.grant.scope, vec!["DB".to_string()]);
}

// ── M6: murk rm and other members' overrides ──

#[test]
fn murk_rm_keeps_other_members_overrides_and_refuses_a_key_of_only_those() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (key, me) = vault(dir);
    add(dir, &key, "ONLY", "x");
    let bob = Member::new(MemberSeed::from_bytes([44; 32]));
    let mut v = read_vault(dir);
    let id = v.vault_id();
    add_member(&mut v, &me, &bob);
    let bob_fp = bob.recipient_fp().to_string();
    v.body.secrets.get_mut("DB").unwrap().private.insert(
        bob_fp.clone(),
        direct(&bob, &id, &Slot::Secret("DB"), b"bob-db"),
    );
    let only = v.body.secrets.get_mut("ONLY").unwrap();
    only.shared = String::new();
    only.private.insert(
        bob_fp.clone(),
        direct(&bob, &id, &Slot::Secret("ONLY"), b"bob-only"),
    );
    publish(dir, v, &me);
    assert!(export(dir, &key, &[]).ok);

    let o = run(dir, &key, &["rm", "ONLY"], &[], "");
    assert!(
        !o.ok && o.stderr.contains("personal overrides"),
        "{}",
        o.stderr
    );

    let o = run(dir, &key, &["rm", "DB"], &[], "");
    assert!(o.ok, "{}", o.stderr);
    let v = read_vault(dir);
    assert_eq!(v.body.secrets["DB"].shared, "");
    assert!(
        v.body.secrets["DB"].private.contains_key(&bob_fp),
        "bob's override was deleted"
    );
    // bob's surviving value keeps the key's schema entry (SPEC.md, Commands
    // on a 4.0 vault, Writes).
    assert!(v.body.schema.contains_key("DB"));
}

// ── M7: murk get on a terminal ──

#[cfg(unix)]
#[test]
fn murk_get_escapes_a_value_on_a_terminal() {
    use std::io::Read;
    use std::os::fd::{FromRawFd, OwnedFd};

    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (key, _) = vault(dir);
    add(dir, &key, "ESC", "a\x1b[2Jb");
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty fills both descriptors on success.
    let rc = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0);
    // SAFETY: both descriptors are new and owned here.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin!("murk"));
    cmd.args(["get", "ESC", "--vault", VAULT])
        .current_dir(dir)
        .env("HOME", dir)
        .env("MURK_KEY", &key)
        .stdout(std::process::Stdio::from(slave.try_clone().unwrap()))
        .stderr(std::process::Stdio::null())
        .stdin(std::process::Stdio::null());
    for var in common::MURK_CONTEXT_VARS {
        if *var != "MURK_KEY" {
            cmd.env_remove(var);
        }
    }
    // Read the terminal while the command runs: once the last slave end
    // closes, a pty may drop what was not read yet.
    let mut f = fs::File::from(master);
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        out
    });
    let status = cmd.status().unwrap();
    // The command holds a copy of the slave end until it is dropped.
    drop(cmd);
    drop(slave);
    assert!(status.success());
    let out = reader.join().unwrap();
    assert!(!out.contains(&0x1b), "the escape reached the terminal raw");
    assert!(String::from_utf8_lossy(&out).contains('a'));
}

// ── M2: the strict reader is linear ──

#[test]
fn the_strict_reader_reads_many_keys_in_linear_time() {
    let n = 100_000;
    let mut text = String::from("{");
    for i in 0..n {
        if i > 0 {
            text.push(',');
        }
        text.push_str(&format!("\"K{i}\":0"));
    }
    text.push('}');
    let start = std::time::Instant::now();
    v4::json::parse(text.as_bytes()).unwrap();
    assert!(
        start.elapsed() < std::time::Duration::from_secs(3),
        "{n} keys took {:?}",
        start.elapsed()
    );
}

// ── L4, L6 ──

#[test]
fn init_pq_leaves_a_3x_vault_s_key_slot_alone() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (_, _) = common::init_vault(dir);
    let keys = dir.join(".config/murk/keys");
    let before: Vec<_> = fs::read_dir(&keys)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let o = murk_bin(dir)
        .args(["init", "--pq", "--vault", "test.murk"])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not a post-quantum vault"));
    let after: Vec<_> = fs::read_dir(&keys)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(before, after);
    for p in &after {
        assert!(!fs::read_to_string(p).unwrap().contains("PQ-1"));
    }
}

#[test]
fn a_newer_file_says_so_before_the_strict_grammar() {
    let text = r#"{"version":"4.1","version":"4.1","x":1}"#;
    let err = format::parse(text.as_bytes()).unwrap_err();
    assert!(err.contains("newer murk"), "{err}");
}

/// A FIFO at the vault path is refused, never opened: the 3.x reader that
/// a command falls back to would block on it.
#[cfg(unix)]
#[test]
fn a_fifo_at_the_vault_path_is_refused_without_blocking() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let fifo = dir.join("test.murk");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    // SAFETY: a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let legacy = "AGE-SECRET-KEY-1GFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPYYSJZGFPQ4EGAEX";
    for args in [
        &["get", "X"][..],
        &["export", "--json"][..],
        &["rm", "X"][..],
        &["describe", "X", "d"][..],
        &["trust", "--yes"][..],
    ] {
        let o = murk(dir, legacy)
            .args(args)
            .args(["--vault", "test.murk"])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .unwrap();
        assert!(!o.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("not a regular file"),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

/// A newer file says it needs a newer murk under `MURK_TRUSTED_SIGNERS`
/// too: the variable's refusal is for a 4.0 file only.
#[test]
fn a_newer_file_says_so_under_murk_trusted_signers() {
    let dir = TempDir::new().unwrap();
    let dir = dir.path();
    let (key, me) = vault(dir);
    let text = fs::read_to_string(dir.join(VAULT)).unwrap();
    assert!(text.contains("\"4.0\""));
    for newer in ["4.1", "5.0"] {
        fs::write(
            dir.join(VAULT),
            text.replacen("\"4.0\"", &format!("\"{newer}\""), 1),
        )
        .unwrap();
        for value in [me.pair_entry(), String::new()] {
            let env = [("MURK_TRUSTED_SIGNERS", value.as_str())];
            for o in [
                export(dir, &key, &env),
                run(dir, &key, &["add", "X"], &env, "x\n"),
                run(dir, &key, &["trust", "--yes"], &env, ""),
            ] {
                assert!(!o.ok, "{newer}");
                assert!(o.stderr.contains("newer murk"), "{newer}: {}", o.stderr);
            }
        }
    }
}
