// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about the one 4.0 trust
//! file, `<hash>.pq.json`, and what keeps its facts (rules 6, 7, 12 and 13):
//! **Trust file** (line 1491), **Trust file in every mode** (1478),
//! **Retirement ignored** (1479), the additions of **Kinds and versions**
//! (1486), **Counter limit** (1487) and the new sentences of **Own removals**
//! (1469).
//!
//! Every row builds its world through the CLI ([`super::driver`]), so today
//! it stops at `murk init --pq` and reports that it did not reach its
//! decisive step. The shared pieces:
//!
//! - `team3`: alice, bob and carol share a 4.0 vault, every machine synced.
//!   alice's machine is the machine under test. `stale_fork` is a genuine
//!   fork bob signed that still lists carol, numbered above one revoke.
//! - [`Fault`]: what happens to the trust file or the pin after a save (a
//!   file lost, unreadable, naming another vault id, holding two equal
//!   entries; the pin deleted; both gone).
//! - [`Subject`]: one vault path on one machine, so that the 4.0 vault and a
//!   3.x vault at a path with a 4.0 marker run through the same checks.
//!   A 3.x machine is a clone with an X25519 age key that ran `murk init`
//!   (`legacy_machine`); an older murk is modelled by writing the 3.x
//!   records it wrote (a sidecar's `identity_siblings`, a pin with no
//!   marker) with test code.
//!
//! What SPEC.md leaves open, and what these rows assume (each also noted
//! where it is used):
//!
//! - **The stop hook stops between whole steps only.** The points of "Test
//!   hook for interrupted saves" (lines 1506-1516) end a step; none stops
//!   inside an atomic replace (after the temporary file, after the rename and
//!   before the directory fsync) or inside a recovery (after the old bytes
//!   are kept, before the new file is written). Those crashes are modelled by
//!   the files they leave: a stray temporary file, a `.bad-<time>` file next
//!   to the unreadable original. A hook for the directory fsync, if the
//!   implementation adds one, would give `PQ-T-trust-file:atomic` its two
//!   missing points.
//! - **A 3.x vault at a path with a 4.0 marker** is refused by rule 6 (a 3.x
//!   file at an id the marker names as 4.0) and by rule 7 (the marker with the
//!   trust file missing); SPEC.md does not say which message comes first, so
//!   the rows accept either.
//! - The warning of an ignored trust file contains `warn`, as every murk
//!   warning does; the 3.0 pin error contains `corrupt`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::driver::{self, Confirm, Ran, Revoke, StopAt};
use super::forge;
use super::json::Json;
use super::keys::{Fp, Member};
use super::vault4::{self, Aud, Vault4};
use super::world::{World, write_key};
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check};

/// The vault file of the 4.0 machines, and the 3.x vault of a legacy machine.
const VAULT: &str = ".murk";
const LEGACY: &str = "legacy.murk";
/// The second vault file of the collision rows.
const COPY: &str = "copy.murk";
/// Another vault id, for a trust file that names one.
const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";
/// 2^53 - 1, the overall mark of rule 13.
const LIMIT: u64 = 9_007_199_254_740_991;
/// The publish points a save that removes a key reaches (SPEC.md lines
/// 1508-1514), `before-rename` included.
const STOPS: [StopAt; 5] = [
    StopAt::PendingRemoval,
    StopAt::BeforeRename,
    StopAt::Rename,
    StopAt::PqJson,
    StopAt::Pin,
];

// ── CLI surface to move into driver.rs ──

/// A murk command on `m` as its person, with `stdin`, extra environment `env`
/// and the variables in `unset` removed (`HOME`, to run with no home
/// directory).
fn murk_run(
    m: &Machine,
    args: &[&str],
    stdin: Option<&str>,
    env: &[(&str, &str)],
    unset: &[&str],
) -> Ran {
    let mut cmd = m.murk();
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    for k in unset {
        cmd.env_remove(k);
    }
    if let Some(input) = stdin {
        cmd.write_stdin(input.to_string());
    }
    match cmd.output() {
        Ok(out) => Ran::of(&out),
        Err(e) => Ran {
            ok: false,
            code: None,
            stdout: String::new(),
            stderr: format!("could not run murk: {e}"),
        },
    }
}

/// The three inputs of a merge: what git hands the driver as `%O`, `%A`, `%B`.
struct Inputs {
    base: Vec<u8>,
    ours: Vec<u8>,
    theirs: Vec<u8>,
}

/// `murk merge-driver -- <base> <ours> <theirs> <vault>` run by hand on `m`
/// (as [`driver::merge_driver`] does), with extra environment and variables
/// removed.
fn merge_by_hand(
    m: &Machine,
    vault: &str,
    inputs: &Inputs,
    env: &[(&str, &str)],
    unset: &[&str],
) -> Result<Ran, String> {
    let file = |name: &str| m.home.join(format!("merge-{name}.murk"));
    for (name, bytes) in [
        ("base", &inputs.base),
        ("ours", &inputs.ours),
        ("theirs", &inputs.theirs),
    ] {
        put_file(&file(name), bytes)?;
    }
    let shown = |name: &str| file(name).display().to_string();
    let (b, o, t) = (shown("base"), shown("ours"), shown("theirs"));
    Ok(murk_run(
        m,
        &["merge-driver", "--", &b, &o, &t, vault],
        None,
        env,
        unset,
    ))
}

// ── Files ──

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn put_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn remove(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Set the permission bits of `path` (Unix only).
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("{}: {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Err("these rows need Unix permissions".to_string())
    }
}

/// Every regular file directly in `dir`, by name, except `.git`.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name != ".git"
                && let Ok(bytes) = fs::read(e.path())
            {
                out.insert(name, bytes);
            }
        }
    }
    out
}

/// What a refusal must leave alone: the working directory (the vault, and
/// anything a write would have staged next to it) and every file in the pin
/// directory, the pin, the trust file and any temporary or `.bad-` file.
#[derive(PartialEq, Eq)]
struct Snap {
    work: BTreeMap<String, Vec<u8>>,
    pins: BTreeMap<String, Vec<u8>>,
}

impl Snap {
    fn of(m: &Machine) -> Self {
        Self {
            work: tree(&m.dir),
            pins: tree(&driver::pin_dir(m)),
        }
    }

    fn holds(&self, m: &Machine) -> bool {
        *self == Self::of(m)
    }

    /// As [`Snap::holds`], for the working directory and the trust file only:
    /// a state with the pin missing leaves open whether a read writes the
    /// marker (SPEC.md line 1282 says the next write does).
    fn holds_trust_file(&self, m: &Machine) -> bool {
        let now = Self::of(m);
        let pq = |files: &BTreeMap<String, Vec<u8>>| {
            files
                .iter()
                .filter(|(name, _)| name.ends_with(".pq.json"))
                .map(|(n, b)| (n.clone(), b.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        self.work == now.work && pq(&self.pins) == pq(&now.pins)
    }
}

/// The pin and the trust file of `m`'s vault `.murk`, by path. The trust file
/// is `<hash>.pq.json` next to the pin whether or not it exists.
struct Paths {
    pin: PathBuf,
    pq: PathBuf,
}

fn paths(m: &Machine) -> Result<Paths, String> {
    let pin = driver::pin_file(m).ok_or("the machine has no pin")?;
    let pq = pin.with_extension("pq.json");
    Ok(Paths { pin, pq })
}

/// The pin file of the vault at `vault` (a path in the checkout of `m`), by
/// the rule of SPEC.md line 577: a hash over the repository's common git
/// directory and the vault's path in the checkout.
fn pin_for(m: &Machine, vault: &str) -> Result<PathBuf, String> {
    let common = fs::canonicalize(m.dir.join(".git")).map_err(|e| e.to_string())?;
    let identity = common.join("murk-vault").join(vault);
    let hash = Sha256::digest(identity.to_string_lossy().as_bytes());
    let name: String = hash.iter().take(8).map(|b| format!("{b:02x}")).collect();
    Ok(driver::pin_dir(m).join(format!("{name}.json")))
}

fn pq_for(m: &Machine, vault: &str) -> Result<PathBuf, String> {
    Ok(pin_for(m, vault)?.with_extension("pq.json"))
}

/// A trust file that reads by the grammar, for vault id `id`, with one pair.
fn synthetic_pq(id: &str) -> Vec<u8> {
    let v = serde_json::json!({
        "v": 1,
        "vault_id": id,
        "kind": "4.0",
        "repo_dir": "",
        "path": VAULT,
        "trusted": [],
        "ever_trusted": [],
        "grants": [],
        "groups": {},
        "pairs": [{
            "recipient": Fp([1; 32]).to_string(),
            "signer": Fp([2; 32]).to_string(),
            "added_by": null,
            "verified": true,
        }],
        "removed": [],
        "pending_removals": [],
        "generation": 1,
        "branches": {},
        "head": "0".repeat(32),
        "branch_heads": {},
        "members_at_mark": {},
        "epochs": [],
        "deleted_groups": {},
        "revoked_grants_seen": {},
        "readmitted_grants": {},
        "grants_live_on": {},
    });
    serde_json::to_vec_pretty(&v).unwrap_or_default()
}

/// A 3.0 pin that is a 4.0 marker (SPEC.md rule 7, The pin): the vault id and
/// `ever_trusted` holding a recipient fingerprint, every other field empty.
fn marker_pin(id: &str, fp: &str) -> Vec<u8> {
    let pin = serde_json::json!({
        "v": murk_cli::pins::PIN_VERSION,
        "vault_id": id,
        "ever_trusted": [fp],
    });
    serde_json::to_vec_pretty(&pin).unwrap_or_default()
}

/// Delete every file of `m`'s pin directory: a machine that never loaded.
fn wipe(m: &Machine) -> Result<(), String> {
    match fs::remove_dir_all(driver::pin_dir(m)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// The vault id of the 4.0 vault in alice's tree, as the trust files write it.
fn vault_id_of(w: &World) -> Result<String, String> {
    w.vault("alice")?
        .vault_id()
        .map(|id| vault4::to_hex(&id))
        .ok_or_else(|| "the vault has no id".to_string())
}

// ── Messages ──

/// SPEC.md line 1279, the loss message: "this machine's post-quantum trust
/// records for P (F) are missing or cannot be read: E. Nothing was changed.
/// Review the vault and run `murk trust`, …".
fn says_loss(ran: &Ran) -> bool {
    [
        "post-quantum trust records",
        "missing or cannot be read",
        "nothing was changed",
        "murk trust",
    ]
    .iter()
    .all(|f| ran.says(f))
}

/// SPEC.md line 1273, rule 6: "Refusing a downgrade".
fn says_downgrade(ran: &Ran) -> bool {
    ran.says("refusing a downgrade")
}

/// SPEC.md line 1273, rule 6, the collision message: "P and OTHER carry the
/// same vault id ID, and one of them is a post-quantum vault. murk cannot tell
/// them apart. Keep one vault file and delete the other; a copy you need as a
/// separate vault must be made with `murk init --pq`".
fn says_collision(ran: &Ran) -> bool {
    ran.says("carry the same vault id") && ran.says("murk init --pq")
}

/// SPEC.md line 1283: "`--shares-identity-with` is not available for
/// post-quantum vaults. Keep one vault file, delete the copy, then review the
/// kept one with `murk trust`".
fn says_shares(ran: &Ran) -> bool {
    ran.says("not available for post-quantum vaults") && ran.says("delete the copy")
}

/// SPEC.md line 1276: "murk cannot write a post-quantum vault here: C. A
/// post-quantum write needs this machine's trust records. F".
fn says_write_refused(ran: &Ran) -> bool {
    ran.says("cannot write a post-quantum vault here")
        && ran.says("needs this machine's trust records")
}

// ── Targets the rows share ──

/// The target of a refusal: `ran` failed and `m` is as `before` left it.
fn refused_unchanged(p: &mut Probe, what: &str, ran: &Ran, before: &Snap, m: &Machine) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    p.target(
        before.holds(m),
        format!("after {what}, the vault, the working directory, the pin and the trust file are byte for byte as they were"),
    );
}

/// A refusal with the loss message.
fn loss_refusal(p: &mut Probe, what: &str, ran: &Ran, before: &Snap, m: &Machine) {
    refused_unchanged(p, what, ran, before, m);
    p.target(
        says_loss(ran),
        format!("{what} gives the loss message (records missing or cannot be read, nothing changed, `murk trust`)"),
    );
}

/// A refusal of a vault that lists a removed key: refused and naming
/// `murk trust --re-add` (SPEC.md line 1288, rule 10).
fn removed_refusal(p: &mut Probe, what: &str, ran: &Ran) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    p.target(
        ran.says("--re-add"),
        format!("{what}: the refusal names `murk trust --re-add`"),
    );
}

// ── Faults ──

/// What happens to the trust file or the pin of a vault: the states of the
/// bullets of SPEC.md lines 1492-1494.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    /// `<hash>.pq.json` gone, the pin (and its marker) still there.
    Missing,
    /// `<hash>.pq.json` does not parse.
    Corrupt,
    /// `<hash>.pq.json` is valid and names another vault id.
    OtherId,
    /// `<hash>.pq.json` holds two equal entries in a list.
    Duplicates,
    /// The pin gone, the trust file still there.
    PinMissing,
    /// Both gone: a fresh machine.
    BothMissing,
}

impl Fault {
    /// The states in which the trust file does not give the vault id's facts
    /// while the marker says to expect them: the loss states (rule 7).
    const LOST: [Self; 4] = [
        Self::Missing,
        Self::Corrupt,
        Self::OtherId,
        Self::Duplicates,
    ];

    fn loses_file(self) -> bool {
        Self::LOST.contains(&self)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Missing => "the trust file missing",
            Self::Corrupt => "the trust file corrupt",
            Self::OtherId => "the trust file naming another vault id",
            Self::Duplicates => "the trust file holding duplicate entries",
            Self::PinMissing => "the pin missing",
            Self::BothMissing => "the pin and the trust file missing",
        }
    }

    /// Put the files in this state.
    fn apply(self, paths: &Paths) -> Result<(), String> {
        match self {
            Self::Missing => remove(&paths.pq),
            Self::Corrupt => put_file(&paths.pq, b"{\"v\":1,"),
            Self::OtherId => put_file(&paths.pq, &retarget(&read(&paths.pq)?, OTHER_ID)?),
            Self::Duplicates => put_file(&paths.pq, &duplicate_entry(&read(&paths.pq)?)?),
            Self::PinMissing => remove(&paths.pin),
            Self::BothMissing => remove(&paths.pin).and_then(|()| remove(&paths.pq)),
        }
    }
}

/// `bytes`, a trust file, with its vault id set to `id`.
fn retarget(bytes: &[u8], id: &str) -> Result<Vec<u8>, String> {
    let mut json = Json::parse(bytes)?;
    json.set("vault_id", Json::str(id));
    Ok(json.pretty())
}

/// `bytes`, a trust file, with its first pair listed twice.
fn duplicate_entry(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut json = Json::parse(bytes)?;
    let Some(Json::Arr(pairs)) = json.get_mut("pairs") else {
        return Err("the trust file has no list of pairs".into());
    };
    let first = pairs
        .first()
        .cloned()
        .ok_or("the trust file holds no pair to list twice")?;
    pairs.push(first);
    Ok(json.pretty())
}

// ── One vault path on one machine ──

/// A vault path on a machine, run through one set of checks whether it holds
/// a 4.0 vault or a 3.x one.
struct Subject<'a> {
    m: &'a Machine,
    vault: &'a str,
}

impl Subject<'_> {
    fn args(&self, base: &[&str]) -> Vec<String> {
        let mut args: Vec<String> = base.iter().map(ToString::to_string).collect();
        args.extend(["--vault".to_string(), self.vault.to_string()]);
        args
    }

    fn run(&self, base: &[&str], stdin: Option<&str>) -> Ran {
        let args = self.args(base);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        murk_run(self.m, &refs, stdin, &[], &[])
    }

    fn load(&self) -> Ran {
        self.run(&["export", "--json"], None)
    }

    fn save(&self, key: &str) -> Ran {
        self.run(&["add", key], Some("v"))
    }

    fn trust(&self) -> Ran {
        self.run(&["trust", "--yes"], None)
    }

    fn shares(&self, other: &str) -> Ran {
        self.run(&["trust", "--yes", "--shares-identity-with", other], None)
    }

    fn merge(&self, inputs: &Inputs) -> Result<Ran, String> {
        merge_by_hand(self.m, self.vault, inputs, &[], &[])
    }
}

// ── The 4.0 world ──

/// alice, bob and carol share a 4.0 vault. Returns the world and carol's
/// recipient fingerprint, the member the rows remove.
fn team3() -> Result<(World, String), String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let c = w.key("carol").recipient_fp().to_string();
    Ok((w, c))
}

/// bob saves three times on a branch `stale` cut from `main` and pushes it: a
/// genuine fork signed by a trusted member that still lists carol and is
/// numbered above what one revoke makes. Control: carol's machine, which
/// holds no removal, loads it. bob is back on `main` afterwards.
fn stale_fork(w: &World, c: &str) -> Result<Vec<u8>, String> {
    let bob = w.m("bob");
    w.branch("bob", "stale")?;
    for i in 1..=3 {
        driver::add(bob, &format!("F{i}"), "fork", None).need("bob saves on the stale branch")?;
    }
    w.commit_push("bob", "stale fork")?;
    let stale = bob.vault();
    if !Vault4::parse(&stale)?.recipient_fps().contains(c) {
        return Err("the stale fork does not list carol".into());
    }
    w.put("carol", &stale)?;
    driver::load(w.m("carol"))
        .need("carol's machine, which holds no removal, loads the stale fork")?;
    w.checkout("bob", "main")?;
    Ok(stale)
}

/// The inputs of a keyed merge on alice's machine: the vault as it stands
/// (the base), bob's save of `T` on top of it (theirs), and alice's own save
/// of `A1` (ours).
fn pq_inputs(w: &World) -> Result<Inputs, String> {
    let (alice, bob) = (w.m("alice"), w.m("bob"));
    w.commit_push("alice", "the base of a merge")?;
    let base = alice.vault();
    w.pull("bob")?;
    driver::load(bob).need("bob loads the base")?;
    driver::add(bob, "T", "theirs", None).need("bob saves T")?;
    let theirs = bob.vault();
    driver::add(alice, "A1", "ours", None).need("alice saves A1")?;
    let ours = alice.vault();
    Ok(Inputs { base, ours, theirs })
}

/// The `MURK_TRUSTED_SIGNERS` entries of `who`.
fn entries(w: &World, who: &[&str]) -> Vec<String> {
    who.iter().map(|n| w.key(n).pair_entry()).collect()
}

// ── The 3.x world ──

/// A 3.x machine: a clone of the world's remote with an X25519 age key, whose
/// `murk init` made the 3.x vault `legacy.murk` (and its pin). Returns the
/// machine and the key's secret. The clone also holds the 4.0 vault `.murk`
/// the remote has, which it never loads.
#[allow(deprecated)]
fn legacy_machine(w: &World, name: &str) -> Result<(Machine, String), String> {
    let identity = age::x25519::Identity::generate();
    let secret = age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).to_string();
    let key_file = w.root.path().join("keys").join(format!("{name}.key"));
    write_key(&key_file, &secret)?;
    let m = Machine::clone(w.root.path(), name, &key_file);
    driver::murk_in(&m, &["init", "--vault", LEGACY], "legacy\n")
        .need("a 3.x machine makes a 3.x vault")?;
    Subject {
        m: &m,
        vault: LEGACY,
    }
    .load()
    .need("the 3.x machine loads its vault")?;
    if driver::pin_file(&m) != Some(pin_for(&m, LEGACY)?) {
        return Err("the pin of the 3.x vault is not where SPEC.md line 577 puts it".into());
    }
    Ok((m, secret))
}

/// The vault id in the 3.x vault `vault` of `m`.
fn legacy_id(m: &Machine, vault: &str) -> Result<String, String> {
    let v: Value = serde_json::from_slice(&read(&m.dir.join(vault))?).map_err(|e| e.to_string())?;
    v["vault_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "the 3.x vault has no id".to_string())
}

/// A second 3.x vault file in `l`'s checkout with the id of `legacy.murk`: a
/// copy whose name is `name`, sealed and signed again with the machine's own
/// key, committed so that git tracks it.
fn legacy_copy(l: &Machine, secret: &str, name: &str) -> Result<(), String> {
    let src = l.dir.join(LEGACY);
    let mut vault = murk_cli::read_vault(src.to_str().ok_or("a path that is text")?)
        .map_err(|e| e.to_string())?;
    vault.vault_name = name.to_string();
    let identity = murk_cli::crypto::parse_identity(secret).map_err(|e| e.to_string())?;
    crate::common::forgery::reseal(&mut vault, &identity);
    murk_cli::vault::write(&l.dir.join(name), &vault).map_err(|e| e.to_string())?;
    l.commit("a second vault file with the same id");
    Ok(())
}

/// The inputs of a merge of `legacy.murk`: a side branch saves `T`, `main`
/// saves `A1`.
fn legacy_inputs(l: &Machine) -> Result<Inputs, String> {
    let file = l.dir.join(LEGACY);
    let at = Subject {
        m: l,
        vault: LEGACY,
    };
    l.commit("the legacy base");
    let base = read(&file)?;
    l.git_ok(&["checkout", "-q", "-b", "side"]);
    at.save("T").need("the side branch saves T")?;
    let theirs = read(&file)?;
    l.commit("the side");
    l.git_ok(&["checkout", "-q", "main"]);
    at.save("A1").need("main saves A1")?;
    let ours = read(&file)?;
    Ok(Inputs { base, ours, theirs })
}

// ── Trust file: loss (SPEC.md lines 1279, 1492, 1497) ──

/// What `murk trust` shows and keeps in the recovery of rule 7 (line 1280).
/// The trust file was `broken` (`None` when it was missing) when it ran.
fn recovery_targets(p: &mut Probe, w: &World, id: &str, broken: Option<&[u8]>) {
    let alice = w.m("alice");
    let at = Subject {
        m: alice,
        vault: VAULT,
    };
    let rec = at.trust();
    p.note(format!("murk trust: {}", rec.summary()));
    p.target(rec.ok, "`murk trust` reviews the vault and recovers");
    for who in ["alice", "bob"] {
        let key = w.key(who);
        p.target(
            rec.says(&key.recipient_fp().to_string()) && rec.says(&key.signer_fp().to_string()),
            format!("`murk trust` shows {who}'s full pair"),
        );
    }
    let bad = driver::bad_files(alice);
    match broken {
        Some(bytes) => p.target(
            bad.iter().any(|f| read(f).ok().as_deref() == Some(bytes)),
            "the old bytes are kept at <hash>.pq.json.bad-<unix time>",
        ),
        None => p.target(bad.is_empty(), "a missing file leaves nothing to keep"),
    }
    p.target(at.load().ok, "after `murk trust` the vault loads");
    match driver::pq_records_checked(alice) {
        Some(Ok(r)) => {
            p.target(
                r.vault_id == id && r.kind == "4.0",
                "the new trust file is the vault's",
            );
            p.target(
                r.removed.is_empty() && r.pending_removals.is_empty(),
                "the new trust file is made from the vault alone: no removal, no pending removal comes back",
            );
            p.target(
                r.pair_of(&w.key("alice").recipient_fp().to_string())
                    .is_some_and(|pair| pair.independent),
                "the signer's own pair is confirmed",
            );
        }
        other => p.target(
            false,
            format!("the new trust file reads by the strict grammar: {other:?}"),
        ),
    }
    p.target(
        driver::pin_marker(alice).is_some_and(|(vault, ever)| vault == id && !ever.is_empty()),
        "the marker is written again",
    );
}

/// The 3.x half of a loss row: a 3.x machine whose pin was rewritten to a 4.0
/// marker, and whose trust file is in the state `fault`.
fn legacy_loss(p: &mut Probe, w: &World, fault: Fault) -> Result<(), String> {
    let (l, _) = legacy_machine(w, "legacy")?;
    let inputs = legacy_inputs(&l)?;
    let at = Subject {
        m: &l,
        vault: LEGACY,
    };
    p.require(
        at.merge(&inputs)?.ok,
        "control: the 3.x machine's keyed merge goes through",
    )?;
    p.require(
        at.save("C1").ok,
        "control: the 3.x machine's save goes through",
    )?;
    let id = legacy_id(&l, LEGACY)?;
    let alice_fp = w.key("alice").recipient_fp().to_string();
    let paths = Paths {
        pin: pin_for(&l, LEGACY)?,
        pq: pq_for(&l, LEGACY)?,
    };
    put_file(&paths.pin, &marker_pin(&id, &alice_fp))?;
    if fault != Fault::Missing {
        put_file(&paths.pq, &synthetic_pq(&id))?;
    }
    fault.apply(&paths)?;
    let before = Snap::of(&l);
    let name = format!("{} (a 3.x vault at a path with a 4.0 marker)", fault.name());
    p.reached();
    let refusal = |p: &mut Probe, what: &str, ran: &Ran| {
        refused_unchanged(p, &format!("{what} with {name}"), ran, &before, &l);
        p.target(
                says_loss(ran) || says_downgrade(ran),
                format!("{what} with {name} gives the loss message or the downgrade message (both rules apply)"),
            );
    };
    refusal(p, "a load", &at.load());
    refusal(p, "a save", &at.save("K"));
    refusal(p, "a keyed merge", &at.merge(&inputs)?);
    refusal(p, "`murk trust`", &at.trust());
    Ok(())
}

/// One arm of the loss rows: a 4.0 vault whose trust file is in the state
/// `fault`, then a 3.x vault at a path with a 4.0 marker whose trust file is
/// in it.
fn loss_arm(id: &'static str, fault: Fault) {
    check(id, |p| {
        // The 4.0 vault.
        let (w, c) = team3()?;
        let alice = w.m("alice");
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        let inputs = pq_inputs(&w)?;
        let pq = Subject {
            m: alice,
            vault: VAULT,
        };
        p.require(
            driver::pq_records(alice).is_some_and(|r| r.counts_removed(&c)),
            "alice's trust file records carol's removal",
        )?;
        p.require(
            pq.merge(&inputs)?.ok,
            "control: alice's keyed merge goes through",
        )?;
        p.require(pq.save("C1").ok, "control: alice's save goes through")?;
        let vault_id = vault_id_of(&w)?;
        let paths = paths(alice)?;
        fault.apply(&paths)?;
        let broken = read(&paths.pq).ok();
        let before = Snap::of(alice);

        p.reached();
        let name = fault.name();
        loss_refusal(
            p,
            &format!("a keyed load with {name}"),
            &pq.load(),
            &before,
            alice,
        );
        loss_refusal(
            p,
            &format!("a save with {name}"),
            &pq.save("K"),
            &before,
            alice,
        );
        loss_refusal(
            p,
            &format!("a keyed merge with {name}"),
            &pq.merge(&inputs)?,
            &before,
            alice,
        );
        recovery_targets(p, &w, &vault_id, broken.as_deref());

        legacy_loss(p, &w, fault)
    });
}

/// SPEC.md lines 1492 and 1279: "the trust file missing …: every load, save
/// and merge is refused with the loss message, and after `murk trust` (full
/// pairs shown) the vault loads as on a fresh machine". alice's machine
/// recorded carol's removal; the pin keeps its marker and `<hash>.pq.json`
/// is gone. A keyed load, a save and a keyed merge are refused with "this
/// machine's post-quantum trust records … are missing or cannot be read …
/// Nothing was changed", the pin, the trust directory and the vault stay as
/// they were, and `murk trust` shows the full pairs and writes a trust file
/// from the vault alone (the removal is gone, as the message says). The same
/// three against a 3.x vault at a path with a 4.0 marker.
///
/// Mutant: read a missing `<hash>.pq.json` as an empty record, or as a 3.x
/// vault, when the pin carries the marker.
#[test]
fn row_pq_t_trust_file_loss_missing() {
    loss_arm("PQ-T-trust-file:loss-missing", Fault::Missing);
}

/// SPEC.md lines 1492 and 1279: a corrupt trust file ("does not parse") is
/// refused with the loss message by every load, save and merge, and `murk
/// trust` keeps its bytes at `<hash>.pq.json.bad-<unix time>` before it
/// writes the new file (line 1280). Also against a 3.x vault at a path with a
/// 4.0 marker.
///
/// Mutant: ignore a `<hash>.pq.json` that does not parse, or delete it in
/// `murk trust` instead of keeping its bytes.
#[test]
fn row_pq_t_trust_file_loss_corrupt() {
    loss_arm("PQ-T-trust-file:loss-corrupt", Fault::Corrupt);
}

/// SPEC.md lines 1492 and 1279: a valid trust file that names another vault
/// id ("names another id", for a 4.0 vault) is refused with the loss message
/// by every load, save and merge, and `murk trust` keeps its bytes aside and
/// reads nothing back from them. Also against a 3.x vault at a path with a
/// 4.0 marker.
///
/// Mutant: use a `<hash>.pq.json` whatever vault id it names.
#[test]
fn row_pq_t_trust_file_loss_other_id() {
    loss_arm("PQ-T-trust-file:loss-other-id", Fault::OtherId);
}

/// SPEC.md lines 1492, 1279 and 1156: "two equal entries in a list … are
/// refused, so a file murk cannot fully read is an error, never a partial
/// state". A trust file with one pair listed twice is refused with the loss
/// message by every load, save and merge, and recovered by `murk trust` with
/// the bytes kept. Also against a 3.x vault at a path with a 4.0 marker.
///
/// Mutant: keep the first of two equal entries and go on.
#[test]
fn row_pq_t_trust_file_loss_duplicates() {
    loss_arm("PQ-T-trust-file:loss-duplicates", Fault::Duplicates);
}

// ── Trust file: every stop point of rule 12 times each file state (line 1495) ──

/// What a read of the vault under test must do while the trust file is whole:
/// the removal of carol stands (SPEC.md line 1300, "A pending removal counts
/// as a committed removal on every read").
#[derive(Clone, Copy)]
enum Expect {
    /// The vault does not list carol.
    Loads,
    /// The vault lists carol, or is older than the mark: refused.
    Refused,
    /// The vault lists carol above the mark: refused, naming `--re-add`.
    RefusedNamingReAdd,
}

/// One scene of the product: alice's revoke of carol is stopped after `at`,
/// then the files are put in the state `fault` (`None`: left alone), and the
/// next command runs four ways: as the stop left the vault, with the old
/// vault bytes restored at the path by `git restore`, in a sibling worktree
/// on a branch cut from `main`, and in a sibling worktree on bob's stale
/// branch. The worktrees share alice's `HOME`, so her trust files.
fn stop_scene(p: &mut Probe, at: StopAt, fault: Option<Fault>) -> Result<(), String> {
    let (mut w, c) = team3()?;
    stale_fork(&w, &c)?;
    let fresh = fault == Some(Fault::BothMissing);
    if fresh {
        w.fresh("ci", "alice")?;
    }
    w.fetch("alice")?;
    let spot = |name: &str| w.root.path().join(name);
    let same = w.worktree("alice", &spot("sibling-same"), "sibling-same", "main")?;
    let other = w.worktree(
        "alice",
        &spot("sibling-other"),
        "sibling-other",
        "origin/stale",
    )?;
    let alice = w.m("alice");
    let ran = driver::revoke_stopped(alice, &c, at);
    p.require(
        ran.stopped(),
        format!("the revoke stopped after {}: {}", at.name(), ran.summary()),
    )?;
    let pending = matches!(
        at,
        StopAt::PendingRemoval | StopAt::BeforeRename | StopAt::Rename
    );
    p.require(
        driver::pending_removal(alice, &c) == pending,
        format!(
            "the stop after {} left a pending removal exactly when step 3 had not run",
            at.name()
        ),
    )?;
    if let Some(f) = fault {
        f.apply(&paths(alice)?)?;
    }
    let label = format!(
        "stop after {}, {}",
        at.name(),
        fault.map_or("the files intact", Fault::name)
    );
    let read_at = |p: &mut Probe, what: &str, m: &Machine, intact: Expect| -> Result<(), String> {
        let what = format!("{what} ({label})");
        if fresh {
            let bytes = m.vault();
            w.wipe_trust("alice")?;
            w.put("ci", &bytes)?;
            w.wipe_trust("ci")?;
            let control = driver::load(w.m("ci"));
            let ran = driver::load(m);
            p.note(format!(
                "{what}: {} (a fresh machine: {})",
                ran.summary(),
                control.summary()
            ));
            p.target(
                ran.ok == control.ok && !says_loss(&ran),
                format!("{what}: loads or is refused exactly as on a fresh machine, never with the loss message"),
            );
            return Ok(());
        }
        let before = Snap::of(m);
        let ran = driver::load(m);
        match fault {
            Some(f) if f.loses_file() => {
                p.note(format!("{what}: {}", ran.summary()));
                p.target(
                    ran.refused() && says_loss(&ran),
                    format!("{what}: refused with the loss message, never a silent load"),
                );
            }
            _ => match intact {
                Expect::Loads => {
                    p.note(format!("{what}: {}", ran.summary()));
                    p.target(
                        ran.ok,
                        format!("{what}: loads, the new vault does not list carol"),
                    );
                }
                Expect::Refused => {
                    p.note(format!("{what}: {}", ran.summary()));
                    p.target(
                        ran.refused(),
                        format!("{what}: refused, the removal of carol stands"),
                    );
                }
                Expect::RefusedNamingReAdd => removed_refusal(p, &what, &ran),
            },
        }
        let unchanged = if fault == Some(Fault::PinMissing) {
            before.holds_trust_file(m)
        } else {
            before.holds(m)
        };
        p.target(
            unchanged,
            format!("{what}: the read leaves the vault, the pin and the trust file as they were (a read never completes a pending removal)"),
        );
        Ok(())
    };

    p.reached();
    let new_vault_loads = matches!(at, StopAt::Rename | StopAt::PqJson | StopAt::Pin);
    let first = if new_vault_loads {
        Expect::Loads
    } else {
        Expect::RefusedNamingReAdd
    };
    read_at(
        p,
        "the next command, as the stop left the vault",
        alice,
        first,
    )?;
    w.git("alice", &["checkout", "-q", "--", VAULT])?;
    read_at(
        p,
        "the old vault bytes restored at the path",
        alice,
        Expect::Refused,
    )?;
    read_at(
        p,
        "a sibling worktree on a branch cut from main",
        &same,
        Expect::Refused,
    )?;
    read_at(
        p,
        "a sibling worktree on bob's stale branch",
        &other,
        Expect::RefusedNamingReAdd,
    )
}

/// The scenes of one file state, one for each stop point of rule 12.
fn stops_arm(id: &'static str, fault: Option<Fault>) {
    check(id, |p| {
        for at in STOPS {
            stop_scene(p, at, fault)?;
        }
        Ok(())
    });
}

/// SPEC.md line 1495 and rule 12 (lines 1294-1304), with the trust file whole
/// as the control: "the product of every stop point of rule 12 with each of
/// those file states, with the old vault bytes restored at the path, and with
/// the next command in a sibling worktree on the same and another branch: a
/// removal recorded before the fault stands". alice's revoke of carol stops
/// after each of the five points; no file is touched. As the stop left the
/// vault: a vault that lists carol is refused, naming `murk trust --re-add`,
/// until the vault file is the new one; with the old bytes back, in a sibling
/// worktree on a branch cut from `main` and in one on bob's stale branch, the
/// vault is refused. Every read leaves the trust files as they were.
///
/// Mutant: judge a pending removal against the vault file at the path (skip
/// it when the file still lists the key), or key it by worktree.
#[test]
fn row_pq_t_trust_file_stops_intact() {
    stops_arm("PQ-T-trust-file:stops-intact", None);
}

/// SPEC.md line 1495, the pin missing after the stop: the trust file holds
/// every fact, a pending removal included, so the removal stands exactly as
/// with both files whole (lines 1282 and 1300). A read leaves the trust file
/// as it was.
///
/// Mutant: treat a missing pin as a fresh machine and skip the trust file, or
/// complete the pending removal on a read.
#[test]
fn row_pq_t_trust_file_stops_pin_missing() {
    stops_arm("PQ-T-trust-file:stops-pin-missing", Some(Fault::PinMissing));
}

/// SPEC.md line 1495, the trust file missing after the stop (the marker still
/// in the pin): "one lost with the file shows the loss message, never a
/// silent load", in every one of the four places the next command runs.
///
/// Mutant: read a missing trust file as no removal when the pin carries the
/// marker.
#[test]
fn row_pq_t_trust_file_stops_missing() {
    stops_arm("PQ-T-trust-file:stops-missing", Some(Fault::Missing));
}

/// SPEC.md line 1495, a corrupt trust file after the stop: the loss message
/// from every place, never a silent load.
///
/// Mutant: ignore a trust file that does not parse.
#[test]
fn row_pq_t_trust_file_stops_corrupt() {
    stops_arm("PQ-T-trust-file:stops-corrupt", Some(Fault::Corrupt));
}

/// SPEC.md line 1495, a trust file naming another vault id after the stop:
/// the loss message from every place.
///
/// Mutant: use a trust file whatever vault id it names.
#[test]
fn row_pq_t_trust_file_stops_other_id() {
    stops_arm("PQ-T-trust-file:stops-other-id", Some(Fault::OtherId));
}

/// SPEC.md line 1495, a trust file with duplicate entries after the stop: the
/// loss message from every place.
///
/// Mutant: keep the first of two equal entries and go on.
#[test]
fn row_pq_t_trust_file_stops_duplicates() {
    stops_arm("PQ-T-trust-file:stops-duplicates", Some(Fault::Duplicates));
}

/// SPEC.md lines 1494 and 1495, both files missing after the stop: "the
/// machine is fresh", so each of the four reads gives what a fresh machine
/// gives for the same bytes (a control machine whose `HOME` is wiped before
/// each read), and never the loss message.
///
/// Mutant: refuse a machine with no pin and no trust file as a loss.
#[test]
fn row_pq_t_trust_file_stops_both_missing() {
    stops_arm(
        "PQ-T-trust-file:stops-both-missing",
        Some(Fault::BothMissing),
    );
}

// ── Trust file: the pin missing, both missing (lines 1493, 1494) ──

/// SPEC.md lines 1493 and 1282: "the trust file present with the pin missing:
/// the vault loads with every fact kept, a pending removal included, and the
/// marker comes back" ("A trust file that names this vault id applies with the
/// pin missing …, and the next write restores the marker"). alice's revoke of
/// carol stops after the vault rename, so the new vault is in place and the
/// pending removal is in the trust file; the pin is deleted. The decisive step
/// is the load: it loads, leaves the trust file as it was, and bob's stale
/// fork, which lists carol, is refused as a removed key. The next write
/// (`murk add`) restores the marker and completes the removal.
///
/// Mutant: ignore the trust file when the pin is missing, or restore the
/// marker without taking the lock.
#[test]
fn row_pq_t_trust_file_pin_missing() {
    check("PQ-T-trust-file:pin-missing", |p| {
        let (w, c) = team3()?;
        let stale = stale_fork(&w, &c)?;
        let alice = w.m("alice");
        let ran = driver::revoke_stopped(alice, &c, StopAt::Rename);
        p.require(
            ran.stopped(),
            format!("the revoke stopped after the rename: {}", ran.summary()),
        )?;
        p.require(
            driver::pending_removal(alice, &c),
            "the trust file holds the pending removal",
        )?;
        let id = vault_id_of(&w)?;
        let new_vault = alice.vault();
        let records = driver::pq_records(alice).ok_or("alice has a trust file that reads")?;
        let paths = paths(alice)?;
        let pq_bytes = read(&paths.pq)?;
        Fault::PinMissing.apply(&paths)?;

        p.reached();
        let load = driver::load(alice);
        p.note(format!("the load with the pin missing: {}", load.summary()));
        p.target(
            load.ok,
            "the vault loads from the trust file with the pin missing",
        );
        p.target(
            read(&paths.pq).ok().as_deref() == Some(pq_bytes.as_slice()),
            "the load leaves the trust file as it was: a read never completes a pending removal",
        );
        p.target(
            driver::pq_records(alice).as_ref() == Some(&records)
                && driver::pending_removal(alice, &c),
            "every fact is kept, the pending removal included",
        );
        w.put("alice", &stale)?;
        removed_refusal(
            p,
            "bob's stale fork, which lists carol",
            &driver::load(alice),
        );
        w.put("alice", &new_vault)?;
        let save = driver::add(alice, "AFTER", "x", None);
        p.note(format!("the next write: {}", save.summary()));
        p.target(save.ok, "the next write goes through");
        p.target(
            driver::pin_marker(alice).is_some_and(|(vault, ever)| vault == id && !ever.is_empty()),
            "the next write restores the marker",
        );
        p.target(
            driver::pq_records(alice).is_some_and(|r| {
                r.removed.contains(&c)
                    && r.pending_removals.is_empty()
                    && records.pairs.iter().all(|pair| r.pairs.contains(pair))
            }),
            "the next write records the removal as committed and keeps every pair",
        );
        Ok(())
    });
}

/// SPEC.md lines 1494 and 1282: "both missing: the machine is fresh". alice's
/// pin and trust file are deleted. A keyed load, `murk trust` and a load of
/// bob's stale fork (which lists carol) give on alice's machine what they give
/// on a fresh clone of the same repository run as alice: the removal she
/// recorded is lost with the files, as the SPEC says, and no loss message is
/// shown. After `murk trust` her trust file holds no removal.
///
/// Mutant: keep a copy of the removals outside the two files, or refuse a
/// machine with neither file.
#[test]
fn row_pq_t_trust_file_both_missing() {
    check("PQ-T-trust-file:both-missing", |p| {
        let (mut w, c) = team3()?;
        let stale = stale_fork(&w, &c)?;
        driver::revoke(w.m("alice"), &c, &Revoke::default()).need("alice revokes carol")?;
        w.commit_push("alice", "revoke carol")?;
        w.fresh("ci", "alice")?;
        w.pull("ci")?;
        let (alice, ci) = (w.m("alice"), w.m("ci"));
        p.require(
            driver::pq_records(alice).is_some_and(|r| r.counts_removed(&c)),
            "alice's trust file records carol's removal",
        )?;
        Fault::BothMissing.apply(&paths(alice)?)?;
        w.wipe_trust("ci")?;

        p.reached();
        let same = |p: &mut Probe, what: &str, a: &Ran, b: &Ran| {
            p.note(format!(
                "{what}: alice {} / fresh clone {}",
                a.summary(),
                b.summary()
            ));
            p.target(
                a.ok == b.ok && !says_loss(a),
                format!(
                    "{what}: alice's machine does what a fresh machine does, with no loss message"
                ),
            );
        };
        same(p, "a keyed load", &driver::load(alice), &driver::load(ci));
        same(p, "`murk trust`", &driver::trust(alice), &driver::trust(ci));
        w.put("alice", &stale)?;
        w.put("ci", &stale)?;
        same(
            p,
            "a load of bob's stale fork",
            &driver::load(alice),
            &driver::load(ci),
        );
        p.target(
            driver::pq_records(alice).is_some_and(|r| r.removed.is_empty() && r.pending_removals.is_empty()),
            "after `murk trust` the trust file holds no removal: the machine lost them with the files",
        );
        Ok(())
    });
}

// ── Trust file: a crash during each atomic replace (line 1496) ──

/// SPEC.md lines 1496 and 1275: "a crash during each atomic replace (before
/// the rename and after it, before the directory fsync): the old or the new
/// file, never a mix". "Writing. … write a temporary file next to it, fsync
/// it, rename it over the trust file, and fsync the directory. So every crash
/// leaves either the old file or the new one."
///
/// **Assumption:** the stop hook ends whole steps only (lines 1508-1514), so
/// no point lies inside a replace. The row uses what is observable: (1) the
/// state a crash before the rename leaves, the old file and a half-written
/// temporary file beside it, changes nothing the next load does; (2) after
/// the save stopped at each of the five points, the trust file is a whole
/// file (it reads by the strict grammar) holding the facts of that step:
/// the pending record up to the rename, the committed removal and no pending
/// record after step 3; (3) the same temporary file beside the new file
/// changes nothing either. The crash between the rename and the directory
/// fsync leaves either file, which (1) and (2) cover.
///
/// Mutant: replace the trust file in place (truncate, then write), or read a
/// temporary file next to it.
#[test]
fn row_pq_t_trust_file_atomic() {
    check("PQ-T-trust-file:atomic", |p| {
        for at in STOPS {
            let (w, c) = team3()?;
            let alice = w.m("alice");
            let paths = paths(alice)?;
            let old = read(&paths.pq)?;
            let stray = PathBuf::from(format!("{}.tmp", paths.pq.display()));
            driver::load(alice).need("control: alice loads before the save")?;

            p.reached();
            put_file(&stray, &old[..old.len() / 2])?;
            let with_old = driver::load(alice);
            p.target(
                with_old.ok && read(&paths.pq).ok().as_deref() == Some(old.as_slice()),
                format!("before the rename of a replace: the old file stands and a half-written temporary file beside it changes nothing (stop {})", at.name()),
            );
            remove(&stray)?;
            let ran = driver::revoke_stopped(alice, &c, at);
            p.require(
                ran.stopped(),
                format!("the revoke stopped after {}: {}", at.name(), ran.summary()),
            )?;
            let now = read(&paths.pq)?;
            let checked = driver::pq_records_checked(alice);
            p.target(
                matches!(&checked, Some(Ok(_))),
                format!(
                    "after the stop at {} the trust file is a whole file, never a mix: {checked:?}",
                    at.name()
                ),
            );
            if let Some(Ok(r)) = &checked {
                let committed = matches!(at, StopAt::PqJson | StopAt::Pin);
                p.target(
                    now != old
                        && r.pending_removals.contains(&c) != committed
                        && r.removed.contains(&c) == committed,
                    format!(
                        "after the stop at {} the trust file holds the facts of that step ({})",
                        at.name(),
                        if committed {
                            "committed removal, no pending record"
                        } else {
                            "pending record"
                        }
                    ),
                );
            }
            let plain = driver::load(alice);
            put_file(&stray, &now[..now.len() / 2])?;
            let strayed = driver::load(alice);
            p.target(
                plain.ok == strayed.ok && plain.code == strayed.code && read(&paths.pq).ok().as_deref() == Some(now.as_slice()),
                format!("after the stop at {} a half-written temporary file beside the trust file changes nothing the next load does", at.name()),
            );
        }
        Ok(())
    });
}

// ── Trust file: no marker, another pin, a corrupt pin (lines 1497, 1498) ──

/// SPEC.md lines 1497, 1279 and 1282: "a corrupt trust file and one naming
/// another id with no marker in the pin: refused for a 4.0 vault". With the
/// pin deleted (no marker), a corrupt trust file and one naming another vault
/// id each refuse a keyed load and a save with the loss message ("the trust
/// file does not parse; or, for a 4.0 vault, the trust file names another
/// id"), change nothing, and `murk trust` recovers.
///
/// Mutant: refuse only when the pin carries the marker.
#[test]
fn row_pq_t_trust_file_no_marker() {
    check("PQ-T-trust-file:no-marker", |p| {
        for fault in [Fault::Corrupt, Fault::OtherId] {
            let w = World::team(&["alice", "bob"])?;
            let alice = w.m("alice");
            let id = vault_id_of(&w)?;
            let at = Subject {
                m: alice,
                vault: VAULT,
            };
            p.require(
                at.save("C1").ok,
                "control: a save goes through before the fault",
            )?;
            let paths = paths(alice)?;
            remove(&paths.pin)?;
            fault.apply(&paths)?;
            let broken = read(&paths.pq).ok();
            let before = Snap::of(alice);

            p.reached();
            let name = format!("{} and no marker", fault.name());
            loss_refusal(
                p,
                &format!("a keyed load with {name}"),
                &at.load(),
                &before,
                alice,
            );
            loss_refusal(
                p,
                &format!("a save with {name}"),
                &at.save("K"),
                &before,
                alice,
            );
            recovery_targets(p, &w, &id, broken.as_deref());
        }
        Ok(())
    });
}

/// SPEC.md lines 1497 and 1281: "for a 3.x vault the other-id file is ignored
/// with a warning and the corrupt one refused until `murk trust`, which keeps
/// its bytes aside". "For a 3.x vault, a trust file that names another vault
/// id is ignored with a warning. One that does not parse is refused as above,
/// because it may hold a 4.0 record of this id. `murk trust` on the 3.x vault
/// keeps its bytes aside as above and removes it, and records the vault as
/// 3.x." A 3.x machine (the pin has no marker) first finds a trust file for
/// another id beside its pin: the load goes on, with a warning, and leaves
/// the file. Then the file is corrupt: the load is refused with the loss
/// message, and `murk trust` keeps the bytes at `<hash>.pq.json.bad-<unix
/// time>`, removes the file, and leaves a pin with no marker; the vault loads.
///
/// Mutant: refuse a 3.x vault for a trust file that names another id, or
/// delete the corrupt file in `murk trust` without keeping its bytes.
#[test]
fn row_pq_t_trust_file_no_marker_legacy() {
    check("PQ-T-trust-file:no-marker-legacy", |p| {
        let w = World::team(&["alice"])?;
        let (l, _) = legacy_machine(&w, "legacy")?;
        let at = Subject {
            m: &l,
            vault: LEGACY,
        };
        let pq = pq_for(&l, LEGACY)?;
        put_file(&pq, &synthetic_pq(OTHER_ID))?;
        let ignored = read(&pq)?;

        p.reached();
        let load = at.load();
        p.note(format!(
            "the load beside a trust file for another id: {}",
            load.summary()
        ));
        p.target(
            load.ok,
            "a trust file for another vault id is ignored: the 3.x vault loads",
        );
        p.target(
            load.says("warn"),
            "the load warns about the ignored trust file",
        );
        p.target(
            read(&pq).ok().as_deref() == Some(ignored.as_slice()),
            "the ignored file is left as it is",
        );

        put_file(&pq, b"{\"v\":1,")?;
        let broken = read(&pq)?;
        let before = Snap::of(&l);
        loss_refusal(
            p,
            "a load of the 3.x vault beside a corrupt trust file",
            &at.load(),
            &before,
            &l,
        );
        let trust = at.trust();
        p.note(format!("murk trust: {}", trust.summary()));
        p.target(trust.ok, "`murk trust` on the 3.x vault goes through");
        let bad = driver::bad_files(&l);
        p.target(
            bad.len() == 1 && read(&bad[0]).ok().as_deref() == Some(broken.as_slice()),
            "`murk trust` keeps the unreadable bytes at <hash>.pq.json.bad-<unix time>",
        );
        p.target(
            !pq.exists(),
            "`murk trust` removes the unreadable trust file",
        );
        p.target(
            driver::pin_marker(&l).is_none(),
            "the vault is recorded as 3.x: the pin carries no marker",
        );
        p.target(at.load().ok, "after `murk trust` the 3.x vault loads");
        Ok(())
    });
}

/// SPEC.md lines 1498 and 1282: "a valid trust file with a pin naming another
/// vault id … the 4.0 vault loads from the trust file". "When the pin names
/// another vault id (an older murk accepted another vault at this path), the
/// trust file decides for its own vault id, and rule 6 is checked first: a 3.x
/// file with the trust file's id is refused as a downgrade, and a 4.0 vault
/// with that id loads and its next write replaces the marker, warning that the
/// pin named another vault." alice's pin is replaced by the 3.x pin of
/// another vault. The 4.0 vault loads, carol's removal stands (bob's stale
/// fork is refused), a 3.x file with the trust file's id is refused as a
/// downgrade, and alice's next save writes the marker and warns.
///
/// Mutant: let the pin's vault id decide over the trust file's, or leave the
/// foreign pin in place on a write.
#[test]
fn row_pq_t_trust_file_other_pin() {
    check("PQ-T-trust-file:other-pin", |p| {
        let (w, c) = team3()?;
        let stale = stale_fork(&w, &c)?;
        let alice = w.m("alice");
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        let id = vault_id_of(&w)?;
        let current = alice.vault();
        let generation = Vault4::parse(&current)?.generation();
        let legacy = forge::legacy_vault_with_id(&id, generation + 1000, VAULT)?;
        let records = driver::pq_records(alice).ok_or("alice has a trust file that reads")?;
        p.require(
            records.counts_removed(&c),
            "alice's trust file records carol's removal",
        )?;
        let paths = paths(alice)?;
        let foreign = serde_json::json!({
            "v": murk_cli::pins::PIN_VERSION,
            "vault_id": OTHER_ID,
            "generation": 3,
            "trusted": ["age1foreign"],
            "ever_trusted": ["age1foreign"],
            "was_signed": true,
        });
        put_file(
            &paths.pin,
            &serde_json::to_vec_pretty(&foreign).unwrap_or_default(),
        )?;
        let pq_bytes = read(&paths.pq)?;

        p.reached();
        let load = driver::load(alice);
        p.note(format!(
            "the load with a pin for another vault: {}",
            load.summary()
        ));
        p.target(
            load.ok,
            "the 4.0 vault loads from the trust file when the pin names another vault id",
        );
        p.target(
            read(&paths.pq).ok().as_deref() == Some(pq_bytes.as_slice()),
            "the load leaves the trust file as it was",
        );
        w.put("alice", &stale)?;
        removed_refusal(
            p,
            "bob's stale fork, which lists carol",
            &driver::load(alice),
        );
        w.put("alice", &legacy)?;
        let downgrade = driver::load(alice);
        p.note(format!(
            "a 3.x file with the trust file's id: {}",
            downgrade.summary()
        ));
        p.target(
            downgrade.refused() && says_downgrade(&downgrade),
            "a 3.x file with the trust file's id is refused as a downgrade, rule 6 first",
        );
        w.put("alice", &current)?;
        let save = driver::add(alice, "AFTER", "x", None);
        p.note(format!("the next write: {}", save.summary()));
        p.target(save.ok, "the next write goes through");
        p.target(
            save.says("another vault"),
            "the write warns that the pin named another vault",
        );
        p.target(
            driver::pin_marker(alice).is_some_and(|(vault, ever)| vault == id && !ever.is_empty()),
            "the next write replaces the pin with the marker of this vault",
        );
        Ok(())
    });
}

/// SPEC.md lines 1498 and 1282: "a valid trust file … with a corrupt pin …
/// deleting the corrupt pin keeps every fact". "When the pin cannot be parsed,
/// the 3.0 error applies, and deleting the pin, as it advises, is safe: every
/// 4.0 fact is in the trust file." alice's pin is overwritten with text that
/// is not JSON: the load is refused with the 3.0 error ("trust pin … is
/// corrupt … delete it") and changes nothing. After the pin is deleted the
/// vault loads, the trust file is as it was, and carol's removal still
/// stands.
///
/// Mutant: keep a copy of the removals in the pin, or rebuild the trust file
/// when the pin is deleted.
#[test]
fn row_pq_t_trust_file_corrupt_pin() {
    check("PQ-T-trust-file:corrupt-pin", |p| {
        let (w, c) = team3()?;
        let stale = stale_fork(&w, &c)?;
        let alice = w.m("alice");
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        let records = driver::pq_records(alice).ok_or("alice has a trust file that reads")?;
        p.require(
            records.counts_removed(&c),
            "alice's trust file records carol's removal",
        )?;
        let paths = paths(alice)?;
        put_file(&paths.pin, b"{not json")?;
        let before = Snap::of(alice);

        p.reached();
        let refused = driver::load(alice);
        refused_unchanged(p, "a load with a corrupt pin", &refused, &before, alice);
        p.target(
            refused.says("corrupt") && refused.says("delete it"),
            "the refusal is the 3.0 pin error: the pin is corrupt, delete it",
        );
        remove(&paths.pin)?;
        let pq_bytes = read(&paths.pq)?;
        let load = driver::load(alice);
        p.note(format!(
            "the load after deleting the pin: {}",
            load.summary()
        ));
        p.target(
            load.ok,
            "after the corrupt pin is deleted the vault loads from the trust file",
        );
        p.target(
            read(&paths.pq).ok().as_deref() == Some(pq_bytes.as_slice())
                && driver::pq_records(alice).as_ref() == Some(&records),
            "every fact in the trust file is kept",
        );
        w.put("alice", &stale)?;
        removed_refusal(
            p,
            "bob's stale fork, which lists carol",
            &driver::load(alice),
        );
        Ok(())
    });
}

// ── Trust file: the loss state against each kind of load (line 1499) ──

/// alice, bob and carol share a vault with a shared value `DB`, a live grant
/// `ci` on it and a grant `old` that alice revoked. Returns the world, the
/// inputs of a keyed merge on alice's machine and the `MURK_TRUSTED_SIGNERS`
/// entries of the three members.
fn loads_world() -> Result<(World, Inputs, Vec<String>), String> {
    let (w, _) = team3()?;
    let alice = w.m("alice");
    driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
    driver::grant(alice, "ci", &["DB"], &w.grant_file("ci"), false).need("alice mints ci")?;
    driver::grant(alice, "old", &["DB"], &w.grant_file("old"), false).need("alice mints old")?;
    driver::grant_revoke(alice, "old").need("alice revokes old")?;
    let inputs = pq_inputs(&w)?;
    let signers = entries(&w, &["alice", "bob", "carol"]);
    Ok((w, inputs, signers))
}

/// SPEC.md lines 1499 and 1279: "the loss state against each kind of load:
/// keyed operator loads, `MURK_TRUSTED_SIGNERS` loads, saves, keyed merges and
/// `murk trust` are refused; a grant load and `verify --signature-only` are
/// not". The loss rule also names `murk diff` (line 1279) and `murk trust`
/// "other than the recovery". alice's trust file is corrupt. A keyed load, a
/// load under `MURK_TRUSTED_SIGNERS`, a save, a keyed merge, `murk diff` and
/// `murk trust --re-add` of the revoked grant are each refused with the loss
/// message and change nothing; a grant load of `ci` and `murk verify
/// --signature-only` with no key go through and leave the files as they were.
/// Every one of them goes through before the file is corrupted (the controls).
///
/// Mutant: apply the loss rule to the grant load or to `verify
/// --signature-only`, or leave one of the other loads out of it.
#[test]
fn row_pq_t_trust_file_loss_loads() {
    check("PQ-T-trust-file:loss-loads", |p| {
        let (w, inputs, signers) = loads_world()?;
        let alice = w.m("alice");
        let pq = Subject {
            m: alice,
            vault: VAULT,
        };
        let key = w.grant_file("ci");
        let old = w
            .grant_key("old")
            .ok_or("the key file of old")?
            .recipient_fp()
            .to_string();
        p.require(pq.load().ok, "control: a keyed load goes through")?;
        p.require(
            driver::load_trusting(alice, &signers).ok,
            "control: a load under MURK_TRUSTED_SIGNERS goes through",
        )?;
        p.require(pq.merge(&inputs)?.ok, "control: a keyed merge goes through")?;
        p.require(pq.save("C1").ok, "control: a save goes through")?;
        p.require(
            driver::diff(alice, "HEAD").ok,
            "control: `murk diff` goes through",
        )?;
        p.require(
            driver::grant_load(alice, &key).ok,
            "control: a grant load goes through",
        )?;
        p.require(
            driver::verify_signature_only(alice, &signers).ok,
            "control: `murk verify --signature-only` goes through",
        )?;
        p.require(
            driver::trust_re_add(alice, &old).ok,
            "control: `murk trust --re-add` of old goes through",
        )?;
        Fault::Corrupt.apply(&paths(alice)?)?;
        let before = Snap::of(alice);

        p.reached();
        loss_refusal(p, "a keyed load", &pq.load(), &before, alice);
        loss_refusal(
            p,
            "a load under MURK_TRUSTED_SIGNERS",
            &driver::load_trusting(alice, &signers),
            &before,
            alice,
        );
        loss_refusal(p, "a save", &pq.save("C2"), &before, alice);
        loss_refusal(p, "a keyed merge", &pq.merge(&inputs)?, &before, alice);
        loss_refusal(
            p,
            "`murk diff`",
            &driver::diff(alice, "HEAD"),
            &before,
            alice,
        );
        loss_refusal(
            p,
            "`murk trust --re-add` (the loss rule covers `murk trust` other than the recovery)",
            &driver::trust_re_add(alice, &old),
            &before,
            alice,
        );
        let grant = driver::grant_load(alice, &key);
        p.note(format!("a grant load: {}", grant.summary()));
        p.target(
            grant.ok,
            "a grant load reads no trust file and is not refused",
        );
        let signature = driver::verify_signature_only(alice, &signers);
        p.note(format!("verify --signature-only: {}", signature.summary()));
        p.target(
            signature.ok,
            "`murk verify --signature-only` reads no trust file and is not refused",
        );
        p.target(before.holds(alice), "neither of them changes a file");
        Ok(())
    });
}

/// SPEC.md lines 1499 and 1278: "a `MURK_TRUSTED_SIGNERS` load on a machine
/// with no files writes nothing". "On a machine with no trust file it writes
/// nothing, not even a marker, so that it never leaves a pin that reads as
/// 3.x." A fresh clone run as alice loads the vault under
/// `MURK_TRUSTED_SIGNERS` naming the three members: the load goes through, and
/// the pin directory still holds no file of any kind. Control: a keyed `murk
/// trust` on a second fresh clone does write records.
///
/// Mutant: write a pin (or a marker) on a load under `MURK_TRUSTED_SIGNERS`
/// when the machine has none.
#[test]
fn row_pq_t_trust_file_ci_no_files() {
    check("PQ-T-trust-file:ci-no-files", |p| {
        let (mut w, _) = team3()?;
        let signers = entries(&w, &["alice", "bob", "carol"]);
        w.fresh("ci-keyed", "alice")?;
        w.pull("ci-keyed")?;
        driver::trust(w.m("ci-keyed")).need("a keyed `murk trust` on a fresh machine")?;
        p.require(
            !tree(&driver::pin_dir(w.m("ci-keyed"))).is_empty(),
            "control: a keyed `murk trust` writes records",
        )?;
        w.fresh("ci", "alice")?;
        w.pull("ci")?;
        let ci = w.m("ci");
        p.require(
            tree(&driver::pin_dir(ci)).is_empty(),
            "the CI machine has no file",
        )?;

        p.reached();
        let load = driver::load_trusting(ci, &signers);
        p.note(format!(
            "the load under MURK_TRUSTED_SIGNERS: {}",
            load.summary()
        ));
        p.target(load.ok, "the load under MURK_TRUSTED_SIGNERS goes through");
        p.target(
            tree(&driver::pin_dir(ci)).is_empty(),
            "it writes nothing: no trust file, no marker, no pin",
        );
        p.target(
            driver::pin_file(ci).is_none(),
            "it leaves no pin that reads as 3.x",
        );
        Ok(())
    });
}

// ── Trust file: recovery (line 1500) ──

/// alice, bob and carol share a vault with a shared value `DB`. alice revoked
/// carol, then minted the grant `ci`, revoked it and re-admitted it with `murk
/// trust --re-add` (a decision only her trust file holds; it is her last
/// write). Returns the world and the grant's recipient fingerprint.
fn recovery_world() -> Result<(World, String), String> {
    let (w, c) = team3()?;
    let alice = w.m("alice");
    driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
    driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
    driver::grant(alice, "ci", &["DB"], &w.grant_file("ci"), false).need("alice mints ci")?;
    w.commit_push("alice", "a grant")?;
    driver::grant_revoke(alice, "ci").need("alice revokes ci")?;
    w.commit_push("alice", "the grant revoked")?;
    let grant = w
        .grant_key("ci")
        .ok_or("the key file of ci")?
        .recipient_fp()
        .to_string();
    driver::trust_re_add(alice, &grant).need("alice re-admits ci")?;
    let records = driver::pq_records(alice).ok_or("alice has a trust file that reads")?;
    if records.readmitted_grants.is_empty() || !records.counts_removed(&c) {
        return Err("alice's trust file holds neither the re-admission nor the removal".into());
    }
    Ok((w, grant))
}

/// SPEC.md lines 1500 and 1280: "recovery: the unreadable file's old bytes are
/// at `<hash>.pq.json.bad-<unix time>` before the new file exists … and an
/// earlier `--re-add` is not brought back". "No recovery reads a fact from an
/// old or partial file, so a removal, a confirmation or a `--re-add` decision
/// is never brought back from a stale copy: an earlier `--re-add` has to be
/// made again." alice's trust file holds a removal and the re-admission of a
/// revoked grant. For a corrupt file and for one naming another vault id, `murk
/// trust` keeps the old bytes in one `.bad-<unix time>` file (a time close to
/// now, not newer than the new file) and writes the new file from the vault
/// alone: no removal, no re-admission.
///
/// Mutant: read the facts of the `.bad-` file into the new trust file, or
/// keep the old bytes only after the new file is written.
#[test]
fn row_pq_t_trust_file_recovery_kept() {
    check("PQ-T-trust-file:recovery-kept", |p| {
        for fault in [Fault::Corrupt, Fault::OtherId] {
            let (w, _) = recovery_world()?;
            let alice = w.m("alice");
            let id = vault_id_of(&w)?;
            let paths = paths(alice)?;
            fault.apply(&paths)?;
            let broken = read(&paths.pq)?;

            p.reached();
            recovery_targets(p, &w, &id, Some(&broken));
            let bad = driver::bad_files(alice);
            p.target(
                bad.len() == 1,
                format!("{}: one file keeps the old bytes", fault.name()),
            );
            let stamp = bad
                .first()
                .and_then(|f| f.to_str())
                .and_then(|name| name.rsplit_once(".bad-"))
                .and_then(|(_, time)| time.parse::<u64>().ok());
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            p.target(
                stamp.is_some_and(|t| t.abs_diff(now) < 600),
                format!(
                    "{}: the name of the kept file ends in the unix time",
                    fault.name()
                ),
            );
            let modified = |path: &Path| fs::metadata(path).and_then(|m| m.modified()).ok();
            p.target(
                bad.first().and_then(|f| modified(f)) <= modified(&paths.pq),
                format!(
                    "{}: the old bytes were kept before the new file was written",
                    fault.name()
                ),
            );
            p.target(
                driver::pq_records(alice).is_some_and(|r| r.readmitted_grants.is_empty()),
                format!("{}: the earlier --re-add is not brought back", fault.name()),
            );
        }
        Ok(())
    });
}

/// SPEC.md lines 1500 and 1280: "a crash between the two leaves the vault
/// refused". "Before it writes anything, it keeps the old bytes … Until the new
/// file is durable, the marker keeps every load refused."
///
/// **Assumption:** the stop hook has no point between keeping the old bytes and
/// writing the new file (lines 1508-1514), so the state a crash there leaves is
/// written by the row: the corrupt file still in place (the old bytes are
/// hard-linked, not moved) and a copy of it at `<hash>.pq.json.bad-<unix
/// time>`, an hour old so a later one cannot collide. The load and the save
/// are refused with the loss message and change nothing, and `murk trust`
/// then finishes the recovery: one of the kept files holds the old bytes, the
/// new file is the vault's and brings back no earlier `--re-add`.
///
/// Mutant: read the newest `.bad-` file as the trust file when the real one is
/// unreadable, or let a `.bad-` file already there stop the recovery.
#[test]
fn row_pq_t_trust_file_recovery_crash() {
    check("PQ-T-trust-file:recovery-crash", |p| {
        let (w, _) = recovery_world()?;
        let alice = w.m("alice");
        let id = vault_id_of(&w)?;
        let paths = paths(alice)?;
        Fault::Corrupt.apply(&paths)?;
        let broken = read(&paths.pq)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(3600, |d| d.as_secs());
        let kept = PathBuf::from(format!(
            "{}.bad-{}",
            paths.pq.display(),
            now.saturating_sub(3600)
        ));
        put_file(&kept, &broken)?;
        let before = Snap::of(alice);
        let at = Subject {
            m: alice,
            vault: VAULT,
        };

        p.reached();
        loss_refusal(
            p,
            "a load after a crash between keeping the bytes and writing the file",
            &at.load(),
            &before,
            alice,
        );
        loss_refusal(
            p,
            "a save after the same crash",
            &at.save("K"),
            &before,
            alice,
        );
        recovery_targets(p, &w, &id, Some(&broken));
        p.target(
            driver::pq_records(alice).is_some_and(|r| r.readmitted_grants.is_empty()),
            "the earlier --re-add is not brought back",
        );
        Ok(())
    });
}

// ── Trust file: every 4.0 write needs the lock and a writable trust file (line 1501) ──

/// What stops a write from taking the pin lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cond {
    NoHome,
    ReadOnlyPinDir,
    NoSignerPin,
}

impl Cond {
    fn name(self) -> &'static str {
        match self {
            Self::NoHome => "no home directory",
            Self::ReadOnlyPinDir => "a read-only pin directory",
            Self::NoSignerPin => "MURK_NO_SIGNER_PIN",
        }
    }

    /// A fragment of the cause and the fix SPEC.md line 1276 names: "set
    /// `HOME` to a writable absolute directory, make D writable, or unset
    /// `MURK_NO_SIGNER_PIN`".
    fn cause(self) -> &'static str {
        match self {
            Self::NoHome => "HOME",
            Self::ReadOnlyPinDir => "writable",
            Self::NoSignerPin => "MURK_NO_SIGNER_PIN",
        }
    }
}

/// The writes of SPEC.md line 1501: "save, keyed merge, grant write, revoke".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Save,
    Merge,
    Grant,
    Revoke,
}

impl Op {
    const ALL: [Self; 4] = [Self::Save, Self::Merge, Self::Grant, Self::Revoke];

    fn name(self) -> &'static str {
        match self {
            Self::Save => "save",
            Self::Merge => "keyed merge",
            Self::Grant => "grant write",
            Self::Revoke => "revoke",
        }
    }
}

/// What the machine holds: "with and without a pin, and with a valid trust
/// file and no marker".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Records {
    /// The pin (with its marker) and the trust file.
    Full,
    /// A valid trust file and no pin, so no marker.
    NoMarker,
    /// Neither file: a fresh machine.
    Fresh,
}

impl Records {
    const ALL: [Self; 3] = [Self::Full, Self::NoMarker, Self::Fresh];

    fn name(self) -> &'static str {
        match self {
            Self::Full => "a pin and a trust file",
            Self::NoMarker => "a valid trust file and no marker",
            Self::Fresh => "no pin and no trust file",
        }
    }

    /// Put the files in this state (each state removes files the one before
    /// held, so go in the order of [`Records::ALL`]).
    fn apply(self, paths: &Paths) -> Result<(), String> {
        match self {
            Self::Full => Ok(()),
            Self::NoMarker => Fault::PinMissing.apply(paths),
            Self::Fresh => Fault::BothMissing.apply(paths),
        }
    }
}

/// A directory that is read-only until this is dropped.
struct ReadOnly(PathBuf);

impl ReadOnly {
    fn on(dir: &Path) -> Result<Self, String> {
        set_mode(dir, 0o555)?;
        Ok(Self(dir.to_path_buf()))
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        let _ = set_mode(&self.0, 0o755);
    }
}

/// The world of the write rows: alice, bob, carol and dave share a vault
/// holding `DB`. Every write has gone through once on alice's machine (the
/// controls: a keyed merge, a save, a grant write, and a revoke of dave).
struct Rig {
    w: World,
    /// carol's recipient fingerprint, the member the refused revokes name.
    c: String,
    inputs: Inputs,
}

fn write_rig(p: &Probe) -> Result<Rig, String> {
    let w = World::team(&["alice", "bob", "carol", "dave"])?;
    let c = w.key("carol").recipient_fp().to_string();
    let d = w.key("dave").recipient_fp().to_string();
    let alice = w.m("alice");
    driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
    let inputs = pq_inputs(&w)?;
    let pq = Subject {
        m: alice,
        vault: VAULT,
    };
    p.require(pq.merge(&inputs)?.ok, "control: a keyed merge goes through")?;
    p.require(pq.save("C1").ok, "control: a save goes through")?;
    p.require(
        driver::grant(alice, "ctl", &["DB"], &w.grant_file("ctl"), false).ok,
        "control: a grant write goes through",
    )?;
    p.require(
        driver::revoke(alice, &d, &Revoke::default()).ok,
        "control: a revoke goes through",
    )?;
    Ok(Rig { w, c, inputs })
}

/// One write on alice's machine under `cond`; `n` makes the names it uses
/// new.
fn run_op(rig: &Rig, op: Op, cond: Cond, n: usize) -> Result<Ran, String> {
    let m = rig.w.m("alice");
    let (env, unset): (&[(&str, &str)], &[&str]) = match cond {
        Cond::NoHome => (&[], &["HOME"]),
        Cond::NoSignerPin => (&[("MURK_NO_SIGNER_PIN", "1")], &[]),
        Cond::ReadOnlyPinDir => (&[], &[]),
    };
    let key = format!("W{n}");
    let name = format!("grant{n}");
    let out = rig.w.grant_file(&name).display().to_string();
    Ok(match op {
        Op::Save => murk_run(m, &["add", &key], Some("v"), env, unset),
        Op::Merge => return merge_by_hand(m, VAULT, &rig.inputs, env, unset),
        Op::Grant => murk_run(
            m,
            &[
                "agent", "grant", "--name", &name, "--only", "DB", "--out", &out, "--force",
            ],
            None,
            env,
            unset,
        ),
        Op::Revoke => murk_run(m, &["circle", "revoke", &rig.c, "--yes"], None, env, unset),
    })
}

/// One arm of the write rows: every write under `cond`, with the pin and the
/// trust file, with a valid trust file and no marker, and with neither.
fn writes_arm(id: &'static str, cond: Cond) {
    check(id, |p| {
        let rig = write_rig(p)?;
        let alice = rig.w.m("alice");
        let paths = paths(alice)?;
        let mut n = 0;
        for records in Records::ALL {
            records.apply(&paths)?;
            let _guard = if cond == Cond::ReadOnlyPinDir {
                Some(ReadOnly::on(&driver::pin_dir(alice))?)
            } else {
                None
            };
            for op in Op::ALL {
                n += 1;
                let before = Snap::of(alice);
                p.reached();
                let ran = run_op(&rig, op, cond, n)?;
                let what = format!(
                    "a {} with {} and {}",
                    op.name(),
                    cond.name(),
                    records.name()
                );
                refused_unchanged(p, &what, &ran, &before, alice);
                p.target(
                    says_write_refused(&ran),
                    format!("{what} says murk cannot write a post-quantum vault here and that a write needs the trust records"),
                );
                p.target(
                    ran.says(cond.cause()),
                    format!("{what} names the cause and the fix ({})", cond.cause()),
                );
            }
            if cond == Cond::NoSignerPin && records != Records::Fresh {
                let before = Snap::of(alice);
                let load = murk_run(
                    alice,
                    &["export", "--json"],
                    None,
                    &[("MURK_NO_SIGNER_PIN", "1")],
                    &[],
                );
                p.note(format!(
                    "a 4.0 load under MURK_NO_SIGNER_PIN with {}: {}",
                    records.name(),
                    load.summary()
                ));
                p.target(
                    load.ok && before.holds(alice),
                    format!("a 4.0 load under MURK_NO_SIGNER_PIN with {} still works and writes nothing", records.name()),
                );
            }
        }
        Ok(())
    });
}

/// SPEC.md lines 1501 and 1276: "every 4.0 write (save, keyed merge, grant
/// write, revoke) with no home directory …, with and without a pin, and with
/// a valid trust file and no marker: refused before anything is written, with
/// the cause and the fix". "with no home directory … every other 4.0 write is
/// refused before anything is written: "murk cannot write a post-quantum vault
/// here: C. A post-quantum write needs this machine's trust records. F"". Each
/// write runs with `HOME` unset against the three states of the machine's
/// files; each is refused with the message and `HOME` named, and the vault,
/// the working directory and every file of the pin directory are as they were
/// (line 1503). Every write went through before (the controls).
///
/// Mutant: let a write with no home directory go on without a trust file, or
/// stage the new vault before it checks for the home directory.
#[test]
fn row_pq_t_trust_file_writes_no_home() {
    writes_arm("PQ-T-trust-file:writes-no-home", Cond::NoHome);
}

/// SPEC.md lines 1501 and 1276, a read-only pin directory: the pin directory
/// is made read-only (mode 0555) for each of the three states of the files;
/// every write is refused before anything is written, naming the directory
/// that must be writable.
///
/// Mutant: fall back to a write with no trust file when the pin directory is
/// not writable.
#[test]
fn row_pq_t_trust_file_writes_read_only() {
    writes_arm("PQ-T-trust-file:writes-read-only", Cond::ReadOnlyPinDir);
}

/// SPEC.md lines 1501 and 1276, `MURK_NO_SIGNER_PIN`: every write is refused
/// before anything is written, naming the variable ("unset
/// `MURK_NO_SIGNER_PIN`"), with the pin and the trust file as they were, for
/// each of the three states. "A 4.0 load under `MURK_NO_SIGNER_PIN` still
/// works": with a pin and a trust file, and with a trust file and no marker, a
/// load goes through and writes nothing.
///
/// Mutant: let a 4.0 save skip the trust file under `MURK_NO_SIGNER_PIN`, as a
/// 3.x save skips the pin, or refuse the load.
#[test]
fn row_pq_t_trust_file_writes_no_signer_pin() {
    writes_arm("PQ-T-trust-file:writes-no-signer-pin", Cond::NoSignerPin);
}

// ── Trust file: no --shares-identity-with, no completed removal on a read (lines 1502, 1503) ──

/// SPEC.md lines 1502 and 1283: "`murk trust --shares-identity-with` on a 4.0
/// vault: refused with the message of rule 7, nothing changed". "`murk trust
/// --shares-identity-with` never runs for a 4.0 vault or a path whose records
/// say 4.0 …: '`--shares-identity-with` is not available for post-quantum
/// vaults. Keep one vault file, delete the copy, then review the kept one
/// with `murk trust`'." alice's tree holds the vault and a signed copy of it
/// under the name `copy.murk`, committed. Each of the two `murk trust
/// --shares-identity-with` runs (naming the copy from the vault, and the
/// vault from the copy) is refused with that message and changes no file.
/// Control: `murk trust` on the vault went through before the copy existed.
///
/// Mutant: let `--shares-identity-with` run for a 4.0 vault, recording a
/// retirement or deleting the records of the other path.
#[test]
fn row_pq_t_trust_file_shares_identity() {
    check("PQ-T-trust-file:shares-identity", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        let (first, second) = (
            Subject {
                m: alice,
                vault: VAULT,
            },
            Subject {
                m: alice,
                vault: COPY,
            },
        );
        p.require(
            first.trust().ok,
            "control: `murk trust` on the vault goes through",
        )?;
        let mut copy = w.vault("alice")?;
        copy.json.set("vault_name", Json::str(COPY));
        copy.sign(&w.key("alice"));
        put_file(&alice.dir.join(COPY), &copy.bytes())?;
        w.commit("alice", "a copy of the vault under another name")?;
        let before = Snap::of(alice);

        p.reached();
        for (at, other) in [(&first, COPY), (&second, VAULT)] {
            let what = format!(
                "`murk trust --vault {} --shares-identity-with {other}`",
                at.vault
            );
            let ran = at.shares(other);
            refused_unchanged(p, &what, &ran, &before, alice);
            p.target(
                says_shares(&ran),
                format!(
                    "{what} says --shares-identity-with is not available for post-quantum vaults"
                ),
            );
        }
        Ok(())
    });
}

/// SPEC.md lines 1503 and 1300: "a read never completes a pending removal, it
/// applies it". alice's revoke of carol stops after the vault rename: the new
/// vault is in place and the trust file holds the pending removal. A keyed
/// load, a load under `MURK_TRUSTED_SIGNERS` and `murk verify` of the new vault
/// go through and leave every file as it was, the pending record included.
/// With bob's stale fork (which lists carol) at the path the same three apply
/// the removal (refused, naming `murk trust --re-add`) and leave every file as
/// it was. Only the next write completes it: carol is then in `removed` and the
/// pending record is gone.
///
/// Mutant: complete a pending removal (write `removed`, drop the pending
/// record) in a read that can write.
#[test]
fn row_pq_t_trust_file_read_pending() {
    check("PQ-T-trust-file:read-pending", |p| {
        let (w, c) = team3()?;
        let stale = stale_fork(&w, &c)?;
        let signers = entries(&w, &["alice", "bob", "carol"]);
        let alice = w.m("alice");
        let ran = driver::revoke_stopped(alice, &c, StopAt::Rename);
        p.require(
            ran.stopped() && driver::pending_removal(alice, &c),
            format!(
                "the revoke stopped after the rename with a pending removal: {}",
                ran.summary()
            ),
        )?;
        let new_vault = alice.vault();
        let reads = |m: &Machine| {
            [
                ("a keyed load", driver::load(m)),
                (
                    "a load under MURK_TRUSTED_SIGNERS",
                    driver::load_trusting(m, &signers),
                ),
                ("`murk verify`", driver::verify(m)),
            ]
        };
        let before = Snap::of(alice);

        p.reached();
        for (what, ran) in reads(alice) {
            p.note(format!("{what} of the new vault: {}", ran.summary()));
            p.target(ran.ok, format!("{what} of the new vault goes through"));
            p.target(
                before.holds(alice) && driver::pending_removal(alice, &c),
                format!(
                    "{what} leaves every file as it was: the removal is applied, not completed"
                ),
            );
        }
        w.put("alice", &stale)?;
        let before = Snap::of(alice);
        for (what, ran) in reads(alice) {
            removed_refusal(p, &format!("{what} of bob's stale fork"), &ran);
            p.target(
                before.holds(alice) && driver::pending_removal(alice, &c),
                format!("{what} of bob's stale fork leaves every file as it was"),
            );
        }
        w.put("alice", &new_vault)?;
        let save = driver::add(alice, "AFTER", "x", None);
        p.note(format!("the next write: {}", save.summary()));
        p.target(save.ok, "the next write goes through");
        p.target(
            driver::pq_records(alice).is_some_and(|r| r.removed.contains(&c) && r.pending_removals.is_empty()),
            "only the next write completes the removal: carol is in `removed`, the pending record is gone",
        );
        Ok(())
    });
}

// ── Trust file in every mode (SPEC.md lines 1278 and 1478) ──

/// A forgery shared with `PQ-T-epochs:reused`: `base` re-sealed as `by` with
/// the edit and the generation one above.
fn forged(
    base: &Vault4,
    by: &Member,
    edit: impl FnOnce(&mut Vault4) -> Result<(), String>,
) -> Result<Vec<u8>, String> {
    let mut v = base.clone();
    edit(&mut v)?;
    v.json.set("generation", Json::num(base.generation() + 1));
    v.sign(by);
    Ok(v.bytes())
}

fn prod() -> Aud {
    Aud::Group("prod".to_string())
}

/// `b`, a member of `prod`, adds `c` to `prod` the lazy way: the same key is
/// wrapped under the same epoch to `a`, `b` and `c` and the meta lists `c` in
/// the group, with no rotation. Signed by `b`, compliant in everything else.
fn lazy_add(base: &Vault4, a: &Member, b: &Member, c: &Member) -> Result<Vec<u8>, String> {
    let id = base.vault_id().ok_or("the vault has no id")?;
    let (epoch, _) = base.envelope(&prod()).ok_or("no prod envelope")?;
    let key = base
        .audience_key(&prod(), b)
        .ok_or("bob cannot unwrap prod")?;
    let to: Vec<age::pq::Recipient> = [a, b, c].iter().map(|m| m.recipient()).collect();
    forged(base, b, |v| {
        forge::edit_meta(v, b, |meta| {
            if let Some(list) = meta
                .get_mut("groups")
                .and_then(|g| g.get_mut("prod"))
                .and_then(Value::as_array_mut)
            {
                list.push(Value::String(c.recipient_fp().to_string()));
            }
        })?;
        forge::set_place(
            v,
            &vault4::Place::Wrap(prod()),
            &vault4::wrap(&to, &id, &prod(), &epoch, &key),
        )
    })
}

/// SPEC.md lines 1478 and 1278: "With a valid trust file and no pin, a load
/// under `MURK_TRUSTED_SIGNERS` applies its removals". "A valid trust file
/// applies in full in every load mode. Under `MURK_TRUSTED_SIGNERS` the
/// variable names the trusted signers and their pairs, as in 3.0, and every
/// other fact of the trust file (removals, …) applies as on any keyed load.
/// Such a load writes no trust fact." alice revoked carol; her pin is
/// deleted. A load of bob's stale fork (which lists carol) under
/// `MURK_TRUSTED_SIGNERS` naming the members is refused, naming `murk trust
/// --re-add`, and writes nothing. Control: the same load by a fresh clone, with
/// no trust file, goes through.
///
/// Mutant: apply the trust file's facts only to loads that do not set
/// `MURK_TRUSTED_SIGNERS`.
#[test]
fn row_pq_t_trust_file_every_mode_removal() {
    check("PQ-T-trust-file:every-mode-removal", |p| {
        let (mut w, c) = team3()?;
        let stale = stale_fork(&w, &c)?;
        driver::revoke(w.m("alice"), &c, &Revoke::default()).need("alice revokes carol")?;
        w.commit_push("alice", "revoke carol")?;
        let signers = entries(&w, &["alice", "bob", "carol"]);
        w.fresh("ci", "alice")?;
        w.put("ci", &stale)?;
        p.require(
            driver::load_trusting(w.m("ci"), &signers).ok,
            "control: a CI machine with no trust file loads the stale fork under MURK_TRUSTED_SIGNERS",
        )?;
        let alice = w.m("alice");
        Fault::PinMissing.apply(&paths(alice)?)?;
        w.put("alice", &stale)?;
        let before = Snap::of(alice);

        p.reached();
        let ran = driver::load_trusting(alice, &signers);
        removed_refusal(
            p,
            "a load of the stale fork under MURK_TRUSTED_SIGNERS",
            &ran,
        );
        p.target(before.holds(alice), "the load writes no trust fact");
        Ok(())
    });
}

/// SPEC.md lines 1478 and 1278, kinds: with a valid trust file and no pin, a
/// load under `MURK_TRUSTED_SIGNERS` applies the kind the trust file records.
/// alice's pin is deleted; a 3.x vault made by murk and given the 4.0 vault's
/// id is put in place. The load under `MURK_TRUSTED_SIGNERS` is refused as a
/// downgrade and writes nothing. Control: the 4.0 vault loads under the same
/// variable.
///
/// Mutant: skip the kind comparison in a load under `MURK_TRUSTED_SIGNERS`.
#[test]
fn row_pq_t_trust_file_every_mode_kind() {
    check("PQ-T-trust-file:every-mode-kind", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        let signers = entries(&w, &["alice", "bob"]);
        let id = vault_id_of(&w)?;
        let generation = w.vault("alice")?.generation();
        let legacy = forge::legacy_vault_with_id(&id, generation + 1000, VAULT)?;
        Fault::PinMissing.apply(&paths(alice)?)?;
        p.require(
            driver::load_trusting(alice, &signers).ok,
            "control: the 4.0 vault loads under MURK_TRUSTED_SIGNERS with a trust file and no pin",
        )?;
        w.put("alice", &legacy)?;
        let before = Snap::of(alice);

        p.reached();
        let ran = driver::load_trusting(alice, &signers);
        p.note(format!("the load of the 3.x file: {}", ran.summary()));
        p.target(
            ran.refused() && says_downgrade(&ran),
            "a 3.x file at the 4.0 vault's id is refused as a downgrade under MURK_TRUSTED_SIGNERS",
        );
        p.target(before.holds(alice), "the load writes nothing");
        Ok(())
    });
}

/// SPEC.md lines 1478 and 1278, epochs: with a valid trust file and no pin, a
/// load under `MURK_TRUSTED_SIGNERS` applies the epochs the trust file
/// recorded. alice, bob and carol share a vault with the group `prod` (alice
/// and bob); every machine loaded it; alice's pin is deleted. bob adds carol to
/// `prod` the lazy way (the same epoch, no rotation) and signs; alice's load
/// under `MURK_TRUSTED_SIGNERS` refuses the file as tampering and writes
/// nothing. Control: a copy bob signed with the member set unchanged loads.
///
/// Mutant: skip the epoch comparison (rule 5) in a load under
/// `MURK_TRUSTED_SIGNERS`.
#[test]
fn row_pq_t_trust_file_every_mode_epoch() {
    check("PQ-T-trust-file:every-mode-epoch", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
        driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
        driver::add(alice, "STRIPE", "sk-1", Some("prod")).need("alice stores STRIPE in prod")?;
        w.commit_push("alice", "prod and its values")?;
        w.pull("bob")?;
        w.pull("carol")?;
        for who in ["alice", "bob", "carol"] {
            driver::load(w.m(who)).need(&format!("{who} loads the vault"))?;
        }
        let (a, b, c) = (w.key("alice"), w.key("bob"), w.key("carol"));
        let base = w.vault("bob")?;
        let (epoch, _) = base.envelope(&prod()).ok_or("no prod envelope")?;
        p.require(
            driver::pq_records(alice)
                .is_some_and(|r| r.epochs.iter().any(|e| e.epoch == vault4::to_hex(&epoch))),
            "alice's trust file recorded prod's epoch",
        )?;
        let signers = entries(&w, &["alice", "bob", "carol"]);
        let lazy = lazy_add(&base, &a, &b, &c)?;
        Fault::PinMissing.apply(&paths(alice)?)?;
        w.put("alice", &forged(&base, &b, |_| Ok(()))?)?;
        p.require(
            driver::load_trusting(alice, &signers).ok,
            "control: a copy bob re-signed with the member set unchanged loads under MURK_TRUSTED_SIGNERS",
        )?;
        w.put("alice", &lazy)?;
        let before = Snap::of(alice);

        p.reached();
        let ran = driver::load_trusting(alice, &signers);
        p.note(format!("the load of the lazy add: {}", ran.summary()));
        p.target(
            ran.refused() && ran.says("tamper"),
            "prod's epoch with carol added and no rotation is refused as tampering under MURK_TRUSTED_SIGNERS",
        );
        p.target(before.holds(alice), "the load writes nothing");
        Ok(())
    });
}

/// SPEC.md lines 1478 and 1278, deleted groups: "a non-member's group
/// deletion is refused" under `MURK_TRUSTED_SIGNERS` when the machine has a
/// trust file. alice, bob, carol and dave share a vault; `prod` is alice and
/// carol; every machine loaded it. bob, outside `prod`, runs `circle revoke
/// carol --delete-groups prod` and pushes; alice pulls and her pin is deleted.
/// Her load under `MURK_TRUSTED_SIGNERS` naming the members is refused, naming
/// the group and `murk trust`, and writes nothing. Control: a fresh clone, with
/// no trust file and so no earlier groups to compare, loads the same vault
/// under the variable (rule 9, line 1286).
///
/// Mutant: skip the deleted-group check when `MURK_TRUSTED_SIGNERS` is set.
#[test]
fn row_pq_t_trust_file_every_mode_deleted_group() {
    check("PQ-T-trust-file:every-mode-deleted-group", |p| {
        let mut w = World::team(&["alice", "bob", "carol", "dave"])?;
        let alice = w.m("alice");
        driver::group_create(alice, "prod").need("alice creates prod")?;
        driver::group_add(alice, "prod", "carol", &Confirm::Interactive)
            .need("alice adds carol to prod")?;
        driver::add(alice, "STRIPE", "sk-prod", Some("prod")).need("alice stores a prod value")?;
        w.commit_push("alice", "prod with carol")?;
        w.pull("bob")?;
        driver::add(w.m("bob"), "PLAIN", "plain", None).need("bob, outside prod, saves a vault")?;
        w.commit_push("bob", "a plain value")?;
        for who in ["alice", "carol", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads bob's vault"))?;
        }
        let delete = Revoke {
            delete_groups: vec!["prod".to_string()],
            allow_orphan: false,
        };
        driver::revoke(w.m("bob"), "carol", &delete).need("bob revokes carol and deletes prod")?;
        w.commit_push("bob", "bob revokes carol and deletes prod")?;
        w.pull("alice")?;
        let signers = entries(&w, &["alice", "bob", "carol", "dave"]);
        w.fresh("ci", "alice")?;
        w.pull("ci")?;
        p.require(
            driver::load_trusting(w.m("ci"), &signers).ok,
            "control: a fresh clone loads the deletion under MURK_TRUSTED_SIGNERS",
        )?;
        let alice = w.m("alice");
        Fault::PinMissing.apply(&paths(alice)?)?;
        let before = Snap::of(alice);

        p.reached();
        let ran = driver::load_trusting(alice, &signers);
        p.note(format!("the load of the deletion: {}", ran.summary()));
        p.target(
            ran.refused(),
            "a non-member's deletion of prod is refused under MURK_TRUSTED_SIGNERS",
        );
        p.target(
            ran.says("prod") && ran.says("murk trust"),
            "the refusal names the group and the way out, `murk trust`",
        );
        p.target(before.holds(alice), "the load writes nothing");
        Ok(())
    });
}

/// SPEC.md lines 1478 and 1279: "a `murk diff` with the marker present and the
/// trust file missing is refused with the loss message". alice stored `DB` and
/// committed; `murk diff HEAD~1` shows the change (the control). Her trust
/// file is deleted, the pin and its marker stay: the same `murk diff` is
/// refused with the loss message and writes nothing.
///
/// Mutant: leave `murk diff` out of the loss rule.
#[test]
fn row_pq_t_trust_file_every_mode_diff() {
    check("PQ-T-trust-file:every-mode-diff", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
        w.commit("alice", "DB")?;
        p.require(
            driver::diff(alice, "HEAD~1").ok,
            "control: `murk diff HEAD~1` goes through",
        )?;
        Fault::Missing.apply(&paths(alice)?)?;
        let before = Snap::of(alice);

        p.reached();
        loss_refusal(
            p,
            "`murk diff HEAD~1`",
            &driver::diff(alice, "HEAD~1"),
            &before,
            alice,
        );
        Ok(())
    });
}

// ── Retirement ignored (SPEC.md lines 1283 and 1479) ──

/// SPEC.md lines 1479 and 1273: "An older murk runs `--shares-identity-with`
/// on a 3.x file that shares a 4.0 vault's id, recording the 4.0 path as
/// retired and deleting its marker; after the 3.x copy is deleted, the 4.0
/// vault loads from its intact trust file." "A 4.0 path … ignores the 3.x
/// retirement records: another path's sidecar `identity_siblings` that names
/// it". alice revoked carol. A 3.x copy of the vault's id is committed at
/// `copy.murk`, and the records an older murk writes are made by the row: the
/// copy's pin and a sidecar whose `identity_siblings` names `.murk`, and the
/// pin of `.murk` deleted. With the copy present the vault is refused (two
/// files with one vault id). After `git rm copy.murk` the 4.0 vault loads from
/// its trust file, which is as it was; bob's stale fork (which lists carol) is
/// still refused; the next write restores the marker.
///
/// Mutant: refuse a 4.0 path that another path's sidecar `identity_siblings`
/// names, or read the retirement as a reason to drop the trust file.
#[test]
fn row_pq_t_trust_file_retirement_ignored() {
    check("PQ-T-trust-file:retirement-ignored", |p| {
        let (w, c) = team3()?;
        let stale = stale_fork(&w, &c)?;
        let alice = w.m("alice");
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        w.commit_push("alice", "revoke carol")?;
        let id = vault_id_of(&w)?;
        let current = alice.vault();
        let generation = Vault4::parse(&current)?.generation();
        p.require(
            driver::pq_records(alice).is_some_and(|r| r.counts_removed(&c)),
            "alice's trust file records carol's removal",
        )?;
        put_file(
            &alice.dir.join(COPY),
            &forge::legacy_vault_with_id(&id, generation, COPY)?,
        )?;
        w.commit("alice", "a 3.x copy with the vault's id")?;
        let copy_pin = pin_for(alice, COPY)?;
        let pin = serde_json::json!({
            "v": murk_cli::pins::PIN_VERSION,
            "vault_id": id,
            "generation": generation,
        });
        let sidecar = serde_json::json!({
            "v": murk_cli::pins::SIDECAR_VERSION,
            "vault_id": id,
            "identity_siblings": [VAULT],
        });
        put_file(
            &copy_pin,
            &serde_json::to_vec_pretty(&pin).unwrap_or_default(),
        )?;
        put_file(
            &copy_pin.with_extension("lineage.json"),
            &serde_json::to_vec_pretty(&sidecar).unwrap_or_default(),
        )?;
        let paths = paths(alice)?;
        let pq_bytes = read(&paths.pq)?;
        remove(&paths.pin)?;

        p.reached();
        let with_copy = driver::load(alice);
        p.note(format!(
            "the load with the 3.x copy present: {}",
            with_copy.summary()
        ));
        p.target(
            with_copy.refused() && says_collision(&with_copy),
            "with the 3.x copy present the vault is refused: two files carry one vault id",
        );
        w.git("alice", &["rm", "-q", "-f", COPY])?;
        w.commit("alice", "the 3.x copy deleted")?;
        let load = driver::load(alice);
        p.note(format!(
            "the load after the copy is deleted: {}",
            load.summary()
        ));
        p.target(
            load.ok,
            "after the 3.x copy is deleted the 4.0 vault loads from its trust file",
        );
        p.target(
            read(&paths.pq).ok().as_deref() == Some(pq_bytes.as_slice()),
            "the trust file is intact: the retirement records changed nothing",
        );
        w.put("alice", &stale)?;
        removed_refusal(
            p,
            "bob's stale fork, which lists carol",
            &driver::load(alice),
        );
        w.put("alice", &current)?;
        let save = driver::add(alice, "AFTER", "x", None);
        p.note(format!("the next write: {}", save.summary()));
        p.target(
            save.ok
                && driver::pin_marker(alice)
                    .is_some_and(|(vault, ever)| vault == id && !ever.is_empty()),
            "the next write goes through and restores the marker",
        );
        Ok(())
    });
}

// ── Kinds and versions: additions (SPEC.md lines 1273 and 1486) ──

/// SPEC.md lines 1486 and 1273: "A 3.x pin with no key (written under
/// `MURK_TRUSTED_SIGNERS`) loads its 3.x vault after the upgrade without
/// `murk trust`", "a pin with no key at all (one first written under
/// `MURK_TRUSTED_SIGNERS`) included, so upgrading murk never locks a 3.x vault
/// out". A 3.x machine (an X25519 key, a clone that also holds a 4.0 vault)
/// has its pin deleted and loads its vault once under `MURK_TRUSTED_SIGNERS`,
/// which writes a pin with no key. After the upgrade the same load under
/// `MURK_TRUSTED_SIGNERS` still goes through with no `murk trust`, makes no
/// 4.0 marker and no trust file, and a keyed load is not refused for a kind
/// or a missing record (it meets the 3.0 trust rule, as before: the pin holds
/// no key, so a keyed load asks for `murk trust` today too).
///
/// Mutant: read a pin with no key as no evidence for the 3.x kind and refuse
/// the 3.x vault, or write a marker or a trust file for it.
#[test]
fn row_pq_t_kinds_keyless_pin() {
    check("PQ-T-kinds:keyless-pin", |p| {
        let w = World::team(&["alice"])?;
        let (l, _) = legacy_machine(&w, "legacy")?;
        let at = Subject {
            m: &l,
            vault: LEGACY,
        };
        let printed = driver::murk(&l, &["trust", "--print-key", "--vault", LEGACY])
            .need("the 3.x machine prints its trusted-signer entry")?;
        let entry = printed
            .stdout
            .lines()
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        p.require(
            !entry.is_empty(),
            "the 3.x machine has a trusted-signer entry",
        )?;
        wipe(&l)?;
        let first = murk_run(
            &l,
            &["export", "--json", "--vault", LEGACY],
            None,
            &[("MURK_TRUSTED_SIGNERS", &entry)],
            &[],
        );
        p.require(
            first.ok,
            format!(
                "a load under MURK_TRUSTED_SIGNERS goes through: {}",
                first.summary()
            ),
        )?;
        let keyless = driver::pin_json(&l).is_some_and(|pin| {
            ["trusted", "ever_trusted"]
                .iter()
                .all(|k| pin[k].as_array().is_none_or(Vec::is_empty))
        });
        p.require(keyless, "the pin that load wrote holds no key")?;

        p.reached();
        let ci = murk_run(
            &l,
            &["export", "--json", "--vault", LEGACY],
            None,
            &[("MURK_TRUSTED_SIGNERS", &entry)],
            &[],
        );
        p.note(format!(
            "the load under MURK_TRUSTED_SIGNERS: {}",
            ci.summary()
        ));
        p.target(ci.ok, "the 3.x vault loads under MURK_TRUSTED_SIGNERS with the keyless pin, without `murk trust`");
        let keyed = at.load();
        p.note(format!("the keyed load: {}", keyed.summary()));
        p.target(
            keyed.ok || !(says_loss(&keyed) || says_downgrade(&keyed) || keyed.says("post-quantum")),
            "a keyed load is not refused for a kind or a missing record: if it is refused, it is the 3.0 trust refusal",
        );
        let pq = pq_for(&l, LEGACY)?;
        p.target(
            driver::pin_marker(&l).is_none() && !pq.exists(),
            "the vault stays 3.x: no 4.0 marker, no trust file",
        );
        Ok(())
    });
}

/// How a refusal of one of two files that share a vault id must read.
#[derive(Clone, Copy)]
enum Words {
    /// The collision message of rule 6.
    Collision,
    /// The collision message or the downgrade message: this path's own
    /// records say 4.0, so rule 6 refuses its 3.x file as a downgrade too.
    CollisionOrDowngrade,
}

/// Load, save, `murk trust` and `--shares-identity-with` at each of two vault
/// paths that share a vault id (SPEC.md line 1273): each is refused outright
/// and changes nothing. `files` lists each path with the words its refusal
/// uses.
fn refuse_both(p: &mut Probe, m: &Machine, files: [(&str, Words); 2], before: &Snap) {
    for (i, (vault, words)) in files.iter().enumerate() {
        let other = files[1 - i].0;
        let at = Subject { m, vault };
        let ops = [
            ("a load", at.load()),
            ("a save", at.save("K")),
            ("`murk trust`", at.trust()),
            ("`murk trust --shares-identity-with`", at.shares(other)),
        ];
        for (n, (op, ran)) in ops.iter().enumerate() {
            let what = format!("{op} of {vault}");
            refused_unchanged(p, &what, ran, before, m);
            let named = if n == 3 {
                says_shares(ran) || says_collision(ran)
            } else {
                match words {
                    Words::Collision => says_collision(ran),
                    Words::CollisionOrDowngrade => says_collision(ran) || says_downgrade(ran),
                }
            };
            p.target(
                named,
                format!(
                    "{what} says the two files carry one vault id and one is post-quantum (rule 6)"
                ),
            );
        }
    }
}

/// SPEC.md lines 1486 and 1273: "Two vault files with one vault id are refused
/// outright, on both paths and by `murk trust` and `--shares-identity-with`,
/// for each combination: 4.0 and 4.0 …". alice's tree holds the 4.0 vault and
/// a signed copy of it named `copy.murk`, committed. A load, a save, `murk
/// trust` and `murk trust --shares-identity-with` at each of the two paths are
/// refused with the collision message ("P and OTHER carry the same vault id
/// ID, and one of them is a post-quantum vault …") and change nothing.
///
/// Mutant: apply the collision rule to a 3.x file only, or let `murk trust`
/// accept one of the two.
#[test]
fn row_pq_t_kinds_collision_pq_pq() {
    check("PQ-T-kinds:collision-pq-pq", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        p.require(
            driver::trust(alice).ok,
            "control: `murk trust` on the vault goes through",
        )?;
        let mut copy = w.vault("alice")?;
        copy.json.set("vault_name", Json::str(COPY));
        copy.sign(&w.key("alice"));
        put_file(&alice.dir.join(COPY), &copy.bytes())?;
        w.commit("alice", "a copy of the vault under another name")?;
        let before = Snap::of(alice);

        p.reached();
        refuse_both(
            p,
            alice,
            [(VAULT, Words::Collision), (COPY, Words::Collision)],
            &before,
        );
        Ok(())
    });
}

/// SPEC.md lines 1486 and 1273, "4.0 and 3.x": alice's tree holds the 4.0 vault
/// and a 3.x vault with the 4.0 vault's id at `copy.murk`, committed. A load, a
/// save, `murk trust` and `murk trust --shares-identity-with` at each of the two
/// paths are refused with the collision message and change nothing.
///
/// Mutant: refuse only the 4.0 side of the collision, or accept the 3.x file
/// with `murk trust --shares-identity-with`.
#[test]
fn row_pq_t_kinds_collision_pq_legacy() {
    check("PQ-T-kinds:collision-pq-legacy", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        p.require(
            driver::trust(alice).ok,
            "control: `murk trust` on the vault goes through",
        )?;
        let id = vault_id_of(&w)?;
        let generation = w.vault("alice")?.generation();
        put_file(
            &alice.dir.join(COPY),
            &forge::legacy_vault_with_id(&id, generation, COPY)?,
        )?;
        w.commit("alice", "a 3.x vault with the 4.0 vault's id")?;
        let before = Snap::of(alice);

        p.reached();
        refuse_both(
            p,
            alice,
            [(VAULT, Words::Collision), (COPY, Words::Collision)],
            &before,
        );
        Ok(())
    });
}

/// How a machine's 4.0 records are written onto a path.
#[derive(Clone, Copy, Debug)]
enum Records4 {
    /// The pin is a marker (rule 7).
    Marker,
    /// A trust file names the id.
    TrustFile,
}

/// Every file of `m`'s pin directory put back as `saved` has it.
fn reset_records(m: &Machine, saved: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    let dir = driver::pin_dir(m);
    for name in tree(&dir).keys() {
        remove(&dir.join(name))?;
    }
    for (name, bytes) in saved {
        put_file(&dir.join(name), bytes)?;
    }
    Ok(())
}

/// SPEC.md lines 1486 and 1273, "3.x and 3.x where either path's trust file or
/// marker says 4.0": a 3.x machine has two 3.x vaults with one vault id,
/// `legacy.murk` and `copy.murk`, committed. Control: with 3.x records only,
/// the vault whose pin records the id loads. Then the records of one path (each
/// of the two in turn) say 4.0, once as a marker and once as a trust file that
/// names the id: a load, a save, `murk trust` and `murk trust
/// --shares-identity-with` at both paths are refused outright, with the
/// collision message (the path whose own records say 4.0 may name the
/// downgrade instead) and change nothing.
///
/// Mutant: apply the collision rule only when a vault file is 4.0, ignoring
/// the trust file and the marker of either path.
#[test]
fn row_pq_t_kinds_collision_legacy_records() {
    check("PQ-T-kinds:collision-legacy-records", |p| {
        let w = World::team(&["alice"])?;
        let (l, secret) = legacy_machine(&w, "legacy")?;
        let id = legacy_id(&l, LEGACY)?;
        legacy_copy(&l, &secret, COPY)?;
        let saved = tree(&driver::pin_dir(&l));
        let alice_fp = w.key("alice").recipient_fp().to_string();
        p.require(
            Subject {
                m: &l,
                vault: LEGACY,
            }
            .load()
            .ok,
            "control: with 3.x records only, the vault whose pin records its id loads",
        )?;
        for on in [LEGACY, COPY] {
            for kind in [Records4::Marker, Records4::TrustFile] {
                reset_records(&l, &saved)?;
                match kind {
                    Records4::Marker => put_file(&pin_for(&l, on)?, &marker_pin(&id, &alice_fp))?,
                    Records4::TrustFile => put_file(&pq_for(&l, on)?, &synthetic_pq(&id))?,
                }
                let before = Snap::of(&l);
                let words = |vault: &str| {
                    if vault == on {
                        Words::CollisionOrDowngrade
                    } else {
                        Words::Collision
                    }
                };

                p.reached();
                p.note(format!("the records of {on} say 4.0 ({kind:?})"));
                refuse_both(
                    p,
                    &l,
                    [(LEGACY, words(LEGACY)), (COPY, words(COPY))],
                    &before,
                );
            }
        }
        Ok(())
    });
}

/// SPEC.md lines 1486 and 1273: "Two 3.x files whose records are 3.x keep the
/// 3.0 rule", which is SPEC.md line 449: a vault is refused when another
/// tracked vault file carries its id "unless the pin already records that id
/// at this path", and `murk trust --vault P --shares-identity-with OTHER`
/// chooses P "only when both files and both paths' trust records are 3.x". A
/// 3.x machine (a clone that also holds a 4.0 vault) has `legacy.murk` and a
/// copy `copy.murk`: `legacy.murk` loads, `copy.murk` is refused, `murk trust
/// --vault legacy.murk --shares-identity-with copy.murk` goes through, and
/// afterwards `legacy.murk` loads and `copy.murk` is refused.
///
/// Mutant: apply the 4.0 collision rule (no override) to two 3.x files whose
/// records are 3.x.
#[test]
fn row_pq_t_kinds_collision_legacy_legacy() {
    check("PQ-T-kinds:collision-legacy-legacy", |p| {
        let w = World::team(&["alice"])?;
        let (l, secret) = legacy_machine(&w, "legacy")?;
        legacy_copy(&l, &secret, COPY)?;
        let (first, second) = (
            Subject {
                m: &l,
                vault: LEGACY,
            },
            Subject { m: &l, vault: COPY },
        );

        p.reached();
        let load = first.load();
        p.note(format!("a load of legacy.murk: {}", load.summary()));
        p.target(
            load.ok,
            "the vault whose pin records the id loads (the 3.0 rule)",
        );
        let other = second.load();
        p.note(format!("a load of copy.murk: {}", other.summary()));
        p.target(
            other.refused() && other.says("vault id"),
            "the other file, with no pin, is refused for its vault id (the 3.0 rule)",
        );
        let shares = first.shares(COPY);
        p.note(format!("--shares-identity-with: {}", shares.summary()));
        p.target(shares.ok, "`murk trust --shares-identity-with` chooses the path when both files and records are 3.x");
        p.target(first.load().ok, "after the choice, legacy.murk loads");
        p.target(
            second.load().refused(),
            "after the choice, copy.murk is refused",
        );
        Ok(())
    });
}

// ── Counter limit (SPEC.md lines 1306 and 1487) ──

/// alice and bob share a vault; the inputs of a keyed merge on alice's
/// machine, and alice's vault renumbered to 2^53 - 1 and signed by her: the
/// vault "from elsewhere" that reaches the limit.
struct Limit {
    w: World,
    inputs: Inputs,
    at_limit: Vec<u8>,
}

fn limit_scene() -> Result<Limit, String> {
    let w = World::team(&["alice", "bob"])?;
    let inputs = pq_inputs(&w)?;
    let mut v = Vault4::parse(&inputs.ours)?;
    v.json.set("generation", Json::num(LIMIT));
    v.sign(&w.key("alice"));
    let at_limit = v.bytes();
    Ok(Limit {
        w,
        inputs,
        at_limit,
    })
}

/// SPEC.md lines 1487 and 1306: "On a machine whose trust file holds an
/// overall mark of 2^53 − 1, every save and keyed merge is refused". alice
/// accepts the vault at that counter with `murk trust` (control: her keyed
/// merge went through before, and the vault loads). A save, and a keyed merge
/// of it with bob's side, are each refused and change nothing.
///
/// Mutant: number a save at the limit as 2^53 − 1 again (wrap or saturate),
/// or exempt the keyed merge.
#[test]
fn row_pq_t_counter_limit_refused() {
    check("PQ-T-counter-limit:refused", |p| {
        let s = limit_scene()?;
        let alice = s.w.m("alice");
        let pq = Subject {
            m: alice,
            vault: VAULT,
        };
        p.require(
            pq.merge(&s.inputs)?.ok,
            "control: a keyed merge below the limit goes through",
        )?;
        s.w.put("alice", &s.at_limit)?;
        p.require(
            driver::trust(alice).ok,
            "`murk trust` accepts the vault at the counter",
        )?;
        p.require(
            driver::pq_records(alice).is_some_and(|r| r.generation == LIMIT),
            "alice's overall mark is 2^53 - 1",
        )?;
        p.require(pq.load().ok, "the vault at the counter loads")?;
        let at_limit = Inputs {
            base: s.inputs.base.clone(),
            ours: s.at_limit.clone(),
            theirs: s.inputs.theirs.clone(),
        };
        let before = Snap::of(alice);

        p.reached();
        refused_unchanged(
            p,
            "a save at the counter limit",
            &pq.save("K"),
            &before,
            alice,
        );
        refused_unchanged(
            p,
            "a keyed merge at the counter limit",
            &pq.merge(&at_limit)?,
            &before,
            alice,
        );
        Ok(())
    });
}

/// SPEC.md lines 1487 and 1306: "`murk trust` warns before accepting a 4.0
/// vault at 2^53 − 1": "`murk trust` warns before it accepts a 4.0 vault at
/// that counter that this machine will not be able to write it again". The
/// interactive `murk trust` of the vault at the counter shows the warning.
///
/// Mutant: accept a vault at the counter without the warning.
#[test]
fn row_pq_t_counter_limit_warns() {
    check("PQ-T-counter-limit:warns", |p| {
        let s = limit_scene()?;
        let alice = s.w.m("alice");
        s.w.put("alice", &s.at_limit)?;

        p.reached();
        let trust = driver::trust_interactive(alice, false);
        p.note(format!("murk trust: {}", trust.summary()));
        p.target(trust.ok, "`murk trust` accepts the vault at the counter");
        p.target(
            trust.says("write it again"),
            "`murk trust` warns that this machine will not be able to write the vault again",
        );
        Ok(())
    });
}

/// SPEC.md lines 1487 and 1306: "`murk trust` of an earlier revision lowers
/// only the branch mark and keeps every removal, pending removal and `--re-add`
/// decision". alice, bob, carol and dave share a vault; alice re-admitted a
/// revoked grant, revoked carol and, with her save stopped after the rename,
/// revoked dave (a pending removal). She accepts the vault renumbered to
/// 2^53 − 1, then restores the first revision, which lists neither carol nor
/// dave, and runs `murk trust`: the branch mark `main` falls to that revision's
/// counter, the overall mark stays 2^53 − 1, both removals and the
/// re-admission are still in the trust file, and a save is still refused.
///
/// Mutant: lower the overall mark, or clear the removals, in `murk trust` of an
/// earlier revision.
#[test]
fn row_pq_t_counter_limit_earlier_revision() {
    check("PQ-T-counter-limit:earlier-revision", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        let earlier = w.m("alice").vault();
        let earlier_generation = Vault4::parse(&earlier)?.generation();
        for who in ["carol", "dave"] {
            w.machine(who, who)?;
            w.join("alice", who, &Confirm::Yes)?;
        }
        let alice = w.m("alice");
        let (c, d) = (
            w.key("carol").recipient_fp().to_string(),
            w.key("dave").recipient_fp().to_string(),
        );
        driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        driver::grant(alice, "ci", &["DB"], &w.grant_file("ci"), false).need("alice mints ci")?;
        w.commit_push("alice", "carol revoked, a grant")?;
        driver::grant_revoke(alice, "ci").need("alice revokes ci")?;
        w.commit_push("alice", "the grant revoked")?;
        let grant = w
            .grant_key("ci")
            .ok_or("the key file of ci")?
            .recipient_fp()
            .to_string();
        driver::trust_re_add(alice, &grant).need("alice re-admits ci")?;
        let stopped = driver::revoke_stopped(alice, &d, StopAt::Rename);
        p.require(
            stopped.stopped() && driver::pending_removal(alice, &d),
            format!(
                "the revoke of dave stopped after the rename: {}",
                stopped.summary()
            ),
        )?;
        let mut v = Vault4::parse(&alice.vault())?;
        v.json.set("generation", Json::num(LIMIT));
        v.sign(&w.key("alice"));
        w.put("alice", &v.bytes())?;
        p.require(
            driver::trust(alice).ok,
            "`murk trust` accepts the vault at the counter",
        )?;
        let held = driver::pq_records(alice).ok_or("alice has a trust file that reads")?;
        p.require(
            held.generation == LIMIT
                && held.counts_removed(&c)
                && held.counts_removed(&d)
                && !held.readmitted_grants.is_empty(),
            "alice's trust file holds the mark, both removals and the re-admission",
        )?;
        w.put("alice", &earlier)?;

        p.reached();
        let trust = driver::trust(alice);
        p.note(format!(
            "murk trust of the earlier revision: {}",
            trust.summary()
        ));
        p.target(trust.ok, "`murk trust` accepts the earlier revision");
        match driver::pq_records_checked(alice) {
            Some(Ok(r)) => {
                p.target(
                    r.branches.get("main") == Some(&earlier_generation),
                    "the branch mark falls to the earlier revision's counter",
                );
                p.target(r.generation == LIMIT, "the overall mark stays 2^53 - 1");
                p.target(
                    r.counts_removed(&c) && r.counts_removed(&d),
                    "every removal and pending removal is kept",
                );
                p.target(
                    r.readmitted_grants == held.readmitted_grants,
                    "the --re-add decision is kept",
                );
            }
            other => p.target(
                false,
                format!("the trust file reads by the strict grammar: {other:?}"),
            ),
        }
        let before = Snap::of(alice);
        refused_unchanged(
            p,
            "a save on the earlier revision",
            &driver::add(alice, "K", "v", None),
            &before,
            alice,
        );
        Ok(())
    });
}

/// SPEC.md lines 1487 and 1306: "a new vault made with `murk init --pq` works"
/// ("The way out is a new vault: `murk init --pq --vault NEW`"). alice accepts
/// the vault at 2^53 − 1; `murk init --pq --vault new.murk` goes through, and
/// the new vault loads and takes a save on that machine, while the old trust
/// file still holds the overall mark.
///
/// Mutant: refuse every 4.0 vault on a machine whose trust file holds the
/// limit, or share one overall mark between vaults.
#[test]
fn row_pq_t_counter_limit_new_vault() {
    check("PQ-T-counter-limit:new-vault", |p| {
        let s = limit_scene()?;
        let alice = s.w.m("alice");
        s.w.put("alice", &s.at_limit)?;
        p.require(
            driver::trust(alice).ok,
            "`murk trust` accepts the vault at the counter",
        )?;
        p.require(
            Subject {
                m: alice,
                vault: VAULT,
            }
            .save("K0")
            .refused(),
            "a save of the old vault is refused",
        )?;

        p.reached();
        let init = driver::murk_in(alice, &["init", "--pq", "--vault", "new.murk"], "alice\n");
        p.note(format!(
            "murk init --pq --vault new.murk: {}",
            init.summary()
        ));
        p.target(init.ok, "`murk init --pq --vault NEW` goes through");
        let new = Subject {
            m: alice,
            vault: "new.murk",
        };
        p.target(new.load().ok, "the new vault loads");
        p.target(new.save("K").ok, "the new vault takes a save");
        p.target(
            pq_records_of(alice, VAULT).is_some_and(|r| r.generation == LIMIT),
            "the old vault's trust file still holds its mark",
        );
        Ok(())
    });
}

/// The trust file `m` keeps for the vault at `vault`, when it reads.
fn pq_records_of(m: &Machine, vault: &str) -> Option<driver::PqRecords> {
    driver::PqRecords::parse(&fs::read(pq_for(m, vault).ok()?).ok()?).ok()
}

// ── Own removals: the new sentences (SPEC.md line 1469) ──

/// Makes the directories of a machine's home that hold its pins read-only
/// until dropped: the home, `.config`, `.config/murk` and the pin directory.
struct ReadOnlyHome(Vec<PathBuf>);

impl ReadOnlyHome {
    fn on(m: &Machine) -> Result<Self, String> {
        let dirs = vec![
            m.home.clone(),
            m.home.join(".config"),
            m.home.join(".config").join("murk"),
            driver::pin_dir(m),
        ];
        for dir in &dirs {
            set_mode(dir, 0o555)?;
        }
        Ok(Self(dirs))
    }
}

impl Drop for ReadOnlyHome {
    fn drop(&mut self) {
        for dir in self.0.iter().rev() {
            let _ = set_mode(dir, 0o755);
        }
    }
}

/// SPEC.md line 1469: "A restored old vault that lists a pending-removed key
/// is refused on a read under `MURK_NO_SIGNER_PIN` and on a read with a
/// read-only home directory, which leave the trust file unchanged; the next
/// write with the lock records the removal as committed." (Rule 12, line 1300:
/// "A read never writes it and never refuses because it cannot".) alice's
/// revoke of carol stops after the vault rename (the pending removal, the mark
/// not yet raised), and `git restore` puts the old vault, which lists carol,
/// back at the path. Control: a plain read is refused the same way. A read
/// under `MURK_NO_SIGNER_PIN` and a read with the home directories read-only
/// are each refused, naming `murk trust --re-add`, and leave every file as it
/// was, the pending record included. With the new vault back, the next write
/// goes through and records carol in `removed` with no pending record.
///
/// Mutant: let a read that cannot write skip the pending removal (judge the
/// vault as if the record did not exist), or complete it without the lock.
#[test]
fn row_pq_t_own_removals_no_write() {
    check("PQ-T-own-removals:no-write", |p| {
        let (w, c) = team3()?;
        let alice = w.m("alice");
        let ran = driver::revoke_stopped(alice, &c, StopAt::Rename);
        p.require(
            ran.stopped() && driver::pending_removal(alice, &c),
            format!(
                "the revoke stopped after the rename with a pending removal: {}",
                ran.summary()
            ),
        )?;
        let new_vault = alice.vault();
        w.git("alice", &["checkout", "-q", "--", VAULT])?;
        p.require(
            alice.vault() != new_vault
                && Vault4::parse(&alice.vault())?.recipient_fps().contains(&c),
            "the restored old vault lists carol",
        )?;
        let plain = driver::load(alice);
        p.require(
            plain.refused() && plain.says("--re-add"),
            format!(
                "control: a plain read of the restored vault is refused: {}",
                plain.summary()
            ),
        )?;
        let before = Snap::of(alice);

        p.reached();
        let no_pin = murk_run(
            alice,
            &["export", "--json"],
            None,
            &[("MURK_NO_SIGNER_PIN", "1")],
            &[],
        );
        removed_refusal(
            p,
            "a read of the restored old vault under MURK_NO_SIGNER_PIN",
            &no_pin,
        );
        p.target(
            before.holds(alice) && driver::pending_removal(alice, &c),
            "the read under MURK_NO_SIGNER_PIN leaves the trust file unchanged, the pending record included",
        );
        let read_only = {
            let _guard = ReadOnlyHome::on(alice)?;
            driver::load(alice)
        };
        removed_refusal(
            p,
            "a read of the restored old vault with a read-only home directory",
            &read_only,
        );
        p.target(
            before.holds(alice) && driver::pending_removal(alice, &c),
            "the read with a read-only home leaves the trust file unchanged, the pending record included",
        );
        w.put("alice", &new_vault)?;
        let save = driver::add(alice, "AFTER", "x", None);
        p.note(format!("the next write: {}", save.summary()));
        p.target(save.ok, "the next write goes through");
        p.target(
            driver::pq_records(alice)
                .is_some_and(|r| r.removed.contains(&c) && r.pending_removals.is_empty()),
            "the next write with the lock records the removal as committed",
        );
        Ok(())
    });
}

/// SPEC.md lines 1469 and 1292: "A pending removal of a key already recorded as
/// removed leaves the record as it was." ("a pending removal of a key already
/// recorded as removed changes nothing".) alice revoked carol, so carol's
/// removal record has a generation. No honest save leaves a pending record for
/// a key already in `removed`, so the row writes one (a higher generation) into
/// alice's trust file. A load goes through and leaves the file as it was; the
/// next write goes through and leaves carol's removal record, its generation
/// included, as it was, with exactly one record for carol.
///
/// Mutant: let a pending removal replace the removal record of the same key
/// (take its generation), or add a second record.
#[test]
fn row_pq_t_own_removals_already_removed() {
    check("PQ-T-own-removals:already-removed", |p| {
        let (w, c) = team3()?;
        let alice = w.m("alice");
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        let removed_at = driver::pq_records(alice)
            .and_then(|r| r.removed_at.get(&c).copied())
            .ok_or("alice's trust file records carol's removal with its generation")?;
        let paths = paths(alice)?;
        let mut json = Json::parse(&read(&paths.pq)?)?;
        let mut pending = Json::obj();
        pending.set("key", Json::str(c.clone()));
        pending.set("generation", Json::num(removed_at + 5));
        pending.set(
            "path",
            Json::str(alice.dir.join(VAULT).display().to_string()),
        );
        json.set("pending_removals", Json::Arr(vec![pending]));
        put_file(&paths.pq, &json.pretty())?;
        p.require(
            matches!(driver::pq_records_checked(alice), Some(Ok(r)) if r.pending_removals == vec![c.clone()]),
            "the trust file holds the pending record next to the removal record",
        )?;
        let before = Snap::of(alice);

        p.reached();
        let load = driver::load(alice);
        p.note(format!("the load: {}", load.summary()));
        p.target(load.ok, "the vault that no longer lists carol loads");
        p.target(
            before.holds(alice),
            "the load leaves the trust file as it was",
        );
        let save = driver::add(alice, "AFTER", "x", None);
        p.note(format!("the next write: {}", save.summary()));
        p.target(save.ok, "the next write goes through");
        p.target(
            driver::pq_records(alice).is_some_and(|r| {
                r.removed_at.get(&c) == Some(&removed_at)
                    && r.removed.iter().filter(|k| **k == c).count() == 1
            }),
            "carol's removal record is as it was: one record, the same generation",
        );
        Ok(())
    });
}

// ── Self-checks of this file's fixtures ──

/// The trust files and pins the rows write by hand read as SPEC.md says: the
/// synthetic trust file passes the strict grammar for its vault id, the
/// other-id and duplicate-entry states are what their names say, the corrupt
/// file does not parse, and the marker is a pin with a recipient fingerprint
/// in `ever_trusted` and nothing else.
#[test]
fn trust_file_fixtures_are_what_their_names_say() -> Result<(), String> {
    let id = "0123456789abcdef0123456789abcdef";
    let good = synthetic_pq(id);
    let records = driver::PqRecords::parse(&good)?;
    assert_eq!(records.vault_id, id);
    assert_eq!(records.pairs.len(), 1);

    let other = driver::PqRecords::parse(&retarget(&good, OTHER_ID)?)?;
    assert_eq!(other.vault_id, OTHER_ID);

    let twice = duplicate_entry(&good)?;
    assert!(
        driver::PqRecords::parse(&twice).is_err(),
        "two equal pairs are refused by the strict grammar"
    );
    assert!(driver::PqRecords::parse(b"{\"v\":1,").is_err());

    let fp = Fp([7; 32]).to_string();
    let pin: Value = serde_json::from_slice(&marker_pin(id, &fp)).map_err(|e| e.to_string())?;
    assert_eq!(pin["vault_id"], id);
    assert_eq!(pin["ever_trusted"], serde_json::json!([fp]));
    assert_eq!(pin.as_object().map(serde_json::Map::len), Some(3));
    Ok(())
}
