// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rows of SPEC.md "What must hold: tested refusals" about the one 4.0 trust
//! file, `<hash>.pq.json`, and what keeps its facts (rules 6, 7, 12 and 13):
//! **Trust file** (line 1494), **Trust file in every mode** (1481),
//! **Retirement ignored** (1482), the additions of **Kinds and versions**
//! (1489), **Counter limit** (1490) and the new sentences of **Own removals**
//! (1472).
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
//! - **The hook's temporary file has no name.** `<point>.tmp-written` stops
//!   with the old trust file in place and the new one whole in a temporary
//!   file next to it (lines 1275 and 1518). No row relies on the name: the
//!   temporary file is whatever the stopped command added to the pin
//!   directory that is not a lock file, a `.bad-` copy or the pin
//!   ([`Left::strays`]).
//! - **A 3.x vault at a path with a 4.0 marker** is refused as a downgrade,
//!   never with the loss message: rule 6 runs before the loss rule, on the
//!   kind the readable records give (line 1273, *Order of checks*), and `murk
//!   trust` refuses it too. A 4.0 vault whose pin names the id without the
//!   marker, next to an unreadable trust file, is a 3.x id for rule 6 and is
//!   refused by it (`PQ-T-kinds:order`); with no pin at all no kind is known
//!   and the loss rule applies.
//! - **`n` of `.bad-<unix time>-<n>`** is "the smallest `n` that names no
//!   existing file" (line 1280). SPEC.md does not say whether it starts at 0
//!   or at 1, so the rows accept either and require the numbers of one second
//!   to have no gap ([`runs_without_gap`]).
//! - **`murk trust --re-add` in the loss state** is refused ("every `murk
//!   trust` but the recovery of rule 7", line 1502), although line 1280 lets
//!   an earlier `--re-add` be made again "in the same `murk trust` run". The
//!   rows follow line 1502. SPEC.md does not say whether `murk trust
//!   --print-key` counts as "every `murk trust`", so no row runs it in the
//!   loss state.
//! - The warning of an ignored trust file contains `warn`, as every murk
//!   warning does; the 3.0 pin error contains `corrupt`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;
use sha2::{Digest, Sha256};

use super::driver::{self, Confirm, Ran, Replace, Revoke, StopAt};
use super::forge;
use super::json::Json;
use super::keys::{Fp, Member};
use super::terminal;
use super::vault4::{self, Aud, Vault4};
use super::world::{World, write_key};
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check, not_applicable};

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
/// 1513-1517), `before-rename` included.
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
    /// Lock files hold no record and are left out: every keyed load takes
    /// the 4.0 lock set, which creates the pin lock of each pin candidate of
    /// the vault path (SPEC.md, Publication and locks), and a path whose
    /// lexical and real forms differ (an 8.3 short name in a Windows
    /// temporary directory) has a candidate of each.
    fn of(m: &Machine) -> Self {
        let records = |dir: &Path| {
            let mut files = tree(dir);
            files.retain(|name, _| !name.ends_with(".lock"));
            files
        };
        Self {
            work: records(&m.dir),
            pins: records(&driver::pin_dir(m)),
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
                .filter(|(name, _)| driver::trust_file_kind(name) == "pq")
                .map(|(n, b)| (n.clone(), b.clone()))
                .collect::<BTreeMap<_, _>>()
        };
        self.work == now.work && pq(&self.pins) == pq(&now.pins)
    }
}

/// The pin and the trust file of `m`'s vault `.murk`, by path. The trust file
/// is `pq-<vault id>.json` in the pin directory whether or not it exists.
struct Paths {
    pin: PathBuf,
    pq: PathBuf,
}

impl Paths {
    /// The loss witness of the vault id, `pq-<vault id>.witness`, next to the
    /// trust file (SPEC.md rule 7, The loss witness).
    fn witness(&self) -> PathBuf {
        self.pq.with_extension("witness")
    }
}

/// The pin and the trust file of `.murk` on `m`, by the rule of SPEC.md line
/// 577 (not by what the pin directory holds, which a stopped replace leaves
/// a temporary file in).
fn paths(m: &Machine) -> Result<Paths, String> {
    let pin = pin_for(m, VAULT)?;
    let pq = pq_for(m, VAULT)?;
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

/// The trust file of the vault at `vault` on `m`: `pq-<vault id>.json` in
/// the pin directory, by the vault id in the file's header (SPEC.md rule 7).
fn pq_for(m: &Machine, vault: &str) -> Result<PathBuf, String> {
    let id = driver::vault_id_at(&m.dir.join(vault))
        .ok_or_else(|| format!("{vault} on {} has no vault id", m.name))?;
    driver::pq_file_of(m, &id).ok_or_else(|| format!("vault id {id} names no trust file"))
}

/// A trust file that reads by the grammar, for vault id `id`, with one pair.
fn synthetic_pq(id: &str) -> Vec<u8> {
    let v = serde_json::json!({
        "v": 1,
        "vault_id": id,
        "kind": "4.0",
        "seq": 0,
        "places": [],
        "accepted_heads": [],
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
        "group_removals": [],
        "pending_group_removals": [],
        "generation": 1,
        "branches": {},
        "head": "0".repeat(32),
        "branch_heads": {},
        "members_at_mark": {},
        "groups_at_mark": {},
        "epochs_at_mark": {},
        "epochs": [],
        "values_at_mark": {},
        "values": {},
        "retired_forgotten": {},
        "groups_changed_at": {},
        "groups_changed_by": {},
        "deleted_groups": {},
        "inherited_groups": {},
        "revoked_grants_seen": {},
        "readmitted_grants": {},
        "grants_live_on": {},
        "migration": null,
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

/// Whether the pin file at `pin` is the 4.0 marker for vault id `id`. It reads
/// the one pin it is given, where [`driver::pin_marker`] reads the only pin
/// of the pin directory and finds none once a row has planted a second one.
fn marker_at(pin: &Path, id: &str) -> bool {
    let Some(v) = read(pin)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
    else {
        return false;
    };
    v["vault_id"].as_str() == Some(id)
        && v["ever_trusted"].as_array().is_some_and(|keys| {
            keys.iter()
                .any(|k| k.as_str().is_some_and(|k| k.starts_with("SHA256:")))
        })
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
/// bullets of SPEC.md lines 1495-1497.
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
    /// The pin, the trust file and the loss witness gone: a fresh machine
    /// ("the witness, the trust file and the marker all missing: the machine
    /// is fresh", SPEC.md line 1634; a witness left behind with no trust file
    /// is a loss, rule 7).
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
            Self::BothMissing => "the pin, the trust file and the loss witness missing",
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
            Self::BothMissing => remove(&paths.pin)
                .and_then(|()| remove(&paths.pq))
                .and_then(|()| remove(&paths.witness())),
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

/// The inputs of a keyed merge on alice's machine that removes carol: the
/// vault as it stands (the base), bob's revoke of carol (theirs) and alice's
/// own save of `A1` (ours, which still lists carol).
fn revoke_inputs(w: &World, c: &str) -> Result<Inputs, String> {
    let (alice, bob) = (w.m("alice"), w.m("bob"));
    w.commit_push("alice", "the base of a merge")?;
    let base = alice.vault();
    w.pull("bob")?;
    driver::load(bob).need("bob loads the base")?;
    driver::revoke(bob, c, &Revoke::default()).need("bob revokes carol")?;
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

/// Make the vault lock file of each of `vaults` on `m` (the empty
/// `<vault>.lock` next to the vault file, SPEC.md "Publication and locks")
/// when it is not there yet. Any command that takes the vault lock leaves it
/// behind, a refused one included, so a row that compares the working
/// directory before and after such a command starts from a machine that has
/// run one at each path.
fn vault_locks(m: &Machine, vaults: &[&str]) -> Result<(), String> {
    for vault in vaults {
        let lock = m.dir.join(format!("{vault}.lock"));
        if !lock.exists() {
            put_file(&lock, b"")?;
        }
    }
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

// ── Trust file: loss (SPEC.md lines 1279, 1495, 1500) ──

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
/// marker, and whose trust file is in the state `fault`. SPEC.md lines 1273
/// and 1494: "Against a 3.x vault at a path with a 4.0 marker, each loss case
/// is refused as a downgrade instead, and `murk trust` refuses it (rule 6,
/// Order of checks)": rule 6 runs before the loss rule, so a load, a save, a
/// keyed merge and `murk trust` are each refused with the downgrade message
/// ("P is a 3.x vault, but this machine accepted vault ID as a post-quantum
/// (4.0) vault. Refusing a downgrade") and never with the loss message, and
/// the refusal changes no file.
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
            says_downgrade(ran) && ran.says("post-quantum (4.0)"),
            format!("{what} with {name} is refused as a downgrade (rule 6 runs first)"),
        );
        p.target(
            !says_loss(ran),
            format!("{what} with {name} does not give the loss message: the kind is known, so rule 6 decides"),
        );
    };
    refusal(p, "a load", &at.load());
    refusal(p, "a save", &at.save("K"));
    refusal(p, "a keyed merge", &at.merge(&inputs)?);
    refusal(p, "`murk trust`", &at.trust());
    Ok(())
}

/// One arm of the loss rows: a 4.0 vault whose trust file is in the state
/// `fault` (the loss message, and the recovery of `murk trust`), then a 3.x
/// vault at a path with a 4.0 marker whose trust file is in it (the downgrade
/// message, and `murk trust` refuses).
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

/// SPEC.md lines 1495 and 1279: "the trust file missing …: every load, save
/// and merge is refused with the loss message, and after `murk trust` (full
/// pairs shown) the vault loads as on a fresh machine". alice's machine
/// recorded carol's removal; the pin keeps its marker and `<hash>.pq.json`
/// is gone. A keyed load, a save and a keyed merge are refused with "this
/// machine's post-quantum trust records … are missing or cannot be read …
/// Nothing was changed", the pin, the trust directory and the vault stay as
/// they were, and `murk trust` shows the full pairs and writes a trust file
/// from the vault alone (the removal is gone, as the message says). Against
/// a 3.x vault at a path with a 4.0 marker the same four commands (`murk
/// trust` too) are refused as a downgrade instead (line 1494, rule 6 first).
///
/// Mutant: read a missing `<hash>.pq.json` as an empty record, or as a 3.x
/// vault, when the pin carries the marker, or run the loss rule before rule 6
/// so that a 3.x file at a 4.0 marker meets the loss message and `murk trust`
/// recovers it.
#[test]
fn row_pq_t_trust_file_loss_missing() {
    loss_arm("PQ-T-trust-file:loss-missing", Fault::Missing);
}

/// SPEC.md lines 1495 and 1279: a corrupt trust file ("does not parse") is
/// refused with the loss message by every load, save and merge, and `murk
/// trust` keeps its bytes at `<hash>.pq.json.bad-<unix time>` before it
/// writes the new file (line 1280). Against a 3.x vault at a path with a 4.0
/// marker it is refused as a downgrade instead (line 1494).
///
/// Mutant: ignore a `<hash>.pq.json` that does not parse, delete it in
/// `murk trust` instead of keeping its bytes, or give a 3.x file at a 4.0
/// marker the loss message.
#[test]
fn row_pq_t_trust_file_loss_corrupt() {
    loss_arm("PQ-T-trust-file:loss-corrupt", Fault::Corrupt);
}

/// SPEC.md lines 1495 and 1279: a valid trust file that names another vault
/// id ("names another id", for a 4.0 vault) is refused with the loss message
/// by every load, save and merge, and `murk trust` keeps its bytes aside and
/// reads nothing back from them. Against a 3.x vault at a path with a 4.0
/// marker it is refused as a downgrade instead (line 1494).
///
/// Mutant: use a `<hash>.pq.json` whatever vault id it names, or give a 3.x
/// file at a 4.0 marker the loss message.
#[test]
fn row_pq_t_trust_file_loss_other_id() {
    loss_arm("PQ-T-trust-file:loss-other-id", Fault::OtherId);
}

/// SPEC.md lines 1495, 1279 and 1156: "two equal entries in a list … are
/// refused, so a file murk cannot fully read is an error, never a partial
/// state". A trust file with one pair listed twice is refused with the loss
/// message by every load, save and merge, and recovered by `murk trust` with
/// the bytes kept. Against a 3.x vault at a path with a 4.0 marker it is
/// refused as a downgrade instead (line 1494).
///
/// Mutant: keep the first of two equal entries and go on, or give a 3.x file
/// at a 4.0 marker the loss message.
#[test]
fn row_pq_t_trust_file_loss_duplicates() {
    loss_arm("PQ-T-trust-file:loss-duplicates", Fault::Duplicates);
}

// ── Trust file: every stop point of rule 12 times each file state (line 1498) ──

/// What a read of the vault under test must do while the trust file is whole:
/// the removal of carol stands, once recorded (SPEC.md line 1300, "A pending
/// removal counts as a committed removal on every read").
#[derive(Clone, Copy)]
enum Expect {
    /// The vault does not list carol, or no removal of carol is recorded.
    Loads,
    /// As `Loads`, for a vault this machine never accepted (bob's stale
    /// fork): the load records its marks, so it may change the trust file.
    LoadsRecording,
    /// The vault lists carol, or is older than the mark: refused.
    Refused,
    /// The vault lists carol above the mark: refused, naming `--re-add`.
    RefusedNamingReAdd,
}

/// What a stop of a save that removes a key leaves of rule 12 (lines
/// 1294-1304). A stop inside a replace of the trust file leaves the state of
/// the step before it (`.tmp-written`: the old file stands) or of the step
/// itself (`.renamed`: the new file stands).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Nothing recorded and the old vault: the state before step 1.
    Nothing,
    /// A pending record and the old vault: after step 1.
    Pending,
    /// A pending record and the new vault: after step 2.
    Renamed,
    /// The removal committed and the new vault: after step 3.
    Committed,
}

fn step_of(at: StopAt) -> Option<Step> {
    match at {
        StopAt::TmpWritten(Replace::PendingRemoval) => Some(Step::Nothing),
        StopAt::PendingRemoval
        | StopAt::BeforeRename
        | StopAt::Renamed(Replace::PendingRemoval) => Some(Step::Pending),
        StopAt::Rename | StopAt::TmpWritten(Replace::PqJson) => Some(Step::Renamed),
        StopAt::PqJson | StopAt::Pin | StopAt::Renamed(Replace::PqJson) => Some(Step::Committed),
        _ => None,
    }
}

/// One scene of the product: alice's revoke of carol is stopped after `at`
/// (a whole step, or a point inside a replace of the trust file),
/// then the files are put in the state `fault` (`None`: left alone), and the
/// next command runs four ways: as the stop left the vault, with the old
/// vault bytes restored at the path by `git restore`, in a sibling worktree
/// on a branch cut from `main`, and in a sibling worktree on bob's stale
/// branch. The worktrees share alice's `HOME`, so her trust files. A stop
/// that left a pending removal counts it "whether or not the rename
/// happened" (line 1300). With the files left alone and a stop before the
/// rename, the pending removal "fails closed when the rename did not happen,
/// and `murk trust --re-add` clears it": the last step re-adds carol.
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
    let step = step_of(at)
        .ok_or_else(|| format!("{} is not a point of a save that removes a key", at.name()))?;
    let pending = matches!(step, Step::Pending | Step::Renamed);
    p.require(
        pq_records_of(alice, VAULT).is_some_and(|r| r.pending_removals.contains(&c)) == pending,
        format!(
            "the stop after {} left a pending removal exactly when step 1 was renamed into place and step 3 was not",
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
                Expect::Loads | Expect::LoadsRecording => {
                    p.note(format!("{what}: {}", ran.summary()));
                    p.target(
                        ran.ok,
                        format!("{what}: loads, the vault does not list carol or no removal of carol is recorded"),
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
        // A load of a vault this machine never accepted records its marks.
        let may_record =
            matches!(intact, Expect::LoadsRecording) && !fault.is_some_and(Fault::loses_file);
        if !may_record {
            p.target(
                unchanged,
                format!("{what}: the read leaves the vault, the pin and the trust file as they were (a read never completes a pending removal)"),
            );
        }
        Ok(())
    };

    p.reached();
    // Nothing recorded: the removal is not counted, so every read loads.
    let counted = step != Step::Nothing;
    let first = match step {
        Step::Pending => Expect::RefusedNamingReAdd,
        _ => Expect::Loads,
    };
    read_at(
        p,
        "the next command, as the stop left the vault",
        alice,
        first,
    )?;
    w.git("alice", &["checkout", "-q", "--", VAULT])?;
    let old_vault = if counted {
        Expect::Refused
    } else {
        Expect::Loads
    };
    read_at(
        p,
        "the old vault bytes restored at the path",
        alice,
        old_vault,
    )?;
    read_at(
        p,
        "a sibling worktree on a branch cut from main",
        &same,
        old_vault,
    )?;
    read_at(
        p,
        "a sibling worktree on bob's stale branch",
        &other,
        if counted {
            Expect::RefusedNamingReAdd
        } else {
            Expect::LoadsRecording
        },
    )?;
    if fault.is_none() && step == Step::Pending {
        let cleared = driver::trust_re_add(alice, &c);
        p.note(format!(
            "murk trust --re-add after the stop at {}: {}",
            at.name(),
            cleared.summary()
        ));
        p.target(
            cleared.ok,
            format!(
                "after the stop at {}, `murk trust --re-add` of carol goes through",
                at.name()
            ),
        );
        p.target(
            pq_records_of(alice, VAULT).is_some_and(|r| !r.counts_removed(&c)),
            format!("after the stop at {}, `murk trust --re-add` clears the pending removal: carol is neither pending nor removed", at.name()),
        );
        p.target(
            driver::load(alice).ok,
            format!(
                "after the stop at {} and the re-add, the old vault, which lists carol, loads",
                at.name()
            ),
        );
    }
    Ok(())
}

/// Whether this build has the stop hook; a build without it says so for row
/// `id`, whose scenes all stop a command at a publish point.
fn has_stop_hook(id: &str) -> bool {
    if cfg!(feature = "test-hooks") {
        return true;
    }
    not_applicable(
        id,
        "needs test-hooks (the stop hook, to stop a command at a publish point)",
    );
    false
}

/// The scenes of one file state, one for each stop point of rule 12.
fn stops_arm(id: &'static str, fault: Option<Fault>) {
    if !has_stop_hook(id) {
        return;
    }
    check(id, |p| {
        for at in STOPS.into_iter().chain(StopAt::REPLACES) {
            stop_scene(p, at, fault)?;
        }
        Ok(())
    });
}

/// SPEC.md line 1498 and rule 12 (lines 1294-1304), with the trust file whole
/// as the control: "the product of every stop point of rule 12 with each of
/// those file states, with the old vault bytes restored at the path, and with
/// the next command in a sibling worktree on the same and another branch: a
/// removal recorded before the fault stands". alice's revoke of carol stops
/// after each of the five steps and each of the four points inside a replace
/// of the trust file (`StopAt::REPLACES`, lines 1518-1519), which leave the
/// state of the step before (`.tmp-written`) or of the step itself
/// (`.renamed`); no file is touched. As the stop left the vault: a vault that
/// lists carol is refused, naming `murk trust --re-add`, until the vault file
/// is the new one; with the old bytes back, in a sibling worktree on a branch
/// cut from `main` and in one on bob's stale branch, the vault is refused.
/// Where nothing is recorded yet (`pending-removal.tmp-written`) all four
/// load. Every read leaves the trust files as they were (a stale fork never
/// accepted before records its marks). A pending removal counts "whether or
/// not the rename happened" (line 1300): the stops before the rename
/// (`pending-removal`, `before-rename`, `pending-removal.renamed`) refuse the
/// old vault, which lists carol, and `murk trust --re-add` clears the removal
/// there, after which the old vault loads.
///
/// Mutant: judge a pending removal against the vault file at the path (skip
/// it when the file still lists the key), key it by worktree, or let a
/// read or a later write discard a pending removal whose rename did not
/// happen.
#[test]
fn row_pq_t_trust_file_stops_intact() {
    stops_arm("PQ-T-trust-file:stops-intact", None);
}

/// SPEC.md line 1498, the pin missing after the stop: the trust file holds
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

/// SPEC.md line 1498, the trust file missing after the stop (the marker still
/// in the pin): "one lost with the file shows the loss message, never a
/// silent load", in every one of the four places the next command runs.
///
/// Mutant: read a missing trust file as no removal when the pin carries the
/// marker.
#[test]
fn row_pq_t_trust_file_stops_missing() {
    stops_arm("PQ-T-trust-file:stops-missing", Some(Fault::Missing));
}

/// SPEC.md line 1498, a corrupt trust file after the stop: the loss message
/// from every place, never a silent load.
///
/// Mutant: ignore a trust file that does not parse.
#[test]
fn row_pq_t_trust_file_stops_corrupt() {
    stops_arm("PQ-T-trust-file:stops-corrupt", Some(Fault::Corrupt));
}

/// SPEC.md line 1498, a trust file naming another vault id after the stop:
/// the loss message from every place.
///
/// Mutant: use a trust file whatever vault id it names.
#[test]
fn row_pq_t_trust_file_stops_other_id() {
    stops_arm("PQ-T-trust-file:stops-other-id", Some(Fault::OtherId));
}

/// SPEC.md line 1498, a trust file with duplicate entries after the stop: the
/// loss message from every place.
///
/// Mutant: keep the first of two equal entries and go on.
#[test]
fn row_pq_t_trust_file_stops_duplicates() {
    stops_arm("PQ-T-trust-file:stops-duplicates", Some(Fault::Duplicates));
}

/// SPEC.md lines 1497 and 1498, both files missing after the stop: "the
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

// ── Trust file: the pin missing, both missing (lines 1496, 1497) ──

/// SPEC.md lines 1496 and 1282: "the trust file present with the pin missing:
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
    if !has_stop_hook("PQ-T-trust-file:pin-missing") {
        return;
    }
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

/// SPEC.md lines 1334 and 1634: "both missing: the machine is fresh" (the
/// witness, the trust file and the marker all missing; a witness that stays
/// behind with no trust file is a loss, so the row deletes it too). alice's
/// pin, trust file and loss witness are deleted. A keyed load, `murk trust`
/// and a load of bob's stale fork (which lists carol) give on alice's machine
/// what they give on a fresh clone of the same repository run as alice: the
/// removal she recorded is lost with the files, as the SPEC says, and no loss
/// message is shown. After `murk trust` her trust file holds no removal.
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

// ── Trust file: a stop inside each atomic replace (line 1499; hook, lines 1518-1519) ──

/// Which half of an atomic replace a stop is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Half {
    /// `<point>.tmp-written`: the temporary file is written and fsynced, the
    /// rename has not run.
    Tmp,
    /// `<point>.renamed`: the rename ran, the directory fsync has not.
    Renamed,
}

impl Half {
    const BOTH: [Self; 2] = [Self::Tmp, Self::Renamed];

    fn at(self, r: Replace) -> StopAt {
        match self {
            Self::Tmp => StopAt::TmpWritten(r),
            Self::Renamed => StopAt::Renamed(r),
        }
    }
}

/// The atomic replaces of the trust file the hook names (SPEC.md lines
/// 1518-1519), each with the row that stops inside it, at both halves.
const REPLACE_ROWS: [(Replace, &str); 8] = [
    (Replace::PendingRemoval, "PQ-T-trust-file:atomic"),
    (Replace::PqJson, "PQ-T-trust-file:atomic"),
    (Replace::Trust, "PQ-T-trust-file:atomic-trust"),
    (Replace::Load, "PQ-T-trust-file:atomic-load"),
    (Replace::Merge, "PQ-T-trust-file:atomic-merge"),
    (Replace::Unverify, "PQ-T-trust-file:atomic-unverify"),
    (Replace::ReAdd, "PQ-T-trust-file:atomic-re-add"),
    (Replace::GrantRevoke, "PQ-T-trust-file:atomic-grant-revoke"),
];

/// The row that stops inside `r`.
fn row_of(r: Replace) -> &'static str {
    REPLACE_ROWS
        .iter()
        .find(|(point, _)| *point == r)
        .map_or("", |(_, id)| id)
}

/// The pin directory of a machine before a command and after the hook
/// stopped it.
struct Left {
    before: BTreeMap<String, Vec<u8>>,
    after: BTreeMap<String, Vec<u8>>,
    /// The file names of the trust file and of the pin of `.murk`.
    pq: String,
    pin: String,
}

impl Left {
    /// `before` is the pin directory as it was before the command; `m`'s is
    /// read now.
    fn of(m: &Machine, before: BTreeMap<String, Vec<u8>>) -> Result<Self, String> {
        let name = |path: PathBuf| {
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .ok_or_else(|| format!("{} has no file name", path.display()))
        };
        Ok(Self {
            before,
            after: tree(&driver::pin_dir(m)),
            pq: name(pq_for(m, VAULT)?)?,
            pin: name(pin_for(m, VAULT)?)?,
        })
    }

    /// The trust file before the command.
    fn old(&self) -> Option<&[u8]> {
        self.before.get(&self.pq).map(Vec::as_slice)
    }

    /// The trust file after the stop.
    fn now(&self) -> Option<&[u8]> {
        self.after.get(&self.pq).map(Vec::as_slice)
    }

    /// What the command added to the directory that is the hook's temporary
    /// file: not the trust file, the pin, a lock file or a kept `.bad-` copy.
    fn strays(&self) -> Vec<&[u8]> {
        self.after
            .iter()
            .filter(|(name, _)| {
                !self.before.contains_key(*name)
                    && **name != self.pq
                    && **name != self.pin
                    && !name.ends_with(".lock")
                    && !name.ends_with(".witness")
                    && !name.ends_with(".lineage")
                    && !name.contains(".bad-")
            })
            .map(|(_, bytes)| bytes.as_slice())
            .collect()
    }

    /// The kept `.bad-` copies of an unreadable trust file, by name.
    fn kept(&self) -> Vec<(&str, &[u8])> {
        self.after
            .iter()
            .filter(|(name, _)| name.starts_with("pq-") && name.contains(".json.bad-"))
            .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
            .collect()
    }
}

/// What the trust file must hold, read as a predicate.
type Facts<'a> = &'a dyn Fn(&driver::PqRecords) -> bool;

/// How `bytes`, a trust file, reads: for a note.
fn reading(bytes: Option<&[u8]>) -> String {
    match bytes {
        None => "absent".to_string(),
        Some(b) => match driver::PqRecords::parse(b) {
            Ok(_) => "reads by the strict grammar".to_string(),
            Err(e) => format!("does not read: {e}"),
        },
    }
}

/// What every stop inside an atomic replace shares (SPEC.md lines 1275 and
/// 1499: "the old or the new file, never a mix"), as verdicts. Before the
/// rename (`Half::Tmp`) the old trust file stands and the new one is whole in
/// the temporary file beside it; after the rename (`Half::Renamed`) the trust
/// file is the new one, whole, and no temporary file is left. `exact_old`:
/// the old file is the one in `left.before` (a command's first replace); a
/// second replace of one command (rule 12's step 3) has no snapshot, so only
/// its facts are compared.
fn replace_verdict(
    label: &str,
    left: &Left,
    half: Half,
    exact_old: bool,
    old_facts: Facts,
    new_facts: Facts,
) -> Vec<(bool, String)> {
    let parsed = |bytes: Option<&[u8]>| bytes.and_then(|b| driver::PqRecords::parse(b).ok());
    let mut out = Vec::new();
    match half {
        Half::Tmp => {
            if exact_old {
                out.push((
                    left.now() == left.old(),
                    format!("{label}: the rename has not run, so the old trust file stands, byte for byte"),
                ));
            } else {
                out.push((
                    parsed(left.now()).is_some_and(|r| old_facts(&r)),
                    format!(
                        "{label}: the rename has not run, so the old trust file stands: it reads by the strict grammar with the old facts ({})",
                        reading(left.now())
                    ),
                ));
            }
            let temp = left.strays();
            out.push((
                temp.iter()
                    .copied()
                    .any(|b| parsed(Some(b)).is_some_and(|r| new_facts(&r))),
                format!(
                    "{label}: the temporary file beside it holds the new trust file, whole ({} new files)",
                    temp.len()
                ),
            ));
        }
        Half::Renamed => {
            out.push((
                parsed(left.now()).is_some_and(|r| new_facts(&r)),
                format!(
                    "{label}: the rename ran, so the trust file is the new one, whole: it reads by the strict grammar with the new facts ({})",
                    reading(left.now())
                ),
            ));
            if exact_old {
                out.push((
                    left.now() != left.old(),
                    format!("{label}: the trust file is no longer the old one"),
                ));
            }
            out.push((
                left.strays().is_empty(),
                format!("{label}: no temporary file is left beside it"),
            ));
        }
    }
    out
}

/// The targets of [`replace_verdict`].
fn replace_targets(
    p: &mut Probe,
    label: &str,
    left: &Left,
    half: Half,
    exact_old: bool,
    old_facts: Facts,
    new_facts: Facts,
) {
    for (ok, what) in replace_verdict(label, left, half, exact_old, old_facts, new_facts) {
        p.target(ok, what);
    }
}

/// What a stale fork must meet in a sibling worktree.
#[derive(Clone, Copy)]
enum Fork {
    /// The trust file counts carol's removal (committed or pending): the
    /// fork lists carol and is refused, naming `--re-add`.
    Counted,
    /// No removal of carol is recorded: the fork loads.
    NotCounted,
    /// The trust file holds the tombstone of a grant the fork lists as live:
    /// refused.
    Tombstoned,
}

/// Bob's stale fork, which lists carol, loaded in a sibling worktree of
/// alice's checkout on `origin/stale`. The worktree shares alice's trust
/// files, so what the stop left decides, and a fork that loads moves no mark
/// of alice's branch.
fn stale_read(p: &mut Probe, label: &str, w: &World, fork: Fork) -> Result<(), String> {
    w.fetch("alice")?;
    let spot = w.root.path().join("sibling-stale");
    let sibling = w.worktree("alice", &spot, "sibling-stale", "origin/stale")?;
    let ran = driver::load(&sibling);
    let what = format!("{label}: a load of bob's stale fork in a sibling worktree");
    match fork {
        Fork::Counted => removed_refusal(p, &what, &ran),
        Fork::NotCounted => {
            p.note(format!("{what}: {}", ran.summary()));
            p.target(
                ran.ok,
                format!("{what} goes through: no removal of carol is recorded"),
            );
        }
        Fork::Tombstoned => {
            p.note(format!("{what}: {}", ran.summary()));
            p.target(
                ran.refused() && ran.says("grant"),
                format!("{what} is refused: it lists a grant this machine holds as revoked"),
            );
        }
    }
    Ok(())
}

/// Whether the trust file holds a pending removal and a committed removal of
/// `c`.
fn removal_state(rec: &driver::PqRecords, c: &str) -> (bool, bool) {
    (
        rec.pending_removals.iter().any(|k| k == c),
        rec.removed.iter().any(|k| k == c),
    )
}

/// One stop of the revoke inside one of rule 12's two replaces
/// (`StopAt::REPLACES`): the replace that writes the pending removal (step 1)
/// and the one that commits it (step 3). alice's revoke of carol stops after
/// the temporary file or after the rename; what the trust file holds is the
/// old or the new state of that step; and the next commands behave as that
/// state says: bob's stale fork is refused naming `--re-add` exactly when the
/// file counts the removal, a read of the vault the stop left is refused
/// exactly when that vault lists carol and the removal counts, and the next
/// write completes the removal (or `murk trust --re-add` clears it, when the
/// old vault lists carol).
fn atomic_revoke(p: &mut Probe, at: StopAt) -> Result<(), String> {
    let (r, half) = match at {
        StopAt::TmpWritten(r) => (r, Half::Tmp),
        StopAt::Renamed(r) => (r, Half::Renamed),
        other => return Err(format!("{} is not a point inside a replace", other.name())),
    };
    let label = format!("stop after {}", at.name());
    let (w, c) = team3()?;
    stale_fork(&w, &c)?;
    let alice = w.m("alice");
    // `(pending, removed)` before the replace of the stop and after it.
    let (old, new) = match r {
        Replace::PendingRemoval => ((false, false), (true, false)),
        _ => ((true, false), (false, true)),
    };
    let before = tree(&driver::pin_dir(alice));
    let ran = driver::revoke_stopped(alice, &c, at);
    p.require(
        ran.stopped(),
        format!("the revoke stopped after {}: {}", at.name(), ran.summary()),
    )?;
    let left = Left::of(alice, before)?;

    p.reached();
    replace_targets(
        p,
        &label,
        &left,
        half,
        r == Replace::PendingRemoval,
        &|rec| removal_state(rec, &c) == old,
        &|rec| removal_state(rec, &c) == new,
    );
    let state = if half == Half::Tmp { old } else { new };
    let counted = state.0 || state.1;
    // The new vault is in place from the rename of step 2 on.
    let vault_renamed = r == Replace::PqJson;
    let fork = if counted {
        Fork::Counted
    } else {
        Fork::NotCounted
    };
    stale_read(p, &label, &w, fork)?;
    let read = driver::load(alice);
    let what = format!("{label}: a load of the vault the stop left");
    if vault_renamed || !counted {
        p.note(format!("{what}: {}", read.summary()));
        p.target(read.ok, format!("{what} goes through"));
        let save = driver::add(alice, "AFTER", "x", None);
        p.note(format!("{label}: the next write: {}", save.summary()));
        p.target(save.ok, format!("{label}: the next write goes through"));
        let rec = pq_records_of(alice, VAULT);
        if vault_renamed {
            p.target(
                rec.is_some_and(|rec| rec.removed.contains(&c) && rec.pending_removals.is_empty()),
                format!(
                    "{label}: after the next write the removal is committed and nothing is pending"
                ),
            );
        } else {
            p.target(
                rec.is_some_and(|rec| !rec.counts_removed(&c)),
                format!(
                    "{label}: the stop left the old state, so the next write records no removal"
                ),
            );
        }
    } else {
        removed_refusal(
            p,
            &format!("{what} (the old vault, which lists carol)"),
            &read,
        );
        let cleared = driver::trust_re_add(alice, &c);
        p.note(format!(
            "{label}: murk trust --re-add: {}",
            cleared.summary()
        ));
        p.target(
            cleared.ok,
            format!("{label}: `murk trust --re-add` of carol goes through"),
        );
        p.target(
            pq_records_of(alice, VAULT).is_some_and(|rec| !rec.counts_removed(&c)),
            format!("{label}: `murk trust --re-add` clears the pending removal"),
        );
        p.target(
            driver::load(alice).ok,
            format!("{label}: after the re-add the old vault loads"),
        );
    }
    Ok(())
}

/// SPEC.md lines 1499 and 1275: "a crash during each atomic replace (before
/// the rename and after it, before the directory fsync): the old or the new
/// file, never a mix". "Writing. … write a temporary file next to it, fsync
/// it, rename it over the trust file, and fsync the directory. So every crash
/// leaves either the old file or the new one." The hook of lines 1518-1519
/// stops inside a replace: `<point>.tmp-written` and `<point>.renamed` for
/// the two replaces of a save that removes a key, `pending-removal` (step 1)
/// and `pq-json` (step 3). alice's revoke of carol is stopped at each of the
/// four (`StopAt::REPLACES`). After a stop before the rename the old trust
/// file stands byte for byte (step 1) or with the facts of step 1 (step 3),
/// and the new one is whole in a temporary file beside it; after a stop
/// after the rename the trust file is the new one, whole, with no temporary
/// file left. Each reads by the strict grammar. The next commands behave as
/// the old or the new state says (see [`atomic_revoke`]): a leftover
/// temporary file beside the trust file changes nothing the next command
/// does.
///
/// Mutant: replace the trust file in place (truncate, then write), read a
/// temporary file next to it, or rename before the temporary file holds the
/// new file whole.
#[test]
fn row_pq_t_trust_file_atomic() {
    if !has_stop_hook(row_of(Replace::PendingRemoval)) {
        return;
    }
    check(row_of(Replace::PendingRemoval), |p| {
        for at in StopAt::REPLACES {
            atomic_revoke(p, at)?;
        }
        Ok(())
    });
}

/// One stop of a first `murk trust` on a fresh machine inside its replace:
/// the old state is no trust file at all.
fn atomic_trust_first(p: &mut Probe, half: Half) -> Result<(), String> {
    let at = half.at(Replace::Trust);
    let label = format!("first `murk trust`, stop after {}", at.name());
    let (mut w, _) = team3()?;
    for name in ["ci", "control"] {
        w.fresh(name, "alice")?;
        w.pull(name)?;
    }
    let (ci, control) = (w.m("ci").clone(), w.m("control").clone());
    let id = vault_id_of(&w)?;
    let before = tree(&driver::pin_dir(&ci));
    let ran = driver::murk_stopped(&ci, &["trust", "--yes"], at);
    p.require(
        ran.stopped(),
        format!(
            "`murk trust` stopped after {}: {}",
            at.name(),
            ran.summary()
        ),
    )?;
    let left = Left::of(&ci, before)?;

    p.reached();
    let mine = |rec: &driver::PqRecords| rec.vault_id == id && rec.kind == "4.0";
    replace_targets(p, &label, &left, half, true, &|_| true, &mine);
    match half {
        Half::Tmp => {
            // SPEC.md, What must hold, the witness: a stop of a first trust
            // "leaves the machine fresh, or refused with the loss message at
            // every place, never a load from empty records". The witness is
            // written before the trust file (rule 7). With no witness the
            // machine holds nothing and is fresh; with one it holds records
            // it cannot read, so a load that went through as a fresh
            // machine's would be a load from empty records: it must be the
            // loss refusal. No load writes anything either way.
            let witness = driver::witness_file_of(&ci, &id).is_some_and(|f| f.exists());
            p.note(format!("{label}: the witness is written: {witness}"));
            let fresh = driver::load(&control);
            p.note(format!(
                "{label}: a fresh machine's load: {}",
                fresh.summary()
            ));
            p.target(
                pq_records_of(&ci, VAULT).is_none(),
                format!("{label}: no trust file stands that a load could read, empty or not"),
            );
            w.fetch("ci")?;
            let spot = w.root.path().join("ci-sibling");
            let sibling = w.worktree("ci", &spot, "ci-sibling", "origin/main")?;
            for (place, m) in [("the checkout", &ci), ("a sibling worktree", &sibling)] {
                let files = tree(&driver::pin_dir(m));
                let stopped = driver::load(m);
                p.note(format!("{label}: a load in {place}: {}", stopped.summary()));
                let still_fresh = stopped.ok == fresh.ok && !says_loss(&stopped);
                let lost = stopped.refused() && says_loss(&stopped);
                p.target(
                    still_fresh || lost,
                    format!("{label}: a load in {place} does what a fresh machine's does, or is refused with the loss message"),
                );
                p.target(
                    !witness || lost,
                    format!("{label}: never a load from empty records: with the witness written, a load in {place} is refused with the loss message"),
                );
                p.target(
                    tree(&driver::pin_dir(m)) == files,
                    format!("{label}: a load in {place} writes nothing"),
                );
            }
            let again = driver::trust(&ci);
            p.note(format!("{label}: murk trust again: {}", again.summary()));
            p.target(
                again.ok,
                format!("{label}: `murk trust` goes through again"),
            );
            p.target(
                pq_records_of(&ci, VAULT).is_some_and(|rec| mine(&rec)),
                format!("{label}: the trust file is then the vault's"),
            );
            p.target(
                driver::load(&ci).ok,
                format!("{label}: the vault then loads"),
            );
        }
        Half::Renamed => {
            let load = driver::load(&ci);
            p.note(format!("{label}: a load: {}", load.summary()));
            p.target(
                load.ok && !says_loss(&load),
                format!("{label}: the trust file applies (the marker may be missing, line 1282) and the vault loads"),
            );
            let save = driver::add(&ci, "AFTER", "x", None);
            p.note(format!("{label}: the next write: {}", save.summary()));
            p.target(
                save.ok
                    && driver::pin_marker(&ci)
                        .is_some_and(|(vault, ever)| vault == id && !ever.is_empty()),
                format!("{label}: the next write goes through and restores the marker"),
            );
        }
    }
    Ok(())
}

/// One stop of the recovery of rule 7 inside its replace (`trust`): alice's
/// trust file is corrupt, `murk trust` keeps the old bytes and writes the new
/// file from the vault alone. Before the rename the unreadable file stands
/// and the marker keeps every load refused; after it the new file is whole
/// and loads.
fn atomic_trust_recovery(p: &mut Probe, half: Half) -> Result<(), String> {
    let at = half.at(Replace::Trust);
    let label = format!("recovery, stop after {}", at.name());
    let (w, _) = recovery_world()?;
    let alice = w.m("alice");
    let id = vault_id_of(&w)?;
    let paths = paths(alice)?;
    Fault::Corrupt.apply(&paths)?;
    let broken = read(&paths.pq)?;
    let before = tree(&driver::pin_dir(alice));
    let ran = driver::murk_stopped(alice, &["trust", "--yes"], at);
    p.require(
        ran.stopped(),
        format!(
            "the recovery stopped after {}: {}",
            at.name(),
            ran.summary()
        ),
    )?;
    let left = Left::of(alice, before)?;

    p.reached();
    let new = |rec: &driver::PqRecords| {
        rec.vault_id == id
            && rec.kind == "4.0"
            && rec.removed.is_empty()
            && rec.pending_removals.is_empty()
            && rec.readmitted_grants.is_empty()
    };
    replace_targets(p, &label, &left, half, true, &|_| true, &new);
    p.target(
        left.kept().iter().any(|(_, b)| *b == broken.as_slice()),
        format!(
            "{label}: the old bytes are kept at <hash>.pq.json.bad-<unix time>, before the replace"
        ),
    );
    match half {
        Half::Tmp => {
            let held = Snap::of(alice);
            loss_refusal(
                p,
                &format!("{label}: a keyed load"),
                &driver::load(alice),
                &held,
                alice,
            );
            recovery_targets(p, &w, &id, Some(&broken));
        }
        Half::Renamed => {
            let load = driver::load(alice);
            p.note(format!("{label}: a load: {}", load.summary()));
            p.target(
                load.ok && !says_loss(&load),
                format!("{label}: the new trust file is whole and the vault loads"),
            );
        }
    }
    Ok(())
}

/// SPEC.md lines 1499 and 1518 (the point `trust`: "the replace of `murk
/// trust` or a recovery"): a stop before and after the rename of the replace
/// `murk trust` makes, for a first `murk trust` on a fresh machine (the old
/// state is no trust file: the machine is fresh, or, with the witness that
/// rule 7 writes first, refused with the loss message at every place, never
/// loaded from empty records, and `murk trust` goes through again; the new
/// state is a trust file with the pin missing,
/// which applies, and the next write restores the marker) and for the recovery
/// of a corrupt trust file (the unreadable file stands and every load is
/// refused until the rename; the old bytes are already kept at `.bad-…`; the
/// new file is made from the vault alone). The trust file is whole at every
/// stop.
///
/// Mutant: write the trust file in place in `murk trust` or in the recovery,
/// or write it before the old bytes are kept.
#[test]
fn row_pq_t_trust_file_atomic_trust() {
    check(row_of(Replace::Trust), |p| {
        for half in Half::BOTH {
            atomic_trust_first(p, half)?;
            atomic_trust_recovery(p, half)?;
        }
        Ok(())
    });
}

/// One stop of a current load inside its replace (`load`): bob (on a second
/// machine of his, so that his numbering stays below the stale fork's)
/// revokes carol and alice pulls; her first load of the new vault records the
/// removal it carries (rule 4, rule 10: "an accepted vault that drops it") and
/// stops before or after the rename. Old state: the trust file holds no
/// removal, and bob's stale fork, which lists carol, loads in a sibling
/// worktree. New state: carol's removal is recorded and the fork is refused
/// naming `--re-add`. The next load goes through and records it in both.
fn atomic_load(p: &mut Probe, half: Half) -> Result<(), String> {
    let at = half.at(Replace::Load);
    let label = format!("a current load, stop after {}", at.name());
    let (mut w, c) = team3()?;
    stale_fork(&w, &c)?;
    w.machine("bob2", "bob")?;
    w.pull("bob2")?;
    driver::trust(w.m("bob2")).need("bob's second machine trusts the vault")?;
    driver::revoke(w.m("bob2"), &c, &Revoke::default()).need("bob revokes carol")?;
    w.commit_push("bob2", "bob revokes carol")?;
    w.pull("alice")?;
    let alice = w.m("alice");
    p.require(
        pq_records_of(alice, VAULT).is_some_and(|rec| !rec.counts_removed(&c)),
        "alice's trust file holds no removal of carol before the load",
    )?;
    let before = tree(&driver::pin_dir(alice));
    let ran = driver::murk_stopped(alice, &["export", "--json"], at);
    p.require(
        ran.stopped(),
        format!("the load stopped after {}: {}", at.name(), ran.summary()),
    )?;
    let left = Left::of(alice, before)?;

    p.reached();
    replace_targets(
        p,
        &label,
        &left,
        half,
        true,
        &|rec| !rec.counts_removed(&c),
        &|rec| rec.removed.contains(&c),
    );
    let fork = if half == Half::Renamed {
        Fork::Counted
    } else {
        Fork::NotCounted
    };
    stale_read(p, &label, &w, fork)?;
    let next = driver::load(alice);
    p.note(format!("{label}: the next load: {}", next.summary()));
    p.target(next.ok, format!("{label}: the next load goes through"));
    p.target(
        pq_records_of(alice, VAULT)
            .is_some_and(|rec| rec.removed.contains(&c) && rec.pending_removals.is_empty()),
        format!("{label}: after the next load the removal the vault carries is recorded"),
    );
    Ok(())
}

/// SPEC.md lines 1499 and 1518 (the point `load`: "a current load's"):
/// alice's load of the vault in which bob revoked carol is stopped inside
/// the replace that records the removal. Before the rename the old trust
/// file stands (no removal, so a stale fork loads) and the new one is whole
/// beside it; after the rename the removal is recorded and the fork is
/// refused; the next load goes through either way.
///
/// Mutant: write the trust file in place in a load, or record a removal
/// before the file is replaced.
#[test]
fn row_pq_t_trust_file_atomic_load() {
    if !has_stop_hook(row_of(Replace::Load)) {
        return;
    }
    check(row_of(Replace::Load), |p| {
        for half in Half::BOTH {
            atomic_load(p, half)?;
        }
        Ok(())
    });
}

/// One stop of a keyed merge inside its replace (`merge`): bob revoked carol
/// on his side and alice, who saved `A1` on hers, merges the two. The merge
/// removes carol, so it records the removal as a save does (rule 12: a
/// pending record, the vault's rename, then the removal committed; a keyed
/// merge records nothing else, SPEC.md line 869, "the next load records the
/// result"), and the last replace is the merge's own. It stops before or
/// after the rename of that replace. Old state: carol's removal is pending.
/// New state: it is committed. The same merge then runs again, goes through,
/// and numbers its result past the mark the stop left ("every save is
/// numbered past that mark", rule 13).
fn atomic_merge(p: &mut Probe, half: Half) -> Result<(), String> {
    let at = half.at(Replace::Merge);
    let label = format!("a keyed merge, stop after {}", at.name());
    let (w, c) = team3()?;
    let inputs = revoke_inputs(&w, &c)?;
    let alice = w.m("alice");
    let held = pq_records_of(alice, VAULT).ok_or("alice has a trust file that reads")?;
    p.require(
        !held.counts_removed(&c),
        "alice's trust file holds no removal of carol before the merge",
    )?;
    let before = tree(&driver::pin_dir(alice));
    let stop = at.name();
    let ran = merge_by_hand(
        alice,
        VAULT,
        &inputs,
        &[(driver::STOP_VAR, stop.as_str())],
        &[],
    )?;
    p.require(
        ran.stopped(),
        format!("the merge stopped after {}: {}", at.name(), ran.summary()),
    )?;
    let left = Left::of(alice, before)?;

    p.reached();
    // The merge's replace is the second of the command (the first wrote the
    // pending removal), so there is no snapshot of the old file to compare.
    replace_targets(
        p,
        &label,
        &left,
        half,
        false,
        &|rec| removal_state(rec, &c) == (true, false),
        &|rec| removal_state(rec, &c) == (false, true),
    );
    let mark = if half == Half::Tmp {
        held.generation
    } else {
        pq_records_of(alice, VAULT).map_or(0, |rec| rec.generation)
    };
    let again = merge_by_hand(alice, VAULT, &inputs, &[], &[])?;
    p.note(format!(
        "{label}: the same merge again: {}",
        again.summary()
    ));
    p.target(
        again.ok,
        format!("{label}: the same merge goes through again"),
    );
    let result = read(&alice.home.join("merge-ours.murk"))
        .ok()
        .and_then(|bytes| Vault4::parse(&bytes).ok());
    p.target(
        result.is_some_and(|v| v.generation() > mark),
        format!("{label}: its result is numbered past the mark the stop left ({mark})"),
    );
    p.target(
        pq_records_of(alice, VAULT).is_some_and(|rec| removal_state(&rec, &c) == (false, true)),
        format!(
            "{label}: after the merge run again carol's removal is committed and nothing is pending"
        ),
    );
    Ok(())
}

/// SPEC.md lines 1499 and 1518 (the point `merge`: "a keyed merge's"):
/// alice's keyed merge, which removes the member bob revoked on his side, is
/// stopped inside the replace of her trust file that commits the removal.
/// The old file stands before the rename (the removal pending) and the new
/// one, the removal committed, is whole beside it; after the rename the trust
/// file is the new one; the same merge, run again, goes through and is
/// numbered past the mark. (A keyed merge that removes nobody replaces no
/// trust file, so it has no such stop: SPEC.md line 869, "The next load
/// records the result as any load does".)
///
/// Mutant: write the trust file in place in a keyed merge.
#[test]
fn row_pq_t_trust_file_atomic_merge() {
    if !has_stop_hook(row_of(Replace::Merge)) {
        return;
    }
    check(row_of(Replace::Merge), |p| {
        for half in Half::BOTH {
            atomic_merge(p, half)?;
        }
        Ok(())
    });
}

/// alice made a vault; bob joined with the interactive comparison, so
/// alice's trust file holds his pair as verified. Returns the world and bob's
/// recipient fingerprint.
fn verified_team() -> Result<(World, String), String> {
    let mut w = World::new()?;
    w.machine("alice", "alice")?;
    w.found("alice")?;
    w.machine("bob", "bob")?;
    w.join("alice", "bob", &Confirm::Interactive)?;
    for who in ["alice", "bob"] {
        w.pull(who)?;
        driver::load(w.m(who)).need(&format!("{who} loads the vault"))?;
    }
    let b = w.key("bob").recipient_fp().to_string();
    Ok((w, b))
}

/// One stop of `murk trust --unverify` inside its replace (`unverify`), on a
/// terminal, the pair shown answered yes. Old state: bob's pair is verified.
/// New state: the flag is cleared and the trust file differs from the old
/// one in nothing else. The next load and the next save keep the flag as the
/// stop left it.
fn atomic_unverify(p: &mut Probe, half: Half) -> Result<(), String> {
    let at = half.at(Replace::Unverify);
    let label = format!("`murk trust --unverify`, stop after {}", at.name());
    let (w, b) = verified_team()?;
    let alice = w.m("alice");
    let held = pq_records_of(alice, VAULT).ok_or("alice has a trust file that reads")?;
    p.require(
        held.pair_of(&b).is_some_and(|pair| pair.verified),
        "alice holds bob's pair as verified",
    )?;
    let mut cleared = held.clone();
    for pair in &mut cleared.pairs {
        if pair.recipient == b {
            pair.verified = false;
        }
    }
    let before = tree(&driver::pin_dir(alice));
    let stop = at.name();
    let args = ["trust", "--unverify", b.as_str()].map(String::from);
    let ran = terminal::on_terminal(
        alice,
        &args,
        &[(driver::STOP_VAR, stop.as_str())],
        &["y".to_string()],
        false,
    );
    p.require(
        ran.stopped(),
        format!(
            "`murk trust --unverify` stopped after {}: {}",
            at.name(),
            ran.summary()
        ),
    )?;
    let left = Left::of(alice, before)?;

    p.reached();
    replace_targets(p, &label, &left, half, true, &|rec| *rec == held, &|rec| {
        *rec == cleared
    });
    let load = driver::load(alice);
    p.note(format!("{label}: the next load: {}", load.summary()));
    p.target(load.ok, format!("{label}: the next load goes through"));
    let save = driver::add(alice, "AFTER", "x", None);
    p.note(format!("{label}: the next write: {}", save.summary()));
    p.target(save.ok, format!("{label}: the next write goes through"));
    p.target(
        pq_records_of(alice, VAULT).and_then(|rec| rec.pair_of(&b).map(|pair| pair.verified))
            == Some(half == Half::Tmp),
        format!(
            "{label}: after them bob's pair is as the stop left it ({})",
            if half == Half::Tmp {
                "verified"
            } else {
                "not verified"
            }
        ),
    );
    Ok(())
}

/// SPEC.md lines 1499 and 1518 (the point `unverify`), and line 1374 (`murk
/// trust --unverify` "changes nothing else"): `murk trust --unverify` of
/// bob's verified pair, on a terminal, is stopped inside the replace. Before
/// the rename the old trust file stands (the flag set) with the new one whole
/// beside it; after the rename the trust file is the old one with that flag
/// cleared and nothing else changed; the next load and write go through.
///
/// Mutant: write the trust file in place in `--unverify`, or change another
/// field with it.
#[test]
fn row_pq_t_trust_file_atomic_unverify() {
    if !has_stop_hook(row_of(Replace::Unverify)) {
        return;
    }
    check(row_of(Replace::Unverify), |p| {
        for half in Half::BOTH {
            atomic_unverify(p, half)?;
        }
        Ok(())
    });
}

/// One stop of `murk trust --re-add` inside its replace (`re-add`): alice
/// revoked carol; her re-add of carol stops before or after the rename. Old
/// state: carol's removal stands, so bob's stale fork, which lists her, is
/// refused naming `--re-add`. New state: the removal is lifted and the fork
/// loads. The same re-add then goes through.
fn atomic_re_add(p: &mut Probe, half: Half) -> Result<(), String> {
    let at = half.at(Replace::ReAdd);
    let label = format!("`murk trust --re-add`, stop after {}", at.name());
    let (w, c) = team3()?;
    stale_fork(&w, &c)?;
    let alice = w.m("alice");
    driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
    p.require(
        pq_records_of(alice, VAULT).is_some_and(|rec| rec.removed.contains(&c)),
        "alice's trust file records carol's removal",
    )?;
    let before = tree(&driver::pin_dir(alice));
    let ran = driver::murk_stopped(alice, &["trust", "--yes", "--re-add", c.as_str()], at);
    p.require(
        ran.stopped(),
        format!(
            "`murk trust --re-add` stopped after {}: {}",
            at.name(),
            ran.summary()
        ),
    )?;
    let left = Left::of(alice, before)?;

    p.reached();
    replace_targets(
        p,
        &label,
        &left,
        half,
        true,
        &|rec| rec.removed.contains(&c),
        &|rec| !rec.counts_removed(&c),
    );
    let fork = if half == Half::Tmp {
        Fork::Counted
    } else {
        Fork::NotCounted
    };
    stale_read(p, &label, &w, fork)?;
    if half == Half::Tmp {
        let again = driver::trust_re_add(alice, &c);
        p.note(format!(
            "{label}: the same re-add again: {}",
            again.summary()
        ));
        p.target(
            again.ok,
            format!("{label}: the removal still stands, so the same re-add goes through again"),
        );
    }
    p.target(
        pq_records_of(alice, VAULT).is_some_and(|rec| !rec.counts_removed(&c)),
        format!("{label}: carol's removal is lifted, by the stop or by the re-add run again"),
    );
    Ok(())
}

/// SPEC.md lines 1499 and 1518 (the point `re-add`): alice's `murk trust
/// --re-add` of the member she revoked is stopped inside the replace of her
/// trust file. Before the rename the old file stands (the removal), with the
/// new one whole beside it; after the rename the removal is lifted; the next
/// read of bob's stale fork behaves as that file says.
///
/// Mutant: write the trust file in place in `--re-add`, or lift the removal
/// before the file is replaced.
#[test]
fn row_pq_t_trust_file_atomic_re_add() {
    if !has_stop_hook(row_of(Replace::ReAdd)) {
        return;
    }
    check(row_of(Replace::ReAdd), |p| {
        for half in Half::BOTH {
            atomic_re_add(p, half)?;
        }
        Ok(())
    });
}

/// One stop of `murk agent revoke` inside its replace (`grant-revoke`): a
/// grant `ci` is live in the vault and in bob's stale fork; alice's revoke of
/// `ci` stops before or after the rename of her trust file. Old state: the
/// file is as it was, so the stale fork loads. New state: the file differs
/// (it holds the tombstone of `ci`) and the fork, which lists `ci` as live, is
/// refused.
fn atomic_grant_revoke(p: &mut Probe, half: Half) -> Result<(), String> {
    let at = half.at(Replace::GrantRevoke);
    let label = format!("`murk agent revoke`, stop after {}", at.name());
    let (w, c) = team3()?;
    let alice = w.m("alice");
    driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
    driver::grant(alice, "ci", &["DB"], &w.grant_file("ci"), false).need("alice mints ci")?;
    w.commit_push("alice", "a live grant")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the vault with the grant")?;
    stale_fork(&w, &c)?;
    let held = pq_records_of(alice, VAULT).ok_or("alice has a trust file that reads")?;
    let before = tree(&driver::pin_dir(alice));
    let ran = driver::murk_stopped(alice, &["agent", "revoke", "ci"], at);
    p.require(
        ran.stopped(),
        format!(
            "`murk agent revoke` stopped after {}: {}",
            at.name(),
            ran.summary()
        ),
    )?;
    let left = Left::of(alice, before)?;

    p.reached();
    replace_targets(p, &label, &left, half, true, &|rec| *rec == held, &|rec| {
        *rec != held
    });
    let fork = if half == Half::Renamed {
        Fork::Tombstoned
    } else {
        Fork::NotCounted
    };
    stale_read(p, &label, &w, fork)
}

/// SPEC.md lines 1499 and 1518 (the point `grant-revoke`): alice's `murk
/// agent revoke` of a live grant is stopped inside the replace of her trust
/// file. Before the rename the old file stands, with the new one whole beside
/// it, and bob's stale fork that lists the grant as live loads; after the
/// rename the trust file is the new one and the fork is refused by the
/// tombstone.
///
/// Mutant: write the trust file in place in a grant revoke, or keep the
/// tombstone out of the replace.
#[test]
fn row_pq_t_trust_file_atomic_grant_revoke() {
    check(row_of(Replace::GrantRevoke), |p| {
        for half in Half::BOTH {
            atomic_grant_revoke(p, half)?;
        }
        Ok(())
    });
}

// ── Trust file: no marker, another pin, a corrupt pin (lines 1500, 1501) ──

/// SPEC.md lines 1500, 1279 and 1282: "a corrupt trust file and one naming
/// another id with no marker in the pin: refused for a 4.0 vault". With the
/// pin deleted (no pin at all, so no kind is known and rule 6 has nothing to
/// decide), a corrupt trust file and one naming another vault id each refuse a
/// keyed load and a save with the loss message ("the trust file does not
/// parse; or, for a 4.0 vault, the trust file names another id"), change
/// nothing, and `murk trust` recovers. With a pin that names the id without a
/// marker, rule 6 sees a 3.x id and refuses first: `PQ-T-kinds:order`.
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

/// SPEC.md line 1337, rule 7, *A 3.x vault and a trust file*: "A trust file or
/// a witness for its id that does not parse or names another id is ignored
/// with a warning naming it. No 3.x path (`check_legacy`, the 3.x `murk trust`
/// and its discard of old records, a keyed 3.x merge) reads a trust fact from
/// a 4.0 file, or moves or removes one", and line 1637: "a corrupt trust file
/// … and each naming another id, with no marker in the pin: refused for a 4.0
/// vault; a 3.x vault with that id loads with a warning naming the file, and
/// its `murk trust` and keyed merge leave the file in place". A 3.x machine
/// (the pin has no marker) finds a trust file for another id beside its pin:
/// the load goes on, with a warning, and leaves the file. Then the file is
/// corrupt: the load still goes on, warning and naming the file, which is not
/// the loss message and not a downgrade (the kind is 3.x, rule 6, *Order of
/// checks*), and `murk trust` goes through, leaves the unreadable file in
/// place with its bytes (none are kept at `.bad-<unix time>`) and leaves a pin
/// with no marker; the vault loads.
///
/// Mutant: refuse a 3.x vault for a trust file that names another id or does
/// not read, or let `murk trust` on the 3.x vault move or delete the file.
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
        let pq_name = pq
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or("the trust file has a name")?;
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
            load.says("warn") && load.says(&pq_name),
            "the load warns about the ignored trust file, naming it",
        );
        p.target(
            read(&pq).ok().as_deref() == Some(ignored.as_slice()),
            "the ignored file is left as it is",
        );

        put_file(&pq, b"{\"v\":1,")?;
        let broken = read(&pq)?;
        let load = at.load();
        p.note(format!(
            "the load beside a corrupt trust file: {}",
            load.summary()
        ));
        p.target(
            load.ok,
            "a trust file that does not read is ignored for a 3.x vault: it loads",
        );
        p.target(
            load.says("warn") && load.says(&pq_name),
            "the load warns about the ignored trust file, naming it",
        );
        p.target(
            !says_loss(&load) && !says_downgrade(&load),
            "that load gives neither the loss message nor a downgrade: the pin names the id without a marker, so rule 6 sees a 3.x vault (rule 6, Order of checks)",
        );
        p.target(
            read(&pq).ok().as_deref() == Some(broken.as_slice()),
            "the load leaves the unreadable file as it is",
        );
        let trust = at.trust();
        p.note(format!("murk trust: {}", trust.summary()));
        p.target(trust.ok, "`murk trust` on the 3.x vault goes through");
        p.target(
            read(&pq).ok().as_deref() == Some(broken.as_slice()),
            "`murk trust` leaves the unreadable trust file in place, bytes as they were",
        );
        p.target(
            driver::bad_files(&l).is_empty(),
            "`murk trust` keeps no copy of the unreadable bytes at <hash>.pq.json.bad-<unix time>: it did not move them",
        );
        p.target(
            driver::pin_marker(&l).is_none(),
            "the vault is recorded as 3.x: the pin carries no marker",
        );
        p.target(at.load().ok, "after `murk trust` the 3.x vault loads");
        Ok(())
    });
}

/// SPEC.md lines 1338 and 1328: "a valid trust file … with a pin naming another
/// vault id … the 4.0 vault loads from the trust file". "No pin, or another
/// pin. The trust file applies with the pin at the path … naming another vault
/// id that has no 4.0 evidence: the trust file decides for its own vault id,
/// and rule 6 is checked first … Every load and write warns while the pin names
/// such a vault id, and the next write replaces the marker." alice's pin is
/// replaced by the 3.x pin of another vault, and her loss witness is deleted,
/// so the trust file is the only evidence of the kind left. The 4.0 vault
/// loads, carol's removal stands (bob's stale fork is refused), a 3.x file
/// with the trust file's id is refused as a downgrade, and alice's next save
/// writes the marker and warns.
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
        remove(&driver::witness_file_of(alice, &id).ok_or("the vault id names a loss witness")?)?;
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

/// SPEC.md lines 1501 and 1282: "a valid trust file … with a corrupt pin …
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

// ── Trust file: the loss state against each kind of load (line 1502) ──

/// alice, bob and carol share a vault with a shared value `DB`, a live grant
/// `ci` on it and a grant `old` that alice revoked; dave and erin joined with
/// the interactive comparison, so alice's trust file holds their pairs as
/// verified. Returns the world, the inputs of a keyed merge on alice's
/// machine and the `MURK_TRUSTED_SIGNERS` entries of the members.
fn loads_world() -> Result<(World, Inputs, Vec<String>), String> {
    let (mut w, _) = team3()?;
    for who in ["dave", "erin"] {
        w.machine(who, who)?;
        w.join("alice", who, &Confirm::Interactive)?;
    }
    let alice = w.m("alice");
    driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
    driver::grant(alice, "ci", &["DB"], &w.grant_file("ci"), false).need("alice mints ci")?;
    driver::grant(alice, "old", &["DB"], &w.grant_file("old"), false).need("alice mints old")?;
    driver::grant_revoke(alice, "old").need("alice revokes old")?;
    let inputs = pq_inputs(&w)?;
    let signers = entries(&w, &["alice", "bob", "carol", "dave", "erin"]);
    Ok((w, inputs, signers))
}

/// SPEC.md lines 1502 and 1279: "the loss state against each kind of load:
/// keyed operator loads, `MURK_TRUSTED_SIGNERS` loads, saves, keyed merges and
/// every `murk trust` but the recovery of rule 7 are refused; a grant load and
/// `verify --signature-only` are not". The loss rule also names `murk diff`
/// (line 1279). alice's trust file is corrupt. A keyed load, a load under
/// `MURK_TRUSTED_SIGNERS`, a save, a keyed merge, `murk diff`, `murk trust
/// --re-add` of the revoked grant and `murk trust --unverify` of erin (on a
/// terminal, her pair verified) are each refused with the loss message and
/// change nothing; a grant load of `ci` and `murk verify --signature-only`
/// with no key go through and leave the files as they were. Every one of them
/// goes through before the file is corrupted (the controls; `--unverify` on
/// dave's pair, so that erin's stays verified).
///
/// Mutant: apply the loss rule to the grant load or to `verify
/// --signature-only`, or leave one of the other loads, `--re-add` or
/// `--unverify` out of it.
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
        let (dave, erin) = (w.key("dave").recipient_fp(), w.key("erin").recipient_fp());
        let verified = |fp: &Fp| {
            driver::pq_records(alice)
                .and_then(|r| r.pair_of(&fp.to_string()).map(|pair| pair.verified))
        };
        p.require(
            verified(&dave) == Some(true) && verified(&erin) == Some(true),
            "control: alice holds dave's and erin's pairs as verified",
        )?;
        let cleared = driver::trust_unverify(alice, &dave, true);
        p.require(
            cleared.ok && verified(&dave) == Some(false),
            format!(
                "control: `murk trust --unverify` of dave's pair goes through: {}",
                cleared.summary()
            ),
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
            "`murk trust --re-add` (the loss rule covers every `murk trust` but the recovery)",
            &driver::trust_re_add(alice, &old),
            &before,
            alice,
        );
        loss_refusal(
            p,
            "`murk trust --unverify` on a terminal",
            &driver::trust_unverify(alice, &erin, true),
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

/// SPEC.md lines 1502 and 1278: "a `MURK_TRUSTED_SIGNERS` load on a machine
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

// ── Trust file: recovery (line 1503) ──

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

/// SPEC.md lines 1503 and 1280: "recovery: the unreadable file's old bytes are
/// at `<hash>.pq.json.bad-<unix time>` before the new file exists … and an
/// earlier `--re-add` is not brought back". "No recovery reads a fact from an
/// old or partial file, so a removal, a confirmation or a `--re-add` decision
/// is never brought back from a stale copy: an earlier `--re-add` has to be
/// made again." (Property 9, line 1535: the recovery "is the one path that
/// starts from no records, as its message says".) alice's trust file holds a
/// removal and the re-admission of a revoked grant. For a corrupt file and for
/// one naming another vault id, `murk trust` keeps the old bytes in one
/// `.bad-<unix time>` file (no kept file is there yet, so the plain name; the
/// collisions are `PQ-T-trust-file:recovery-names`; a time close to now, not
/// newer than the new file) and writes the new file from the vault alone: no
/// removal, no re-admission.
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

/// SPEC.md lines 1503 and 1280, and the hook point `recovery-kept` (line
/// 1519: "in the recovery of rule 7, after the unreadable file's bytes are
/// kept at `.bad-…` and the directory fsynced, before the new trust file is
/// written"): "a crash between the two leaves the vault refused". "Before it
/// writes anything, it keeps the old bytes … Until the new file is durable,
/// the marker keeps every load refused." alice's trust file is corrupt (and,
/// in a second pass, names another vault id); `murk trust` is stopped at
/// `recovery-kept`. The old bytes are kept in a `.bad-` file, the unreadable
/// file still stands and no new file or temporary file exists, the pin is as
/// it was, and a load and a save are refused with the loss message and change
/// nothing. The next `murk trust` finishes the recovery: the new file is the
/// vault's and brings back no earlier `--re-add`, and the file kept at the
/// stop is still there with the old bytes.
///
/// Mutant: read the newest `.bad-` file as the trust file when the real one is
/// unreadable, write the new file before the old bytes are kept, or let a
/// `.bad-` file already there stop the recovery.
#[test]
fn row_pq_t_trust_file_recovery_crash() {
    check("PQ-T-trust-file:recovery-crash", |p| {
        for fault in [Fault::Corrupt, Fault::OtherId] {
            let (w, _) = recovery_world()?;
            let alice = w.m("alice");
            let id = vault_id_of(&w)?;
            let paths = paths(alice)?;
            fault.apply(&paths)?;
            let broken = read(&paths.pq)?;
            let pin = read(&paths.pin)?;
            let before = tree(&driver::pin_dir(alice));
            let ran = driver::murk_stopped(alice, &["trust", "--yes"], StopAt::RecoveryKept);
            p.require(
                ran.stopped(),
                format!(
                    "the recovery stopped after the old bytes were kept ({}): {}",
                    fault.name(),
                    ran.summary()
                ),
            )?;
            let left = Left::of(alice, before)?;
            let at = Subject {
                m: alice,
                vault: VAULT,
            };

            p.reached();
            let name = fault.name();
            p.target(
                left.kept().iter().any(|(_, b)| *b == broken.as_slice()),
                format!("{name}: the old bytes are kept at <hash>.pq.json.bad-<unix time>"),
            );
            p.target(
                left.now() == Some(broken.as_slice()) && left.strays().is_empty(),
                format!("{name}: no new trust file is written yet: the unreadable one stands and there is no temporary file"),
            );
            p.target(
                read(&paths.pin).ok().as_deref() == Some(pin.as_slice()),
                format!("{name}: the pin is as it was"),
            );
            let held = Snap::of(alice);
            loss_refusal(
                p,
                &format!("a load after the recovery stopped ({name})"),
                &at.load(),
                &held,
                alice,
            );
            loss_refusal(
                p,
                &format!("a save after the recovery stopped ({name})"),
                &at.save("K"),
                &held,
                alice,
            );
            recovery_targets(p, &w, &id, Some(&broken));
            p.target(
                left.kept().iter().all(|(file, bytes)| {
                    read(&driver::pin_dir(alice).join(file)).ok().as_deref() == Some(*bytes)
                }),
                format!(
                    "{name}: the file kept at the stop still holds the old bytes after the recovery"
                ),
            );
            p.target(
                driver::pq_records(alice).is_some_and(|r| r.readmitted_grants.is_empty()),
                format!("{name}: the earlier --re-add is not brought back"),
            );
        }
        Ok(())
    });
}

/// How a kept copy of an unreadable trust file is named (SPEC.md line 1280):
/// `<hash>.pq.json.bad-<unix time>`, or `…bad-<unix time>-<n>`. Returns the
/// time and `n`.
fn bad_name(name: &str) -> Option<(u64, Option<u64>)> {
    let rest = name.strip_prefix("pq-")?.split_once(".json.bad-")?.1;
    match rest.split_once('-') {
        None => Some((rest.parse().ok()?, None)),
        Some((time, n)) => Some((time.parse().ok()?, Some(n.parse().ok()?))),
    }
}

/// Whether `ns`, the `n` of the kept files of one second, are what "the
/// smallest `n` that names no existing file" leaves: a run of consecutive
/// numbers from 0 or 1 (SPEC.md does not say which it starts at).
fn runs_without_gap(ns: &[u64]) -> bool {
    let mut sorted = ns.to_vec();
    sorted.sort_unstable();
    sorted.first().is_none_or(|first| *first <= 1)
        && sorted.windows(2).all(|w| w[0].checked_add(1) == Some(w[1]))
}

/// SPEC.md lines 1503 and 1280: the old bytes are kept at "`<hash>.pq.json.bad-<unix
/// time>`, or `…bad-<unix time>-<n>` with the smallest `n` that names no
/// existing file (the link or copy never overwrites)". A kept file is planted
/// for every second a recovery could run in (95 of them), so the plain name
/// always names an existing file. alice's trust file is corrupt and `murk
/// trust` recovers it; the file is corrupted again with other bytes and `murk
/// trust` recovers it again, in the same second or the next. Every planted
/// file is untouched, the old bytes of each recovery are in a file of their
/// own, every new name is `.bad-<unix time>-<n>`, and the numbers of one
/// second have no gap.
///
/// Mutant: overwrite a `.bad-<unix time>` file that already exists, keep the
/// second recovery's bytes only, or skip `n` numbers.
#[test]
fn row_pq_t_trust_file_recovery_names() {
    check("PQ-T-trust-file:recovery-names", |p| {
        let (w, _) = recovery_world()?;
        let alice = w.m("alice");
        let paths = paths(alice)?;
        let dir = driver::pin_dir(alice);
        let file = paths
            .pq
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or("the trust file has a name")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let planted: BTreeMap<String, Vec<u8>> = (now.saturating_sub(5)..now + 90)
            .map(|t| {
                (
                    format!("{file}.bad-{t}"),
                    format!("planted {t}").into_bytes(),
                )
            })
            .collect();
        for (name, bytes) in &planted {
            put_file(&dir.join(name), bytes)?;
        }
        let (first, second): (&[u8], &[u8]) = (b"{\"first\":", b"{\"second\":");

        p.reached();
        put_file(&paths.pq, first)?;
        let one = driver::trust(alice);
        p.note(format!("the first recovery: {}", one.summary()));
        p.target(one.ok, "the first recovery goes through");
        put_file(&paths.pq, second)?;
        let two = driver::trust(alice);
        p.note(format!("the second recovery: {}", two.summary()));
        p.target(two.ok, "the second recovery goes through");

        let after = tree(&dir);
        p.target(
            planted.iter().all(|(n, b)| after.get(n) == Some(b)),
            "every file kept before is untouched: a kept copy never overwrites",
        );
        let new: Vec<(&String, &Vec<u8>)> = after
            .iter()
            .filter(|(n, _)| {
                n.starts_with("pq-") && n.contains(".json.bad-") && !planted.contains_key(*n)
            })
            .collect();
        for (which, bytes) in [("first", first), ("second", second)] {
            p.target(
                new.iter().any(|(_, b)| b.as_slice() == bytes),
                format!("the old bytes of the {which} recovery are in a file of their own"),
            );
        }
        p.target(
            new.iter()
                .all(|(n, _)| bad_name(n).is_some_and(|(_, k)| k.is_some())),
            "every new kept file is named `.bad-<unix time>-<n>`: the plain name was taken",
        );
        let mut by_second: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (n, _) in &new {
            if let Some((t, Some(k))) = bad_name(n) {
                by_second.entry(t).or_default().push(k);
            }
        }
        p.target(
            by_second.values().all(|ns| runs_without_gap(ns)),
            "within one second the numbers are the smallest free ones: no gap",
        );
        Ok(())
    });
}

// ── Trust file: every 4.0 write needs the lock and a writable trust file (line 1504) ──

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

/// The writes of SPEC.md line 1504: "save, keyed merge, grant write, revoke".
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
        // murk falls back from HOME to USERPROFILE (`env::home_dir`), so
        // no home directory means neither.
        Cond::NoHome => (&[], &["HOME", "USERPROFILE"]),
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

/// SPEC.md lines 1504 and 1276: "every 4.0 write (save, keyed merge, grant
/// write, revoke) with no home directory …, with and without a pin, and with
/// a valid trust file and no marker: refused before anything is written, with
/// the cause and the fix". "with no home directory … every other 4.0 write is
/// refused before anything is written: "murk cannot write a post-quantum vault
/// here: C. A post-quantum write needs this machine's trust records. F"". Each
/// write runs with `HOME` unset against the three states of the machine's
/// files; each is refused with the message and `HOME` named, and the vault,
/// the working directory and every file of the pin directory are as they were
/// (line 1506). Every write went through before (the controls).
///
/// Mutant: let a write with no home directory go on without a trust file, or
/// stage the new vault before it checks for the home directory.
#[test]
fn row_pq_t_trust_file_writes_no_home() {
    writes_arm("PQ-T-trust-file:writes-no-home", Cond::NoHome);
}

/// SPEC.md lines 1504 and 1276, a read-only pin directory: the pin directory
/// is made read-only (mode 0555) for each of the three states of the files;
/// every write is refused before anything is written, naming the directory
/// that must be writable.
///
/// Mutant: fall back to a write with no trust file when the pin directory is
/// not writable.
#[cfg(not(unix))]
#[test]
fn row_pq_t_trust_file_writes_read_only() {
    not_applicable(
        "PQ-T-trust-file:writes-read-only",
        "needs Unix permissions (a read-only pin directory)",
    );
}

// It makes the pin directory read-only with Unix permissions.
#[cfg(unix)]
#[test]
fn row_pq_t_trust_file_writes_read_only() {
    writes_arm("PQ-T-trust-file:writes-read-only", Cond::ReadOnlyPinDir);
}

/// SPEC.md lines 1504 and 1276, `MURK_NO_SIGNER_PIN`: every write is refused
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

// ── Trust file: no --shares-identity-with, no completed removal on a read (lines 1505, 1506) ──

/// SPEC.md lines 1505 and 1283: "`murk trust --shares-identity-with` on a 4.0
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

/// SPEC.md lines 1506 and 1300: "a read never completes a pending removal, it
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
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-trust-file:read-pending",
            "needs test-hooks (the stop hook, to stop the revoke after its rename)",
        );
        return;
    }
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

/// SPEC.md, Commands on a 4.0 vault, Keyed reads: "A vault the load refuses
/// runs no command and prints no value." `murk exec` takes its values only
/// from the keyed load. After alice's revoke of carol, bob's stale fork (which
/// still lists carol) at alice's path is refused by `murk exec` with rule 10's
/// refusal: the command never starts, and the vault and the trust files stay
/// as they were. Control: on the current vault the same `murk exec` runs the
/// command.
///
/// Mutant: let the load skip rule 10 for a vault that lists a removed key.
#[test]
fn row_pq_cmd_exec_refused() {
    check("PQ-cmd:exec-refused", |p| {
        let (w, c) = team3()?;
        let stale = stale_fork(&w, &c)?;
        let alice = w.m("alice");
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        let marker = alice.dir.join("exec-ran");
        let script = format!("printf ran > '{}'", marker.display());
        let exec = |m: &Machine| driver::murk(m, &["exec", "--", "sh", "-c", &script]);

        let ran = exec(alice);
        p.require(
            ran.ok && std::fs::read_to_string(&marker).ok().as_deref() == Some("ran"),
            format!(
                "control: exec on the current vault runs the command: {}",
                ran.summary()
            ),
        )?;
        std::fs::remove_file(&marker).map_err(|e| e.to_string())?;

        w.put("alice", &stale)?;
        let before = Snap::of(alice);
        p.reached();
        let ran = exec(alice);
        removed_refusal(p, "`murk exec` of bob's stale fork", &ran);
        p.target(
            !marker.exists(),
            "`murk exec` of bob's stale fork never starts the command",
        );
        p.target(
            before.holds(alice),
            "`murk exec` of bob's stale fork leaves the vault and the trust files as they were",
        );
        Ok(())
    });
}

/// SPEC.md, Commands on a 4.0 vault: a secret with values in two groups
/// the reading key is in reads the value of the first group by name, the
/// same in `get`, `exec` and `scan`, on every run. alice's vault holds `K` in
/// `group-a` and in `group-b`, both of which she is in. `murk exec` runs
/// sixteen times and always sees group-a's value; `murk scan` reports a file
/// that holds group-a's value and never one that holds only group-b's.
///
/// Mutant: resolve a key held by several readable groups from the last group
/// by name instead of the first.
#[test]
fn row_pq_cmd_group_order() {
    check("PQ-cmd:group-order", |p| {
        let mut w = World::new()?;
        let alice = w.person("alice")?;
        w.machine("alice", "alice")?;
        let file = forge::Build::new(std::slice::from_ref(&alice))
            .group("group-a", std::slice::from_ref(&alice))
            .group("group-b", std::slice::from_ref(&alice))
            .grouped("group-a", "K", "group-a-secret")
            .grouped("group-b", "K", "group-b-secret")
            .file(&alice);
        w.put("alice", &file.bytes())?;
        let m = w.m("alice");
        driver::trust(m).need("alice trusts her vault")?;
        let got = driver::murk(m, &["get", "K"]);
        p.require(
            got.ok && got.stdout.trim() == "group-a-secret",
            format!("control: get reads group-a's value: {}", got.summary()),
        )?;
        let only_a = m.dir.join("only-a.txt");
        fs::write(&only_a, "group-a-secret").map_err(|e| e.to_string())?;
        let other = m.dir.join("only-b.txt");
        fs::write(&other, "group-b-secret").map_err(|e| e.to_string())?;

        p.reached();
        let mut seen = BTreeMap::new();
        for _ in 0..16 {
            let ran = driver::murk(m, &["exec", "--", "sh", "-c", "printf %s \"$K\""]);
            *seen.entry(ran.stdout.clone()).or_insert(0) += 1;
        }
        p.note(format!("exec saw {seen:?}"));
        p.target(
            seen.len() == 1 && seen.contains_key("group-a-secret"),
            "`murk exec` always injects group-a's value, as `get` reads it",
        );
        let flagged = driver::murk(m, &["scan", &only_a.to_string_lossy()]);
        p.target(
            !flagged.ok && flagged.says("leaked in"),
            format!("`murk scan` reports group-a's value: {}", flagged.summary()),
        );
        let other = other.to_string_lossy().to_string();
        let mut leaked = 0;
        for _ in 0..8 {
            let ran = driver::murk(m, &["scan", &other]);
            if !ran.ok || ran.says("leaked in") {
                leaked += 1;
            }
        }
        p.target(
            leaked == 0,
            format!(
                "`murk scan` scans for group-a's value, never group-b's ({leaked} of 8 reported)"
            ),
        );
        Ok(())
    });
}

/// SPEC.md, Commands on a 4.0 vault, Writes: a save that drops the values
/// it can read of a key keeps the key's schema entry, with its lifecycle
/// marks, while a value it carries without opening stays. alice and bob
/// share `K`, bob has his own private value of it, and carol's revoke left
/// `K` owing a rotation. alice deletes `K`'s line in a bulk `murk edit`:
/// the shared value goes, bob's private value stays, and so do `K`'s schema
/// entry and its `revoked_at`, so bob still reads his value and `rotate
/// --list` still names `K` on his machine.
///
/// Mutant: let a save drop the schema entry of a key that keeps a value the
/// save carried without opening.
#[test]
fn row_pq_cmd_edit_keeps_schema() {
    if !cfg!(unix) {
        not_applicable(
            "PQ-cmd:edit-keeps-schema",
            "the editor this row runs is a shell script",
        );
        return;
    }
    check("PQ-cmd:edit-keeps-schema", |p| {
        let (w, c) = team3()?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::add(alice, "K", "k-shared", None).need("alice shares K")?;
        w.commit_push("alice", "K")?;
        w.pull("bob")?;
        driver::add(bob, "K", "bob-own", Some("me")).need("bob keeps his own K")?;
        w.commit_push("bob", "bob's K")?;
        w.pull("alice")?;
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        let before = Vault4::parse(&alice.vault())?;
        p.require(
            before.revoked_at("K").is_some(),
            "control: the revoke left K owing a rotation",
        )?;
        let editor = alice.dir.join("drop-k.sh");
        fs::write(
            &editor,
            "#!/bin/sh\ngrep -v '^K=' \"$1\" > \"$1.new\" && mv \"$1.new\" \"$1\"\n",
        )
        .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&editor, fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }

        p.reached();
        let ran = driver::murk_env(alice, &["edit"], &[("EDITOR", &editor.to_string_lossy())]);
        p.require(ran.ok, format!("the bulk edit saves: {}", ran.summary()))?;
        let after = Vault4::parse(&alice.vault())?;
        p.target(
            after.secret_names().contains("K"),
            "bob's private value of K stays: alice cannot remove it",
        );
        p.target(
            after.revoked_at("K") == before.revoked_at("K"),
            "K keeps its schema entry and its revoked_at",
        );
        w.commit_push("alice", "the edit")?;
        w.pull("bob")?;
        let got = driver::murk(bob, &["get", "K"]);
        p.target(
            got.ok && got.stdout.trim() == "bob-own",
            format!("bob still reads his own K: {}", got.summary()),
        );
        let list = driver::murk(bob, &["rotate", "--list"]);
        p.target(
            !list.ok && list.says("K"),
            format!(
                "`rotate --list` on bob's machine still names K: {}",
                list.summary()
            ),
        );
        Ok(())
    });
}

/// A refused flag: murk refuses a flag that a command does not support on
/// the vault's format, rather than run the command without it (SPEC.md
/// names none of these flags). `ran` exits 1, names `cause` and writes
/// nothing in `m`'s home or checkout.
fn flag_refused(
    p: &mut Probe,
    what: &str,
    ran: &Ran,
    m: &Machine,
    before: &BTreeMap<PathBuf, Vec<u8>>,
    cause: &str,
) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    p.target(
        ran.says(cause),
        format!("{what} names the cause, {cause:?}"),
    );
    let moved = driver::changed_files(before, &driver::every_file(m));
    p.target(
        moved.is_empty(),
        format!("{what} writes nothing in the home or the checkout: {moved:?}"),
    );
}

/// alice and bob share a 4.0 vault that holds the shared value `DB`. The
/// decisive step is alice's `murk ARGS`, which must be refused naming
/// `cause` and write nothing.
fn pq_flag_refused(id: &str, args: &[&str], cause: &str) {
    check(id, |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.m("alice");
        driver::add(alice, "DB", "db-1", None).need("alice stores DB")?;
        let before = driver::every_file(alice);
        p.reached();
        let ran = driver::murk(alice, args);
        flag_refused(
            p,
            &format!("murk {}", args.join(" ")),
            &ran,
            alice,
            &before,
            cause,
        );
        Ok(())
    });
}

/// `murk rm --group` is not supported on a 4.0 vault, so it is refused
/// rather than run as a plain `murk rm`. alice runs `murk rm DB --group
/// prod`.
///
/// Mutant: drop the refusal of `--group`, so the command removes `DB`.
#[test]
fn row_pq_cmd_flag_rm_group() {
    pq_flag_refused(
        "PQ-cmd-flag:rm-group",
        &["rm", "DB", "--group", "prod"],
        "`murk rm --group` does not support post-quantum vaults yet",
    );
}

/// A 4.0 vault keeps no rotation policy yet, so `murk describe
/// --rotate-every` is refused rather than dropped. alice runs `murk
/// describe DB "the database" --rotate-every 30`.
///
/// Mutant: let `--rotate-every` through (`--expires` is still refused).
#[test]
fn row_pq_cmd_flag_describe_rotate_every() {
    pq_flag_refused(
        "PQ-cmd-flag:describe-rotate-every",
        &["describe", "DB", "the database", "--rotate-every", "30"],
        "`murk describe --rotate-every/--expires` does not support post-quantum vaults yet",
    );
}

/// A 4.0 vault keeps no expiry yet, so `murk describe --expires` is
/// refused rather than dropped. alice runs `murk describe DB "the
/// database" --expires 2030-01-01`.
///
/// Mutant: let `--expires` through (`--rotate-every` is still refused).
#[test]
fn row_pq_cmd_flag_describe_expires() {
    pq_flag_refused(
        "PQ-cmd-flag:describe-expires",
        &["describe", "DB", "the database", "--expires", "2030-01-01"],
        "`murk describe --rotate-every/--expires` does not support post-quantum vaults yet",
    );
}

/// A 4.0 revoke does not rotate in the same run yet, so `--rotate` is
/// refused rather than dropped: a revoke that went through without the
/// rotation asked for would leave the values the member read as they were.
/// alice runs `murk circle revoke bob --rotate --yes`.
///
/// Mutant: drop the refusal of `circle revoke --rotate`, so bob is revoked
/// and nothing is rotated.
#[test]
fn row_pq_cmd_flag_circle_revoke_rotate() {
    pq_flag_refused(
        "PQ-cmd-flag:circle-revoke-rotate",
        &["circle", "revoke", "bob", "--rotate", "--yes"],
        "`murk circle revoke --rotate` does not support post-quantum vaults yet",
    );
}

/// As `PQ-cmd-flag:circle-revoke-rotate`, for the hidden `murk revoke`
/// that old scripts use: alice runs `murk revoke bob --rotate`.
///
/// Mutant: drop the refusal of `revoke --rotate`.
#[test]
fn row_pq_cmd_flag_revoke_rotate() {
    pq_flag_refused(
        "PQ-cmd-flag:revoke-rotate",
        &["revoke", "bob", "--rotate"],
        "`murk revoke --rotate` does not support post-quantum vaults yet",
    );
}

/// A 3.x machine (`legacy_machine`) whose vault lists erin, a second age
/// recipient, and holds a group `prod` with only its founder when `group`.
/// Returns the machine and erin's recipient string.
#[allow(deprecated)] // a 3.x vault takes X25519 recipients
fn legacy_with_erin(w: &World, group: bool) -> Result<(Machine, String), String> {
    let (m, _) = legacy_machine(w, "legacy")?;
    let erin = age::x25519::Identity::generate().to_public().to_string();
    if group {
        driver::murk(
            &m,
            &[
                "circle",
                "authorize",
                &erin,
                "--name",
                "erin",
                "--vault",
                LEGACY,
            ],
        )
        .need("the 3.x machine authorizes erin")?;
        driver::murk(&m, &["group", "create", "prod", "--vault", LEGACY])
            .need("the 3.x machine creates prod")?;
    }
    Ok((m, erin))
}

/// The post-quantum flags of `circle authorize` and `group add` on a 3.x
/// vault: `--yes`, `--pair` and `--bundle` confirm a post-quantum pair
/// (SPEC.md, Verified pairs), which a 3.x vault does not have. The
/// decisive step is `murk ARGS --vault legacy.murk` on the 3.x machine of
/// `legacy_with_erin`, where ARGS is `circle authorize <erin> --name erin`
/// (or, for `group`, `group add prod --member erin`) followed by `flag`.
/// It must be refused naming the command's flags and write nothing: the
/// 3.x command would otherwise run with the flag dropped, a typed pair
/// never compared.
fn legacy_flag_refused(id: &str, group: bool, flag: &[&str]) {
    check(id, |p| {
        let w = World::new()?;
        let (m, erin) = legacy_with_erin(&w, group)?;
        let bundle = m.home.join("erin.bundle");
        fs::write(&bundle, "not a bundle").map_err(|e| e.to_string())?;
        let bundle = bundle.display().to_string();
        let mut args: Vec<&str> = if group {
            vec!["group", "add", "prod", "--member", "erin"]
        } else {
            vec!["circle", "authorize", &erin, "--name", "erin"]
        };
        for f in flag {
            args.push(if *f == "FILE" { &bundle } else { f });
        }
        args.extend_from_slice(&["--vault", LEGACY]);
        let cause = if group {
            "--yes, --pair and --bundle of `group add` are for post-quantum vaults"
        } else {
            "--yes, --pair and --bundle of `circle authorize` are for post-quantum vaults"
        };
        let before = driver::every_file(&m);
        p.reached();
        let ran = driver::murk(&m, &args);
        flag_refused(
            p,
            &format!("murk {}", args.join(" ")),
            &ran,
            &m,
            &before,
            cause,
        );
        Ok(())
    });
}

/// `circle authorize --yes` on a 3.x vault (see `legacy_flag_refused`).
///
/// Mutant: let `--yes` through on a 3.x vault.
#[test]
fn row_pq_cmd_flag_legacy_authorize_yes() {
    legacy_flag_refused("PQ-cmd-flag:legacy-authorize-yes", false, &["--yes"]);
}

/// `circle authorize --pair R S` on a 3.x vault (see `legacy_flag_refused`).
///
/// Mutant: let `--pair` through on a 3.x vault.
#[test]
fn row_pq_cmd_flag_legacy_authorize_pair() {
    legacy_flag_refused(
        "PQ-cmd-flag:legacy-authorize-pair",
        false,
        &["--pair", "r", "s"],
    );
}

/// `circle authorize --bundle F` on a 3.x vault (see `legacy_flag_refused`).
///
/// Mutant: let `--bundle` through on a 3.x vault.
#[test]
fn row_pq_cmd_flag_legacy_authorize_bundle() {
    legacy_flag_refused(
        "PQ-cmd-flag:legacy-authorize-bundle",
        false,
        &["--bundle", "FILE"],
    );
}

/// `group add --yes` on a 3.x vault (see `legacy_flag_refused`).
///
/// Mutant: let `--yes` through on a 3.x vault.
#[test]
fn row_pq_cmd_flag_legacy_group_add_yes() {
    legacy_flag_refused("PQ-cmd-flag:legacy-group-add-yes", true, &["--yes"]);
}

/// `group add --pair R S` on a 3.x vault (see `legacy_flag_refused`).
///
/// Mutant: let `--pair` through on a 3.x vault.
#[test]
fn row_pq_cmd_flag_legacy_group_add_pair() {
    legacy_flag_refused(
        "PQ-cmd-flag:legacy-group-add-pair",
        true,
        &["--pair", "r", "s"],
    );
}

/// `group add --bundle F` on a 3.x vault (see `legacy_flag_refused`).
///
/// Mutant: let `--bundle` through on a 3.x vault.
#[test]
fn row_pq_cmd_flag_legacy_group_add_bundle() {
    legacy_flag_refused(
        "PQ-cmd-flag:legacy-group-add-bundle",
        true,
        &["--bundle", "FILE"],
    );
}

/// SPEC.md, M15 and Commands on a 4.0 vault, Writes, advice in a vault that
/// has no `migrated` (here one that was never moved): the advice for a marked
/// key follows the key's tiers now. alice, bob and carol share a 4.0 vault.
/// alice's `S` (shared) and `G` (in group `prod`) are marked by the revoke of
/// carol, and so are `K1` and `K2`, which bob overrode and alice then removed
/// with `murk rm`, leaving only bob's overrides. `murk doctor`, with a key
/// and with none, and `murk rotate --list` advise `murk rotate KEY` for S and
/// G and the two `--rotated` writes for K1 and K2, never `murk rotate`, which
/// clears nothing there; `murk rotate --list --json` lists the four keys with
/// no `owed_by`. The advice works: alice's `murk rotate S` and `murk rotate
/// G` clear theirs. For K1 bob, who holds an override, finds `murk rotate K1`
/// keeps the mark and `murk add K1 --rotated` with a new value clears it; for
/// K2 alice, who holds none, is refused `murk rotate K2` and `murk add K2
/// --rotated` and clears it with `murk add K2 --group everyone --rotated`.
///
/// The one place the guard goes: `owed_by` in `src/commands/pq_commands.rs`
/// reads whether a marked key holds only overrides from the file's tiers,
/// whether or not the vault has `migrated`.
#[test]
fn row_pq_m15_rotate_exposed_native_advice() {
    check("PQ-M15-rotate-exposed:native-advice", |p| {
        let (w, c) = team3()?;
        let (alice, bob) = (w.m("alice"), w.m("bob"));
        driver::group_create(alice, "prod").need("alice creates prod")?;
        for who in ["bob", "carol"] {
            driver::group_add(alice, "prod", who, &Confirm::Yes)
                .need(&format!("alice adds {who} to prod"))?;
        }
        for (k, v, g) in [
            ("S", "s-shared", None),
            ("G", "g-prod", Some("prod")),
            ("K1", "k1-shared", None),
            ("K2", "k2-shared", None),
        ] {
            driver::add(alice, k, v, g).need(&format!("alice stores {k}"))?;
        }
        w.commit_push("alice", "alice's values")?;
        w.pull("bob")?;
        driver::load(bob).need("bob loads the vault")?;
        for k in ["K1", "K2"] {
            driver::add(bob, k, "bob-own", Some("me")).need(&format!("bob overrides {k}"))?;
        }
        w.commit_push("bob", "bob's overrides")?;
        w.pull("alice")?;
        driver::revoke(alice, &c, &Revoke::default()).need("alice revokes carol")?;
        for k in ["K1", "K2"] {
            driver::murk(alice, &["rm", k]).need(&format!("alice removes {k}"))?;
        }
        w.commit_push("alice", "alice removes the shared values")?;
        w.pull("bob")?;
        let marked = |m: &Machine, k: &str| {
            Vault4::parse(&m.vault()).is_ok_and(|v| v.revoked_at(k).is_some())
        };
        p.require(
            Vault4::parse(&alice.vault())?
                .json
                .at(&["migrated"])
                .is_none()
                && ["S", "G", "K1", "K2"].iter().all(|k| marked(alice, k)),
            "the vault records no move, and S, G, K1 and K2 are marked",
        )?;
        p.reached();
        // The line after the finding for `key` in a doctor or `rotate --list` report.
        let advice = |ran: &Ran, key: &str| -> String {
            let lines: Vec<&str> = ran.stderr.lines().collect();
            lines
                .iter()
                .position(|l| l.contains(&format!("{key} not rotated since")))
                .and_then(|i| lines.get(i + 1))
                .map(|l| l.trim().to_string())
                .unwrap_or_default()
        };
        let doctor = driver::murk(alice, &["doctor"]);
        let list = driver::murk(alice, &["rotate", "--list"]);
        let keyless = driver::murk_keyless(alice, &["doctor"], &[]);
        for (what, ran) in [
            ("`murk doctor`", &doctor),
            ("`murk rotate --list`", &list),
            ("`murk doctor` with no key", &keyless),
        ] {
            for k in ["S", "G"] {
                let a = advice(ran, k);
                p.target(
                    a.contains(&format!("murk rotate {k}")) && !a.contains("--rotated"),
                    format!(
                        "{what} advises `murk rotate {k}`, which holds a value to replace: {a}"
                    ),
                );
            }
            for k in ["K1", "K2"] {
                let a = advice(ran, k);
                p.target(
                    a.contains(&format!("murk add {k} --rotated"))
                        && a.contains(&format!("murk add {k} --group everyone --rotated"))
                        && !a.contains("rotate it"),
                    format!(
                        "{what} advises the two --rotated writes for {k}, which holds only overrides: {a}"
                    ),
                );
            }
        }
        let json = driver::murk(alice, &["rotate", "--list", "--json"]);
        let json: Value = serde_json::from_str(&json.stdout).unwrap_or_default();
        let listed: Vec<&str> = json["issues"]
            .as_array()
            .map(|a| a.iter().filter_map(|i| i["key"].as_str()).collect())
            .unwrap_or_default();
        p.target(
            json.get("owed_by").is_none()
                && ["S", "G", "K1", "K2"].iter().all(|k| listed.contains(k)),
            format!(
                "`murk rotate --list --json` lists the four keys, with no `owed_by`: {listed:?}"
            ),
        );
        // The advice works.
        for k in ["S", "G"] {
            let ran = driver::rotate(alice, k, "rotated");
            p.target(
                ran.ok && !marked(alice, k),
                format!(
                    "alice's `murk rotate {k}` clears the mark: {}",
                    ran.summary()
                ),
            );
        }
        let kept = driver::rotate(bob, "K1", "bob-rotated");
        p.target(
            kept.ok && marked(bob, "K1"),
            format!(
                "bob's `murk rotate K1` keeps the mark, as the advice says: {}",
                kept.summary()
            ),
        );
        let clear = driver::add_rotated(bob, "K1", "k1-rotated");
        p.target(
            clear.ok && !marked(bob, "K1"),
            format!(
                "bob's `murk add K1 --rotated` clears it: {}",
                clear.summary()
            ),
        );
        let refused = driver::rotate(alice, "K2", "k2-rotated");
        p.target(
            refused.refused() && marked(alice, "K2"),
            format!(
                "alice, who holds no override of K2, is refused `murk rotate K2`, which would clear nothing: {}",
                refused.summary()
            ),
        );
        let plain = driver::add_rotated(alice, "K2", "k2-rotated");
        p.target(
            plain.refused() && plain.says("--group") && marked(alice, "K2"),
            format!(
                "and `murk add K2 --rotated` with no tier flag: {}",
                plain.summary()
            ),
        );
        let clear = driver::murk_in(
            alice,
            &["add", "K2", "--group", "everyone", "--rotated"],
            "k2-rotated",
        );
        p.target(
            clear.ok && !marked(alice, "K2"),
            format!(
                "her `murk add K2 --group everyone --rotated` clears it: {}",
                clear.summary()
            ),
        );
        Ok(())
    });
}

// ── Trust file in every mode (SPEC.md lines 1278 and 1481) ──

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

/// SPEC.md lines 1481 and 1278: "With a valid trust file and no pin, a load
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

/// SPEC.md line 1334 (rule 7, *Every load mode*) and line 1328 (rule 6): with a
/// valid trust file and no pin, a load under `MURK_TRUSTED_SIGNERS` applies the
/// kind the trust file records ("a valid trust file applies in full in every
/// load mode … kinds"). alice's pin and her loss witness are deleted, so the
/// trust file is the only evidence of the kind left; a 3.x vault made by murk
/// and given the 4.0 vault's id is put in place. The load under
/// `MURK_TRUSTED_SIGNERS` is refused as a downgrade and writes nothing.
/// Control: the 4.0 vault loads under the same variable.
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
        remove(&driver::witness_file_of(alice, &id).ok_or("the vault id names a loss witness")?)?;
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

/// SPEC.md lines 1481 and 1278, epochs: with a valid trust file and no pin, a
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

/// SPEC.md lines 1481 and 1278, deleted groups: "a non-member's group
/// deletion is refused" under `MURK_TRUSTED_SIGNERS` when the machine has a
/// trust file. alice, bob, carol and dave share a vault; `prod` is alice and
/// carol; every machine loaded the vault that made it (a machine with no
/// record of `prod` refuses a vault that bob, outside `prod`, signs on top of
/// it: rule 9, G1, "a new group is changed only by a member of the group the
/// revision makes"), and then bob's save on top of it. bob, outside `prod`,
/// runs `circle revoke carol --delete-groups prod` and pushes; alice pulls
/// and her pin is deleted.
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
        for who in ["bob", "carol", "dave"] {
            w.pull(who)?;
            driver::load(w.m(who)).need(&format!("{who} loads the vault with prod"))?;
        }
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

/// SPEC.md lines 1481 and 1279: "a `murk diff` with the marker present and the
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

// ── Retirement ignored (SPEC.md lines 1283 and 1482) ──

/// SPEC.md lines 1482 and 1273: "An older murk runs `--shares-identity-with`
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
        // As the 3.x code writes a sidecar (`pins::Sidecar`): the repository's
        // common git directory and the path the pin is for, which a reader
        // needs to count it as this repository's record of `copy.murk`.
        let common = fs::canonicalize(alice.dir.join(".git")).map_err(|e| e.to_string())?;
        let sidecar = serde_json::json!({
            "v": murk_cli::pins::SIDECAR_VERSION,
            "vault_id": id,
            "repo_dir": common.to_string_lossy(),
            "path": COPY,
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
            save.ok && marker_at(&paths.pin, &id),
            "the next write goes through and restores the marker",
        );
        Ok(())
    });
}

// ── Kinds and versions: additions (SPEC.md lines 1273 and 1489) ──

/// SPEC.md lines 1489 and 1273: "A 3.x pin with no key (written under
/// `MURK_TRUSTED_SIGNERS`) gets no refusal from the upgrade: under
/// `MURK_TRUSTED_SIGNERS` its 3.x vault loads as before, and a keyed load
/// without the variable needs `murk trust` exactly as in 0.15.5, because the
/// pin names no trusted signer", and "a pin with no key at all (one first
/// written under `MURK_TRUSTED_SIGNERS`) included, so upgrading murk never
/// locks a 3.x vault out". A 3.x machine (an X25519 key, a clone that also
/// holds a 4.0 vault) has its pin deleted and loads its vault once under
/// `MURK_TRUSTED_SIGNERS`, which writes a pin with no key. Then (1) the same
/// load under `MURK_TRUSTED_SIGNERS` still goes through with no `murk trust`;
/// (2) a keyed load without the variable is refused with the 3.0 trust
/// refusal, which names `murk trust` and says nothing of a kind, a downgrade,
/// a post-quantum vault or lost records, and changes no file; (3) `murk
/// trust` accepts the vault as 3.x and the keyed load then goes through; and
/// (4) the vault stayed 3.x throughout: no 4.0 marker and no trust file.
///
/// Mutant: read a pin with no key as no evidence for the 3.x kind and refuse
/// the 3.x vault, write a marker or a trust file for it, or let a keyed load
/// go through on the keyless pin.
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
        let ci = |m: &Machine| {
            murk_run(
                m,
                &["export", "--json", "--vault", LEGACY],
                None,
                &[("MURK_TRUSTED_SIGNERS", &entry)],
                &[],
            )
        };
        let first = ci(&l);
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
        let loads = ci(&l);
        p.note(format!(
            "the load under MURK_TRUSTED_SIGNERS: {}",
            loads.summary()
        ));
        p.target(loads.ok, "the 3.x vault loads under MURK_TRUSTED_SIGNERS with the keyless pin, without `murk trust`");
        let before = Snap::of(&l);
        let keyed = at.load();
        p.note(format!("the keyed load: {}", keyed.summary()));
        p.target(
            keyed.refused() && keyed.says("murk trust"),
            "a keyed load without the variable needs `murk trust`: it is refused, naming it, as in 0.15.5",
        );
        p.target(
            !(says_loss(&keyed) || says_downgrade(&keyed) || keyed.says("post-quantum")),
            "the refusal is the 3.0 trust refusal: it names no kind, no downgrade, no post-quantum vault and no lost records",
        );
        p.target(before.holds(&l), "the refused keyed load changes no file");
        let pq = pq_for(&l, LEGACY)?;
        let accepted = at.trust();
        p.note(format!("murk trust: {}", accepted.summary()));
        p.target(accepted.ok, "`murk trust` accepts the 3.x vault");
        p.target(
            at.load().ok,
            "after `murk trust` the keyed load goes through",
        );
        p.target(
            driver::pin_marker(&l).is_none() && !pq.exists(),
            "the vault stays 3.x: no 4.0 marker, no trust file",
        );
        Ok(())
    });
}

/// SPEC.md line 1273, the second message of rule 6: "P is a
/// post-quantum (4.0) vault, but this machine accepted vault ID as a 3.x
/// vault. A post-quantum vault is a new vault: create one with `murk init
/// --pq`. This machine's records show the id as 3.x: either the vault really
/// was 3.x here, or its post-quantum trust file was lost or damaged next to
/// an old pin. Delete the pin (F) and run `murk trust` only if you know from
/// another source that this vault id is post-quantum; otherwise deleting it
/// would let a post-quantum file replace a 3.x vault on this machine".
fn says_pq_at_legacy(ran: &Ran) -> bool {
    [
        "post-quantum (4.0) vault",
        "as a 3.x vault",
        "murk init --pq",
        "records show the id as 3.x",
        "lost or damaged next to an old pin",
        "delete the pin",
        "only if you know from another source that this vault id is post-quantum",
        "would let a post-quantum file replace a 3.x vault on this machine",
    ]
    .iter()
    .all(|f| ran.says(f))
}

/// alice's 4.0 vault given the id and the name of the 3.x vault at `LEGACY`
/// and signed again by alice.
fn pq_at_legacy_path(w: &World, id: &str) -> Result<Vec<u8>, String> {
    let mut v = w.vault("alice")?;
    v.json.set("vault_id", Json::str(id));
    v.json.set("vault_name", Json::str(LEGACY));
    v.sign(&w.key("alice"));
    if !v.signature_verifies() {
        return Err("the 4.0 file is not signed by alice".into());
    }
    Ok(v.bytes())
}

/// SPEC.md line 1328, rule 6, *Order of checks*: "Rule 6 runs before the loss
/// rule of rule 7, on the kind the evidence gives, 4.0 evidence before a 3.x
/// pin. So a 3.x file at an id with a witness, or at a pin with the marker,
/// and a lost trust file is refused as a downgrade, which `murk trust` never
/// accepts. With no 4.0 evidence and a pin without the marker, the kind is
/// 3.x: a 4.0 file is refused by rule 6, and a 3.x file follows the 3.x rules
/// (rule 7, A 3.x vault and a trust file)", and line 1337: "A trust file or a
/// witness for its id that does not parse or names another id is ignored with
/// a warning naming it. No 3.x path … moves or removes one". A 3.x machine's
/// vault path, in four states: (1) the pin names no marker but a readable
/// trust file names the id: a 3.x file is a downgrade; (2) the pin carries the
/// marker and the trust file is missing: a 3.x file is a downgrade, not a
/// loss; each refused without a change, by the load and by `murk trust`; (3)
/// the pin has no marker and the trust file is corrupt, or names another id:
/// alice's 4.0 file at the id is refused by rule 6 with the whole message that
/// names `murk init --pq`, the records showing the id as 3.x and the pin to
/// delete, and so does `murk trust`, without a change; (4) the pin has no
/// marker and the trust file is corrupt: the 3.x file loads with a warning
/// naming the trust file (neither the loss message nor a downgrade), and `murk
/// trust` goes through, leaves the trust file in place (no `.bad-…` file),
/// leaves the pin without a marker, and the vault loads.
///
/// Mutant: run the loss rule before rule 6 (a 3.x file at a marker meets the
/// loss message, a 4.0 file at a pin with no marker meets it too), let `murk
/// trust` recover a 3.x file at a 4.0 marker, or refuse a 3.x file at a pin
/// without a marker for a trust file that does not read.
#[test]
fn row_pq_t_kinds_order() {
    check("PQ-T-kinds:order", |p| {
        let w = World::team(&["alice"])?;
        let (l, _) = legacy_machine(&w, "legacy")?;
        let at = Subject {
            m: &l,
            vault: LEGACY,
        };
        let id = legacy_id(&l, LEGACY)?;
        let paths = Paths {
            pin: pin_for(&l, LEGACY)?,
            pq: pq_for(&l, LEGACY)?,
        };
        let pin_name = paths
            .pin
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or("the pin has a name")?;
        let pq_name = paths
            .pq
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or("the trust file has a name")?;
        let file = l.dir.join(LEGACY);
        let vault3 = read(&file)?;
        let pin3 = read(&paths.pin)?;
        let vault4 = pq_at_legacy_path(&w, &id)?;
        let marker = marker_pin(&id, &w.key("alice").recipient_fp().to_string());
        let corrupt: &[u8] = b"{\"v\":1,";
        p.require(
            driver::pin_marker(&l).is_none() && !paths.pq.exists(),
            "the 3.x machine's records say 3.x",
        )?;
        // The pin, the trust file and the file at the path, as the arm wants them.
        let scene = |pin: &[u8], pq: Option<&[u8]>, file_bytes: &[u8]| -> Result<Snap, String> {
            put_file(&paths.pin, pin)?;
            match pq {
                Some(bytes) => put_file(&paths.pq, bytes)?,
                None => remove(&paths.pq)?,
            }
            put_file(&file, file_bytes)?;
            Ok(Snap::of(&l))
        };
        let downgrade = |p: &mut Probe, what: &str, ran: &Ran, before: &Snap| {
            refused_unchanged(p, what, ran, before, &l);
            p.target(
                says_downgrade(ran) && !says_loss(ran),
                format!("{what} is refused as a downgrade, not as a loss (rule 6 first)"),
            );
        };

        vault_locks(&l, &[LEGACY])?;
        let before = scene(&pin3, Some(&synthetic_pq(&id)), &vault3)?;
        p.reached();
        downgrade(
            p,
            "a load of a 3.x file when a trust file names the id and the pin has no marker",
            &at.load(),
            &before,
        );
        downgrade(
            p,
            "`murk trust` of a 3.x file when a trust file names the id and the pin has no marker",
            &at.trust(),
            &before,
        );

        let before = scene(&marker, None, &vault3)?;
        downgrade(
            p,
            "a load of a 3.x file at a 4.0 marker with the trust file missing",
            &at.load(),
            &before,
        );
        downgrade(
            p,
            "`murk trust` of a 3.x file at a 4.0 marker with the trust file missing",
            &at.trust(),
            &before,
        );

        let other_id = synthetic_pq(OTHER_ID);
        for (why, pq) in [
            ("a corrupt trust file", corrupt),
            ("a trust file for another id", other_id.as_slice()),
        ] {
            let before = scene(&pin3, Some(pq), &vault4)?;
            for (op, ran) in [("a load", at.load()), ("`murk trust`", at.trust())] {
                let what =
                    format!("{op} of a 4.0 file at the 3.x id, the pin without a marker and {why}");
                refused_unchanged(p, &what, &ran, &before, &l);
                p.target(
                    says_pq_at_legacy(&ran) && ran.says(&pin_name),
                    format!("{what} gives the rule 6 message of a 4.0 file at a 3.x id, naming the pin to delete"),
                );
                p.target(
                    !says_loss(&ran),
                    format!("{what} does not give the loss message: rule 6 comes first"),
                );
            }
        }

        let before = scene(&pin3, Some(corrupt), &vault3)?;
        let load = at.load();
        p.note(format!(
            "a load of a 3.x file with the pin without a marker and a corrupt trust file: {}",
            load.summary()
        ));
        p.target(
            load.ok,
            "a 3.x file with the pin without a marker and a corrupt trust file loads: the kind is 3.x, so the trust file is ignored",
        );
        p.target(
            load.says("warn") && load.says(&pq_name),
            "that load warns, naming the ignored trust file",
        );
        p.target(
            !says_loss(&load) && !says_downgrade(&load),
            "it gives neither the loss message nor a downgrade: a 3.x file follows the 3.x rules",
        );
        let kept = before.holds_trust_file(&l);
        p.target(kept, "the load leaves the trust file as it was");
        let trust = at.trust();
        p.note(format!("the 3.x `murk trust`: {}", trust.summary()));
        p.target(trust.ok, "`murk trust` of the 3.x vault goes through");
        p.target(
            read(&paths.pq).ok().as_deref() == Some(corrupt) && driver::bad_files(&l).is_empty(),
            "`murk trust` leaves the trust file in place: its bytes are as they were and none are kept aside",
        );
        p.target(
            driver::pin_marker(&l).is_none(),
            "the vault stays 3.x: the pin carries no marker",
        );
        p.target(at.load().ok, "the 3.x vault then loads");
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

/// SPEC.md lines 1489 and 1273: "Two vault files with one vault id are refused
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
        vault_locks(alice, &[VAULT, COPY])?;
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

/// SPEC.md lines 1489 and 1273, "4.0 and 3.x": alice's tree holds the 4.0 vault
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
        vault_locks(alice, &[VAULT, COPY])?;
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

/// SPEC.md lines 1489 and 1273, "3.x and 3.x where either path's trust file or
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
                vault_locks(&l, &[LEGACY, COPY])?;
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

/// SPEC.md lines 1489 and 1273: "Two 3.x files whose records are 3.x keep the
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

// ── Counter limit (SPEC.md lines 1306 and 1490) ──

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

/// SPEC.md lines 1490 and 1306: "On a machine whose trust file holds an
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

/// SPEC.md lines 1490 and 1306: "`murk trust` warns before accepting a 4.0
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
        let trust = driver::trust_no_terminal(alice, false);
        p.note(format!("murk trust: {}", trust.summary()));
        p.target(trust.ok, "`murk trust` accepts the vault at the counter");
        p.target(
            trust.says("write it again"),
            "`murk trust` warns that this machine will not be able to write the vault again",
        );
        Ok(())
    });
}

/// SPEC.md lines 1490 and 1306: "`murk trust` of an earlier revision lowers
/// only the branch mark and keeps every removal, pending removal and `--re-add`
/// decision" (property 9, line 1535: "the counter-limit path drops no removal";
/// the loss recovery of rule 7 is "the one path that starts from no records",
/// `PQ-T-trust-file:recovery-kept`). alice, bob, carol and dave share a vault;
/// alice re-admitted a revoked grant, revoked carol and, with her save stopped
/// after the rename, revoked dave (a pending removal). She accepts the vault
/// renumbered to 2^53 − 1, then restores the first revision, which lists
/// neither carol nor dave, and runs `murk trust`: the branch mark `main` falls
/// to that revision's counter, the overall mark stays 2^53 − 1, both removals
/// and the re-admission are still in the trust file, and a save is still
/// refused.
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

/// SPEC.md lines 1490 and 1306: "a new vault made with `murk init --pq` works"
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

// ── Own removals: the new sentences (SPEC.md line 1472) ──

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

/// SPEC.md line 1472: "A restored old vault that lists a pending-removed key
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
#[cfg(not(unix))]
#[test]
fn row_pq_t_own_removals_no_write() {
    not_applicable(
        "PQ-T-own-removals:no-write",
        "needs Unix permissions (a read-only pin directory)",
    );
}

// It makes the pin directory read-only with Unix permissions.
#[cfg(unix)]
#[test]
fn row_pq_t_own_removals_no_write() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-own-removals:no-write",
            "needs test-hooks (the stop hook, to stop a save after its rename)",
        );
        return;
    }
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

/// SPEC.md lines 1472 and 1292: "A pending removal of a key already recorded as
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

/// A `murk circle revoke <who> --yes` on `m` whose vault rename fails after
/// the save wrote its pending record. The save is held at the lock of its
/// own update (`MURK_TEST_PAUSE_BEFORE_LOCK`), when it has staged the new
/// vault next to the old one and has not written anything; the staged file
/// is deleted and the save goes on, so its rename fails and the running save
/// sees the error. No platform flag, no privilege: the same on every Unix.
///
/// The load that opens the revoke takes the same lock first, so the hook
/// catches that one first: it is let through, and the hook is armed again
/// (the directory cleared) once that load's update is over, which a second
/// hook (`MURK_TEST_PAUSE_AFTER_UNLOCK`) holds still for the clearing.
fn revoke_failing_rename(m: &Machine, who: &str, pause: &Path) -> Result<Ran, String> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let (lock, unlock) = (pause.join("lock"), pause.join("unlock"));
    for dir in [&lock, &unlock] {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let (before_lock, after_unlock) = (lock.display().to_string(), unlock.display().to_string());
    let mut cmd = terminal::std_command(
        m,
        &[
            ("MURK_TEST_PAUSE_BEFORE_LOCK", &before_lock),
            ("MURK_TEST_PAUSE_AFTER_UNLOCK", &after_unlock),
        ],
    );
    cmd.args(["circle", "revoke", who, "--yes"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let started = Instant::now();
    // Wait until `dir` holds the file `paused`: the revoke is held there.
    let held_at = |child: &mut std::process::Child, dir: &Path| -> Result<(), String> {
        while !dir.join("paused").exists() {
            if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                return Err(format!(
                    "the revoke ended before it reached its pause in {}",
                    dir.display()
                ));
            }
            if started.elapsed() > Duration::from_secs(60) {
                let _ = child.kill();
                return Err(format!(
                    "the revoke never reached its pause in {}",
                    dir.display()
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    };
    // The load's update: held before its lock, let through, held again once
    // it is over, with the lock hook cleared for the save's update.
    held_at(&mut child, &lock)?;
    put_file(&lock.join("resume"), b"")?;
    held_at(&mut child, &unlock)?;
    remove(&lock.join("paused"))?;
    remove(&lock.join("resume"))?;
    put_file(&unlock.join("resume"), b"")?;
    // The save's update, held before its lock with the new vault staged.
    held_at(&mut child, &lock)?;
    let staged: Vec<PathBuf> = fs::read_dir(&m.dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
        .map(|e| e.path())
        .collect();
    if staged.is_empty() {
        let _ = child.kill();
        return Err("the held revoke has staged no vault file next to the vault".into());
    }
    for file in &staged {
        fs::remove_file(file).map_err(|e| format!("{}: {e}", file.display()))?;
    }
    put_file(&lock.join("resume"), b"")?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    Ok(Ran::of(&out))
}

/// SPEC.md rule 12 (line 1406): "Only the running save may discard its own
/// pending removal, and only when it sees its own rename (step 2) fail and is
/// still running." alice's revoke of carol writes the pending record (step 1)
/// and then its vault rename fails: the staged file is gone, which the
/// running save sees as an error (see [`revoke_failing_rename`]). The save
/// discards the record it wrote, so no removal is recorded, and the old vault
/// file is kept: the old vault, which lists carol, still loads (a pending
/// record that stayed would fail closed and refuse it), and the same revoke
/// goes through afterwards. A stop after step 1 is the other case, a save
/// that never sees the outcome: `PQ-T-own-removals:stop-before-rename`.
///
/// Mutant: leave the pending record in the trust file when the running save
/// sees its own rename fail.
#[test]
fn row_pq_t_own_removals_rename_fails() {
    if !cfg!(feature = "test-hooks") {
        not_applicable(
            "PQ-T-own-removals:rename-fails",
            "needs test-hooks (the pause hook, to hold the save between its staging and its rename)",
        );
        return;
    }
    check("PQ-T-own-removals:rename-fails", |p| {
        let (w, c) = team3()?;
        let alice = w.m("alice");
        let old = alice.vault();
        let held = pq_records_of(alice, VAULT).ok_or("alice has a trust file that reads")?;
        p.require(
            !held.counts_removed(&c),
            "alice's trust file holds no removal of carol before the revoke",
        )?;

        p.reached();
        let ran = revoke_failing_rename(alice, &c, &w.root.path().join("pause"))?;
        p.note(format!(
            "the revoke whose vault rename fails: {}",
            ran.summary()
        ));
        p.target(
            ran.refused() && !ran.stopped(),
            "the revoke fails: its vault rename failed and the running save saw the error",
        );
        p.target(
            alice.vault() == old,
            "the old vault file is kept, byte for byte",
        );
        let left = pq_records_of(alice, VAULT);
        p.target(
            left.as_ref().is_some_and(|r| r.pending_removals.is_empty()),
            "the pending record the save wrote is discarded",
        );
        p.target(
            left.as_ref().is_some_and(|r| {
                !r.counts_removed(&c) && held.pairs.iter().all(|pair| r.pairs.contains(pair))
            }),
            "no removal of carol is recorded and every pair is kept",
        );
        let load = driver::load(alice);
        p.note(format!("the load of the old vault: {}", load.summary()));
        p.target(
            load.ok,
            "the old vault, which lists carol, loads: nothing fails closed after a rename the running save saw fail",
        );
        let again = driver::revoke(alice, &c, &Revoke::default());
        p.note(format!("the same revoke again: {}", again.summary()));
        p.target(again.ok, "the same revoke goes through afterwards");
        p.target(
            pq_records_of(alice, VAULT)
                .is_some_and(|r| r.removed.contains(&c) && r.pending_removals.is_empty()),
            "that revoke records carol's removal as committed",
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

/// A kept copy of an unreadable trust file is named as SPEC.md line 1280
/// says, `.bad-<unix time>` or `.bad-<unix time>-<n>`, and nothing else
/// reads as one. The earlier fixtures knew only the first form.
#[test]
fn kept_copies_are_named_by_the_spec() {
    assert_eq!(
        bad_name("pq-abc.json.bad-1767657600"),
        Some((1_767_657_600, None))
    );
    assert_eq!(
        bad_name("pq-abc.json.bad-1767657600-1"),
        Some((1_767_657_600, Some(1)))
    );
    for wrong in [
        "pq-abc.json",
        "pq-abc.json.bad-",
        "pq-abc.json.bad-x",
        "pq-abc.json.bad-1-",
        "pq-abc.json.bad-1-2-3",
        "pq-abc.json.bad--1",
        "pq-abc.json.bad-1-x",
    ] {
        assert_eq!(bad_name(wrong), None, "{wrong}");
    }
}

/// "The smallest `n` that names no existing file" leaves a run of
/// consecutive numbers from 0 or 1: a gap, or a start above 1, is a number
/// that skipped a free name.
#[test]
fn numbers_of_one_second_run_without_gap() {
    assert!(runs_without_gap(&[]));
    assert!(runs_without_gap(&[1]));
    assert!(runs_without_gap(&[0, 1, 2]));
    assert!(runs_without_gap(&[2, 1]));
    let gaps: [&[u64]; 5] = [&[2], &[0, 2], &[1, 3], &[1, 2, 4], &[1, u64::MAX, u64::MAX]];
    for gap in gaps {
        assert!(!runs_without_gap(gap), "{gap:?}");
    }
}

/// The hook's temporary file is what the command added to the pin
/// directory, and not the trust file, the pin, a lock file or a kept copy.
#[test]
fn the_hooks_temporary_file_is_what_the_command_added() {
    let mut before = BTreeMap::new();
    before.insert("h.json".to_string(), b"pin".to_vec());
    before.insert("h.lock".to_string(), Vec::new());
    let mut after = before.clone();
    for name in ["pq-h.json", "h2.lock", "pq-h.json.bad-5", "pq-h.json.tmp9"] {
        after.insert(name.to_string(), name.as_bytes().to_vec());
    }
    let left = Left {
        before,
        after,
        pq: "pq-h.json".to_string(),
        pin: "h.json".to_string(),
    };
    assert_eq!(left.strays(), vec![b"pq-h.json.tmp9".as_slice()]);
    assert_eq!(left.kept().len(), 1);
    assert_eq!(left.now(), Some(b"pq-h.json".as_slice()));
    assert_eq!(left.old(), None);
}

/// Every point of the hook inside an atomic replace (SPEC.md lines
/// 1518-1519) has a row that stops there, and the halves name the points the
/// driver sets.
#[test]
fn every_replace_point_has_a_row() {
    for r in Replace::ALL {
        let rows = REPLACE_ROWS.iter().filter(|(point, _)| *point == r).count();
        assert_eq!(rows, 1, "{} has one row", r.name());
        assert!(!row_of(r).is_empty());
        for half in Half::BOTH {
            assert!(half.at(r).name().starts_with(r.name()));
        }
    }
    let names: Vec<String> = StopAt::REPLACES.iter().map(|at| at.name()).collect();
    assert_eq!(
        names,
        [
            "pending-removal.tmp-written",
            "pending-removal.renamed",
            "pq-json.tmp-written",
            "pq-json.renamed",
        ]
    );
    assert_eq!(
        Half::Tmp.at(Replace::GrantRevoke).name(),
        "grant-revoke.tmp-written"
    );
    assert_eq!(Half::Renamed.at(Replace::Merge).name(), "merge.renamed");
}

/// The whole second message of rule 6 (a 4.0 file at a 3.x id) is told from
/// the part of it the earlier SPEC had: without the sentences about the
/// records and the pin to delete it is not the message.
#[test]
fn the_long_message_of_a_4_0_file_at_a_3_x_id_is_told_from_the_short_one() {
    let long = "P is a post-quantum (4.0) vault, but this machine accepted vault ID as a 3.x vault. A post-quantum vault is a new vault: create one with `murk init --pq`. This machine's records show the id as 3.x: either the vault really was 3.x here, or its post-quantum trust file was lost or damaged next to an old pin. Delete the pin (F) and run `murk trust` only if you know from another source that this vault id is post-quantum; otherwise deleting it would let a post-quantum file replace a 3.x vault on this machine";
    let ran = |text: &str| Ran {
        ok: false,
        code: Some(1),
        stdout: String::new(),
        stderr: text.to_string(),
    };
    assert!(says_pq_at_legacy(&ran(long)));
    let short = long
        .split(" This machine's records")
        .next()
        .unwrap_or_default();
    assert!(!says_pq_at_legacy(&ran(short)));
}

/// The verdict on a stop inside an atomic replace tells the old file or the
/// new one, whole, from a mix of the two: before the rename the old file
/// stands byte for byte and the new one is whole in a temporary file; after
/// it the new file stands and nothing is left beside it. A half-written
/// temporary file, a trust file replaced early, a torn trust file and a
/// leftover temporary file after the rename are each refused.
#[test]
fn a_stop_inside_a_replace_is_judged_old_or_new_never_a_mix() -> Result<(), String> {
    let id = "0123456789abcdef0123456789abcdef";
    let old = synthetic_pq(id);
    let mut json = Json::parse(&old)?;
    json.set("generation", Json::num(2));
    let new = json.pretty();
    driver::PqRecords::parse(&new)?;
    let half = &new[..new.len() / 2];
    assert!(driver::PqRecords::parse(half).is_err());

    let pq = "pq-h.json";
    let tmp = "pq-h.json.tmp1";
    let dir = |files: &[(&str, &[u8])]| -> BTreeMap<String, Vec<u8>> {
        files
            .iter()
            .map(|(name, bytes)| (name.to_string(), bytes.to_vec()))
            .collect()
    };
    let left = |before: &[(&str, &[u8])], after: &[(&str, &[u8])]| Left {
        before: dir(before),
        after: dir(after),
        pq: pq.to_string(),
        pin: "h.json".to_string(),
    };
    let is_old = |rec: &driver::PqRecords| rec.generation == 1;
    let is_new = |rec: &driver::PqRecords| rec.generation == 2;
    let holds = |left: &Left, half: Half, exact_old: bool| {
        replace_verdict("stop", left, half, exact_old, &is_old, &is_new)
            .iter()
            .all(|(ok, _)| *ok)
    };

    let before_rename = left(&[(pq, &old)], &[(pq, &old), (tmp, &new)]);
    assert!(holds(&before_rename, Half::Tmp, true));
    assert!(holds(&before_rename, Half::Tmp, false));
    let half_written = left(&[(pq, &old)], &[(pq, &old), (tmp, half)]);
    assert!(!holds(&half_written, Half::Tmp, true));
    let early = left(&[(pq, &old)], &[(pq, &new), (tmp, &new)]);
    assert!(!holds(&early, Half::Tmp, true));
    assert!(!holds(&early, Half::Tmp, false));
    let no_temporary = left(&[(pq, &old)], &[(pq, &old)]);
    assert!(!holds(&no_temporary, Half::Tmp, true));

    let after_rename = left(&[(pq, &old)], &[(pq, &new)]);
    assert!(holds(&after_rename, Half::Renamed, true));
    let torn = left(&[(pq, &old)], &[(pq, half)]);
    assert!(!holds(&torn, Half::Renamed, true));
    let not_replaced = left(&[(pq, &old)], &[(pq, &old)]);
    assert!(!holds(&not_replaced, Half::Renamed, true));
    let leftover = left(&[(pq, &old)], &[(pq, &new), (tmp, &new)]);
    assert!(!holds(&leftover, Half::Renamed, true));

    // A first trust: no file before, and the new one whole after the rename.
    let first = left(&[], &[(pq, &new)]);
    assert!(holds(&first, Half::Renamed, true));
    let first_tmp = left(&[], &[(tmp, &new)]);
    assert!(holds(&first_tmp, Half::Tmp, true));
    Ok(())
}
