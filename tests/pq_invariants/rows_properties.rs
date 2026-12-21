// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One row for each of the twelve properties of SPEC.md lines 1527-1538
//! ("Properties the implementation's invariant harness must check").
//!
//! A tested-refusal row shows one refusal. A property row shows a property
//! over a short history: the model of SPEC.md line 1525 (revisions on several
//! branches; pinned, dormant, fresh and CI machines and a murk 0.15.x
//! component sharing a `HOME`; members, group members and non-members,
//! grants, a malicious trusted member and a repo writer with no key), driven
//! through several operations, with the property's oracle
//! ([`super::oracles`]) judging every state the history produces: each save
//! on each branch, each merge, each machine's trust records after each step.
//! A violation an oracle finds is a failed target that carries the oracle's
//! text.
//!
//! Each row names its property's witness (the oracle) and a mutation of the
//! implementation that makes it fail, as SPEC.md line 1525 asks. The
//! decisive step of a row is the first operation of its history on a 4.0
//! vault, after the setup controls. Today every row stops at `murk init --pq`
//! and reports that it did not reach its decisive step.
//!
//! The scenarios only use [`super::driver`] and [`super::world`]. The few
//! generic helpers they add (a checkout of a branch as origin has it, a
//! forgery published on a branch of its own, the revisions of a clone) are
//! listed under "CLI surface to move into driver.rs" at the end of the file.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::fs;
use std::path::Path;

use super::driver::{self, Confirm, Evidence, PqRecords, Ran, Revoke, StopAt};
use super::forge;
use super::json::Json;
use super::keys::{Member, SigningKey};
use super::oracles::{self, Violations};
use super::rows_branches::rule10_missing;
use super::vault4::{self, Aud, Place, Slot, Vault4};
use super::world::{Merged, World};
use crate::common::machines::Machine;
use crate::common::rows::{Probe, check};

// ── What the rows share ──

/// One target from an oracle: the violations it found over one state. No
/// violation: the state holds.
fn judge(p: &mut Probe, what: impl Display, found: &[String]) {
    if found.is_empty() {
        p.target(true, what.to_string());
    } else {
        p.target(false, format!("{what}: {}", found.join("; ")));
    }
}

/// `bytes` as a 4.0 vault. A file that is not one is a failed target: murk
/// wrote (or kept) something that is no 4.0 file where a state was expected.
fn parse4(p: &mut Probe, what: &str, bytes: &[u8]) -> Option<Vault4> {
    match Vault4::parse(bytes) {
        Ok(v) if v.is_pq() => Some(v),
        Ok(v) => {
            p.target(
                false,
                format!(
                    "{what}: the file is not a 4.0 vault (version {:?})",
                    v.version()
                ),
            );
            None
        }
        Err(e) => {
            p.target(false, format!("{what}: the file does not parse: {e}"));
            None
        }
    }
}

/// The names of the secrets of the vault in `bytes` (none when it does not parse).
fn names_of(bytes: &[u8]) -> BTreeSet<String> {
    Vault4::parse(bytes)
        .map(|v| v.secret_names())
        .unwrap_or_default()
}

/// The vault one generation on, for a forgery that must not look like a rollback.
fn bump(v: &mut Vault4) {
    let next = v.generation() + 1;
    v.json.set("generation", Json::num(next));
}

/// The violations of an addition oracle that concern `aud` alone. A member
/// added to a group was added to `shared` earlier and legitimately opens the
/// `shared` values of every revision since.
fn about(found: Violations, aud: &Aud) -> Violations {
    let label = aud.label();
    found.into_iter().filter(|f| f.contains(&label)).collect()
}

/// The signer of `v`, among `people`.
fn signer_of(v: &Vault4, people: &[Member]) -> Result<Member, String> {
    let (signer, _, _) = v.sig().ok_or("the vault is unsigned")?;
    people
        .iter()
        .find(|m| m.recipient_fp().to_string() == signer)
        .cloned()
        .ok_or_else(|| format!("the signer {signer} is nobody the row knows"))
}

/// Every distinct 4.0 revision `m`'s clone knows, on every branch it has
/// fetched, newest first, with its bytes.
fn revision_files(w: &World, m: &str) -> Vec<(Vault4, Vec<u8>)> {
    let mach = w.m(m);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for rev in mach.revisions() {
        let bytes = mach.vault_at(&rev);
        if bytes.is_empty() || !seen.insert(bytes.clone()) {
            continue;
        }
        if let Ok(v) = Vault4::parse(&bytes)
            && v.is_pq()
        {
            out.push((v, bytes));
        }
    }
    out
}

/// A scene: the keys the world holds (people and grants) and one oracle that
/// judges a file on its own. Every file is judged once.
struct Scene {
    people: Vec<Member>,
    grants: Vec<Member>,
    seen: BTreeSet<Vec<u8>>,
    /// The oracle: the scene, the file, its bytes and a member who reads it.
    oracle: fn(&Scene, &Vault4, &[u8], &Member) -> Violations,
}

impl Scene {
    fn new(
        w: &World,
        people: &[&str],
        oracle: fn(&Scene, &Vault4, &[u8], &Member) -> Violations,
    ) -> Self {
        Self {
            people: people.iter().map(|n| w.key(n)).collect(),
            grants: Vec::new(),
            seen: BTreeSet::new(),
            oracle,
        }
    }

    /// Every key the world holds, grants last.
    fn known(&self) -> Vec<Member> {
        self.people.iter().chain(&self.grants).cloned().collect()
    }

    /// Learn the key the key file of grant `name` holds now (a renewed grant
    /// may hold another). A key stays known after its grant is revoked, so
    /// the oracles go on checking that it opens nothing.
    fn take_grant(&mut self, w: &World, name: &str) -> Result<(), String> {
        let key = w
            .grant_key(name)
            .ok_or_else(|| format!("the key file of grant {name} holds no post-quantum key"))?;
        if !self
            .grants
            .iter()
            .any(|g| g.recipient_fp() == key.recipient_fp())
        {
            self.grants.push(key);
        }
        Ok(())
    }

    /// Judge `bytes` (once), read by `insider`.
    fn judge(&mut self, p: &mut Probe, what: &str, bytes: &[u8], insider: &Member) {
        if !self.seen.insert(bytes.to_vec()) {
            return;
        }
        if let Some(v) = parse4(p, what, bytes) {
            let found = (self.oracle)(self, &v, bytes, insider);
            judge(p, what, &found);
        }
    }

    /// `ran` must have succeeded on `m`; then judge `m`'s working vault.
    fn after(
        &mut self,
        p: &mut Probe,
        w: &World,
        m: &str,
        ran: Ran,
        what: &str,
    ) -> Result<(), String> {
        ran.need(what)?;
        let bytes = w.m(m).vault();
        self.judge(p, &format!("{what} ({m})"), &bytes, &w.key(m));
        Ok(())
    }

    /// As [`Scene::after`] for a command that mints or renews grant `grant`:
    /// the scene learns the grant's key before the file is judged.
    fn after_grant(
        &mut self,
        p: &mut Probe,
        w: &World,
        m: &str,
        ran: Ran,
        what: &str,
        grant: &str,
    ) -> Result<(), String> {
        ran.need(what)?;
        self.take_grant(w, grant)?;
        let bytes = w.m(m).vault();
        self.judge(p, &format!("{what} ({m})"), &bytes, &w.key(m));
        Ok(())
    }

    /// Judge every revision of every branch `m`'s clone can see.
    fn sweep(&mut self, p: &mut Probe, w: &World, m: &str, what: &str) -> Result<(), String> {
        w.fetch(m)?;
        for (i, (_, bytes)) in revision_files(w, m).iter().enumerate() {
            self.judge(p, &format!("{what} #{i}"), bytes, &w.key(m));
        }
        Ok(())
    }
}

/// What each machine's 4.0 trust records held after the last step, so each
/// step can be judged against the one before it (property 4).
struct Records {
    last: BTreeMap<String, Option<PqRecords>>,
}

impl Records {
    fn new(w: &World, names: &[&str]) -> Self {
        Self {
            last: names
                .iter()
                .map(|n| (n.to_string(), driver::pq_records(w.m(n))))
                .collect(),
        }
    }

    fn of(&self, m: &str) -> Option<&PqRecords> {
        self.last.get(m)?.as_ref()
    }

    /// Judge every machine's records now against its records at the last step.
    fn step(&mut self, p: &mut Probe, w: &World, what: &str) {
        for (m, before) in &mut self.last {
            let now = driver::pq_records(w.m(m));
            let found = match (before.as_ref(), now.as_ref()) {
                (Some(b), Some(a)) => oracles::p4_pairs(b, a),
                (None, Some(a)) => oracles::p4_pairs(&PqRecords::default(), a),
                (Some(_), None) => vec!["the machine lost its 4.0 trust records".to_string()],
                (None, None) => Vec::new(),
            };
            judge(p, format!("{what} ({m})"), &found);
            *before = now;
        }
    }
}

/// Property 2's judge for one removed member: the keys they held before the
/// removal and the audiences they were removed from.
struct Removal {
    who: Member,
    retained: Vec<[u8; 32]>,
    audiences: Option<Vec<Aud>>,
}

impl Removal {
    /// `who`, removed from `audiences` (`None`: from the vault), held the
    /// audience keys of every revision `m`'s clone knows.
    fn new(w: &World, m: &str, who: &Member, audiences: Option<Vec<Aud>>) -> Result<Self, String> {
        w.fetch(m)?;
        let mut retained: Vec<[u8; 32]> = revision_files(w, m)
            .iter()
            .flat_map(|(v, _)| oracles::held_keys(v, who))
            .collect();
        retained.sort();
        retained.dedup();
        Ok(Self {
            who: who.clone(),
            retained,
            audiences,
        })
    }

    fn judge(&self, p: &mut Probe, what: &str, bytes: &[u8]) {
        if let Some(v) = parse4(p, what, bytes) {
            let found =
                oracles::p2_removal(&v, &self.who, &self.retained, self.audiences.as_deref());
            judge(p, what, &found);
        }
    }

    /// `ran` must have succeeded on `m`, a machine that has seen the removal;
    /// then judge its working vault.
    fn after(&self, p: &mut Probe, w: &World, m: &str, ran: Ran, what: &str) -> Result<(), String> {
        ran.need(what)?;
        self.judge(p, &format!("{what} ({m})"), &w.m(m).vault());
        Ok(())
    }
}

/// One trial merge of `theirs` into the branch `m` has checked out, undone
/// afterwards, with what each side held.
struct Trial {
    merged: Merged,
    ours: Vec<u8>,
    theirs: Vec<u8>,
}

fn trial(w: &World, m: &str, theirs: &str, keyless: bool) -> Result<Trial, String> {
    let head = w.head(m)?;
    let ours = w.m(m).vault();
    let theirs_bytes = w.m(m).vault_at(theirs);
    let merged = if keyless {
        w.merge_keyless(m, theirs)
    } else {
        w.merge(m, theirs)
    };
    w.reset_to(m, &head)?;
    Ok(Trial {
        merged,
        ours,
        theirs: theirs_bytes,
    })
}

/// `m` has `branch` checked out as origin has it, local changes discarded.
fn at_branch(w: &World, m: &str, branch: &str) -> Result<(), String> {
    w.fetch(m)?;
    w.git(
        m,
        &[
            "checkout",
            "-q",
            "-f",
            "-B",
            branch,
            &format!("origin/{branch}"),
        ],
    )
    .map(|_| ())
}

/// A keyed load of `branch` on `m`.
fn load_branch(w: &World, m: &str, branch: &str) -> Result<Ran, String> {
    at_branch(w, m, branch)?;
    Ok(driver::load(w.m(m)))
}

fn back_to_main(w: &World, m: &str) -> Result<(), String> {
    w.git(m, &["checkout", "-q", "-f", "main"]).map(|_| ())
}

/// A vault the member `m` writes with their own code from their working
/// vault: one generation on, changed (and signed) by `edit`, published on a
/// branch of its own so main stays honest, and `m` back on main.
fn forge_branch(
    w: &World,
    m: &str,
    branch: &str,
    edit: impl FnOnce(&mut Vault4),
) -> Result<Vault4, String> {
    let mut v = Vault4::parse(&w.m(m).vault()).map_err(|e| format!("{m}: {e}"))?;
    bump(&mut v);
    edit(&mut v);
    w.branch(m, branch)?;
    w.publish(m, &v.bytes(), &format!("{m}: {branch}"))?;
    back_to_main(w, m)?;
    Ok(v)
}

/// What a signed write by `writer` on `m` published, judged by property 5's
/// publish oracle. `before` are the machine's records just before the write.
fn published(
    p: &mut Probe,
    w: &World,
    m: &str,
    writer: &Member,
    before: Option<&PqRecords>,
    what: &str,
) {
    let bytes = w.m(m).vault();
    if let Some(v) = parse4(p, what, &bytes) {
        judge(
            p,
            format!("{what} ({m})"),
            &oracles::p5_published(&v, writer, before),
        );
    }
}

/// Property 5's load side for `m`: the pair its records hold for its own recipient.
fn own_pair(p: &mut Probe, w: &World, m: &str, me: &Member, what: &str) {
    if let Some(r) = driver::pq_records(w.m(m)) {
        judge(p, format!("{what} ({m})"), &oracles::p5_own_pair(&r, me));
    }
}

/// What a refusal must leave alone (SPEC.md line 1506: "after every refusal,
/// the pin and the trust file are byte for byte unchanged"): the working vault
/// file and every trust file of the machine.
struct Held {
    vault: Vec<u8>,
    trust: driver::TrustFiles,
}

impl Held {
    fn of(m: &Machine) -> Self {
        Self {
            vault: m.vault(),
            trust: driver::trust_files(m),
        }
    }
}

/// The targets of a refusal: `ran` failed, says `fragment` of the SPEC's
/// message when one is given, and the vault file and the trust files of `m`
/// are as `held` has them.
fn refused(p: &mut Probe, m: &Machine, held: &Held, ran: &Ran, what: &str, fragment: Option<&str>) {
    p.note(format!("{what}: {}", ran.summary()));
    p.target(ran.refused(), format!("{what} is refused"));
    if let Some(fragment) = fragment {
        p.target(ran.says(fragment), format!("{what} says {fragment:?}"));
    }
    p.target(
        m.vault() == held.vault,
        format!("{what} leaves the vault file as it was"),
    );
    judge(
        p,
        format!("{what} leaves the pin and the trust file byte for byte as they were"),
        &oracles::p9_unchanged(&held.trust, &driver::trust_files(m), what),
    );
}

/// A refusal of a vault that lists a removed key carries rule 10's message
/// (SPEC.md line 1288, [`rule10_missing`] names what it lacks). With
/// `or_rolled_back`, a refusal that says the vault is rolled back counts too:
/// SPEC.md does not order that check against rule 10's, and a fork numbered
/// below the marks of its machine meets both.
fn rule10(p: &mut Probe, ran: &Ran, what: &str, or_rolled_back: bool) {
    let missing = rule10_missing(&format!("{}\n{}", ran.stderr, ran.stdout));
    let rolled_back = or_rolled_back && ran.says("rolled back");
    p.target(
        missing.is_empty() || rolled_back,
        format!(
            "{what} gives rule 10's message{} (missing: {missing:?})",
            if or_rolled_back {
                " or says the vault is rolled back"
            } else {
                ""
            }
        ),
    );
}

/// What `murk salvage` must leave as it found it (SPEC.md, Salvaging a
/// revision from before a revoke, *What it never does*): "no vault file, no
/// pin, no trust file, and no git object", and no ref.
struct Snapshot {
    held: Held,
    refs: String,
    objects: String,
}

impl Snapshot {
    fn of(w: &World, m: &str) -> Result<Self, String> {
        Ok(Self {
            held: Held::of(w.m(m)),
            refs: refs_of(w, m)?,
            objects: w.git(m, &["count-objects", "-v"])?,
        })
    }

    /// What differs from the snapshot now (nothing: empty).
    fn changed(&self, w: &World, m: &str) -> Vec<String> {
        let mut found = Vec::new();
        if w.m(m).vault() != self.held.vault {
            found.push("the vault file changed".to_string());
        }
        found.extend(oracles::p9_unchanged(
            &self.held.trust,
            &driver::trust_files(w.m(m)),
            "the command",
        ));
        if refs_of(w, m).ok().as_deref() != Some(self.refs.as_str()) {
            found.push("a git ref changed".to_string());
        }
        if w.git(m, &["count-objects", "-v"]).ok().as_deref() != Some(self.objects.as_str()) {
            found.push("a git object was written".to_string());
        }
        found
    }
}

/// Every ref of `m`'s clone with the object it names.
fn refs_of(w: &World, m: &str) -> Result<String, String> {
    w.git(m, &["for-each-ref", "--format=%(refname) %(objectname)"])
}

/// The first 12 characters of a commit id: what a salvage asks to be typed.
fn short(commit: &str) -> Result<&str, String> {
    commit
        .get(..12)
        .ok_or_else(|| format!("{commit:?} is not a commit id"))
}

/// Whether `pin` is only the marker of SPEC.md rule 7 (*The pin*): its
/// `vault_id`, and `ever_trusted` holding recipient fingerprints, with every
/// other fact empty.
fn marker_only(pin: &serde_json::Value) -> Result<(), String> {
    let fields = pin.as_object().ok_or("the pin is not a JSON object")?;
    if !fields
        .get("vault_id")
        .and_then(|id| id.as_str())
        .is_some_and(|id| !id.is_empty())
    {
        return Err("the pin names no vault id".to_string());
    }
    let ever_trusted = fields
        .get("ever_trusted")
        .and_then(|list| list.as_array())
        .ok_or("the pin has no `ever_trusted`")?;
    if ever_trusted.is_empty()
        || !ever_trusted
            .iter()
            .all(|k| k.as_str().is_some_and(|k| k.starts_with("SHA256:")))
    {
        return Err("`ever_trusted` of the marker holds more than recipient fingerprints".into());
    }
    const FACTS: [&str; 9] = [
        "trusted",
        "grants",
        "groups",
        "signers",
        "added_by",
        "removed",
        "removed_on",
        "removed_at_commit",
        "branches",
    ];
    for fact in FACTS {
        let empty = match fields.get(fact) {
            None | Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::Array(list)) => list.is_empty(),
            Some(serde_json::Value::Object(map)) => map.is_empty(),
            Some(_) => false,
        };
        if !empty {
            return Err(format!(
                "the pin holds `{fact}`, a trust fact that belongs to the trust file"
            ));
        }
    }
    Ok(())
}

/// Property 9: "for a 4.0 vault every trust fact is in one trust file". `m`'s
/// files are the 3.0 pin, which is only a marker, and `<hash>.pq.json`, which
/// reads by the strict grammar as kind 4.0; there is no `kind.json` and no
/// sidecar.
fn one_trust_file(p: &mut Probe, m: &Machine, what: &str) {
    let mut found = Vec::new();
    let stray: Vec<String> = driver::trust_files(m)
        .into_keys()
        .filter(|name| driver::trust_file_kind(name) != "pq" && name.matches('.').count() != 1)
        .collect();
    if !stray.is_empty() {
        found.push(format!(
            "trust files besides the pin and <hash>.pq.json: {stray:?}"
        ));
    }
    match driver::pq_records_checked(m) {
        None => found.push("there is no <hash>.pq.json".to_string()),
        Some(Err(e)) => found.push(format!("<hash>.pq.json breaks the grammar: {e}")),
        Some(Ok(r)) if r.kind != "4.0" => {
            found.push(format!("<hash>.pq.json says kind {:?}", r.kind));
        }
        Some(Ok(_)) => {}
    }
    match driver::pin_json(m) {
        None => found.push("there is no pin marker".to_string()),
        Some(pin) => found.extend(marker_only(&pin).err()),
    }
    judge(p, what, &found);
}

/// The publish points of rule 12, in order. [`StopAt::ALL`] leaves out
/// `before-rename`; a stop there leaves the same files as a stop after step 1
/// and a staged new vault, so the row runs it too.
const STOPS: [StopAt; 5] = [
    StopAt::PendingRemoval,
    StopAt::BeforeRename,
    StopAt::Rename,
    StopAt::PqJson,
    StopAt::Pin,
];

/// How the trust file of the loss scene is lost (SPEC.md rule 7, *Loss*).
#[derive(Clone, Copy)]
enum Loss {
    Missing,
    Corrupt,
    OtherId,
    Duplicate,
}

impl Loss {
    const ALL: [Self; 4] = [Self::Missing, Self::Corrupt, Self::OtherId, Self::Duplicate];

    fn name(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
            Self::OtherId => "naming another vault id",
            Self::Duplicate => "holding a duplicate entry in a list",
        }
    }

    /// The bytes the trust file `original` (read as `records`) has after the
    /// loss; `None`: the file is gone.
    fn damage(self, original: &[u8], records: &PqRecords) -> Result<Option<Vec<u8>>, String> {
        Ok(match self {
            Self::Missing => None,
            Self::Corrupt => Some(b"{ this is not a trust file".to_vec()),
            Self::OtherId => {
                let id = &records.vault_id;
                let first = id
                    .chars()
                    .next()
                    .ok_or("the trust file names no vault id")?;
                let other = format!(
                    "{}{}",
                    if first == '0' { '1' } else { '0' },
                    &id[first.len_utf8()..]
                );
                let text = String::from_utf8(original.to_vec()).map_err(|e| e.to_string())?;
                Some(text.replacen(id.as_str(), &other, 1).into_bytes())
            }
            Self::Duplicate => {
                let mut file: serde_json::Value =
                    serde_json::from_slice(original).map_err(|e| e.to_string())?;
                let list = file["ever_trusted"]
                    .as_array_mut()
                    .filter(|list| !list.is_empty())
                    .ok_or("the trust file lists nobody in ever_trusted")?;
                let first = list[0].clone();
                list.push(first);
                Some(serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?)
            }
        })
    }
}

// ── Property 1: Audience ──

/// SPEC.md line 1527, property 1 (**Audience**): "In every reachable state
/// each current ciphertext opens for exactly its audience: the membership of
/// its audience in that revision. No grant opens a wrap or the meta. No
/// compliant write gives a non-member of `G` a key of `G`, except a key the
/// member held before leaving (property 2)."
///
/// A team of three and a fourth member who joins later. On main alice
/// creates a group `prod`, adds bob, stores a shared, a group and (carol) a
/// private value, mints a grant, adds the non-member carol to the group,
/// edits a value, renews the grant, merges bob's branch (a new group value
/// written before carol joined, a private value, a shared value), removes bob
/// from the group, authorizes dave, revokes the grant, deletes a value and
/// revokes carol. After every save on every branch, after every merge and
/// over every revision of every branch at the end, each ciphertext must open
/// for exactly the members of its audience, and the grant for nothing but its
/// own copies.
///
/// Witness: [`oracles::p1_audience`], which opens every ciphertext of the file
/// with every key of the world straight through age, without murk.
/// Mutant: build the `shared` wrap from every recipient, agent grants
/// included (or seal a group value under the `shared` key).
#[test]
fn row_pq_p1_audience() {
    check("PQ-P1-audience", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        w.machine("dave", "dave")?;
        let mut s = Scene::new(&w, &["alice", "bob", "carol", "dave"], |s, v, _, who| {
            oracles::p1_audience(v, who, &s.known(), &s.grants)
        });
        p.require(
            w.vault("alice")?.meta(&w.key("alice")).is_some(),
            "alice reads the meta of the team vault",
        )?;

        p.reached();
        // main: a group, a value in every audience, a grant
        s.after(
            p,
            &w,
            "alice",
            driver::group_create(w.m("alice"), "prod"),
            "alice creates prod",
        )?;
        let add_bob = driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes);
        s.after(p, &w, "alice", add_bob, "alice adds bob to prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "DB", "db-1", None),
            "alice stores a shared value",
        )?;
        let stripe = driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"));
        s.after(p, &w, "alice", stripe, "alice stores a prod value")?;
        let ci = w.grant_file("ci");
        let mint = driver::grant(w.m("alice"), "ci", &["DB"], &ci, false);
        s.after_grant(p, &w, "alice", mint, "alice mints grant ci on DB", "ci")?;
        w.commit_push("alice", "prod, two values and a grant")?;
        // bob accepts the vault that made prod before one that carol, outside
        // prod, signs: a group change is judged by its signer.
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the vault that made prod")?;

        // carol, outside prod, stores a private value; bob works on a branch
        w.pull("carol")?;
        let mine = driver::add(w.m("carol"), "MINE", "c-1", Some("me"));
        s.after(p, &w, "carol", mine, "carol stores a private value")?;
        w.commit_push("carol", "carol's private value")?;
        w.pull("alice")?;
        w.pull("bob")?;
        w.branch("bob", "feature")?;
        let token = driver::add(w.m("bob"), "TOKEN", "t-1", Some("prod"));
        s.after(p, &w, "bob", token, "bob stores a prod value on feature")?;
        s.after(
            p,
            &w,
            "bob",
            driver::add(w.m("bob"), "BOBS", "b-1", Some("me")),
            "bob stores a private value on feature",
        )?;
        s.after(
            p,
            &w,
            "bob",
            driver::add(w.m("bob"), "EXTRA", "e-1", None),
            "bob stores a shared value on feature",
        )?;
        w.commit_push("bob", "bob's branch")?;

        // main goes on: carol joins prod, a value is edited, the grant renewed
        let add_carol = driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes);
        s.after(p, &w, "alice", add_carol, "alice adds carol to prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "DB", "db-2", None),
            "alice edits the shared value",
        )?;
        let renew = driver::grant(w.m("alice"), "ci", &["DB"], &ci, true);
        s.after_grant(p, &w, "alice", renew, "alice renews grant ci", "ci")?;
        w.commit_push("alice", "carol joins prod")?;

        // bob's branch merges into main: add-only rotation on one side, new values on the other
        w.fetch("alice")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "origin/feature");
        s.judge(
            p,
            "the merge of feature into main (alice)",
            &merged.file,
            &w.key("alice"),
        );
        p.target(
            merged.clean(),
            "a keyed merge of new values written before a member joined the group is clean",
        );
        if merged.clean() {
            w.push("alice")?;
        } else {
            w.reset_to("alice", &head)?;
        }

        let rm_bob = driver::group_rm_member(w.m("alice"), "prod", "bob");
        s.after(p, &w, "alice", rm_bob, "alice removes bob from prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "NOTE", "n-1", Some("prod")),
            "alice stores a prod value",
        )?;
        w.commit_push("alice", "bob leaves prod")?;
        w.join("alice", "dave", &Confirm::Yes)?;
        s.judge(
            p,
            "alice's vault after authorizing dave",
            &w.m("alice").vault(),
            &w.key("alice"),
        );
        s.after(
            p,
            &w,
            "alice",
            driver::grant_revoke(w.m("alice"), "ci"),
            "alice revokes grant ci",
        )?;
        s.after(
            p,
            &w,
            "alice",
            driver::rm(w.m("alice"), "DB"),
            "alice deletes the shared value",
        )?;
        let revoke = driver::revoke(w.m("alice"), "carol", &Revoke::default());
        s.after(p, &w, "alice", revoke, "alice revokes carol")?;
        w.commit_push("alice", "carol revoked")?;

        for m in ["bob", "dave"] {
            back_to_main(&w, m)?;
            w.pull(m)?;
            s.judge(
                p,
                &format!("{m}'s working vault at the end"),
                &w.m(m).vault(),
                &w.key(m),
            );
        }
        s.sweep(p, &w, "alice", "a revision of the history")?;
        Ok(())
    });
}

// ── Property 2: Removal ──

/// SPEC.md line 1528, property 2 (**Removal**): "(a) No save made from a
/// state that has seen R's removal from an audience produces a ciphertext that
/// R can open, by R's identity, by any key R made or held, or by key material
/// R retained from before the removal. (b) No merged current vault holds a
/// ciphertext under an epoch whose audience included R after R's removal. A
/// branch that has not seen the removal may publish ciphertexts R opens until
/// it is merged. A deliberate re-admission (`circle authorize` or `--re-add`)
/// ends the interval. On a machine that recorded R's removal, no vault
/// listing R loads or is saved on any branch until it merges the removal or R
/// is re-added on purpose. `murk salvage` writes nothing, decrypts only with
/// this machine's operator key, attributes and vetoes the signer only through
/// pairs a person verified on this machine or one-run `--pair`/`--bundle`
/// evidence (or shows it as UNKNOWN with `--unattributed`, integrity checked
/// and every value marked), never runs unattended, and never makes a revision
/// that lists or was signed by a removed key count as current, as history or
/// as a merge authority. A value it marks owes rotation until `murk rotate`
/// or `murk add --rotated` states that it was rotated at its source; no value
/// comparison clears it."
///
/// carol is in `shared` and `prod`, and has made a key herself (she added bob
/// to `prod`). bob forks `carol-base` from carol's save; a keyed merge of it
/// after the removal has an ancestor signed by the removed key, which is no
/// authority (SPEC.md, Removed members in a 4.0 merge), so it conflicts and
/// keeps ours. alice then saves, and bob forks two branches from that save,
/// before the removal: `stale`, where he
/// keeps writing shared and prod values under keys carol holds (a control:
/// carol opens them), and `quiet`, where he only adds a private value. alice
/// revokes carol; every save from a machine that has seen the removal (alice
/// storing, editing, minting a grant; bob after he pulls main) is judged with
/// every key carol held. alice's machine, which recorded the removal, then
/// refuses to load and to save on both forks and on a detached HEAD at one,
/// with the vault and the trust files unchanged. Both forks are merged with
/// main, keyed and without a key, ours and theirs swapped, each trial undone;
/// every clean result, and the conflicted file of a keyed merge whose ours saw
/// the removal (SPEC.md line 1354, "Conflicted files": ours' envelopes and
/// values under ours' epoch), holds nothing carol opens. The clean merge with
/// `quiet` stays; bob's machine then refuses his own private value that
/// alice's merge carried until he reviews it with `murk trust` (V4). alice
/// merges the removal into `stale`, which changed values only (clean,
/// judged), and the merged fork loads and saves. Last, alice removes bob
/// from `prod` alone and every later
/// save is judged for `prod` with bob's retained keys (and for carol again).
///
/// Straight after bob pulls the revoke (a fast-forward, before his machine
/// has loaded the vault that removes carol), `murk salvage ORIG_HEAD` on his
/// machine, with carol's typed pair, marks the shared and prod values she
/// could read (SPEC.md lines 1412-1414), though her removal is only one the
/// read-only load of the current vault computes and does not commit (line
/// 1370): salvage records nothing.
///
/// Then, on alice's machine: `murk salvage` runs on a terminal (SPEC.md line 1378: its commit-prefix
/// question reads `/dev/tty`). Salvage of `quiet` (signed by bob, listing
/// carol, not loadable here) is refused before its review with no pair and
/// with a pair that is not bob's (alice's own signer, which counts as
/// verified for her, line 1372, is refused by rule 3, line 1389), refused at
/// the review question with the wrong commit prefix typed, and refused with no
/// terminal at all; it is accepted with bob's typed pair (banner "for this
/// run only") and with `--unattributed` (banner UNKNOWN); it shows what
/// alice's key opens and neither bob's nor carol's private value, marks the
/// shared and prod values it shows as owing rotation and offers only `murk add
/// --salvaged-from` for them; every run leaves the vault file, the trust
/// files, the refs and the objects as they were, and `quiet` still does not
/// load. `murk add --salvaged-from` of a value from `stale` sets `revoked_at`;
/// a plain `murk add` of another value and of the same value keeps it; `murk
/// add --rotated` and `murk rotate` clear it. At the end `murk trust --re-add`
/// of carol and of bob (whom quiet still gives prod's key), at a terminal,
/// makes the fork that lists her load again. Every refusal of a fork
/// that lists carol carries rule 10's message.
///
/// Witness: [`oracles::p2_removal`] with the keys [`oracles::held_keys`]
/// collected from every revision before the removal; the refusals of a
/// machine that recorded the removal; the snapshot of the vault file, the
/// trust files, the refs and the object count around every salvage.
/// Mutant: `circle revoke` and `group rm --member` re-wrap the audience's
/// existing key to the remaining members instead of making a new key and a
/// new epoch (or a keyed merge keeps the older side's wrap); the removal is
/// recorded per branch (as 3.0 does), so a fork that lists carol loads on a
/// branch other than the one that held the revoke; `murk salvage` records
/// the typed pair or clears `revoked_at` when the value it adds equals the
/// one the revision held; or `murk salvage` counts only the removals this
/// machine has recorded, so that values a just-pulled removal's member could
/// read go unmarked.
#[test]
fn row_pq_p2_removal() {
    check("PQ-P2-removal", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let (carol, bob) = (w.key("carol"), w.key("bob"));
        let prod = Aud::Group("prod".into());
        // Before the removal: prod holds alice and carol; carol makes prod's
        // new key by adding bob.
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"))
            .need("alice stores a prod value")?;
        w.commit_push("alice", "prod with carol")?;
        w.pull("carol")?;
        driver::group_add(w.m("carol"), "prod", "bob", &Confirm::Interactive)
            .need("carol adds bob to prod")?;
        driver::add(w.m("carol"), "MINE", "carol-private", Some("me"))
            .need("carol stores a private value")?;
        w.commit_push("carol", "carol makes a prod key")?;
        w.pull("alice")?;
        w.pull("bob")?;
        // A fork whose common ancestor with main is carol's own save: once
        // carol is removed, that ancestor is no authority on what changed.
        w.branch("bob", "carol-base")?;
        driver::add(w.m("bob"), "S0", "s-0", None)
            .need("bob, on a fork from carol's save, stores a shared value")?;
        w.commit_push("bob", "a fork from carol's save")?;
        w.checkout("bob", "main")?;
        // alice saves on main, so that the two forks that will not see the
        // removal share an ancestor signed by a member who stays. bob's own
        // main stays at carol's save, so that his pull of the revoke later
        // leaves ORIG_HEAD there.
        driver::add(w.m("alice"), "PRE", "pre-1", None)
            .need("alice stores a shared value before the removal")?;
        w.commit_push("alice", "a value before the removal")?;
        w.fetch("bob")?;
        for fork in ["stale", "quiet"] {
            w.git("bob", &["checkout", "-q", "-B", fork, "origin/main"])?;
            w.push("bob")?;
        }
        w.checkout("bob", "stale")?;

        let carol_out = Removal::new(&w, "alice", &carol, None)?;
        let before = w.vault("alice")?;
        p.require(
            !carol_out.retained.is_empty() && before.audience_key(&prod, &carol).is_some(),
            "carol holds the shared and the prod key before her removal",
        )?;
        p.require(
            driver::load(w.m("bob")).ok,
            "bob loads the vault before the removal",
        )?;

        p.reached();
        // The removal, and saves from a state that has seen it.
        let revoke = driver::revoke(w.m("alice"), "carol", &Revoke::default());
        carol_out.after(p, &w, "alice", revoke, "alice revokes carol")?;
        w.commit_push("alice", "revoke carol")?;
        let new1 = driver::add(w.m("alice"), "NEW1", "n-1", None);
        carol_out.after(
            p,
            &w,
            "alice",
            new1,
            "alice stores a shared value after the removal",
        )?;
        let new2 = driver::add(w.m("alice"), "NEW2", "n-2", Some("prod"));
        carol_out.after(
            p,
            &w,
            "alice",
            new2,
            "alice stores a prod value after the removal",
        )?;
        let edit = driver::add(w.m("alice"), "STRIPE", "sk-2", Some("prod"));
        carol_out.after(
            p,
            &w,
            "alice",
            edit,
            "alice edits the prod value after the removal",
        )?;
        let ci = w.grant_file("ci");
        let mint = driver::grant(w.m("alice"), "ci", &["DB"], &ci, false);
        carol_out.after(
            p,
            &w,
            "alice",
            mint,
            "alice mints a grant after the removal",
        )?;
        w.commit_push("alice", "writes after the removal")?;

        // The forks keep writing without having seen the removal.
        driver::add(w.m("bob"), "S1", "s-1", None).need("bob, on stale, stores a shared value")?;
        driver::add(w.m("bob"), "S2", "s-2", Some("prod"))
            .need("bob, on stale, stores a prod value")?;
        let stale = w.vault("bob")?;
        p.require(
            !oracles::p2_removal(&stale, &carol, &carol_out.retained, None).is_empty(),
            "control: a fork that has not seen the removal still seals under keys carol holds",
        )?;
        w.commit_push("bob", "writes on a stale fork")?;
        w.checkout("bob", "quiet")?;
        driver::add(w.m("bob"), "BP", "bob-private", Some("me"))
            .need("bob, on quiet, stores a private value")?;
        w.commit_push("bob", "a private value on a quiet fork")?;
        w.fetch("alice")?;
        w.fetch("bob")?;

        // murk salvage straight after pulling the revoke: bob's machine has
        // not loaded the vault that removes carol, so her removal is one the
        // read-only load of the current vault computes and does not commit,
        // and the values she could read in ORIG_HEAD must still be marked
        w.checkout("bob", "main")?;
        w.pull("bob")?;
        let carol_fp = carol.recipient_fp().to_string();
        p.require(
            !driver::pq_records(w.m("bob")).is_some_and(|r| r.counts_removed(&carol_fp)),
            "control: bob's machine has not recorded carol's removal yet",
        )?;
        let pulled = w.git("bob", &["rev-parse", "ORIG_HEAD"])?;
        let pulled_snap = Snapshot::of(&w, "bob")?;
        let just_pulled = driver::salvage(
            w.m("bob"),
            "ORIG_HEAD",
            &Evidence::Pair(carol.recipient_fp(), carol.signer_fp()),
            short(&pulled)?,
            false,
            None,
        );
        p.note(format!(
            "salvage of ORIG_HEAD after pulling the revoke: {}",
            just_pulled.summary()
        ));
        p.target(
            just_pulled.ok,
            "salvage of ORIG_HEAD straight after pulling the revoke, with carol's typed pair, is accepted",
        );
        for name in ["DB", "STRIPE"] {
            p.target(
                just_pulled.stdout.lines().any(|line| {
                    line.contains("--salvaged-from") && line.contains(&format!("'{name}'"))
                }),
                format!(
                    "salvage of ORIG_HEAD straight after pulling the revoke marks {name}, which carol could read: the removal the read-only load computes counts"
                ),
            );
        }
        judge(
            p,
            "salvage after the pull wrote nothing: the removal is not recorded by it",
            &pulled_snap.changed(&w, "bob"),
        );
        p.target(
            !driver::pq_records(w.m("bob")).is_some_and(|r| r.counts_removed(&carol_fp)),
            "bob's machine still records no removal of carol after the salvage",
        );

        // A machine that recorded the removal loads and saves no vault that
        // lists carol, on any branch.
        p.target(
            driver::pq_records(w.m("alice"))
                .is_some_and(|r| r.removed.contains(&carol.recipient_fp().to_string())),
            "alice's machine recorded carol's removal in its trust file",
        );
        for place in ["stale", "quiet", "a detached HEAD"] {
            let what = if place == "a detached HEAD" {
                w.git(
                    "alice",
                    &["checkout", "-q", "-f", "--detach", "origin/stale"],
                )?;
                "the stale fork on a detached HEAD".to_string()
            } else {
                at_branch(&w, "alice", place)?;
                format!("the {place} fork")
            };
            let held = Held::of(w.m("alice"));
            let load = driver::load(w.m("alice"));
            refused(
                p,
                w.m("alice"),
                &held,
                &load,
                &format!("alice's load of {what}, which lists carol"),
                None,
            );
            rule10(p, &load, &format!("alice's load of {what}"), false);
            let save = driver::add(w.m("alice"), "NOPE", "no", None);
            refused(
                p,
                w.m("alice"),
                &held,
                &save,
                &format!("alice's save on {what}"),
                None,
            );
            rule10(p, &save, &format!("alice's save on {what}"), false);
        }
        back_to_main(&w, "alice")?;

        // Every merge, ours saw the removal (alice, main) and ours did not
        // (bob, the fork), keyed and without a key.
        for (fork, branch) in [("stale", "origin/stale"), ("quiet", "origin/quiet")] {
            for keyless in [false, true] {
                let way = if keyless { "without a key" } else { "keyed" };
                let t = trial(&w, "alice", branch, keyless)?;
                if t.merged.clean() || !keyless {
                    carol_out.judge(p, &format!("main merges {fork}, {way}"), &t.merged.file);
                }
            }
            w.checkout("bob", fork)?;
            for keyless in [false, true] {
                let way = if keyless { "without a key" } else { "keyed" };
                let t = trial(&w, "bob", "origin/main", keyless)?;
                if t.merged.clean() {
                    carol_out.judge(p, &format!("{fork} merges main, {way}"), &t.merged.file);
                }
            }
        }
        let head = w.head("alice")?;
        let kept = w.merge("alice", "origin/quiet");
        carol_out.judge(p, "the merge of quiet into main", &kept.file);
        p.target(
            kept.clean(),
            "a fork that only added a private value merges cleanly with the removal",
        );
        let quiet_merged = kept.clean();
        if quiet_merged {
            w.push("alice")?;
        } else {
            w.reset_to("alice", &head)?;
        }

        // A merge over an ancestor signed by the removed key, on the machine
        // that recorded the removal, in both directions, keyed and without a
        // key. Keyed, that ancestor is no authority (SPEC.md, Keyed merge,
        // The ancestor; Removed members in a 4.0 merge), so the merge is
        // two-way: a conflict that names the reason and keeps ours. Without
        // a key, a changed 4.0 side is a conflict too. Nothing is written:
        // not the vault file, the pin or the trust file.
        for (ours_branch, theirs) in [("main", "origin/carol-base"), ("carol-base", "main")] {
            if ours_branch == "main" {
                back_to_main(&w, "alice")?;
            } else {
                at_branch(&w, "alice", ours_branch)?;
            }
            for keyless in [false, true] {
                let what = format!(
                    "alice's merge of {theirs} into {ours_branch} over carol's save, {}",
                    if keyless { "without a key" } else { "keyed" }
                );
                let held = Held::of(w.m("alice"));
                let t = trial(&w, "alice", theirs, keyless)?;
                p.note(format!("{what}: {}", t.merged.git.summary()));
                p.target(!t.merged.clean(), format!("{what} is not clean"));
                if keyless {
                    // SPEC.md, Merges in a 4.0 vault, Without a key: any
                    // change of theirs exits 1, and its file is judged as a
                    // keyed conflicted file is.
                    p.target(
                        t.merged.git.says("only a merge with a key can combine"),
                        format!("{what} says only a merge with a key can combine the sides"),
                    );
                } else {
                    p.target(
                        t.merged
                            .git
                            .says("the common ancestor is not an authority on what changed")
                            && t.merged.git.says(&carol.recipient_fp().to_string()),
                        format!("{what} says carol's save is not an authority on what changed"),
                    );
                    p.target(
                        t.merged.file == t.ours,
                        format!("{what} leaves the working file as ours"),
                    );
                }
                judge(
                    p,
                    format!("{what} leaves the pin and the trust file byte for byte as they were"),
                    &oracles::p9_unchanged(&held.trust, &driver::trust_files(w.m("alice")), &what),
                );
                // A file that is ours unchanged is the stale fork's own when
                // ours is carol-base: judged only when ours saw the removal,
                // or when the merge was clean.
                if ours_branch == "main" || t.merged.clean() {
                    carol_out.judge(p, &what, &t.merged.file);
                }
            }
        }
        back_to_main(&w, "alice")?;

        // bob pulls main: his saves have seen the removal too.
        w.checkout("bob", "main")?;
        w.pull("bob")?;
        if quiet_merged {
            // main now carries bob's private value from quiet in a vault
            // alice signed, and his record of main does not hold it: V4
            // refuses it until he reviews it (SPEC.md, rule 14, V4 and
            // The cost).
            let first = driver::load(w.m("bob"));
            p.note(format!(
                "bob's load of main with quiet merged: {}",
                first.summary()
            ));
            p.target(
                first.refused() && first.says("your private value of BP changed"),
                "bob's load of main refuses his private value that alice's merge carried, until he reviews it",
            );
            driver::trust(w.m("bob")).need("bob accepts the merged main with `murk trust`")?;
        }
        let b2 = driver::add(w.m("bob"), "B2", "b-2", None);
        carol_out.after(
            p,
            &w,
            "bob",
            b2,
            "bob stores a shared value after pulling the removal",
        )?;
        let b3 = driver::add(w.m("bob"), "B3", "b-3", Some("prod"));
        carol_out.after(
            p,
            &w,
            "bob",
            b3,
            "bob stores a prod value after pulling the removal",
        )?;
        w.commit_push("bob", "bob has seen the removal")?;
        w.pull("alice")?;

        // A fork made before the removal loads and saves on a machine that
        // recorded it only once it has merged the removal. The merge comes
        // before alice takes bob out of prod: after that, bob's prod value
        // on stale has no member of prod behind it on this machine (V5).
        at_branch(&w, "alice", "stale")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "main");
        p.note(format!(
            "alice's merge of main into stale: {}",
            merged.git.summary()
        ));
        p.target(
            merged.clean(),
            "alice's keyed merge of the removal into the stale fork, which only changed values, is clean",
        );
        if merged.clean() {
            carol_out.judge(
                p,
                "the stale fork after it merged the removal",
                &merged.file,
            );
            p.target(
                driver::load(w.m("alice")).ok,
                "the merged fork loads on alice's machine: it no longer lists carol",
            );
            let save = driver::add(w.m("alice"), "MERGED", "m-1", Some("prod"));
            p.target(save.ok, "alice saves on the merged fork");
            carol_out.judge(p, "alice's save on the merged fork", &w.m("alice").vault());
        } else {
            w.reset_to("alice", &head)?;
        }
        back_to_main(&w, "alice")?;

        // The removal of one member from one audience.
        let bob_out = Removal::new(&w, "alice", &bob, Some(vec![prod.clone()]))?;
        let rm = driver::group_rm_member(w.m("alice"), "prod", "bob");
        bob_out.after(p, &w, "alice", rm, "alice removes bob from prod")?;
        carol_out.judge(
            p,
            "carol's removal still holds after bob leaves prod (alice)",
            &w.m("alice").vault(),
        );
        let p3 = driver::add(w.m("alice"), "P3", "p-3", Some("prod"));
        bob_out.after(
            p,
            &w,
            "alice",
            p3,
            "alice stores a prod value after bob left it",
        )?;
        let again = driver::add(w.m("alice"), "STRIPE", "sk-3", Some("prod"));
        bob_out.after(
            p,
            &w,
            "alice",
            again,
            "alice edits the prod value after bob left it",
        )?;
        carol_out.judge(
            p,
            "carol's removal still holds after alice's later saves",
            &w.m("alice").vault(),
        );
        w.commit("alice", "bob leaves prod")?;

        // The stale fork, merged only now that this machine also recorded
        // bob's removal from prod: bob's prod value on it (S2) has no input
        // signed by a member of prod behind it here, so the keyed merge is
        // V5's conflict, never clean, and writes nothing (SPEC.md, rule 14,
        // V5). A branch of its own, so no mark of stale takes part.
        w.git(
            "alice",
            &["checkout", "-q", "-f", "-B", "stale-late", "origin/stale"],
        )?;
        let held = Held::of(w.m("alice"));
        let late = trial(&w, "alice", "main", false)?;
        let what = "alice's keyed merge of main into the stale fork after bob left prod";
        p.note(format!("{what}: {}", late.merged.git.summary()));
        p.target(
            !late.merged.clean()
                && late
                    .merged
                    .git
                    .says("the merge changes the values of group prod (S2)")
                && late.merged.git.says(
                    "no input that holds the change, made it and is signed by a member of prod",
                ),
            format!("{what} is V5's conflict on S2, not a clean merge"),
        );
        p.target(
            late.merged.file == late.ours,
            format!("{what} leaves the working file as ours"),
        );
        judge(
            p,
            format!("{what} leaves the pin and the trust file byte for byte as they were"),
            &oracles::p9_unchanged(&held.trust, &driver::trust_files(w.m("alice")), what),
        );
        back_to_main(&w, "alice")?;

        // murk salvage of a revision this machine will not load
        let alice = w.key("alice");
        let quiet = w.git("alice", &["rev-parse", "origin/quiet"])?;
        let stale_commit = w.git("alice", &["rev-parse", "origin/stale"])?;
        let typed = short(&quiet)?;
        let snap = Snapshot::of(&w, "alice")?;
        let leaks = |ran: &Ran| {
            ["bob-private", "carol-private"]
                .iter()
                .any(|secret| ran.stdout.contains(secret))
        };
        let salvage = |evidence: &Evidence, typed: &str, json: bool| {
            driver::salvage(w.m("alice"), "origin/quiet", evidence, typed, json, None)
        };
        // the question the review asks, which only a refusal after the
        // attribution reaches
        let review = "Type the first 12 characters of commit";
        let rule3 = [
            "is verified on this machine for another recipient",
            "One signing key never speaks for two recipients",
        ];
        let refusals = [
            (
                "with no verified pair and no evidence",
                salvage(&Evidence::Verified, typed, true),
                false,
                &[][..],
            ),
            (
                "with a signer verified for another recipient (alice's own pair)",
                salvage(
                    &Evidence::Pair(bob.recipient_fp(), alice.signer_fp()),
                    typed,
                    true,
                ),
                false,
                &rule3[..],
            ),
            (
                "with another signer's pair for bob's recipient",
                salvage(
                    &Evidence::Pair(bob.recipient_fp(), carol.signer_fp()),
                    typed,
                    true,
                ),
                false,
                &[][..],
            ),
            (
                "with the wrong commit prefix typed at the review question",
                salvage(&Evidence::Unattributed, &"x".repeat(12), true),
                true,
                &[][..],
            ),
        ];
        for (what, ran, at_review, fragments) in &refusals {
            p.note(format!("salvage {what}: {}", ran.summary()));
            p.target(
                ran.refused() && !ran.stdout.contains("db-1"),
                format!("salvage {what} is refused and shows no value"),
            );
            p.target(
                ran.says(review) == *at_review,
                format!(
                    "salvage {what} is refused {}",
                    if *at_review {
                        "at the review question, after the attribution and the banner"
                    } else {
                        "by the attribution, before any banner or question"
                    }
                ),
            );
            for fragment in *fragments {
                p.target(
                    ran.says(fragment),
                    format!("salvage {what} says {fragment:?}"),
                );
            }
            judge(
                p,
                format!("salvage {what} wrote nothing"),
                &snap.changed(&w, "alice"),
            );
        }
        let accepted = [
            (
                "--pair (typed)",
                Evidence::Pair(bob.recipient_fp(), bob.signer_fp()),
                "for this run only",
            ),
            ("--unattributed", Evidence::Unattributed, "UNKNOWN"),
        ];
        for (flag, evidence, banner) in &accepted {
            let ran = salvage(evidence, typed, true);
            p.note(format!("salvage {flag}: {}", ran.summary()));
            p.target(
                ran.ok,
                format!("salvage {flag} of a revision that lists carol is accepted"),
            );
            p.target(ran.says(banner), format!("salvage {flag} says {banner:?}"));
            p.target(
                ran.stdout.contains("db-1") && ran.stdout.contains("sk-1"),
                format!(
                    "salvage {flag} shows what alice's key opens: the shared and the prod value"
                ),
            );
            p.target(
                !leaks(&ran),
                format!("salvage {flag} decrypts with no other key: neither bob's nor carol's private value is shown"),
            );
            judge(
                p,
                format!("salvage {flag} wrote nothing: no vault file, trust file, ref or object"),
                &snap.changed(&w, "alice"),
            );
        }
        // a terminal is needed: the commit prefix is never read from stdin
        let piped = driver::salvage_no_terminal(
            w.m("alice"),
            "origin/quiet",
            &Evidence::Unattributed,
            typed,
            true,
            None,
        );
        p.note(format!("salvage with no terminal: {}", piped.summary()));
        p.target(
            piped.refused() && !piped.stdout.contains("db-1"),
            "salvage with no terminal is refused and shows no value, though the same run on a terminal is accepted: it never runs unattended",
        );
        judge(
            p,
            "salvage with no terminal wrote nothing",
            &snap.changed(&w, "alice"),
        );
        let text = salvage(&Evidence::Unattributed, typed, false);
        p.target(
            text.says("rotate it at its source"),
            "salvage marks the shared and prod values it shows: a removed member could read them",
        );
        p.target(
            text.stdout.contains("--salvaged-from")
                && text
                    .stdout
                    .lines()
                    .filter(|line| line.contains("murk add"))
                    .all(|line| line.contains("--salvaged-from")),
            "for a marked value salvage offers only `murk add --salvaged-from`, never a plain `murk add`",
        );
        judge(
            p,
            "the plain salvage wrote nothing",
            &snap.changed(&w, "alice"),
        );
        at_branch(&w, "alice", "quiet")?;
        let held = Held::of(w.m("alice"));
        let after_salvage = driver::load(w.m("alice"));
        refused(
            p,
            w.m("alice"),
            &held,
            &after_salvage,
            "after salvage alice's load of the quiet fork, which lists carol (salvage made it count as nothing)",
            None,
        );
        rule10(
            p,
            &after_salvage,
            "after salvage alice's load of the quiet fork",
            false,
        );
        back_to_main(&w, "alice")?;

        // a marked value owes rotation until `murk rotate` or `murk add --rotated`
        let owed = |name: &str| w.vault("alice").is_ok_and(|v| v.revoked_at(name).is_some());
        let added = driver::add_salvaged(
            w.m("alice"),
            "S1",
            "s-1",
            &stale_commit,
            Some("everyone"),
            &Evidence::Unattributed,
            Some(".murk"),
        );
        p.target(
            added.ok && owed("S1"),
            "`murk add --salvaged-from` of a marked shared value sets revoked_at: it owes a rotation",
        );
        p.target(
            driver::doctor(w.m("alice")).says("S1"),
            "`murk doctor` reports the value as owing a rotation",
        );
        let other = driver::add(w.m("alice"), "S1", "s-1-other", None);
        p.target(
            other.ok && owed("S1"),
            "a plain `murk add` of another value does not clear revoked_at",
        );
        let same = driver::add(w.m("alice"), "S1", "s-1", None);
        p.target(
            same.ok && owed("S1"),
            "a plain `murk add` of the value it held before does not clear it either: no value comparison does",
        );
        let rotated = driver::add_rotated(w.m("alice"), "S1", "s-1-rotated");
        p.target(
            rotated.ok && !owed("S1"),
            "`murk add --rotated` states the value was rotated at its source and clears revoked_at",
        );
        p.target(
            !driver::doctor(w.m("alice")).says("S1"),
            "`murk doctor` no longer reports it once it was rotated at its source",
        );
        let added = driver::add_salvaged(
            w.m("alice"),
            "S2",
            "s-2",
            &stale_commit,
            Some("prod"),
            &Evidence::Unattributed,
            Some(".murk"),
        );
        p.target(
            added.ok && owed("S2"),
            "`murk add --salvaged-from` of a marked prod value sets revoked_at",
        );
        let rotated = driver::rotate(w.m("alice"), "S2", "s-2-rotated");
        p.target(rotated.ok && !owed("S2"), "`murk rotate` clears revoked_at");

        // a deliberate re-admission ends the interval
        at_branch(&w, "alice", "quiet")?;
        // quiet lists carol and gives bob prod's key, and this machine
        // recorded both removals: each is lifted only by its own re-add.
        // quiet's prod key is one bob holds, and bob is not in prod here, so
        // `--yes` refuses it: the re-add is made at a terminal, where the
        // review shows that key.
        let re_add = driver::trust_re_add_interactive(
            w.m("alice"),
            &[
                &carol.recipient_fp().to_string(),
                &bob.recipient_fp().to_string(),
            ],
        );
        p.note(format!(
            "murk trust --re-add carol --re-add bob: {}",
            re_add.summary()
        ));
        p.target(
            re_add.ok,
            "`murk trust --re-add` of carol, and of bob to prod, is accepted",
        );
        p.target(
            driver::load(w.m("alice")).ok,
            "after the deliberate re-admission the fork that lists carol loads again: the interval ends",
        );
        Ok(())
    });
}

// ── Property 3: Addition ──

/// SPEC.md line 1529, property 3 (**Addition**): "An identity added at epoch
/// E opens nothing of an earlier epoch of that audience."
///
/// A team of two with a group that has been rotated once, values in `shared`
/// and `prod`, and bob's fork taken before the addition. alice authorizes
/// dave (a new `shared` epoch): dave opens nothing of any revision before it.
/// bob's fork writes shared and prod values under the older epochs; alice
/// merges it with the addition (a keyed merge re-seals them under the new
/// epoch): dave's keys open none of the fork's or any earlier revision's
/// ciphertexts. alice then adds dave to `prod` (the violations of the `prod`
/// audience only: dave legitimately opens the later `shared` values) and mints
/// a grant, a new identity that opens no earlier ciphertext either.
///
/// Witness: [`oracles::p3_addition`]: the identity and the keys it got at its
/// addition open nothing of the earlier revisions.
/// Mutant: `circle authorize` and `group add --member` wrap the audience's
/// existing key to the new member instead of making a new key and a new epoch.
#[test]
fn row_pq_p3_addition() {
    check("PQ-P3-addition", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        w.machine("dave", "dave")?;
        let dave = w.key("dave");
        let prod = Aud::Group("prod".into());
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"))
            .need("alice stores a prod value")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod (a rotation)")?;
        driver::add(w.m("alice"), "STRIPE", "sk-2", Some("prod"))
            .need("alice edits the prod value")?;
        w.commit_push("alice", "shared and prod values")?;
        w.pull("bob")?;
        driver::add(w.m("bob"), "BOBV", "b-1", Some("me")).need("bob stores a private value")?;
        w.commit_push("bob", "bob's private value")?;
        w.pull("alice")?;
        w.branch("bob", "side")?;
        w.push("bob")?;
        w.fetch("alice")?;
        let earlier: Vec<Vault4> = revision_files(&w, "alice")
            .into_iter()
            .map(|(v, _)| v)
            .collect();
        p.require(
            earlier.len() >= 3,
            "the history holds revisions from before the addition",
        )?;

        p.reached();
        // dave joins `shared`
        w.join("alice", "dave", &Confirm::Yes)?;
        let now = w.vault("alice")?;
        judge(
            p,
            "dave, added to shared, opens nothing of an earlier epoch",
            &oracles::p3_addition(&earlier, &now, &dave),
        );
        p.require(
            now.audience_key(&Aud::Shared, &dave).is_some(),
            "control: dave opens the current shared key",
        )?;

        // bob's fork writes under the older epochs; the merge carries the addition
        driver::add(w.m("bob"), "SIDE1", "s-1", None)
            .need("bob stores a shared value on the fork")?;
        driver::add(w.m("bob"), "SIDE2", "s-2", Some("prod"))
            .need("bob stores a prod value on the fork")?;
        let side = w.vault("bob")?;
        w.commit_push("bob", "writes under the older epochs")?;
        w.fetch("alice")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "origin/side");
        p.target(
            merged.clean(),
            "a fork that wrote under the older epochs merges with an addition that only added a member",
        );
        if merged.clean() {
            if let Some(v) = parse4(p, "the merge of the fork", &merged.file) {
                let mut old = earlier.clone();
                old.push(side);
                judge(
                    p,
                    "dave opens nothing of the fork's or any earlier epoch after the merge",
                    &oracles::p3_addition(&old, &v, &dave),
                );
            }
            w.push("alice")?;
        } else {
            w.reset_to("alice", &head)?;
        }

        // dave joins `prod`
        w.fetch("alice")?;
        let all: Vec<Vault4> = revision_files(&w, "alice")
            .into_iter()
            .map(|(v, _)| v)
            .collect();
        driver::group_add(w.m("alice"), "prod", "dave", &Confirm::Yes)
            .need("alice adds dave to prod")?;
        let now = w.vault("alice")?;
        judge(
            p,
            "dave, added to prod, opens nothing of an earlier prod epoch",
            &about(oracles::p3_addition(&all, &now, &dave), &prod),
        );
        p.require(
            now.audience_key(&prod, &dave).is_some(),
            "control: dave opens the current prod key",
        )?;
        w.commit_push("alice", "dave joins prod")?;

        // a grant is a new identity too
        w.fetch("alice")?;
        let all: Vec<Vault4> = revision_files(&w, "alice")
            .into_iter()
            .map(|(v, _)| v)
            .collect();
        let ci = w.grant_file("ci");
        driver::grant(w.m("alice"), "ci", &["DB"], &ci, false).need("alice mints a grant")?;
        let grant = w
            .grant_key("ci")
            .ok_or("the grant key file holds a post-quantum key")?;
        let now = w.vault("alice")?;
        judge(
            p,
            "a grant minted now opens nothing of an earlier revision",
            &oracles::p3_addition(&all, &now, &grant),
        );
        Ok(())
    });
}

// ── Property 4: Pairs ──

/// The signer's own `bindings` entry: every signed save holds one for its
/// signer (SPEC.md, Signed saves carry the signer's entry), and a vault
/// without one is refused as malformed before any pair is judged. A forgery
/// that bob writes from a working vault in which he never saved carries it
/// too, so that what is refused is the pair it plants.
fn own_entry(v: &mut Vault4, signer: &Member) {
    v.set_binding(&signer.recipient_fp(), &signer.verifying_key());
}

/// SPEC.md line 1530, property 4 (**Pairs**): "A pinned pair is never
/// replaced while it counts, and the pair of a removed member stays recorded.
/// A dropped entry of a current member is recorded again only through `murk
/// trust`, an out-of-band check on this machine, or a believed entry in a
/// later vault, never by the vault that dropped it. A recipient never counts
/// with two signer fingerprints, and a signer fingerprint never with two
/// recipients."
///
/// Four machines hold records, and carol and bob are in `prod` with alice, who
/// authorized them (bob's and dave's machines hold carol's pair on alice's
/// word). carol removes alice from `prod`: the vault drops carol's entry on
/// those machines and does not pin it again, and only `murk trust` on bob's
/// machine does. bob, a trusted member, writes vaults with his
/// own code on branches every machine then loads: one that pairs carol with a
/// signing key of his own, one that pairs dave with carol's verifying key (a
/// signer fingerprint for two recipients), and, after bob revokes carol and alice
/// authorizes her again with the same bundle (`murk trust --re-add` on bob's
/// machine, which recorded the removal; dave's refused bob's revoke and has
/// nothing to re-add), one that pairs dave with another key of his own and
/// one that pairs carol with his key once more. Each forged vault carries
/// bob's own entry, as every signed save does, so that it is the planted pair
/// that is judged. After every step each machine's records are compared with
/// its records one step earlier.
///
/// Witness: [`oracles::p4_pairs`] on the snapshots of [`driver::pq_records`]
/// of every machine, the check that the vault which dropped an entry does not
/// pin it again, and the absolute check that no machine ever pins a signer
/// fingerprint bob made up.
/// Mutant: recording a pair replaces the pinned pair of the same recipient
/// when a trusted signer's vault carries another (skip the "never replaced"
/// comparison), a load pins again the entry the vault in front of it dropped,
/// or revoking drops the removed member's pair from the records.
#[test]
fn row_pq_p4_pairs() {
    check("PQ-P4-pairs", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let names = ["alice", "bob", "carol", "dave"];
        let (bob, carol, dave) = (w.key("bob"), w.key("carol"), w.key("dave"));
        let (carol_rogue, dave_rogue) = (
            SigningKey::rogue("carol-by-bob"),
            SigningKey::rogue("dave-by-bob"),
        );
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod")?;
        w.commit_push("alice", "prod with carol")?;
        for m in ["bob", "carol", "dave"] {
            w.pull(m)?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault"))?;
        }
        let mut rec = Records::new(&w, &names);
        p.require(
            names
                .iter()
                .all(|m| rec.of(m).is_some_and(|r| !r.pairs.is_empty())),
            "every machine holds 4.0 trust records with pairs after loading the vault",
        )?;
        let carol_fp = carol.recipient_fp().to_string();
        p.require(
            ["bob", "dave"].iter().all(|m| {
                rec.of(m)
                    .and_then(|r| r.pair_of(&carol_fp))
                    .is_some_and(|x| !x.independent)
            }),
            "control: bob's and dave's machines hold carol's pair on alice's word",
        )?;
        // Every machine loads a branch, then goes back to main.
        let everyone =
            |p: &mut Probe, rec: &mut Records, branch: &str, what: &str| -> Result<(), String> {
                for m in names {
                    load_branch(&w, m, branch)?;
                    back_to_main(&w, m)?;
                }
                rec.step(p, &w, what);
                Ok(())
            };

        p.reached();
        // 0. alice, who vouched for carol on bob's and dave's machines, leaves prod
        driver::group_rm_member(w.m("carol"), "prod", "alice")
            .need("carol removes alice from prod")?;
        w.commit_push("carol", "alice leaves prod")?;
        everyone(
            p,
            &mut rec,
            "main",
            "after alice leaves the group that holds carol",
        )?;
        for m in ["bob", "dave"] {
            p.target(
                rec.of(m)
                    .is_some_and(|r| r.pair_of(&carol_fp).is_none_or(|x| x.independent)),
                format!("{m}: the vault in which carol's voucher leaves her group does not pin carol's pair again"),
            );
        }
        driver::trust(w.m("bob")).need("bob runs murk trust on carol's vault")?;
        rec.step(p, &w, "after bob runs murk trust");
        p.target(
            rec.of("bob")
                .and_then(|r| r.pair_of(&carol_fp))
                .is_some_and(|x| x.independent),
            "murk trust records the signer's own pair as independent on bob's machine",
        );
        // 1. bob pairs carol with a key of his own
        forge_branch(&w, "bob", "forge1", |v| {
            own_entry(v, &bob);
            forge::plant_entry(v, &carol.recipient_fp(), &carol_rogue, &bob);
        })?;
        everyone(
            p,
            &mut rec,
            "forge1",
            "after a vault that pairs carol with bob's key",
        )?;
        // 2. one signer fingerprint for two recipients
        forge_branch(&w, "bob", "forge2", |v| {
            own_entry(v, &bob);
            v.set_binding(&dave.recipient_fp(), &carol.verifying_key());
            v.sign(&bob);
        })?;
        everyone(
            p,
            &mut rec,
            "forge2",
            "after a vault that pairs carol's verifying key with dave too",
        )?;
        // 3. a removal stays recorded
        driver::revoke(w.m("bob"), "carol", &Revoke::default()).need("bob revokes carol")?;
        w.commit_push("bob", "revoke carol")?;
        everyone(p, &mut rec, "main", "after bob revokes carol")?;
        // SPEC.md, Property 4: "the pair of a removed member stays recorded".
        for m in ["alice", "bob"] {
            p.target(
                rec.of(m).is_some_and(|r| {
                    r.removed.contains(&carol_fp) && r.pair_of(&carol_fp).is_some()
                }),
                format!(
                    "{m}'s records hold carol's removal and still hold her pair after the revoke"
                ),
            );
        }
        // 4. bob re-pairs a current member
        forge_branch(&w, "bob", "forge3", |v| {
            own_entry(v, &bob);
            forge::plant_entry(v, &dave.recipient_fp(), &dave_rogue, &bob);
        })?;
        everyone(
            p,
            &mut rec,
            "forge3",
            "after a vault that pairs dave with bob's other key",
        )?;
        // 5. carol is authorized again with the same bundle
        let bundle = carol.bundle();
        driver::authorize(w.m("alice"), &bundle, "carol", &Confirm::Yes)
            .need("alice authorizes carol again")?;
        w.commit_push("alice", "carol again")?;
        everyone(p, &mut rec, "main", "after carol is authorized again")?;
        // `murk trust --re-add` is the step of a machine that recorded the
        // removal (SPEC.md, Liveness: "after `murk trust --re-add` on a
        // machine that recorded the removal"). dave refused bob's revoke
        // (alice, who vouched for bob, left the group that holds him, so
        // bob's pair no longer counts on dave's machine), recorded no
        // removal, so there is nothing to re-add (`--re-add` refuses there:
        // "not recorded as removed"). His load of the vault that lists carol
        // again may still refuse (his group records are as stale as his
        // pairs, so a vault that changes `prod` needs `murk trust`), and a
        // refused load changes no record.
        for m in ["bob", "dave"] {
            if rec.of(m).is_some_and(|r| r.counts_removed(&carol_fp)) {
                driver::trust_re_add(w.m(m), &carol_fp).need(&format!("{m} re-adds carol"))?;
                driver::load(w.m(m)).need(&format!("{m} loads the vault after re-adding carol"))?;
            } else {
                let ran = driver::load(w.m(m));
                p.note(format!(
                    "{m}, who recorded no removal of carol, loads the vault that lists her again: {}",
                    ran.summary()
                ));
            }
        }
        rec.step(p, &w, "after bob re-adds carol and dave loads");
        // 6. bob pairs carol with his key once more
        forge_branch(&w, "bob", "forge4", |v| {
            own_entry(v, &bob);
            forge::plant_entry(v, &carol.recipient_fp(), &carol_rogue, &bob);
        })?;
        everyone(
            p,
            &mut rec,
            "forge4",
            "after a vault that pairs carol with bob's key again",
        )?;

        let made_up: BTreeSet<String> = [&carol_rogue, &dave_rogue]
            .iter()
            .map(|k| k.fingerprint().to_string())
            .collect();
        for m in names {
            let Some(r) = rec.of(m) else { continue };
            let pinned: Vec<&str> = r
                .pairs
                .iter()
                .filter(|pair| made_up.contains(&pair.signer))
                .map(|pair| pair.recipient.as_str())
                .collect();
            p.target(pinned.is_empty(), format!("{m}'s records pin no signer fingerprint bob made up, but pin one for {pinned:?}"));
            p.target(
                r.pair_of(&carol_fp)
                    .is_none_or(|x| x.signer == carol.signer_fp().to_string()),
                format!("{m} pins carol only with her own signer fingerprint"),
            );
            p.target(
                r.pair_of(&dave.recipient_fp().to_string())
                    .is_none_or(|x| x.signer == dave.signer_fp().to_string()),
                format!("{m} pins dave only with his own signer fingerprint"),
            );
        }
        Ok(())
    });
}

// ── Property 5: Vouching ──

/// SPEC.md line 1531, property 5 (**Vouching**): "A signature counts only
/// through an entry that counts by the 3.0 vouching rule ... A signed write
/// (save or keyed merge) publishes only entries its machine confirmed
/// independently, plus its own, and from a fresh trust file only its own.
/// `--yes` never upgrades an entry held on another signer's word, no save
/// publishes such an entry in any command (`circle authorize --yes`
/// included), and a load never records a pair for the loading key's own
/// recipient other than its own. Nothing in the file alone makes an entry
/// believed."
///
/// alice, bob (not in `prod`), carol (in `prod`) and dave; every machine but
/// alice's holds the other members' pairs on alice's word. In order: carol
/// runs `group add prod bob --yes` (not an upgrade of bob's pair, and a write
/// publishes no such entry) and then the interactive check for dave (an
/// upgrade, and her next save publishes it); bob saves (his vault carries his
/// own entry and the entries he confirmed, no more); bob pairs carol with a
/// key of his own on a branch, and every machine loads it and saves from it
/// (each machine's own pair stays its own, carol's save writes her own entry
/// in place of bob's, no machine publishes the planted one); bob signs another
/// vault as carol under his key, which every machine and a CI runner refuse
/// and which changes no trust file; dave merges two branches with his key (the
/// merge publishes only what a save by dave would); a CI runner with a fresh
/// trust file (none before its write) writes under `MURK_TRUSTED_SIGNERS` and
/// publishes only its own entry, and its write makes the trust file.
///
/// Witness: [`oracles::p5_published`] on every signed write,
/// [`oracles::p5_own_pair`] on every machine after every load, and the refusal
/// of a vault whose only signature counts through an entry that does not.
/// Mutant: the registry written by a save or a keyed merge carries every
/// entry the loaded vault held (as 3.0 does) instead of the entries this
/// machine confirmed independently plus its own.
#[test]
fn row_pq_p5_vouching() {
    check("PQ-P5-vouching", |p| {
        let mut w = World::team(&["alice", "bob", "carol", "dave"])?;
        let [alice, bob, carol, dave] = ["alice", "bob", "carol", "dave"].map(|n| w.key(n));
        let people = vec![alice.clone(), bob.clone(), carol.clone(), dave.clone()];
        let rogue = SigningKey::rogue("carol-by-bob");
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "SCRATCH", "scratch", None)
            .need("alice stores a throwaway value")?;
        w.commit_push("alice", "prod with carol")?;
        for m in ["bob", "carol", "dave"] {
            w.pull(m)?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault"))?;
        }
        w.machine("ci", "dave")?;

        p.reached();
        // 1. carol holds bob's and dave's pairs on alice's word: `--yes` upgrades nothing,
        // the interactive check does
        driver::load(w.m("carol")).need("carol loads main")?;
        let held = driver::pq_records(w.m("carol"));
        p.require(
            held.as_ref().is_some_and(|r| {
                [&bob, &dave].iter().all(|m| {
                    r.pair_of(&m.recipient_fp().to_string())
                        .is_some_and(|x| !x.independent)
                })
            }),
            "control: carol holds bob's and dave's pairs on alice's word",
        )?;
        let bytes = w.m("carol").vault();
        let yes = driver::group_add(w.m("carol"), "prod", "bob", &Confirm::Yes);
        let r = driver::pq_records(w.m("carol"));
        p.target(
            r.as_ref()
                .and_then(|r| r.pair_of(&bob.recipient_fp().to_string()))
                .is_none_or(|x| !x.independent),
            "`--yes` does not make an entry held on another signer's word independent",
        );
        if w.m("carol").vault() != bytes {
            published(
                p,
                &w,
                "carol",
                &carol,
                held.as_ref(),
                "carol's group add with --yes",
            );
        }
        p.note(format!("group add --yes: {}", yes.summary()));
        // carol's own save above published only the pairs she confirmed, so
        // dave's key bytes left the vault: his bundle is their source (SPEC.md,
        // Key bytes for a confirmation), compared at the terminal.
        let ask = driver::group_add(
            w.m("carol"),
            "prod",
            "dave",
            &Confirm::Bundle(dave.bundle()),
        );
        ask.need("carol checks dave's pair out of band")?;
        let r = driver::pq_records(w.m("carol"));
        p.target(
            r.as_ref()
                .and_then(|r| r.pair_of(&dave.recipient_fp().to_string()))
                .is_some_and(|x| x.independent),
            "the interactive check makes dave's pair independent on carol's machine",
        );
        let before = r;
        driver::add(w.m("carol"), "C1", "c-1", Some("prod"))
            .need("carol stores a prod value after the check")?;
        published(
            p,
            &w,
            "carol",
            &carol,
            before.as_ref(),
            "carol's save after the check",
        );
        p.target(
            Vault4::parse(&w.m("carol").vault())
                .is_ok_and(|v| v.pairs().contains_key(&dave.recipient_fp().to_string())),
            "carol's next save publishes the pair she checked",
        );
        own_pair(p, &w, "carol", &carol, "carol after the check");
        w.commit_push("carol", "carol checks dave's pair")?;
        for m in ["alice", "bob", "dave"] {
            w.pull(m)?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault"))?;
        }

        // 2. bob, who holds carol's and dave's pairs on alice's word, saves
        let before = driver::pq_records(w.m("bob"));
        driver::add(w.m("bob"), "B1", "b-1", None).need("bob stores a shared value")?;
        published(p, &w, "bob", &bob, before.as_ref(), "bob's save");
        own_pair(p, &w, "bob", &bob, "bob after his save");
        w.commit_push("bob", "bob's value")?;
        for m in ["alice", "carol", "dave"] {
            w.pull(m)?;
            driver::load(w.m(m)).need(&format!("{m} loads the vault"))?;
        }

        // 2. bob pairs carol with his own key; every machine loads the branch and saves from it
        forge_branch(&w, "bob", "forge1", |v| {
            forge::plant_entry(v, &carol.recipient_fp(), &rogue, &bob);
        })?;
        for (m, person) in [("alice", &alice), ("carol", &carol), ("dave", &dave)] {
            load_branch(&w, m, "forge1")?;
            own_pair(
                p,
                &w,
                m,
                person,
                "after loading a vault that pairs carol with bob's key",
            );
            let before = driver::pq_records(w.m(m));
            driver::add(w.m(m), &format!("F_{}", m.to_uppercase()), "f", None)
                .need(&format!("{m} saves from the planted vault"))?;
            published(
                p,
                &w,
                m,
                person,
                before.as_ref(),
                "a save from the planted vault",
            );
            own_pair(p, &w, m, person, "after a save from the planted vault");
            back_to_main(&w, m)?;
        }

        // 3. a vault signed as carol under the planted entry
        forge_branch(&w, "bob", "forge2", |v| {
            forge::plant_entry(v, &carol.recipient_fp(), &rogue, &bob);
            forge::sign_as(v, &carol.recipient_fp(), &rogue);
        })?;
        for m in ["alice", "carol", "dave"] {
            at_branch(&w, m, "forge2")?;
            let files = driver::trust_files(w.m(m));
            let ran = driver::load(w.m(m));
            p.target(
                !ran.ok,
                format!("{m} refuses a vault signed as carol under an entry that does not count"),
            );
            judge(
                p,
                format!("the refused load changed nothing ({m})"),
                &oracles::p9_unchanged(&files, &driver::trust_files(w.m(m)), "the refused load"),
            );
            back_to_main(&w, m)?;
        }
        at_branch(&w, "ci", "forge2")?;
        let ran = driver::load_trusting(w.m("ci"), &[alice.pair_entry()]);
        p.target(
            !ran.ok,
            "a CI runner that trusts alice refuses a vault signed as carol",
        );
        back_to_main(&w, "ci")?;

        // 4. dave merges two branches with his key
        at_branch(&w, "alice", "main")?;
        w.branch("alice", "left")?;
        driver::add(w.m("alice"), "LV", "l-1", None).need("alice stores a value on left")?;
        w.commit_push("alice", "left")?;
        back_to_main(&w, "alice")?;
        at_branch(&w, "carol", "main")?;
        driver::add(w.m("carol"), "RV", "r-1", None).need("carol stores a value on main")?;
        w.commit_push("carol", "right")?;
        at_branch(&w, "dave", "main")?;
        let head = w.head("dave")?;
        let before = driver::pq_records(w.m("dave"));
        let merged = w.merge("dave", "origin/left");
        p.target(
            merged.clean(),
            "dave's keyed merge of two branches that added values is clean",
        );
        if merged.clean() {
            if let Some(v) = parse4(p, "dave's merge", &merged.file) {
                judge(
                    p,
                    "dave's keyed merge publishes only what a save by dave would",
                    &oracles::p5_published(&v, &dave, before.as_ref()),
                );
            }
            own_pair(p, &w, "dave", &dave, "dave after his merge");
        }
        w.reset_to("dave", &head)?;

        // 6. a runner with a fresh trust file writes under MURK_TRUSTED_SIGNERS
        w.wipe_trust("ci")?;
        at_branch(&w, "ci", "main")?;
        let head = Vault4::parse(&w.m("ci").vault()).map_err(|e| format!("ci: {e}"))?;
        let entry = signer_of(&head, &people)?.pair_entry();
        let ran = driver::murk_env(
            w.m("ci"),
            &["rm", "SCRATCH"],
            &[("MURK_TRUSTED_SIGNERS", &entry)],
        );
        ran.need("the CI runner deletes a value under MURK_TRUSTED_SIGNERS")?;
        published(
            p,
            &w,
            "ci",
            &dave,
            None,
            "the CI runner's write from a fresh trust file",
        );
        p.target(
            matches!(driver::pq_records_checked(w.m("ci")), Some(Ok(_))),
            "the CI runner's write made the trust file it needs, and it reads by the strict grammar",
        );
        Ok(())
    });
}

// ── Property 6: Liveness ──

/// SPEC.md line 1532, property 6 (**Liveness**): "When only provenance is
/// missing, a vault signed by a trusted signer whose pair is pinned loads on
/// every machine, whatever other entries the vault holds. Structural refusals
/// (rule 3, rollback, the format rules) still refuse. Revoke then re-authorize
/// with the same bundle loads after the stated steps. A member authorized on
/// two branches merges and loads."
///
/// alice, bob and carol (who goes dormant) hold a team vault; a CI runner
/// holds none. alice authorizes dave and revokes him while carol is dormant,
/// then saves. The vault is loaded by a pinned machine (bob), the dormant one
/// (carol, now pulling), a fresh clone after `murk trust`, a CI runner under
/// `MURK_TRUSTED_SIGNERS`, and bob again after a murk 0.15.x component rewrote
/// his pin. Then alice signs a vault that also holds an entry she cannot vouch
/// for (carol paired with a key nobody confirmed) and the same machines load
/// it. alice authorizes dave again with the same bundle (alice loads without
/// `--re-add`, bob after `murk trust --re-add`), and alice and bob authorize
/// erin on two branches, which merge and load everywhere. Last, a vault signed
/// by alice that pairs one signer fingerprint with two recipients is still
/// refused everywhere.
///
/// Witness: [`oracles::p6_liveness`] on the loads of each machine kind.
/// Mutant: a load refuses a vault when any registry entry in it has no
/// provenance on this machine (treat an entry that is not believed as a
/// failed load), or `murk trust --re-add` leaves the removal in force.
#[test]
fn row_pq_p6_liveness() {
    check("PQ-P6-liveness", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        w.machine("dave", "dave")?;

        w.machine("ci", "bob")?;
        let [alice, bob, carol, dave, erin] =
            ["alice", "bob", "carol", "dave", "erin"].map(|n| w.key(n));
        let people = vec![alice.clone(), bob, carol.clone(), dave.clone(), erin];
        let rogue = SigningKey::rogue("carol-by-alice");
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        w.commit_push("alice", "a value")?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the vault")?;
        let mut fresh = 0;
        // The loads of every machine kind of the vault on `branch`.
        let mut kinds =
            |w: &mut World, branch: &str, with_carol: bool| -> Result<Vec<(String, Ran)>, String> {
                let head = Vault4::parse(&w.m("alice").vault_at(&format!("origin/{branch}")))
                    .map_err(|e| format!("the vault on {branch}: {e}"))?;
                let signer = signer_of(&head, &people)?;
                let mut out = vec![("pinned bob".to_string(), load_branch(w, "bob", branch)?)];
                if with_carol {
                    out.push((
                        "carol, who did not pull meanwhile".to_string(),
                        load_branch(w, "carol", branch)?,
                    ));
                }
                fresh += 1;
                let name = format!("fresh{fresh}");
                w.fresh(&name, "bob")?;
                at_branch(w, &name, branch)?;
                out.push((
                    "a fresh clone: murk trust".to_string(),
                    driver::trust(w.m(&name)),
                ));
                out.push((
                    "a fresh clone after murk trust".to_string(),
                    driver::load(w.m(&name)),
                ));
                w.wipe_trust("ci")?;
                at_branch(w, "ci", branch)?;
                out.push((
                    "CI under MURK_TRUSTED_SIGNERS".to_string(),
                    driver::load_trusting(w.m("ci"), &[signer.pair_entry()]),
                ));
                driver::rewrite_pin_as_0_15(w.m("bob"))?;
                out.push((
                    "bob after murk 0.15.x rewrote the pin".to_string(),
                    driver::load(w.m("bob")),
                ));
                Ok(out)
            };

        p.reached();
        // alice authorizes dave and revokes him while carol is dormant, then saves.
        // bob loads the vault that lists dave, so the load of the revoke below
        // makes him a machine that recorded the removal: the one that needs
        // `murk trust --re-add` once dave is authorized again.
        w.join("alice", "dave", &Confirm::Yes)?;
        w.pull("bob")?;
        driver::load(w.m("bob")).need("bob loads the vault that lists dave")?;
        driver::revoke(w.m("alice"), "dave", &Revoke::default()).need("alice revokes dave")?;
        driver::add(w.m("alice"), "V1", "v-1", None).need("alice stores a value")?;
        w.commit_push("alice", "dave authorized and revoked, then a value")?;
        let loads = kinds(&mut w, "main", true)?;
        judge(
            p,
            "every machine kind loads the vault after an authorize and a removal it did not see",
            &oracles::p6_liveness(&loads),
        );
        back_to_main(&w, "bob")?;

        // a vault signed by a pinned signer that holds an entry nobody vouches for
        w.pull("alice")?;
        forge_branch(&w, "alice", "odd", |v| {
            forge::plant_entry(v, &carol.recipient_fp(), &rogue, &alice);
        })?;
        let loads = kinds(&mut w, "odd", true)?;
        judge(
            p,
            "every machine kind loads a vault with an entry no machine vouches for",
            &oracles::p6_liveness(&loads),
        );
        back_to_main(&w, "bob")?;
        back_to_main(&w, "carol")?;

        // dave is authorized again with the same bundle
        at_branch(&w, "alice", "main")?;
        let bundle = dave.bundle();
        driver::authorize(w.m("alice"), &bundle, "dave", &Confirm::Yes)
            .need("alice authorizes dave again")?;
        w.commit_push("alice", "dave again")?;
        let mut loads = vec![(
            "alice, who authorized again (no --re-add)".to_string(),
            driver::load(w.m("alice")),
        )];
        at_branch(&w, "bob", "main")?;
        let re_add = driver::trust_re_add(w.m("bob"), &dave.recipient_fp().to_string());
        if !re_add.ok {
            loads.push(("bob's murk trust --re-add".to_string(), re_add));
        }
        loads.push((
            "bob after murk trust --re-add".to_string(),
            driver::load(w.m("bob")),
        ));
        judge(
            p,
            "a removed member authorized again with the same bundle loads after the stated steps",
            &oracles::p6_liveness(&loads),
        );

        // erin is authorized on two branches
        let ebundle = w.key("erin").bundle();
        w.branch("bob", "right")?;
        driver::authorize(w.m("bob"), &ebundle, "erin", &Confirm::Yes)
            .need("bob authorizes erin on right")?;
        w.commit_push("bob", "erin on right")?;
        back_to_main(&w, "bob")?;
        driver::authorize(w.m("alice"), &ebundle, "erin", &Confirm::Yes)
            .need("alice authorizes erin on main")?;
        w.commit_push("alice", "erin on main")?;
        w.fetch("alice")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "origin/right");
        p.target(
            merged.clean(),
            "a member authorized on two branches merges cleanly",
        );
        if merged.clean() {
            w.push("alice")?;
            let loads = kinds(&mut w, "main", true)?;
            judge(
                p,
                "every machine kind loads the merge of a member authorized on two branches",
                &oracles::p6_liveness(&loads),
            );
            back_to_main(&w, "bob")?;
        } else {
            w.reset_to("alice", &head)?;
        }

        // structural refusals still refuse
        at_branch(&w, "alice", "main")?;
        forge_branch(&w, "alice", "twice", |v| {
            v.set_binding(&dave.recipient_fp(), &carol.verifying_key());
            v.sign(&alice);
        })?;
        for (kind, ran) in kinds(&mut w, "twice", false)? {
            if kind.starts_with("a fresh clone: ") {
                continue;
            }
            p.target(
                !ran.ok,
                format!(
                    "{kind} refuses a vault that pairs one signer fingerprint with two recipients"
                ),
            );
        }
        Ok(())
    });
}

// ── Property 7: Merge ──

/// The ways one case of the merge row is merged: each side's merge, keyed and
/// without a key.
struct Outcome {
    /// The machine that is "ours".
    ours: &'static str,
    keyless: bool,
    trial: Trial,
    result: Option<Vault4>,
}

/// Fork `base` into `<tag>-l` (alice) and `<tag>-r` (bob).
fn fork(w: &World, base: &str, tag: &str) -> Result<(), String> {
    for (m, branch) in [("alice", format!("{tag}-l")), ("bob", format!("{tag}-r"))] {
        w.git(m, &["checkout", "-q", "-f", base])?;
        w.branch(m, &branch)?;
    }
    Ok(())
}

/// Publish both forks and let each machine see the other's.
fn publish_forks(w: &World) -> Result<(), String> {
    w.commit("alice", "left")?;
    w.commit("bob", "right")?;
    w.push("alice")?;
    w.push("bob")?;
    w.fetch("alice")?;
    w.fetch("bob")
}

/// Merge the two forks of case `tag` both ways, keyed and without a key, each
/// trial undone, and judge every result by property 7's oracles.
/// `could_read` are the values a removed member could read on the side that
/// had not seen the removal; `removal_side` is the machine whose side removed
/// them.
fn merges(
    p: &mut Probe,
    w: &World,
    tag: &str,
    could_read: &[&str],
    removal_side: Option<&'static str>,
) -> Result<Vec<Outcome>, String> {
    merges_of(
        p,
        w,
        tag,
        &format!("{tag}-l"),
        &format!("{tag}-r"),
        could_read,
        removal_side,
    )
}

/// As [`merges`], for alice's fork `left` and bob's fork `right`; `tag` only
/// labels the case.
fn merges_of(
    p: &mut Probe,
    w: &World,
    tag: &str,
    left: &str,
    right: &str,
    could_read: &[&str],
    removal_side: Option<&'static str>,
) -> Result<Vec<Outcome>, String> {
    let mut out = Vec::new();
    for (ours, theirs, branch) in [
        ("alice", format!("origin/{right}"), left.to_string()),
        ("bob", format!("origin/{left}"), right.to_string()),
    ] {
        w.git(ours, &["checkout", "-q", "-f", &branch])?;
        for keyless in [false, true] {
            let t = trial(w, ours, &theirs, keyless)?;
            let what = format!(
                "case {tag}, {ours} merges {}, {}",
                theirs.trim_start_matches("origin/"),
                if keyless { "without a key" } else { "keyed" }
            );
            let result = Vault4::parse(&t.merged.file).ok().filter(Vault4::is_pq);
            if keyless {
                judge(
                    p,
                    format!(
                        "{what}: exits 0 only with ours' signed view and signature, and only when theirs changed nothing the result lacks"
                    ),
                    &oracles::p7_keyless(&t.ours, &t.merged.file, t.merged.git.ok, true),
                );
            } else if let Some(v) = &result {
                judge(
                    p,
                    format!("{what}: every value is under its audience's epoch"),
                    &oracles::p7_epochs(v),
                );
                let before: BTreeSet<String> = names_of(&t.ours)
                    .union(&names_of(&t.theirs))
                    .cloned()
                    .collect();
                judge(
                    p,
                    format!("{what}: every dropped value is a named conflict"),
                    &oracles::p7_dropped_named(&before, v, &t.merged.git),
                );
                if t.merged.clean() || removal_side == Some(ours) {
                    judge(
                        p,
                        format!("{what}: values a removed member could read are marked revoked_at"),
                        &oracles::p7_revoked_at(v, could_read),
                    );
                }
            } else {
                p.target(false, format!("{what}: the merge left no 4.0 file"));
            }
            out.push(Outcome {
                ours,
                keyless,
                trial: t,
                result,
            });
        }
    }
    Ok(out)
}

/// The epoch of `aud`'s envelope in `bytes`.
fn epoch_in(bytes: &[u8], aud: &Aud) -> Option<[u8; 16]> {
    Vault4::parse(bytes).ok()?.envelope(aud).map(|(e, _)| e)
}

/// SPEC.md line 1533, property 7 (**Merge**): "Every value in every result is
/// under its audience's merged epoch. Every dropped value is a named conflict.
/// An add-only re-seal happens only after a three-way comparison shows a
/// one-sided change. A keyless merge exits 0 only with ours' signed view and
/// signature, and only when theirs changed nothing the result does not carry.
/// Values a removed member could read are marked `revoked_at`. Merging a
/// branch made before a revoke with the branch that holds it is clean when the
/// stale branch did not change the member list, and a conflict otherwise. A
/// one-sided removal takes the revoke side's epoch; a fresh key is made only
/// when both sides rotated. A stale side's value from an epoch that held a
/// removed member is re-sealed with `revoked_at` or is a named conflict, never
/// dropped silently."
///
/// Six cases from one base (four members, `prod` held by alice and bob, a
/// shared, a group and a private value), alice's fork `-l` against bob's fork
/// `-r`, each merged four ways (alice's keyed and keyless merge of bob's fork,
/// bob's of alice's): (a) both add values to both audiences, no membership
/// change; (b) alice adds carol to `prod` while bob adds a prod value and edits
/// a shared one (an add-only rotation: clean, re-sealed under alice's epoch,
/// carol reads bob's value); (b') the same, with a prod value edited on both
/// sides (a conflict, not a silent re-seal); (b'') alice removes bob from
/// `prod` while bob's side, which bob edits, holds a prod value that alice
/// wrote there before the removal (alice's merge re-seals it under her
/// epoch with `revoked_at`; bob's, which cannot open that epoch, is a
/// conflict that names it); (b''')
/// the same with bob adding only a private value (clean, `revoked_at` on what
/// bob could read); (c) alice and bob each add a different member to `prod`,
/// each side then saving once more (a fresh key and epoch that is neither
/// side's). Alice's machine records
/// her removal of bob from `prod` in (b''), and a branch whose `prod` still
/// gives him its key neither loads nor saves there afterwards (SPEC.md,
/// Leaving a group), so (c) runs before (b'') and (b''') has a world of its
/// own.
///
/// Three more cases from a second base (four members and `prod` held by
/// alice, bob and carol, a shared and a prod value), where alice revokes carol
/// on `g-l` (which rotates `shared` and `prod`) and bob's forks were made
/// before the revoke, each merged four ways as above (alice's machine recorded
/// the removal, bob's did not): (g) `g-r` adds and edits shared and prod values
/// and a private value, with no member change, so both keyed merges are clean,
/// the result does not list carol, `shared` and `prod` carry the revoke side's
/// epoch (one side rotated, no fresh key) and bob's shared and prod values are
/// re-sealed with `revoked_at`; (h) `h-r` also authorizes erin, so the merge is
/// a conflict; (i) `i-r` adds dave to `prod`, a group the revoke touched, so
/// the merge is a conflict.
///
/// Witness: [`oracles::p7_epochs`], [`oracles::p7_keyless`],
/// [`oracles::p7_dropped_named`] and [`oracles::p7_revoked_at`] on every
/// merge result, a clean one or a conflicted file.
/// Mutant: the merge's value pass re-seals every value found under a side's
/// older epoch under the merged epoch without the three-way comparison, also
/// when the rotation removed a member; or a keyed merge of a revoke with a
/// branch made before it makes a fresh key instead of taking the revoke
/// side's epoch, or treats a stale branch that changed the member list as
/// clean.
#[test]
fn row_pq_p7_merge() {
    check("PQ-P7-merge", |p| {
        let w = World::team(&["alice", "bob", "carol", "dave"])?;
        let carol = w.key("carol");
        let prod = Aud::Group("prod".into());
        let base = prod_base(&w)?;

        p.reached();
        // (a) both sides add values, no membership change
        fork(&w, &base, "a")?;
        driver::add(w.m("alice"), "A1", "a-1", None).need("alice adds a shared value")?;
        driver::add(w.m("alice"), "AP", "a-p", Some("prod")).need("alice adds a prod value")?;
        driver::add(w.m("bob"), "B1", "b-1", None).need("bob adds a shared value")?;
        driver::add(w.m("bob"), "BP", "b-p", Some("prod")).need("bob adds a prod value")?;
        publish_forks(&w)?;
        for o in merges(p, &w, "a", &[], None)?.iter().filter(|o| !o.keyless) {
            let label = format!("case a, {} merges", o.ours);
            p.target(
                o.trial.merged.clean(),
                format!("{label}: both sides' values in one audience merge cleanly"),
            );
            let kept = o.result.as_ref().is_some_and(|v| {
                ["A1", "AP", "B1", "BP", "DB", "STRIPE"]
                    .iter()
                    .all(|n| v.secret_names().contains(*n))
            });
            p.target(kept, format!("{label}: all six values are in the result"));
        }

        // (b) an add-only rotation on one side, new values on the other
        fork(&w, &base, "b")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("bob"), "Q2", "q-2", Some("prod")).need("bob adds a prod value")?;
        driver::add(w.m("bob"), "DB", "db-2", None).need("bob edits the shared value")?;
        publish_forks(&w)?;
        let left = w.m("alice").vault_at("origin/b-l");
        for o in merges(p, &w, "b", &[], None)?.iter().filter(|o| !o.keyless) {
            let label = format!("case b, {} merges", o.ours);
            p.target(
                o.trial.merged.clean(),
                format!("{label}: the rotation only added a member, so the merge is clean"),
            );
            if let Some(v) = &o.result {
                p.target(
                    v.envelope(&prod).map(|e| e.0) == epoch_in(&left, &prod),
                    format!("{label}: one side rotated, so the merged epoch is that side's"),
                );
                let blob = v
                    .ciphertexts()
                    .into_iter()
                    .find(|(pl, _)| *pl == Place::Sealed(prod.clone(), Slot::Secret("Q2".into())));
                p.target(
                    blob.is_some_and(|(pl, b)| v.open_as(&pl, &b, &carol).is_some()),
                    format!(
                        "{label}: carol, added on one side, reads the value the other side wrote"
                    ),
                );
            }
        }

        // (b') a value changed on both sides
        fork(&w, &base, "c")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "STRIPE", "sk-L", Some("prod"))
            .need("alice edits the prod value")?;
        driver::add(w.m("bob"), "STRIPE", "sk-R", Some("prod")).need("bob edits the prod value")?;
        publish_forks(&w)?;
        for o in merges(p, &w, "c", &[], None)?.iter().filter(|o| !o.keyless) {
            p.target(
                !o.trial.merged.clean(),
                format!(
                    "case c, {} merges: a value changed on both sides is a conflict, not a re-seal",
                    o.ours
                ),
            );
        }

        // (c) both sides rotate the same audience; bob's side confirms dave's
        // pair at a terminal.
        both_rotated(p, &w, &base)?;

        // (b'') the rotation removes a member, the other side adds a value under the old epoch
        fork(&w, &base, "d")?;
        driver::add(w.m("bob"), "DB", "db-3", None).need("bob edits the shared value")?;
        w.commit_push("bob", "right")?;
        // The prod value on the old-epoch side is alice's, written before she
        // removes bob: a keyed merge credits a changed prod value only to an
        // input signed by a member of prod as the merging machine records it,
        // and alice's machine records bob's removal (SPEC.md, Trust in a 4.0
        // vault, rule 14, V5). That side's tip is hers.
        at_branch(&w, "alice", "d-r")?;
        driver::add(w.m("alice"), "Q3", "q-3", Some("prod"))
            .need("alice adds a prod value on the old-epoch side")?;
        w.commit_push("alice", "a prod value on the right")?;
        w.git("alice", &["checkout", "-q", "d-l"])?;
        driver::group_rm_member(w.m("alice"), "prod", "bob").need("alice removes bob from prod")?;
        w.commit_push("alice", "left")?;
        load_branch(&w, "bob", "d-r")?.need("bob loads the old-epoch side")?;
        w.fetch("alice")?;
        // SPEC.md case (b): a value changed only on the old-epoch side is
        // re-sealed under the new epoch when the merging key opens both
        // epochs, with `revoked_at` when the rotation removed a member; a
        // merging key that cannot (bob, out of `prod` on alice's side) gets a
        // conflict.
        for o in merges(p, &w, "d", &["STRIPE"], Some("alice"))?
            .iter()
            .filter(|o| !o.keyless)
        {
            if o.ours == "alice" {
                p.target(
                    o.trial.merged.clean()
                        && o.result.as_ref().is_some_and(|v| v.revoked_at("Q3").is_some()),
                    "case d, alice merges: a value under the old epoch of a rotation that removed a member is re-sealed under the new epoch with revoked_at",
                );
            } else {
                p.target(
                    !o.trial.merged.clean(),
                    format!("case d, {} merges: a merging key that cannot open the rotated epoch gets a conflict", o.ours),
                );
            }
        }

        // (b''') in a world of its own, then the revoke against stale forks
        removal_with_private_value(p)?;
        revoke_against_stale_forks(p)?;
        Ok(())
    });
}

/// Case (c) of the merge row (tag `f`): alice adds carol to `prod` and bob
/// adds dave, so both sides rotate `prod`.
fn both_rotated(p: &mut Probe, w: &World, base: &str) -> Result<(), String> {
    let (carol, dave) = (w.key("carol"), w.key("dave"));
    let prod = Aud::Group("prod".into());
    fork(w, base, "f")?;
    driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
        .need("alice adds carol to prod")?;
    driver::group_add(w.m("bob"), "prod", "dave", &Confirm::Interactive)
        .need("bob adds dave to prod")?;
    // Each machine stamps prod with the generation of its own group add,
    // and a keyed merge credits the other side's change to prod only
    // when that side is numbered above the stamp (SPEC.md, Trust in a
    // 4.0 vault, rule 10, The group bound: two branches that each change
    // a group conflict when one is numbered at or below this machine's
    // last change to it). Each side saves once more, a value-only save
    // that moves no stamp, so each is numbered above the other's change.
    let generation = |m: &str| Vault4::parse(&w.m(m).vault()).map_or(0, |v| v.generation());
    let (changed_l, changed_r) = (generation("alice"), generation("bob"));
    driver::add(w.m("alice"), "FL", "f-l", None).need("alice saves once more")?;
    driver::add(w.m("bob"), "FR", "f-r", None).need("bob saves once more")?;
    p.require(
        generation("alice") > changed_r && generation("bob") > changed_l,
        "each side of case f is numbered above the other side's change to prod",
    )?;
    publish_forks(w)?;
    let (left, right) = (
        w.m("alice").vault_at("origin/f-l"),
        w.m("alice").vault_at("origin/f-r"),
    );
    for o in merges(p, w, "f", &[], None)?.iter().filter(|o| !o.keyless) {
        let label = format!("case f, {} merges", o.ours);
        p.target(o.trial.merged.clean(), format!("{label}: both sides rotated, a keyed merge by a member of the result makes a fresh key"));
        if let Some(v) = &o.result {
            let merged = v.envelope(&prod).map(|e| e.0);
            p.target(
                merged.is_some()
                    && merged != epoch_in(&left, &prod)
                    && merged != epoch_in(&right, &prod),
                format!("{label}: the merged epoch is neither side's"),
            );
            p.target(
                v.audience_key(&prod, &carol).is_some() && v.audience_key(&prod, &dave).is_some(),
                format!("{label}: the merged prod key is wrapped to both added members"),
            );
        }
    }
    Ok(())
}

/// The base of the first merge cases: four members, `prod` held by alice and
/// bob, a shared, a prod and a private value, which bob has loaded. Returns
/// the commit of alice's machine.
fn prod_base(w: &World) -> Result<String, String> {
    driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
    driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
    driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
    driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod")).need("alice stores a prod value")?;
    driver::add(w.m("alice"), "MINE", "a-1", Some("me")).need("alice stores a private value")?;
    w.commit_push("alice", "the base")?;
    w.pull("bob")?;
    let base = w.head("alice")?;
    driver::load(w.m("bob")).need("bob loads the base")?;
    Ok(base)
}

/// Case (e) of the merge row, in a world of its own: the removal of bob from
/// `prod` that alice makes here is the one case (d) makes, and a machine that
/// recorded a removal from a group neither loads nor saves a branch whose
/// group still gives the member its key (SPEC.md, Leaving a group, and rule
/// 10, Removal from a group).
fn removal_with_private_value(p: &mut Probe) -> Result<(), String> {
    let w = World::team(&["alice", "bob", "carol", "dave"])?;
    let base = prod_base(&w)?;
    fork(&w, &base, "e")?;
    driver::group_rm_member(w.m("alice"), "prod", "bob").need("alice removes bob from prod")?;
    driver::add(w.m("bob"), "BP2", "b-2", Some("me")).need("bob adds a private value")?;
    driver::add(w.m("bob"), "DB", "db-4", None).need("bob edits the shared value")?;
    publish_forks(&w)?;
    for o in merges(p, &w, "e", &["STRIPE"], Some("alice"))?
        .iter()
        .filter(|o| !o.keyless && o.ours == "alice")
    {
        p.target(o.trial.merged.clean(), "case e, alice merges: nothing under the old epoch is left to drop, so the merge is clean");
    }
    Ok(())
}

/// Cases (g), (h) and (i) of the merge row: a revoke on one side and branches
/// made before it on the other. A second world, because alice's machine
/// records the removal and could no longer fork the first base.
fn revoke_against_stale_forks(p: &mut Probe) -> Result<(), String> {
    let mut w = World::team(&["alice", "bob", "carol", "dave"])?;
    let carol = w.key("carol");
    let prod = Aud::Group("prod".into());
    w.machine("erin", "erin")?;
    let erin = w.bundle_of("erin")?;
    driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
    driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes).need("alice adds bob to prod")?;
    driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
        .need("alice adds carol to prod")?;
    driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
    driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod")).need("alice stores a prod value")?;
    w.commit_push("alice", "the base")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the base")?;
    let base = w.head("alice")?;

    // alice's revoke and bob's forks, all cut from the base
    fork(&w, &base, "g")?;
    for branch in ["h-r", "i-r"] {
        w.git("bob", &["checkout", "-q", "-f", &base])?;
        w.branch("bob", branch)?;
    }
    // bob's change to prod on `i-r` stamps prod on his machine, and his keyed
    // merge of the revoke, which changes prod too, credits it only when the
    // revoke is numbered above that stamp (SPEC.md, Trust in a 4.0 vault,
    // rule 10, The group bound). bob writes `i-r` first, before his saves on
    // the other forks number his machine further, and alice saves once
    // before she revokes, so the revoke is numbered after bob's change.
    w.git("bob", &["checkout", "-q", "i-r"])?;
    driver::group_add(w.m("bob"), "prod", "dave", &Confirm::Interactive)
        .need("bob adds dave to prod")?;
    let bob_changed = Vault4::parse(&w.m("bob").vault()).map_or(0, |v| v.generation());
    driver::add(w.m("bob"), "Q2", "q-2", Some("prod")).need("bob adds a prod value")?;
    w.commit_push("bob", "i right")?;
    driver::add(w.m("alice"), "A0", "a-0", None).need("alice adds a shared value")?;
    driver::revoke(w.m("alice"), "carol", &Revoke::default()).need("alice revokes carol")?;
    w.commit_push("alice", "revoke carol")?;
    p.require(
        Vault4::parse(&w.m("alice").vault()).map_or(0, |v| v.generation()) > bob_changed,
        "the revoke is numbered after bob's change to prod",
    )?;
    w.git("bob", &["checkout", "-q", "g-r"])?;
    driver::add(w.m("bob"), "S1", "s-1", None).need("bob adds a shared value")?;
    driver::add(w.m("bob"), "DB", "db-2", None).need("bob edits the shared value")?;
    driver::add(w.m("bob"), "Q1", "q-1", Some("prod")).need("bob adds a prod value")?;
    driver::add(w.m("bob"), "BP", "b-p", Some("me")).need("bob adds a private value")?;
    w.commit_push("bob", "g right")?;
    w.git("bob", &["checkout", "-q", "h-r"])?;
    driver::authorize(w.m("bob"), &erin, "erin", &Confirm::Yes).need("bob authorizes erin")?;
    driver::add(w.m("bob"), "S2", "s-2", None).need("bob adds a shared value")?;
    w.commit_push("bob", "h right")?;
    w.fetch("alice")?;
    w.fetch("bob")?;
    let left = w.m("alice").vault_at("origin/g-l");

    // (g) the stale branch changed values only
    let outcomes = merges_of(
        p,
        &w,
        "g",
        "g-l",
        "g-r",
        &["DB", "S1", "STRIPE", "Q1"],
        Some("alice"),
    )?;
    for o in outcomes.iter().filter(|o| !o.keyless) {
        let label = format!("case g, {} merges", o.ours);
        p.target(
            o.trial.merged.clean(),
            format!("{label}: the stale branch did not change the member list, so the merge with the revoke is clean"),
        );
        if let Some(v) = &o.result {
            p.target(
                !v.recipient_fps()
                    .contains(&carol.recipient_fp().to_string()),
                format!("{label}: the result does not list carol"),
            );
            p.target(
                [Aud::Shared, prod.clone()].iter().all(|aud| {
                    let merged = v.envelope(aud).map(|e| e.0);
                    merged.is_some() && merged == epoch_in(&left, aud)
                }),
                format!("{label}: one side rotated, so the merged epochs are the revoke side's and no fresh key is made"),
            );
        }
    }

    // (h) the stale branch also added a recipient, (i) it changed a group the revoke touched
    for (tag, right, why) in [
        ("h", "h-r", "the stale branch also added a recipient"),
        (
            "i",
            "i-r",
            "the stale branch changed a group the revoke touched",
        ),
    ] {
        let outcomes = merges_of(p, &w, tag, "g-l", right, &["DB", "STRIPE"], Some("alice"))?;
        for o in outcomes.iter().filter(|o| !o.keyless) {
            p.target(
                !o.trial.merged.clean(),
                format!(
                    "case {tag}, {} merges: {why}, so the merge is a conflict",
                    o.ours
                ),
            );
        }
    }
    Ok(())
}

// ── Property 8: Signatures ──

/// SPEC.md line 1534, property 8 (**Signatures**): "Unsigned, stripped,
/// wrong-view, wrong-context and cross-purpose signatures are refused
/// everywhere. `murk trust` never re-signs a 4.0 vault."
///
/// A team with a grant on a shared value. The vault loads on every machine
/// kind (the controls: pinned alice, a fresh clone, a CI runner under
/// `MURK_TRUSTED_SIGNERS`, the grant, `verify --signature-only` with no key).
/// Then each variant of that file ([`oracles::p8_variants`]: unsigned,
/// stripped, view 2, view 4, a vault signed under the bundle context, a bundle
/// signature as the vault's: the files a repo writer with no key or a member
/// with a bad signing path can produce) is put in each machine's working
/// directory and loaded on every kind, checked by a keyed `murk verify`, and
/// `murk trust` is run on the fresh machine. No kind loads any variant,
/// `murk trust` leaves the file as it was and the trust files untouched.
///
/// Witness: [`oracles::p8_judge`] on the loads, plus the unchanged bytes after
/// `murk trust`.
/// Mutant: treat a missing, empty or other-view `sig` as "nothing to verify"
/// on a load that has no key, or sign the vault again in `murk trust` when the
/// signature fails.
#[test]
fn row_pq_p8_signatures() {
    check("PQ-P8-signatures", |p| {
        let mut w = World::team(&["alice", "bob"])?;
        let alice = w.key("alice");
        w.machine("fresh", "bob")?;
        w.machine("ci", "bob")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        let gf = w.grant_file("ci");
        driver::grant(w.m("alice"), "ci", &["DB"], &gf, false).need("alice mints a grant")?;
        w.commit_push("alice", "a value and a grant")?;
        for m in ["fresh", "ci"] {
            w.pull(m)?;
        }
        let good = w.m("alice").vault();
        let v = Vault4::parse(&good).map_err(|e| e.to_string())?;
        let entries = [alice.pair_entry()];
        let kinds = |w: &World| -> Vec<(&'static str, Ran)> {
            vec![
                ("a pinned machine", driver::load(w.m("alice"))),
                ("a keyed verify", driver::verify(w.m("alice"))),
                ("a fresh clone", driver::load(w.m("fresh"))),
                (
                    "CI under MURK_TRUSTED_SIGNERS",
                    driver::load_trusting(w.m("ci"), &entries),
                ),
                ("the grant", driver::grant_load(w.m("alice"), &gf)),
                (
                    "verify --signature-only",
                    driver::verify_signature_only(w.m("ci"), &entries),
                ),
            ]
        };
        driver::trust(w.m("fresh")).need("the fresh clone trusts the signed vault")?;
        for (kind, ran) in kinds(&w) {
            p.require(
                ran.ok,
                format!(
                    "control: the signed vault loads on {kind}: {}",
                    ran.summary()
                ),
            )?;
        }
        let variants = oracles::p8_variants(&v, &alice);
        p.require(
            variants.len() >= 6,
            "the oracle makes every kind of variant",
        )?;
        w.wipe_trust("fresh")?;

        p.reached();
        for (what, bytes) in &variants {
            for m in ["alice", "fresh", "ci"] {
                w.put(m, bytes)?;
            }
            let ran = kinds(&w);
            let labels: Vec<String> = ran
                .iter()
                .map(|(kind, _)| format!("{what} ({kind})"))
                .collect();
            let judged: Vec<(&str, Ran)> = labels
                .iter()
                .map(String::as_str)
                .zip(ran.into_iter().map(|(_, r)| r))
                .collect();
            judge(
                p,
                format!("a vault with a {what} signature is refused everywhere"),
                &oracles::p8_judge(&judged),
            );
            // `murk trust` never re-signs
            let files = driver::trust_files(w.m("fresh"));
            let trusted = driver::trust(w.m("fresh"));
            p.target(
                !trusted.ok,
                format!("murk trust refuses a vault with a {what} signature"),
            );
            p.target(
                w.m("fresh").vault() == *bytes,
                format!("murk trust leaves the {what} vault as it was"),
            );
            judge(
                p,
                format!("murk trust wrote no trust file for the {what} vault"),
                &oracles::p9_unchanged(&files, &driver::trust_files(w.m("fresh")), "murk trust"),
            );
        }
        for m in ["alice", "fresh", "ci"] {
            w.put(m, &good)?;
        }
        Ok(())
    });
}

// ── Property 9: Trust records ──

/// Judge that `m`'s records hold pairs and epochs of published vaults only:
/// every revision of every branch alice's clone knows, `extra` vaults that
/// reached a path a machine read without being committed, and `m`'s own file.
fn only_published(
    p: &mut Probe,
    w: &World,
    m: &str,
    me: &Member,
    what: &str,
    extra: &[Vault4],
) -> Result<(), String> {
    w.fetch("alice")?;
    let mut published: Vec<Vault4> = revision_files(w, "alice")
        .into_iter()
        .map(|(v, _)| v)
        .collect();
    published.extend(extra.iter().cloned());
    published.extend(Vault4::parse(&w.m(m).vault()).ok());
    if let Some(r) = driver::pq_records(w.m(m)) {
        judge(
            p,
            format!("{what} ({m})"),
            &oracles::p9_from_published(&r, &published, me),
        );
    }
    Ok(())
}

/// SPEC.md line 1535, property 9 (**Trust records**): "History loads and
/// loads under `MURK_TRUSTED_SIGNERS` write no entry and no epoch. For a 4.0
/// vault every trust fact is in one trust file, written by atomic replace, so
/// every crash leaves the old or the new file. A removal made by this
/// machine's own save is recorded whether or not the key was trusted, and
/// survives a stop at every point of the save, in this worktree and in any
/// other worktree that runs next: from the first load after the vault
/// rename, a stale fork listing the key is refused on that branch. A pending
/// removal is discarded only by the running save that wrote it, on seeing its
/// own rename fail; one left by a save that stopped first counts; every read
/// counts it as committed, whatever the bytes at the path and whether or not
/// the read can write, and only a write with the lock completes it. Two vault
/// files with one vault id are refused outright whenever either file or
/// either path's records are 4.0. At the counter limit a 4.0 vault is never
/// unlocked by resetting marks, and the counter-limit path drops no removal.
/// The loss recovery of rule 7 is the one path that starts from no records, as
/// its message says. Every 4.0 write takes the pin lock and needs a writable
/// trust file; none is lockless. A lost or unreadable trust file refuses
/// keyed operator loads, `MURK_TRUSTED_SIGNERS` loads, saves, merges and
/// `murk trust` until the recovery, never loads silently; grant loads and
/// `verify --signature-only` are unaffected. Recovery keeps the old bytes
/// before writing and reads nothing back from them. ... Kinds never switch:
/// a 3.x file at a 4.0 id and a 4.0 file at a 3.x id are refused on load and
/// by `murk trust` ... `--shares-identity-with` is refused for 4.0. A valid
/// trust file applies in full in every load mode, `MURK_TRUSTED_SIGNERS`
/// included ..."
///
/// Six scenes, each from a fresh team, judged by [`oracles::p9_unchanged`]
/// and the strict reading of the trust file:
///
/// 1. *History and one file.* bob reads an earlier revision with `murk diff`;
///    a CI runner and a pinned machine load a vault under
///    `MURK_TRUSTED_SIGNERS` (neither writes a trust file, and the pinned
///    machine records on its next normal load only what the vaults it read
///    hold). Every machine keeps one `<hash>.pq.json` and a pin that is only
///    a marker. alice revokes carol; bob records the removal, a murk 0.15.x
///    component rewrites bob's pin (the 4.0 file is untouched, the marker
///    stays) and a stale fork that lists carol is refused, also under
///    `MURK_TRUSTED_SIGNERS` and with the pin deleted (the trust file alone
///    decides; the next write brings the marker back).
/// 2. *Stops.* For each of the five stop points (`pending-removal`,
///    `before-rename`, `rename`, `pq-json`, `pin`) alice's revoke is stopped
///    there. The trust file reads by the strict grammar (the old or the new
///    file). The first read is in another worktree sharing `HOME`, which
///    holds the old vault: refused, and it changes no trust file (a read
///    applies a pending removal, it never completes it). Reads of the vault at
///    the path, plain, under `MURK_NO_SIGNER_PIN` and with a read-only pin
///    directory, agree. The old bytes restored at the path are refused, also
///    under `MURK_TRUSTED_SIGNERS`. After a stop that left the new vault at
///    the path, the next save (a write with the lock) records the removal and
///    clears the pending record. The records hold nothing of an unpublished
///    vault. Whatever the stop, `murk trust --re-add` then clears the pending
///    or committed removal, and every refusal of a vault that lists carol
///    carries rule 10's message.
/// 3. *Writes need the lock.* With a read-only pin directory and under
///    `MURK_NO_SIGNER_PIN`, a save, a grant write, a revoke and a keyed merge
///    are refused with nothing written, and a load under `MURK_NO_SIGNER_PIN`
///    still works; with a writable pin directory all four succeed.
/// 4. *Loss.* With the trust file missing, corrupt, naming another vault id
///    and holding a duplicate entry, a keyed load, a load under
///    `MURK_TRUSTED_SIGNERS`, `murk diff`, a save, a keyed merge and `murk
///    trust --re-add` are refused with the loss message and change nothing; a
///    grant load and `verify --signature-only` are not refused. `murk trust`
///    (full pairs shown) recovers: the old bytes are at
///    `<hash>.pq.json.bad-<unix time>`, nothing is read back from them (the
///    removal they held is gone) and the vault loads.
/// 5. *Kinds and collisions.* A 3.x file at the id of a 4.0 vault is refused
///    on load and by `murk trust`; a 4.0 file at the id of a 3.x vault is
///    refused the same way; a second file with the id of a 4.0 vault makes
///    both paths refused outright, and `murk trust --shares-identity-with` is
///    refused for 4.0.
/// 6. *Counter limit.* With the overall mark at 2^53 - 1 a save and a keyed
///    merge are refused; `murk trust` of an earlier revision lowers only the
///    branch's mark, keeps carol's removal and leaves saves refused; deleting
///    the pin does not help.
///
/// Not run here, for the tested-refusal rows own them: the discard of a
/// pending removal by the running save that wrote it, on seeing its own
/// rename fail, a group deleted by a non-member, a keyless 3.x pin and the
/// retirement records of an older murk.
///
/// Witness: [`oracles::p9_unchanged`] on each load that must not record and
/// after every refusal, [`oracles::p9_from_published`] on every machine's
/// records, and the strict grammar ([`driver::pq_records_checked`]) on every
/// trust file the scenes leave.
/// Mutant: a load under `MURK_TRUSTED_SIGNERS`, or of a history revision,
/// runs the recording step as a current load does; the next read after a stop
/// completes or drops the pending removal when the old vault's bytes are at
/// the path; a write skips the pin lock when `MURK_NO_SIGNER_PIN` is set; a
/// lost trust file loads silently as on a fresh machine; or the trust file
/// is written in place instead of by atomic replace.
#[test]
fn row_pq_p9_trust_records() {
    check("PQ-P9-trust-records", |p| {
        history_and_removal(p)?;
        stops(p)?;
        writes_need_the_lock(p)?;
        loss_and_recovery(p)?;
        kinds_and_collisions(p)?;
        counter_limit(p)
    });
}

/// Scene 1: loads that must not record, the one trust file, an own removal
/// and what it survives.
fn history_and_removal(p: &mut Probe) -> Result<(), String> {
    let mut w = World::team(&["alice", "bob", "carol"])?;
    let (alice, bob, carol) = (w.key("alice"), w.key("bob"), w.key("carol"));
    w.machine("dave", "dave")?;
    w.machine("ci", "bob")?;
    driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
    w.commit_push("alice", "a value")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the vault")?;
    w.pull("ci")?;
    let entries = [alice.pair_entry()];

    p.reached();
    one_trust_file(p, w.m("alice"), "alice's trust files after her saves");
    one_trust_file(p, w.m("bob"), "bob's trust files after his first load");
    // history loads and loads under MURK_TRUSTED_SIGNERS write nothing
    let files = driver::trust_files(w.m("bob"));
    let history = driver::diff(w.m("bob"), "HEAD~1");
    p.note(format!("murk diff HEAD~1: {}", history.summary()));
    p.target(
        history.ok && history.stdout.lines().any(|l| l.trim() == "+ DB"),
        "murk diff of an earlier revision reads it and shows DB added",
    );
    judge(
        p,
        "a history load wrote no entry and no epoch",
        &oracles::p9_unchanged(
            &files,
            &driver::trust_files(w.m("bob")),
            "murk diff of an earlier revision",
        ),
    );
    let files = driver::trust_files(w.m("ci"));
    let ran = driver::load_trusting(w.m("ci"), &entries);
    p.target(
        ran.ok,
        "a CI runner loads the vault under MURK_TRUSTED_SIGNERS",
    );
    judge(
        p,
        "a load under MURK_TRUSTED_SIGNERS on a machine with no files wrote nothing, not even a marker",
        &oracles::p9_unchanged(&files, &driver::trust_files(w.m("ci")), "the CI load"),
    );

    // a vault with a new pair and a new epoch, first read as history: a
    // revision newer than bob's mark, which a load that records would
    // record (a new recipient, pair and epoch)
    w.join("alice", "dave", &Confirm::Yes)?;
    w.fetch("bob")?;
    let files = driver::trust_files(w.m("bob"));
    let newer = driver::diff(w.m("bob"), "origin/main");
    p.note(format!("murk diff origin/main: {}", newer.summary()));
    p.target(
        newer.ok && newer.says("dave"),
        "murk diff of a revision newer than bob's mark reads it and shows dave",
    );
    judge(
        p,
        "a history load of a revision newer than the mark wrote no entry, no pair and no epoch",
        &oracles::p9_unchanged(
            &files,
            &driver::trust_files(w.m("bob")),
            "murk diff of a newer revision",
        ),
    );
    // then read under MURK_TRUSTED_SIGNERS
    w.pull("bob")?;
    let files = driver::trust_files(w.m("bob"));
    let pinned = driver::load_trusting(w.m("bob"), &entries);
    p.target(
        pinned.ok && pinned.stdout.contains("db-1"),
        "a pinned machine loads the vault with dave under MURK_TRUSTED_SIGNERS",
    );
    judge(
        p,
        "a pinned machine's load under MURK_TRUSTED_SIGNERS wrote nothing",
        &oracles::p9_unchanged(
            &files,
            &driver::trust_files(w.m("bob")),
            "the load under MURK_TRUSTED_SIGNERS",
        ),
    );
    driver::load(w.m("bob")).need("bob loads the vault with dave")?;
    only_published(p, &w, "bob", &bob, "after bob's normal load", &[])?;
    only_published(p, &w, "alice", &alice, "after alice's saves", &[])?;

    // alice's own removal; bob records it; an older murk rewrites bob's pin
    let old = w.m("alice").vault();
    driver::revoke(w.m("alice"), "carol", &Revoke::default()).need("alice revokes carol")?;
    w.commit_push("alice", "revoke carol")?;
    let carol_fp = carol.recipient_fp().to_string();
    p.target(
        driver::pq_records(w.m("alice")).is_some_and(|r| r.removed.contains(&carol_fp)),
        "alice's own revoke is recorded as a removal in her trust file",
    );
    one_trust_file(p, w.m("alice"), "alice's trust files after her revoke");
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads the vault without carol")?;
    p.target(
        driver::pq_records(w.m("bob")).is_some_and(|r| r.removed.contains(&carol_fp)),
        "bob records the removal the vault carries",
    );
    let current = w.m("bob").vault();
    let before = driver::pq_records(w.m("bob"));
    driver::rewrite_pin_as_0_15(w.m("bob"))?;
    p.target(
        driver::pq_records(w.m("bob")) == before && driver::pin_marker(w.m("bob")).is_some(),
        "a pin rewrite by murk 0.15.x leaves the 4.0 trust file as it was and keeps the marker",
    );
    w.put("bob", &old)?;
    let files = driver::trust_files(w.m("bob"));
    let stale = driver::load(w.m("bob"));
    p.target(
        stale.refused(),
        "after the pin rewrite a stale fork that lists carol is still refused",
    );
    let in_ci = driver::load_trusting(w.m("bob"), &entries);
    p.target(
        in_ci.refused(),
        "a valid trust file applies in full under MURK_TRUSTED_SIGNERS: the stale fork is refused there too",
    );
    judge(
        p,
        "the refusals left the trust files as they were",
        &oracles::p9_unchanged(
            &files,
            &driver::trust_files(w.m("bob")),
            "the refused stale fork",
        ),
    );
    only_published(p, &w, "bob", &bob, "after the refused fork", &[])?;

    // the pin is gone: the trust file alone decides, and the next write brings the marker back
    let pin = driver::pin_file(w.m("bob")).ok_or("bob has a pin")?;
    fs::remove_file(&pin).map_err(|e| e.to_string())?;
    let files = driver::trust_files(w.m("bob"));
    let no_pin = driver::load_trusting(w.m("bob"), &entries);
    p.target(
        no_pin.refused(),
        "with the pin deleted, a load under MURK_TRUSTED_SIGNERS still applies carol's removal from the trust file",
    );
    judge(
        p,
        "the refusal with no pin left the trust files as they were",
        &oracles::p9_unchanged(
            &files,
            &driver::trust_files(w.m("bob")),
            "the refused stale fork",
        ),
    );
    w.put("bob", &current)?;
    let saved = driver::add(w.m("bob"), "AFTER", "x", None);
    p.target(
        saved.ok && driver::pin_marker(w.m("bob")).is_some(),
        "the next write, with the trust file in place and the pin gone, brings the marker back",
    );
    p.target(
        driver::pq_records(w.m("bob")).is_some_and(|r| r.removed.contains(&carol_fp)),
        "every fact is kept: carol's removal is still recorded",
    );
    one_trust_file(
        p,
        w.m("bob"),
        "bob's trust files after the marker came back",
    );
    Ok(())
}

/// Scene 2: a revoke stopped at each publish point.
fn stops(p: &mut Probe) -> Result<(), String> {
    for at in STOPS {
        let t = World::team(&["alice", "bob", "carol"])?;
        let (a, c) = (t.key("alice"), t.key("carol"));
        let carol_fp = c.recipient_fp().to_string();
        driver::add(t.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        t.commit_push("alice", "a value")?;
        let old = t.m("alice").vault();
        let wt = t.worktree("alice", &t.root.path().join("alice-wt"), "alice-wt", "HEAD")?;
        p.require(
            driver::load(&wt).ok,
            "control: the other worktree loads the vault before the revoke",
        )?;
        let stopped = driver::revoke_stopped(t.m("alice"), "carol", at);
        p.require(
            stopped.stopped(),
            format!(
                "the stop hook stops the revoke after {}: {}",
                at.name(),
                stopped.summary()
            ),
        )?;
        let label = format!("a revoke stopped after {}", at.name());
        let at_path = t.m("alice").vault();
        // what steps 1 to 3 of rule 12 had written when the save stopped
        let (pending, committed, renamed) = match at {
            StopAt::PendingRemoval | StopAt::BeforeRename => (true, false, false),
            StopAt::Rename => (true, false, true),
            StopAt::PqJson | StopAt::Pin => (false, true, true),
            // the atomic-replace points are the trust-file rows' scenes
            StopAt::TmpWritten(_) | StopAt::Renamed(_) | StopAt::RecoveryKept => continue,
        };
        let records = driver::pq_records_checked(t.m("alice"));
        p.target(
            matches!(records, Some(Ok(_))),
            format!(
                "{label}: the trust file is the old or the new one, and reads by the strict grammar"
            ),
        );
        p.target(
            records.and_then(Result::ok).is_some_and(|r| {
                r.pending_removals.contains(&carol_fp) == pending
                    && r.removed.contains(&carol_fp) == committed
            }),
            format!(
                "{label}: the trust file {} a pending record of carol and {} her removal as committed",
                if pending { "holds" } else { "does not hold" },
                if committed { "holds" } else { "does not hold" },
            ),
        );
        p.target(
            (at_path != old) == renamed,
            format!(
                "{label}: the vault file at the path is the {} one",
                if renamed { "new" } else { "old" }
            ),
        );

        // the first read, in another worktree that holds the old vault
        let before = driver::trust_files(t.m("alice"));
        let first = driver::load(&wt);
        p.target(
            first.refused(),
            format!("{label}: the first read, in another worktree, refuses the stale fork that lists carol"),
        );
        rule10(
            p,
            &first,
            &format!("{label}: the first read, in another worktree"),
            true,
        );
        // every read counts the removal as committed, whatever the bytes at
        // the path and whether or not the read can write
        let mut reads = vec![
            ("a load", driver::load(t.m("alice"))),
            ("a load under MURK_NO_SIGNER_PIN", load_no_pin(t.m("alice"))),
        ];
        match with_read_only_pin_dir(t.m("alice"), || driver::load(t.m("alice")))? {
            Some(ran) => reads.push(("a load with a read-only pin directory", ran)),
            None => p.note("the pin directory stays writable (a privileged run): the read-only read is skipped"),
        }
        for (what, ran) in &reads {
            p.target(
                ran.ok == renamed,
                format!(
                    "{label}: {what} of the vault at the path {}",
                    if renamed {
                        "loads: the new vault does not list carol"
                    } else {
                        "is refused: the old vault lists carol, whose removal counts as committed"
                    }
                ),
            );
            if !renamed {
                rule10(p, ran, &format!("{label}: {what} of the old vault"), true);
            }
        }
        judge(
            p,
            format!(
                "{label}: no read changed a trust file: a read applies a pending removal and never completes it"
            ),
            &oracles::p9_unchanged(&before, &driver::trust_files(t.m("alice")), "the reads"),
        );

        // the old bytes back at the path (a restore)
        t.put("alice", &old)?;
        let files = driver::trust_files(t.m("alice"));
        let stale = driver::load(t.m("alice"));
        p.target(
            stale.refused(),
            format!(
                "{label}: the old bytes at the path (a restore) are refused, for carol was removed"
            ),
        );
        rule10(
            p,
            &stale,
            &format!("{label}: the old bytes at the path"),
            true,
        );
        let in_ci = driver::load_trusting(t.m("alice"), &[a.pair_entry()]);
        p.target(
            in_ci.refused(),
            format!("{label}: the old bytes are refused under MURK_TRUSTED_SIGNERS too"),
        );
        judge(
            p,
            format!("{label}: the refusals left the trust files as they were"),
            &oracles::p9_unchanged(
                &files,
                &driver::trust_files(t.m("alice")),
                "the refused stale fork",
            ),
        );
        if let Ok(new_v) = Vault4::parse(&at_path) {
            let what =
                format!("{label}: the records hold pairs and epochs of published vaults only");
            only_published(p, &t, "alice", &a, &what, &[new_v])?;
        }

        // only a write with the lock completes a pending removal
        if renamed {
            t.put("alice", &at_path)?;
            let next = driver::add(t.m("alice"), "AFTER", "x", None);
            p.target(
                next.ok,
                format!("{label}: the next save, with the new vault at the path, succeeds"),
            );
            p.target(
                driver::pq_records_checked(t.m("alice")).is_some_and(|r| {
                    r.is_ok_and(|r| {
                        r.removed.contains(&carol_fp) && !r.pending_removals.contains(&carol_fp)
                    })
                }),
                format!("{label}: that write, which holds the lock, records the removal and clears the pending record"),
            );
            one_trust_file(
                p,
                t.m("alice"),
                &format!("{label}: alice's trust files after the next write"),
            );
        }

        // a deliberate re-add clears the removal, whether it is pending or
        // committed
        let re_add = driver::trust_re_add(t.m("alice"), &carol_fp);
        p.note(format!(
            "{label}: murk trust --re-add: {}",
            re_add.summary()
        ));
        p.target(
            re_add.ok,
            format!("{label}: `murk trust --re-add` of carol succeeds"),
        );
        p.target(
            !driver::pq_records(t.m("alice")).is_some_and(|r| r.counts_removed(&carol_fp)),
            format!("{label}: after `murk trust --re-add` the trust file holds neither a removal nor a pending removal of carol"),
        );
    }
    Ok(())
}

/// Scene 3: no 4.0 write is lockless.
fn writes_need_the_lock(p: &mut Probe) -> Result<(), String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
    w.commit_push("alice", "a value")?;
    let (base, ours, theirs) = diverged(&w, "alice", "bob")?;
    let bob = w.m("bob");
    let grant_file = w.grant_file("ci");
    let held = Held::of(bob);

    // a read-only pin directory, then MURK_NO_SIGNER_PIN
    let read_only = with_read_only_pin_dir(bob, || {
        refused_writes(bob, &base, &ours, &theirs, &grant_file, &[])
    })?;
    let no_pin = Some(refused_writes(
        bob,
        &base,
        &ours,
        &theirs,
        &grant_file,
        &[("MURK_NO_SIGNER_PIN", "1")],
    ));
    for (cause, writes) in [
        ("a read-only pin directory", read_only),
        ("MURK_NO_SIGNER_PIN", no_pin),
    ] {
        let Some(writes) = writes else {
            p.note(format!(
                "{cause}: the pin directory stays writable (a privileged run), skipped"
            ));
            continue;
        };
        for (what, ran, merged) in &writes {
            let what = format!("{what} with {cause}");
            refused(
                p,
                bob,
                &held,
                ran,
                &what,
                Some("cannot write a post-quantum vault"),
            );
            if let Some(merged) = merged {
                p.target(
                    *merged == ours,
                    format!("{what} leaves ours' file as it was"),
                );
            }
        }
    }
    p.target(
        load_no_pin(bob).ok,
        "a 4.0 load under MURK_NO_SIGNER_PIN still works",
    );

    // the same four writes go through with a writable trust directory
    let (merge, merged) = driver::merge_driver(bob, &base, &ours, &theirs, &[])?;
    merge.need("control: the keyed merge goes through with a writable pin directory")?;
    p.require(merged != ours, "control: the keyed merge wrote a result")?;
    driver::grant(bob, "ci", &["DB"], &grant_file, false)
        .need("control: the grant write goes through with a writable pin directory")?;
    driver::rm(bob, "DB").need("control: the save goes through with a writable pin directory")?;
    driver::revoke(bob, "carol", &Revoke::default())
        .need("control: the revoke goes through with a writable pin directory")?;
    Ok(())
}

/// Scene 4: a lost or unreadable trust file, and the recovery.
fn loss_and_recovery(p: &mut Probe) -> Result<(), String> {
    let w = World::team(&["alice", "bob", "carol"])?;
    let (alice, carol) = (w.key("alice"), w.key("carol"));
    let carol_fp = carol.recipient_fp().to_string();
    driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
    w.commit_push("alice", "a value")?;
    driver::revoke(w.m("alice"), "carol", &Revoke::default()).need("alice revokes carol")?;
    // The grant is minted after the revoke: a grant whose anchors name carol
    // goes with her removal.
    driver::grant(w.m("alice"), "ci", &["DB"], &w.grant_file("ci"), false)
        .need("alice mints a grant")?;
    w.commit_push("alice", "revoke carol, and a grant")?;
    let (base, ours, theirs) = diverged(&w, "alice", "bob")?;
    let bob = w.m("bob");
    driver::load(bob).need("bob loads the vault and records carol's removal")?;
    // bob signed the working vault (his save on main), alice the ones before.
    let entries = [alice.pair_entry(), w.key("bob").pair_entry()];
    let pq = driver::pq_file(bob).ok_or("bob's trust file")?;
    let original = fs::read(&pq).map_err(|e| e.to_string())?;
    let records = driver::pq_records(bob).ok_or("bob's trust file reads by the grammar")?;
    p.require(
        records.removed.contains(&carol_fp),
        "control: bob's trust file holds carol's removal",
    )?;
    p.require(
        driver::load(bob).ok
            && driver::load_trusting(bob, &entries).ok
            && driver::grant_load(bob, &w.grant_file("ci")).ok
            && driver::verify_signature_only(bob, &entries).ok,
        "control: with the trust file in place bob's loads, the grant load and the signature check work",
    )?;

    for loss in Loss::ALL {
        let cause = format!("the trust file {}", loss.name());
        match loss.damage(&original, &records)? {
            Some(bytes) => fs::write(&pq, bytes),
            None => fs::remove_file(&pq),
        }
        .map_err(|e| e.to_string())?;
        let damaged = fs::read(&pq).ok();
        p.require(
            driver::pq_records_checked(bob)
                .is_none_or(|r| r.is_err() || r.is_ok_and(|r| r.vault_id != records.vault_id)),
            format!("control: {cause} no longer gives the vault's records"),
        )?;
        let held = Held::of(bob);
        let loss_message = Some("post-quantum trust records");
        let refusals = [
            ("a keyed load", driver::load(bob)),
            (
                "a load under MURK_TRUSTED_SIGNERS",
                driver::load_trusting(bob, &entries),
            ),
            ("murk diff", driver::diff(bob, "HEAD~1")),
            ("a save", driver::add(bob, "LOSS", "x", None)),
            (
                "murk trust --re-add",
                driver::trust_re_add(bob, &alice.recipient_fp().to_string()),
            ),
        ];
        for (what, ran) in &refusals {
            refused(
                p,
                bob,
                &held,
                ran,
                &format!("{what} with {cause}"),
                loss_message,
            );
        }
        let (merge, merged) = driver::merge_driver(bob, &base, &ours, &theirs, &[])?;
        refused(
            p,
            bob,
            &held,
            &merge,
            &format!("a keyed merge with {cause}"),
            loss_message,
        );
        p.target(
            merged == ours,
            format!("a keyed merge with {cause} leaves ours' file as it was"),
        );
        p.target(
            driver::grant_load(bob, &w.grant_file("ci")).ok,
            format!("a grant load is not refused with {cause}"),
        );
        p.target(
            driver::verify_signature_only(bob, &entries).ok,
            format!("`verify --signature-only` is not refused with {cause}"),
        );

        // the recovery
        let recovery = driver::trust_interactive(bob, false);
        p.note(format!("murk trust with {cause}: {}", recovery.summary()));
        p.target(recovery.ok, format!("`murk trust` recovers from {cause}"));
        p.target(
            recovery.says(&alice.recipient_fp().to_string())
                && recovery.says(&alice.signer_fp().to_string()),
            format!("the recovery from {cause} shows the signer's full pair"),
        );
        p.target(
            refusals[0].1.says("trusts it again from scratch"),
            format!("the refusal with {cause} says that the recovery trusts the vault again from scratch, the one path that starts from no records"),
        );
        if let Some(bytes) = damaged {
            p.target(
                driver::bad_files(bob)
                    .iter()
                    .any(|f| fs::read(f).is_ok_and(|kept| kept == bytes)),
                format!(
                    "the recovery keeps the old bytes of {cause} at <hash>.pq.json.bad-<unix time>"
                ),
            );
        }
        p.target(
            driver::pq_records_checked(bob).is_some_and(|r| {
                r.is_ok_and(|r| {
                    r.vault_id == records.vault_id && r.removed.is_empty() && !r.pairs.is_empty()
                })
            }),
            format!("the new trust file reads by the grammar for the vault's id and holds nothing of the old one: carol's removal went with {cause}, for the recovery starts from no records"),
        );
        p.target(
            driver::load(bob).ok,
            format!("after the recovery from {cause} the vault loads as on a fresh machine"),
        );
        one_trust_file(
            p,
            bob,
            &format!("bob's trust files after the recovery from {cause}"),
        );

        // back to the first file for the next case
        for kept in driver::bad_files(bob) {
            fs::remove_file(kept).map_err(|e| e.to_string())?;
        }
        fs::write(&pq, &original).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Scene 5: kinds never switch, a second file with the id is refused, and
/// `--shares-identity-with` is not available.
fn kinds_and_collisions(p: &mut Probe) -> Result<(), String> {
    let w = World::team(&["alice", "bob"])?;
    driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
    w.commit_push("alice", "a value")?;
    w.pull("bob")?;
    driver::load(w.m("bob")).need("bob loads and so records the vault as 4.0")?;
    let bob = w.m("bob");
    let good = bob.vault();
    let id = w.vault("bob")?.vault_id().ok_or("the vault has an id")?;

    // a 3.x file at the id of a 4.0 vault
    let legacy = forge::legacy_vault_with_id(&vault4::to_hex(&id), 5000, ".murk")?;
    w.put("bob", &legacy)?;
    let held = Held::of(bob);
    let load = driver::load(bob);
    refused(
        p,
        bob,
        &held,
        &load,
        "a load of a 3.x file at the id of a 4.0 vault",
        Some("downgrade"),
    );
    let trust = driver::trust(bob);
    refused(
        p,
        bob,
        &held,
        &trust,
        "`murk trust` of a 3.x file at the id of a 4.0 vault",
        Some("downgrade"),
    );
    w.put("bob", &good)?;
    p.target(
        driver::load(bob).ok,
        "with the 4.0 vault back in place it loads again",
    );

    // a second file with the id of a 4.0 vault, tracked: rule 6 scans the
    // git-tracked vault files of the checkout, as the 3.x rule does
    let copy = bob.dir.join("copy.murk");
    fs::write(&copy, &good).map_err(|e| e.to_string())?;
    w.git("bob", &["add", "copy.murk"])?;
    let held = Held::of(bob);
    let same = Some("same vault id");
    let first = driver::murk(bob, &["export", "--json"]);
    refused(
        p,
        bob,
        &held,
        &first,
        "a load of .murk while copy.murk has its vault id",
        same,
    );
    let second = driver::murk(bob, &["export", "--json", "--vault", "copy.murk"]);
    refused(
        p,
        bob,
        &held,
        &second,
        "a load of copy.murk while .murk has its vault id",
        same,
    );
    let shares = driver::trust_shares_identity_with(bob, "copy.murk");
    refused(
        p,
        bob,
        &held,
        &shares,
        "`murk trust --shares-identity-with` on a 4.0 vault",
        Some("not available for post-quantum vaults"),
    );
    w.git("bob", &["rm", "-q", "-f", "copy.murk"])?;
    p.target(
        driver::load(bob).ok,
        "with the copy deleted the vault loads again",
    );

    // a 4.0 file at the id of a 3.x vault
    let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
    let (secret, _) = crate::common::init_vault(dir.path());
    let args = ["export", "--json", "--vault", "test.murk"];
    p.require(
        legacy_run(dir.path(), &secret, &args).ok,
        "the legacy machine loads its 3.x vault",
    )?;
    let path = dir.path().join("test.murk");
    let legacy_id =
        serde_json::from_slice::<serde_json::Value>(&fs::read(&path).map_err(|e| e.to_string())?)
            .ok()
            .and_then(|v| v.get("vault_id")?.as_str().map(str::to_string))
            .filter(|id| !id.is_empty())
            .ok_or("the 3.x vault has an id")?;
    let mut v = w.vault("alice")?;
    v.json.set("vault_id", Json::str(legacy_id));
    v.json.set("vault_name", Json::str("test.murk"));
    v.sign(&w.key("alice"));
    p.require(v.signature_verifies(), "the 4.0 file is signed by alice")?;
    fs::write(&path, v.bytes()).map_err(|e| e.to_string())?;
    let (file, trust) = (v.bytes(), legacy_trust_files(dir.path()));
    let legacy_refuses = |p: &mut Probe, what: &str, ran: &Ran| {
        p.note(format!("{what}: {}", ran.summary()));
        p.target(ran.refused(), format!("{what} is refused"));
        p.target(
            ran.says("murk init --pq") && ran.says("a post-quantum vault is a new vault"),
            format!("{what} says to make a new vault with `murk init --pq`"),
        );
        p.target(
            ran.says("this machine's records show the id as 3.x"),
            format!("{what} says this machine's records show the id as 3.x"),
        );
        p.target(
            fs::read(&path).ok().as_deref() == Some(file.as_slice())
                && legacy_trust_files(dir.path()) == trust,
            format!("after {what}, the vault file and the trust files are as they were"),
        );
    };
    let load = legacy_run(dir.path(), &secret, &args);
    legacy_refuses(p, "a load of a 4.0 file at the id of a 3.x vault", &load);
    let trusted = legacy_run(
        dir.path(),
        &secret,
        &["trust", "--yes", "--vault", "test.murk"],
    );
    legacy_refuses(
        p,
        "`murk trust` of a 4.0 file at the id of a 3.x vault",
        &trusted,
    );
    Ok(())
}

/// Scene 6: the counter limit.
fn counter_limit(p: &mut Probe) -> Result<(), String> {
    const LIMIT: u64 = (1 << 53) - 1;
    let w = World::team(&["alice", "bob", "carol"])?;
    let carol_fp = w.key("carol").recipient_fp().to_string();
    driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
    w.commit_push("alice", "a value")?;
    driver::revoke(w.m("alice"), "carol", &Revoke::default()).need("alice revokes carol")?;
    w.commit_push("alice", "revoke carol")?;
    driver::add(w.m("alice"), "A1", "a-1", None).need("alice saves once more")?;
    w.commit_push("alice", "a save")?;
    let earlier = w.head("alice")?;
    driver::add(w.m("alice"), "A2", "a-2", None).need("alice saves again")?;
    w.commit_push("alice", "another save")?;
    let (base, ours, theirs) = diverged(&w, "bob", "alice")?;
    let alice = w.m("alice");
    set_mark(alice, LIMIT)?;
    p.require(
        driver::load(alice).ok,
        "control: a load still works with the overall mark at 2^53 - 1",
    )?;

    let held = Held::of(alice);
    let save = driver::add(alice, "LIM", "x", None);
    refused(
        p,
        alice,
        &held,
        &save,
        "a save with the overall mark at 2^53 - 1",
        None,
    );
    let (merge, merged) = driver::merge_driver(alice, &base, &ours, &theirs, &[])?;
    refused(
        p,
        alice,
        &held,
        &merge,
        "a keyed merge with the overall mark at 2^53 - 1",
        None,
    );
    p.target(
        merged == ours,
        "the refused keyed merge leaves ours' file as it was",
    );

    // an earlier revision, trusted: only the branch's mark goes down
    w.git("alice", &["checkout", "-q", "-B", "earlier", &earlier])?;
    let trusted = driver::trust(alice);
    p.target(trusted.ok, "`murk trust` accepts an earlier revision");
    let after = driver::pq_records(alice);
    p.target(
        after.as_ref().is_some_and(|r| r.generation == LIMIT),
        "it lowers only the branch's mark: the overall mark stays at 2^53 - 1",
    );
    p.target(
        after
            .as_ref()
            .is_some_and(|r| r.removed.contains(&carol_fp)),
        "the counter-limit path drops no removal: carol's removal is still recorded",
    );
    w.checkout("alice", "main")?;
    let held = Held::of(alice);
    let again = driver::add(alice, "LIM", "x", None);
    refused(
        p,
        alice,
        &held,
        &again,
        "a save after an earlier revision was trusted, with the overall mark still at 2^53 - 1",
        None,
    );

    // deleting the pin does not help: the trust file keeps the mark
    fs::remove_file(driver::pin_file(alice).ok_or("alice has a pin")?)
        .map_err(|e| e.to_string())?;
    let held = Held::of(alice);
    let no_pin = driver::add(alice, "LIM", "x", None);
    refused(
        p,
        alice,
        &held,
        &no_pin,
        "a save with the pin deleted and the overall mark at 2^53 - 1",
        None,
    );
    p.target(
        driver::pq_records(alice).is_some_and(|r| r.removed.contains(&carol_fp)),
        "the removal is still recorded after the pin was deleted",
    );
    Ok(())
}

// ── Property 10: Validation ──

/// SPEC.md line 1536, property 10 (**Validation**): "Live references are
/// current recipients, and historical references are checked by type only. A
/// grant revoke publishes and reloads, and its tombstone still refuses a stale
/// live grant."
///
/// A team of three, a group, two shared values and three grants minted by
/// three members (alice's `ci`, bob's `ops`, carol's `gc`). In order: `ci` is
/// renewed with a wider scope, `ops` is revoked (publishes, and every machine
/// reloads), the file from before the revoke (listing `ops` as a live grant)
/// is put back and refused, a value is deleted, carol is revoked (her
/// bindings, name, group seat, private value and the grant she issued go; the
/// tombstone of that grant stays) and a grant is minted again. Every state is
/// checked for live references that are not current recipients, for
/// historical references that are not of the right type, and for the grant
/// invariants of the header.
///
/// Witness: [`oracles::p10_references`] on every state.
/// Mutant: a revoke leaves the removed recipient's `bindings` entry, name and
/// group seat in the file (skip the deletion of live references), or the load
/// checks `revoked_grants` keys against the current recipients.
#[test]
fn row_pq_p10_validation() {
    check("PQ-P10-validation", |p| {
        let w = World::team(&["alice", "bob", "carol"])?;
        let mut s = Scene::new(&w, &["alice", "bob", "carol"], |_, v, _, who| {
            match v.meta(who) {
                Some(meta) => oracles::p10_references(v, &meta),
                None => vec![format!("{} cannot read the meta", who.name)],
            }
        });
        driver::group_create(w.m("alice"), "prod").need("alice creates prod")?;
        driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes)
            .need("alice adds bob to prod")?;
        driver::group_add(w.m("alice"), "prod", "carol", &Confirm::Yes)
            .need("alice adds carol to prod")?;
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "DB2", "db-2", None)
            .need("alice stores a second shared value")?;
        w.commit_push("alice", "prod and two values")?;
        for m in ["bob", "carol"] {
            w.pull(m)?;
        }
        p.require(
            w.vault("alice")?.meta(&w.key("alice")).is_some(),
            "alice reads the meta of the vault",
        )?;

        p.reached();
        let (ci, ops, gc) = (w.grant_file("ci"), w.grant_file("ops"), w.grant_file("gc"));
        s.after(
            p,
            &w,
            "alice",
            driver::grant(w.m("alice"), "ci", &["DB"], &ci, false),
            "alice mints ci",
        )?;
        w.commit_push("alice", "ci")?;
        w.pull("bob")?;
        s.after(
            p,
            &w,
            "bob",
            driver::grant(w.m("bob"), "ops", &["DB2"], &ops, false),
            "bob mints ops",
        )?;
        w.commit_push("bob", "ops")?;
        w.pull("carol")?;
        s.after(
            p,
            &w,
            "carol",
            driver::grant(w.m("carol"), "gc", &["DB"], &gc, false),
            "carol mints gc",
        )?;
        w.commit_push("carol", "gc")?;
        w.pull("alice")?;
        s.after(
            p,
            &w,
            "alice",
            driver::grant(w.m("alice"), "ci", &["DB", "DB2"], &ci, true),
            "alice renews ci with a wider scope",
        )?;
        w.commit_push("alice", "renew ci")?;

        // a grant revoke publishes and reloads; its tombstone refuses the stale live grant
        let stale = w.m("alice").vault();
        s.after(
            p,
            &w,
            "alice",
            driver::grant_revoke(w.m("alice"), "ops"),
            "alice revokes ops",
        )?;
        p.target(
            driver::load(w.m("alice")).ok,
            "alice reloads the vault after the grant revoke",
        );
        w.commit_push("alice", "revoke ops")?;
        w.pull("bob")?;
        p.target(
            driver::load(w.m("bob")).ok,
            "bob loads the vault after the grant revoke",
        );
        let head = w.head("alice")?;
        w.put("alice", &stale)?;
        let refused = driver::load(w.m("alice"));
        p.target(
            !refused.ok,
            "the tombstone of ops refuses the stale vault that lists ops as a live grant",
        );
        w.reset_to("alice", &head)?;

        s.after(
            p,
            &w,
            "alice",
            driver::rm(w.m("alice"), "DB2"),
            "alice deletes the second value",
        )?;
        let revoke = driver::revoke(w.m("alice"), "carol", &Revoke::default());
        s.after(
            p,
            &w,
            "alice",
            revoke,
            "alice revokes carol (and the grant she issued)",
        )?;
        w.commit_push("alice", "revoke carol")?;
        s.after(
            p,
            &w,
            "alice",
            driver::grant(w.m("alice"), "ci2", &["DB"], &w.grant_file("ci2"), false),
            "alice mints ci2",
        )?;
        p.target(
            driver::load(w.m("alice")).ok,
            "alice reloads the vault after the revoke and the mint",
        );
        s.sweep(p, &w, "alice", "a revision of the history")?;
        Ok(())
    });
}

// ── Property 11: Post-quantum ──

/// SPEC.md line 1537, property 11 (**Post-quantum**): "Every stored age file
/// has only `mlkem768x25519` stanzas besides one GREASE stanza at most, with a
/// stanza count equal to its audience size, on load and before publish."
///
/// Every save and merge of a history with a group, a private value, a grant,
/// an authorize, a group change, a revoke and a keyed merge is judged by the
/// stanza oracle, which is also what stops a save before it publishes. Then
/// alice, a trusted member writing with her own code, publishes three vaults
/// whose age files break the rule: a `shared` wrap with a stanza fewer than
/// its audience, one with a stanza more, and a private value sealed to two
/// recipients. Each forgery violates the oracle (a control) and every other
/// machine refuses it on load with its trust files unchanged.
///
/// Witness: [`oracles::p11_stanzas`] (also: every recipient is `age1pq1…`) on
/// every state, and the refusals on load.
/// Mutant: skip the stanza-count check that runs before a save publishes (and
/// on load), or wrap a group key to every recipient.
#[test]
fn row_pq_p11_post_quantum() {
    check("PQ-P11-post-quantum", |p| {
        let mut w = World::team(&["alice", "bob", "carol"])?;
        w.machine("dave", "dave")?;
        let mut s = Scene::new(
            &w,
            &["alice", "bob", "carol", "dave"],
            |_, v, _, who| match v.meta(who) {
                Some(meta) => oracles::p11_stanzas(v, &meta),
                None => vec![format!("{} cannot read the meta", who.name)],
            },
        );
        p.require(
            w.vault("alice")?.meta(&w.key("alice")).is_some(),
            "alice reads the meta of the team vault",
        )?;

        p.reached();
        s.after(
            p,
            &w,
            "alice",
            driver::group_create(w.m("alice"), "prod"),
            "alice creates prod",
        )?;
        let add_bob = driver::group_add(w.m("alice"), "prod", "bob", &Confirm::Yes);
        s.after(p, &w, "alice", add_bob, "alice adds bob to prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "DB", "db-1", None),
            "alice stores a shared value",
        )?;
        let stripe = driver::add(w.m("alice"), "STRIPE", "sk-1", Some("prod"));
        s.after(p, &w, "alice", stripe, "alice stores a prod value")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "MINE", "a-1", Some("me")),
            "alice stores a private value",
        )?;
        let ci = w.grant_file("ci");
        s.after(
            p,
            &w,
            "alice",
            driver::grant(w.m("alice"), "ci", &["DB"], &ci, false),
            "alice mints a grant",
        )?;
        w.commit_push("alice", "prod, values and a grant")?;
        w.pull("bob")?;
        w.branch("bob", "feature")?;
        s.after(
            p,
            &w,
            "bob",
            driver::add(w.m("bob"), "TOKEN", "t-1", Some("prod")),
            "bob stores a prod value",
        )?;
        w.commit_push("bob", "bob's branch")?;
        w.checkout("bob", "main")?;
        s.after(
            p,
            &w,
            "alice",
            driver::add(w.m("alice"), "DB", "db-2", None),
            "alice edits the shared value",
        )?;
        w.commit_push("alice", "edit")?;
        w.fetch("alice")?;
        let head = w.head("alice")?;
        let merged = w.merge("alice", "origin/feature");
        s.judge(
            p,
            "the merge of feature (alice)",
            &merged.file,
            &w.key("alice"),
        );
        if merged.clean() {
            w.push("alice")?;
        } else {
            w.reset_to("alice", &head)?;
        }
        w.join("alice", "dave", &Confirm::Yes)?;
        s.judge(
            p,
            "alice's vault after authorizing dave",
            &w.m("alice").vault(),
            &w.key("alice"),
        );
        let rm_bob = driver::group_rm_member(w.m("alice"), "prod", "bob");
        s.after(p, &w, "alice", rm_bob, "alice removes bob from prod")?;
        s.after(
            p,
            &w,
            "alice",
            driver::revoke(w.m("alice"), "carol", &Revoke::default()),
            "alice revokes carol",
        )?;
        w.commit_push("alice", "carol revoked")?;
        s.sweep(p, &w, "alice", "a revision of the history")?;

        // forged age files: judged by the oracle, refused on load
        let (alice, dave) = (w.key("alice"), w.key("dave"));
        let honest = w.vault("alice")?;
        let meta = honest.meta(&alice).ok_or("alice reads the meta")?;
        let id = honest.vault_id().ok_or("no vault id")?;
        let (epoch, _) = honest.envelope(&Aud::Shared).ok_or("no shared envelope")?;
        let key = honest
            .audience_key(&Aud::Shared, &alice)
            .ok_or("alice cannot open shared")?;
        let members: Vec<Member> = ["alice", "bob", "dave"].iter().map(|n| w.key(n)).collect();
        let mine = Place::Direct(alice.recipient_fp(), Slot::Secret("MINE".into()));
        p.require(
            honest.shared_audience(&meta).len() == 3 && honest.binding_at(&mine).is_some(),
            "the shared audience is alice, bob and dave, and alice's private value is still there",
        )?;
        let mut forgeries: Vec<(&str, Vault4)> = Vec::new();
        let mut fewer = honest.clone();
        let two: Vec<_> = members.iter().take(2).map(Member::recipient).collect();
        forge::set_place(
            &mut fewer,
            &Place::Wrap(Aud::Shared),
            &vault4::wrap(&two, &id, &Aud::Shared, &epoch, &key),
        )?;
        forgeries.push(("a shared wrap with a stanza fewer than its audience", fewer));
        let mut more = honest.clone();
        let mut three: Vec<_> = members.iter().map(Member::recipient).collect();
        three.push(w.key("carol").recipient());
        forge::set_place(
            &mut more,
            &Place::Wrap(Aud::Shared),
            &vault4::wrap(&three, &id, &Aud::Shared, &epoch, &key),
        )?;
        forgeries.push(("a shared wrap with a stanza more than its audience", more));
        let mut double = honest.clone();
        let bound = honest
            .binding_at(&mine)
            .ok_or("no binding for the private value")?;
        let mut plain = bound;
        plain.extend_from_slice(b"a-1");
        let sealed = vault4::age_encrypt(&[alice.recipient(), dave.recipient()], &plain);
        forge::set_place(&mut double, &mine, &sealed)?;
        forgeries.push(("a private value sealed to two recipients", double));
        for (i, (what, mut forged)) in forgeries.into_iter().enumerate() {
            bump(&mut forged);
            forged.sign(&alice);
            let found = forged
                .meta(&alice)
                .map(|m| oracles::p11_stanzas(&forged, &m))
                .unwrap_or_default();
            p.require(
                !found.is_empty(),
                format!("control: the oracle finds {what}"),
            )?;
            let branch = format!("forged{i}");
            w.branch("alice", &branch)?;
            w.publish("alice", &forged.bytes(), what)?;
            back_to_main(&w, "alice")?;
            at_branch(&w, "bob", &branch)?;
            let files = driver::trust_files(w.m("bob"));
            let ran = driver::load(w.m("bob"));
            p.target(!ran.ok, format!("bob refuses a vault with {what} on load"));
            judge(
                p,
                format!("the refusal of {what} left the trust files as they were"),
                &oracles::p9_unchanged(
                    &files,
                    &driver::trust_files(w.m("bob")),
                    "the refused load",
                ),
            );
            back_to_main(&w, "bob")?;
        }
        Ok(())
    });
}

// ── Property 12: Size ──

/// A vault of `who` grown with filler shared values (sealed test-side under
/// the current `shared` key) until it is `target` bytes, one generation on and
/// signed again: the file a team has after a long life, near the limit.
fn fatten(v: &mut Vault4, who: &Member, target: usize) -> Result<(), String> {
    let id = v.vault_id().ok_or("no vault id")?;
    let key = v
        .audience_key(&Aud::Shared, who)
        .ok_or("cannot open shared")?;
    let (epoch, _) = v.envelope(&Aud::Shared).ok_or("no shared envelope")?;
    let put = |v: &mut Vault4, name: &str, len: usize| -> Result<(), String> {
        let b = vault4::binding(
            vault4::FORMAT_SEALED,
            &id,
            &Aud::Shared,
            Some(&epoch),
            &Slot::Secret(name.to_string()),
        );
        let blob = vault4::seal(&key, &epoch, &b, "x".repeat(len).as_bytes());
        let mut entry = Json::obj();
        entry.set("shared", Json::str(vault4::b64(&blob)));
        v.json
            .at_mut(&["secrets"])
            .ok_or("no secrets")?
            .set(name, entry);
        Ok(())
    };
    let mut i = 0;
    while v.bytes().len() + 2_000_000 < target {
        put(v, &format!("FILL{i}"), 1_000_000)?;
        i += 1;
    }
    let room = target.saturating_sub(v.bytes().len());
    put(
        v,
        "FILLZ",
        (room.saturating_sub(400) / 4 * 3).saturating_sub(57),
    )?;
    bump(v);
    v.sign(who);
    Ok(())
}

/// SPEC.md line 1538, property 12 (**Size**): "No write of a 4.0 file by this
/// release (save, keyed merge, keyless merge, conflicted merge, grant writes)
/// publishes a file over 8 MiB."
///
/// A team whose vault a member's own code grew to 30 KB under 8 MiB (filler
/// values under the shared key, signed). From that base, two forks each add a
/// value that fits on its own but not together: the keyed merge (and, in the
/// second pair of forks that also edit one value differently, the conflicted
/// merge, whose file would carry the other side's value) must be refused with
/// the vault file unchanged, and the keyless merges never write a file over the
/// limit. On main, small saves and a group go through, then grants are minted
/// until one would cross the limit: that write is refused, "larger than the
/// 8 MiB", with nothing written; and one save of a 100 KB value is refused
/// too. Every file a write produces is judged.
///
/// Witness: [`oracles::p12_size`] on every file written, and the unchanged
/// vault after each refusal.
/// Mutant: skip the 8 MiB check in the save and merge write path
/// (`VAULT_BLOB_LIMIT` in `src/git.rs`), or check the size before the
/// signature is added.
#[test]
fn row_pq_p12_size() {
    check("PQ-P12-size", |p| {
        let w = World::team(&["alice", "bob"])?;
        let alice = w.key("alice");
        driver::add(w.m("alice"), "DB", "db-1", None).need("alice stores a shared value")?;
        driver::add(w.m("alice"), "CONF", "c-0", None)
            .need("alice stores a value both forks will edit")?;
        w.commit_push("alice", "two values")?;
        let mut big = w.vault("alice")?;
        fatten(&mut big, &alice, vault4::BLOB_LIMIT - 30_000)?;
        p.require(
            big.bytes().len() < vault4::BLOB_LIMIT
                && big.bytes().len() > vault4::BLOB_LIMIT - 40_000,
            "the grown vault is just under 8 MiB",
        )?;
        w.publish("alice", &big.bytes(), "a vault near the limit")?;
        w.pull("bob")?;
        let base = w.head("alice")?;
        let room = vault4::BLOB_LIMIT.saturating_sub(w.m("alice").vault().len());
        let value = |c: &str| c.repeat(room * 6 / 10 * 3 / 4);

        p.reached();
        // two forks whose values fit on their own but not together
        for (tag, conflict) in [("k", false), ("c", true)] {
            fork(&w, &base, tag)?;
            driver::add(w.m("alice"), "LB", &value("l"), None)
                .need("alice adds a large value on her fork")?;
            driver::add(w.m("bob"), "RB", &value("r"), None)
                .need("bob adds a large value on his fork")?;
            if conflict {
                driver::add(w.m("alice"), "CONF", "c-l", None)
                    .need("alice edits the shared value")?;
                driver::add(w.m("bob"), "CONF", "c-r", None).need("bob edits the shared value")?;
            }
            for m in ["alice", "bob"] {
                let size = w.m(m).vault().len();
                judge(
                    p,
                    format!("{m}'s save on fork {tag} fits"),
                    &oracles::p12_size(&w.m(m).vault(), "a save"),
                );
                p.require(
                    size < vault4::BLOB_LIMIT,
                    format!("{m}'s fork {tag} is under the limit on its own"),
                )?;
            }
            publish_forks(&w)?;
            for (ours, theirs, branch) in [
                ("alice", format!("origin/{tag}-r"), format!("{tag}-l")),
                ("bob", format!("origin/{tag}-l"), format!("{tag}-r")),
            ] {
                w.git(ours, &["checkout", "-q", "-f", &branch])?;
                for keyless in [false, true] {
                    let t = trial(&w, ours, &theirs, keyless)?;
                    let way = if keyless { "without a key" } else { "keyed" };
                    let what = format!(
                        "{} merge of fork {tag} by {ours}",
                        if conflict {
                            format!("a conflicted, {way}")
                        } else {
                            way.to_string()
                        }
                    );
                    judge(
                        p,
                        format!("{what} writes no file over 8 MiB"),
                        &oracles::p12_size(&t.merged.file, &what),
                    );
                    if !keyless {
                        p.target(
                            !t.merged.clean(),
                            format!("{what} is refused: the merged file would be over 8 MiB"),
                        );
                        p.target(
                            t.merged.file == t.ours,
                            format!("{what} leaves the vault file unchanged"),
                        );
                    }
                }
            }
        }

        // saves and grants on main, up to the limit
        back_to_main(&w, "alice")?;
        driver::add(w.m("alice"), "SMALL", "x", None)
            .need("alice stores a small value near the limit")?;
        judge(
            p,
            "a small save near the limit",
            &oracles::p12_size(&w.m("alice").vault(), "a save"),
        );
        driver::group_create(w.m("alice"), "grp").need("alice creates a group near the limit")?;
        judge(
            p,
            "a group near the limit",
            &oracles::p12_size(&w.m("alice").vault(), "a group"),
        );
        let gf = w.grant_file("g");
        let mut refused = false;
        for i in 0..30 {
            let before = w.m("alice").vault();
            let ran = driver::grant(w.m("alice"), &format!("g{i}"), &["DB"], &gf, false);
            judge(
                p,
                format!("grant g{i}"),
                &oracles::p12_size(&w.m("alice").vault(), &format!("minting grant g{i}")),
            );
            if !ran.ok {
                refused = true;
                p.target(
                    w.m("alice").vault() == before,
                    "a grant refused for its size leaves the vault file unchanged",
                );
                p.target(
                    ran.says("larger than the 8 MiB"),
                    format!("the refusal says why: {}", ran.summary()),
                );
                break;
            }
        }
        p.target(refused, "a grant write that would cross 8 MiB is refused");
        let before = w.m("alice").vault();
        let huge = driver::add(w.m("alice"), "HUGE", &"h".repeat(100_000), None);
        p.target(!huge.ok, "a save that would cross 8 MiB is refused");
        p.target(
            w.m("alice").vault() == before,
            "a save refused for its size leaves the vault file unchanged",
        );
        p.target(
            huge.says("larger than the 8 MiB") && huge.says("nothing was written"),
            format!("the refusal says why: {}", huge.summary()),
        );
        Ok(())
    });
}

// ── CLI surface to move into driver.rs ──

/// A keyed load that cannot write the pin: `MURK_NO_SIGNER_PIN` is set
/// (SPEC.md rule 7: "a 4.0 load under `MURK_NO_SIGNER_PIN` still works").
fn load_no_pin(m: &Machine) -> Ran {
    driver::murk_env(m, &["export", "--json"], &[("MURK_NO_SIGNER_PIN", "1")])
}

/// Run `f` with `m`'s pin directory read-only. `None` when the directory
/// stays writable (a process with every privilege), where `f` is not run.
fn with_read_only_pin_dir<T>(m: &Machine, f: impl FnOnce() -> T) -> Result<Option<T>, String> {
    let dir = driver::pin_dir(m);
    let was = fs::metadata(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .permissions();
    let mut read_only = was.clone();
    read_only.set_readonly(true);
    fs::set_permissions(&dir, read_only).map_err(|e| e.to_string())?;
    let probe = dir.join("probe");
    let writable = fs::write(&probe, b"").is_ok();
    if writable {
        let _ = fs::remove_file(&probe);
    }
    let out = (!writable).then(f);
    fs::set_permissions(&dir, was).map_err(|e| e.to_string())?;
    Ok(out)
}

/// A save, a grant write, a revoke and a keyed merge by `m`, each under
/// `env`, with what it returned; for the merge also the file it left as ours.
fn refused_writes(
    m: &Machine,
    base: &[u8],
    ours: &[u8],
    theirs: &[u8],
    grant_file: &Path,
    env: &[(&str, &str)],
) -> Vec<(&'static str, Ran, Option<Vec<u8>>)> {
    let out = grant_file.display().to_string();
    let mut runs: Vec<(&'static str, Ran, Option<Vec<u8>>)> = vec![
        ("a save", driver::murk_env(m, &["rm", "DB"], env), None),
        (
            "a grant write",
            driver::murk_env(
                m,
                &[
                    "agent", "grant", "--name", "ci", "--out", &out, "--force", "--only", "DB",
                ],
                env,
            ),
            None,
        ),
        (
            "a revoke",
            driver::murk_env(m, &["circle", "revoke", "carol", "--yes"], env),
            None,
        ),
    ];
    if let Ok((ran, merged)) = driver::merge_driver(m, base, ours, theirs, env) {
        runs.push(("a keyed merge", ran, Some(merged)));
    }
    runs
}

/// The three files of a merge: base, ours and theirs.
type MergeInputs = (Vec<u8>, Vec<u8>, Vec<u8>);

/// `a` saves a shared value on the new branch `side`, `b` saves one on `main`;
/// both are pushed. Returns the inputs of `b`'s keyed merge of `side`.
fn diverged(w: &World, a: &str, b: &str) -> Result<MergeInputs, String> {
    w.pull(a)?;
    w.pull(b)?;
    w.branch(a, "side")?;
    driver::add(w.m(a), "S1", "s-1", None).need(&format!("{a} stores a value on side"))?;
    w.commit_push(a, "side")?;
    w.checkout(a, "main")?;
    driver::add(w.m(b), "B1", "b-1", None).need(&format!("{b} stores a value on main"))?;
    w.commit_push(b, "main")?;
    w.fetch(b)?;
    let base = w.git(b, &["merge-base", "HEAD", "origin/side"])?;
    let mb = w.m(b);
    Ok((mb.vault_at(&base), mb.vault(), mb.vault_at("origin/side")))
}

/// Set the overall mark of `m`'s trust file to `mark`.
fn set_mark(m: &Machine, mark: u64) -> Result<(), String> {
    let path = driver::pq_file(m).ok_or("no trust file")?;
    // The harness's own JSON keeps every object's key order, so the lists
    // stay sorted by their canonical JSON as murk wrote them.
    let mut file = Json::parse(&fs::read(&path).map_err(|e| e.to_string())?)?;
    file.set("generation", Json::num(mark));
    fs::write(&path, file.pretty()).map_err(|e| e.to_string())
}

/// A murk command on a legacy machine whose `HOME` and working directory are
/// `dir`, run as the 3.x key `secret`.
fn legacy_run(dir: &Path, secret: &str, args: &[&str]) -> Ran {
    match crate::common::murk(dir, secret).args(args).output() {
        Ok(out) => Ran::of(&out),
        Err(e) => Ran {
            ok: false,
            code: None,
            stdout: String::new(),
            stderr: format!("could not run murk: {e}"),
        },
    }
}

/// The trust files of a machine whose `HOME` is `home`.
fn legacy_trust_files(home: &Path) -> BTreeMap<String, Vec<u8>> {
    let dir = home.join(".config").join("murk").join("signer-pins");
    let mut out = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for e in entries.flatten() {
            if let (Some(name), Ok(bytes)) = (
                e.file_name().to_str().map(str::to_string),
                fs::read(e.path()),
            ) {
                out.insert(name, bytes);
            }
        }
    }
    out
}
