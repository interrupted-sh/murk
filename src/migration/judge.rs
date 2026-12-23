// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The migration judgement (SPEC.md, Moving a 3.x vault to 4.0, M6 and M7).
//!
//! A 4.0 file with `migrated`, at a vault id this machine holds as 3.x, is a
//! switch. Before this machine records any 4.0 fact for the id, it judges the
//! switch against its own 3.x records, in the steps of M6:
//!
//! 1. the format: the vault passed every 4.0 check, `migrated` is well formed
//!    and the vault is numbered above `base_generation`;
//! 2. the switch and its base in the git history ([`history`]); the base is
//!    judged as a current 3.x load on the branch would judge it, with a
//!    history that ends at its commit, recording nothing;
//! 3. each statement from L to P ([`handover::verify`], currency, the cuts of
//!    every place, rule 3, uniqueness, the proof of its old signature);
//! 4. the standing the legacy keys carry to the new ones, never growing
//!    ([`seed`]);
//! 5. the switch changes keys only ([`compare`]), M7;
//! 6. the signer and the makers of the audience keys.
//!
//! Every refusal writes nothing. When every step passes, the first
//! recording ([`write_first_recording`]) writes the kept 3.x records, the
//! trust file the steps seeded with the switch recorded as a current load, the
//! witness and the pin marker, in the order of M13.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::crypto::MurkIdentity;
use crate::handover::{self, Handover, Judge, Statement, Unproven};
use crate::load::JudgedBase;
use crate::migration::records::MoveRecords;
use crate::migration::recover::{self, Kept};
use crate::migration::{compare, history, stage, unchecked};
use crate::pins::TrustPin;
use crate::pqtrust::{self, LegacyCopy, LegacyCut, LegacyPin, Mapped, MoveRecord, PqTrust, Txn};
use crate::recipients::{canonical_recipient, same_recipient, truncate_pubkey};
use crate::trust;
use crate::types::{self, GroupStaging, PrivateStaging};
use crate::validate::{show, show_key};
use crate::vault4::format::{self, Migrated, Vault4};
use crate::vault4::{self, Member, Opened, SwitchRecording, check, registry};

/// Which keyed mode runs the judgement (SPEC.md, M6): a current load,
/// `murk trust` and a keyed merge record; a load of history (a branch this
/// machine never accepted, a detached HEAD) judges for display only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    CurrentLoad,
    Trust,
    Merge,
    History,
}

/// A switch the judgement accepted, with everything its first recording
/// writes.
pub struct Judged {
    /// This machine's records for the id as the steps seeded them from its 3.x
    /// records, before the switch is recorded as a current load.
    pub seeded: PqTrust,
    /// The 3.x pins and sidecars read, kept at `pq-<vault id>.legacy`.
    pub legacy: LegacyCopy,
    /// The switch's exact bytes, as the file at the path holds them.
    pub switch_bytes: Vec<u8>,
    /// Whether the switch is the working file and not committed: its first
    /// recording keeps the switch's bytes first (M13).
    pub uncommitted: bool,
    /// The commit that holds the base.
    pub base_commit: String,
    /// The base's 3.x fork fingerprint.
    pub base_fork: String,
    /// The vault path the judgement ran for.
    pub vault_path: String,
    /// Whether the load only displays the vault: a branch this machine never
    /// accepted, a detached HEAD, or a judgement made for display.
    pub history: bool,
    /// Each audience neither key opens, so the comparison of M7 could not
    /// look at its values (SPEC.md, M7, What the comparison opens).
    pub unchecked: Vec<String>,
    /// How far the run compared the switch with its base. It decides only
    /// the advice of the refusal under CI ([`ci_refusal`]).
    pub compared: Compared,
    /// Whether this judges the recovery from a recorded losing switch
    /// (SPEC.md, M10), which no load records.
    pub recovery: bool,
    /// Each statement of the move, for the review of `murk trust`.
    pub statements: Vec<StatementReview>,
    /// What only a person may accept in `murk trust` (SPEC.md, M14,
    /// Reviewable), each as the refusal every other mode gives for it: a base
    /// that cannot be found or judged, a statement the move wraps a group to
    /// that this machine cannot prove, each change M7 found. Always empty
    /// outside [`Mode::Trust`], which refuses instead.
    pub findings: Vec<String>,
    /// The base, found or not, and why it was refused (SPEC.md, M14).
    pub base_note: String,
    /// Each new audience key with its maker and the maker's standing.
    pub makers: Vec<String>,
    /// What accepting the review records on the reviewer's word, each as a
    /// line the review shows before it asks: the signer's pair confirmed,
    /// and each other new pair this machine held none for, on the signer's
    /// word. Nothing a record already holds is listed.
    pub on_word: Vec<String>,
    /// Each agent grant of the base that the switch drops (SPEC.md, M12).
    pub grants_dropped: Vec<String>,
    /// Each owner of private values whose statement this machine does not
    /// prove and whose pair only the switcher's run compared
    /// ([`Ctx::compared`]), as a message names them. Empty outside the
    /// judgement of the switcher's own switch. No other load counts that
    /// comparison, so a switch stopped before it is recorded needs a review
    /// here for each of them (SPEC.md, M13, Each stop).
    pub compared_owners: Vec<String>,
    /// Each audience of a later revision that the review would take with no
    /// comparison, because no legacy key this run holds opens its 3.x side
    /// (SPEC.md, M7). Empty outside [`Mode::Trust`], which refuses instead.
    pub uncompared: Vec<Uncompared>,
    /// The 3.x pins as they were when read: a recording refuses when they
    /// are not so under its lock.
    states: handover::PinStates,
    pub(crate) recording: SwitchRecording,
}

/// One statement of the move as `murk trust` shows it (SPEC.md, M14): who,
/// the new full pair, and whether this machine proves it.
pub struct StatementReview {
    pub name: String,
    pub old: String,
    pub recipient: String,
    pub signer: String,
    pub proven: bool,
    /// Its standing on this machine: how the old key is held, whether it is
    /// trusted, and why a statement is not proven.
    pub standing: String,
}

/// What `murk trust` adds to the judgement of a move.
#[derive(Clone, Debug, Default)]
pub struct Ctx<'a> {
    /// The pin file the person chose as the anchor at a place that has none
    /// (SPEC.md, Which 3.x records judge a move, A place with no anchor).
    pub anchor_file: Option<String>,
    /// The recovery from a recorded losing switch this judges (SPEC.md, M10):
    /// the records this machine holds and the 3.x records it kept.
    pub recovery: Option<&'a Kept>,
    /// The pairs (recipient fingerprint, signer fingerprint) that the
    /// switcher's own run compared with `--pair` or at a terminal, which the
    /// judgement of the switch before it publishes counts as proof of those
    /// statements for the owner of a private value (SPEC.md, M6, step 6). Only
    /// that judgement has any; a load, a review and a merge never do, and
    /// nothing is recorded for them.
    pub compared: &'a [(String, String)],
}

/// An audience of a later revision taken with no comparison
/// ([`Judged::uncompared`]).
pub struct Uncompared {
    /// Its label, as `migration.unchecked` names it.
    pub label: String,
    /// Which keys on this machine could still compare it.
    pub route: unchecked::KeyRoute,
}

/// How far a run compared the switch with its base (SPEC.md, M7 and M14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compared {
    /// With the legacy key, against the base found and judged: only what
    /// neither key opens was not compared.
    Full,
    /// The base was found, and the run held no legacy key.
    NoKey,
    /// The base was found and judged with the legacy key, and refused.
    BaseRefused,
    /// The base was not found in this checkout's history.
    BaseMissing,
    /// The run held no legacy key, and no statement of the move hands one
    /// over to the loading key, so it has none of its own to give.
    NotInMove,
}

/// How much of the base this machine could read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    /// Opened with the legacy key: its meta and every audience it opens.
    Full,
    /// Its header only: no legacy key, or the base was refused.
    Header,
    /// Not found.
    Missing,
}

/// What only a person may accept: in `murk trust` each is shown and kept for
/// the question; in every other mode the first is the refusal.
struct Findings {
    mode: Mode,
    list: Vec<String>,
}

impl Findings {
    fn soft(&mut self, message: String) -> Result<(), String> {
        if self.mode == Mode::Trust {
            self.list.push(message);
            Ok(())
        } else {
            Err(message)
        }
    }
}

/// How a statement's old signature is proven on this machine (SPEC.md, M6,
/// step 3).
#[derive(Clone, Debug)]
enum Proof {
    /// By the key the anchor holds for L, independently confirmed or
    /// counting by the vouching rule.
    Anchor,
    /// By the key the base's registry gives L, which the base's judgement
    /// believes by the vouching rule, on the word of `adder`.
    Registry { adder: String },
    /// By no key.
    Unproven,
}

/// One statement of `migrated`, checked.
struct Stmt {
    old: String,
    name: String,
    h: Handover,
    new_fp: String,
    proof: Proof,
    /// Its standing on this machine, for the review.
    standing: String,
}

impl Stmt {
    fn proven(&self) -> bool {
        !matches!(self.proof, Proof::Unproven)
    }

    /// Whether the switcher's run compared this statement's exact pair
    /// ([`Ctx::compared`]).
    fn compared(&self, pairs: &[(String, String)]) -> bool {
        let signer = self.h.signer_fp.to_string();
        pairs.iter().any(|(r, s)| *r == self.new_fp && *s == signer)
    }

    /// How a message names the member.
    fn who(&self) -> String {
        format!("{} ({})", show(&self.name), show_key(&self.old))
    }
}

fn canon(key: &str) -> String {
    canonical_recipient(key).into_owned()
}

/// "the move hands bob (age1…) over to recipient SHA256:…, but WHY. Nothing was
/// changed" (SPEC.md, M6, step 3).
fn hands(name: &str, old: &str, to: &str, why: &str) -> String {
    format!(
        "the move hands {} ({}) over to recipient {to}, but {why}. Nothing was changed",
        show(name),
        show_key(old)
    )
}

/// The refusal when the switch or its base cannot be found, or the base is
/// refused (SPEC.md, M6, step 2).
fn cannot_judge(path: &Path, id: &str, base: &str, why: &str) -> String {
    format!(
        "{} moved vault {id} to post-quantum keys from a 3.x revision this machine cannot judge ({base}). Nothing was changed. Pull the full history, or review the move with `murk trust` at a terminal\n{why}",
        path.display()
    )
}

/// The refusal of a first load of a move with no legacy key (SPEC.md, M7,
/// What the comparison opens).
pub const NO_RETIRING_KEY: &str = "the first load of the move on this machine compares the post-quantum vault with its 3.x revision, which only your legacy key opens. Run it with --retiring-key FILE, or review the move with `murk trust` at a terminal. Nothing was changed";

/// Judge the switch `candidate` at `path` for `me`, the operator, with
/// `retiring`, the legacy key that opens the 3.x base (SPEC.md, M6 and M7).
/// Nothing is written. `Err` is the refusal.
pub fn judge_move(
    path: &Path,
    candidate: &Vault4,
    me: &Member,
    retiring: Option<&MurkIdentity>,
    mode: Mode,
) -> Result<Judged, String> {
    let header = check::header(candidate)?;
    judge(
        path,
        candidate.clone(),
        header,
        me,
        retiring,
        mode,
        &[],
        None,
        &Ctx::default(),
    )
    .map(|(j, _)| j)
}

/// Judge the kept switch `candidate` at `path` as the recovery from the move
/// `kept` records (SPEC.md, M10), in `murk trust`'s mode: against the 3.x
/// records that `pq-<vault id>.legacy` kept and the cuts of every 3.x pin
/// still on this machine, with every hard check of M14. Nothing is written.
pub fn judge_recovery(
    path: &Path,
    candidate: &Vault4,
    me: &Member,
    retiring: Option<&MurkIdentity>,
    kept: &Kept,
) -> Result<Judged, String> {
    let header = check::header(candidate)?;
    judge(
        path,
        candidate.clone(),
        header,
        me,
        retiring,
        Mode::Trust,
        &[],
        None,
        &Ctx {
            anchor_file: None,
            recovery: Some(kept),
            compared: &[],
        },
    )
    .map(|(j, _)| j)
}

/// [`judge_move`] for a switch not written yet: `candidate`, whose exact
/// bytes are `candidate_bytes`, is not the file at `path` (that is still the
/// 3.x base, HEAD's file). It is taken as the uncommitted working file: the
/// base is HEAD's file at the path, and the switch is never looked for in
/// the history. Nothing is written; the result stays valid after the switch
/// is renamed into place ([`write_first_recording`]). `compared` holds the
/// pairs the switcher's run compared ([`Ctx::compared`]).
pub fn judge_candidate(
    path: &Path,
    candidate: &Vault4,
    candidate_bytes: &[u8],
    me: &Member,
    retiring: Option<&MurkIdentity>,
    compared: &[(String, String)],
) -> Result<Judged, String> {
    let header = check::header(candidate)?;
    judge(
        path,
        candidate.clone(),
        header,
        me,
        retiring,
        Mode::CurrentLoad,
        &[],
        Some(candidate_bytes),
        &Ctx {
            compared,
            ..Ctx::default()
        },
    )
    .map(|(j, _)| j)
}

/// Open the switch `v` at `path` for `me` under the judgement: the load of a
/// vault at an id this machine holds as 3.x. The vault opens under the records
/// the judgement seeded; [`vault4::record_open`] then writes them.
pub(crate) fn open_move(
    path: &Path,
    v: Vault4,
    h: check::Header,
    me: &Member,
    retiring: Option<&MurkIdentity>,
    mode: Mode,
    repair: &[&str],
    ctx: &Ctx<'_>,
) -> Result<Opened, String> {
    let (judged, mut opened) = judge(path, v, h, me, retiring, mode, repair, None, ctx)?;
    opened.judged = Some(Box::new(judged));
    Ok(opened)
}

/// The steps of M6 and M7, in order.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)] // one block per step of M6, in order
fn judge(
    path: &Path,
    candidate: Vault4,
    header: check::Header,
    me: &Member,
    retiring: Option<&MurkIdentity>,
    mode: Mode,
    repair: &[&str],
    in_memory: Option<&[u8]>,
    ctx: &Ctx<'_>,
) -> Result<(Judged, Opened), String> {
    let vault_path = path.to_string_lossy().into_owned();
    let mut findings = Findings {
        mode,
        list: Vec::new(),
    };
    let id = candidate.body.vault_id.clone();
    let migrated = candidate
        .body
        .migrated
        .clone()
        .ok_or("internal error: the migration judgement needs `migrated`")?;

    // 1. Format: the strict reader and the header checks ran; the vault is
    // numbered above the base.
    if candidate.body.generation <= migrated.base_generation {
        return Err(format!(
            "{} is numbered {}, which is not above the base generation {} its `migrated` names. Nothing was changed",
            path.display(),
            candidate.body.generation,
            migrated.base_generation
        ));
    }
    let bytes = match in_memory {
        Some(b) => b.to_vec(),
        None => vault4::read_file(path).map_err(|e| format!("{}: {e}", path.display()))?,
    };
    let candidate_bytes = if format::parse(&bytes).is_ok_and(|v| v == candidate) {
        bytes
    } else {
        candidate.to_bytes()
    };
    let records = match ctx.recovery {
        Some(kept) => recover::records(&id, &vault_path, kept)?,
        None => MoveRecords::read_anchored(&id, &vault_path, ctx.anchor_file.as_deref())?,
    };
    let Some(anchor) = records.anchor.clone() else {
        return Err(format!(
            "vault {id} has 3.x trust records on this machine ({}), but none for {}. Nothing was changed. Run `murk trust` at a terminal to choose which of them judge this move, or check out the 3.x base commit on a branch here and run `murk trust` there first",
            records.places.join(", "),
            path.display()
        ));
    };

    // 2. The switch and the base. What a person may accept at a terminal (a
    // base that is not found or not judged, M14) is kept as a finding; every
    // other mode refuses it.
    let abs = std::path::absolute(path).map_err(|e| e.to_string())?;
    let head = crate::git::head_state(&abs);
    let located = (|| {
        let found = history::find(path, &candidate, in_memory.is_some()).map_err(|m| {
            let why = match m {
                history::Missing::NoHistory => {
                    "the vault is not in a git history this machine reads"
                }
                history::Missing::NoSwitch => {
                    "no revision of the vault in the first 1,000 of the history is the switch"
                }
                history::Missing::NoBase => {
                    "the switch's commit has no 3.x revision of the path before it"
                }
            };
            cannot_judge(path, &id, &migrated.base, why)
        })?;
        let base_text = String::from_utf8(found.base_bytes.clone())
            .map_err(|_| cannot_judge(path, &id, &migrated.base, "the base is not text"))?;
        let base_vault = crate::vault::parse(&base_text).map_err(|e| {
            cannot_judge(
                path,
                &id,
                &migrated.base,
                &format!("the base does not read: {e}"),
            )
        })?;
        if base_vault.vault_id != id
            || base_vault.generation != migrated.base_generation
            || trust::vault_fingerprint(&base_vault) != migrated.base
        {
            return Err(cannot_judge(
                path,
                &id,
                &migrated.base,
                "the revision the switch replaced is not the base its `migrated` names",
            ));
        }
        Ok((found, base_vault))
    })();
    let (found, base_vault) = match located {
        Ok((found, base_vault)) => (Some(found), Some(base_vault)),
        Err(why) => {
            findings.soft(why)?;
            (None, None)
        }
    };
    // With no legacy key only `murk trust` goes on, to a review that says
    // what it could not compare (M14).
    let mut base_note = if base_vault.is_some() {
        format!(
            "found: the 3.x revision {} of generation {}",
            migrated.base, migrated.base_generation
        )
    } else {
        findings.list.last().cloned().unwrap_or_default()
    };
    let (base, known) = match (base_vault, found.as_ref(), retiring) {
        (Some(vault), Some(found), Some(key)) => {
            match crate::load::judge_base(
                &vault_path,
                vault.clone(),
                key,
                &anchor,
                &head,
                &found.base_commit,
            ) {
                Ok(base) => (base, Known::Full),
                Err(why) => {
                    let why = cannot_judge(path, &id, &migrated.base, &why);
                    findings.soft(why.clone())?;
                    base_note = format!("found, and refused: {why}");
                    (reduced_base(vault, &anchor), Known::Header)
                }
            }
        }
        (Some(vault), _, None) if mode == Mode::Trust => {
            (reduced_base(vault, &anchor), Known::Header)
        }
        (Some(_), _, None) => return Err(NO_RETIRING_KEY.to_string()),
        _ => (missing_base(&id, &migrated, &anchor), Known::Missing),
    };
    let reduced = known != Known::Full;

    // The steps below judge the switch itself. A later revision is judged
    // afterwards, as a 4.0 load against the records the switch seeds
    // (SPEC.md, M6, step 2), so `migration.switch` is the switch's.
    let later = found.as_ref().is_some_and(|f| f.switch != candidate);
    let switch = found
        .as_ref()
        .map_or_else(|| candidate.clone(), |f| f.switch.clone());
    let switch_header = check::header(&switch)?;
    let switch_bytes = if later {
        switch.to_bytes()
    } else {
        candidate_bytes
    };
    // The switch's own meta: its names and its groups, which the hard checks
    // read before anything is judged by this machine's 4.0 rules (M14).
    vault4::judge_record_free(&switch, &switch_header, me, path)?;
    let switch_meta = vault4::open_meta(&switch, &switch_header, me)?;

    // 3. Each statement.
    let stmts = statements(
        &switch,
        &migrated,
        &Basis {
            base: &base,
            known,
            names: &switch_meta.recipients,
        },
        &anchor,
        &records,
    )?;
    // A switch whose group holds the new key of a member this machine
    // recorded leaving it is refused, in every review too (M6 step 3, M14).
    for s in stmts.values() {
        cuts_in_groups(&switch_meta.groups, &records, s)?;
    }
    // Every legacy key this machine's 3.x records hold has a statement in
    // the move or a removal recorded here (M6, step 4): a key with neither
    // would leave a group or a deleted-group standing with a member the
    // trust file cannot name. No review accepts that (M14, hard refusals).
    let held = held_keys(
        (known != Known::Missing).then(|| base_members(&base)),
        &base.after,
        &records,
    );
    let names = (known == Known::Full).then_some(&base.murk.recipients);
    no_statement(&held, names, &records, |k| stmts.contains_key(k))?;
    let map: BTreeMap<String, String> = stmts
        .values()
        .map(|s| (s.old.clone(), s.new_fp.clone()))
        .collect();

    // 4. The standing that carries, and never grows.
    let mut seeded = seed(&switch, &migrated, &base, &records, &stmts, &map)?;
    // A recovery keeps what this machine recorded, and the kept move's keys
    // take the standing their legacy keys have (SPEC.md, M10).
    if let Some(kept) = ctx.recovery {
        seeded = recover::fold(kept, &seeded, &map)?;
    }
    // The value record of rule 14 starts at the switch (M9). Its groups are
    // the switch's own: M7 holds them to the base's, mapped.
    let groups = switch_meta.groups.clone();
    vault4::seed_value_record(&mut seeded, &switch, &groups, me);

    // 6. The makers of the audience keys (the signer is judged as the vault
    // opens, by the records just seeded).
    let signer = crate::pq::Fingerprint::from_bytes(switch_header.signer).to_string();
    let made = makers(
        &Makers {
            candidate: &switch,
            migrated: &migrated,
            base: &base,
            known,
            stmts: &stmts,
            seeded: &seeded,
            groups: &groups,
            signer: &signer,
            names: &switch_meta.recipients,
            compared: ctx.compared,
        },
        &mut findings,
    )?;
    // What a person accepts at a terminal rests on their word: the signer's
    // pair is confirmed, and every other new pair is held on the signer's
    // word (SPEC.md, M14, Reviewable).
    if mode == Mode::Trust
        && !made.signer_counts
        && let Some(s) = stmts.values().find(|s| s.new_fp == signer)
    {
        findings.soft(format!(
            "{} signed the switch, but this machine does not count their pair yet ({})",
            show(&s.name),
            s.standing
        ))?;
    }
    // A statement this machine cannot prove leaves its legacy key unresolved
    // here, and the move is refused (M6, step 4). Only a person at a
    // terminal accepts it, on the signer's word, which is never taken under
    // `--yes` (M14); the switcher's own run counts a pair it compared (M6,
    // step 6).
    for s in stmts
        .values()
        .filter(|s| !s.proven() && !s.compared(ctx.compared))
    {
        findings.soft(unproven_refusal(s, mode))?;
    }
    let on_word = if mode == Mode::Trust
        && (stmts.values().any(|s| !s.proven()) || !made.unmade.is_empty() || !made.signer_counts)
    {
        on_reviewer_word(&mut seeded, &stmts, &signer)?
    } else {
        Vec::new()
    };

    // The switch opens under the seeded records: its signer, its epochs and
    // its values are judged by the 4.0 rules.
    // The key of each group was made by its stager (step 6); a stager with no
    // standing here is shown to the reviewer instead.
    let made_by: BTreeMap<String, String> = migrated
        .groups
        .iter()
        .filter_map(|(g, mg)| {
            // Only a person at a terminal waives the maker of a key (M14);
            // `unmade` is empty in every other mode.
            let maker = if made.unmade.contains(g) {
                String::new()
            } else {
                stmts.get(&canon(&mg.by))?.new_fp.clone()
            };
            Some((g.clone(), maker))
        })
        .collect();
    let pre = vault4::Preflight::seeded(
        switch,
        switch_header,
        recover::for_open(ctx.recovery, &seeded, path),
        path,
        made_by,
    );
    let opened = vault4::open_repairing(path, pre, me, repair)?;

    // 5. The switch changes keys only. With no legacy key the checks that
    // need only the switch and this machine's records still run (M14, hard
    // refusals); what needs the base is listed as not compared.
    compare::roster(&compare::Roster {
        opened: &opened,
        base: (known != Known::Missing).then_some(&base),
        migrated: &migrated,
        map: &map,
    })?;
    if let Some(kept) = ctx.recovery {
        recover::cuts_hold(kept, &opened, &map)?;
    }
    let in_move = map.values().any(|k| *k == me.recipient_fp().to_string());
    let compared = match (known, retiring) {
        (Known::Full, _) => Compared::Full,
        (Known::Header, Some(_)) => Compared::BaseRefused,
        _ if !in_move => Compared::NotInMove,
        (Known::Missing, _) => Compared::BaseMissing,
        (Known::Header, None) => Compared::NoKey,
    };
    // Each line the review shows for what could not be compared, with the
    // label of the audience it names, when it names one.
    let mut unchecked: Vec<(Option<String>, String)> = match (known, retiring) {
        (Known::Full, Some(legacy)) => {
            let inputs = compare::Inputs {
                opened: &opened,
                base: &base,
                migrated: &migrated,
                map: &map,
                me,
                legacy,
                base_fork: &migrated.base,
            };
            compare::key_is_yours(&inputs)?;
            // A difference the comparison finds is no review's to accept:
            // only what it could not compare is (M14, Hard refusals). What
            // neither key opens is recorded, and compared by the first later
            // load that opens it (M7, What the comparison opens).
            let found = compare::keys_only(&inputs)?;
            if let Some(m) = seeded.migration.as_mut() {
                m.unchecked = found.iter().map(|u| u.label.clone()).collect();
            }
            found
                .into_iter()
                .map(|u| {
                    let line = format!(
                        "could not compare {}: neither key opens it, so it is listed for the first later load that opens it",
                        u.shown
                    );
                    (Some(u.label), line)
                })
                .collect()
        }
        (Known::Missing, _) => vec![(
            None,
            "could not compare: the 3.x revision was not found, so its meta, its recipients, its groups and every audience of the switch were not compared (no base)".to_string(),
        )],
        (_, Some(_)) => vec![(
            None,
            "could not compare: the 3.x revision was found but not judged (see above), so its meta and every audience of the switch were not compared".to_string(),
        )],
        _ => vec![
            (None, could_not_compare(&opened)),
            (
                None,
                "could not compare: whether each statement in `migrated` is the one in the 3.x revision's meta (no legacy key)".to_string(),
            ),
        ],
    };
    // Without the base, the groups of the switch are shown against what this
    // machine recorded for them, never judged by it.
    if reduced {
        let deleted: BTreeSet<&String> = migrated.delete_groups.iter().collect();
        let held = trust::canonical_groups(&base.murk.groups);
        let want: BTreeMap<&String, BTreeSet<String>> = held
            .iter()
            .filter(|(g, _)| !deleted.contains(g))
            .map(|(g, m)| (g, m.iter().filter_map(|l| map.get(l).cloned()).collect()))
            .collect();
        let names: BTreeSet<&String> = want
            .keys()
            .copied()
            .chain(opened.meta.groups.keys())
            .collect();
        for g in names {
            if want.get(g) != opened.meta.groups.get(g).cloned().as_ref() {
                findings.soft(format!(
                    "the members of group {} in the move are not the ones this machine recorded for it",
                    show(g)
                ))?;
            }
        }
    }

    // A branch this machine never accepted and a detached HEAD only display
    // the vault; `murk trust` and a merge record wherever they run.
    let history_load = match mode {
        Mode::History => true,
        Mode::Trust | Mode::Merge => false,
        Mode::CurrentLoad => match &head {
            crate::git::HeadState::Branch(b) => !anchor.branches.contains_key(b),
            crate::git::HeadState::Detached | crate::git::HeadState::NotARepo => true,
        },
    };
    debug_assert!(!reduced || mode == Mode::Trust);
    let recording = SwitchRecording::of(path, &opened, me);
    // A later revision loads as a 4.0 load of the records this recording
    // leaves (SPEC.md, M6, step 2).
    let mut uncompared = Vec::new();
    let opened = if later {
        // An audience the comparison of the switch could not open, which the
        // key opens in the later revision (a group it joined after the
        // move), is compared first. With no legacy key that opens its 3.x
        // side, only a person at a terminal takes it, uncompared (SPEC.md,
        // M7). Either way it is not listed: this first recording settles it.
        if let Some(m) = seeded.migration.clone()
            && !m.unchecked.is_empty()
        {
            let later_meta = vault4::open_meta(&candidate, &header, me)?;
            let me_fp = me.recipient_fp().to_string();
            for label in unchecked::opened_by(&m, &me_fp, |g| {
                later_meta
                    .groups
                    .get(g)
                    .is_some_and(|ms| ms.contains(&me_fp))
            }) {
                match unchecked::compare(path, &candidate, me, &m, std::slice::from_ref(&label)) {
                    Ok(()) => {}
                    Err(unchecked::Refusal::NoKey(why, route)) if mode == Mode::Trust => {
                        findings.soft(format!(
                            "{} was never compared with its 3.x revision on this machine: {why}",
                            unchecked::shown(&label)
                        ))?;
                        uncompared.push(Uncompared {
                            label: label.clone(),
                            route,
                        });
                    }
                    Err(r) => return Err(r.message().to_string()),
                }
                if let Some(m) = seeded.migration.as_mut() {
                    m.unchecked.retain(|l| *l != label);
                }
                unchecked.retain(|(l, _)| l.as_deref() != Some(label.as_str()));
            }
        }
        let mut after = seeded.clone();
        vault4::record_switch(&mut after, &recording)?;
        let pre = vault4::Preflight::seeded(candidate, header, after, path, BTreeMap::new());
        vault4::open_repairing(path, pre, me, repair)?
    } else {
        opened
    };
    let legacy = LegacyCopy::new(
        &id,
        recording.fork(),
        records.anchor_file.clone(),
        records
            .pins
            .iter()
            .map(|(file, pin)| LegacyPin {
                file: file.clone(),
                pin: pin.clone(),
                sidecar: (pin.sidecar != crate::pins::Sidecar::default())
                    .then(|| pin.sidecar.clone()),
            })
            .collect(),
    );
    Ok((
        Judged {
            seeded,
            legacy,
            switch_bytes,
            uncommitted: found.as_ref().is_some_and(|f| f.uncommitted),
            base_commit: found.map(|f| f.base_commit).unwrap_or_default(),
            base_fork: migrated.base.clone(),
            vault_path,
            history: history_load,
            unchecked: unchecked.into_iter().map(|(_, line)| line).collect(),
            compared,
            recovery: ctx.recovery.is_some(),
            statements: stmts
                .values()
                .map(|s| StatementReview {
                    name: s.name.clone(),
                    old: s.old.clone(),
                    recipient: s.new_fp.clone(),
                    signer: s.h.signer_fp.to_string(),
                    proven: s.proven(),
                    standing: s.standing.clone(),
                })
                .collect(),
            findings: findings.list,
            base_note,
            makers: made.lines,
            compared_owners: made.compared_owners,
            uncompared,
            on_word,
            grants_dropped: base
                .vault
                .agents
                .keys()
                .map(|k| {
                    let name = base
                        .murk
                        .grants
                        .iter()
                        .find(|(_, g)| same_recipient(&g.pubkey, k))
                        .map(|(n, _)| show(n));
                    match name {
                        Some(n) => format!("{n} ({})", truncate_pubkey(k)),
                        None => truncate_pubkey(k),
                    }
                })
                .collect(),
            states: records.states,
            recording,
        },
        opened,
    ))
}

/// A base nobody opened: the recipients its header lists, the groups the
/// anchor holds, and the anchor as the records its judgement would leave.
fn reduced_base(vault: types::Vault, anchor: &TrustPin) -> JudgedBase {
    let murk = types::Murk {
        groups: anchor
            .groups
            .iter()
            .map(|(g, m)| (g.clone(), m.iter().cloned().collect()))
            .collect(),
        ..types::Murk::default()
    };
    JudgedBase {
        vault,
        murk,
        after: anchor.clone(),
    }
}

/// What `murk trust` could not compare with no legacy key (SPEC.md, M14,
/// Reviewable): the 3.x revision's meta and each audience of the switch.
fn could_not_compare(opened: &Opened) -> String {
    let mut audiences = vec!["shared".to_string()];
    audiences.extend(
        opened
            .meta
            .groups
            .keys()
            .map(|g| format!("group {}", show(g))),
    );
    audiences.push("the private values".to_string());
    format!(
        "could not compare: the 3.x revision's meta and the audiences {} (no legacy key)",
        audiences.join(", ")
    )
}

/// The non-grant recipients of the base, canonical: its header's recipients
/// less its agent grants, which the header names too.
fn base_members(base: &JudgedBase) -> BTreeSet<String> {
    let mut members = handover::members(&base.vault, &base.murk);
    for grant in base.vault.agents.keys() {
        members.remove(&canon(grant));
    }
    members
}

/// What the statements are judged against besides this machine's records:
/// the base, as far as this machine could read it, and the switch's names.
struct Basis<'a> {
    base: &'a JudgedBase,
    known: Known,
    /// The switch's display names: new recipient → name.
    names: &'a BTreeMap<String, String>,
}

/// A base nobody found: the anchor stands for what it holds, and nothing the
/// base would say is known (SPEC.md, M14).
fn missing_base(id: &str, migrated: &Migrated, anchor: &TrustPin) -> JudgedBase {
    let vault = types::Vault {
        version: String::new(),
        created: String::new(),
        vault_name: String::new(),
        repo: String::new(),
        vault_id: id.to_string(),
        generation: migrated.base_generation,
        recipients: Vec::new(),
        schema: BTreeMap::new(),
        policy: None,
        agents: BTreeMap::new(),
        secrets: BTreeMap::new(),
        meta: String::new(),
        sig: None,
    };
    reduced_base(vault, anchor)
}

/// Step 3: check each statement of `migrated` (SPEC.md, M6).
#[allow(clippy::too_many_lines)] // one check per way a statement is refused
fn statements(
    candidate: &Vault4,
    migrated: &Migrated,
    basis: &Basis<'_>,
    anchor: &TrustPin,
    records: &MoveRecords,
) -> Result<BTreeMap<String, Stmt>, String> {
    let (base, reduced, missing) = (
        basis.base,
        basis.known != Known::Full,
        basis.known == Known::Missing,
    );
    // The statements of the base's authenticated meta, which `migrated` must
    // carry byte for byte (SPEC.md, M3, M5): known only with the legacy key.
    let base_statements = (!reduced).then(|| {
        base.murk
            .migration
            .as_ref()
            .map(|m| m.handovers.clone())
            .unwrap_or_default()
    });
    let id = &candidate.body.vault_id;
    let judge = Judge::read(id);
    let members = base_members(base);
    let grants: BTreeSet<String> = base
        .murk
        .grants
        .values()
        .map(|g| canon(&g.pubkey))
        .chain(base.vault.agents.keys().map(|k| canon(k)))
        .collect();
    let groups = trust::canonical_groups(&base.murk.groups);
    let name_of = |old: &str, new: &str| {
        base.murk
            .recipients
            .iter()
            .find(|(k, _)| same_recipient(k, old))
            .map(|(_, n)| n.clone())
            .or_else(|| basis.names.get(new).cloned())
            .unwrap_or_else(|| truncate_pubkey(old))
    };
    let base_signer = match &base.murk.signature {
        types::SignatureState::Signed { signer, .. } => Some(canon(signer)),
        types::SignatureState::Unsigned => None,
    };
    let mut out: BTreeMap<String, Stmt> = BTreeMap::new();
    for stored in &migrated.handovers {
        let bytes = STANDARD
            .decode(&stored.statement)
            .map_err(|_| "a statement of `migrated` is not base64. Nothing was changed")?;
        let parsed = Statement::parse(&bytes).map_err(|e| {
            format!("a statement of `migrated` does not read ({e}). Nothing was changed")
        })?;
        let old = parsed.old_recipient.clone();
        let to = parsed
            .new_recipient
            .parse::<age::pq::Recipient>()
            .map_or_else(
                |_| parsed.new_recipient.clone(),
                |r| crate::pq::recipient_fingerprint(&r).to_string(),
            );
        let name = name_of(&old, &to);
        let h = handover::verify(stored, &old, id).map_err(|why| hands(&name, &old, &to, &why))?;
        if h.generation() > migrated.base_generation {
            return Err(hands(
                &name,
                &old,
                &to,
                &format!(
                    "its statement is dated generation {}, after the 3.x revision the move was made from (generation {})",
                    h.generation(),
                    migrated.base_generation
                ),
            ));
        }
        if let Some(held) = &base_statements
            && held.get(&old) != Some(stored)
        {
            return Err(hands(
                &name,
                &old,
                &to,
                "it is not the statement in the authenticated meta of the 3.x revision the move was made from",
            ));
        }
        if grants.contains(&old) {
            return Err(hands(
                &name,
                &old,
                &to,
                "it is an agent grant, which takes no part",
            ));
        }
        if !missing && !members.contains(&old) {
            return Err(hands(
                &name,
                &old,
                &to,
                "it is not a recipient of the 3.x revision the move was made from",
            ));
        }
        judge
            .currency_unproven_ok(&h)
            .map_err(|n| n.message(id, &h, &name))?;
        if let Some(places) = records.removed_at(&old) {
            return Err(hands(
                &name,
                &old,
                &to,
                &format!(
                    "this machine recorded {} as removed from the vault ({}) and no re-add lifted it. Remove the handover, or re-add them with `murk trust --re-add {}` in a checkout of the 3.x base",
                    show(&name),
                    places.iter().cloned().collect::<Vec<_>>().join(", "),
                    show_key(&old)
                ),
            ));
        }
        if let Some(conflict) = handover::machine_pair_conflict(&h.new_fp, &h.signer_fp) {
            return Err(hands(&name, &old, &to, &conflict));
        }
        let mut why_unproven = "";
        let proof = match handover::prove(&h, records, &groups) {
            Ok(()) => Proof::Anchor,
            Err(why) => {
                let held = anchor.signers.get(&old);
                if held.is_some_and(|k| *k != h.old_vk_b64()) {
                    return Err(hands(
                        &name,
                        &old,
                        &to,
                        "its legacy signature does not verify under the key this machine holds for it",
                    ));
                }
                let registry_key = base.after.signers.get(&old) == Some(&h.old_vk_b64())
                    && base.after.believed_keys(&groups).contains(&old);
                let adder = base
                    .after
                    .added_by
                    .get(&old)
                    .cloned()
                    .or_else(|| base_signer.clone().filter(|s| *s != old));
                match (held.is_none() && registry_key, adder, why) {
                    (true, Some(adder), _) => Proof::Registry { adder },
                    (
                        _,
                        _,
                        why @ (Unproven::NoAnchor | Unproven::KeyNotHeld | Unproven::NotBelieved),
                    ) => {
                        why_unproven = match why {
                            Unproven::NotBelieved => {
                                "this machine holds its legacy signing key only on a word that does not count here"
                            }
                            _ => "this machine holds no legacy signing key for it",
                        };
                        Proof::Unproven
                    }
                }
            }
        };
        let standing = format!(
            "{}; {}",
            if anchor.trusted.contains(&old) {
                "trusted on this machine"
            } else {
                "not trusted on this machine"
            },
            match &proof {
                Proof::Anchor if old.starts_with("ssh-ed25519 ") =>
                    "its signing key is the key in the recipient".to_string(),
                Proof::Anchor if anchor.added_by.contains_key(&old) =>
                    "this machine holds its legacy signing key on another member's word, which counts"
                        .to_string(),
                Proof::Anchor => "this machine confirmed its legacy signing key".to_string(),
                Proof::Registry { adder } => format!(
                    "only the 3.x revision's registry gives its signing key, on the word of {}",
                    show_key(adder)
                ),
                Proof::Unproven => why_unproven.to_string(),
            }
        );
        let new_fp = h.new_fp.to_string();
        if out
            .insert(
                old.clone(),
                Stmt {
                    old,
                    name,
                    h,
                    new_fp,
                    proof,
                    standing,
                },
            )
            .is_some()
        {
            return Err(
                "`migrated` holds two statements for one legacy key. Nothing was changed".into(),
            );
        }
    }
    // One new key and one signing key for one legacy key.
    let mut by_key: BTreeMap<&str, &Stmt> = BTreeMap::new();
    let mut by_signer: BTreeMap<String, &Stmt> = BTreeMap::new();
    for s in out.values() {
        if let Some(other) = by_key.insert(&s.new_fp, s) {
            return Err(hands(
                &s.name,
                &s.old,
                &s.new_fp,
                &format!(
                    "{} is already {}'s post-quantum key in this move. One post-quantum key takes over one legacy key",
                    s.new_fp,
                    show(&other.name)
                ),
            ));
        }
        let signer = s.h.signer_fp.to_string();
        if let Some(other) = by_signer.insert(signer.clone(), s) {
            return Err(hands(
                &s.name,
                &s.old,
                &s.new_fp,
                &format!(
                    "signer {signer} is already {}'s in this move. One signing key never speaks for two recipients",
                    show(&other.name)
                ),
            ));
        }
    }
    Ok(out)
}

/// The members of a deleted-group standing that keep it: each key not
/// recorded leaving the group, and each whose only recorded leave is the
/// deletion itself (the standing is who the group had when it went).
fn standing_members(
    records: &MoveRecords,
    g: &str,
    members: &BTreeSet<String>,
) -> BTreeSet<String> {
    members
        .iter()
        .filter(|l| records.left_at(g, l).is_none() || deletion_leave(records, g, l))
        .cloned()
        .collect()
}

/// A leave that only the deletion of the group recorded: every place that
/// records `l` leaving `g` holds `g` as deleted with `l` among its members
/// when it went.
fn deletion_leave(records: &MoveRecords, g: &str, l: &str) -> bool {
    records.left_at(g, l).is_some_and(|left| {
        left.iter().all(|at| {
            records
                .deleted_groups
                .get(g)
                .is_some_and(|ds| ds.iter().any(|d| d.place == *at && d.members.contains(l)))
        })
    })
}

/// Every legacy key the move must resolve on this machine, with where the
/// 3.x records hold it (SPEC.md, M6, step 4): `members`, the non-grant
/// members of the base when this machine knows them, and each key of a
/// group that `anchor` holds, or of a deleted-group standing of any place,
/// after the cuts.
pub(crate) fn held_keys(
    members: Option<BTreeSet<String>>,
    anchor: &TrustPin,
    records: &MoveRecords,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut held: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for k in members.into_iter().flatten() {
        held.entry(k).or_default().insert("the vault".into());
    }
    for (g, members) in &anchor.groups {
        for k in members {
            held.entry(k.clone())
                .or_default()
                .insert(format!("group {}", show(g)));
        }
    }
    let deleted = anchor.sidecar.deleted_groups.iter().chain(
        records
            .deleted_groups
            .iter()
            .flat_map(|(g, ds)| ds.iter().map(move |d| (g, &d.members))),
    );
    for (g, members) in deleted {
        for k in standing_members(records, g, members) {
            held.entry(k)
                .or_default()
                .insert(format!("the deleted group {}", show(g)));
        }
    }
    held
}

/// The refusal of a legacy key this machine's 3.x records hold (`held`) that
/// has no statement in the move (`has_statement`) and no removal recorded
/// here (SPEC.md, M6, step 4). A hard refusal: no review accepts it (M14).
/// `names` are the display names of a base this machine opened and judged:
/// a key they do not name is shown by its recipient.
pub(crate) fn no_statement(
    held: &BTreeMap<String, BTreeSet<String>>,
    names: Option<&std::collections::HashMap<String, String>>,
    records: &MoveRecords,
    has_statement: impl Fn(&str) -> bool,
) -> Result<(), String> {
    let unresolved: Vec<String> = held
        .iter()
        .filter(|(k, _)| !has_statement(k) && records.removed_at(k).is_none())
        .map(|(k, at)| {
            let name = names.and_then(|names| {
                names
                    .iter()
                    .find(|(r, _)| same_recipient(r, k))
                    .map(|(_, n)| n.clone())
                    .filter(|n| !n.is_empty())
            });
            let who = match name {
                Some(n) => format!("{} (recipient {})", show(&n), show_key(k)),
                None => format!("recipient {}", show_key(k)),
            };
            format!(
                "{who}, held in {}",
                at.iter().cloned().collect::<Vec<_>>().join(", ")
            )
        })
        .collect();
    if unresolved.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the move leaves legacy keys this machine's 3.x records hold with no handover statement and no removal recorded here: {}. Nothing was changed. Each of them hands over (`murk circle migrate`, as a member of the 3.x revision that moves), or is revoked with `murk circle revoke` and the values they could read rotated; then move again",
        unresolved.join("; ")
    ))
}

/// The refusal of a statement this machine cannot prove (SPEC.md, M6, step
/// 4), and in `murk trust` what accepting it does (M14).
fn unproven_refusal(s: &Stmt, mode: Mode) -> String {
    let who = s.who();
    if mode == Mode::Trust {
        return format!(
            "{who}'s handover to recipient {} is UNPROVEN: it is not proven on this machine ({}). Accepting puts that key in {}'s place on the word of the switch's signer: it gets their groups, marks and deleted-group standings here, and every cut this machine recorded on their legacy key applies to it",
            s.new_fp,
            s.standing,
            show(&s.name)
        );
    }
    format!(
        "the move hands {who} over to recipient {}, but that handover is not proven on this machine ({}), so it leaves their legacy key unresolved here. Nothing was changed. {} hands over again where this machine can check it, or is revoked with `murk circle revoke` and the values they could read rotated; or review the move with `murk trust` at a terminal",
        s.new_fp,
        s.standing,
        show(&s.name)
    )
}

/// Step 3, last sentence: a switch whose group G holds P is refused when the
/// 3.x records hold L leaving G with no later return.
fn cuts_in_groups(
    groups: &BTreeMap<String, BTreeSet<String>>,
    records: &MoveRecords,
    s: &Stmt,
) -> Result<(), String> {
    for (g, members) in groups {
        if members.contains(&s.new_fp)
            && let Some(places) = records.left_at(g, &s.old)
        {
            return Err(format!(
                "the move gives {} the key of group {}, but this machine recorded {} leaving {} ({}). Merge the branch that removed {} from {} into the branch that moves, and move again. Nothing was changed",
                s.who(),
                show(g),
                show(&s.name),
                show(g),
                places.iter().cloned().collect::<Vec<_>>().join(", "),
                show(&s.name),
                show(g)
            ));
        }
    }
    Ok(())
}

/// Step 4: this machine's records for the id, seeded from the anchor through
/// the proven statements (SPEC.md, M6). P gets exactly the standing L has,
/// and never more.
#[allow(clippy::too_many_lines)] // one block per record the trust file seeds
fn seed(
    candidate: &Vault4,
    migrated: &Migrated,
    base: &JudgedBase,
    records: &MoveRecords,
    stmts: &BTreeMap<String, Stmt>,
    map: &BTreeMap<String, String>,
) -> Result<PqTrust, String> {
    let id = &candidate.body.vault_id;
    let after = &base.after;
    let mut s = PqTrust::fresh(id);
    let translate = |set: &BTreeSet<String>| -> BTreeSet<String> {
        set.iter().filter_map(|l| map.get(l).cloned()).collect()
    };
    for st in stmts.values().filter(|st| st.proven()) {
        if after.trusted.contains(&st.old) {
            s.trusted.insert(st.new_fp.clone());
        }
        if after.ever_trusted.contains(&st.old) {
            s.ever_trusted.insert(st.new_fp.clone());
        }
    }
    // The pairs: a pair is held on the word of the new key of whoever the
    // entry of L is held on, and an entry whose adder has no proven pair is
    // dropped, transitively.
    let adder_of = |st: &Stmt| -> Option<Option<String>> {
        match &st.proof {
            Proof::Unproven => None,
            Proof::Registry { adder } => Some(Some(adder.clone())),
            Proof::Anchor => {
                if st.old.starts_with("ssh-ed25519 ") {
                    Some(None)
                } else if after.signers.contains_key(&st.old) {
                    Some(after.added_by.get(&st.old).cloned())
                } else {
                    None
                }
            }
        }
    };
    let mut kept: BTreeSet<String> = BTreeSet::new();
    loop {
        let before = kept.len();
        for st in stmts.values() {
            if kept.contains(&st.old) {
                continue;
            }
            let Some(adder) = adder_of(st) else {
                continue;
            };
            if adder.as_ref().is_none_or(|a| kept.contains(a)) {
                kept.insert(st.old.clone());
            }
        }
        if kept.len() == before {
            break;
        }
    }
    for st in stmts.values().filter(|st| kept.contains(&st.old)) {
        let adder = adder_of(st).flatten().and_then(|a| map.get(&a).cloned());
        s.record_pair(&st.new_fp, &st.h.signer_fp.to_string(), adder.as_deref())?;
    }
    // Groups, at each branch's mark and as recorded.
    let groups: BTreeMap<String, BTreeSet<String>> = after
        .groups
        .iter()
        .map(|(g, m)| (g.clone(), translate(m)))
        .collect();
    s.groups = groups.clone();
    for b in after.branches.keys() {
        s.groups_at_mark.insert(b.clone(), groups.clone());
        s.branches.insert(b.clone(), after.branches[b]);
        s.branch_heads
            .insert(b.clone(), pqtrust::NO_HEAD.to_string());
    }
    s.generation = after.generation;
    // A leave that only the deletion of the group recorded keeps `l` in the
    // standing of that deletion.
    let deletion_leave = |g: &str, l: &str| deletion_leave(records, g, l);
    // The cuts: a key that left a group stays out of it, as its new key.
    let mut legacy_cuts = Vec::new();
    for (g, left) in &records.left {
        for l in left.keys() {
            let at = records
                .pins
                .iter()
                .filter_map(|(_, pin)| pin.sidecar.group_members_seen.get(g)?.get(l))
                .filter(|seen| !seen.in_group)
                .map(|seen| seen.at)
                .max()
                .unwrap_or(0);
            // Every key the move maps is resolved by now (a proven
            // statement, a pair the switcher's run compared, or a review's
            // word): its cut applies to its new key (SPEC.md, M6, step 4).
            if let Some(p) = map.get(l)
                && !deletion_leave(g, l)
            {
                s.record_group_removal(g, p, at);
            }
            // A cut on a key the move does not map is recorded too: it
            // binds the key whoever later gets a statement (SPEC.md, M10).
            // The leave that only a group's deletion recorded is no cut: the
            // deleted group's standing keeps the key, and a recovery that
            // applied it would cut that standing.
            if !deletion_leave(g, l) {
                legacy_cuts.push(LegacyCut {
                    legacy: l.clone(),
                    scope: format!("group:{g}"),
                    generation: at,
                });
            }
        }
    }
    // Every removal from the vault any place records, mapped or not.
    for key in records.removed.keys() {
        let at = records
            .pins
            .iter()
            .filter_map(|(_, pin)| pin.removed.get(key))
            .copied()
            .max()
            .unwrap_or(0);
        legacy_cuts.push(LegacyCut {
            legacy: key.clone(),
            scope: "vault".into(),
            generation: at,
        });
    }
    // The deleted groups of each place are separate standings: this place's
    // own, and every other place's as an inherited one. Each is cut on its
    // own: a key a place recorded leaving a group stays in the standing of
    // the place that deleted the group when its deletion is what recorded
    // the leave (the standing is who the group had when it went).
    let cut_standing = |g: &str, members: &BTreeSet<String>| standing_members(records, g, members);
    for (g, members) in &after.sidecar.deleted_groups {
        let m = translate(&cut_standing(g, members));
        if !m.is_empty() {
            s.deleted_groups.insert(g.clone(), m);
        }
    }
    for (g, places) in &records.deleted_groups {
        for d in places
            .iter()
            .filter(|d| Some(&d.place) != records.anchor_file.as_ref())
        {
            let m = translate(&cut_standing(g, &d.members));
            if m.is_empty() {
                continue;
            }
            let standing = pqtrust::Inherited {
                from: id.clone(),
                members: m,
            };
            s.inherited_groups
                .entry(g.clone())
                .or_default()
                .push(standing);
        }
    }
    for standings in s.inherited_groups.values_mut() {
        pqtrust::dedup_standings(standings);
    }
    if let Some((g, _)) = s
        .inherited_groups
        .iter()
        .find(|(_, v)| v.len() > pqtrust::MAX_INHERITED)
    {
        return Err(format!(
            "this machine's records hold more than {} deleted standings of group {}, more than a post-quantum trust file keeps. Nothing was changed. Run `murk trust` at a terminal to review the move",
            pqtrust::MAX_INHERITED,
            show(g)
        ));
    }
    // Group change stamps: the anchor's, and the base's generation for a
    // group it has none for.
    for g in groups.keys().chain(s.deleted_groups.keys()) {
        let at = after
            .sidecar
            .groups_changed_at
            .get(g)
            .copied()
            .unwrap_or(base.vault.generation);
        s.groups_changed_at.insert(g.clone(), at);
    }
    s.migration = Some(MoveRecord {
        base: migrated.base.clone(),
        generation: candidate.body.generation,
        migrated_sha256: migrated.sha256_hex(),
        switch: candidate.fork_fingerprint(),
        mapping: map
            .iter()
            .map(|(l, p)| Mapped {
                legacy: l.clone(),
                key: p.clone(),
            })
            .collect(),
        legacy_cuts,
        unchecked: Vec::new(),
    });
    Ok(s)
}

/// What step 6 reads.
struct Makers<'a> {
    candidate: &'a Vault4,
    migrated: &'a Migrated,
    base: &'a JudgedBase,
    known: Known,
    stmts: &'a BTreeMap<String, Stmt>,
    seeded: &'a PqTrust,
    /// The switch's groups.
    groups: &'a registry::GroupMap,
    /// The signer's recipient fingerprint.
    signer: &'a str,
    /// The switch's display names: new recipient → name.
    names: &'a BTreeMap<String, String>,
    /// The pairs the switcher's run compared ([`Ctx::compared`]).
    compared: &'a [(String, String)],
}

/// Each new audience key with its maker, as the review shows them, and what
/// the makers' standing leaves to the reviewer.
struct Made {
    lines: Vec<String>,
    /// The groups whose stager has no standing in them here.
    unmade: BTreeSet<String>,
    /// Whether the signer's pair counts here by this machine's records.
    signer_counts: bool,
    /// The owners of private values that only the switcher's run proved
    /// ([`Judged::compared_owners`]).
    compared_owners: Vec<String>,
}

/// Step 6: the maker of each new audience key is a member of its audience,
/// the owner of each staged private value has a proven statement, and each
/// staged value is signed over the base digest it encrypts again (SPEC.md, M6
/// and M4). What a person may accept at a terminal is a finding (M14); a
/// signature that does not verify refuses.
#[allow(clippy::too_many_lines)] // the groups' makers, then the private values'
fn makers(m: &Makers<'_>, findings: &mut Findings) -> Result<Made, String> {
    let Makers {
        candidate,
        migrated,
        base,
        known,
        stmts,
        seeded,
        groups,
        signer,
        names,
        compared,
    } = *m;
    let id = &candidate.body.vault_id;
    let by_new: BTreeMap<&str, &Stmt> = stmts.values().map(|s| (s.new_fp.as_str(), s)).collect();
    // Who the groups held in the base: its meta when this machine could open
    // it, else the switch's members, each new key taken back to its old key.
    let base_groups = if known == Known::Full {
        stage::group_members(&base.murk.groups, &base_members(base))
    } else {
        groups
            .iter()
            .map(|(g, members)| {
                let old = members
                    .iter()
                    .filter_map(|p| by_new.get(p.as_str()).map(|s| s.old.clone()))
                    .collect();
                (g.clone(), old)
            })
            .collect()
    };
    let counting = registry::believed(seeded, groups);
    let counts =
        |s: &Stmt| s.proven() && seeded.trusted.contains(&s.new_fp) && counting.contains(&s.new_fp);
    let who = |fp: &str| {
        by_new.get(fp).map_or_else(
            || names.get(fp).cloned().unwrap_or_else(|| fp.to_string()),
            |s| s.name.clone(),
        )
    };
    let signer_counts = by_new.get(signer).is_some_and(|s| counts(s));
    let mut made = Made {
        lines: vec![format!(
            "shared: made by {}, the signer ({})",
            show(&who(signer)),
            if signer_counts {
                "whose pair counts on this machine"
            } else {
                "whose pair does not count on this machine yet"
            }
        )],
        unmade: BTreeSet::new(),
        signer_counts,
        compared_owners: Vec::new(),
    };
    for (g, mg) in &migrated.groups {
        let Some(old_members) = base_groups.get(g) else {
            return Err(compare::changes(
                &format!("the members of group {}", show(g)),
                &migrated.base,
            ));
        };
        let stager = canon(&mg.by);
        let Some(by) = stmts.get(&stager) else {
            return Err(format!(
                "group {} was staged by {}, who has no handover statement in `migrated`. Nothing was changed",
                show(g),
                show_key(&mg.by)
            ));
        };
        if !old_members.contains(&stager) {
            findings.soft(format!(
                "group {} was staged by {}, who was not a member of it in the 3.x revision the move was made from. Nothing was changed",
                show(g),
                show_key(&mg.by)
            ))?;
        }
        let Some(env) = candidate.body.envelopes.groups.get(g) else {
            return Err(compare::changes(
                &format!("the members of group {}", show(g)),
                &migrated.base,
            ));
        };
        let staging = GroupStaging {
            by: mg.by.clone(),
            epoch: env.epoch.clone(),
            wrap: env.wrap.clone(),
            values: candidate
                .body
                .secrets
                .iter()
                .filter_map(|(k, e)| Some((k.clone(), e.grouped.get(g)?.clone())))
                .collect(),
            base: mg.base.clone(),
            sig: mg.sig.clone(),
        };
        let handed: Vec<&Handover> = old_members
            .iter()
            .filter_map(|l| stmts.get(l).map(|s| &s.h))
            .collect();
        // A staging that does not verify is refused in every review.
        if stage::verify_group(id, g, &staging, &by.h, &handed).is_err()
            || handed.len() != old_members.len()
        {
            return Err(compare::changes(
                &format!("the members of group {}", show(g)),
                &migrated.base,
            ));
        }
        // What the stager encrypted again is what the base held, which only
        // a base this machine found can say.
        if known != Known::Missing
            && vault4::seal::hex(&stage::group_base(
                g,
                old_members,
                &stage::grouped_ciphertexts(&base.vault.secrets, g),
            )) != mg.base
        {
            findings.soft(compare::changes(
                &format!("the members of group {}", show(g)),
                &migrated.base,
            ))?;
        }
        // A member whose handover is unproven here is a member of G only on
        // the word of a stager whose own pair counts for G (G7).
        let stager_counts = counts(by);
        let mut said = false;
        for l in old_members {
            let Some(st) = stmts.get(l).filter(|st| !st.proven()) else {
                continue;
            };
            if !stager_counts {
                said = true;
                findings.soft(format!(
                    "the move wraps group {} to recipient {} ({}), whose handover is not proven on this machine, on the word of {}, who has no standing in {} here. Nothing was changed. Review the move with `murk trust` at a terminal",
                    show(g),
                    st.new_fp,
                    show_key(&st.old),
                    show(&by.name),
                    show(g)
                ))?;
            }
        }
        // Outside `murk trust` the 4.0 rules judge the maker as the vault
        // opens, and refuse it: no maker is waived there.
        if !stager_counts && findings.mode == Mode::Trust {
            made.unmade.insert(g.clone());
            if !said {
                findings.soft(format!(
                    "the key of group {} was made by {}, who has no standing in {} on this machine",
                    show(g),
                    show(&by.name),
                    show(g)
                ))?;
            }
        }
        made.lines.push(format!(
            "group {}: made by {} ({})",
            show(g),
            show(&by.name),
            if stager_counts {
                "a member of the group on this machine, whose pair counts there"
            } else {
                "no standing in the group on this machine"
            }
        ));
    }
    for (owner, values) in &migrated.private {
        let Some(st) = by_new.get(owner.as_str()) else {
            return Err(compare::changes("the recipients", &migrated.base));
        };
        // Whom only this run's comparison proves: a stop before the move is
        // recorded must name them ([`Judged::compared_owners`]).
        if !st.proven() && st.compared(compared) {
            made.compared_owners.push(st.who());
        }
        // The owner's statement is proven here, as a member of a group is by
        // G7: the staging is signed by the key a statement gives, so a
        // statement this machine cannot prove would let a switcher with a
        // planted one replace another member's private values.
        // The switcher proved it on their own machine by comparing its pair in
        // this run, which counts here and records nothing.
        if !st.proven() && !st.compared(compared) {
            findings.soft(format!(
                "the move carries private values ({}) of {} sealed to recipient {}, but {}'s handover is not proven on this machine, so nothing here shows that key is theirs. Nothing was changed. Review the move with `murk trust` at a terminal on this machine, and compare {}'s new pair with them",
                values.keys().map(|k| show(k)).collect::<Vec<_>>().join(", "),
                st.who(),
                st.new_fp,
                show(&st.name),
                show(&st.name)
            ))?;
        }
        for (k, mp) in values {
            let blob = candidate
                .body
                .secrets
                .get(k)
                .and_then(|e| e.private.get(owner));
            let current = base
                .vault
                .secrets
                .get(k)
                .and_then(|e| {
                    e.private
                        .iter()
                        .find(|(o, _)| same_recipient(o, &st.old))
                        .map(|(_, ct)| ct)
                })
                .map(|ct| vault4::seal::hex(&stage::private_base(ct)));
            let staged = PrivateStaging {
                blob: blob.cloned().unwrap_or_default(),
                base: mp.base.clone(),
                sig: mp.sig.clone(),
            };
            if blob.is_none() || stage::verify_private(id, &st.h, k, &staged).is_err() {
                return Err(compare::changes(&show(k), &migrated.base));
            }
            if known != Known::Missing && current.as_deref() != Some(mp.base.as_str()) {
                findings.soft(compare::changes(&show(k), &migrated.base))?;
            }
        }
        made.lines.push(format!(
            "the private values of {}: made by {}, their owner",
            show(&st.name),
            show(&st.name)
        ));
    }
    Ok(made)
}

/// What a person's word adds when they accept a review: the signer's pair is
/// confirmed and trusted, and each other new pair that this machine holds none
/// for is held on the signer's word (SPEC.md, M14, Reviewable). A pair already
/// held keeps the standing it has. Returns what it records, as the lines the
/// review shows before it asks.
fn on_reviewer_word(
    seeded: &mut PqTrust,
    stmts: &BTreeMap<String, Stmt>,
    signer: &str,
) -> Result<Vec<String>, String> {
    let mut said = Vec::new();
    let Some(sig) = stmts.values().find(|s| s.new_fp == signer) else {
        return Ok(said);
    };
    let confirmed = seeded
        .pair_of(&sig.new_fp)
        .is_some_and(|p| p.added_by.is_none());
    let trusted = seeded.trusted.contains(&sig.new_fp);
    seeded.trusted.insert(sig.new_fp.clone());
    seeded.ever_trusted.insert(sig.new_fp.clone());
    seeded.record_pair(&sig.new_fp, &sig.h.signer_fp.to_string(), None)?;
    if !confirmed {
        said.push(format!(
            "the pair of {} (recipient {}, signer {}), who signed the switch, as confirmed",
            show(&sig.name),
            sig.new_fp,
            sig.h.signer_fp
        ));
    }
    if !trusted {
        said.push(format!(
            "{} as a signer this machine trusts",
            show(&sig.name)
        ));
    }
    for st in stmts.values().filter(|s| s.new_fp != signer) {
        if seeded.pair_of(&st.new_fp).is_none() {
            seeded.record_pair(&st.new_fp, &st.h.signer_fp.to_string(), Some(signer))?;
            said.push(format!(
                "the pair of {} (recipient {}, signer {}) on the word of {}, who signed the switch",
                show(&st.name),
                st.new_fp,
                st.h.signer_fp,
                show(&sig.name)
            ));
        }
    }
    Ok(said)
}

impl Judged {
    /// What only a person at a terminal outside CI may accept in this move's
    /// review (SPEC.md, M6 step 4, M7 and M14, Reviewable): each statement
    /// this machine does not prove, each audience of a later revision no
    /// legacy key compares, and what the comparison of the switch could not
    /// look at. Empty when the review holds none of them.
    pub fn escapes(&self) -> Vec<String> {
        self.statements
            .iter()
            .filter(|s| !s.proven)
            .map(|s| format!("the unproven handover of {}", show(&s.name)))
            .chain(self.uncompared.iter().map(|a| {
                format!(
                    "{}, never compared with its 3.x revision",
                    unchecked::shown(&a.label)
                )
            }))
            .chain(self.unchecked.iter().cloned())
            .collect()
    }
}

/// The refusal under CI of a review that would take what [`Judged::escapes`]
/// lists, before anything is written: CI runs no person's review, even
/// with a terminal attached (SPEC.md, M6, M7 and M14). `None` outside CI or
/// with nothing to refuse.
pub fn ci_refusal(judged: &Judged) -> Option<String> {
    let escapes = judged.escapes();
    if !crate::hardening::ci_context() || escapes.is_empty() {
        return None;
    }
    let route = match ci_route(judged) {
        Ok(routes) => format!("The route in CI: {}.", routes.join("; ")),
        Err(why) => format!("No route under CI: {why}."),
    };
    Some(format!(
        "refusing under CI to take what only a person at a terminal outside CI accepts: {}. Nothing was changed.\n{route}\nOutside CI, `murk trust` at a terminal can accept it.",
        escapes.join("; ")
    ))
}

/// The routes in CI past every escape of `judged`, or why there is none. A
/// route is named only when it gets past each of them on this machine.
fn ci_route(judged: &Judged) -> Result<Vec<String>, String> {
    if judged.recovery {
        return Err("this machine recorded another move, and no load replaces a recorded move: only the review of a recovery does".into());
    }
    if judged.statements.iter().any(|s| !s.proven) {
        return Err("every load refuses an unproven handover; its member can hand over again where this machine can check it, or be revoked".into());
    }
    if judged.compared == Compared::BaseRefused {
        return Err("the 3.x revision was found and refused (see above), and no load records the move until that is resolved".into());
    }
    if !judged.uncompared.is_empty() {
        return unchecked::ci_routes(
            judged
                .uncompared
                .iter()
                .map(|u| (u.label.as_str(), u.route)),
        );
    }
    if judged.compared == Compared::NotInMove {
        return Err("no statement of the move hands a legacy key over to your key, so your keys have no legacy key to compare the move with".into());
    }
    Ok(vec![match judged.compared {
        Compared::Full => "a load on this machine with this legacy key (`murk export`, say) records the move and lists each audience neither key opens for the first later load that opens it".to_string(),
        Compared::NoKey => "a load on this machine with the legacy key you handed over from (--retiring-key FILE) compares the move, records it, and lists each audience neither key opens for the first later load that opens it".to_string(),
        Compared::BaseMissing | Compared::BaseRefused | Compared::NotInMove => "fetch the full history (`git fetch --unshallow`, or a full clone), then a load on this machine with the legacy key you handed over from (--retiring-key FILE) compares the move and records it".to_string(),
    }])
}

/// The refusal of a command run with a retired legacy key on a 4.0 vault
/// that moved from 3.x (SPEC.md, M8): the key handed over to another, or is
/// no part of the move. `key_text` is the key the command resolved. `None`
/// when the vault is no moved vault or the key is not a legacy key.
pub fn retired_key_refusal(path: &Path, key_text: &str) -> Option<String> {
    let bytes = vault4::read_file(path).ok()?;
    let file = format::parse(&bytes).ok()?;
    let migrated = file.body.migrated.as_ref()?;
    let id = &file.body.vault_id;
    let n = migrated.base_generation + 1;
    // A grant key is a legacy key: after the switch a grant load is refused
    // (SPEC.md, M12, Agent grants).
    if vault4::grant::is_grant_key_text(key_text) {
        return Some(format!(
            "this grant key is not post-quantum, and vault {id} moved to post-quantum keys at generation {n}. Ask an operator for a new grant (`murk agent grant`)"
        ));
    }
    let identity = crate::crypto::parse_identity(key_text).ok()?;
    let me = canon(&identity.pubkey_string().ok()?);
    for stored in &migrated.handovers {
        let parsed = STANDARD
            .decode(&stored.statement)
            .ok()
            .and_then(|b| Statement::parse(&b).ok());
        let Some(st) = parsed.filter(|st| st.old_recipient == me) else {
            continue;
        };
        let to = st.new_recipient.parse::<age::pq::Recipient>().map_or_else(
            |_| st.new_recipient.clone(),
            |r| crate::pq::recipient_fingerprint(&r).to_string(),
        );
        return Some(format!(
            "vault {id} moved to post-quantum keys at generation {n}. Your key ({}) handed over to recipient {to}. Point MURK_KEY_FILE at the file of that key, and pass this key with --retiring-key for the first load on this machine",
            truncate_pubkey(&me)
        ));
    }
    Some(format!(
        "vault {id} moved to post-quantum keys at generation {n}, and your key ({}) is not part of it. Ask a member to authorize your post-quantum key bundle (`murk init --pq` prints it)",
        truncate_pubkey(&me)
    ))
}

/// Record the first recording of a judged switch that a load or `murk trust`
/// opened (SPEC.md, M6 and M13), unless the load only displays it. Fails
/// closed under its lock like every recording; a records directory that
/// cannot be written only means the next load judges the move again.
pub(crate) fn record_first(path: &Path, judged: &Judged) -> Result<(), String> {
    if judged.history || pqtrust::write_guard(&path.to_string_lossy()).is_err() {
        return Ok(());
    }
    if let Some(why) = record_judged(path, judged)? {
        eprintln!("warn could not record this move in the trust file: {why}");
    }
    Ok(())
}

/// [`record_first`] that says whether it recorded: `Ok(None)` when the move
/// is now recorded, `Ok(Some(why))` when it is not (a load that only displays
/// it, a records directory that cannot be written; `why` is empty when
/// nothing is wrong), `Err` for a refusal.
pub fn record_judged(path: &Path, judged: &Judged) -> Result<Option<String>, String> {
    if judged.history {
        return Ok(Some(String::new()));
    }
    let vault_path = path.to_string_lossy();
    if let Err(e) = pqtrust::write_guard(&vault_path) {
        return Ok(Some(e));
    }
    let id = judged.seeded.vault_id.clone();
    match pqtrust::update_move(&vault_path, &id, |txn| write_first_recording(txn, judged)) {
        Ok(()) => Ok(None),
        Err(pqtrust::UpdateError::Refused(e)) => Err(e),
        Err(pqtrust::UpdateError::Unlocked(e)) => Err(format!(
            "this load was not judged again under the lock of this machine's trust records, so murk shows nothing: {e}"
        )),
        Err(pqtrust::UpdateError::Unwritten(e)) => Ok(Some(e)),
    }
}

/// Write the first recording of the judged move into `txn`, the 4.0 lock set
/// of the id held ([`pqtrust::update_move`]): the kept switch when it is not
/// committed, the kept 3.x records and the trust file, then, as the update
/// writes them, the witness and the pin marker (SPEC.md, M13). The records are
/// the seeded ones with the switch recorded as a current load on its branch.
pub fn write_first_recording(txn: &mut Txn, judged: &Judged) -> Result<(), String> {
    let id = judged.seeded.vault_id.as_str();
    if handover::pin_states_of(id) != judged.states {
        return Err(txn.closing(
            format!("this machine's 3.x records of vault {id} changed while the move was judged"),
            "Nothing was changed. Run the command again",
        ));
    }
    if judged.uncommitted {
        crate::migration::publish::keep_switch(
            &judged.vault_path,
            id,
            (&judged.base_fork, &judged.base_commit),
            judged.recording.fork(),
            &judged.switch_bytes,
        )?;
    }
    **txn = judged.seeded.clone();
    vault4::record_switch(txn, &judged.recording)?;
    txn.keep_legacy(&judged.legacy)
}

/// The anchor's independently confirmed legacy pairs, carried through proven
/// statements to the new keys (SPEC.md, M5, `bindings`; M6, step 4): new
/// recipient fingerprint → base64 of the new verifying key. Only a pair the
/// anchor holds with no adder counts; one held on a member's word is never
/// published as the switcher's own confirmation.
pub fn confirmed_bindings(
    records: &MoveRecords,
    statements: &[Handover],
    groups: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, String> {
    let Some(anchor) = &records.anchor else {
        return BTreeMap::new();
    };
    statements
        .iter()
        .filter(|h| handover::prove(h, records, groups).is_ok())
        .filter(|h| {
            h.old().starts_with("ssh-ed25519 ")
                || (anchor.signers.contains_key(h.old()) && !anchor.added_by.contains_key(h.old()))
        })
        .map(|h| (h.new_fp.to_string(), STANDARD.encode(&h.statement.new_vk)))
        .collect()
}
