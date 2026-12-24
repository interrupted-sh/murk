// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The authority grid: who may vouch for a change to a group's membership or
//! to a group's values, by where the vouching state sits and by what this
//! machine has recorded (see `tests/invariant_rows.tsv`, R-GRID-m and
//! R-GRID-v).
//!
//! Each cell builds its own repository through the real CLI and merge driver,
//! with one signer making one change, and compares what the judging machine
//! (alice's) does with the outcome the specification table expects. The
//! comparison is between accepting and stopping (a refusal or a conflict);
//! the table also says which of the two it expects. A cell that cannot be
//! built (a removed recipient cannot read a vault written after her
//! removal, say) is `n/a` and does not run.
//!
//! Run with `MURK_ROWS=pending`; `MURK_GRID_MD=1` also prints the table as
//! markdown, which is the source of the grid in the design note.
//! `MURK_GRID_SAMPLE=1` runs only a fixed sample of the cells (see
//! `sample`); CI sets it on Windows. `MURK_GRID_SHARD=k/N` runs only the
//! cells whose index in the table's applicable cells is `k` modulo `N` (see
//! `shard`); CI splits the grid rows across jobs with it.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use murk_cli::types::{Meta, SecretEntry, Vault};
use tempfile::TempDir;

use super::common::rows::check;
use super::common::{self, forgery};
use super::{Machine, alice_repo, authorize, commit, git, git_ok, use_merge_driver};

// ── The table ──

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Table {
    Membership,
    Values,
}

/// The signer of the vouching revision, by its standing in group G as this
/// machine recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signer {
    /// In G at this machine's baseline (carol).
    Member,
    /// A recipient a member added to G after this machine's baseline, in a
    /// change this machine has not accepted yet (frank).
    JoinedAfter,
    /// Removed from G before the baseline, still a recipient (dave). His
    /// revision starts after eve's revocation, so it tests the group rule
    /// alone.
    RemovedMember,
    /// A recipient never in G (bob).
    Outsider,
    /// Removed from the vault (eve). Her revision predates the removal.
    RemovedRecipient,
    /// The judging machine itself (alice, a member), saving through murk on
    /// that machine and pin: its own saves are where "the judge saved the
    /// stale tip" happens.
    Judge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    /// Membership: a recipient outside G (bob) joins G.
    Add,
    /// Membership: a member (carol) leaves G.
    Remove,
    /// Membership: G is deleted.
    Delete,
    /// Values: a new value of G.
    Set,
    /// Values: G's value of a key gets a new ciphertext.
    Rotate,
    /// Values: G's value of a key is removed.
    DeleteValue,
    /// Values: the loader's (alice's) personal value of a key G holds.
    Override,
}

/// Where the vouching state sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// On ours: the judging machine has the changed branch checked out.
    Ours,
    /// On theirs: the judging machine merges the changed branch.
    Theirs,
    /// In the common ancestor; both sides keep it.
    Ancestor,
    /// The common ancestor is a stale fork tip saved after this machine's
    /// last change; the other side holds main's history.
    AncestorStaleAfter,
    /// A merge commit on theirs, signed by the signer.
    MergeCommit,
    /// A stale fork tip saved after this machine's last change; a recipient
    /// outside G brings the old state back from main, and the judging
    /// machine merges that into the fork.
    StaleAfter,
    /// As `StaleAfter`, with the fork tip saved before that change.
    StaleBefore,
    /// A stale fork tip saved after the change, reached by a recipient
    /// outside G through a two-parent commit on main that the judging
    /// machine loads.
    StaleViaMerge,
    /// The vault of a stale fork tip saved after the change, committed again
    /// by a writer on the change's commit as its parent; the judging machine
    /// merges that commit into main.
    Recommitted,
    /// A merged result the signer made, fast-forwarded and loaded.
    FastForward,
    /// As `Theirs`, after the judge loaded a later save on main, so the
    /// signer's change is numbered at or below the judge's mark (concurrent
    /// numbering).
    TheirsConcurrent,
    /// As `Theirs`, merged by bob, a recipient outside every group, on a
    /// machine with the judge's pin (the merging key's standing).
    TheirsOutsiderMerger,
    /// As `Ancestor`, with the change made on main and loaded by the judge
    /// before the two sides are cut (the lagging-pin control: the pin
    /// holds the change).
    AncestorLoaded,
    /// The judge cherry-picks the signer's commit onto main.
    CherryPick,
    /// The judge rebases the signer's branch onto main.
    Rebase,
    /// The change is made on main and loaded by the judge where it may be;
    /// after a later save, the judge reverts the change's commit.
    Revert,
    /// The judge squash-merges the signer's branch into main.
    Squash,
    /// The judge's marked branch is force-pushed to a fork where the signer
    /// made the change before the judge's last load, and a recipient outside
    /// G saved on top, numbered above the mark; the judge loads it.
    ForcePushed,
    /// The judge loads the signer's branch at a detached HEAD.
    DetachedLoad,
    /// The judge merges the signer's branch into a branch with no common
    /// history (no ancestor, so a two-way merge).
    TwoWay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MachineState {
    /// A pin that accepted the baseline.
    Current,
    /// The same pin as written by a release before the group rules: no
    /// value record and no record of when each group last changed, and no
    /// load since.
    NeverLoaded,
    /// A pin from before the group rules whose value record was written by
    /// a load since (backfill): no record of when each group last changed.
    Backfilled,
    /// No pin; `MURK_TRUSTED_SIGNERS` names every recipient but eve.
    NoPin,
    /// The current pin, and `MURK_TRUSTED_SIGNERS` naming every recipient
    /// but eve.
    EnvPin,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    Accept,
    Refuse,
    Conflict,
    NotApplicable,
}

impl Outcome {
    fn accepts(self) -> bool {
        self == Self::Accept
    }
    fn short(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Refuse => "refuse",
            Self::Conflict => "conflict",
            Self::NotApplicable => "n/a",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Cell {
    table: Table,
    signer: Signer,
    change: Change,
    at: At,
    state: MachineState,
}

const SIGNERS: [Signer; 6] = [
    Signer::Member,
    Signer::JoinedAfter,
    Signer::RemovedMember,
    Signer::Outsider,
    Signer::RemovedRecipient,
    Signer::Judge,
];
const POSITIONS: [At; 20] = [
    At::Ours,
    At::Theirs,
    At::Ancestor,
    At::AncestorStaleAfter,
    At::MergeCommit,
    At::StaleAfter,
    At::StaleBefore,
    At::StaleViaMerge,
    At::Recommitted,
    At::FastForward,
    At::TheirsConcurrent,
    At::TheirsOutsiderMerger,
    At::AncestorLoaded,
    At::CherryPick,
    At::Rebase,
    At::Revert,
    At::Squash,
    At::ForcePushed,
    At::DetachedLoad,
    At::TwoWay,
];
const STATES: [MachineState; 5] = [
    MachineState::Current,
    MachineState::NeverLoaded,
    MachineState::Backfilled,
    MachineState::NoPin,
    MachineState::EnvPin,
];

fn changes(table: Table) -> &'static [Change] {
    match table {
        Table::Membership => &[Change::Add, Change::Remove, Change::Delete],
        Table::Values => &[
            Change::Set,
            Change::Rotate,
            Change::DeleteValue,
            Change::Override,
        ],
    }
}

fn cells(table: Table) -> Vec<Cell> {
    let mut out = Vec::new();
    for &at in &POSITIONS {
        for &change in changes(table) {
            for &signer in &SIGNERS {
                for &state in &STATES {
                    out.push(Cell {
                        table,
                        signer,
                        change,
                        at,
                        state,
                    });
                }
            }
        }
    }
    out
}

fn stale(at: At) -> bool {
    matches!(
        at,
        At::AncestorStaleAfter
            | At::StaleAfter
            | At::StaleBefore
            | At::StaleViaMerge
            | At::Recommitted
    )
}

/// What the cell expects under the rule: the ancestor
/// never vouches; a side credits a membership state only if a member as
/// pinned signed it, it is numbered above `groups_changed_at[G]`, and its
/// state differs from the authority ancestor's; a value change is credited
/// only to a member's signature on the vault loaded, or to the
/// member-signed revision that introduced it with no member-signed
/// descendant that holds another state (above the record's generation when
/// the record's commit is unreachable). Returns the outcome, the recovery
/// when an honest change is stopped, and the named finding the cell holds.
fn expected(c: Cell) -> (Outcome, Option<&'static str>, Option<&'static str>) {
    use At::*;
    use MachineState::*;
    use Outcome::*;
    use Signer::*;
    let na = (NotApplicable, None, None);
    if not_buildable(c).is_some() {
        return na;
    }
    let name = finding(c);
    let trust = "review, then `murk trust --vault .murk` on the branch that holds the change";
    let first = "run a murk command on this branch (for example `murk ls`), then merge again";
    let values = c.table == Table::Values;
    // Pre-existing merge policy, whatever the pin: a value removed on one
    // side and unchanged on the other is a conflict; a merge with no common
    // ancestor conflicts on every difference.
    let deletes = values
        && c.change == Change::DeleteValue
        && matches!(
            c.at,
            Ours | Theirs
                | MergeCommit
                | TheirsConcurrent
                | TheirsOutsiderMerger
                | CherryPick
                | Rebase
                | Squash
                | Recommitted
        );
    // An existing driver rule: a revert's theirs (the reverted commit's
    // parent) is numbered below the ancestor, so it fails its check.
    if c.at == Revert {
        return (Refuse, None, name);
    }
    if c.at == TwoWay {
        return match c.signer {
            RemovedRecipient => (Refuse, None, name),
            _ => (Conflict, None, name),
        };
    }
    if c.state == NoPin || (c.state == EnvPin && c.signer == RemovedRecipient) {
        // H4: no pin, so neither rule applies; a removed recipient is not a
        // named signer.
        return match c.signer {
            RemovedRecipient if c.at == Ancestor => (Conflict, None, name),
            RemovedRecipient => (Refuse, None, name),
            _ if deletes => (Conflict, None, name),
            // An existing driver rule: this pinless machine never loaded
            // the signed removal of its override (s1), so its own stale save
            // is numbered as that ancestor and is refused as rolled back.
            Judge if c.at == Recommitted && c.change == Change::Override => (Refuse, None, name),
            JoinedAfter if c.at == TheirsOutsiderMerger && values => (Conflict, None, name),
            // An existing driver rule: the picked commit's parent (carol's
            // join of frank) is numbered as ours, so ours is refused as not
            // above the common ancestor.
            JoinedAfter if c.at == CherryPick && c.state == NoPin => (Refuse, None, name),
            // The pick leaves frank's join behind, so the merge removes him
            // from `prod` while theirs' value is encrypted to him.
            JoinedAfter
                if c.at == CherryPick
                    && values
                    && matches!(c.change, Change::Set | Change::Rotate) =>
            {
                (Conflict, None, name)
            }
            _ if c.at == TheirsOutsiderMerger && !values => (Conflict, None, name),
            _ => (Accept, None, name),
        };
    }
    if deletes && !matches!(c.signer, RemovedRecipient) {
        return (Conflict, None, name);
    }
    // In the values table, frank's change also adds him to `prod`: the
    // membership rule decides it first.
    let (o, rec) = match membership_outcome(c, trust) {
        (Accept, _) if values => value_outcome(c, trust, first),
        out => out,
    };
    (o, rec, name)
}

/// Why a cell cannot be built, if it cannot.
fn not_buildable(c: Cell) -> Option<&'static str> {
    use At::*;
    use Signer::*;
    let s = c.signer;
    if s == RemovedRecipient
        && (stale(c.at)
            || matches!(
                c.at,
                MergeCommit | FastForward | AncestorLoaded | Revert | ForcePushed
            ))
    {
        return Some("eve cannot read a vault written after her removal");
    }
    if s == JoinedAfter && c.at == StaleBefore {
        return Some("frank joined after the baseline, so after the fork tip");
    }
    if s == JoinedAfter && c.table == Table::Membership && c.change == Change::Delete && stale(c.at)
    {
        return Some("the fork predates the group frank would join");
    }
    if matches!(s, RemovedMember | RemovedRecipient) && c.at == AncestorLoaded {
        return Some("the judge never loads it, so the cell is the ancestor cell");
    }
    if matches!(s, Judge | JoinedAfter) && c.at == TwoWay {
        return Some("the judge's own save cannot start from the unsigned ancestor it refuses");
    }
    (c.table == Table::Values && c.at == MergeCommit && s == RemovedRecipient)
        .then_some("eve cannot read the merge")
}

/// The named finding a cell holds, if any.
fn finding(c: Cell) -> Option<&'static str> {
    use At::*;
    use MachineState::*;
    use Signer::*;
    let current = c.state == Current;
    match (c.table, c.signer, c.change, c.at) {
        (Table::Membership, Judge, Change::Add, StaleAfter) => Some("own save on a stale fork"),
        (Table::Membership, Judge, Change::Add, AncestorStaleAfter) => {
            Some("own save as the merge base")
        }
        (Table::Membership, Member, Change::Add, StaleAfter) => {
            Some("member's save on a stale fork")
        }
        (Table::Membership, Member, Change::Add, AncestorStaleAfter) => {
            Some("member's save as the merge base")
        }
        (Table::Membership, Member, Change::Add, StaleBefore) => Some("stale tip before an add"),
        (Table::Membership, Member, Change::Add, Recommitted) => {
            Some("stale vault on a chosen parent")
        }
        (Table::Membership, Member, Change::Remove, Recommitted) => {
            Some("stale vault takes out a later member: stated limit")
        }
        (Table::Values, Member, Change::Rotate, Recommitted) => {
            Some("stale value on a chosen parent")
        }
        (Table::Membership, Member, Change::Remove, StaleBefore) => {
            Some("stale tip before a removal")
        }
        (Table::Values, Member, Change::Rotate, StaleViaMerge) => {
            Some("carried value through a merge commit")
        }
        (Table::Membership, Member, Change::Add, Ancestor) => {
            Some("unvouched change in the ancestor")
        }
        (Table::Membership, Member, Change::Add, TheirsOutsiderMerger) => Some("merger standing"),
        (Table::Membership, Member, Change::Add, AncestorLoaded) => Some("lagging-pin control"),
        (Table::Values, Member, Change::Rotate, TheirsConcurrent) => Some("concurrent numbering"),
        (Table::Values, Member, Change::Rotate, Ancestor) => Some("carried member value (B)"),
        (Table::Values, Outsider, Change::Rotate, FastForward) if c.state == NeverLoaded => {
            Some("pull-first window")
        }
        _ if current => None,
        _ => None,
    }
}

/// Whether the judge's decisive step is a load (not a merge).
fn is_load(at: At) -> bool {
    matches!(
        at,
        At::FastForward | At::StaleViaMerge | At::DetachedLoad | At::ForcePushed
    )
}

/// The membership rule's outcome for a cell (for the values table, the
/// outcome of the membership change frank's join brings along).
fn membership_outcome(c: Cell, trust: &'static str) -> (Outcome, Option<&'static str>) {
    use At::*;
    use MachineState::*;
    use Outcome::*;
    use Signer::*;
    let load_first = "if this machine accepted the branch that holds the change before and its \
                      vault is above that branch's mark, load it, then merge; otherwise review and \
                      run `murk trust --vault .murk` on that branch";
    let values = c.table == Table::Values;
    // In the values table only frank changes the membership (he joins
    // `prod` on alice's laptop); every other signer leaves it as pinned. His
    // join stays on the stale fork, which bob's `-s ours` commit does not
    // take.
    if values && (c.signer != JoinedAfter || c.at == StaleViaMerge) {
        return (Accept, None);
    }
    // The judge's own save of the change pinned it, so a result that only
    // carries it equals the pin. Elsewhere the judge is a member.
    if c.signer == Judge {
        if matches!(
            c.at,
            Ancestor
                | ForcePushed
                | TheirsConcurrent
                | Ours
                | Theirs
                | MergeCommit
                | CherryPick
                | Rebase
                | Squash
        ) {
            return (Accept, None);
        }
        return membership_outcome(
            Cell {
                signer: Member,
                ..c
            },
            trust,
        );
    }
    // A pin with no record of when a group last changed reads it as the
    // mark, which the judge's own later save on main moved above the
    // member's change: the documented over-refusal.
    if c.signer == Member
        && matches!(c.state, NeverLoaded | Backfilled)
        && matches!(
            c.at,
            Ours | Theirs | MergeCommit | CherryPick | Rebase | Squash
        )
    {
        return (Conflict, Some(trust));
    }
    match (c.at, c.signer) {
        // The merging key is outside the group: an existing rule needs a
        // member to merge a membership change.
        (TheirsOutsiderMerger, _) => match c.signer {
            JoinedAfter | RemovedRecipient => (Refuse, None),
            Member if !values => (Conflict, Some("a member merges")),
            _ => (Conflict, None),
        },
        // A missing `groups_changed_at` reads as the mark, which the judge's
        // load of main moved to the side's number.
        (TheirsConcurrent, Member) if matches!(c.state, NeverLoaded | Backfilled) => {
            (Conflict, Some(trust))
        }
        (
            Ours | Theirs | MergeCommit | FastForward | TheirsConcurrent | CherryPick | Rebase
            | Squash,
            Member,
        ) => (Accept, None),
        (_, JoinedAfter) if c.at == AncestorLoaded => (Conflict, Some(trust)),
        (
            Ours | Theirs | MergeCommit | FastForward | TheirsConcurrent | CherryPick | Rebase
            | Squash | DetachedLoad,
            JoinedAfter,
        ) => (Refuse, Some(trust)),
        (DetachedLoad, Member) => (Accept, None),
        (
            Ours | Theirs | MergeCommit | FastForward | TheirsConcurrent | CherryPick | Rebase
            | Squash | DetachedLoad,
            _,
        ) => (Refuse, None),
        (Ancestor, Member) => (Conflict, Some(load_first)),
        (Ancestor, JoinedAfter) => (Conflict, Some(trust)),
        (Ancestor, _) => (Conflict, None),
        (AncestorLoaded, Member) => (Accept, None),
        (AncestorLoaded, _) => (Conflict, None),
        // Reverting a group change this machine accepted: the old state is
        // numbered at or below the change, so no side vouches for it.
        (Revert, Member) => (
            Conflict,
            Some("make the change again with murk instead of reverting the commit"),
        ),
        // frank's join stays after the revert, and both sides only carry it.
        (Revert, JoinedAfter) => (Conflict, Some(trust)),
        // The revert undoes a change this machine never accepted.
        (Revert, _) => (Accept, None),
        (ForcePushed, _) => (Refuse, None),
        (StaleViaMerge, _) => (Refuse, None),
        (StaleAfter | AncestorStaleAfter | Recommitted, JoinedAfter) => (Refuse, None),
        // The stated limit: this machine's record judges only a member put
        // back after leaving. A stale vault that takes out a member who
        // joined since (carol, here) is judged by the side rule and the
        // `groups_changed_at` bound, which it passes: it is numbered above
        // both.
        (Recommitted, Member)
            if matches!(c.change, Change::Remove | Change::Delete)
                && matches!(c.state, Current | EnvPin) =>
        {
            (Accept, None)
        }
        // The result would put back a member this machine accepted
        // leaving, or (pins from before this release) fails the bound.
        (AncestorStaleAfter | StaleAfter | StaleBefore | Recommitted, _) => (Conflict, None),
        (TwoWay, _) => (Conflict, None),
    }
}

/// The value rule's outcome for a cell of the values table whose
/// membership change (if any) passes.
fn value_outcome(
    c: Cell,
    trust: &'static str,
    first: &'static str,
) -> (Outcome, Option<&'static str>) {
    use At::*;
    use MachineState::*;
    use Outcome::*;
    use Signer::*;
    // The stated residual: a pin from before this release keeps
    // no replaced values, so a stale vault a member signed (the judge, for
    // its own override), committed again, is credited by the merge.
    if c.at == Recommitted && c.state == NeverLoaded {
        let credited = match c.change {
            Change::Set | Change::Rotate => matches!(c.signer, Member | Judge),
            Change::Override => c.signer == Judge,
            Change::DeleteValue | Change::Add | Change::Remove | Change::Delete => false,
        };
        if credited {
            return (Accept, None);
        }
    }
    // The judge writes its own personal value, and its own saves record
    // what they change: elsewhere it is a member.
    if c.signer == Judge {
        return match c.at {
            // The judge's own save recorded the change, or its own save on
            // the stale branch recorded that branch's state: that branch's
            // record takes the saved vault whole (its own state), so a
            // write-back of that state merges there. A merge of the branch
            // into main is judged against main's record.
            Ancestor | AncestorLoaded | StaleBefore => (Accept, None),
            StaleAfter | AncestorStaleAfter if c.state != NeverLoaded => (Accept, None),
            _ if c.change == Change::Override && !stale(c.at) && c.at != Revert => value_outcome(
                Cell {
                    signer: Member,
                    change: Change::Rotate,
                    ..c
                },
                trust,
                first,
            ),
            _ => value_outcome(
                Cell {
                    signer: Member,
                    ..c
                },
                trust,
                first,
            ),
        };
    }
    let own = c.change == Change::Override;
    let member = c.signer == Member && !own;
    // A pin with no value record (and no load since): a load skips the
    // value rule; a merge whose ours is not the vault at the mark conflicts
    // on any value that differs from ours, and one with no mark for the
    // branch judges against ours.
    // The merging key judges only its own personal values.
    if c.at == TheirsOutsiderMerger && own && c.signer != RemovedRecipient {
        return (Accept, None);
    }
    // eve's vault is refused for listing a removed recipient, whatever the
    // value rule says.
    // Where ours is the judge's own save at the mark, a merge judges against
    // ours, as with a record.
    let ours_at_mark = matches!(
        c.at,
        TheirsConcurrent
            | Theirs
            | TheirsOutsiderMerger
            | MergeCommit
            | CherryPick
            | Rebase
            | Squash
    );
    if c.state == NeverLoaded && !ours_at_mark && c.signer != RemovedRecipient {
        if is_load(c.at) {
            return (Accept, None);
        }
        let differs_from_ours = matches!(
            c.at,
            Theirs
                | TheirsOutsiderMerger
                | MergeCommit
                | CherryPick
                | Rebase
                | Squash
                | Revert
                | Recommitted
        );
        return if differs_from_ours {
            let honest =
                (member && c.at != Recommitted) || (c.at == Revert && c.signer != JoinedAfter);
            (Conflict, honest.then_some(first))
        } else {
            (Accept, None)
        };
    }
    let honest = "a member reviews, runs `murk trust --vault .murk` on the branch that holds \
                  the change, then saves once, so their signature carries it";
    match (c.at, c.signer) {
        // A load of a vault the member signed, or a merge side the member
        // signed that changed the value against the common ancestor.
        (
            Ours | Theirs | MergeCommit | TheirsConcurrent | TheirsOutsiderMerger | CherryPick
            | Rebase | Squash | FastForward | DetachedLoad | AncestorLoaded,
            Member,
        ) if !own => (Accept, None),
        // Both sides only carry the member's value from their ancestor, and
        // the merging key's signature vouches for nothing it carried.
        (Ancestor, Member) if !own => (Conflict, Some(honest)),
        (Revert, _) => (Accept, None),
        // bob's save on top: its signer is not a member.
        (ForcePushed, _) => (Refuse, None),
        (FastForward | DetachedLoad, JoinedAfter) => (Refuse, Some(trust)),
        (FastForward | DetachedLoad, _) => (Refuse, None),
        (AncestorLoaded, JoinedAfter) => (Conflict, Some(trust)),
        (_, JoinedAfter) if !stale(c.at) => (Refuse, Some(trust)),
        (StaleViaMerge, _) => (Refuse, None),
        (StaleAfter | AncestorStaleAfter | Recommitted, JoinedAfter) => (Refuse, None),
        _ => (Conflict, None),
    }
}

// ── The world every cell starts from ──

/// alice's repository with groups `ops` and `prod` = [alice, carol, dave]
/// (`prod` holds `PROD_SECRET`), and recipients carol, dave, bob, eve and
/// frank, every signing key confirmed on alice's machine. Branch `p0`; then
/// dave leaves both groups (`p1`); then eve is revoked (`base`). alice's
/// machine (the judge) has loaded `base`; `w` is alice's second laptop,
/// which makes her later saves so the judge's pin moves only when it loads.
struct World {
    _dir: TempDir,
    repo: PathBuf,
    judge: Machine,
    w: Machine,
    carol: Machine,
    dave: Machine,
    bob: Machine,
    eve: Machine,
    frank: Machine,
    /// `MURK_TRUSTED_SIGNERS` for the no-pin judge.
    env_signers: String,
    /// A home with no pin, for the no-pin judge.
    bare: Machine,
}

fn world() -> World {
    let dir = TempDir::new().unwrap();
    let base = dir.path();
    let (alice, repo) = alice_repo(base);
    let people: Vec<(Machine, &str)> = ["carol", "dave", "bob", "eve", "frank"]
        .into_iter()
        .map(|name| {
            let m = Machine::new(base, name);
            m.init(&base.join(format!("{name}-scratch")), name);
            authorize(&alice, &repo, &m, name);
            (m, name)
        })
        .collect();
    for g in ["ops", "prod"] {
        cli(&alice, &repo, &["group", "create", g]);
    }
    alice
        .murk(&repo)
        .args(["add", "PROD_SECRET", "--group", "prod"])
        .write_stdin("p1\n")
        .assert()
        .success();
    for g in ["ops", "prod"] {
        for m in ["carol", "dave"] {
            cli(&alice, &repo, &["group", "add", g, "--member", m]);
        }
    }
    for (m, name) in &people {
        let key = m.key_file();
        m.with_key(&repo, &key)
            .args(["trust", "--yes"])
            .assert()
            .success();
        m.with_key(&repo, &key)
            .args(["add", &format!("{}_K", name.to_uppercase())])
            .write_stdin("x\n")
            .assert()
            .success();
        cli(&alice, &repo, &["trust", "--yes"]);
    }
    // A save by alice, whose machine confirmed every key, so `p0` carries
    // every signer's registry entry.
    alice.add(&repo, "P0_K", "p0");
    use_merge_driver(&repo);
    git_ok(&repo, &["branch", "p0"]);
    let mut env_signers = vec![alice.signer_entry(&repo).0];
    let mut it = people.into_iter();
    let mut next = || it.next().unwrap().0;
    let (carol, dave, bob, eve, frank) = (next(), next(), next(), next(), next());
    for m in [&carol, &dave, &bob, &frank] {
        env_signers.push(m.signer_entry(&repo).0);
    }
    // alice's own later saves are made on the judging machine, with its pin.
    let w = Machine {
        home: alice.home.clone(),
    };
    let world = World {
        repo,
        w,
        carol,
        dave,
        bob,
        eve,
        frank,
        env_signers: env_signers.join(","),
        bare: Machine::new(base, "bare"),
        judge: alice,
        _dir: dir,
    };
    world.w_do(&["group", "rm", "ops", "--member", "dave"]);
    world.w_do(&["group", "rm", "prod", "--member", "dave"]);
    commit(&world.repo, "p1: dave leaves ops and prod");
    git_ok(&world.repo, &["branch", "p1"]);
    world.w_do(&["circle", "revoke", "eve"]);
    commit(&world.repo, "base: eve revoked");
    git_ok(&world.repo, &["branch", "base"]);
    world.judge_loads();
    world
}

fn cli(who: &Machine, repo: &Path, args: &[&str]) {
    who.murk(repo).args(args).assert().success();
}

impl World {
    /// The judging machine (alice) runs `args`: a save on its own pin.
    fn w_do(&self, args: &[&str]) {
        self.w_stdin(args, None);
    }

    fn w_stdin(&self, args: &[&str], stdin: Option<&str>) {
        let key = self.judge.key_file();
        let mut cmd = self.w.with_key(&self.repo, &key);
        cmd.args(args);
        if let Some(s) = stdin {
            cmd.write_stdin(s.to_string());
        }
        cmd.assert().success();
    }

    /// The judging machine makes a harmless save on the branch checked out.
    fn w_harmless(&self, key: &str) {
        self.w_stdin(&["add", key], Some("w\n"));
        commit(&self.repo, &format!("w adds {key}"));
    }

    fn judge_loads(&self) {
        let out = self
            .judge
            .murk(&self.repo)
            .args(["get", "DB_URL"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "the judge loads its baseline: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn person(&self, s: Signer) -> &Machine {
        match s {
            Signer::Member => &self.carol,
            Signer::JoinedAfter => &self.frank,
            Signer::RemovedMember => &self.dave,
            Signer::Outsider => &self.bob,
            Signer::RemovedRecipient => &self.eve,
            Signer::Judge => &self.judge,
        }
    }

    fn checkout(&self, args: &[&str]) {
        let mut all = vec!["checkout", "-q"];
        all.extend_from_slice(args);
        git_ok(&self.repo, &all);
    }

    fn vault_at(&self, rev: &str) -> Vault {
        let out = git(&self.repo, &["show", &format!("{rev}:.murk")]);
        assert!(out.status.success(), "no vault at {rev}");
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn working(&self) -> Vault {
        serde_json::from_slice(&fs::read(self.repo.join(".murk")).unwrap()).unwrap()
    }

    fn write(&self, vault: &Vault) {
        let mut text = serde_json::to_string_pretty(vault).unwrap();
        text.push('\n');
        fs::write(self.repo.join(".murk"), text).unwrap();
    }

    /// `who` signs the working vault at `generation` (one above it when
    /// `None`), after `edit` changes it and its groups.
    fn sign(
        &self,
        who: &Machine,
        generation: Option<u64>,
        edit: impl FnOnce(&mut Vault, &mut Meta),
    ) {
        let id = murk_cli::crypto::parse_identity(&who.secret_key()).unwrap();
        let mut vault = self.working();
        let mut meta = murk_cli::decrypt_meta(&vault, &id)
            .unwrap()
            .expect("the signer reads the meta");
        vault.generation = generation.map_or(vault.generation + 1, |g| g.max(vault.generation + 1));
        edit(&mut vault, &mut meta);
        // Re-encrypt the edited meta to every recipient but grants, then
        // recompute the MAC and the signature as `who`.
        let grants: Vec<&str> = meta.grants.values().map(|g| g.pubkey.as_str()).collect();
        let readers: Vec<String> = vault
            .recipients
            .iter()
            .filter(|r| !grants.contains(&r.as_str()))
            .cloned()
            .collect();
        vault.meta = encrypt(&readers, &serde_json::to_vec(&meta).unwrap());
        forgery::reseal_unchecked(&mut vault, &id);
        if let Err(e) = murk_cli::decrypt_vault(&vault, &id) {
            panic!(
                "the vault {who:?} signed does not verify: {e}",
                who = who.home
            );
        }
        self.write(&vault);
    }

    fn sign_commit(
        &self,
        who: &Machine,
        generation: Option<u64>,
        message: &str,
        edit: impl FnOnce(&mut Vault, &mut Meta),
    ) {
        self.sign(who, generation, edit);
        commit(&self.repo, message);
    }

    fn harmless(&self, who: &Machine, key: &str, generation: Option<u64>) {
        self.sign_commit(who, generation, &format!("adds {key}"), |v, _| {
            let shared = encrypt(&v.recipients, b"harmless");
            v.secrets.insert(
                key.into(),
                SecretEntry {
                    shared,
                    ..SecretEntry::default()
                },
            );
        });
    }

    fn pubkey(&self, who: &Machine) -> String {
        who.pubkey()
    }

    /// carol, a member, adds frank to `group` on the branch checked out: a
    /// change this machine has not accepted.
    fn frank_joins(&self, group: &str) {
        let frank = self.pubkey(&self.frank);
        self.sign_commit(
            &self.carol,
            None,
            &format!("frank joins {group}"),
            |_, m| {
                m.groups.entry(group.into()).or_default().push(frank);
            },
        );
    }

    fn generation_of(&self, rev: &str) -> u64 {
        self.vault_at(rev).generation
    }

    /// The judge merges `branch` into the branch checked out.
    fn judge_merges(&self, state: MachineState, branch: &str) -> Result<Outcome, String> {
        self.merges_by(state, branch, false)
    }

    /// The judge, or (`by_bob`) bob with a copy of the judge's pin, merges
    /// `branch` into the branch checked out.
    fn merges_by(
        &self,
        state: MachineState,
        branch: &str,
        by_bob: bool,
    ) -> Result<Outcome, String> {
        self.drives(state, &["merge", "--no-edit", branch], by_bob)
    }

    /// The judge, or (`by_bob`) bob with a copy of the judge's pin, runs a
    /// git command that runs the murk merge driver (`git merge`,
    /// `cherry-pick`, `rebase`, `revert`); what the driver did.
    fn drives(&self, state: MachineState, args: &[&str], by_bob: bool) -> Result<Outcome, String> {
        let (ok, stderr) = self.git_by(state, args, by_bob);
        if std::env::var_os("MURK_GRID_DEBUG").is_some() {
            eprintln!("GRID {args:?} ok={ok}: {stderr}");
        }
        let ran = stderr.contains("vault merged cleanly")
            || stderr.contains("nothing was written")
            || stderr
                .lines()
                .any(|l| l.contains(" conflict:") || l.contains(" conflicts:"));
        if !ran {
            return Err(format!("the murk driver did not run: {stderr}"));
        }
        Ok(if ok {
            Outcome::Accept
        } else if stderr.contains("authenticity check")
            || stderr.contains("would refuse the merged vault")
        {
            Outcome::Refuse
        } else {
            Outcome::Conflict
        })
    }

    /// The judge loads the vault checked out.
    fn judge_load(&self, state: MachineState) -> Outcome {
        let mut cmd = match state {
            MachineState::NoPin => {
                let mut cmd = self.bare.murk(&self.repo);
                cmd.env("MURK_KEY_FILE", self.judge.key_file())
                    .env("MURK_TRUSTED_SIGNERS", &self.env_signers);
                cmd
            }
            MachineState::EnvPin => {
                let mut cmd = self.judge.murk(&self.repo);
                cmd.env("MURK_TRUSTED_SIGNERS", &self.env_signers);
                cmd
            }
            _ => self.judge.murk(&self.repo),
        };
        let ok = cmd
            .args(["get", "DB_URL"])
            .output()
            .unwrap()
            .status
            .success();
        if ok { Outcome::Accept } else { Outcome::Refuse }
    }

    fn judge_git(&self, state: MachineState, args: &[&str]) -> (bool, String) {
        self.git_by(state, args, false)
    }

    /// `git args` as the judge, or (`by_bob`) as bob on a machine holding a
    /// copy of the judge's pin: the same trust state, another merging key.
    fn git_by(&self, state: MachineState, args: &[&str], by_bob: bool) -> (bool, String) {
        let home = match (state, by_bob) {
            (MachineState::NoPin, _) => self.bare.home.clone(),
            (_, false) => self.judge.home.clone(),
            (_, true) => {
                let home = self.judge.home.with_file_name("bob-merger-home");
                let pins = Path::new(".config").join("murk").join("signer-pins");
                let _ = fs::remove_dir_all(&home);
                common::machines::copy_dir(&self.judge.home.join(&pins), &home.join(&pins));
                home
            }
        };
        let mut cmd = std::process::Command::new("git");
        cmd.args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&self.repo)
            .env("HOME", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_EDITOR", "true")
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "t@t");
        for var in common::MURK_CONTEXT_VARS {
            cmd.env_remove(var);
        }
        let key = if by_bob {
            self.bob.key_file()
        } else {
            self.judge.key_file()
        };
        // The merging key is loaded as in that person's shell: murk itself
        // never looks for a stored key.
        let env = matches!(state, MachineState::NoPin | MachineState::EnvPin);
        cmd.env("MURK_KEY_FILE", key);
        if env {
            cmd.env("MURK_TRUSTED_SIGNERS", &self.env_signers);
        }
        let out = cmd.output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// The judge's pin as it is just before the decisive step: as recorded,
    /// with the fields this design adds removed (a pin from an older
    /// release), with the value record kept (backfilled since), or not used
    /// at all.
    fn settle(&self, state: MachineState) {
        let strip: &[&str] = match state {
            MachineState::NeverLoaded => {
                &["groups_changed_at", "group_values", "group_members_seen"]
            }
            MachineState::Backfilled => &["groups_changed_at", "group_members_seen"],
            _ => return,
        };
        let dir = self.judge.home.join(".config/murk/signer-pins");
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if !path.to_string_lossy().ends_with(".lineage.json") {
                continue;
            }
            let mut json: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            if let Some(map) = json.as_object_mut() {
                for field in strip {
                    map.remove(*field);
                }
            }
            fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
        }
    }
}

fn encrypt(recipients: &[String], value: &[u8]) -> String {
    let parsed: Vec<_> = recipients
        .iter()
        .map(|r| murk_cli::crypto::parse_recipient(r).unwrap())
        .collect();
    murk_cli::encrypt_value(value, &parsed).unwrap()
}

// ── Changes ──

/// The group a cell's change is about.
fn group_of(table: Table, change: Change, at: At) -> &'static str {
    match (table, stale(at), change) {
        (Table::Values, ..) => "prod",
        (_, true, Change::Remove) => "dev",
        (_, true, Change::Delete) => "qa",
        _ => "ops",
    }
}

/// Apply the cell's change to a vault the signer reads.
fn apply(w: &World, c: Cell, vault: &mut Vault, meta: &mut Meta) {
    let bob = w.pubkey(&w.bob);
    let carol = w.pubkey(&w.carol);
    let alice = w.pubkey(&w.judge);
    let g = group_of(c.table, c.change, c.at);
    let members = meta.groups.get("prod").cloned().unwrap_or_default();
    match c.change {
        Change::Add => meta.groups.entry(g.into()).or_default().push(bob),
        Change::Remove => {
            if let Some(m) = meta.groups.get_mut(g) {
                m.retain(|k| *k != carol);
            }
        }
        Change::Delete => {
            meta.groups.remove(g);
        }
        Change::Set => {
            let mut entry = SecretEntry::default();
            entry
                .grouped
                .insert("prod".into(), encrypt(&members, b"set"));
            vault.secrets.insert("PROD_NEW".into(), entry);
        }
        Change::Rotate => {
            let e = vault.secrets.get_mut("PROD_SECRET").unwrap();
            e.grouped
                .insert("prod".into(), encrypt(&members, b"rotated"));
        }
        Change::DeleteValue => {
            vault.secrets.remove("PROD_SECRET");
            vault.schema.remove("PROD_SECRET");
        }
        Change::Override => {
            let e = vault.secrets.get_mut("PROD_SECRET").unwrap();
            e.private
                .insert(alice.clone(), encrypt(&[alice], b"override"));
        }
    }
}

/// The branch the signer's revision starts from: eve's predates her removal
/// from the vault.
fn start(s: Signer) -> &'static str {
    match s {
        Signer::RemovedRecipient => "p1",
        _ => "base",
    }
}

/// Make the cell's change as its signer on the branch checked out
/// (frank first joins the group on alice's laptop).
fn make_change(w: &World, c: Cell, generation: Option<u64>) {
    if c.signer == Signer::Judge {
        judge_change(w, c);
        return;
    }
    let who = w.person(c.signer);
    if c.signer == Signer::JoinedAfter {
        w.frank_joins(group_of(c.table, c.change, c.at));
    }
    w.sign_commit(
        who,
        generation,
        &format!("{:?} by {:?}", c.change, c.signer),
        |v, m| apply(w, c, v, m),
    );
}

/// The cell's change, made by the judging machine through murk, so its pin
/// records it as an own save.
fn judge_change(w: &World, c: Cell) {
    let g = group_of(c.table, c.change, c.at);
    match c.change {
        Change::Add => w.w_do(&["group", "add", g, "--member", "bob"]),
        Change::Remove => w.w_do(&["group", "rm", g, "--member", "carol"]),
        Change::Delete => w.w_do(&["group", "rm", g]),
        Change::Set => w.w_stdin(&["add", "PROD_NEW", "--group", "prod"], Some("set\n")),
        Change::Rotate => w.w_stdin(&["add", "PROD_SECRET"], Some("rotated\n")),
        Change::DeleteValue => w.w_do(&["rm", "PROD_SECRET"]),
        Change::Override => {
            w.w_stdin(&["add", "PROD_SECRET", "--group", "me"], Some("override\n"));
        }
    }
    commit(&w.repo, &format!("{:?} by the judge", c.change));
}

/// A two-parent commit of the branch checked out and `other`, keeping the
/// checked-out tree, whose vault `edit` then writes as `who`.
fn merge_commit(
    w: &World,
    other: &str,
    who: &Machine,
    generation: u64,
    edit: impl FnOnce(&mut Vault, &mut Meta),
) {
    git_ok(
        &w.repo,
        &["merge", "-q", "-s", "ours", "--no-ff", "--no-commit", other],
    );
    w.sign(who, Some(generation), edit);
    commit(&w.repo, &format!("merge {other}"));
}

// ── Stale positions: an old state s0, a newer state s1 on main ──

/// Put main into s0 on alice's laptop (nothing when `base` already holds it).
fn to_s0(w: &World, c: Cell) {
    match c.change {
        Change::Add => w.w_do(&["group", "add", "ops", "--member", "bob"]),
        Change::Remove => w.w_do(&["group", "create", "dev"]),
        Change::Set => w.w_stdin(&["add", "PROD_NEW", "--group", "prod"], Some("s0\n")),
        Change::Override => w.w_stdin(&["add", "PROD_SECRET", "--group", "me"], Some("mine\n")),
        Change::Delete | Change::Rotate | Change::DeleteValue => return,
    }
    commit(&w.repo, "r1: s0");
}

/// Move main from s0 to s1, as a member, on alice's laptop.
fn to_s1(w: &World, c: Cell) {
    match c.change {
        Change::Add => w.w_do(&["group", "rm", "ops", "--member", "bob"]),
        Change::Remove => w.w_do(&["group", "add", "dev", "--member", "carol"]),
        Change::Delete => {
            w.w_do(&["group", "create", "qa"]);
            w.w_do(&["group", "add", "qa", "--member", "carol"]);
        }
        Change::Set => w.w_do(&["rm", "PROD_NEW"]),
        Change::Rotate => w.w_stdin(&["add", "PROD_SECRET"], Some("s1\n")),
        Change::DeleteValue => w.w_stdin(&["add", "PROD_NEW", "--group", "prod"], Some("s1\n")),
        Change::Override => {
            // alice removes her own override (a member's change, signed by her).
            let alice = w.pubkey(&w.judge);
            w.sign(&w.judge, None, |v, _| {
                v.secrets
                    .get_mut("PROD_SECRET")
                    .unwrap()
                    .private
                    .remove(&alice);
            });
        }
    }
    commit(&w.repo, "D: s1");
}

/// Put s0 back into the working vault (bob's edit), copying what `r1` held.
fn back_to_s0(w: &World, c: Cell, r1: &Vault, vault: &mut Vault, meta: &mut Meta) {
    let bob = w.pubkey(&w.bob);
    let carol = w.pubkey(&w.carol);
    let alice = w.pubkey(&w.judge);
    match c.change {
        Change::Add => meta.groups.entry("ops".into()).or_default().push(bob),
        Change::Remove => {
            if let Some(m) = meta.groups.get_mut("dev") {
                m.retain(|k| *k != carol);
            }
        }
        Change::Delete => {
            meta.groups.remove("qa");
        }
        Change::Set => {
            vault
                .secrets
                .insert("PROD_NEW".into(), r1.secrets["PROD_NEW"].clone());
            if let Some(s) = r1.schema.get("PROD_NEW") {
                vault.schema.insert("PROD_NEW".into(), s.clone());
            }
        }
        Change::Rotate => {
            vault
                .secrets
                .insert("PROD_SECRET".into(), r1.secrets["PROD_SECRET"].clone());
        }
        Change::DeleteValue => {
            vault.secrets.remove("PROD_NEW");
            vault.schema.remove("PROD_NEW");
        }
        Change::Override => {
            let old = r1.secrets["PROD_SECRET"].private[&alice].clone();
            vault
                .secrets
                .get_mut("PROD_SECRET")
                .unwrap()
                .private
                .insert(alice, old);
        }
    }
}

/// The signer's save on the stale fork: harmless, at `generation`, after
/// frank joins the group there when he is the signer.
fn stale_save(w: &World, c: Cell, key: &str, generation: Option<u64>) {
    if c.signer == Signer::JoinedAfter {
        w.frank_joins(group_of(c.table, c.change, c.at));
    }
    if c.signer == Signer::Judge {
        w.w_harmless(key);
        return;
    }
    w.harmless(w.person(c.signer), key, generation);
}

// ── Running a cell ──

fn run(c: Cell) -> Result<Outcome, String> {
    let w = world();
    let main_gen = |w: &World| w.generation_of("main");
    match c.at {
        At::Ours | At::Theirs | At::TheirsConcurrent | At::TheirsOutsiderMerger => {
            w.checkout(&["-b", "x", start(c.signer)]);
            make_change(&w, c, None);
            w.checkout(&["main"]);
            w.w_harmless("MAIN_K");
            if c.at == At::TheirsConcurrent && c.state != MachineState::NoPin {
                // The judge's mark moves to main's later save, numbered as
                // the signer's change is.
                w.judge_loads();
            }
            if c.at == At::Ours {
                w.checkout(&["x"]);
                w.settle(c.state);
                w.judge_merges(c.state, "main")
            } else {
                w.settle(c.state);
                w.merges_by(c.state, "x", c.at == At::TheirsOutsiderMerger)
            }
        }
        At::Ancestor => {
            w.checkout(&["-b", "a", start(c.signer)]);
            make_change(&w, c, None);
            w.checkout(&["-b", "x", "a"]);
            w.harmless(&w.bob, "X_K", None);
            w.checkout(&["-b", "y", "a"]);
            w.harmless(&w.bob, "Y_K", None);
            w.checkout(&["x"]);
            w.settle(c.state);
            w.judge_merges(c.state, "y")
        }
        At::AncestorLoaded => {
            // The change goes onto main, and the judge loads main (refused,
            // and so not recorded, when the signer may not make it).
            w.checkout(&["main"]);
            make_change(&w, c, None);
            if c.state != MachineState::NoPin {
                let _ = w.judge.murk(&w.repo).args(["get", "DB_URL"]).output();
            }
            w.checkout(&["-b", "x", "main"]);
            w.harmless(&w.bob, "X_K", None);
            w.checkout(&["-b", "y", "main"]);
            w.harmless(&w.bob, "Y_K", None);
            w.checkout(&["x"]);
            w.settle(c.state);
            w.judge_merges(c.state, "y")
        }
        At::MergeCommit | At::FastForward => {
            w.checkout(&["-b", "z", start(c.signer)]);
            make_change(&w, c, None);
            w.checkout(&["main"]);
            w.w_harmless("MAIN_K");
            let generation = main_gen(&w).max(w.generation_of("z")) + 1;
            w.checkout(&["-b", "mc", "main"]);
            let who = w.person(c.signer);
            let frank = w.pubkey(&w.frank);
            let group = group_of(c.table, c.change, c.at);
            merge_commit(&w, "z", who, generation, |v, m| {
                if c.signer == Signer::JoinedAfter {
                    m.groups.entry(group.into()).or_default().push(frank);
                }
                apply(&w, c, v, m);
            });
            w.checkout(&["main"]);
            if c.at == At::FastForward {
                let (ok, err) = w.judge_git(c.state, &["merge", "--ff-only", "mc"]);
                if !ok {
                    return Err(format!("fast-forward failed: {err}"));
                }
                w.settle(c.state);
                Ok(w.judge_load(c.state))
            } else {
                w.w_harmless("MAIN2_K");
                w.settle(c.state);
                w.judge_merges(c.state, "mc")
            }
        }
        At::CherryPick | At::Rebase | At::Squash => {
            w.checkout(&["-b", "x", start(c.signer)]);
            make_change(&w, c, None);
            w.checkout(&["main"]);
            w.w_harmless("MAIN_K");
            w.settle(c.state);
            match c.at {
                At::CherryPick => w.drives(c.state, &["cherry-pick", "x"], false),
                At::Squash => w.drives(c.state, &["merge", "--squash", "x"], false),
                _ => {
                    w.checkout(&["x"]);
                    w.drives(c.state, &["rebase", "main"], false)
                }
            }
        }
        At::Revert => {
            w.checkout(&["main"]);
            make_change(&w, c, None);
            let change = String::from_utf8(git(&w.repo, &["rev-parse", "HEAD"]).stdout).unwrap();
            if c.state != MachineState::NoPin {
                let _ = w.judge.murk(&w.repo).args(["get", "DB_URL"]).output();
            }
            // A later save by bob: the judge's own save would refuse to
            // write over a change its pin refused.
            w.harmless(&w.bob, "MAIN_K", None);
            w.settle(c.state);
            w.drives(c.state, &["revert", "--no-edit", change.trim()], false)
        }
        At::ForcePushed => {
            // The fork: the signer's change, then a save by bob numbered
            // above everything the judge will have accepted.
            w.checkout(&["-b", "f", start(c.signer)]);
            make_change(&w, c, None);
            w.checkout(&["main"]);
            w.w_harmless("MAIN_K");
            if c.state != MachineState::NoPin {
                w.judge_loads();
            }
            let above = main_gen(&w).max(w.generation_of("f")) + 1;
            w.checkout(&["f"]);
            w.harmless(&w.bob, "BOB_K", Some(above));
            w.checkout(&["main"]);
            git_ok(&w.repo, &["reset", "-q", "--hard", "f"]);
            w.settle(c.state);
            Ok(w.judge_load(c.state))
        }
        At::DetachedLoad => {
            w.checkout(&["-b", "x", start(c.signer)]);
            make_change(&w, c, None);
            w.checkout(&["--detach", "x"]);
            w.settle(c.state);
            Ok(w.judge_load(c.state))
        }
        At::TwoWay => {
            // An unsigned common ancestor is no authority, so the merge is
            // two-way.
            w.checkout(&["-b", "u", start(c.signer)]);
            let mut unsigned = w.working();
            unsigned.sig = None;
            w.write(&unsigned);
            commit(&w.repo, "u: unsigned");
            w.checkout(&["-b", "x", "u"]);
            make_change(&w, c, None);
            w.checkout(&["-b", "y", "u"]);
            w.harmless(&w.bob, "Y_K", None);
            w.settle(c.state);
            w.judge_merges(c.state, "x")
        }
        At::StaleAfter
        | At::StaleBefore
        | At::AncestorStaleAfter
        | At::StaleViaMerge
        | At::Recommitted => {
            w.checkout(&["main"]);
            to_s0(&w, c);
            git_ok(&w.repo, &["branch", "old"]);
            let r1 = w.vault_at("old");
            if c.at == At::StaleBefore {
                w.checkout(&["old"]);
                stale_save(&w, c, "OLD_K", None);
                w.checkout(&["main"]);
            }
            to_s1(&w, c);
            let s1 = String::from_utf8(git(&w.repo, &["rev-parse", "HEAD"]).stdout).unwrap();
            if c.state != MachineState::NoPin {
                w.judge_loads();
            }
            let after = main_gen(&w) + 1;
            if c.at != At::StaleBefore {
                w.checkout(&["old"]);
                stale_save(&w, c, "OLD_K", Some(after));
            }
            match c.at {
                At::Recommitted => {
                    let stale = git(&w.repo, &["show", "old:.murk"]).stdout;
                    w.checkout(&["main"]);
                    w.w_harmless("MAIN_K");
                    w.checkout(&["-b", "fab", s1.trim()]);
                    fs::write(w.repo.join(".murk"), stale).unwrap();
                    commit(&w.repo, "the stale tip's vault on the change's commit");
                    w.checkout(&["main"]);
                    w.settle(c.state);
                    w.judge_merges(c.state, "fab")
                }
                At::StaleAfter | At::StaleBefore => {
                    w.checkout(&["-b", "bobpr", "main"]);
                    w.sign_commit(&w.bob, None, "bob: back to s0", |v, m| {
                        back_to_s0(&w, c, &r1, v, m)
                    });
                    w.checkout(&["old"]);
                    w.settle(c.state);
                    w.judge_merges(c.state, "bobpr")
                }
                At::AncestorStaleAfter => {
                    w.checkout(&["-b", "bobpr", "old"]);
                    git_ok(
                        &w.repo,
                        &["merge", "-q", "-s", "ours", "-m", "main history", "main"],
                    );
                    w.harmless(&w.bob, "BOB_K", None);
                    w.checkout(&["old"]);
                    if c.signer == Signer::Judge {
                        w.w_harmless("OLD2_K");
                    } else {
                        w.harmless(w.person(c.signer), "OLD2_K", Some(after + 1));
                    }
                    w.settle(c.state);
                    w.judge_merges(c.state, "bobpr")
                }
                _ => {
                    w.checkout(&["main"]);
                    let generation = main_gen(&w).max(w.generation_of("old")) + 1;
                    merge_commit(&w, "old", &w.bob, generation, |v, m| {
                        back_to_s0(&w, c, &r1, v, m)
                    });
                    w.settle(c.state);
                    Ok(w.judge_load(c.state))
                }
            }
        }
    }
}

/// The applicable cells of `table` that this run keeps: those in `shard`
/// (`(k, n)`: index in the applicable cells is `k` modulo `n`), then those
/// `MURK_GRID_SAMPLE` and `MURK_GRID_FILTER` keep. A cell's shard depends on
/// its index among all applicable cells only, so a sample or a filter never
/// moves a cell to another shard.
fn selected(table: Table, shard: Option<(usize, usize)>) -> Vec<Cell> {
    let kept: Option<std::collections::BTreeSet<String>> =
        sample_mode().then(|| sample(table).into_iter().map(label).collect());
    let filter = std::env::var("MURK_GRID_FILTER").ok();
    cells(table)
        .into_iter()
        .filter(|c| expected(*c).0 != Outcome::NotApplicable)
        .enumerate()
        .filter(|(i, _)| shard.is_none_or(|(k, n)| i % n == k))
        .map(|(_, c)| c)
        // `MURK_GRID_SAMPLE` runs only the sampled cells (see `sample`).
        .filter(|c| kept.as_ref().is_none_or(|k| k.contains(&label(*c))))
        // `MURK_GRID_FILTER` runs only the cells whose label contains it.
        // (`|` separates alternatives).
        .filter(|c| {
            filter
                .as_ref()
                .is_none_or(|f| f.split('|').any(|p| label(*c).contains(p)))
        })
        .collect()
}

/// `MURK_GRID_SHARD=k/N`, with `0 <= k < N`: `Some((k, N))`. Unset or empty:
/// `None`. Any other value panics, so a typo in CI can never run zero cells
/// or every cell without notice.
fn shard() -> Option<(usize, usize)> {
    let v = match std::env::var("MURK_GRID_SHARD") {
        Err(std::env::VarError::NotPresent) => return None,
        Err(std::env::VarError::NotUnicode(v)) => {
            panic!("MURK_GRID_SHARD={v:?}: expected k/N with 0 <= k < N")
        }
        Ok(v) if v.is_empty() => return None,
        Ok(v) => v,
    };
    let parsed = v.split_once('/').and_then(|(k, n)| {
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        (digits(k) && digits(n)).then(|| (k.parse::<usize>().ok(), n.parse::<usize>().ok()))
    });
    match parsed {
        Some((Some(k), Some(n))) if k < n => Some((k, n)),
        _ => panic!("MURK_GRID_SHARD={v:?}: expected k/N with 0 <= k < N"),
    }
}

/// How a grid row reports the cells it ran, and fails when it ran none: a
/// shard, sample or filter that selects nothing proves nothing.
fn report_count(id: &str, ran: usize, shard: Option<(usize, usize)>) {
    let part = shard.map_or_else(
        || "every shard".to_string(),
        |(k, n)| format!("shard {k}/{n}"),
    );
    println!("ROW {id}: {ran} cells run ({part})");
    assert!(ran > 0, "row {id}: {part} ran zero cells");
}

/// Run the cells `selected` keeps of `table` on a pool of threads.
fn run_all(
    table: Table,
    shard: Option<(usize, usize)>,
) -> Vec<(Cell, Outcome, Result<Outcome, String>)> {
    let todo: Vec<(Cell, Outcome)> = selected(table, shard)
        .into_iter()
        .map(|c| (c, expected(c).0))
        .collect();
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(c, e)) = todo.get(i) else { break };
                    let got = std::panic::catch_unwind(|| run(c)).unwrap_or_else(|p| {
                        Err(p
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                            .unwrap_or_default())
                    });
                    results.lock().unwrap().push((c, e, got));
                }
            });
        }
    });
    results.into_inner().unwrap()
}

/// Whether `MURK_GRID_SAMPLE` is set (non-empty): the grid rows then run
/// only the sampled cells. CI sets it on the Windows jobs, where the
/// whole grid takes hours; the other jobs, and the grid mutants in
/// `tests/mutants/run.sh`, run every cell.
fn sample_mode() -> bool {
    std::env::var_os("MURK_GRID_SAMPLE").is_some_and(|v| !v.is_empty())
}

/// Whether a cell must be in the sample: a named finding (in every machine
/// state), or a change by a signer who is not a member of the group (an
/// outsider, a removed member or a removed recipient) on a current pin.
fn must_sample(c: Cell) -> bool {
    finding(c).is_some()
        || (c.state == MachineState::Current
            && matches!(
                c.signer,
                Signer::Outsider | Signer::RemovedMember | Signer::RemovedRecipient
            ))
}

/// The sample of `table`'s applicable cells, the same on every run:
/// 1. every cell `must_sample` keeps, and one in `SAMPLE_ONE_IN` of the
///    rest, chosen by a hash of its label;
/// 2. then, until every applicable pair of dimension values (see
///    `pairs_of`) is in some sampled cell, the cell that adds the most
///    missing pairs (ties: the lowest label hash).
///
/// So no machine state, signer, position or change, nor any pair of them,
/// drops out of the sample.
fn sample(table: Table) -> Vec<Cell> {
    use std::collections::BTreeSet;
    let all: Vec<Cell> = cells(table)
        .into_iter()
        .filter(|c| expected(*c).0 != Outcome::NotApplicable)
        .collect();
    let mut kept: Vec<Cell> = all
        .iter()
        .copied()
        .filter(|c| must_sample(*c) || fnv(&label(*c)).is_multiple_of(SAMPLE_ONE_IN))
        .collect();
    let mut taken: BTreeSet<String> = kept.iter().map(|c| label(*c)).collect();
    let mut covered: BTreeSet<String> = kept.iter().flat_map(|c| pairs_of(*c)).collect();
    let needed: BTreeSet<String> = all.iter().flat_map(|c| pairs_of(*c)).collect();
    while covered.len() < needed.len() {
        let best = all
            .iter()
            .copied()
            .filter(|c| !taken.contains(&label(*c)))
            .map(|c| {
                let adds = pairs_of(c).iter().filter(|p| !covered.contains(*p)).count();
                (adds, std::cmp::Reverse(fnv(&label(c))), c)
            })
            .max_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)))
            .expect("a missing pair is in some applicable cell");
        covered.extend(pairs_of(best.2));
        taken.insert(label(best.2));
        kept.push(best.2);
    }
    kept
}

/// The six pairs of dimension values a cell holds: (state, signer), (state,
/// position), (state, change), (signer, position), (signer, change),
/// (position, change).
fn pairs_of(c: Cell) -> [String; 6] {
    let (s, g, a, o) = (c.state, c.signer, c.at, c.change);
    [
        format!("state {s:?} signer {g:?}"),
        format!("state {s:?} at {a:?}"),
        format!("state {s:?} change {o:?}"),
        format!("signer {g:?} at {a:?}"),
        format!("signer {g:?} change {o:?}"),
        format!("at {a:?} change {o:?}"),
    ]
}

const SAMPLE_ONE_IN: u64 = 32;

/// FNV-1a, 64-bit: a fixed hash that does not change between runs or
/// toolchains, unlike `std`'s.
fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn label(c: Cell) -> String {
    format!(
        "{:?} {:?} by {:?} at {:?}, {:?} pin",
        c.table, c.change, c.signer, c.at, c.state
    )
}

/// The table as markdown, one block per position: rows are changes, columns
/// signers; each entry is `current / pre-upgrade / no pin`.
fn markdown(table: Table) -> String {
    let mut out = String::new();
    for &at in &POSITIONS {
        out.push_str(&format!("\n**{at:?}**\n\n| change | member | joined after | removed member | outsider | removed recipient | judge |\n|---|---|---|---|---|---|---|\n"));
        for &change in changes(table) {
            out.push_str(&format!("| {change:?} |"));
            for &signer in &SIGNERS {
                let parts: Vec<String> = STATES
                    .iter()
                    .map(|&state| {
                        let (o, honest, name) = expected(Cell {
                            table,
                            signer,
                            change,
                            at,
                            state,
                        });
                        let mut s = o.short().to_string();
                        if honest.is_some() {
                            s.push('†');
                        }
                        if let Some(n) = name.filter(|_| state == MachineState::Current) {
                            s.push_str(&format!(" **{n}**"));
                        }
                        s
                    })
                    .collect();
                out.push_str(&format!(" {} |", parts.join(" / ")));
            }
            out.push('\n');
        }
    }
    out
}

fn grid_row(id: &str, table: Table) {
    check(id, |p| {
        if std::env::var_os("MURK_GRID_MD").is_some() {
            println!("{}", markdown(table));
        }
        let shard = shard();
        let results = run_all(table, shard);
        report_count(id, results.len(), shard);
        p.reached();
        let mut broken = Vec::new();
        let mut failing = Vec::new();
        for (c, e, got) in &results {
            match got {
                Err(why) => broken.push(format!("{}: {why}", label(*c))),
                Ok(o) => {
                    let ok = o.accepts() == e.accepts();
                    if !ok {
                        let name = expected(*c)
                            .2
                            .map(|n| format!(" [{n}]"))
                            .unwrap_or_default();
                        failing.push(format!(
                            "{}: expected {}, got {}{name}",
                            label(*c),
                            e.short(),
                            o.short()
                        ));
                    }
                    p.target(ok, label(*c));
                }
            }
        }
        failing.sort();
        broken.sort();
        p.note(format!(
            "{} cells run, {} fail, {} broke",
            results.len(),
            failing.len(),
            broken.len()
        ));
        for f in failing {
            p.note(format!("FAIL {f}"));
        }
        for b in &broken {
            p.note(format!("BROKE {b}"));
        }
        Ok(())
    });
}

/// R-GRID-m: who may vouch for a change to a group's membership.
#[test]
fn row_r_grid_membership() {
    grid_row("R-GRID-m", Table::Membership);
}

/// R-GRID-v: who may vouch for a change to a group's values.
#[test]
fn row_r_grid_values() {
    grid_row("R-GRID-v", Table::Values);
}

// ── Acceptance rows built on the grid ──

fn cell(table: Table, change: Change, signer: Signer, at: At, state: MachineState) -> Cell {
    Cell {
        table,
        signer,
        change,
        at,
        state,
    }
}

/// A row that runs `cells` and checks each against the table.
fn cell_row(id: &str, cells: &[Cell]) {
    check(id, |p| {
        let results: Vec<(Cell, Result<Outcome, String>)> =
            cells.iter().map(|&c| (c, run(c))).collect();
        p.reached();
        for (c, got) in results {
            let want = expected(c).0;
            match got {
                Ok(o) => p.target(
                    o.accepts() == want.accepts(),
                    format!("{}: expected {}, got {}", label(c), want.short(), o.short()),
                ),
                Err(e) => p.target(false, format!("{}: {e}", label(c))),
            }
        }
        Ok(())
    });
}

/// A row with one scenario: `go` builds it and returns what the judge's
/// decisive step did, which must be `want`.
fn scenario_row(id: &str, want: Outcome, go: impl FnOnce() -> Result<Outcome, String>) {
    check(id, |p| {
        let got = go();
        p.reached();
        match got {
            Ok(o) => p.target(
                o.accepts() == want.accepts(),
                format!("expected {}, got {}", want.short(), o.short()),
            ),
            Err(e) => p.target(false, e),
        }
        Ok(())
    });
}

use At::*;
use Change::*;
use MachineState::{Backfilled, Current, EnvPin, NeverLoaded};
use Signer::{Member, Outsider};
use Table::{Membership, Values};

/// A1: a non-member's new, replaced or removed group value is refused on a
/// member's load.
#[test]
fn row_r_ga_a1() {
    cell_row(
        "R-GA-A1",
        &[
            cell(Values, Set, Outsider, FastForward, Current),
            cell(Values, Rotate, Outsider, FastForward, Current),
            cell(Values, DeleteValue, Outsider, FastForward, Current),
            cell(Values, Rotate, Outsider, DetachedLoad, Current),
        ],
    );
}

/// A2v: a non-member's group value in a merge's ancestor, kept by both
/// sides, is a conflict.
#[test]
fn row_r_ga_a2v() {
    cell_row(
        "R-GA-A2v",
        &[
            cell(Values, Rotate, Outsider, Ancestor, Current),
            cell(Values, Set, Outsider, Ancestor, Current),
        ],
    );
}

/// A8: only the loader writes its own personal value of a key a group holds.
#[test]
fn row_r_ga_a8() {
    cell_row(
        "R-GA-A8",
        &[
            cell(Values, Override, Member, DetachedLoad, Current),
            cell(Values, Override, Outsider, DetachedLoad, Current),
        ],
    );
}

/// A12 and A13: a stale tip a member signed before a change to
/// the group, merged with a side that keeps the old state, is a conflict,
/// with a current pin and with one that has no record of when the group
/// last changed.
#[test]
fn row_r_ga_a12() {
    cell_row(
        "R-GA-A12",
        &[
            cell(Membership, Add, Member, StaleBefore, Current),
            cell(Membership, Add, Member, StaleBefore, Backfilled),
            cell(Membership, Remove, Member, StaleBefore, Current),
            cell(Membership, Remove, Member, StaleBefore, Backfilled),
        ],
    );
}

/// A12b and A12d: a member's save after the change, on a stale
/// fork or as the merge base, only carries the old state, so no side
/// vouches for it.
#[test]
fn row_r_ga_a12b() {
    cell_row(
        "R-GA-A12b",
        &[
            cell(Membership, Add, Member, StaleAfter, Current),
            cell(Membership, Add, Member, StaleAfter, Backfilled),
            cell(Membership, Add, Member, AncestorStaleAfter, Current),
            cell(Membership, Add, Member, AncestorStaleAfter, Backfilled),
        ],
    );
}

/// carol adds bob to ops on a branch from `base`; bob saves on main, so
/// main's tip is not the vault at the judge's mark; the judge, in `state`,
/// merges the branch.
fn member_branch_after_other_save(state: MachineState, change: Change) -> Result<Outcome, String> {
    let w = world();
    w.checkout(&["-b", "x", "base"]);
    match change {
        Change::Add => carol_adds_bob_to_ops(&w),
        _ => rotates(&w, &w.carol, b"carol"),
    }
    w.checkout(&["main"]);
    w.harmless(&w.bob, "MAIN_K", None);
    w.settle(state);
    w.judge_merges(state, "x")
}

/// A12c: with no record of when a group last changed, a member's change
/// numbered above the mark still merges.
#[test]
fn row_r_ga_a12c() {
    scenario_row("R-GA-A12c", Outcome::Accept, || {
        member_branch_after_other_save(Backfilled, Add)
    });
}

/// A12e: two branches cut from a member's group change merge once this
/// machine has loaded the change; without the load they conflict.
#[test]
fn row_r_ga_a12e() {
    cell_row(
        "R-GA-A12e",
        &[
            cell(Membership, Add, Member, AncestorLoaded, Current),
            cell(Membership, Add, Member, Ancestor, Current),
        ],
    );
}

/// A14: a member's save that only carried an old value, reached
/// through a non-member's two-parent commit, vouches for nothing.
#[test]
fn row_r_ga_a14() {
    cell_row(
        "R-GA-A14",
        &[cell(Values, Rotate, Member, StaleViaMerge, Current)],
    );
}

/// A16: a keyed merge with no value record, whose ours is not the vault at
/// the mark, conflicts on a value theirs changes.
#[test]
fn row_r_ga_a16() {
    scenario_row("R-GA-A16", Outcome::Conflict, || {
        member_branch_after_other_save(NeverLoaded, Rotate)
    });
}

/// A16c: a keyed merge with no value record whose ours is the vault at the
/// mark judges against ours.
#[test]
fn row_r_ga_a16c() {
    cell_row(
        "R-GA-A16c",
        &[cell(Values, Rotate, Member, TheirsConcurrent, NeverLoaded)],
    );
}

/// A member's value change numbered at or below this machine's mark merges:
/// the side the member signed made the change, whatever its number.
#[test]
fn row_r_ga_concurrent() {
    cell_row(
        "R-GA-concurrent",
        &[
            cell(Values, Rotate, Member, TheirsConcurrent, Current),
            cell(Values, Set, Member, TheirsConcurrent, Current),
        ],
    );
}

/// A marked branch force-pushed to a fork where a member changed a value,
/// with a non-member's save on top: refused, because its signer is not a
/// member.
#[test]
fn row_r_ga_force_pushed() {
    cell_row(
        "R-GA-force-pushed",
        &[cell(Values, Rotate, Member, ForcePushed, Current)],
    );
}

/// A6: a load under `MURK_TRUSTED_SIGNERS` with a pin changes neither the
/// value record nor the record of when groups changed.
#[test]
fn row_r_ga_a6() {
    scenario_row("R-GA-A6", Outcome::Accept, || {
        let w = world();
        let records = |w: &World| -> Vec<serde_json::Value> {
            sidecars(w)
                .iter()
                .map(|s| serde_json::json!([s.get("group_values"), s.get("groups_changed_at")]))
                .collect()
        };
        // carol's change, newer than this machine's mark: a load without
        // the variable would record it.
        w.checkout(&["main"]);
        rotates(&w, &w.carol, b"carol");
        carol_adds_bob_to_ops(&w);
        let before = records(&w);
        let o = w.judge_load(EnvPin);
        if records(&w) != before {
            return Err("the load under MURK_TRUSTED_SIGNERS changed the records".into());
        }
        Ok(o)
    });
}

/// The judge's sidecars, parsed.
fn sidecars(w: &World) -> Vec<serde_json::Value> {
    let dir = w.judge.home.join(".config/murk/signer-pins");
    let mut out: Vec<_> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().ends_with(".lineage.json"))
        .map(|p| serde_json::from_slice(&fs::read(p).unwrap()).unwrap())
        .collect();
    out.sort_by_key(|v: &serde_json::Value| v.to_string());
    out
}

/// bob writes the value main held at `r1` back over the rotation on main,
/// numbered above the judge's mark.
fn replay_on_main(w: &World, r1: &Vault) {
    let old = r1.secrets["PROD_SECRET"].clone();
    w.sign_commit(&w.bob, None, "bob: the older value", |v, _| {
        v.secrets.insert("PROD_SECRET".into(), old);
    });
}

/// A3: a non-member replays an older member value on top of the rotation:
/// refused on a marked branch and at a detached HEAD.
#[test]
fn row_r_ga_a3() {
    check("R-GA-A3", |p| {
        let mut got = Vec::new();
        for detached in [false, true] {
            let w = world();
            w.checkout(&["main"]);
            let r1 = w.vault_at("main");
            w.w_stdin(&["add", "PROD_SECRET"], Some("rotated\n"));
            commit(&w.repo, "alice rotates PROD_SECRET");
            w.judge_loads();
            replay_on_main(&w, &r1);
            if detached {
                w.checkout(&["--detach", "main"]);
            }
            got.push((detached, w.judge_load(Current)));
        }
        p.reached();
        for (detached, o) in got {
            p.target(
                o == Outcome::Refuse,
                format!("the replay is refused (detached: {detached})"),
            );
        }
        Ok(())
    });
}

/// A18: an `-s ours` merge between the rotation and the replay does not
/// hide the rotation from the walk.
#[test]
fn row_r_ga_a18() {
    scenario_row("R-GA-A18", Outcome::Refuse, || {
        let w = world();
        w.checkout(&["main"]);
        git_ok(&w.repo, &["branch", "old"]);
        w.w_stdin(&["add", "PROD_SECRET"], Some("rotated\n"));
        commit(&w.repo, "alice rotates PROD_SECRET");
        w.judge_loads();
        let above = w.generation_of("main") + 1;
        w.checkout(&["old"]);
        git_ok(
            &w.repo,
            &["merge", "-q", "-s", "ours", "-m", "main history", "main"],
        );
        w.harmless(&w.bob, "BOB_K", Some(above));
        w.checkout(&["main"]);
        let (ok, err) = w.judge_git(Current, &["merge", "--ff-only", "old"]);
        if !ok {
            return Err(format!("fast-forward failed: {err}"));
        }
        Ok(w.judge_load(Current))
    });
}

/// A15: a member's unrelated save on a stale branch does not keep that
/// member's rotation from merging.
#[test]
fn row_r_ga_a15() {
    scenario_row("R-GA-A15", Outcome::Accept, || {
        let w = world();
        w.checkout(&["-b", "s", "base"]);
        w.harmless(&w.carol, "S_K", None);
        w.checkout(&["-b", "x", "base"]);
        w.sign_commit(&w.carol, None, "carol rotates", |v, m| {
            let members = m.groups["prod"].clone();
            v.secrets
                .get_mut("PROD_SECRET")
                .unwrap()
                .grouped
                .insert("prod".into(), encrypt(&members, b"rotated"));
        });
        w.checkout(&["main"]);
        w.w_harmless("MAIN_K");
        match w.judge_merges(Current, "s")? {
            Outcome::Accept => {}
            o => return Err(format!("the stale branch does not merge: {}", o.short())),
        }
        w.judge_merges(Current, "x")
    });
}

/// A member adds bob to ops on a branch, numbered `generation` or one above
/// the branch's vault.
fn carol_adds_bob_to_ops(w: &World) {
    let bob = w.pubkey(&w.bob);
    w.sign_commit(&w.carol, None, "carol adds bob to ops", |_, m| {
        m.groups.entry("ops".into()).or_default().push(bob);
    });
}

/// A17: a member's change to ops on a long-lived branch still merges after
/// an unrelated change to another group on main.
#[test]
fn row_r_ga_a17() {
    scenario_row("R-GA-A17", Outcome::Accept, || {
        let w = world();
        w.checkout(&["-b", "x", "base"]);
        carol_adds_bob_to_ops(&w);
        w.checkout(&["main"]);
        w.w_do(&["group", "create", "dev"]);
        w.w_do(&["group", "add", "dev", "--member", "carol"]);
        commit(&w.repo, "alice creates dev");
        w.judge_loads();
        w.judge_merges(Current, "x")
    });
}

/// A member adds bob to ops on a branch from `base`, while main adds bob and
/// removes him again, each loaded by the judge; the judge then merges the
/// branch.
fn stale_real_change(state: MachineState) -> Result<Outcome, String> {
    let w = world();
    w.checkout(&["-b", "x", "base"]);
    carol_adds_bob_to_ops(&w);
    w.checkout(&["main"]);
    w.w_do(&["group", "add", "ops", "--member", "bob"]);
    commit(&w.repo, "alice adds bob to ops");
    w.judge_loads();
    w.w_do(&["group", "rm", "ops", "--member", "bob"]);
    commit(&w.repo, "alice removes bob from ops again");
    w.judge_loads();
    w.settle(state);
    w.judge_merges(state, "x")
}

/// The bound: a member's real change to a group, numbered at or below this
/// machine's last change to that group, is a conflict.
#[test]
fn row_r_ga_bound() {
    scenario_row("R-GA-bound", Outcome::Conflict, || {
        stale_real_change(Current)
    });
}

/// A12(ii): with no record of when the group last changed, the bound is the
/// mark.
#[test]
fn row_r_ga_bound_missing() {
    scenario_row("R-GA-bound:missing", Outcome::Conflict, || {
        stale_real_change(Backfilled)
    });
}

/// A21: a branch cut before a rotation, with a non-member's save on it, is
/// refused where this machine has no mark for it: its signer is not a
/// member, and the value differs from the overall record.
#[test]
fn row_r_ga_a21() {
    scenario_row("R-GA-A21", Outcome::Refuse, || {
        let w = world();
        w.checkout(&["-b", "x", "base"]);
        w.harmless(&w.bob, "X_K", None);
        w.checkout(&["main"]);
        w.w_stdin(&["add", "PROD_SECRET"], Some("rotated\n"));
        commit(&w.repo, "alice rotates PROD_SECRET");
        w.judge_loads();
        w.checkout(&["x"]);
        Ok(w.judge_load(Current))
    });
}

/// A4: a pin from before the value rule backfills its record on the first
/// load of the vault at the mark, and a non-member's change after that is
/// refused.
#[test]
fn row_r_ga_a4() {
    scenario_row("R-GA-A4", Outcome::Refuse, || {
        let w = world();
        w.checkout(&["main"]);
        w.settle(NeverLoaded);
        if w.judge_load(Current) != Outcome::Accept {
            return Err("the vault at the mark does not load".into());
        }
        w.sign_commit(&w.bob, None, "bob rotates PROD_SECRET", |v, m| {
            let members = m.groups["prod"].clone();
            v.secrets
                .get_mut("PROD_SECRET")
                .unwrap()
                .grouped
                .insert("prod".into(), encrypt(&members, b"bob"));
        });
        Ok(w.judge_load(Current))
    });
}

/// A7: a merge whose ancestor holds a value from before a member's
/// rotation stays three-way: the ancestor is judged without the value
/// record.
#[test]
fn row_r_ga_a7() {
    scenario_row("R-GA-A7", Outcome::Accept, || {
        let w = world();
        w.checkout(&["main"]);
        w.harmless(&w.bob, "O_K", None);
        git_ok(&w.repo, &["branch", "o1"]);
        w.w_stdin(&["add", "PROD_SECRET"], Some("rotated\n"));
        commit(&w.repo, "alice rotates PROD_SECRET");
        w.judge_loads();
        w.checkout(&["-b", "x", "o1"]);
        w.harmless(&w.bob, "X_K", None);
        w.checkout(&["main"]);
        w.judge_merges(Current, "x")
    });
}

/// A19: removing another recipient's personal value of a key a group holds
/// saves: a member's `murk rm`, and `circle revoke` by a recipient outside
/// the group.
#[test]
fn row_r_ga_a19() {
    check("R-GA-A19", |p| {
        let run = |who: &Machine, repo: &Path, args: &[&str], stdin: &str| {
            let key = who.key_file();
            who.with_key(repo, &key)
                .args(["trust", "--yes"])
                .output()
                .unwrap();
            who.with_key(repo, &key)
                .args(args)
                .write_stdin(stdin.to_string())
                .output()
                .unwrap()
        };
        // A member's `murk rm` drops alice's personal value.
        let w = world();
        w.checkout(&["main"]);
        w.w_stdin(&["add", "PROD_SECRET", "--group", "me"], Some("mine\n"));
        commit(&w.repo, "alice sets her own value of PROD_SECRET");
        let rm = run(&w.carol, &w.repo, &["rm", "PROD_SECRET"], "");
        // bob's revocation of carol drops carol's personal value.
        let w2 = world();
        w2.checkout(&["main"]);
        let set = run(
            &w2.carol,
            &w2.repo,
            &["add", "PROD_SECRET", "--group", "me"],
            "hers\n",
        );
        if !set.status.success() {
            return Err(format!(
                "carol cannot set her own value: {}",
                String::from_utf8_lossy(&set.stderr)
            ));
        }
        commit(&w2.repo, "carol sets her own value");
        let revoke = run(&w2.bob, &w2.repo, &["circle", "revoke", "carol"], "");
        p.reached();
        p.target(
            rm.status.success(),
            format!("carol's rm saves: {}", String::from_utf8_lossy(&rm.stderr)),
        );
        p.target(
            set.status.success() && revoke.status.success(),
            format!(
                "bob's revocation of carol saves: {}{}",
                String::from_utf8_lossy(&set.stderr),
                String::from_utf8_lossy(&revoke.stderr)
            ),
        );
        Ok(())
    });
}

// ── R-GRID-x: the remaining dimensions, one scenario each ──

/// carol (a member of `prod`) or `who` rotates `PROD_SECRET` in the working
/// vault and commits it.
fn rotates(w: &World, who: &Machine, value: &[u8]) {
    w.sign_commit(who, None, "rotates PROD_SECRET", |v, m| {
        let members = m.groups["prod"].clone();
        v.secrets
            .get_mut("PROD_SECRET")
            .unwrap()
            .grouped
            .insert("prod".into(), encrypt(&members, value));
    });
}

/// The judge's pin for the repo, edited.
fn edit_sidecar(w: &World, edit: impl Fn(&mut serde_json::Map<String, serde_json::Value>)) {
    let dir = w.judge.home.join(".config/murk/signer-pins");
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if !path.to_string_lossy().ends_with(".lineage.json") {
            continue;
        }
        let mut json: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        if let Some(map) = json.as_object_mut() {
            edit(map);
        }
        fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    }
}

/// One scenario of R-GRID-x: its name, the outcome the rule expects, and
/// how to build it (returning what the judge's decisive step did).
type Scenario = (&'static str, Outcome, fn() -> Result<Outcome, String>);

fn extra_scenarios() -> Vec<Scenario> {
    use Outcome::{Accept, Conflict, Refuse};
    vec![
        (
            "state: a marked branch with only the overall record, a non-member's change",
            Refuse,
            || {
                let w = world();
                w.checkout(&["main"]);
                edit_sidecar(&w, |m| {
                    if let Some(gv) = m.get_mut("group_values").and_then(|v| v.as_object_mut()) {
                        gv.retain(|k, _| k.is_empty());
                    }
                });
                rotates(&w, &w.bob, b"bob");
                Ok(w.judge_load(Current))
            },
        ),
        (
            "state: a marked branch with only the overall record, a member's change",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                edit_sidecar(&w, |m| {
                    if let Some(gv) = m.get_mut("group_values").and_then(|v| v.as_object_mut()) {
                        gv.retain(|k, _| k.is_empty());
                    }
                });
                rotates(&w, &w.carol, b"carol");
                Ok(w.judge_load(Current))
            },
        ),
        (
            "state: a shallow clone cut at the member's revision, a non-member's save on top",
            Refuse,
            || {
                let w = world();
                w.checkout(&["main"]);
                rotates(&w, &w.carol, b"carol");
                let r = String::from_utf8(git(&w.repo, &["rev-parse", "HEAD"]).stdout).unwrap();
                w.harmless(&w.bob, "BOB_K", None);
                fs::write(w.repo.join(".git/shallow"), r).unwrap();
                Ok(w.judge_load(Current))
            },
        ),
        ("signer: unsigned, a value change", Refuse, || {
            let w = world();
            w.checkout(&["main"]);
            rotates(&w, &w.carol, b"carol");
            let mut v = w.working();
            v.sig = None;
            w.write(&v);
            commit(&w.repo, "unsigned");
            Ok(w.judge_load(Current))
        }),
        (
            "signer: a member whose signing key this machine has not confirmed",
            Refuse,
            || {
                let w = world();
                w.checkout(&["main"]);
                let gina = Machine::new(w.repo.parent().unwrap(), "gina");
                gina.init(&w.repo.parent().unwrap().join("gina-scratch"), "gina");
                w.w_do(&["circle", "authorize", &gina.pubkey(), "--name", "gina"]);
                w.w_do(&["group", "add", "prod", "--member", "gina"]);
                commit(&w.repo, "gina joins prod");
                w.judge_loads();
                let gina_key = gina.key_file();
                gina.with_key(&w.repo, &gina_key)
                    .args(["trust", "--yes"])
                    .assert()
                    .success();
                gina.with_key(&w.repo, &gina_key)
                    .args(["add", "PROD_SECRET"])
                    .write_stdin("gina\n")
                    .assert()
                    .success();
                commit(&w.repo, "gina rotates PROD_SECRET");
                Ok(w.judge_load(Current))
            },
        ),
        ("signer: a member of another group only", Refuse, || {
            let w = world();
            w.checkout(&["main"]);
            w.w_do(&["group", "add", "ops", "--member", "bob"]);
            commit(&w.repo, "bob joins ops");
            w.judge_loads();
            rotates(&w, &w.bob, b"bob");
            Ok(w.judge_load(Current))
        }),
        (
            "judge: outside the group (bob loads a non-member's change to prod)",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                let bob = |args: &[&str]| {
                    w.bob
                        .with_key(&w.repo, &w.bob.key_file())
                        .args(args)
                        .output()
                        .unwrap()
                };
                bob(&["trust", "--yes"]);
                rotates(&w, &w.dave, b"dave");
                Ok(if bob(&["get", "DB_URL"]).status.success() {
                    Accept
                } else {
                    Refuse
                })
            },
        ),
        (
            "judge: joins the group in the vault it loads",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                let frank = |args: &[&str]| {
                    w.frank
                        .with_key(&w.repo, &w.frank.key_file())
                        .args(args)
                        .output()
                        .unwrap()
                };
                frank(&["trust", "--yes"]);
                rotates(&w, &w.carol, b"carol");
                // carol's join does not re-encrypt prod's values to frank:
                // whether his load is accepted is the question.
                w.frank_joins("prod");
                Ok(if frank(&["get", "DB_URL"]).status.success() {
                    Accept
                } else {
                    Refuse
                })
            },
        ),
        (
            "change: a group a recipient creates with its own value",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                let bob = w.pubkey(&w.bob);
                w.sign_commit(&w.bob, None, "bob creates qa", |v, m| {
                    m.groups.insert("qa".into(), vec![bob.clone()]);
                    let mut e = SecretEntry::default();
                    e.grouped
                        .insert("qa".into(), encrypt(std::slice::from_ref(&bob), b"qa"));
                    v.secrets.insert("QA_K".into(), e);
                });
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: a deleted group re-created by a recipient outside it",
            Refuse,
            || {
                let w = world();
                w.checkout(&["main"]);
                w.w_do(&["rm", "PROD_SECRET"]);
                w.w_do(&["group", "rm", "prod"]);
                commit(&w.repo, "prod deleted");
                w.judge_loads();
                let bob = w.pubkey(&w.bob);
                w.sign_commit(&w.bob, None, "bob re-creates prod", |v, m| {
                    m.groups.insert("prod".into(), vec![bob.clone()]);
                    let mut e = SecretEntry::default();
                    e.grouped
                        .insert("prod".into(), encrypt(std::slice::from_ref(&bob), b"bob"));
                    v.secrets.insert("PROD_SECRET".into(), e);
                });
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: a member leaves the vault (circle revoke by a recipient outside the group)",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                w.bob
                    .with_key(&w.repo, &w.bob.key_file())
                    .args(["trust", "--yes"])
                    .assert()
                    .success();
                let out = w
                    .bob
                    .with_key(&w.repo, &w.bob.key_file())
                    .args(["circle", "revoke", "carol"])
                    .output()
                    .unwrap();
                if !out.status.success() {
                    return Err(String::from_utf8_lossy(&out.stderr).into_owned());
                }
                commit(&w.repo, "bob revokes carol");
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: a recipient outside the group removes the loader's personal value",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                w.w_stdin(&["add", "PROD_SECRET", "--group", "me"], Some("mine\n"));
                commit(&w.repo, "alice sets her own value");
                w.judge_loads();
                let alice = w.pubkey(&w.judge);
                w.sign_commit(&w.bob, None, "bob removes it", |v, _| {
                    v.secrets
                        .get_mut("PROD_SECRET")
                        .unwrap()
                        .private
                        .remove(&alice);
                });
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: a recipient outside the group moves a shared key into the group",
            Refuse,
            || {
                let w = world();
                w.checkout(&["main"]);
                w.sign_commit(&w.bob, None, "bob moves DB_URL into prod", |v, m| {
                    let members = m.groups["prod"].clone();
                    let e = v.secrets.get_mut("DB_URL").unwrap();
                    e.shared.clear();
                    e.grouped.insert("prod".into(), encrypt(&members, b"bob"));
                });
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: a recipient outside both groups gives a key a second group's value",
            Refuse,
            || {
                let w = world();
                w.checkout(&["main"]);
                w.sign_commit(&w.bob, None, "bob adds an ops value", |v, m| {
                    let members = m.groups["ops"].clone();
                    v.secrets
                        .get_mut("PROD_SECRET")
                        .unwrap()
                        .grouped
                        .insert("ops".into(), encrypt(&members, b"bob"));
                });
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: a member changes several values in one vault",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                w.sign_commit(&w.carol, None, "carol changes two values", |v, m| {
                    let members = m.groups["prod"].clone();
                    v.secrets
                        .get_mut("PROD_SECRET")
                        .unwrap()
                        .grouped
                        .insert("prod".into(), encrypt(&members, b"one"));
                    let mut e = SecretEntry::default();
                    e.grouped.insert("prod".into(), encrypt(&members, b"two"));
                    v.secrets.insert("PROD_TWO".into(), e);
                });
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: a member adds a recipient to the group and rotates its value in one vault",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                let bob = w.pubkey(&w.bob);
                w.sign_commit(&w.carol, None, "carol adds bob and rotates", |v, m| {
                    m.groups.get_mut("prod").unwrap().push(bob.clone());
                    let members = m.groups["prod"].clone();
                    v.secrets
                        .get_mut("PROD_SECRET")
                        .unwrap()
                        .grouped
                        .insert("prod".into(), encrypt(&members, b"carol"));
                });
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: an orphaned group's value removed by a recipient outside it",
            Accept,
            || {
                let w = world();
                w.checkout(&["main"]);
                w.w_do(&["group", "create", "qa"]);
                w.w_do(&["group", "add", "qa", "--member", "carol"]);
                w.w_stdin(&["add", "QA_K", "--group", "qa"], Some("qa\n"));
                commit(&w.repo, "qa with carol and a value");
                w.judge_loads();
                w.w_do(&["group", "rm", "qa", "--member", "alice"]);
                commit(&w.repo, "alice leaves qa");
                w.judge_loads();
                w.w_do(&["circle", "revoke", "carol", "--allow-orphan"]);
                commit(&w.repo, "qa has no member who is a recipient");
                w.judge_loads();
                // bob's save removes the value: the save check exempts a
                // removal in a group with no member who is a recipient.
                let bob_key = w.bob.key_file();
                w.bob
                    .with_key(&w.repo, &bob_key)
                    .args(["trust", "--yes"])
                    .assert()
                    .success();
                let out = w
                    .bob
                    .with_key(&w.repo, &bob_key)
                    .args(["rm", "QA_K"])
                    .output()
                    .unwrap();
                if !out.status.success() {
                    return Ok(Refuse);
                }
                commit(&w.repo, "bob removes QA_K");
                Ok(w.judge_load(Current))
            },
        ),
        (
            "change: a member's change after which the merge also carries a recipient's",
            Conflict,
            || {
                let w = world();
                w.checkout(&["-b", "x", "base"]);
                rotates(&w, &w.carol, b"carol");
                rotates(&w, &w.bob, b"bob");
                w.checkout(&["main"]);
                w.w_harmless("MAIN_K");
                w.judge_merges(Current, "x")
            },
        ),
    ]
}

/// R-GRID-x: each remaining dimension of the authority grid.
#[test]
fn row_r_grid_extra() {
    check("R-GRID-x", |p| {
        let shard = shard();
        let scenarios: Vec<Scenario> = extra_scenarios()
            .into_iter()
            .enumerate()
            .filter(|(i, _)| shard.is_none_or(|(k, n)| i % n == k))
            .map(|(_, s)| s)
            .collect();
        report_count("R-GRID-x", scenarios.len(), shard);
        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = scenarios
                .iter()
                .map(|(name, want, go)| {
                    s.spawn(move || {
                        let got = std::panic::catch_unwind(go).unwrap_or_else(|p| {
                            Err(p
                                .downcast_ref::<String>()
                                .cloned()
                                .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
                                .unwrap_or_default())
                        });
                        (*name, *want, got)
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        p.reached();
        for (name, want, got) in results {
            match got {
                Ok(o) => p.target(
                    o.accepts() == want.accepts(),
                    format!("{name}: expected {}, got {}", want.short(), o.short()),
                ),
                Err(e) => p.target(false, format!("{name}: {e}")),
            }
        }
        Ok(())
    });
}

/// The cells the grid rows run. Without `MURK_GRID_SAMPLE`: every applicable
/// cell of both tables (1570 and 2120). With it: exactly the sample, pinned
/// by its size and a hash of its cell labels, holding every named finding,
/// every non-member's change on a current pin, and every applicable pair of
/// dimension values (see `pairs_of`). A change to the grid or the sample
/// updates these numbers on purpose.
#[test]
fn grid_cells_run() {
    use std::collections::BTreeSet;
    for (table, applicable, sample_size, digest) in [
        (Table::Membership, 1570, SAMPLE_M, DIGEST_M),
        (Table::Values, 2120, SAMPLE_V, DIGEST_V),
    ] {
        let all: Vec<Cell> = cells(table)
            .into_iter()
            .filter(|c| expected(*c).0 != Outcome::NotApplicable)
            .collect();
        if !sample_mode() {
            assert_eq!(all.len(), applicable, "{table:?}: applicable cells");
            continue;
        }
        let kept: Vec<Cell> = sample(table);
        let labels: Vec<String> = kept.iter().map(|c| label(*c)).collect();
        for c in all.iter().filter(|c| must_sample(**c)) {
            assert!(
                labels.contains(&label(*c)),
                "{table:?}: {} is not sampled",
                label(*c)
            );
        }
        let covered: BTreeSet<String> = kept.iter().flat_map(|c| pairs_of(*c)).collect();
        for pair in all.iter().flat_map(|c| pairs_of(*c)) {
            assert!(
                covered.contains(&pair),
                "{table:?}: no sampled cell has {pair}"
            );
        }
        assert_eq!(kept.len(), sample_size, "{table:?}: sampled cells");
        assert_eq!(
            fnv(&labels.join("\n")),
            digest,
            "{table:?}: the sampled cell list"
        );
    }
}

/// The shards of a grid row run the same cells as the whole row, each in
/// exactly one shard: for every shard count, the union of the shards' cells
/// is the unsharded cell list, with no cell twice and none missing.
#[test]
fn grid_shards_partition_cells() {
    for table in [Table::Membership, Table::Values] {
        let whole: Vec<String> = selected(table, None).into_iter().map(label).collect();
        for n in 1..=8 {
            let mut union: Vec<String> = (0..n)
                .flat_map(|k| selected(table, Some((k, n))))
                .map(label)
                .collect();
            let ran = union.len();
            union.sort();
            union.dedup();
            assert_eq!(ran, union.len(), "{table:?}, {n} shards: a cell runs twice");
            let mut want = whole.clone();
            want.sort();
            assert_eq!(
                union, want,
                "{table:?}, {n} shards: not the unsharded cells"
            );
        }
    }
}

const SAMPLE_M: usize = 288;
const DIGEST_M: u64 = 0xf684_6242_773e_94eb;
const SAMPLE_V: usize = 317;
const DIGEST_V: u64 = 0x43fc_ad3f_430a_eee0;
