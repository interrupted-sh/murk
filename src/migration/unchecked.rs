// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The audiences a move's first recording could not compare (SPEC.md,
//! Moving a 3.x vault to 4.0, M7, What the comparison opens).
//!
//! The first recording of a move compares every audience that both the
//! operator's post-quantum key and its legacy key open. Each audience that
//! neither opens (a group the operator is not in, another member's private
//! values) is listed by label in the trust file's `migration.unchecked`, in
//! the same write that records the move. A later load whose key opens a
//! listed audience compares it with the matching legacy key before it shows
//! or uses any value from it: the 3.x revision the move was made from,
//! opened with the legacy key that handed over to the loading key, against
//! the switch, opened with the loading key. A comparison that passes takes
//! the label out; one that finds a change refuses as the first load does;
//! with no legacy key that opens the audience's 3.x side, the load refuses
//! and says so. Only `murk trust` at a terminal accepts an audience
//! uncompared.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use std::path::Path;
use zeroize::Zeroizing;

use crate::migration::{compare, history};
use crate::pqtrust::MoveRecord;
use crate::recipients::{canonical_recipient, same_recipient};
use crate::validate::show;
use crate::vault4::format::Vault4;
use crate::vault4::{self, Member, check};

/// The label of group `g` in `migration.unchecked`.
pub fn group_label(g: &str) -> String {
    format!("group:{g}")
}

/// The label of the private values of the member whose recipient
/// fingerprint is `fp`.
pub fn private_label(fp: &str) -> String {
    format!("private:{fp}")
}

/// How a message names the audience of `label`.
pub fn shown(label: &str) -> String {
    match (label.strip_prefix("group:"), label.strip_prefix("private:")) {
        (Some(g), _) => format!("group {}", show(g)),
        (_, Some(_)) => "the audience of your private values".to_string(),
        _ => show(label),
    }
}

/// The labels of `m` that the member whose recipient fingerprint is `me`
/// opens: a group `in_group` says they are in, and their own private values.
pub fn opened_by(m: &MoveRecord, me: &str, in_group: impl Fn(&str) -> bool) -> Vec<String> {
    m.unchecked
        .iter()
        .filter(
            |l| match (l.strip_prefix("group:"), l.strip_prefix("private:")) {
                (Some(g), _) => in_group(g),
                (_, Some(fp)) => fp == me,
                _ => false,
            },
        )
        .cloned()
        .collect()
}

/// Why an audience was not compared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No legacy key this run holds opens its 3.x side: only `murk trust`
    /// at a terminal accepts it uncompared. The route names which keys on
    /// this machine could still compare it, for the advice of a refusal.
    NoKey(String, KeyRoute),
    /// The comparison ran and found a change, or could not run on what the
    /// trust file recorded: no review accepts it.
    Changed(String),
}

impl Refusal {
    pub fn message(&self) -> &str {
        match self {
            Self::NoKey(m, _) | Self::Changed(m) => m,
        }
    }
}

/// Which keys could compare on this machine an audience a comparison found
/// no legacy key for. It decides only the advice a refusal gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRoute {
    /// The run held no usable legacy key of its own: the legacy key that
    /// handed over to the loading key compares it, if that key was in the
    /// audience in 3.x.
    Yours,
    /// The loading key's own legacy key cannot compare it: that key was not
    /// in the audience in 3.x, or the loading key was no part of the move.
    /// Only the keys of a member whose legacy key was in it can.
    OtherMember,
}

impl KeyRoute {
    /// The route for a key, recipient fingerprint `me_fp`, that holds no
    /// usable legacy key: its own, when a statement of the move `m` hands a
    /// legacy key over to it; another member's when none does.
    fn of(m: &MoveRecord, me_fp: &str) -> Self {
        if m.mapping.iter().any(|e| e.key == me_fp) {
            Self::Yours
        } else {
            Self::OtherMember
        }
    }
}

/// The route in CI that compares the audience of `label`, which a
/// comparison found no legacy key for by `route`. `None` when no keys on
/// this machine can: the loading key's own private values, which no other
/// member's key opens.
pub fn ci_route(label: &str, route: KeyRoute) -> Option<String> {
    let audience = shown(label);
    match (route, label.starts_with("private:")) {
        (KeyRoute::Yours, _) => Some(format!(
            "for {audience}, a load on this machine with the legacy key that handed over to your key (--retiring-key FILE) compares it if that key was in it in 3.x; if it was not, a load here with the post-quantum key and the legacy key of a member whose legacy key was in it compares it"
        )),
        (KeyRoute::OtherMember, false) => Some(format!(
            "for {audience}, no legacy key of yours was in it in 3.x, so a load on this machine with the post-quantum key and the legacy key of a member whose legacy key was in it compares it"
        )),
        (KeyRoute::OtherMember, true) => None,
    }
}

/// The routes in CI that compare each audience of `taken` (its label, and
/// the route its comparison found), or why there is none for one of them.
pub fn ci_routes<'a>(
    taken: impl IntoIterator<Item = (&'a str, KeyRoute)>,
) -> Result<Vec<String>, String> {
    taken
        .into_iter()
        .map(|(label, route)| {
            ci_route(label, route).ok_or_else(|| {
                format!(
                    "only your keys open {}, and no legacy key of yours opened it in 3.x",
                    shown(label)
                )
            })
        })
        .collect()
}

fn no_key(id: &str, label: &str, why: &str, route: KeyRoute) -> Refusal {
    Refusal::NoKey(
        format!(
            "{} of vault {id} was never compared with its 3.x revision on this machine: the first recording of the move here could not open it, and {why}. murk shows none of its values. Nothing was changed. Run the command again with --retiring-key FILE, giving the legacy key you handed over from, if it opened {} in 3.x; or review it with `murk trust` at a terminal, which accepts it uncompared",
            shown(label),
            shown(label)
        ),
        route,
    )
}

/// The refusal when the switch or the 3.x revision the move was made from
/// is not in this checkout's history (a shallow clone, a history rewritten):
/// only the full history lets the comparison run, and no review takes its
/// place.
fn no_history(id: &str, label: &str) -> Refusal {
    Refusal::Changed(format!(
        "{} of vault {id} cannot be compared with its 3.x revision: the switch or the 3.x revision it was made from is not in this checkout's history. murk shows none of its values. Nothing was changed. Fetch the full history (`git fetch --unshallow`, or a full clone) and run the command again; no review accepts it instead, because only that comparison shows the move left its values as they were",
        shown(label)
    ))
}

/// The refusal when the history holds a switch or a 3.x revision other than
/// the ones this machine recorded for the move: there is no way to accept
/// the audience on this machine.
fn cannot_compare(id: &str, label: &str, why: &str) -> Refusal {
    Refusal::Changed(format!(
        "{} of vault {id} cannot be compared with its 3.x revision: {why}. murk shows none of its values. Nothing was changed. No review accepts it on this machine: its values can be checked only against the switch and the 3.x revision this machine recorded",
        shown(label)
    ))
}

/// Compare each audience of `labels` (all opened by `me`) in the vault
/// `current` at `path`, whose move `m` records, with its 3.x side, using
/// the legacy key `MURK_RETIRING_KEY_FILE` or `--retiring-key` names. Shows
/// and writes nothing. The history is judged before the key: a switch or a
/// 3.x revision missing from it, or other than the recorded ones, refuses
/// with or without a legacy key, and only a comparison that could run
/// lacks the key ([`Refusal::NoKey`]).
pub fn compare(
    path: &Path,
    current: &Vault4,
    me: &Member,
    m: &MoveRecord,
    labels: &[String],
) -> Result<(), Refusal> {
    let id = current.body.vault_id.as_str();
    let first = labels.first().map_or("", String::as_str);
    let me_fp = me.recipient_fp().to_string();
    let cannot = |why: &str| cannot_compare(id, first, why);
    let found = history::find(path, current, false).map_err(|_| no_history(id, first))?;
    if found.switch.fork_fingerprint() != m.switch {
        return Err(cannot(
            "the switch in the history is not the one this machine recorded",
        ));
    }
    let base_text =
        String::from_utf8(found.base_bytes).map_err(|_| cannot("the 3.x revision is not text"))?;
    let base = crate::vault::parse(&base_text)
        .map_err(|e| cannot(&format!("the 3.x revision does not read: {e}")))?;
    if crate::trust::vault_fingerprint(&base) != m.base {
        return Err(cannot(
            "the 3.x revision in the history is not the one this machine recorded",
        ));
    }
    let yours = KeyRoute::of(m, &me_fp);
    let legacy = crate::env::retiring_identity()
        .map_err(|e| Refusal::NoKey(e.clone(), yours))?
        .ok_or_else(|| {
            no_key(
                id,
                first,
                "this run has no legacy key (--retiring-key)",
                yours,
            )
        })?;
    let legacy_key = canonical_recipient(
        &legacy
            .pubkey_string()
            .map_err(|e| Refusal::NoKey(format!("the retiring key does not read: {e}"), yours))?,
    )
    .into_owned();
    if !m
        .mapping
        .iter()
        .any(|e| e.legacy == legacy_key && e.key == me_fp)
    {
        return Err(no_key(
            id,
            first,
            "the legacy key this run holds is not the key that handed over to your key in the move",
            yours,
        ));
    }
    let base_murk = crate::load::decrypt_base(&base, &legacy).map_err(|e| {
        no_key(
            id,
            first,
            &format!("the legacy key this run holds does not open the 3.x revision ({e})"),
            KeyRoute::OtherMember,
        )
    })?;
    let switch = found.switch;
    let switch_header = check::header(&switch).map_err(|e| cannot(&e))?;
    if !switch_header.lists(&me.fp) {
        return Err(no_key(
            id,
            first,
            "your key is not a recipient of the switch",
            KeyRoute::OtherMember,
        ));
    }
    let pre = vault4::revision_preflight(None, switch, switch_header, path);
    let opened = vault4::open_reading(path, pre, me, &[], vault4::Reading::HistoryReview)
        .map_err(|e| cannot(&e))?;
    let dropped = current.body.migrated.as_ref().is_some_and(|mg| {
        mg.drop_private
            .iter()
            .any(|d| same_recipient(d, &legacy_key))
    });
    let sides = Sides {
        id,
        base: &base,
        base_murk: &base_murk,
        opened: &opened,
        legacy_key: &legacy_key,
        revision: &m.base,
    };
    for label in labels {
        if let Some(g) = label.strip_prefix("group:") {
            sides.group(me, label, g)?;
        } else if label.strip_prefix("private:") == Some(me_fp.as_str()) {
            sides.private(dropped)?;
        } else {
            return Err(no_key(
                id,
                label,
                "it is not an audience your key opens",
                KeyRoute::OtherMember,
            ));
        }
    }
    Ok(())
}

/// The two sides of a comparison: the 3.x revision opened with the legacy
/// key, and the switch opened with the loading key.
struct Sides<'a> {
    id: &'a str,
    base: &'a crate::types::Vault,
    base_murk: &'a crate::types::Murk,
    opened: &'a vault4::Opened,
    /// The canonical legacy key that handed over to the loading key.
    legacy_key: &'a str,
    /// The base's fork fingerprint, as the messages name the revision.
    revision: &'a str,
}

impl Sides<'_> {
    /// Group `g`, whose label is `label`: the same value names and the same
    /// plaintexts on both sides.
    fn group(&self, me: &Member, label: &str, g: &str) -> Result<(), Refusal> {
        let member = self
            .base_murk
            .groups
            .get(g)
            .is_some_and(|ms| ms.iter().any(|k| same_recipient(k, self.legacy_key)));
        if !member || !self.opened.in_group(me, g) {
            return Err(no_key(
                self.id,
                label,
                &format!(
                    "the legacy key that handed over to your key was not a member of {} in the 3.x revision",
                    shown(label)
                ),
                KeyRoute::OtherMember,
            ));
        }
        let was = self
            .base
            .secrets
            .iter()
            .filter(|(_, e)| e.grouped.contains_key(g))
            .map(|(k, _)| k);
        let now = self
            .opened
            .file
            .body
            .secrets
            .iter()
            .filter(|(_, e)| e.grouped.contains_key(g))
            .map(|(k, _)| k);
        let names: BTreeSet<&String> = was.chain(now).collect();
        for k in names {
            let a = self
                .base_murk
                .grouped
                .get(k)
                .and_then(|v| v.get(g))
                .map(|v| v.as_str());
            let b = self
                .opened
                .grouped
                .get(k)
                .and_then(|v| v.get(g))
                .map(|v| v.as_str());
            if a.is_none() || a != b {
                return Err(Refusal::Changed(compare::changes(
                    &format!("{} (group {})", show(k), show(g)),
                    self.revision,
                )));
            }
        }
        Ok(())
    }

    /// The loading key's own private values ([`same_private`]).
    fn private(&self, dropped: bool) -> Result<(), Refusal> {
        same_private(
            &self.base.secrets,
            &self.base_murk.private,
            &self.opened.private,
            self.legacy_key,
            dropped,
            self.revision,
        )
    }
}

/// The private values of the legacy key `legacy_key` in the 3.x revision
/// (`base_secrets`, and their plaintexts as that key opened them,
/// `base_private`) against the loading key's own private values in the
/// switch, `now`: the same names and plaintexts, and none at all when the
/// switch dropped them (`dropped`, M5 `--drop-private`). `revision` names the
/// 3.x revision in the refusal.
fn same_private(
    base_secrets: &BTreeMap<String, crate::types::SecretEntry>,
    base_private: &HashMap<String, HashMap<String, Zeroizing<String>>>,
    now: &BTreeMap<String, Zeroizing<String>>,
    legacy_key: &str,
    dropped: bool,
    revision: &str,
) -> Result<(), Refusal> {
    let owned = base_secrets
        .iter()
        .filter(|(_, e)| !dropped && e.private.keys().any(|o| same_recipient(o, legacy_key)))
        .map(|(k, _)| k);
    let names: BTreeSet<&String> = owned.chain(now.keys()).collect();
    for k in names {
        // A dropped value has no 3.x side the switch may carry.
        let in_base = base_private.get(k).filter(|_| !dropped).and_then(|v| {
            v.iter()
                .find(|(o, _)| same_recipient(o, legacy_key))
                .map(|(_, v)| v.as_str())
        });
        let in_switch = now.get(k).map(|v| v.as_str());
        if in_base.is_none() || in_base != in_switch {
            return Err(Refusal::Changed(compare::changes(&show(k), revision)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEGACY: &str = "age1legacykeyofbob";
    const REV: &str = "0123456789abcdef0123456789abcdef";

    /// The 3.x side of a comparison: the entries, and the plaintexts.
    type Base = (
        BTreeMap<String, crate::types::SecretEntry>,
        HashMap<String, HashMap<String, Zeroizing<String>>>,
    );

    /// A 3.x revision in which bob's legacy key owns `K` with `value`.
    fn base(value: &str) -> Base {
        let mut entry = crate::types::SecretEntry::default();
        entry.private.insert(LEGACY.into(), "ciphertext".into());
        let secrets = BTreeMap::from([("K".to_string(), entry)]);
        let private = HashMap::from([(
            "K".to_string(),
            HashMap::from([(LEGACY.to_string(), Zeroizing::new(value.to_string()))]),
        )]);
        (secrets, private)
    }

    fn switch(pairs: &[(&str, &str)]) -> BTreeMap<String, Zeroizing<String>> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), Zeroizing::new((*v).to_string())))
            .collect()
    }

    /// Row PQ-M7-unchecked:private. A later load that opens its own private
    /// values, which the move's first recording on this machine could not
    /// compare, compares them with its legacy key's in the 3.x revision
    /// (SPEC.md, M7): the same values pass; a changed value, a value the
    /// switch adds, and one it leaves out are refused; with the values
    /// dropped by the switch (`--drop-private`) the switch carries none, and
    /// one it carries anyway is refused.
    #[test]
    fn row_pq_m7_unchecked_private() {
        let (secrets, private) = base("bob-own");
        let check = |now: &BTreeMap<String, Zeroizing<String>>, dropped: bool| {
            same_private(&secrets, &private, now, LEGACY, dropped, REV)
        };
        eprintln!("ROW PQ-M7-unchecked:private DECISIVE");
        assert_eq!(check(&switch(&[("K", "bob-own")]), false), Ok(()));
        let changed = check(&switch(&[("K", "forged")]), false);
        assert!(
            matches!(&changed, Err(Refusal::Changed(m)) if m.contains("changes K") && !m.contains("forged") && !m.contains("bob-own")),
            "a changed value is refused, naming K and no value: {changed:?}"
        );
        assert!(
            matches!(
                check(&switch(&[("K", "bob-own"), ("X", "added")]), false),
                Err(Refusal::Changed(_))
            ),
            "a value the switch adds is refused"
        );
        assert!(
            matches!(check(&switch(&[]), false), Err(Refusal::Changed(_))),
            "a value the switch leaves out is refused"
        );
        assert_eq!(
            check(&switch(&[]), true),
            Ok(()),
            "dropped values: the switch carries none"
        );
        assert!(
            matches!(
                check(&switch(&[("K", "bob-own")]), true),
                Err(Refusal::Changed(_))
            ),
            "dropped values the switch carries anyway are refused"
        );
    }
}
