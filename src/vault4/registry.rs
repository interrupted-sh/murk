// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The signer registry of a 4.0 vault as this machine believes it (SPEC.md,
//! Signer registry in a 4.0 vault, and the 3.0 Registry entries): which
//! recorded pairs count by the vouching rule, which a recording drops, and
//! which entries of a vault it pins on its signer's word.
//!
//! A pair with no `added_by` was confirmed independently on this machine and
//! always counts. A pair held on another member's word counts only while
//! that member is trusted, not removed, has a pair that counts, and is a
//! member of every group that holds the recipient: the groups as recorded,
//! the groups of the vault being judged, and each deleted group with its
//! members at deletion. The set grows from the confirmed pairs outward, so a
//! chain counts only back to a confirmed pair, and pairs that vouch only for
//! each other never count.
//!
//! A removed member's pair stays recorded (old revisions still verify, and no
//! other recipient can claim its signer fingerprint), so a drop never takes
//! it out.

use std::collections::{BTreeMap, BTreeSet};

use crate::pqtrust::{PairRecord, PqTrust};

/// Group name → members, by recipient fingerprint.
pub type GroupMap = BTreeMap<String, BTreeSet<String>>;

/// Whether `adder`'s word binds a pair to `key`, given the recipients whose
/// pair counts so far.
fn may_vouch(
    r: &PqTrust,
    adder: &str,
    key: &str,
    believed: &BTreeSet<String>,
    extra: &GroupMap,
) -> bool {
    r.trusted.contains(adder)
        && !r.is_removed(adder)
        && believed.contains(adder)
        && r.groups
            .values()
            .chain(extra.values())
            .chain(r.deleted_groups.values())
            .chain(r.groups_at_mark.values().flat_map(|m| m.values()))
            .all(|members| !members.contains(key) || members.contains(adder))
}

/// The recipients whose recorded pair counts by the vouching rule, judged
/// with `extra` groups (a vault's, when it is recorded) besides the recorded
/// and the deleted ones.
pub fn believed(r: &PqTrust, extra: &GroupMap) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = r
        .pairs
        .iter()
        .filter(|p| p.added_by.is_none())
        .map(|p| p.recipient.clone())
        .collect();
    loop {
        let grown: Vec<String> = r
            .pairs
            .iter()
            .filter(|p| !out.contains(&p.recipient))
            .filter(|p| {
                p.added_by
                    .as_deref()
                    .is_some_and(|a| may_vouch(r, a, &p.recipient, &out, extra))
            })
            .map(|p| p.recipient.clone())
            .collect();
        if grown.is_empty() {
            return out;
        }
        out.extend(grown);
    }
}

/// The signer fingerprint this machine believes for `recipient`: its
/// recorded pair, when that counts.
pub fn believed_signer(r: &PqTrust, recipient: &str) -> Option<String> {
    let p = r.pair_of(recipient)?;
    believed(r, &GroupMap::new())
        .contains(recipient)
        .then(|| p.signer.clone())
}

/// Drop every pair held on someone's word that no longer counts, judged with
/// `extra` groups too. A removed member's pair stays. Returns the pairs it
/// dropped: the vault that drops a pair never pins it again.
pub fn drop_unbelieved(r: &mut PqTrust, extra: &GroupMap) -> Vec<PairRecord> {
    let keep = believed(r, extra);
    let removed: BTreeSet<String> = r
        .pairs
        .iter()
        .filter(|p| r.is_removed(&p.recipient))
        .map(|p| p.recipient.clone())
        .collect();
    let (kept, dropped): (Vec<PairRecord>, Vec<PairRecord>) =
        std::mem::take(&mut r.pairs).into_iter().partition(|p| {
            p.added_by.is_none() || keep.contains(&p.recipient) || removed.contains(&p.recipient)
        });
    r.pairs = kept;
    dropped
}

/// Pin the `entries` (recipient → signer fingerprint) of a vault signed by
/// `signer` that this machine records: an entry for a trusted recipient with
/// no recorded pair, whose signer fingerprint no other recipient holds, that
/// `signer` may vouch for (judged with `extra`, the vault's groups), and that
/// this recording did not just drop, is recorded on `signer`'s word. The
/// loading key's own recipient (`me`) and the signer are never pinned here:
/// a member's own pair is the one its seed derives, and the signer's pair is
/// confirmed only by `murk trust`.
pub fn pin_entries(
    r: &mut PqTrust,
    entries: &BTreeMap<String, String>,
    signer: &str,
    me: &str,
    extra: &GroupMap,
    dropped: &[PairRecord],
) -> Result<(), String> {
    let believed = believed(r, extra);
    let again = |k: &str, s: &str| dropped.iter().any(|d| d.recipient == k && d.signer == s);
    let mut bound = Vec::new();
    for (k, s) in entries {
        if k == signer
            || k == me
            || !r.trusted.contains(k)
            || r.is_removed(k)
            || r.pair_of(k).is_some()
            || r.pair_with_signer(s).is_some()
            || again(k, s)
        {
            continue;
        }
        if may_vouch(r, signer, k, &believed, extra) {
            bound.push((k.clone(), s.clone()));
        }
    }
    for (k, s) in bound {
        r.record_pair(&k, &s, Some(signer))?;
    }
    Ok(())
}

/// Record the exact pair (`recipient`, `signer`) as independently confirmed,
/// and, when `verified`, set its flag (a person's comparison at a terminal).
/// A pair held on someone's word for the same signer is upgraded; another
/// pinned pair is never replaced.
pub fn confirm(
    r: &mut PqTrust,
    recipient: &str,
    signer: &str,
    verified: bool,
) -> Result<(), String> {
    r.record_pair(recipient, signer, None)?;
    if verified
        && let Some(p) = r
            .pairs
            .iter_mut()
            .find(|p| p.recipient == recipient && p.signer == signer)
    {
        p.verified = true;
    }
    Ok(())
}

/// Set or clear the verified flag of the exact recorded pair. Returns
/// whether the pair is recorded.
pub fn set_verified(r: &mut PqTrust, recipient: &str, signer: &str, verified: bool) -> bool {
    match r
        .pairs
        .iter_mut()
        .find(|p| p.recipient == recipient && p.signer == signer)
    {
        Some(p) => {
            p.verified = verified;
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const B: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
    const X: &str = "SHA256:XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXA";
    const Y: &str = "SHA256:YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYA";

    fn sig(n: char) -> String {
        format!("SHA256:{}", n.to_string().repeat(42) + "A")
    }

    fn records() -> PqTrust {
        let mut r = PqTrust::fresh("0123456789abcdef0123456789abcdef");
        r.trusted = [A, B, X, Y].into_iter().map(String::from).collect();
        r.record_pair(A, &sig('a'), None).unwrap();
        r
    }

    #[test]
    fn a_vouch_counts_only_back_to_a_confirmed_pair() {
        let mut r = records();
        r.record_pair(X, &sig('x'), Some(A)).unwrap();
        r.record_pair(B, &sig('b'), Some(Y)).unwrap();
        r.record_pair(Y, &sig('y'), Some(B)).unwrap();
        let b = believed(&r, &GroupMap::new());
        assert!(b.contains(A) && b.contains(X));
        assert!(!b.contains(B) && !b.contains(Y), "a cycle never counts");
    }

    #[test]
    fn a_group_the_adder_is_not_in_drops_the_pair_and_its_chain() {
        let mut r = records();
        r.record_pair(X, &sig('x'), Some(A)).unwrap();
        r.record_pair(Y, &sig('y'), Some(X)).unwrap();
        let groups = GroupMap::from([("prod".into(), BTreeSet::from([X.to_string()]))]);
        let dropped = drop_unbelieved(&mut r, &groups);
        assert_eq!(dropped.len(), 2);
        assert!(r.pair_of(X).is_none() && r.pair_of(Y).is_none());
        // The vault that dropped it never pins it again.
        let entries = BTreeMap::from([(X.to_string(), sig('x'))]);
        pin_entries(&mut r, &entries, A, B, &GroupMap::new(), &dropped).unwrap();
        assert!(r.pair_of(X).is_none());
        pin_entries(&mut r, &entries, A, B, &GroupMap::new(), &[]).unwrap();
        assert_eq!(r.pair_of(X).unwrap().added_by.as_deref(), Some(A));
    }

    #[test]
    fn a_removed_members_pair_stays() {
        let mut r = records();
        r.record_pair(X, &sig('x'), Some(A)).unwrap();
        r.record_removal(X, 3);
        r.record_removal(A, 3);
        drop_unbelieved(&mut r, &GroupMap::new());
        assert!(r.pair_of(X).is_some());
    }

    /// Row PQ-T-group-mark-only:vouch. X is in g2 only at feature's mark (a
    /// group this machine accepted only by raising that branch's mark). B,
    /// outside g2, binds X's name to a key: the entry must not count, or B
    /// could sign as X, a member of g2 as recorded here, to change g2.
    #[test]
    fn row_pq_t_group_mark_only_vouch() {
        let mut r = records();
        r.record_pair(B, &sig('b'), Some(A)).unwrap();
        r.record_pair(X, &sig('x'), Some(B)).unwrap();
        assert!(
            believed(&r, &GroupMap::new()).contains(X),
            "control: with no group holding X, B's entry counts"
        );
        r.groups_at_mark.insert(
            "feature".into(),
            GroupMap::from([("g2".into(), BTreeSet::from([X.to_string(), Y.to_string()]))]),
        );
        assert!(r.groups.is_empty() && r.deleted_groups.is_empty());
        eprintln!("ROW PQ-T-group-mark-only:vouch DECISIVE");
        let b = believed(&r, &GroupMap::new());
        assert!(b.contains(B), "B's own entry still counts");
        assert!(
            !b.contains(X),
            "an entry for a member of a group held only at a mark counts only from a member of it"
        );
    }
}
