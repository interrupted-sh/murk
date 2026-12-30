// SPDX-FileCopyrightText: murk contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The rotation debt of a key a grant loses (SPEC.md, the agent policy cut):
//! whether a value the grant could have known still stands after the write.
//! One rule for both vault formats; each format says what the key held.

/// What one key held when the grant could see it ("at load") and what it
/// holds after the write, as plaintexts `V` the writer reads, with the values
/// it cannot read only as flags.
pub(crate) struct KeyValues<V> {
    /// The shared value at load, when the writer reads it.
    pub(crate) shared_at_load: Option<V>,
    /// A shared value the writer cannot read was there at load.
    pub(crate) unread_shared: bool,
    /// The group values at load the writer reads.
    pub(crate) groups_at_load: Vec<V>,
    /// A group value the writer cannot read was there at load, and the write
    /// carries it over.
    pub(crate) unread_group_carried: bool,
    /// The shared value after the write (one the write sets, or the one it
    /// keeps), when the writer reads it.
    pub(crate) shared_after: Option<V>,
    /// The group values after the write the writer reads.
    pub(crate) groups_after: Vec<V>,
}

/// Whether a value the grant could have known of a key still stands after
/// the write, so the key owes a rotation. `in_scope` says the key was in the
/// grant's scope at load.
///
/// What the grant could have known: for a key in its scope that held a
/// shared value at load, that shared value; for anything else (a stored copy
/// outside the scope, or no shared value at load), every value the key held
/// at load, shared and group, since nothing tells which one the copy holds.
///
/// A known value stands when a value the key holds after the write equals
/// it, in the shared tier or in any group (plaintext), or when it is one the
/// writer could not read and the write carries it over unread (overwritten,
/// it is gone). A key in the scope whose shared value goes in this write also
/// stands while a group value it held at load stands. A key that held no
/// value at all at load counts as standing.
pub(crate) fn known_value_stands<V: PartialEq + Copy>(k: &KeyValues<V>, in_scope: bool) -> bool {
    // A shared value the writer cannot read stays unless the write sets one.
    let unread_shared_carried = k.unread_shared && k.shared_after.is_none();
    let stands = |v: V| k.shared_after == Some(v) || k.groups_after.contains(&v);

    if in_scope && (k.shared_at_load.is_some() || k.unread_shared) {
        let shared_goes = k.shared_after.is_none() && !unread_shared_carried;
        return unread_shared_carried
            || k.shared_at_load.is_some_and(stands)
            || (shared_goes
                && (k.unread_group_carried || k.groups_at_load.iter().any(|g| stands(*g))));
    }
    let held_nothing = k.shared_at_load.is_none()
        && !k.unread_shared
        && k.groups_at_load.is_empty()
        && !k.unread_group_carried;
    held_nothing
        || unread_shared_carried
        || k.unread_group_carried
        || k.shared_at_load.is_some_and(stands)
        || k.groups_at_load.iter().any(|g| stands(*g))
}

/// The mixes of values a key can have at load and after a write, and the
/// rule's expected debt for each, stated on plaintext sets apart from the
/// product code. Shared by the 3.x and 4.0 tests, which each build the mix
/// in their own format and compare.
///
/// It takes nothing from the product code: [`Mix::values`] decides which
/// mixes can exist, and [`debt_oracle`] decides alone which ones a write
/// judges (it reports a cut, or keeps an expired grant's key) and which
/// owe a rotation.
#[cfg(test)]
pub(crate) mod mixes {

    /// A's shared value at load.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum SharedAtLoad {
        Absent,
        V1,
        /// One the writer cannot read.
        Unread,
    }

    /// A's group values at load.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum GroupsAtLoad {
        None,
        /// `ops` holds a value of its own.
        Own,
        /// `ops` holds the same value as the shared one.
        SameAsShared,
        /// A group the writer cannot read.
        Unread,
        /// `ops` and `dev`, each with a value of its own.
        Two,
    }

    /// A's shared value after the save.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum SharedAfter {
        Absent,
        Unchanged,
        New,
        EqualToOldGroup,
    }

    /// A's readable group values after the save.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum GroupsAfter {
        Gone,
        Unchanged,
        New,
        EqualToOldShared,
        /// Of two groups, `ops` unchanged and `dev` new.
        OneOfTwoNew,
        /// Of two groups, `ops` new and `dev` takes the old `ops` value: a
        /// value that moves from one group to another.
        MovedToOtherGroup,
    }

    /// How the grant held A.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum Held {
        ScopeWithCopy,
        ScopeWithoutCopy,
        CopyOutsideScope,
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum Mode {
        Cut,
        Expired,
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Mix {
        pub(crate) shared_at_load: SharedAtLoad,
        pub(crate) groups_at_load: GroupsAtLoad,
        pub(crate) shared_after: SharedAfter,
        pub(crate) groups_after: GroupsAfter,
        pub(crate) held: Held,
        pub(crate) mode: Mode,
    }

    /// A value in the oracle: a plaintext the writer reads, or one it cannot
    /// read (named by where it lives).
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum Val {
        Plain(&'static str),
        Unread(&'static str),
    }

    /// A's values: shared at load, groups at load, shared after, groups
    /// after. A value the writer cannot read is in the "after" sets only while
    /// the save carries it over.
    pub(crate) type Values = (Option<Val>, Vec<Val>, Option<Val>, Vec<Val>);

    impl Mix {
        /// A's values for this mix, or `None` for a mix that cannot exist.
        pub(crate) fn values(self) -> Option<Values> {
            use GroupsAfter as GA;
            use GroupsAtLoad as GL;
            use SharedAfter as SA;
            use SharedAtLoad as SL;
            let shared_at_load = match self.shared_at_load {
                SL::Absent => None,
                SL::V1 => Some(Val::Plain("v1")),
                SL::Unread => Some(Val::Unread("shared")),
            };
            let groups_at_load: Vec<Val> = match self.groups_at_load {
                GL::None => vec![],
                GL::Own => vec![Val::Plain("g1")],
                // Only a readable shared value can be matched.
                GL::SameAsShared if self.shared_at_load != SL::V1 => return None,
                GL::SameAsShared => vec![Val::Plain("v1")],
                GL::Unread => vec![Val::Unread("group")],
                GL::Two => vec![Val::Plain("g1"), Val::Plain("g2")],
            };
            let old_group = groups_at_load.iter().find_map(|v| match v {
                Val::Plain(g) if *g != "v1" => Some(*g),
                _ => None,
            });
            let shared_after = match (self.shared_after, self.shared_at_load) {
                // Only removing the whole key drops a value nobody here
                // reads, and an absent value cannot stay unchanged.
                (SA::Absent, SL::Unread) | (SA::Unchanged, SL::Absent) => return None,
                (SA::Absent, _) => None,
                (SA::Unchanged, _) => shared_at_load,
                (SA::New, _) => Some(Val::Plain("new shared")),
                (SA::EqualToOldGroup, _) => Some(Val::Plain(old_group?)),
            };
            let groups_after: Vec<Val> = match (self.groups_after, self.groups_at_load) {
                // A group the writer cannot read stays as it is (adding
                // another group beside it is a dimension left out). With no
                // group at load, Unchanged is the same as Gone. The two-group
                // moves need two groups.
                (GA::Unchanged, GL::Unread | GL::Own | GL::SameAsShared | GL::Two) => {
                    groups_at_load.clone()
                }
                (_, GL::Unread)
                | (GA::Unchanged, GL::None)
                | (
                    GA::OneOfTwoNew | GA::MovedToOtherGroup,
                    GL::None | GL::Own | GL::SameAsShared,
                ) => {
                    return None;
                }
                (GA::OneOfTwoNew, GL::Two) => vec![Val::Plain("g1"), Val::Plain("new dev")],
                (GA::MovedToOtherGroup, GL::Two) => vec![Val::Plain("new ops"), Val::Plain("g1")],
                (GA::Gone, _) => vec![],
                (GA::New, GL::Two) => vec![Val::Plain("new ops"), Val::Plain("new dev")],
                (GA::New, _) => vec![Val::Plain("new ops")],
                (GA::EqualToOldShared, _) if self.shared_at_load != SL::V1 => return None,
                (GA::EqualToOldShared, _) => vec![Val::Plain("v1")],
            };
            Some((shared_at_load, groups_at_load, shared_after, groups_after))
        }
    }

    /// What the save should do about A, from the rule alone, on the values:
    /// `None` when it does not judge A (no cut of A, or an expired grant that
    /// did not keep it), else whether A owes a rotation.
    ///
    /// The save cuts A when a value is left in the key and the grant held a
    /// copy of it, or had it in its scope with a shared value still there. An
    /// expired grant is judged on the keys of its scope that still hold a
    /// shared value.
    ///
    /// The grant could have known the shared value, if A was in its scope and
    /// held one at load; else every value A held at load. A known value
    /// stands when the same value is in A after the save, in any tier; one
    /// nobody here can read stands only while it is carried over. A owes a
    /// rotation when a known value stands, when it was in the scope, its
    /// shared value goes and a value it held in a group stands, or when it
    /// held no value at all at load. So, on purpose, not owed: a key in the
    /// scope whose shared `v1` goes while a new, unrelated group value comes
    /// (`v1` is gone from every tier), and a copy outside the scope whose only
    /// value at load was an unread shared one that the save overwrites.
    pub(crate) fn debt_oracle(m: Mix, (sl, gl, sa, ga): &Values) -> Option<bool> {
        let in_scope = m.held != Held::CopyOutsideScope;
        let copy = m.held != Held::ScopeWithoutCopy;
        let judged = match m.mode {
            Mode::Cut => (sa.is_some() || !ga.is_empty()) && (copy || (in_scope && sa.is_some())),
            Mode::Expired => in_scope && sa.is_some(),
        };
        if !judged {
            return None;
        }
        let after: Vec<Val> = sa.iter().chain(ga).copied().collect();
        let stands = |v: &Val| after.contains(v);
        if in_scope && sl.is_some() {
            return Some(
                sl.as_ref().is_some_and(stands) || (sa.is_none() && gl.iter().any(stands)),
            );
        }
        let known: Vec<Val> = sl.iter().chain(gl).copied().collect();
        Some(known.is_empty() || known.iter().any(stands))
    }

    /// Every mix the debt rule covers, possible or not (see [`Mix::values`]).
    pub(crate) fn every_mix() -> Vec<Mix> {
        use GroupsAfter as GA;
        use GroupsAtLoad as GL;
        use SharedAfter as SA;
        use SharedAtLoad as SL;
        let mut mixes = Vec::new();
        for mode in [Mode::Cut, Mode::Expired] {
            for held in [
                Held::ScopeWithCopy,
                Held::ScopeWithoutCopy,
                Held::CopyOutsideScope,
            ] {
                for shared_at_load in [SL::Absent, SL::V1, SL::Unread] {
                    for groups_at_load in [GL::None, GL::Own, GL::SameAsShared, GL::Unread, GL::Two]
                    {
                        for shared_after in
                            [SA::Absent, SA::Unchanged, SA::New, SA::EqualToOldGroup]
                        {
                            for groups_after in [
                                GA::Gone,
                                GA::Unchanged,
                                GA::New,
                                GA::EqualToOldShared,
                                GA::OneOfTwoNew,
                                GA::MovedToOtherGroup,
                            ] {
                                mixes.push(Mix {
                                    shared_at_load,
                                    groups_at_load,
                                    shared_after,
                                    groups_after,
                                    held,
                                    mode,
                                });
                            }
                        }
                    }
                }
            }
        }
        mixes
    }
}
