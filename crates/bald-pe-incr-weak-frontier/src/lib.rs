//! Source-qualified, ordered weak candidates, with a separate nonzero frontier.
//! The caller authenticates owner facts and actual strong definitions. Numeric
//! equality with a resolved alias is never evidence of its source identity.
#![forbid(unsafe_code)]
pub mod source;
use bald_relink_frontier::Frontier;
use bald_relink_reuse::Session;
use bald_relink_state_map::{Tree, initial};
use source::Candidate;

type Id = [u8; 16];
pub struct Group<'a> {
    roots: Tree<'a>,
    all: Frontier<'a>,
    nonzero: Frontier<'a>,
    policy: Policy,
}

/// The cold chooser's policy, stored with each authenticated frontier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Policy {
    First = 0,
    PreferNonzero = 1,
    Last = 2,
}
impl Policy {
    fn key(self, at: u128) -> u128 {
        if self == Self::Last { !at } else { at }
    }
}

/// `order` is the full link's selected-input rank, including archive projection,
/// followed by the symbol ordinal. It is independent of mutable owner IDs.
pub fn order(rank: u64, ordinal: u32) -> u128 {
    (u128::from(rank) << 32) | u128::from(ordinal)
}
/// The cold producer applies the same rule before immutable nodes are saved.
pub fn initial_choice(
    rows: &[(u128, Candidate)],
    prefer_nonzero: bool,
    strong: impl FnMut(u128) -> Option<bool>,
) -> Option<Option<(u128, Candidate)>> {
    initial_choice_with_policy(rows, if prefer_nonzero { Policy::PreferNonzero } else { Policy::First }, strong)
}
/// Select in original input coordinates, before persistent pages exist.
pub fn initial_choice_with_policy(
    rows: &[(u128, Candidate)],
    policy: Policy,
    mut strong: impl FnMut(u128) -> Option<bool>,
) -> Option<Option<(u128, Candidate)>> {
    let Some(&first) = rows.iter().min_by_key(|row| policy.key(row.0)) else {
        return Some(None);
    };
    if policy != Policy::PreferNonzero || !first.1.source.zero() {
        return Some(Some(first));
    }
    let Some(&next) = rows.iter().filter(|row| !row.1.source.zero()).min_by_key(|row| row.0) else {
        return Some(Some(first));
    };
    if first.1.public && strong(first.1.fallback)? {
        return Some(Some(first));
    }
    Some(Some(next))
}

/// A cold link can build the immutable pages without opening staged nodes.
pub fn record(session: &Session, candidates: &[(u128, Candidate)], prefer_nonzero: bool) -> Option<Id> {
    record_with_policy(session, candidates, if prefer_nonzero { Policy::PreferNonzero } else { Policy::First })
}
/// Reverse only stored keys for last-wins: minimum lookup remains bounded,
/// and callers still get/set original source-qualified input coordinates.
pub fn record_with_policy(session: &Session, candidates: &[(u128, Candidate)], policy: Policy) -> Option<Id> {
    let all =
        bald_relink_frontier::initial(session, candidates.iter().map(|&(k, v)| (policy.key(k), v.encode())).collect())?;
    let nonzero = bald_relink_frontier::initial(
        session,
        candidates.iter().filter(|(_, v)| !v.source.zero()).map(|&(k, v)| (policy.key(k), v.encode())).collect(),
    )?;
    initial(session, vec![(0, all.to_vec()), (1, nonzero.to_vec()), (2, vec![policy as u8])])
}

impl<'a> Group<'a> {
    pub fn open(session: &'a Session, root: Id) -> Option<Self> {
        let roots = Tree::new(session, root)?;
        let all = Frontier::new(session, roots.get(0)??.as_ref().try_into().ok()?)?;
        let nonzero = Frontier::new(session, roots.get(1)??.as_ref().try_into().ok()?)?;
        let policy = match roots.get(2)??.as_ref() {
            [0] => Policy::First,
            [1] => Policy::PreferNonzero,
            [2] => Policy::Last,
            _ => return None,
        };
        Some(Self { roots, all, nonzero, policy })
    }
    pub fn is_last(&self) -> bool {
        self.policy == Policy::Last
    }
    pub fn root(&self) -> Id {
        self.roots.root()
    }
    pub fn get(&self, at: u128) -> Option<Option<Candidate>> {
        match self.all.get(self.policy.key(at))? {
            Some(bytes) => Some(Some(Candidate::decode(&bytes)?)),
            None => Some(None),
        }
    }
    /// Update both indexes before the caller commits their common root. A
    /// failed preparation must discard this group and its unpublished roots.
    pub fn set(&mut self, at: u128, candidate: Option<Candidate>) -> Option<()> {
        let bytes = candidate.map(Candidate::encode);
        self.all.set(self.policy.key(at), bytes.as_deref())?;
        self.nonzero.set(
            self.policy.key(at),
            if candidate.is_some_and(|c| !c.source.zero()) { bytes.as_deref() } else { None },
        )?;
        self.roots.set(0, Some(&self.all.root()))?;
        self.roots.set(1, Some(&self.nonzero.root()))
    }
    /// Exactly the weak chooser's first/nonzero/last rule. `strong` must describe
    /// actual EXTERNAL definitions of the first candidate's public fallback,
    /// not a nonzero alias that happens to have the same spelling or value.
    /// A strong definition of the alias itself overrides this result separately.
    pub fn selected(&self, mut strong: impl FnMut(u128) -> Option<bool>) -> Option<Option<(u128, Candidate)>> {
        let Some((at, bytes)) = self.all.first()? else {
            return Some(None);
        };
        let at = self.policy.key(at);
        let first = Candidate::decode(&bytes)?;
        if self.policy != Policy::PreferNonzero || !first.source.zero() {
            return Some(Some((at, first)));
        }
        let Some((next, bytes)) = self.nonzero.first()? else {
            return Some(Some((at, first)));
        };
        let candidate = Candidate::decode(&bytes)?;
        if next <= at || candidate.source.zero() || self.get(next)? != Some(candidate) {
            return None;
        }
        if first.public && strong(first.fallback)? {
            return Some(Some((at, first)));
        }
        Some(Some((next, candidate)))
    }
}
