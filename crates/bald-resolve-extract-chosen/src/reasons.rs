//! Index queued references only when extraction reports retain their causes.
use crate::MemberSymbols;
use bald_input_types::LazySym;
use bald_resolve_extract_queue::{Cause, QueueEntry};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::LazyTable;
use rustc_hash::FxHashMap;

#[derive(Default)]
pub struct Index {
    seen: usize,
    members: FxHashMap<usize, Vec<usize>>,
}
impl Index {
    pub fn clear(&mut self) {
        self.seen = 0;
        self.members.clear();
    }
    pub fn cause<'link>(
        &mut self,
        lazy: &LazyTable,
        member: usize,
        symbols: MemberSymbols<'_, 'link, '_>,
        queue: &[QueueEntry<'_>],
        causes: &[Cause<'link>],
        (read_at, lld, current): (usize, bool, usize),
    ) -> Option<Cause<'link>> {
        for (position, entry) in queue.iter().enumerate().skip(self.seen) {
            self.members
                .entry(entry.target())
                .or_default()
                .push(position);
        }
        self.seen = queue.len();
        let positions = self.members.get(&member)?;
        let mut ranks = FxHashMap::default();
        for (rank, (symbol, entry)) in symbols.0.iter().zip(symbols.2).enumerate() {
            if matches!(
                symbol,
                LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_)
            ) && let Some(entry) = entry
            {
                ranks.entry(entry.key()).or_insert(rank);
            }
        }
        positions
            .iter()
            .filter_map(|&position| {
                let entry = queue.get(position)?;
                let cause = *causes.get(position)?;
                if entry.settled(lazy)
                    || matches!(cause.1, WhyReferrer::File(file) if file.index() > read_at || lld && file.index() == read_at && position > current)
                {
                    return None;
                }
                Some((
                    (
                        *ranks.get(&entry.entry.key())?,
                        lld && matches!(cause.1, WhyReferrer::CommandLine),
                        position,
                    ),
                    cause,
                ))
            })
            .min_by_key(|&(key, _)| key)
            .map(|(_, cause)| cause)
    }
}

impl<'link> crate::Chosen<'link> {
    #[inline]
    pub fn extraction_cause<'a, 'table: 'a, M>(
        &mut self,
        lazy: &'table LazyTable,
        member: usize,
        members: &M,
        (queue, causes): (&[QueueEntry<'table>], &[Cause<'link>]),
        position: usize,
    ) -> Option<Cause<'link>>
    where
        'link: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let cause = causes.get(position).copied();
        if self.lld_omit_member_causes || self.causal_only {
            return cause;
        }
        let read_at = if self.lld_order { self.read_at } else { member };
        members(member)
            .and_then(|symbols| {
                self.reasons.get_or_insert_with(Default::default).cause(
                    lazy,
                    member,
                    symbols,
                    queue,
                    causes,
                    (read_at, self.lld_order || self.lld_watch, position),
                )
            })
            .or(cause)
    }
}

/// Batched definition publication is invisible to reason ranking until commit.
/// A flat fanout with one queued name per member has an invariant cause; other
/// reported batches need serial visibility of definitions and generated reads.
pub fn needs_serial<'a, 'link: 'a, 'table: 'a, M>(
    lazy: &LazyTable,
    members: &M,
    queue: &[QueueEntry<'table>],
    live: &[bool],
) -> bool
where
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
{
    let mut targets = FxHashMap::default();
    for entry in queue {
        let member = entry.target();
        if live[member] || entry.settled(lazy) {
            continue;
        }
        match targets.entry(member) {
            std::collections::hash_map::Entry::Occupied(first) => {
                if *first.get() != entry.entry.key() {
                    return true;
                }
            }
            std::collections::hash_map::Entry::Vacant(first) => {
                if members(member).is_some_and(|symbols| {
                    symbols
                        .0
                        .iter()
                        .any(|symbol| matches!(symbol, LazySym::StrongUndef(_)))
                }) {
                    return true;
                }
                first.insert(entry.entry.key());
            }
        }
    }
    false
}
