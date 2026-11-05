//! Archive-map walks: newly referenced forward members join the current pass.
use crate::{DEFINED, Frontier, IdState, REFERENCED, SymbolIds, mark};
use anyhow::Result;
use rustc_hash::FxHashSet;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
type Member = (usize, u64);
type Key = (usize, usize, u64, usize);

/// Continue extraction in archive/map order. A newly referenced member before
/// the current cursor waits for the next pass over that archive; a later one
/// joins this pass. Sorted initial roots merge with a heap of new references,
/// without rescanning every archive symbol for each extracted member.
pub fn extend<D, I, F, S>(
    previous: IdState,
    defined: D,
    roots: I,
    mut definer: impl FnMut(usize) -> Option<Member>,
    mut load: F,
) -> Result<(FxHashSet<Member>, IdState)>
where
    D: IntoIterator<Item = usize>,
    I: IntoIterator<Item = (usize, bool)>,
    F: FnMut(Member, &usize, &Frontier<'_>) -> Result<S>,
    S: SymbolIds,
{
    anyhow::ensure!(previous.can_extend(), "cannot extend unresolved archive claims");
    let mut state = previous.bits;
    for id in defined {
        mark(&mut state, id, DEFINED)?;
    }
    let mut queue: BinaryHeap<Reverse<(Key, bool)>> = BinaryHeap::new();
    let mut initial = Vec::new();
    let mut pending = Vec::new();
    for (id, force) in roots {
        if mark(&mut state, id, REFERENCED)?
            && (force || state[id] & DEFINED == 0)
            && let Some((archive, offset)) = definer(id)
        {
            initial.push(((archive, 0, offset, id), force));
            pending.push(id);
        }
    }
    initial.sort_unstable_by(|a, b| b.cmp(a));
    let mut pulled = FxHashSet::default();
    let mut unresolved_claims = Vec::new();
    loop {
        let next = if initial.last().is_some_and(|root| queue.peek().is_none_or(|queued| *root <= queued.0)) {
            initial.pop()
        } else {
            queue.pop().map(|Reverse(entry)| entry)
        };
        let Some(((archive, pass, offset, name), force)) = next else { break };
        if !force && state[name] & DEFINED != 0 {
            continue;
        }
        let member = (archive, offset);
        if !pulled.insert(member) {
            if state[name] & DEFINED == 0 {
                unresolved_claims.push(name);
            }
            continue;
        }
        let frontier = Frontier { queue: &pending, state: &state };
        let symbols = load(member, &name, &frontier)?;
        for &id in symbols.defined() {
            mark(&mut state, id, DEFINED)?;
        }
        if state[name] & DEFINED == 0 {
            unresolved_claims.push(name);
        }
        for &id in symbols.undefined() {
            if mark(&mut state, id, REFERENCED)?
                && state[id] & DEFINED == 0
                && let Some((next_archive, next_offset)) = definer(id)
            {
                let next_pass = if next_archive == archive { pass + usize::from(next_offset < offset) } else { 0 };
                queue.push(Reverse(((next_archive, next_pass, next_offset, id), false)));
                pending.push(id);
            }
        }
    }
    Ok((pulled, IdState { bits: state, unresolved_claims }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_archive_providers::Symbols;
    #[test]
    fn forward_references_join_the_walk_and_backward_references_wait() {
        let mut order = Vec::new();
        extend(
            IdState::new(5).unwrap(),
            [],
            [(1, false), (4, false)],
            |id| Some((0, id as u64)),
            |(_, offset), _, _| {
                order.push(offset);
                Ok(Symbols {
                    defined: vec![offset as usize],
                    undefined: match offset {
                        1 => vec![3],
                        3 => vec![2],
                        _ => vec![],
                    },
                })
            },
        )
        .unwrap();
        assert_eq!(order, [1, 3, 4, 2]);
    }
    #[test]
    fn a_definition_from_an_earlier_member_cancels_a_pending_map_claim() {
        let mut order = Vec::new();
        extend(
            IdState::new(3).unwrap(),
            [],
            [(1, false), (2, false)],
            |id| Some((0, id as u64)),
            |(_, offset), _, _| {
                order.push(offset);
                Ok(Symbols { defined: vec![1, 2], undefined: vec![] })
            },
        )
        .unwrap();
        assert_eq!(order, [1]);
    }
}
