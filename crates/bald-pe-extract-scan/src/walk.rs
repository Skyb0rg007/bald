//! Merge eager input reads with the ordered archive-map member frontier.
use crate::events::Reads;
use anyhow::Result;
use bald_archive_extract::{Frontier, IdState, SymbolIds};
use rustc_hash::FxHashSet;
use std::{cmp::Reverse, collections::BinaryHeap};
type Member = (usize, u64);
type Key = (u64, usize, usize, u64, usize);

pub fn extend<F, S>(
    mut state: IdState,
    mut reads: Reads,
    mut definer: impl FnMut(usize) -> Option<Member>,
    mut load: F,
    mut schedule: impl FnMut(Member, usize) -> u64,
) -> Result<(FxHashSet<Member>, IdState)>
where
    F: FnMut(Member, &usize, &Frontier<'_>) -> Result<S>,
    S: SymbolIds,
{
    anyhow::ensure!(state.can_extend(), "cannot extend unresolved archive claims");
    let mut queue: BinaryHeap<Reverse<(Key, bool)>> = BinaryHeap::new();
    let mut initial: Vec<(Key, bool)> = Vec::new();
    let mut pending = Vec::new();
    let mut pulled = FxHashSet::default();
    loop {
        let next_read = match (reads.definitions.last(), reads.references.last()) {
            (Some(definition), Some(reference)) => Some(definition.0.min(reference.0)),
            (Some(definition), None) => Some(definition.0),
            (None, Some(reference)) => Some(reference.0),
            (None, None) => None,
        };
        let next_member = match (initial.last(), queue.peek()) {
            (Some(&root), Some(member)) => Some(root.min(member.0)),
            (Some(&root), None) => Some(root),
            (None, Some(member)) => Some(member.0),
            (None, None) => None,
        };
        if let Some(event) = next_read.filter(|&at| next_member.is_none_or(|q| at <= q.0.0)) {
            // A root batch is sorted once. If another input arrives before it
            // drains, transfer its remainder to the dynamic heap once only.
            queue.extend(initial.drain(..).map(Reverse));
            let first = reads.definitions.partition_point(|read| read.0 > event);
            state.add_definitions(reads.definitions.drain(first..).map(|(_, id)| id))?;
            while reads.references.last().is_some_and(|r| r.0 == event) {
                let (_, id, force) = reads.references.pop().unwrap();
                if state.reference(id)?
                    && (force || !state.is_defined(id))
                    && let Some(member) = definer(id)
                {
                    initial.push(((schedule(member, id), 0, member.0, member.1, id), force));
                    pending.push(id);
                }
            }
            initial.sort_unstable_by(|a, b| b.cmp(a));
            continue;
        }
        let next = if initial.last().is_some_and(|root| queue.peek().is_none_or(|q| *root <= q.0)) {
            initial.pop()
        } else {
            queue.pop().map(|Reverse(entry)| entry)
        };
        let Some(((event, pass, archive, offset, name), force)) = next else { break };
        if !force && state.is_defined(name) {
            continue;
        }
        let member = (archive, offset);
        if !pulled.insert(member) {
            if !state.is_defined(name) {
                state.claim(name);
            }
            continue;
        }
        let symbols = load(member, &name, &state.frontier(&pending, event))?;
        state.add_definitions(symbols.defined().iter().copied())?;
        if !state.is_defined(name) {
            state.claim(name);
        }
        for &id in symbols.undefined() {
            if state.reference(id)?
                && !state.is_defined(id)
                && let Some(member) = definer(id)
            {
                let next_event = schedule(member, id);
                let next_pass =
                    if next_event == event && member.0 == archive { pass + usize::from(member.1 < offset) } else { 0 };
                queue.push(Reverse(((next_event, next_pass, member.0, member.1, id), false)));
                pending.push(id);
            }
        }
    }
    Ok((pulled, state))
}
