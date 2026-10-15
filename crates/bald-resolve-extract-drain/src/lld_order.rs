//! The drain in lld's order, for bald run as ld.lld.
//!
//! lld reads the inputs in command-line order and settles each reference
//! when it reads it: one to a name an archive member read before provides
//! extracts that member at once, and the member's own references are
//! settled, in symbol order, before the next reference; one to a name only
//! a later member provides waits until lld reads that member. Either finds
//! nothing to do where the name is defined by then, by a member extracted
//! for an earlier reference too. So of two members defining a name, the
//! one the first reference reaches keeps the other out, where the
//! breadth-first drain extracted both and reported them colliding. An
//! input that defines a name after its first provider defines it from when
//! lld reads it, for a reference a member extracted later makes too.

use anyhow::Result;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

use bald_resolve_extract_chosen::{Chosen, MemberSymbols};
use bald_resolve_extract_queue::{Cause, QueueEntry};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{LazyTable, raise_definition_state};

use crate::{ReadDefinition, serial_step};

/// Drain the queue from `head` depth first, each reference when lld reads
/// it. `causes` name every reference's referrer.
#[cold]
#[inline(never)]
pub(crate) fn settle<'a, 'link, 'table, M, R, E>(
    (lazy, chosen, members, rename): (&'table LazyTable, &mut Chosen, &M, &R),
    (queue, causes, live, head): (
        &mut Vec<QueueEntry<'table>>,
        &mut Vec<Cause<'link>>,
        &mut [bool],
        &mut usize,
    ),
    read_definitions: &[ReadDefinition<'table>],
    on_extract: &mut E,
) -> Result<()>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
    E: FnMut(usize, Option<Cause<'link>>),
{
    // When lld takes up a reference made when it read input `at`: then, if
    // it has read the member the reference extracts, or when it reads it.
    let when = |entry: &QueueEntry<'_>, at: usize| entry.target().max(at);
    // -u and the entry symbol are looked up once every input is read.
    let end = live.len();
    // The references queued so far, by when lld takes them up (sorted once:
    // there are many), and those the drain queues, in a heap.
    let mut read: Vec<(usize, usize)> = (queue.iter().enumerate().skip(*head))
        .map(|(position, entry)| {
            let referrer = match causes.get(position) {
                Some(&(_, WhyReferrer::File(file))) => file.index(),
                _ => end,
            };
            (when(entry, referrer), position)
        })
        .collect();
    read.sort_unstable();
    let mut next_read = 0;
    let mut waiting = BinaryHeap::new();
    *head = queue.len();
    let mut now = 0;
    let mut defined = 0;
    let mut stack = Vec::new();
    loop {
        let position = match stack.pop() {
            Some(position) => position,
            None => {
                // Their order is not the queue's: fetch ahead.
                if let Some(&(_, ahead)) = read.get(next_read + 16) {
                    queue[ahead].entry.prefetch();
                }
                let next = match (read.get(next_read), waiting.peek()) {
                    (Some(&first), Some(&Reverse(queued))) if queued < first => {
                        waiting.pop().map(|Reverse(next)| next)
                    }
                    (Some(&first), _) => {
                        next_read += 1;
                        Some(first)
                    }
                    (None, _) => waiting.pop().map(|Reverse(next)| next),
                };
                let Some((at, position)) = next else {
                    return Ok(());
                };
                now = at;
                // What the inputs read by then define is defined (lld reads
                // an input's definitions before its references).
                while let Some(&(input, state, value)) = read_definitions.get(defined)
                    && input <= now
                {
                    raise_definition_state(state, value);
                    defined += 1;
                }
                position
            }
        };
        // A name defined since the reference was made needs nothing more.
        let entry = &mut queue[position];
        entry.after_provider |= !entry.upgrade_common;
        let extracted = serial_step(
            lazy, chosen, members, rename, true, queue, causes, live, position, on_extract,
        )?;
        if extracted.is_none() {
            continue;
        }
        // The member's references, in symbol order, come first.
        let mut first = Vec::new();
        for position in *head..queue.len() {
            match when(&queue[position], now) {
                at if at == now => first.push(position),
                // One to a member extracted by then settles nothing.
                _ if live[queue[position].target()] => {}
                at => waiting.push(Reverse((at, position))),
            }
        }
        stack.extend(first.into_iter().rev());
        *head = queue.len();
    }
}
