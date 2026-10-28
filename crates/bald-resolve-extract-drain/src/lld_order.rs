//! The drain in lld's order, for bald run as ld.lld.
//!
//! LLD reads inputs in command-line order. A reference extracts an already
//! read member immediately, settling its references in symbol order before
//! continuing; references to later members wait until those members are read.
//! A name defined by then, including by an earlier extracted member, needs
//! nothing. Thus the first reachable provider wins, where breadth-first
//! extraction could report competing definitions. Later regular definitions
//! take effect when read, including for references from later loaded members.

use anyhow::Result;
use bald_resolve_extract_waiting::Waiting;

use bald_resolve_extract_chosen::{Chosen, MemberSymbols};
use bald_resolve_extract_queue::{Cause, QueueEntry};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{LazyTable, raise_definition_state};

use crate::{ReadDefinition, serial_step};

/// Drain the queue from `head` depth first, each reference when lld reads
/// it. `causes` name every reference's referrer.
#[inline(never)]
pub(crate) fn settle<'a, 'link, 'table, M, R, E>(
    (lazy, chosen, members, rename): (&'table LazyTable, &mut Chosen<'link>, &M, &R),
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
    // Settle when both input `at` and its reference's target have been read.
    let when = |entry: &QueueEntry<'_>, at: usize| entry.target().max(at);
    // Entry and script roots follow inputs; explicit -u roots precede them.
    let end = live.len();
    // Sort many initial references once; defer others in stable input queues.
    let mut read: Vec<(usize, usize)> = (queue.iter().enumerate().skip(*head))
        .map(|(position, entry)| {
            let referrer = if entry.early {
                0
            } else {
                match causes.get(position) {
                    Some(&(_, WhyReferrer::File(file))) => file.index(),
                    _ => end,
                }
            };
            (when(entry, referrer), position)
        })
        .collect();
    bald_resolve_extract_waiting::initial::sort(&mut read, end.saturating_add(1));
    let mut next_read = 0;
    let mut waiting = Waiting::new(live.len());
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
                    queue[ahead].entry.prefetch(lazy);
                }
                let next = match (read.get(next_read), waiting.peek()) {
                    (Some(&first), Some(queued)) if queued < first => waiting.pop(),
                    (Some(&first), _) => {
                        next_read += 1;
                        Some(first)
                    }
                    (None, _) => waiting.pop(),
                };
                let Some((at, position)) = next else {
                    if let Some(arrivals) = &mut chosen.arrivals {
                        arrivals.advance(live.len());
                    }
                    return Ok(());
                };
                now = at;
                if let Some(arrivals) = &mut chosen.arrivals {
                    arrivals.advance(now);
                }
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
        // Only the initial root ordering reads referrers. References added
        // below are processed relative to `now`; retain their causes only
        // when the owner requests an extraction report.
        let member_causes = !chosen.lld_omit_member_causes;
        chosen.read_at = now;
        let extracted = serial_step::<true, _, _, _>(
            lazy,
            chosen,
            members,
            rename,
            member_causes,
            queue,
            causes,
            live,
            position,
            on_extract,
            None,
        )?;
        let Some(extracted) = extracted else {
            continue;
        };
        let at = if now < live.len() {
            lazy.order().archive_start(now)
        } else {
            now
        };
        if at > lazy.order().archive_start(extracted) {
            chosen.load_at.push((extracted, at));
        }
        // The member's references, in symbol order, come first.
        let first = stack.len();
        for position in *head..queue.len() {
            match when(&queue[position], now) {
                at if at == now => stack.push(position),
                // One to a member extracted by then settles nothing.
                _ if live[queue[position].target()] => {}
                at => waiting.push((at, position)),
            }
        }
        stack[first..].reverse();
        *head = queue.len();
    }
}
