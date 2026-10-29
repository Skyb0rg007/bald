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
use bald_resolve_extract_chosen::{Chosen, MemberSymbols};
use bald_resolve_extract_queue::{Cause, QueueEntry};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_extract_waiting::Waiting;
use bald_resolve_lazy_table::{LazyTable, raise_definition_state};

use crate::serial_step;
use bald_resolve_extract_queue::ReadDefinition;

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
    // When lld takes up a reference made when it read input `at`: then, if
    // it has read the member the reference extracts, or when it reads it.
    let when = |entry: &QueueEntry<'_>, at: usize| entry.target().max(at);
    // Entry and script roots follow inputs; explicit -u roots precede them.
    let end = live.len();
    let mut reference_order: Vec<Option<rustc_hash::FxHashMap<usize, u32>>> = Vec::new();
    for event in read_definitions.iter().filter(|event| event.reference) {
        if reference_order.is_empty() {
            reference_order.resize_with(end, || None);
        }
        reference_order[event.input]
            .get_or_insert_with(Default::default)
            .entry(std::ptr::from_ref(event.state) as usize)
            .or_insert(event.symbol);
    }
    // The references queued so far, by when lld takes them up (sorted once:
    // there are many), and deferred references in stable per-input queues.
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
                    return Ok(());
                };
                now = at;
                let symbol = match causes.get(position) {
                    Some(&(_, WhyReferrer::File(file))) if file.index() == now => reference_order
                        .get(now)
                        .and_then(Option::as_ref)
                        .and_then(|order| {
                            order.get(
                                &(std::ptr::from_ref(queue[position].entry.state(lazy)) as usize),
                            )
                        })
                        .copied()
                        .unwrap_or(0),
                    _ => 0,
                };
                // Native objects publish definitions first; shared libraries
                // publish them at their exact dynsym point, between references.
                while let Some(event) = read_definitions.get(defined)
                    && event.point() <= (now, symbol)
                {
                    if !event.reference {
                        raise_definition_state(event.state, event.value);
                    }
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
        let Some(member) = extracted else {
            continue;
        };
        if let Some(frontiers) = &mut chosen.lld_frontiers {
            frontiers[member] = now;
        }
        let at = if now < live.len() {
            lazy.order().archive_start(now)
        } else {
            now
        };
        if at > lazy.order().archive_start(member) {
            chosen.load_at.push((member, at));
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
