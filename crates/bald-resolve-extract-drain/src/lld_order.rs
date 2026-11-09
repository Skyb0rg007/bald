//! Archive extraction in LLD input order.
use crate::serial_step;
use anyhow::Result;
use bald_resolve_extract_chosen::{Chosen, MemberSymbols};
use bald_resolve_extract_queue::ReadDefinition;
use bald_resolve_extract_queue::repeats::Repeats;
use bald_resolve_extract_queue::{Cause, QueueEntry};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_extract_waiting::Waiting;
use bald_resolve_lazy_table::{LazyTable, raise_definition_state};
type Bindings = rustc_hash::FxHashMap<usize, Binding>;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Binding {
    Unseen,
    DsoWeak,
    DsoStrong,
    RegularWeak,
    RegularStrong,
}
/// Drain the queue from `head` depth first, each reference when lld reads
/// it. `causes` name every reference's referrer.
#[inline(never)]
pub(crate) fn settle<'a, 'link, 'table, M, R, E>(
    (lazy, chosen, members, rename): (&'table LazyTable, &mut Chosen<'link>, &M, &R),
    (queue, causes, live, head): (&mut Vec<QueueEntry<'table>>, &mut Vec<Cause<'link>>, &mut [bool], &mut usize),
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
    let end = live.len();
    let reference_order = bald_resolve_extract_queue::order::ReferenceOrder::new(read_definitions);
    // The references queued so far, by when lld takes them up (sorted once:
    // there are many), and deferred references in stable per-input queues.
    // Only DSO demands need binding history; ordinary archive links allocate nothing.
    let mut regular_bindings: Bindings = read_definitions
        .iter()
        .filter(|event| event.reference)
        .map(|event| (std::ptr::from_ref(event.state) as usize, Binding::Unseen))
        .collect();
    // A repeat of a pending plain reference decides nothing (see `Repeats`),
    // unless a report reads its cause or a DSO's reference binds its name.
    let mut repeats = Repeats::new(chosen.lld_omit_member_causes, lazy.name_key_bound());
    let binds = |bindings: &Bindings, name: bald_resolve_lazy_table::EntryRef<'table>| {
        bindings.contains_key(&(std::ptr::from_ref(name.state(lazy)) as usize))
    };
    let mut read = Vec::with_capacity(queue.len() - *head);
    for (position, entry) in queue.iter_mut().enumerate().skip(*head) {
        // Option/glob roots were queued first, so the stable queue rank
        // puts script reads after them at the same end-of-input frontier.
        let referrer = if entry.late_expression {
            end
        } else if entry.early {
            0
        } else {
            match causes.get(position) {
                Some(&(_, WhyReferrer::File(file))) => file.index(),
                _ => end,
            }
        };
        let at = when(entry, referrer);
        let name = entry.entry;
        if !repeats.skip(entry, at, || binds(&regular_bindings, name)) {
            read.push((at, position));
        }
    }
    bald_resolve_extract_waiting::initial::sort(&mut read, end.saturating_add(1));
    let mut next_read = 0;
    let mut waiting = Waiting::new(live.len());
    *head = queue.len();
    let mut now = 0;
    let mut defined = 0;
    let mut stack = Vec::new();
    let mut eager_strong = rustc_hash::FxHashMap::<usize, usize>::default();
    if !regular_bindings.is_empty() {
        for (position, entry) in queue.iter().enumerate() {
            let key = std::ptr::from_ref(entry.entry.state(lazy)) as usize;
            if let Some(&(_, WhyReferrer::File(file))) = causes.get(position)
                && regular_bindings.contains_key(&key)
                && reference_order.get(file.index(), entry.entry.state(lazy)) == 0
            {
                eager_strong.entry(key).and_modify(|at| *at = (*at).min(file.index())).or_insert(file.index());
            }
        }
    }
    loop {
        let position = match stack.pop() {
            Some(position) => position,
            None => {
                // Reads visit the queue out of position order: fetch an
                // entry and its cause early, then, once cached, its state.
                if let Some(&(_, far)) = read.get(next_read + 32) {
                    bald_parallel_write::prefetch_read(&queue[far]);
                    if let Some(cause) = causes.get(far) {
                        bald_parallel_write::prefetch_read(cause);
                    }
                }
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
                    Some(&(_, WhyReferrer::File(file))) if file.index() == now => {
                        reference_order.get(now, queue[position].entry.state(lazy))
                    }
                    _ => 0,
                };
                // Native objects publish definitions first; shared libraries
                // publish them at their exact dynsym point, between references.
                while let Some(event) = read_definitions.get(defined)
                    && event.point() <= (now, symbol)
                {
                    if !event.reference {
                        raise_definition_state(event.state, event.value);
                    } else if let Some(binding) = regular_bindings.get_mut(&(std::ptr::from_ref(event.state) as usize))
                    {
                        // Shared declarations preserve their first binding;
                        // extracted regular references establish their own provenance.
                        if *binding == Binding::Unseen {
                            *binding = if event.value == bald_resolve_lazy_table::Definition::Weak {
                                Binding::DsoWeak
                            } else {
                                Binding::DsoStrong
                            };
                        }
                    }
                    defined += 1;
                }
                position
            }
        };
        if let Some(&(_, WhyReferrer::File(file))) = causes.get(position) {
            let entry = queue[position].entry;
            let dso = reference_order.get(file.index(), entry.state(lazy)) != 0;
            if dso
                && file.index() < lazy.order().archive_start(queue[position].target())
                && eager_strong.get(&(std::ptr::from_ref(entry.state(lazy)) as usize)).is_none_or(|at| *at > now)
                && matches!(
                    regular_bindings.get(&(std::ptr::from_ref(entry.state(lazy)) as usize)),
                    Some(Binding::DsoWeak | Binding::RegularWeak)
                )
            {
                continue;
            }
            if !dso && let Some(binding) = regular_bindings.get_mut(&(std::ptr::from_ref(entry.state(lazy)) as usize)) {
                *binding = Binding::RegularStrong;
            }
        }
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
        if !regular_bindings.is_empty()
            && let Some((symbols, _, resolved)) = members(member)
        {
            for (symbol, entry) in symbols.iter().zip(resolved) {
                if let Some(entry) = entry {
                    match symbol {
                        bald_input_types::LazySym::WeakUndef(_) => {
                            if let Some(binding) =
                                regular_bindings.get_mut(&(std::ptr::from_ref(entry.state(lazy)) as usize))
                                && *binding != Binding::RegularStrong
                            {
                                *binding = Binding::RegularWeak;
                            }
                        }
                        bald_input_types::LazySym::StrongUndef(_) => {
                            if let Some(binding) =
                                regular_bindings.get_mut(&(std::ptr::from_ref(entry.state(lazy)) as usize))
                            {
                                *binding = Binding::RegularStrong;
                            }
                        }
                        bald_input_types::LazySym::Def(_)
                        | bald_input_types::LazySym::StrongDef(_)
                        | bald_input_types::LazySym::Common(_) => {}
                    }
                }
            }
        }
        if let Some(frontiers) = &mut chosen.lld_frontiers {
            frontiers[member] = now;
        }
        let at = if now < live.len() { lazy.order().archive_start(now) } else { now };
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
                // Read after `now`, so when its provider is.
                at => {
                    let name = queue[position].entry;
                    if !repeats.skip(&mut queue[position], at, || binds(&regular_bindings, name)) {
                        waiting.push((at, position));
                    }
                }
            }
        }
        stack[first..].reverse();
        *head = queue.len();
    }
}
