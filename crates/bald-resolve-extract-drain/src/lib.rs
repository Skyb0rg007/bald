//! Archive extraction in GNU scan order or LLD input order.
//! Speculation preserves the serial live set, extraction order and causes;
//! competing providers trigger an ordered replay through `Chosen`.
use anyhow::Result;
use bald_input_types::LazySym;
use bald_resolve_extract_chosen::{Chosen, MemberSymbols, later_provider, provides};
use bald_resolve_extract_members::symbols::{append_references, raise_and_record_definitions, raise_definitions};
use bald_resolve_extract_queue::{Cause, QueueEntry, ReadDefinition};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_extract_waiting::scan::Waiting;
use bald_resolve_lazy_buffers::seen::DefinitionSet;
use bald_resolve_lazy_providers::MemberIndex;
use bald_resolve_lazy_table::Definition;
use bald_resolve_lazy_table::LazyTable;
use bald_resolve_scan_order::Visit;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::Cell;
use std::collections::BTreeSet;
mod lld_order;
/// Serial threshold tuned on Godot release archive queues.
const SPECULATION_MIN: usize = 256;
/// Drain state; `causes` tracks `queue` when `want_why` is set.
pub struct DrainState<'s, 'link, 'table> {
    pub lazy: &'table LazyTable,
    pub queue: &'s mut Vec<QueueEntry<'table>>,
    pub causes: &'s mut Vec<Cause<'link>>,
    pub live: &'s mut [bool],
    pub chosen: &'s mut Chosen<'link>,
    /// Use a separate pool once member parsing occupies the link pool.
    pub own_pool: &'s Cell<bool>,
    /// LLD definition events, ordered by the point where each input is read.
    pub read_definitions: &'s [ReadDefinition<'table>],
}
/// Drain the queue. `members(index)` returns a lazy member's symbols (None
/// for anything that is not a lazy summary); `on_extract(member, cause)`
/// runs on this thread, in serial extraction order, for every member made
/// live, with the cause of the extracting reference when `want_why` is set.
pub fn drain<'a, 'link, 'table, M, R, E>(
    members: &M,
    rename: &R,
    want_why: bool,
    state: DrainState<'_, 'link, 'table>,
    on_extract: E,
) -> Result<()>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    E: FnMut(usize, Option<Cause<'link>>),
{
    drain_with_threshold(members, rename, want_why, state, on_extract, SPECULATION_MIN)
}
/// `drain` with an explicit speculation threshold, for equivalence tests.
#[doc(hidden)]
pub fn drain_with_threshold<'a, 'link, 'table, M, R, E>(
    members: &M,
    rename: &R,
    want_why: bool,
    state: DrainState<'_, 'link, 'table>,
    mut on_extract: E,
    speculation_min: usize,
) -> Result<()>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    E: FnMut(usize, Option<Cause<'link>>),
{
    let DrainState { lazy, queue, causes, live, chosen, own_pool, read_definitions } = state;
    // lld decides every reference when it reads it.
    let late =
        if chosen.lld_order() { Vec::new() } else { take_late_references(queue, causes, want_why, chosen.in_order()) };
    chosen.start_drain(queue.len());
    let mut head = 0usize;
    settle(
        lazy,
        chosen,
        members,
        rename,
        want_why,
        queue,
        causes,
        live,
        (own_pool, read_definitions),
        &mut head,
        &mut on_extract,
        speculation_min,
    )?;
    // Each late reference is decided once everything read before it has
    // settled, and what it extracts settles before the next one.
    for (entry, cause) in late {
        if chosen.needs_restart() {
            break;
        }
        if entry.settled(lazy) && entry.in_group {
            // What defines the name may come after the group, where GNU
            // ld's next pass over it extracts the member first.
            chosen.contest();
        }
        if entry.settled(lazy) || live[entry.target()] {
            continue;
        }
        queue.push(entry);
        causes.extend(cause);
        settle(
            lazy,
            chosen,
            members,
            rename,
            want_why,
            queue,
            causes,
            live,
            (own_pool, read_definitions),
            &mut head,
            &mut on_extract,
            speculation_min,
        )?;
    }
    if !chosen.needs_restart() {
        chosen.settle_unproved((lazy, members), queue, live);
    }
    Ok(())
}
/// Take the references read after their symbol's first provider out of the
/// queue, in order, with their causes. Draining in GNU ld's scan order, a
/// reference whose provider's group is scanned again waits for that visit
/// in the queue instead.
fn take_late_references<'link, 'table>(
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    want_why: bool,
    in_order: bool,
) -> Vec<(QueueEntry<'table>, Option<Cause<'link>>)> {
    let is_late = |entry: &QueueEntry<'_>| entry.after_provider && !(in_order && entry.in_group);
    if !queue.iter().any(is_late) {
        return Vec::new();
    }
    let mut late = Vec::new();
    let mut kept = 0;
    for index in 0..queue.len() {
        let entry = queue[index];
        let cause = want_why.then(|| causes[index]);
        if is_late(&entry) {
            late.push((entry, cause));
        } else {
            queue[kept] = entry;
            if let Some(cause) = cause {
                causes[kept] = cause;
            }
            kept += 1;
        }
    }
    queue.truncate(kept);
    causes.truncate(if want_why { kept } else { causes.len() });
    late
}
/// Drain the queue from `head` until nothing more is queued.
#[expect(clippy::too_many_arguments)]
fn settle<'a, 'link, 'table, M, R, E>(
    lazy: &'table LazyTable,
    chosen: &mut Chosen<'link>,
    members: &M,
    rename: &R,
    want_why: bool,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    live: &mut [bool],
    (own_pool, read_definitions): (&Cell<bool>, &[ReadDefinition<'table>]),
    head: &mut usize,
    on_extract: &mut E,
    speculation_min: usize,
) -> Result<()>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    E: FnMut(usize, Option<Cause<'link>>),
{
    if chosen.in_order() {
        return settle_in_scan_order(
            lazy,
            chosen,
            members,
            rename,
            queue,
            causes,
            live,
            head,
            read_definitions,
            on_extract,
        );
    }
    if chosen.lld_order() {
        return lld_order::settle(
            (lazy, chosen, members, rename),
            (queue, causes, live, head),
            read_definitions,
            on_extract,
        );
    }
    while *head < queue.len() && !chosen.needs_restart() {
        let end = queue.len();
        // COMMON upgrades are decided serially: their state may still rise
        // into the value that extracts them.
        let segment_end =
            queue[*head..end].iter().position(|entry| entry.upgrade_common).map_or(end, |offset| *head + offset);
        let serial_reasons = want_why
            && !chosen.causal_only
            && bald_resolve_extract_chosen::reasons::needs_serial(lazy, members, &queue[*head..segment_end], live);
        if segment_end - *head < speculation_min.max(1) || serial_reasons {
            let stop = segment_end.max(*head + 1).min(end);
            while *head < stop && !chosen.needs_restart() {
                serial_step::<false, _, _, _>(
                    lazy, chosen, members, rename, want_why, queue, causes, live, *head, on_extract, None,
                )?;
                *head += 1;
            }
            continue;
        }
        *head = speculate(
            own_pool.get().then(drain_pool).flatten(),
            lazy,
            chosen,
            members,
            rename,
            want_why,
            queue,
            causes,
            live,
            *head..segment_end,
            on_extract,
        )?;
    }
    Ok(())
}
/// Drain serially in GNU ld's archive-map order, with referrers in `causes`.
/// Each reference waits for the next visit to its provider's archive.
/// Visits sweep members in order until no extraction occurs. A backward
/// reference waits for the next sweep unless a later member also provides
/// it. Names already defined when the map passes them stay skipped, even
/// if a later COMMON would otherwise upgrade them.
#[expect(clippy::too_many_arguments)]
#[cold]
#[inline(never)]
fn settle_in_scan_order<'a, 'link, 'table, M, R, E>(
    lazy: &'table LazyTable,
    chosen: &mut Chosen<'link>,
    members: &M,
    rename: &R,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    live: &mut [bool],
    head: &mut usize,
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
    let order = lazy.order();
    let mut pending = Waiting::default();
    // The visits of references whose member is already live: popping one
    // only advances the script walk and group passes, so only its visit is
    // kept, and it is passed over in order before the next popped reference.
    let mut passed = BTreeSet::new();
    // The last input at each group rank, for members a later visit loads.
    let mut last_at: Option<FxHashMap<u32, usize>> = None;
    for (position, entry) in queue.iter().enumerate().skip(*head) {
        let from = causes.get(position).and_then(|cause| chosen.map_walk.script_source(lazy, cause.0)).unwrap_or_else(
            || match (causes.get(position), chosen.visits()) {
                (Some(&(_, WhyReferrer::File(file))), Some(visits)) => visits[file.index()],
                _ => Visit::default(),
            },
        );
        let target = entry.target();
        wait(&mut pending, &mut passed, live, (order.next_visit(target, from), 0), target, position);
    }
    *head = queue.len();
    // The names the members extracted in the current visit define, as
    // commons too (that another member provides too: a reference to any
    // other is to them).
    let mut defined = (Visit::default(), DefinitionSet::new(lazy.name_key_bound(), lazy.is_partitioned()));
    while let Some((visit, sweep, position)) = pending.pop() {
        pass_over(lazy, chosen, &mut passed, visit.sweep_key(sweep));
        let script_growth = chosen.map_walk.script_visit(lazy, visit);
        if !chosen.group_passes.allows(visit) && !script_growth {
            continue;
        }
        if live[queue[position].target()] {
            pending.discard_current(queue[position].target());
            continue;
        }
        chosen.map_walk.advance(lazy, members, (visit, sweep, queue[position].target()), read_definitions);
        if !chosen.map_walk.script_allows(lazy, &queue[position], causes.get(position).map(|cause| cause.0)) {
            continue;
        }
        if defined.0 != visit {
            defined.0 = visit;
            defined.1.clear();
        }
        let entry = queue[position];
        let (key, archive) = (entry.entry.key(), order.archive_start(entry.target()));
        if entry.upgrade_common && chosen.map_walk.skipped(key, entry.target()) {
            if order.grouped(entry.target())
                && chosen.group_passes.active()
                && entry.definition_state(lazy) == Definition::Common
            {
                pending.push((visit.next_group_pass(), 0), entry.target(), position);
            }
            continue;
        }
        if entry.upgrade_common && chosen.strong_before(order, entry.entry, visit) {
            continue;
        }
        if !entry.upgrade_common
            && (defined.1.contains(key) || (entry.entry.dup() && chosen.walked.contains(&(key, archive))))
        {
            continue;
        }
        chosen.visit = visit;
        let extracted = serial_step::<false, _, _, _>(
            lazy,
            chosen,
            members,
            rename,
            true,
            queue,
            causes,
            live,
            position,
            on_extract,
            Some(&mut defined.1),
        )?;
        let Some(extracted) = extracted else {
            continue;
        };
        if let Some(visits) = chosen.visits_mut() {
            visits[extracted] = visit;
        }
        if visit > order.read(extracted) {
            let last = last_at.get_or_insert_with(|| {
                (0..order.inputs()).map(|input| (order.read(input).group_pass().0, input)).collect()
            });
            let at = last.get(&visit.group_pass().0).copied().unwrap_or(extracted);
            chosen.load_at.push((extracted, at));
        }
        if let Some((symbols, metadata, entries)) = members(extracted) {
            chosen.map_walk.extracted(extracted, visit, symbols, metadata, entries);
            chosen.group_passes.extracted(lazy, (extracted, visit), symbols, metadata, entries, rename);
        }
        for (position, entry) in queue.iter_mut().enumerate().skip(*head) {
            let target = entry.target();
            let (next, mut next_sweep) = order.next_sweep(target, (visit, sweep), extracted);
            if next == visit
                && target < extracted
                && entry.entry.dup()
                && let Some(later) = later_provider(members, order, entry, extracted)
            {
                entry.member = MemberIndex::new(later);
                entry.blocked = order.blocks(later, extracted);
                next_sweep = sweep;
            }
            wait(&mut pending, &mut passed, live, (next, next_sweep), entry.target(), position);
        }
        *head = queue.len();
    }
    pass_over(lazy, chosen, &mut passed, u128::MAX);
    Ok(())
}
/// Queue a reference, or only its visit when its member is already live:
/// such a reference is passed over whenever it is popped.
#[inline]
fn wait(
    pending: &mut Waiting,
    passed: &mut BTreeSet<u128>,
    live: &[bool],
    (visit, sweep): (Visit, u32),
    target: usize,
    position: usize,
) {
    if live[target] {
        passed.insert(visit.sweep_key(sweep));
    } else {
        pending.push((visit, sweep), target, position);
    }
}
/// Pass over the live references' visits up to `until`, in order, as
/// popping them would: each only advances the script walk and group passes,
/// which repeat nothing for a visit seen again.
#[inline]
fn pass_over(lazy: &LazyTable, chosen: &mut Chosen<'_>, passed: &mut BTreeSet<u128>, until: u128) {
    while let Some(&key) = passed.first()
        && key <= until
    {
        passed.pop_first();
        let (visit, _) = Visit::from_sweep_key(key);
        chosen.map_walk.script_visit(lazy, visit);
        chosen.group_passes.allows(visit);
    }
}
/// Decide the reference at `position`, and return the member it extracts.
#[expect(clippy::too_many_arguments)]
pub(crate) fn serial_step<'a, 'link, 'table, const LLD: bool, M, R, E>(
    lazy: &'table LazyTable,
    chosen: &mut Chosen<'link>,
    members: &M,
    rename: &R,
    want_why: bool,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    live: &mut [bool],
    position: usize,
    on_extract: &mut E,
    record_definitions: Option<&mut DefinitionSet>,
) -> Result<Option<usize>>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
    E: FnMut(usize, Option<Cause<'link>>),
{
    let none = Ok(None);
    // GNU's scan pops queue positions in order; lld's walk does not, and
    // its own read order prefetches ahead.
    if !LLD && let Some(ahead) = queue.get(position + 16) {
        ahead.entry.prefetch(lazy);
    }
    let entry = queue[position];
    // A plain reference was queued while its symbol had no definition; one
    // raised since does not stop it from extracting its provider, unless
    // the reference was read after that provider's archive.
    let member = if entry.upgrade_common {
        if !lazy.order().upgrades_commons() {
            return none;
        }
        if chosen.strong_before(lazy.order(), entry.entry, lazy.order().read(entry.target())) {
            return none;
        }
        if entry.definition_state(lazy) != Definition::Common {
            // A member another upgrade took defines the name: GNU ld's scan
            // may reach this one's archive first.
            if entry.member.is_some_and(|m| !live[m.index()]) {
                chosen.contest();
            }
            return none;
        }
        entry.member
    } else if entry.settled(lazy) {
        return none;
    } else {
        entry.member
    };
    let Some(member) = member else {
        return none;
    };
    let member = member.index();
    // Draining in lld's order, a name defined since settles the reference:
    // no provider needs a claim.
    let claims = !LLD;
    if live[member] || (claims && !chosen.admits(lazy, &entry, member)) {
        return none;
    }
    live[member] = true;
    if let Some(triggers) = &mut chosen.triggers {
        triggers.push((member, entry.entry.key()));
    }
    if !LLD {
        chosen.note_lld_pick(lazy, &entry, member);
    }
    let cause = chosen.extraction_cause(lazy, member, members, (queue, causes), position);
    on_extract(member, cause);
    if let Some(symbols) = members(member) {
        if claims {
            chosen.note_lld_definitions(member, symbols);
            if record_definitions.is_none() {
                chosen.claim_names(lazy, &entry, member, Chosen::multi_names(lazy, symbols));
            }
        }
        if !LLD {
            if let Some(recorded) = record_definitions {
                let order = lazy.order();
                let archive = order.archive_start(member);
                let claim = chosen.ordered_claim(lazy, &entry, member);
                raise_and_record_definitions(lazy, symbols, |definition, state| {
                    let key = definition.key();
                    let duplicate = definition.dup();
                    if definition.multi() || (duplicate && state == Definition::Weak) {
                        chosen.claim_ordered_name(order, member, key, claim);
                    }
                    recorded.insert(key);
                    if duplicate {
                        chosen.walked.insert((key, archive));
                    }
                })?;
            } else {
                raise_definitions(lazy, symbols)?;
            }
        }
        if !LLD {
            chosen.shared_commons.selected((member, chosen.visit), symbols.0, symbols.1, symbols.2);
        }
        append_references::<LLD, _>(lazy, chosen, symbols, rename, want_why, member, live, queue, causes)?;
    }
    Ok(Some(member))
}
/// Workers for the drain's parallel steps. The link pool is busy parsing
/// the members the drain extracts, and its workers steal those older tasks
/// before the drain's own splits; the drain is the critical path.
fn drain_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(rayon::current_num_threads().clamp(2, 8))
            .thread_name(|index| format!("bald-drain-{index}"))
            .build()
            .ok()
    })
    .as_ref()
}
fn on_drain_pool<R: Send>(pool: Option<&rayon::ThreadPool>, work: impl FnOnce() -> R + Send) -> R {
    match pool {
        Some(pool) => pool.install(work),
        None => work(),
    }
}
/// Drain `range` in parallel and return the next queue position.
#[expect(clippy::too_many_arguments)]
fn speculate<'a, 'link, 'table, M, R, E>(
    pool: Option<&rayon::ThreadPool>,
    lazy: &'table LazyTable,
    chosen: &mut Chosen<'link>,
    members: &M,
    rename: &R,
    want_why: bool,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    live: &mut [bool],
    range: std::ops::Range<usize>,
    on_extract: &mut E,
) -> Result<usize>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    E: FnMut(usize, Option<Cause<'link>>),
{
    let head = range.start;
    let end = range.end;
    let segment = &queue[range];
    let claimed = {
        let live: &[bool] = live;
        on_drain_pool(pool, || claim_segment(segment, live, (chosen, lazy), members))
    };
    for &(offset, member) in &claimed {
        live[member] = true;
        if let Some(symbols) = members(member) {
            chosen.shared_commons.selected((member, chosen.visit), symbols.0, symbols.1, symbols.2);
        }
        let cause = chosen.extraction_cause(lazy, member, members, (queue, causes), head + offset);
        on_extract(member, cause);
    }
    let live: &[bool] = live;
    let chosen: &Chosen = chosen;
    let found = on_drain_pool(pool, || -> Result<Vec<_>> {
        // References are found before any claimed member's definitions are
        // raised, so each sees the state at the segment start.
        let mut found: Vec<_> = claimed
            .par_iter()
            .map(|&(_, member)| {
                let (mut entries, mut causes) = (Vec::new(), Vec::new());
                if let Some(symbols) = members(member) {
                    append_references::<false, _>(
                        lazy,
                        chosen,
                        symbols,
                        rename,
                        want_why,
                        member,
                        live,
                        &mut entries,
                        &mut causes,
                    )?;
                }
                Ok((entries, causes))
            })
            .collect::<Result<_>>()?;
        let raised: Vec<Result<()>> = claimed
            .par_iter()
            .map(|&(_, member)| {
                members(member).map_or(Ok(()), |symbols| {
                    chosen.note_lld_definitions(member, symbols);
                    raise_definitions(lazy, symbols)
                })
            })
            .collect();
        raised.into_iter().collect::<Result<()>>()?;
        let tables = (lazy, chosen, live);
        drop_defined_earlier(members, tables, &claimed, &mut found, want_why);
        Ok(found)
    })?;
    bald_parallel_write::append_runs(pool, queue, found.iter().map(|(entries, _)| entries.as_slice()));
    bald_parallel_write::append_runs(pool, causes, found.iter().map(|(_, member_causes)| member_causes.as_slice()));
    Ok(end)
}
/// Claimed (offset, member) pairs of a segment: the first reference to
/// each member that is not live extracts it, as in the serial drain, unless
/// a reference before it took another provider of the name. A reference
/// read after the provider's archive is queued alone, once everything
/// before it has settled, and claims nothing once its symbol is defined.
fn claim_segment<'a, 'link, 'table, M>(
    segment: &[QueueEntry<'table>],
    live: &[bool],
    (chosen, lazy): (&mut Chosen, &LazyTable),
    members: &M,
) -> Vec<(usize, usize)>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
{
    let order = lazy.order();
    let tentative: Vec<(usize, usize)> = segment
        .par_iter()
        .enumerate()
        .with_min_len(1024)
        .filter_map(|(offset, entry)| {
            let member = entry.target();
            (!entry.settled(lazy) && !live[member]).then_some((offset, member))
        })
        .collect();
    // Each candidate member's names more than one archive provides, found
    // in parallel; the claims themselves follow segment order.
    let mut slots = FxHashMap::default();
    let mut candidates = Vec::new();
    for &(_, member) in &tentative {
        slots.entry(member).or_insert_with(|| {
            candidates.push(member);
            candidates.len() - 1
        });
    }
    let names: Vec<Vec<(usize, u8)>> = candidates
        .par_iter()
        .with_min_len(64)
        .map(|&member| members(member).map_or_else(Vec::new, |s| Chosen::multi_names(lazy, s).collect()))
        .collect();
    let mut taken = vec![false; candidates.len()];
    tentative
        .into_iter()
        .filter(|&(offset, member)| {
            let slot = slots[&member];
            if taken[slot] || !chosen.admits(lazy, &segment[offset], member) {
                return false;
            }
            // `admits` sees no definition a member claimed before raised.
            if segment[offset].entry.dup()
                && (candidates.iter().zip(&taken))
                    .any(|(&other, &taken)| taken && provides(members, other, &segment[offset]))
            {
                chosen.note_redefined(order, member);
            }
            taken[slot] = true;
            chosen.note_lld_pick(lazy, &segment[offset], member);
            chosen.claim_names(lazy, &segment[offset], member, names[slot].iter().copied());
            true
        })
        .collect()
}
/// Drop each claimed member's references to symbols that it, or a member
/// claimed before it, defines: the serial drain raises those definitions
/// before it scans the reference. `found` is in claim order, and only
/// symbols whose state rose in this segment can be affected. A dropped
/// reference to a name more than one archive provides is noted, as the
/// serial drain notes it once defined.
fn drop_defined_earlier<'a, 'link, 'table, M>(
    members: &M,
    (lazy, chosen, live): (&LazyTable, &Chosen, &[bool]),
    claimed: &[(usize, usize)],
    found: &mut [(Vec<QueueEntry<'table>>, Vec<Cause<'link>>)],
    want_why: bool,
) where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
{
    let risen: FxHashSet<usize> = found
        .par_iter()
        .flat_map_iter(|(entries, _)| {
            entries
                .iter()
                .filter(|entry| entry.definition_state(lazy) != Definition::None)
                .map(|entry| entry.entry.key())
        })
        .collect();
    if risen.is_empty() {
        return;
    }
    let first_definer: FxHashMap<usize, usize> = claimed
        .par_iter()
        .enumerate()
        .fold(FxHashMap::default, |mut first, (position, &(_, member))| {
            let Some((symbols, _, resolved)) = members(member) else {
                return first;
            };
            for (symbol, entry) in symbols.iter().zip(resolved) {
                if !matches!(symbol, LazySym::Common(_) | LazySym::Def(_) | LazySym::StrongDef(_)) {
                    continue;
                }
                if let Some(entry) = entry
                    && risen.contains(&entry.key())
                {
                    first
                        .entry(entry.key())
                        .and_modify(|earliest: &mut usize| *earliest = (*earliest).min(position))
                        .or_insert(position);
                }
            }
            first
        })
        .reduce(FxHashMap::default, |mut left, right| {
            for (key, position) in right {
                left.entry(key).and_modify(|earliest| *earliest = (*earliest).min(position)).or_insert(position);
            }
            left
        });
    found.par_iter_mut().enumerate().for_each(|(position, (entries, member_causes))| {
        let kept = |entry: &QueueEntry<'_>| {
            let kept = (first_definer.get(&entry.entry.key())).is_none_or(|&definer| definer > position);
            if !kept && entry.entry.multi() {
                chosen.note_defined(lazy, entry.entry, claimed[position].1);
            }
            if !kept && entry.entry.dup() && !live[entry.target()] {
                chosen.contest();
            }
            kept
        };
        if want_why {
            let mut index = 0;
            member_causes.retain(|_| {
                index += 1;
                kept(&entries[index - 1])
            });
        }
        entries.retain(kept);
    });
}
