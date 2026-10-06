//! The archive-extraction worklist drain.
//!
//! The drain pops queued undefined references in FIFO order and extracts the
//! member providing each one whose symbol is still undefined. Its result is
//! defined by that serial order: a reference is skipped when a member
//! extracted before it already defines the symbol. Large queues are drained
//! speculatively instead. Every entry of a segment is decided in parallel
//! against the state at its start; because definition states only rise and
//! members only become live, a skip stays a skip. The first entry whose
//! symbol an earlier claimed member of the same segment defines is the first
//! point where the serial drain could differ, so everything before it is
//! committed and the drain resumes there. The live set, `--why-extract`
//! records and extraction order are those of the serial drain.

use anyhow::Result;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::Cell;

use bald_input_types::{FileId, LazySym};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{EntryRef, raise_definition_state};

pub const NO_DEF: u8 = 0;
pub const WEAK_DEF: u8 = 1;
pub const COMMON_DEF: u8 = 2;
pub const REAL_DEF: u8 = 3;

/// Segments shorter than this are drained serially. Godot release queues
/// about 1,700 references at first and 20,000 in all: drained serially below
/// 4,096 they made the drain, which a wide pool waits on, 3 ms longer.
const SPECULATION_MIN: usize = 256;

pub type Cause<'link> = (&'link [u8], WhyReferrer);

/// A queued reference, already resolved to its extraction-table entry.
/// Names absent from the table can never extract a member and are not queued.
#[derive(Clone, Copy)]
pub struct QueueEntry<'table> {
    pub entry: EntryRef<'table>,
    pub upgrade_common: bool,
}

impl<'table> QueueEntry<'table> {
    pub fn new(entry: EntryRef<'table>, upgrade_common: bool) -> Self {
        Self {
            entry,
            upgrade_common,
        }
    }
}

/// A lazy member's symbols and their resolved table entries, in symbol order.
pub type MemberSymbols<'a, 'link, 'table> =
    (&'link [LazySym<'link>], &'a [Option<EntryRef<'table>>]);

/// The drain's mutable state. `causes` is kept in lockstep with `queue` only
/// when `want_why` is set.
pub struct DrainState<'s, 'link, 'table> {
    pub queue: &'s mut Vec<QueueEntry<'table>>,
    pub causes: &'s mut Vec<Cause<'link>>,
    pub live: &'s mut [bool],
    /// Run the parallel steps on the drain's own pool once set: the caller
    /// sets it when extractions start queueing work (member parsing) on the
    /// link pool. Until then a second pool only oversubscribes the cores.
    pub own_pool: &'s Cell<bool>,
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
    drain_with_threshold(
        members,
        rename,
        want_why,
        state,
        on_extract,
        SPECULATION_MIN,
    )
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
    let DrainState {
        queue,
        causes,
        live,
        own_pool,
    } = state;

    let mut head = 0usize;
    while head < queue.len() {
        let end = queue.len();
        // COMMON upgrades are decided serially: their state may still rise
        // into the value that extracts them.
        let segment_end = queue[head..end]
            .iter()
            .position(|entry| entry.upgrade_common)
            .map_or(end, |offset| head + offset);
        if segment_end - head < speculation_min.max(1) {
            let stop = segment_end.max(head + 1).min(end);
            while head < stop {
                serial_step(
                    members,
                    rename,
                    want_why,
                    queue,
                    causes,
                    live,
                    head,
                    &mut on_extract,
                )?;
                head += 1;
            }
            continue;
        }
        head = speculate(
            own_pool.get().then(drain_pool).flatten(),
            members,
            rename,
            want_why,
            queue,
            causes,
            live,
            head..segment_end,
            &mut on_extract,
        )?;
    }
    Ok(())
}

#[expect(clippy::too_many_arguments)]
fn serial_step<'a, 'link, 'table, M, R, E>(
    members: &M,
    rename: &R,
    want_why: bool,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    live: &mut [bool],
    position: usize,
    on_extract: &mut E,
) -> Result<()>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
    E: FnMut(usize, Option<Cause<'link>>),
{
    if let Some(ahead) = queue.get(position + 16) {
        ahead.entry.prefetch();
    }
    let entry = queue[position];
    let (state, any_member, real_member) = entry.entry.state_and_members();
    let member = if entry.upgrade_common {
        if state != COMMON_DEF {
            return Ok(());
        }
        real_member
    } else {
        if state != NO_DEF {
            return Ok(());
        }
        Some(any_member)
    };
    let Some(member) = member else {
        return Ok(());
    };
    let member = member.index();
    if live[member] {
        return Ok(());
    }
    live[member] = true;
    on_extract(member, causes.get(position).copied());
    if let Some(symbols) = members(member) {
        raise_definitions(symbols)?;
        let (entries, member_causes) = references(symbols, rename, want_why, member, live);
        queue.extend(entries);
        causes.extend(member_causes);
    }
    Ok(())
}

/// Raise every definition state a member contributes.
fn raise_definitions((symbols, resolved): MemberSymbols<'_, '_, '_>) -> Result<()> {
    for (index, (symbol, &entry)) in symbols.iter().zip(resolved).enumerate() {
        if let Some(Some(ahead)) = resolved.get(index + 8) {
            ahead.prefetch();
        }
        let state = match *symbol {
            LazySym::Common(_) => COMMON_DEF,
            LazySym::Def(_) => WEAK_DEF,
            LazySym::StrongDef(_) => REAL_DEF,
            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
        };
        let entry = entry.ok_or_else(missing_lazy_definition)?;
        raise_definition_state(entry.state(), state);
    }
    Ok(())
}

/// A member's queued references, in symbol order, after its definitions
/// were raised. Definition states only rise and members only become live,
/// so an entry the drain would already skip is never queued.
fn references<'link, 'table, R>(
    (symbols, resolved): MemberSymbols<'_, 'link, 'table>,
    rename: &R,
    want_why: bool,
    member: usize,
    live: &[bool],
) -> (Vec<QueueEntry<'table>>, Vec<Cause<'link>>)
where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    let referrer = WhyReferrer::File(FileId::from_usize_unchecked(member));
    let mut entries = Vec::new();
    let mut member_causes = Vec::new();
    for (symbol, &entry) in symbols.iter().zip(resolved) {
        match *symbol {
            LazySym::StrongUndef(name) => {
                let Some(entry) = entry else {
                    continue;
                };
                let (state, any_member, _) = entry.state_and_members();
                if state != NO_DEF || live[any_member.index()] {
                    continue;
                }
                entries.push(QueueEntry::new(entry, false));
                if want_why {
                    member_causes.push((rename(name).unwrap_or(name), referrer));
                }
            }
            LazySym::Common(name) => {
                // raise_definitions already proved the entry exists.
                if let Some(entry) = entry {
                    entries.push(QueueEntry::new(entry, true));
                    if want_why {
                        member_causes.push((name, referrer));
                    }
                }
            }
            LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::StrongDef(_) => {}
        }
    }
    (entries, member_causes)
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

/// Drain a prefix of `range` in parallel and return the next queue position.
#[expect(clippy::too_many_arguments)]
fn speculate<'a, 'link, 'table, M, R, E>(
    pool: Option<&rayon::ThreadPool>,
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
    let segment = &queue[range];
    let (claimed, commit) = {
        let live: &[bool] = live;
        on_drain_pool(pool, || plan_segment(members, segment, live))
    };
    let committed = &claimed[..claimed.partition_point(|&(offset, _)| offset < commit)];
    for &(offset, member) in committed {
        live[member] = true;
        on_extract(member, causes.get(head + offset).copied());
    }
    let live: &[bool] = live;
    let found = on_drain_pool(pool, || -> Result<Vec<_>> {
        let raised: Vec<Result<()>> = committed
            .par_iter()
            .map(|&(_, member)| members(member).map_or(Ok(()), raise_definitions))
            .collect();
        raised.into_iter().collect::<Result<()>>()?;
        Ok(committed
            .par_iter()
            .map(|&(_, member)| {
                members(member).map_or_else(Default::default, |symbols| {
                    references(symbols, rename, want_why, member, live)
                })
            })
            .collect())
    })?;
    append_runs(
        pool,
        queue,
        found.iter().map(|(entries, _)| entries.as_slice()),
    );
    append_runs(
        pool,
        causes,
        found
            .iter()
            .map(|(_, member_causes)| member_causes.as_slice()),
    );
    Ok(head + commit)
}

/// Append runs in order, copying them into their reserved ranges in
/// parallel. A segment can queue hundreds of thousands of references.
fn append_runs<'r, T: Copy + Send + Sync + 'r>(
    pool: Option<&rayon::ThreadPool>,
    out: &mut Vec<T>,
    runs: impl Iterator<Item = &'r [T]>,
) {
    let runs: Vec<&[T]> = runs.filter(|run| !run.is_empty()).collect();
    let total: usize = runs.iter().map(|run| run.len()).sum();
    if total < 1 << 14 {
        for run in runs {
            out.extend_from_slice(run);
        }
        return;
    }
    let start = out.len();
    out.reserve(total);
    let spare = &mut out.spare_capacity_mut()[..total];
    let mut pieces = Vec::with_capacity(runs.len());
    let mut rest = spare;
    for run in &runs {
        let (piece, tail) = rest.split_at_mut(run.len());
        pieces.push((piece, *run));
        rest = tail;
    }
    on_drain_pool(pool, || {
        pieces.into_par_iter().for_each(|(piece, run)| {
            for (slot, &value) in piece.iter_mut().zip(run) {
                slot.write(value);
            }
        });
    });
    // SAFETY: the pieces partition the first `total` spare slots, and every
    // slot of each piece was written from its equally long run.
    unsafe { out.set_len(start + total) };
}

/// Claimed (offset, member) pairs of a segment, and the offset of its first
/// reference the serial drain could decide differently.
fn plan_segment<'a, 'link, 'table, M>(
    members: &M,
    segment: &[QueueEntry<'table>],
    live: &[bool],
) -> (Vec<(usize, usize)>, usize)
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
{
    // Tentative extractions against the state at the segment start.
    let tentative: Vec<(usize, usize)> = segment
        .par_iter()
        .enumerate()
        .with_min_len(1024)
        .filter_map(|(offset, entry)| {
            let (state, any_member, _) = entry.entry.state_and_members();
            (state == NO_DEF && !live[any_member.index()]).then_some((offset, any_member.index()))
        })
        .collect();
    // The first reference to each member claims it; later ones see it live.
    let mut seen = FxHashSet::default();
    let claimed: Vec<(usize, usize)> = tentative
        .into_iter()
        .filter(|&(_, member)| seen.insert(member))
        .collect();
    let claim_of: FxHashMap<usize, usize> = claimed
        .iter()
        .map(|&(offset, _)| (segment[offset].entry.key(), offset))
        .collect();
    // The first claimed reference whose symbol an earlier claimed member
    // defines: the serial drain would skip it.
    let conflict = claimed
        .par_iter()
        .filter_map(|&(offset, member)| {
            let (symbols, resolved) = members(member)?;
            symbols
                .iter()
                .zip(resolved)
                .filter(|(symbol, _)| {
                    matches!(
                        symbol,
                        LazySym::Common(_) | LazySym::Def(_) | LazySym::StrongDef(_)
                    )
                })
                .filter_map(|(_, entry)| claim_of.get(&(*entry)?.key()).copied())
                .filter(|&claim| claim > offset)
                .min()
        })
        .min();
    let commit = conflict.unwrap_or(segment.len());
    (claimed, commit)
}

#[cold]
#[inline(never)]
fn missing_lazy_definition() -> anyhow::Error {
    bald_error::internal("lazy definition is missing from its extraction table")
}
