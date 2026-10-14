//! The archive-extraction worklist drain.
//!
//! The drain pops queued undefined references in FIFO order. A reference is
//! queued only while its symbol has no definition, and it extracts the first
//! member providing the symbol unless that member is already live, even when
//! a member extracted after the reference was queued defines the symbol
//! since. GNU ld and lld behave this way: an earlier archive's strong
//! definition beats a weak one, or collides with a strong one, that another
//! reference pulled in from a later archive. An input read after the
//! provider's archive is the exception: GNU ld has passed the archive, and
//! in lld the definition is already there, so its reference extracts nothing
//! once the symbol is defined. Its result is defined by that serial order.
//! Large queues are drained speculatively instead: whether a reference
//! extracts depends only on which members are live (and, for one read after
//! the provider, which earlier claims define its symbol), so a segment's
//! first reference to each member that is not live claims it, exactly as
//! serially. The claimed members' references are found against the state
//! at the segment start, and those that a member claimed no later in the
//! segment defines are dropped, as the serial drain never queues them. The
//! live set, `--why-extract` records and extraction order are those of the
//! serial drain.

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
    /// An input read after the symbol's first archive provider made this
    /// plain reference: a definition raised since it was queued settles it.
    pub after_provider: bool,
}

impl<'table> QueueEntry<'table> {
    pub fn new(entry: EntryRef<'table>, upgrade_common: bool) -> Self {
        Self {
            entry,
            upgrade_common,
            after_provider: false,
        }
    }

    /// A plain reference from the eager input at position `file`.
    #[inline]
    pub fn reference_from(entry: EntryRef<'table>, file: usize) -> Self {
        Self {
            entry,
            upgrade_common: false,
            after_provider: file > entry.as_match().member.index(),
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
    // A plain reference was queued while its symbol had no definition; one
    // raised since does not stop it from extracting the first provider,
    // unless the reference was read after that provider's archive.
    let member = if entry.upgrade_common {
        if state != COMMON_DEF {
            return Ok(());
        }
        real_member
    } else if entry.after_provider && state != NO_DEF {
        return Ok(());
    } else {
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

/// Drain `range` in parallel and return the next queue position.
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
    let end = range.end;
    let segment = &queue[range];
    let claimed = {
        let live: &[bool] = live;
        on_drain_pool(pool, || claim_segment(members, segment, live))
    };
    for &(offset, member) in &claimed {
        live[member] = true;
        on_extract(member, causes.get(head + offset).copied());
    }
    let live: &[bool] = live;
    let found = on_drain_pool(pool, || -> Result<Vec<_>> {
        // References are found before any claimed member's definitions are
        // raised, so each sees the state at the segment start.
        let mut found: Vec<_> = claimed
            .par_iter()
            .map(|&(_, member)| {
                members(member).map_or_else(Default::default, |symbols| {
                    references(symbols, rename, want_why, member, live)
                })
            })
            .collect();
        let raised: Vec<Result<()>> = claimed
            .par_iter()
            .map(|&(_, member)| members(member).map_or(Ok(()), raise_definitions))
            .collect();
        raised.into_iter().collect::<Result<()>>()?;
        drop_defined_earlier(members, &claimed, &mut found, want_why);
        Ok(found)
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
    Ok(end)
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

/// Claimed (offset, member) pairs of a segment: the first reference to
/// each member that is not live extracts it, as in the serial drain. One
/// read after the provider's archive claims nothing once its symbol is
/// defined, including by a member claimed earlier in the segment.
fn claim_segment<'a, 'link, 'table, M>(
    members: &M,
    segment: &[QueueEntry<'table>],
    live: &[bool],
) -> Vec<(usize, usize)>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
{
    let tentative: Vec<(usize, usize)> = segment
        .par_iter()
        .enumerate()
        .with_min_len(1024)
        .filter_map(|(offset, entry)| {
            let (state, any_member, _) = entry.entry.state_and_members();
            let settled = entry.after_provider && state != NO_DEF;
            (!settled && !live[any_member.index()]).then_some((offset, any_member.index()))
        })
        .collect();
    let mut seen = FxHashSet::default();
    let late: FxHashSet<usize> = tentative
        .iter()
        .map(|&(offset, _)| &segment[offset])
        .filter(|entry| entry.after_provider)
        .map(|entry| entry.entry.key())
        .collect();
    if late.is_empty() {
        return tentative
            .into_iter()
            .filter(|&(_, member)| seen.insert(member))
            .collect();
    }
    // Which of those symbols each candidate defines, for the serial walk.
    let candidates: Vec<usize> = tentative
        .iter()
        .map(|&(_, member)| member)
        .filter(|&member| seen.insert(member))
        .collect();
    let defines: FxHashMap<usize, Vec<usize>> = candidates
        .par_iter()
        .filter_map(|&member| {
            let (symbols, resolved) = members(member)?;
            let keys: Vec<usize> = symbols
                .iter()
                .zip(resolved)
                .filter(|(symbol, _)| {
                    matches!(
                        symbol,
                        LazySym::Common(_) | LazySym::Def(_) | LazySym::StrongDef(_)
                    )
                })
                .filter_map(|(_, entry)| entry.map(EntryRef::key))
                .filter(|key| late.contains(key))
                .collect();
            (!keys.is_empty()).then_some((member, keys))
        })
        .collect();
    seen.clear();
    let mut raised = FxHashSet::default();
    let mut claimed = Vec::new();
    for (offset, member) in tentative {
        let entry = &segment[offset];
        if seen.contains(&member) || (entry.after_provider && raised.contains(&entry.entry.key())) {
            continue;
        }
        seen.insert(member);
        claimed.push((offset, member));
        if let Some(keys) = defines.get(&member) {
            raised.extend(keys.iter().copied());
        }
    }
    claimed
}

/// Drop each claimed member's references to symbols that it, or a member
/// claimed before it, defines: the serial drain raises those definitions
/// before it scans the reference. `found` is in claim order, and only
/// symbols whose state rose in this segment can be affected.
fn drop_defined_earlier<'a, 'link, 'table, M>(
    members: &M,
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
                .filter(|entry| entry.entry.state_and_members().0 != NO_DEF)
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
            let Some((symbols, resolved)) = members(member) else {
                return first;
            };
            for (symbol, entry) in symbols.iter().zip(resolved) {
                if !matches!(
                    symbol,
                    LazySym::Common(_) | LazySym::Def(_) | LazySym::StrongDef(_)
                ) {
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
                left.entry(key)
                    .and_modify(|earliest| *earliest = (*earliest).min(position))
                    .or_insert(position);
            }
            left
        });
    found
        .par_iter_mut()
        .enumerate()
        .for_each(|(position, (entries, member_causes))| {
            let kept = |entry: &QueueEntry<'_>| {
                first_definer
                    .get(&entry.entry.key())
                    .is_none_or(|&definer| definer > position)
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

#[cold]
#[inline(never)]
fn missing_lazy_definition() -> anyhow::Error {
    bald_error::internal("lazy definition is missing from its extraction table")
}
