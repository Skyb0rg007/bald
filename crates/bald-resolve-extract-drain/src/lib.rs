//! The archive-extraction worklist drain.
//!
//! The drain pops queued undefined references in FIFO order. A reference is
//! queued only while its symbol has no definition, and it extracts the member
//! `LazyTable::pick` chose for it (the provider GNU ld's scan reaches first
//! from the reference) unless that member is already live, even when
//! a member extracted after the reference was queued defines the symbol
//! since. GNU ld and lld behave this way: an earlier archive's strong
//! definition beats a weak one, or collides with a strong one, that another
//! reference pulled in from a later archive. An input read after the
//! provider's archive is the exception: GNU ld has passed the archive and
//! scanned it to completion before reading the input, so its reference
//! extracts nothing once the symbol is defined. Such late references are
//! held back until everything queued before them has settled, member chains
//! included, and each one's own extractions settle before the next is
//! decided. The result is defined by that serial order.
//! References to a name more than one archive provides can pick different
//! providers; the first one to extract its pick takes the name, and every
//! other such name the member defines, and the rest extract nothing: GNU
//! ld's serial scan extracts one provider, after which the names it
//! defines are defined.
//! Large queues are drained speculatively instead: whether a reference
//! extracts depends only on which members are live, so a segment's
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

use bald_input_types::{FileId, GsymMeta, LazySym};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{EntryRef, LazyTable, MemberIndex, raise_definition_state};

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
    /// The member the reference extracts; for a common, the member whose
    /// real definition upgrades it, if there is one.
    pub member: Option<MemberIndex>,
    pub upgrade_common: bool,
    /// An input read after the archive of `member` made this
    /// plain reference: a definition raised since it was queued settles it.
    pub after_provider: bool,
    /// A hidden, internal or protected reference: only a regular input's
    /// definition settles it.
    pub local: bool,
}

impl<'table> QueueEntry<'table> {
    pub fn new(entry: EntryRef<'table>, upgrade_common: bool) -> Self {
        let (_, any_member, real_member) = entry.state_and_members();
        Self {
            entry,
            member: if upgrade_common {
                real_member
            } else {
                Some(any_member)
            },
            upgrade_common,
            after_provider: false,
            local: false,
        }
    }

    /// A plain reference extracting `member`, as `LazyTable::pick` chose.
    #[inline]
    pub fn picked(entry: EntryRef<'table>, member: MemberIndex) -> Self {
        Self {
            entry,
            member: Some(member),
            upgrade_common: false,
            after_provider: false,
            local: false,
        }
    }

    /// A plain reference from the eager input at position `file`.
    #[inline]
    pub fn reference_from(lazy: &LazyTable, entry: EntryRef<'table>, file: usize) -> Self {
        let member = lazy.pick(entry, file);
        Self {
            after_provider: file > member.index(),
            ..Self::picked(entry, member)
        }
    }

    /// The member a plain reference extracts.
    #[inline]
    pub fn target(&self) -> usize {
        self.member
            .unwrap_or_else(|| self.entry.as_match().member)
            .index()
    }

    /// Whether a reference read after its provider's archive needs nothing
    /// more: a definition raised since settles it.
    #[inline]
    pub fn settled(&self) -> bool {
        let state = if self.local {
            self.entry.regular_state()
        } else {
            self.entry.state_and_members().0
        };
        self.after_provider && state != NO_DEF
    }
}

/// How a name more than one archive provides got its provider in `Chosen`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// The pick of the first plain reference to the name that extracted.
    Picked,
    /// Defined by a member a reference to another name extracted, where
    /// that reference took the first provider on the command line, as lld
    /// would: GNU ld's scan may still reach the name's own pick first.
    Lld,
    /// Defined by a member a reference to another name extracted, where
    /// that reference took a provider only GNU ld's scan order picks.
    Scan,
}

/// The provider chosen for each name more than one archive provides, by
/// table entry, and how.
#[derive(Default)]
struct Chosen(FxHashMap<usize, (usize, Claim)>);

impl Chosen {
    /// Whether a plain reference may extract `member`, its pick: no
    /// reference before it extracted another provider of the name, and no
    /// member extracted since defines it, unless that member came by lld's
    /// choice and this pick is lld's choice too (lld extracts both then).
    #[inline]
    fn admits(&mut self, entry: &QueueEntry<'_>, member: usize) -> bool {
        if entry.upgrade_common || !entry.entry.multi() {
            return true;
        }
        let chosen = self
            .0
            .entry(entry.entry.key())
            .or_insert((member, Claim::Picked));
        match *chosen {
            (provider, _) if provider == member => true,
            (_, Claim::Lld) if !Self::scan_pick(entry, member) => {
                *chosen = (member, Claim::Picked);
                true
            }
            _ => false,
        }
    }

    /// Whether a plain reference's pick `member` is one only GNU ld's scan
    /// order makes: not the name's first provider, which lld takes.
    #[inline]
    fn scan_pick(entry: &QueueEntry<'_>, member: usize) -> bool {
        !entry.upgrade_common
            && entry.entry.multi()
            && entry.entry.as_match().member.index() != member
    }

    /// Record `member`, just extracted for `entry`, as the provider of every
    /// name more than one archive provides that it defines: GNU ld finds
    /// those names defined from then on, so no later reference extracts
    /// another provider of one of them (an archive and its twin built with
    /// other flags define the same names in different members, and an
    /// archive named twice has two copies of each member). Where both
    /// `entry` and a later reference to such a name take lld's choice,
    /// lld extracts both members, and so does bald.
    fn claim_names(
        &mut self,
        entry: &QueueEntry<'_>,
        member: usize,
        names: impl IntoIterator<Item = usize>,
    ) {
        let claim = if Self::scan_pick(entry, member) {
            Claim::Scan
        } else {
            Claim::Lld
        };
        for key in names {
            self.0.entry(key).or_insert((member, claim));
        }
    }

    /// The table keys of the names more than one archive provides that a
    /// member defines.
    fn multi_names(
        (symbols, _, resolved): MemberSymbols<'_, '_, '_>,
    ) -> impl Iterator<Item = usize> {
        symbols
            .iter()
            .zip(resolved)
            .filter_map(|(symbol, entry)| match (symbol, entry) {
                (LazySym::Def(_) | LazySym::StrongDef(_), Some(entry)) if entry.multi() => {
                    Some(entry.key())
                }
                _ => None,
            })
    }
}

/// A lazy member's symbols, their metadata and their resolved table
/// entries, in symbol order.
pub type MemberSymbols<'a, 'link, 'table> = (
    &'link [LazySym<'link>],
    &'link [GsymMeta],
    &'a [Option<EntryRef<'table>>],
);

/// The drain's mutable state. `causes` is kept in lockstep with `queue` only
/// when `want_why` is set.
pub struct DrainState<'s, 'link, 'table> {
    pub lazy: &'table LazyTable,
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
        lazy,
        queue,
        causes,
        live,
        own_pool,
    } = state;

    let late = take_late_references(queue, causes, want_why);
    let mut head = 0usize;
    let mut chosen = Chosen::default();
    settle(
        lazy,
        &mut chosen,
        members,
        rename,
        want_why,
        queue,
        causes,
        live,
        own_pool,
        &mut head,
        &mut on_extract,
        speculation_min,
    )?;
    // Each late reference is decided once everything read before it has
    // settled, and what it extracts settles before the next one.
    for (entry, cause) in late {
        if entry.settled() || live[entry.target()] {
            continue;
        }
        queue.push(entry);
        causes.extend(cause);
        settle(
            lazy,
            &mut chosen,
            members,
            rename,
            want_why,
            queue,
            causes,
            live,
            own_pool,
            &mut head,
            &mut on_extract,
            speculation_min,
        )?;
    }
    Ok(())
}

/// Take the references read after their symbol's first provider out of the
/// queue, in order, with their causes.
fn take_late_references<'link, 'table>(
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    want_why: bool,
) -> Vec<(QueueEntry<'table>, Option<Cause<'link>>)> {
    if !queue.iter().any(|entry| entry.after_provider) {
        return Vec::new();
    }
    let mut late = Vec::new();
    let mut kept = 0;
    for index in 0..queue.len() {
        let entry = queue[index];
        let cause = want_why.then(|| causes[index]);
        if entry.after_provider {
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
    chosen: &mut Chosen,
    members: &M,
    rename: &R,
    want_why: bool,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    live: &mut [bool],
    own_pool: &Cell<bool>,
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
    while *head < queue.len() {
        let end = queue.len();
        // COMMON upgrades are decided serially: their state may still rise
        // into the value that extracts them.
        let segment_end = queue[*head..end]
            .iter()
            .position(|entry| entry.upgrade_common)
            .map_or(end, |offset| *head + offset);
        if segment_end - *head < speculation_min.max(1) {
            let stop = segment_end.max(*head + 1).min(end);
            while *head < stop {
                serial_step(
                    lazy, chosen, members, rename, want_why, queue, causes, live, *head, on_extract,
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

#[expect(clippy::too_many_arguments)]
fn serial_step<'a, 'link, 'table, M, R, E>(
    lazy: &'table LazyTable,
    chosen: &mut Chosen,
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
    // A plain reference was queued while its symbol had no definition; one
    // raised since does not stop it from extracting its provider, unless
    // the reference was read after that provider's archive.
    let member = if entry.upgrade_common {
        if entry.entry.state_and_members().0 != COMMON_DEF {
            return Ok(());
        }
        entry.member
    } else if entry.settled() {
        return Ok(());
    } else {
        entry.member
    };
    let Some(member) = member else {
        return Ok(());
    };
    let member = member.index();
    if live[member] || !chosen.admits(&entry, member) {
        return Ok(());
    }
    live[member] = true;
    on_extract(member, causes.get(position).copied());
    if let Some(symbols) = members(member) {
        chosen.claim_names(&entry, member, Chosen::multi_names(symbols));
        raise_definitions(symbols)?;
        let (entries, member_causes) = references(lazy, symbols, rename, want_why, member, live);
        queue.extend(entries);
        causes.extend(member_causes);
    }
    Ok(())
}

/// Raise every definition state a member contributes.
fn raise_definitions((symbols, _, resolved): MemberSymbols<'_, '_, '_>) -> Result<()> {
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
    lazy: &LazyTable,
    (symbols, metadata, resolved): MemberSymbols<'_, 'link, 'table>,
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
    for (index, (symbol, &entry)) in symbols.iter().zip(resolved).enumerate() {
        match *symbol {
            LazySym::StrongUndef(name) => {
                let Some(entry) = entry else {
                    continue;
                };
                let state = entry.state_and_members().0;
                // A shared library's definition does not satisfy a hidden
                // reference, which needs one in the output.
                let unmet = state == NO_DEF
                    || (entry.regular_state() == NO_DEF
                        && metadata
                            .get(index)
                            .is_some_and(|meta| meta.flags & GsymMeta::LOCAL_REFERENCE != 0));
                if !unmet {
                    continue;
                }
                let provider = lazy.pick(entry, member);
                if live[provider.index()] {
                    continue;
                }
                entries.push(QueueEntry::picked(entry, provider));
                if want_why {
                    member_causes.push((rename(name).unwrap_or(name), referrer));
                }
            }
            LazySym::Common(name) => {
                // raise_definitions already proved the entry exists.
                if let Some(entry) = entry {
                    entries.push(QueueEntry {
                        member: lazy.pick_strong(entry, member),
                        ..QueueEntry::new(entry, true)
                    });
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
    lazy: &'table LazyTable,
    chosen: &mut Chosen,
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
        on_drain_pool(pool, || claim_segment(segment, live, chosen, members))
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
                    references(lazy, symbols, rename, want_why, member, live)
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
/// each member that is not live extracts it, as in the serial drain, unless
/// a reference before it took another provider of the name. A reference
/// read after the provider's archive is queued alone, once everything
/// before it has settled, and claims nothing once its symbol is defined.
fn claim_segment<'a, 'link, 'table, M>(
    segment: &[QueueEntry<'table>],
    live: &[bool],
    chosen: &mut Chosen,
    members: &M,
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
            let member = entry.target();
            (!entry.settled() && !live[member]).then_some((offset, member))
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
    let names: Vec<Vec<usize>> = candidates
        .par_iter()
        .with_min_len(64)
        .map(|&member| members(member).map_or_else(Vec::new, |s| Chosen::multi_names(s).collect()))
        .collect();
    let mut taken = vec![false; candidates.len()];
    tentative
        .into_iter()
        .filter(|&(offset, member)| {
            let slot = slots[&member];
            if taken[slot] || !chosen.admits(&segment[offset], member) {
                return false;
            }
            taken[slot] = true;
            chosen.claim_names(&segment[offset], member, names[slot].iter().copied());
            true
        })
        .collect()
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
            let Some((symbols, _, resolved)) = members(member) else {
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
