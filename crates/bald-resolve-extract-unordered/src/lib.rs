//! LLD's archive extraction, without LLD's order.
//!
//! lld takes up a reference once it has read both the referrer and the
//! provider's member: at input position `max(provider, referrer's time)`.
//! It loads the provider then unless the name is defined by that point.
//! A member's load time is therefore the earliest valid reference to it,
//! which parallel relaxation finds without lld's serial depth-first walk.
//!
//! The order members are loaded in may differ from lld's (see
//! docs/output-order-policy.md); which members load does not. Where this
//! formulation cannot prove it matches lld's decisions, it changes nothing
//! and the caller drains in order:
//! - two providers of one name load at the same time;
//! - a binding or definition event falls at exactly the time a reference
//!   that depends on it is taken up.

use anyhow::Result;
use bald_input_types::{FileId, GsymMeta, LazyKind, LazySym};
use bald_resolve_extract_chosen::{Chosen, MemberSymbols};
use bald_resolve_extract_queue::{Cause, QueueEntry, ReadDefinition};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{Definition, EntryRef, LazyTable, raise_definition_state};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};

const UNLOADED: usize = usize::MAX;

/// `cell.fetch_min(value)` that leaves the line shared when it would not
/// lower the value: popular providers are proposed by thousands of
/// references, and an unconditional read-modify-write bounces their line
/// between every planning worker. Returns the previous value.
#[inline]
fn lower(cell: &AtomicUsize, value: usize) -> usize {
    let current = cell.load(Relaxed);
    if current <= value { current } else { cell.fetch_min(value, Relaxed) }
}

/// [`lower`] for 64-bit ranks.
#[inline]
fn lower_rank(cell: &AtomicU64, value: u64) {
    if cell.load(Relaxed) > value {
        cell.fetch_min(value, Relaxed);
    }
}

/// Run planning work on its own workers: the link pool is busy parsing the
/// members the plan has proposed, and its workers would take those tasks
/// first, leaving each relaxation round waiting.
fn on_plan_pool<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    static POOL: std::sync::OnceLock<Option<rayon::ThreadPool>> = std::sync::OnceLock::new();
    let pool = POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(rayon::current_num_threads().clamp(2, 8))
            .thread_name(|index| format!("bald-extract-{index}"))
            .build()
            .ok()
    });
    match pool {
        Some(pool) if rayon::current_num_threads() > 1 => pool.install(work),
        _ => work(),
    }
}

/// With `BALD_INTERNAL_VERIFY_UNORDERED=1`, the last plan, left for the ordered
/// drain to settle instead: the live set before it, and the members planned.
static PLANNED: std::sync::Mutex<Option<(Vec<bool>, Vec<usize>)>> = std::sync::Mutex::new(None);

/// Compare the ordered drain's result with the last verified plan, if any.
/// Panics on a difference: the formulation would have loaded other members.
pub fn check_plan(live: &[bool]) {
    let Some((before, planned)) = PLANNED.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take() else {
        return;
    };
    let loaded: Vec<usize> = (0..live.len()).filter(|&member| live[member] && !before[member]).collect();
    assert_eq!(loaded, planned, "unordered extraction planned a different member set than lld's drain loaded");
    eprintln!("bald: verified unordered extraction plan: {} members", planned.len());
}

/// The first read point `(input, symbol)` at which an event defines each
/// state, and whether shared libraries' references order points within an
/// input (lld then raises a library's events up to each of its references).
struct Events(FxHashMap<usize, (usize, u32)>, bool, Bits);

/// Membership bits in front of a map: most lookups miss, and a bit test
/// costs less than hashing for each of millions of references.
struct Bits(Vec<u64>);

impl Bits {
    fn new(bound: usize) -> Self {
        Self(vec![0; bound.div_ceil(64)])
    }
    fn set(&mut self, index: usize) {
        self.0[index / 64] |= 1 << (index % 64);
    }
    #[inline]
    fn get(&self, index: usize) -> bool {
        self.0.get(index / 64).is_some_and(|word| word & (1 << (index % 64)) != 0)
    }
}

impl Events {
    fn new(lazy: &LazyTable, read_definitions: &[ReadDefinition<'_>]) -> Self {
        let mut first: FxHashMap<usize, (usize, u32)> = FxHashMap::default();
        let mut cells = Bits::new(lazy.state_cell_bound());
        for event in read_definitions.iter().filter(|event| event.value.is_defined()) {
            let point = event.point();
            first
                .entry(std::ptr::from_ref(event.state) as usize)
                .and_modify(|at| *at = (*at).min(point))
                .or_insert(point);
            match lazy.state_cell(event.state) {
                Some(cell) => cells.set(cell),
                // A cell outside the table: keep every lookup exact.
                None => cells = Bits(Vec::new()),
            }
        }
        Self(first, read_definitions.iter().any(|event| event.reference), cells)
    }

    /// Whether some event might define `entry` at any read point: when not,
    /// [`Self::defined`] is `Some(false)` at every point.
    fn may_define(&self, lazy: &LazyTable, entry: EntryRef<'_>, local: bool) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let exact = self.2.0.is_empty();
        let marked = |state: &std::sync::atomic::AtomicU8| lazy.state_cell(state).is_some_and(|cell| self.2.get(cell));
        exact || marked(entry.state(lazy)) || (!local && marked(entry.shared_state(lazy)))
    }

    /// Whether an event defines `entry` when lld takes up a reference at
    /// `at`; None when that depends on the order of one input's references.
    /// A hidden reference needs a regular definition.
    fn defined(&self, lazy: &LazyTable, entry: EntryRef<'_>, at: usize, local: bool) -> Option<bool> {
        if self.0.is_empty() {
            return Some(false);
        }
        let mut tied = false;
        let exact = self.2.0.is_empty();
        let mut by = |state: &std::sync::atomic::AtomicU8| {
            if !exact && !lazy.state_cell(state).is_some_and(|cell| self.2.get(cell)) {
                return false;
            }
            self.0.get(&(std::ptr::from_ref(state) as usize)).is_some_and(|&point| {
                tied |= self.1 && point.0 == at && point.1 > 0;
                point <= (at, 0)
            })
        };
        let defined = by(entry.state(lazy)) || (!local && by(entry.shared_state(lazy)));
        if defined {
            Some(true)
        } else if tied {
            None
        } else {
            Some(false)
        }
    }
}

/// Members that define a name without being listed as its provider: an
/// archive's map names only one member per name, but every loaded member's
/// definitions count.
/// Shards of the definer index, by name key.
const SHARDS: usize = 64;
/// Each name's definers besides its listed provider: per shard, a name's run
/// in `members`.
struct Definers {
    shards: Vec<FxHashMap<usize, (u32, u32)>>,
    members: Vec<usize>,
    keys: Bits,
}

impl Definers {
    /// The table records each name's definers past its listed provider
    /// while it is built; where it stopped, walk every member's definitions.
    fn new<'a, 'link: 'a, 'table: 'a, M>(lazy: &'table LazyTable, members: &M, end: usize) -> Self
    where
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
    {
        let mut unlisted = lazy.unlisted_definers().unwrap_or_else(|| {
            (0..end)
                .into_par_iter()
                .with_min_len(64)
                .flat_map_iter(|member| {
                    let mut found = Vec::new();
                    if let Some((symbols, _, resolved)) = members(member) {
                        for (symbol, entry) in symbols.iter().zip(resolved) {
                            let (LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_), Some(entry)) =
                                (symbol, entry)
                            else {
                                continue;
                            };
                            // A multi-provider name's every definer is recorded
                            // (visiting a listed one twice is harmless); a
                            // single-provider name's only if it is not the one.
                            if entry.multi() || lazy.pick(*entry, member).index() != member {
                                found.push((entry.key(), member));
                            }
                        }
                    }
                    found
                })
                .collect()
        });
        // Sorted by shard, then name: each shard's map is built from its own
        // run, in parallel, over one flat member list.
        unlisted.par_sort_unstable_by_key(|&(key, member)| (key % SHARDS, key, member));
        unlisted.dedup();
        let bounds: Vec<usize> =
            (0..=SHARDS).map(|shard| unlisted.partition_point(|&(key, _)| key % SHARDS < shard)).collect();
        let shards = (0..SHARDS)
            .into_par_iter()
            .map(|shard| {
                let run = &unlisted[bounds[shard]..bounds[shard + 1]];
                let mut map: FxHashMap<usize, (u32, u32)> = FxHashMap::default();
                map.reserve(run.len());
                for (offset, &(key, _)) in run.iter().enumerate() {
                    let at = (bounds[shard] + offset) as u32;
                    map.entry(key).and_modify(|range| range.1 += 1).or_insert((at, 1));
                }
                map
            })
            .collect();
        let mut keys = Bits::new(lazy.name_key_bound());
        unlisted.iter().for_each(|&(key, _)| keys.set(key));
        Self { shards, members: unlisted.into_iter().map(|(_, member)| member).collect(), keys }
    }
    fn get(&self, key: usize) -> Option<&[usize]> {
        if !self.keys.get(key) {
            return None;
        }
        let &(start, len) = self.shards[key % SHARDS].get(&key)?;
        Some(&self.members[start as usize..(start + len) as usize])
    }

    /// Whether some member besides `entry`'s single listed provider defines it.
    fn shared(&self, lazy: &LazyTable, entry: EntryRef<'_>) -> bool {
        entry.multi() || lazy.has_version_providers(entry) || self.get(entry.key()).is_some()
    }

    /// Every member whose definition defines `entry`'s name, counting default
    /// versions (`foo@@V` defines `foo`).
    fn visit(&self, lazy: &LazyTable, entry: EntryRef<'_>, mut visit: impl FnMut(usize)) {
        if !entry.multi() {
            lazy.for_each_provider(entry, &mut visit);
        }
        lazy.for_each_version_provider(entry, &mut visit);
        self.get(entry.key()).into_iter().flatten().for_each(|&member| visit(member));
    }
}

/// One reference: its entry, the member it loads, when lld takes it up,
/// whether only a regular definition meets it, and whether the table met it
/// before extraction started.
#[derive(Clone, Copy)]
struct Reference<'table> {
    entry: EntryRef<'table>,
    provider: usize,
    at: usize,
    local: bool,
    met: bool,
    /// [`Definers::shared`] for `entry`.
    shared: bool,
    /// [`Events::may_define`] for `entry`.
    eventful: bool,
}

/// A member's strong reference as every walk reads it, resolved once: the
/// archive table's entries are scattered, and each relaxation round and the
/// fixpoint check would otherwise look them up again.
#[derive(Clone, Copy)]
struct MemberRef<'table> {
    entry: EntryRef<'table>,
    provider: u32,
    index: u32,
    flags: u8,
}

impl<'table> MemberRef<'table> {
    const LOCAL: u8 = 1;
    const MET: u8 = 2;
    const SHARED: u8 = 4;
    const EVENTFUL: u8 = 8;
    #[inline]
    fn has(self, flag: u8) -> bool {
        self.flags & flag != 0
    }
    #[inline]
    fn reference(self, at: usize) -> Reference<'table> {
        let provider = self.provider as usize;
        Reference {
            entry: self.entry,
            provider,
            at: provider.max(at),
            local: self.has(Self::LOCAL),
            met: self.has(Self::MET),
            shared: self.has(Self::SHARED),
            eventful: self.has(Self::EVENTFUL),
        }
    }
}

/// Whether `reference` is still unmet when lld takes it up, given the load
/// times so far. None: two providers of its name load at that very time, so
/// only lld's order decides.
fn unmet(
    (lazy, events, definers): (&LazyTable, &Events, &Definers),
    time: &[AtomicUsize],
    live: &[bool],
    r: Reference<'_>,
) -> Option<bool> {
    if r.met || live[r.provider] || (r.eventful && events.defined(lazy, r.entry, r.at, r.local)?) {
        return Some(false);
    }
    if !r.shared {
        // Only its own provider defines the name: loading it settles it.
        return Some(time[r.provider].load(Relaxed) >= r.at);
    }
    // Several members define it, counting default versions (`foo@@V`
    // defines `foo`): the earliest to load settles it.
    let (mut earlier, mut tied) = (false, false);
    let mut definer = |member: usize| {
        let at = time[member].load(Relaxed);
        earlier |= at < r.at;
        tied |= member != r.provider && at == r.at;
    };
    definers.visit(lazy, r.entry, &mut definer);
    if earlier {
        Some(false)
    } else if tied {
        None
    } else {
        Some(true)
    }
}

/// Strong references inside archive members before the ordered drain's
/// serial walk is worth planning around.
const EXPOSED_REFERENCES: usize = 1 << 20;
/// Member references per root reference at which extraction runs mostly
/// through other members, and so mostly on the drain's one thread.
const EXPOSED_DEPTH: usize = 32;

/// Whether the ordered drain would run alone for long: millions of member
/// references reached through long chains of members, as in a Rust debug
/// build linking its rlibs (Zed's: 2.3M references, 12k roots). Where roots
/// are many, as in large C++ links, the members they extract keep the link's
/// workers parsing while the drain walks, and planning costs more than it
/// saves (Chrome: 1.4M references, 512k roots, 3% slower).
fn exposed_drain<'link>(
    summaries: &(dyn Fn(usize) -> Option<&'link [LazySym<'link>]> + Sync),
    end: usize,
    roots: usize,
) -> bool {
    // Every reference is a symbol: most links stop at this bound.
    let symbols: usize = (0..end).filter_map(summaries).map(<[LazySym<'link>]>::len).sum();
    if symbols < EXPOSED_REFERENCES || symbols < roots.saturating_mul(EXPOSED_DEPTH) {
        return false;
    }
    let references: usize = (0..end)
        .into_par_iter()
        .with_min_len(256)
        .filter_map(summaries)
        .map(|symbols| symbols.iter().filter(|symbol| matches!(symbol, LazySym::StrongUndef(_))).count())
        .sum();
    references >= EXPOSED_REFERENCES && references >= roots.saturating_mul(EXPOSED_DEPTH)
}

/// Drain the whole queue as `bald_resolve_extract_drain::drain` would in
/// lld's order, when `settle` can prove the result: then the drain's
/// bookkeeping runs too and this returns true. Otherwise nothing changes.
#[expect(clippy::too_many_arguments, reason = "the drain's state, passed through unchanged")]
pub fn drain<'a, 'link, 'table, M, R, E>(
    lazy: &'table LazyTable,
    chosen: &mut Chosen<'link>,
    (members, summaries): (&M, &(dyn Fn(usize) -> Option<&'link [LazySym<'link>]> + Sync)),
    rename: &R,
    want_why: bool,
    (queue, causes): (&[QueueEntry<'table>], &[Cause<'link>]),
    live: &mut [bool],
    plan: (&[ReadDefinition<'table>], Option<&mut (dyn FnMut(usize) + '_)>),
    on_extract: &mut E,
) -> Result<bool>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    E: FnMut(usize, Option<Cause<'link>>),
{
    // Count the members' references from their summaries: resolving every
    // member to price this gate cost a small link (musl's libc.a) 11%.
    let end = live.len();
    let exposed = || exposed_drain(summaries, end, queue.len());
    if !settle(lazy, chosen, members, rename, want_why, (queue, causes), live, 0, plan, on_extract, exposed)? {
        return Ok(false);
    }
    chosen.start_drain(queue.len());
    if !chosen.needs_restart() {
        chosen.settle_unproved((lazy, members), queue, live);
    }
    Ok(true)
}

/// Settle `queue[head..]` as lld's ordered drain would, loading members in
/// load-time order. Returns false, having changed nothing, when it cannot
/// prove the result is lld's.
#[expect(clippy::too_many_arguments, reason = "the drain's state, passed through unchanged")]
fn settle<'a, 'link, 'table, M, R, E>(
    lazy: &'table LazyTable,
    chosen: &mut Chosen<'link>,
    members: &M,
    rename: &R,
    want_why: bool,
    (queue, causes): (&[QueueEntry<'table>], &[Cause<'link>]),
    live: &mut [bool],
    head: usize,
    (read_definitions, mut early): (&[ReadDefinition<'table>], Option<&mut (dyn FnMut(usize) + '_)>),
    on_extract: &mut E,
    exposed: impl FnOnce() -> bool,
) -> Result<bool>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>> + Sync,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
    E: FnMut(usize, Option<Cause<'link>>),
{
    if bald_env::ordered_drain()
        || !lazy.order().is_lld()
        || !chosen.lld_order()
        || !(chosen.lld_omit_member_causes || chosen.causal_only)
        || lazy.has_default_guards()
        || queue[head..].iter().any(|entry| entry.upgrade_common && lazy.order().upgrades_commons())
    {
        return Ok(false);
    }
    let end = live.len();
    // A shared library's reference to an archive name binds by lld's order
    // (a weak first reference extracts nothing): left to the ordered drain.
    if read_definitions.iter().any(|event| event.reference) || !exposed() {
        return Ok(false);
    }
    let events = Events::new(lazy, read_definitions);
    let definers = on_plan_pool(|| Definers::new(lazy, members, end));
    // When lld takes up the root reference at `position`.
    let taken_up = |position: usize| {
        let entry = &queue[position];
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
        entry.target().max(referrer)
    };

    // A hidden reference needs a definition in the output: a shared
    // library's does not meet it, as in the ordered drain.
    let hidden = |metadata: &[GsymMeta], index: usize| {
        metadata.get(index).is_some_and(|meta| meta.flags & GsymMeta::LOCAL_REFERENCE != 0)
    };
    let met = |entry: EntryRef<'table>, local: bool| {
        if local { entry.regular_state(lazy) } else { entry.definition_state(lazy) }.is_defined()
    };
    let roots: Vec<(usize, Reference<'table>)> = (queue.par_iter().enumerate().skip(head))
        .filter(|(_, entry)| !entry.upgrade_common)
        .filter_map(|(position, entry)| {
            let provider = entry.member?.index();
            Some((
                position,
                Reference {
                    entry: entry.entry,
                    provider,
                    at: taken_up(position),
                    local: entry.local,
                    met: entry.blocked || met(entry.entry, entry.local),
                    shared: definers.shared(lazy, entry.entry),
                    eventful: events.may_define(lazy, entry.entry, entry.local),
                },
            ))
        })
        .collect();
    // Every popped reference advances lld's read point; roots all pop.
    let roots_end = (head..queue.len()).map(taken_up).max();
    let time: Vec<AtomicUsize> = (0..end).map(|_| AtomicUsize::new(UNLOADED)).collect();
    let live_before: &[bool] = live;
    // Each member's strong references, resolved on its first walk.
    let member_refs: Vec<std::sync::OnceLock<Box<[MemberRef<'table>]>>> =
        (0..end).map(|_| std::sync::OnceLock::new()).collect();
    let refs_of = |member: usize| -> &[MemberRef<'table>] {
        member_refs[member].get_or_init(|| {
            let Some((symbols, metadata, resolved)) = members(member) else { return Box::default() };
            (resolved.iter().enumerate().take(symbols.len()))
                .filter_map(|(index, entry)| {
                    let (Some(LazyKind::StrongUndef), Some(entry)) = (LazyKind::of(symbols, metadata, index), *entry)
                    else {
                        return None;
                    };
                    let local = hidden(metadata, index);
                    let flags = (u8::from(local) * MemberRef::LOCAL)
                        | (u8::from(met(entry, local)) * MemberRef::MET)
                        | (u8::from(definers.shared(lazy, entry)) * MemberRef::SHARED)
                        | (u8::from(events.may_define(lazy, entry, local)) * MemberRef::EVENTFUL);
                    let provider = lazy.pick(entry, member).index() as u32;
                    Some(MemberRef { entry, provider, index: index as u32, flags })
                })
                .collect()
        })
    };
    // A member's references, as lld takes them up once it loads at `at`.
    let references = |member: usize, at: usize, visit: &mut dyn FnMut(Reference<'table>)| {
        for &r in refs_of(member) {
            visit(r.reference(at));
        }
    };
    // Tentative ties may resolve as times fall; the fixpoint check decides.
    let propose = |r: Reference<'table>| -> Option<usize> {
        match unmet((lazy, &events, &definers), &time, live_before, r) {
            Some(true) | None => (lower(&time[r.provider], r.at) > r.at).then_some(r.provider),
            Some(false) => None,
        }
    };
    let mut frontier: Vec<usize> = on_plan_pool(|| roots.par_iter().filter_map(|&(_, r)| propose(r)).collect());
    while !frontier.is_empty() {
        frontier.sort_unstable();
        frontier.dedup();
        // Nearly every proposed member loads: start its parse now.
        if let Some(early) = early.as_deref_mut() {
            frontier.iter().for_each(|&member| early(member));
        }
        frontier = on_plan_pool(|| {
            (frontier.par_iter())
                .flat_map_iter(|&member| {
                    let mut next = Vec::new();
                    references(member, time[member].load(Relaxed), &mut |r| next.extend(propose(r)));
                    next
                })
                .collect()
        });
    }
    // Times only fall, and a name's other provider falling below a reference
    // can make it met after it loaded its own. Check the fixpoint: every
    // loaded member's time is its earliest still-valid reference, and no
    // valid reference leaves its provider unloaded.
    let best: Vec<AtomicUsize> = (0..end).map(|_| AtomicUsize::new(UNLOADED)).collect();
    // The cause lld would report: the earliest-ranked reference at that time.
    let cause_rank: Vec<AtomicU64> = (0..end).map(|_| AtomicU64::new(u64::MAX)).collect();
    let consistent = AtomicBool::new(true);
    let ties = std::sync::Mutex::new(Vec::new());
    let check = |r: Reference<'table>, rank: u64| match unmet((lazy, &events, &definers), &time, live_before, r) {
        Some(true) => {
            let loaded = time[r.provider].load(Relaxed);
            if loaded == UNLOADED {
                consistent.store(false, Relaxed);
            }
            lower(&best[r.provider], r.at);
            if r.at == loaded {
                lower_rank(&cause_rank[r.provider], rank);
            }
        }
        Some(false) => {}
        // Whether its own order meets it is lld's alone; settled below.
        None => ties.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((r.provider, r.at)),
    };
    // The fixpoint check and the last read point lld reaches walk the same
    // references: each loaded member's, once. The read point counts roots,
    // and each loaded member's references that were unmet when it was walked
    // (pushed, then popped); ambiguous pushes only if they could move it.
    let (loaded, fixed, (pushed_end, unsure_end)) = on_plan_pool(|| {
        roots.par_iter().for_each(|&(position, r)| check(r, position as u64));
        let loaded: Vec<usize> =
            (0..end).into_par_iter().filter(|&member| time[member].load(Relaxed) != UNLOADED).collect();
        let ends = (loaded.par_iter())
            .map(|&member| {
                let rank = (queue.len() + member) as u64;
                let walked = time[member].load(Relaxed);
                let (mut last, mut unsure) = (0, 0);
                for &member_ref in refs_of(member) {
                    let r = member_ref.reference(walked);
                    let (entry, provider, local) = (r.entry, r.provider, r.local);
                    check(r, (rank << 24) | (member_ref.index as usize).min(0xff_ffff) as u64);
                    // Any provider loaded before this walk defines the name.
                    let mut loaded_before = time[provider].load(Relaxed) < walked;
                    if r.shared {
                        definers.visit(lazy, entry, |other| loaded_before |= time[other].load(Relaxed) < walked);
                    }
                    if live_before[provider] || loaded_before || r.met {
                        continue;
                    }
                    if !r.eventful {
                        last = last.max(provider.max(walked));
                        continue;
                    }
                    match events.defined(lazy, entry, walked, local) {
                        Some(false) => last = last.max(provider.max(walked)),
                        Some(true) => {}
                        None => unsure = unsure.max(provider.max(walked)),
                    }
                }
                (last, unsure)
            })
            .reduce(|| (0, 0), |a, b| (a.0.max(b.0), a.1.max(b.1)));
        let fixed = loaded.par_iter().all(|&member| best[member].load(Relaxed) == time[member].load(Relaxed));
        (loaded, fixed, ends)
    });
    // A reference lld's own order might find met or unmet decides nothing
    // when its provider loads by then anyway: earlier, or at that very time
    // for a reference that certainly needs it.
    let ties = ties.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner);
    let decided = ties.iter().all(|&(provider, at)| {
        let loaded = time[provider].load(Relaxed);
        loaded < at || (loaded == at && best[provider].load(Relaxed) == at)
    });
    if !consistent.load(Relaxed) || !fixed || !decided {
        return Ok(false);
    }
    let now = roots_end.unwrap_or(0).max(pushed_end);
    // lld raises events up to its last reference's own point; within a
    // library's input that point depends on which reference came last.
    let tied_end = events.1 && read_definitions.iter().any(|event| event.input == now && event.symbol > 0);
    if unsure_end > now || tied_end {
        return Ok(false);
    }
    if bald_env::verify_unordered() {
        let before: Vec<bool> = live_before.to_vec();
        *PLANNED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some((before, loaded));
        return Ok(false);
    }

    // Proved. Raise the loaded members' definitions as their walks would: a
    // single-provider name's state has one writer; shared ones take the
    // maximum atomically, which no order of writers changes.
    let missing = AtomicBool::new(false);
    let contested = AtomicBool::new(false);
    on_plan_pool(|| {
        (loaded.par_iter()).for_each(|&member| {
            {
                if let Some((symbols, metadata, resolved)) = members(member) {
                    for (index, entry) in resolved.iter().enumerate().take(symbols.len()) {
                        let Some(kind) = LazyKind::of(symbols, metadata, index) else { continue };
                        let state = match kind {
                            LazyKind::Common => Definition::Common,
                            LazyKind::Def => Definition::Weak,
                            LazyKind::StrongDef => Definition::Real,
                            LazyKind::StrongUndef | LazyKind::WeakUndef => continue,
                        };
                        match entry {
                            // Shared states, including a default version's plain spelling.
                            Some(entry) if definers.shared(lazy, *entry) || entry.default_plain(lazy).is_some() => {
                                entry.raise_definition_shared(lazy, state)
                            }
                            Some(entry) => entry.raise_definition(lazy, state),
                            None if metadata.get(index).is_some_and(|meta| lazy.definition_is_unused(meta)) => {}
                            None => missing.store(true, Relaxed),
                        }
                        if kind == LazyKind::Common && entry.is_some_and(|entry| entry.dup()) {
                            contested.store(true, Relaxed);
                        }
                    }
                }
            }
        })
    });
    if contested.load(Relaxed) {
        chosen.contest();
    }
    if missing.load(Relaxed) {
        return Err(bald_error::internal("lazy definition is missing from its extraction table"));
    }
    for event in read_definitions.iter().filter(|event| !event.reference && event.point() <= (now, 0)) {
        raise_definition_state(event.state, event.value);
    }
    chosen.read_at = now;

    let mut order: Vec<(usize, usize)> = loaded.iter().map(|&member| (time[member].load(Relaxed), member)).collect();
    order.par_sort_unstable();
    let symbol_name = |member: usize, index: usize| -> Option<&'link [u8]> {
        let (symbols, _, _) = members(member)?;
        match symbols.get(index)? {
            LazySym::StrongUndef(name)
            | LazySym::WeakUndef(name)
            | LazySym::Common(name)
            | LazySym::Def(name)
            | LazySym::StrongDef(name) => Some(rename(name).unwrap_or(name)),
        }
    };
    for (at, member) in order {
        live[member] = true;
        if let Some(frontiers) = &mut chosen.lld_frontiers {
            frontiers[member] = at;
        }
        let read = if at < end { lazy.order().archive_start(at) } else { at };
        if read > lazy.order().archive_start(member) {
            chosen.load_at.push((member, read));
        }
        let rank = cause_rank[member].load(Relaxed);
        let cause = if rank < queue.len() as u64 {
            causes.get(rank as usize).copied()
        } else if want_why {
            let referrer = (rank >> 24) as usize - queue.len();
            symbol_name(referrer, (rank & 0xff_ffff) as usize)
                .map(|name| (name, WhyReferrer::File(FileId::from_usize_unchecked(referrer))))
        } else {
            None
        };
        on_extract(member, cause);
    }
    Ok(true)
}
