//! Archive provider choices and where GNU scan order may choose another.
pub mod reasons;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_lazy_table::Definition;
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::{ScanOrder, Visit};
use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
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
/// The order a drain extracts members in; exactly one applies.
#[derive(Default)]
pub enum DrainOrder {
    /// GNU ld's semantics in queue order; what its scan order would choose
    /// differently is settled afterwards, or contested.
    #[default]
    Speculative,
    /// GNU ld's scan order: when its scan reads each input or extracts
    /// each member.
    Scan(Vec<Visit>),
    /// lld's order (run as ld.lld): depth first.
    LldDepthFirst,
    /// Run as ld.lld, draining breadth first while watching for picks
    /// lld's depth-first order may make differently.
    LldWatched,
}
/// Immutable claim classification shared by every definition of one member.
#[derive(Clone, Copy)]
pub struct OrderedClaim(Claim);
/// The provider chosen for each name more than one archive provides, by
/// table entry, and how; kept across the drain's rounds.
#[derive(Default)]
pub struct Chosen<'link> {
    pub shared_commons: bald_resolve_extract_shadows::commons::Commons,
    /// Allocated only for requested/retained extraction reports.
    pub reasons: Option<Box<reasons::Index>>,
    pub causal_only: bool,
    /// GNU ordered drains: each extracted member and the name key that pulled it.
    pub triggers: Option<Vec<(usize, usize)>>,
    pub read_at: usize,
    /// Backward member loads: the input being read when they are extracted.
    pub load_at: Vec<(usize, usize)>,
    /// The owner will discard a conflicted speculative selection and replay
    /// it in order. Other drain callers still receive a complete selection.
    pub restart_on_conflict: bool,
    pub map_walk: bald_resolve_map_walk::MapWalk,
    pub group_passes: bald_resolve_group_passes::tracking::GroupTracking<'link>,
    weak_definers: FxHashMap<usize, usize>,
    weak_pairs: Vec<(usize, usize)>,
    weak_order: FxHashSet<usize>,
    providers: FxHashMap<usize, (usize, Claim)>,
    /// A reference took, or found, another provider of such a name than
    /// the one chosen, and GNU ld's scan may have met it first.
    contested: AtomicBool,
    /// The order the drain extracts members in.
    pub order: DrainOrder,
    /// Native equal-rank ownership needs the eager input frontier of a load.
    pub lld_frontiers: Option<Vec<usize>>,
    /// Initial roots still need referrers for LLD ordering. Recursive
    /// references need causes only when the owner will report extraction.
    pub lld_omit_member_causes: bool,
    /// Under `DrainOrder::LldWatched`: the member each name more than one
    /// member provides was extracted for, and whether lld's order may have
    /// found another member defining it first (`note_lld_pick`).
    lld_picks: FxHashMap<usize, usize>,
    lld_conflict: AtomicBool,
    /// Monotone forward loads agree with LLD's read order without replay.
    last_lld_load: Option<usize>,
    /// The names an input defines after their first provider, by table key:
    /// lld finds one defined from when it reads that input.
    pub lld_shadowed: FxHashSet<usize>,
    /// The names more than one member of an archive provides that one of
    /// its extracted members defines, with the archive, in scan order.
    pub walked: FxHashSet<(usize, usize)>,
    /// How many drains have started, and the first one's queue length: the
    /// references the eager inputs and the command line make.
    drains: u32,
    seeds: usize,
    /// Members the drain's choice stands on GNU ld's scan extracting all
    /// the same, which `settle_unproved` checks once the drain is done:
    /// extracted for a name another member of their archive had defined
    /// (`note_redefined`), or picked for a member's reference to a name
    /// several members of its own archive provide (`note_dup`), unless the
    /// next member after the referrer in its archive to provide the name
    /// is extracted (or there is none), with the name's table key and the
    /// referrer.
    redefined: Vec<usize>,
    unproved: Mutex<Vec<Unproved>>,
    /// Each archive's first sweep, as far as the queue has shown it.
    sweeps: FxHashMap<usize, FirstSweep>,
    /// The first input inside a group that defines a name after its first
    /// provider, and the first object, by entry key (`usize::MAX` for
    /// none): see `group_shadow`.
    group_shadows: FxHashMap<usize, [usize; 2]>,
    /// Draining in scan order, the visit that extracts the member whose
    /// references are being looked at.
    pub visit: Visit,
    /// The first regular input that defines each such name, or any name an
    /// archive provides, strongly after its first provider, by entry key.
    strong_definers: FxHashMap<usize, usize>,
}
/// A member GNU ld's scan must extract for the drain's choice to stand,
/// and the name and referrer for which it need not where no member after
/// the referrer in its archive provides the name.
type Unproved = (usize, Option<(usize, usize)>);
/// Members of one archive that `settle_in_scan_order` extracts in the first
/// sweep of the archive's only visit, as far as the queue shows. A member
/// is when an input read before the archive refers to a name that it
/// provides first in the archive, as no other archive does, or a member
/// before it in the sweep does to such a name that no input before the
/// archive defines (a reference to it queued at any time shows that). The
/// sweep then reaches it with the name undefined: only later members
/// provide it. What the queue shows only grows, and so does the sweep.
struct FirstSweep {
    /// The queue length it was found at.
    found_at: usize,
    archive: usize,
    first: Vec<bool>,
}
impl FirstSweep {
    #[cold]
    #[inline(never)]
    fn find<'a, 'link, 'table, M>(
        (lazy, members): (&LazyTable, &M),
        queue: &[QueueEntry<'_>],
        seeds: usize,
        archive: usize,
    ) -> Self
    where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let order = lazy.order();
        let end =
            (archive..order.inputs()).find(|&member| order.archive_start(member) != archive).unwrap_or(order.inputs());
        let within = |member: usize| (archive..end).contains(&member);
        let first_in = |entry: EntryRef<'_>, target: usize| leads(lazy, entry, target) && within(target);
        let mut first = vec![false; end - archive];
        // A seed not read after its provider finds its name undefined when
        // the visit starts, and no member before its provider defines it.
        for seed in &queue[..seeds] {
            let target = seed.target();
            if !seed.after_provider && !seed.upgrade_common && !seed.local && first_in(seed.entry, target) {
                first[target - archive] = true;
            }
        }
        let undefined: FxHashSet<usize> = queue
            .iter()
            .filter(|queued| !queued.upgrade_common && !queued.local && within(queued.target()))
            .map(|queued| queued.entry.key())
            .collect();
        for member in archive..end {
            if !first[member - archive] {
                continue;
            }
            let Some((symbols, _, resolved)) = members(member) else {
                continue;
            };
            for (symbol, slot) in symbols.iter().zip(resolved) {
                if let (LazySym::StrongUndef(_), Some(entry)) = (symbol, slot)
                    && undefined.contains(&entry.key())
                {
                    let provider = lazy.pick(*entry, member).index();
                    if provider > member && first_in(*entry, provider) {
                        first[provider - archive] = true;
                    }
                }
            }
        }
        Self { found_at: queue.len(), archive, first }
    }
}

impl<'tracking> Chosen<'tracking> {
    /// Drain in GNU ld's scan order, so that the first reference to choose
    /// a provider is the one its scan meets first.
    pub fn in_scan_order(lazy: &LazyTable, inputs: usize) -> Self {
        Self { order: DrainOrder::Scan((0..inputs).map(|input| lazy.order().read(input)).collect()), ..Self::default() }
    }

    pub fn in_scan_order_seeded<T, R>(
        keys: &'tracking bald_input_name::NameHashKeys,
        files: &[T],
        lazy: &bald_resolve_lazy_table::LazyTable,
        roots: &[bald_script_name::Name],
        rename: &R,
        seeds: &[bald_resolve_extract_seed_inputs::FileSeed<'_, '_>],
        groups: &std::cell::OnceCell<bald_resolve_group_passes::tracking::GroupTracking<'tracking>>,
    ) -> Self
    where
        T: bald_resolve_extract_types::ExtractionInput<'tracking>,
        R: Fn(&[u8]) -> Option<&'tracking [u8]> + Sync,
    {
        let mut chosen = Self::in_scan_order(lazy, files.len());
        for (visit, file) in chosen.visits_mut().unwrap().iter_mut().zip(files) {
            *visit = visit.with_group_pass(file.group_event_pass());
        }
        chosen.map_walk.track_commons(keys, files, lazy, rename);
        chosen.map_walk.track_weak(
            keys,
            files,
            lazy,
            seeds
                .iter()
                .enumerate()
                .map(|(index, seed)| (index, seed.weak_undefined.as_slice(), seed.queue.as_slice())),
        );
        // Seeding reads only the inputs and the table's fixed facts, so a
        // replay after `reset_states` reuses the first seeded tracker.
        chosen.group_passes = groups
            .get_or_init(|| {
                let mut groups = bald_resolve_group_passes::tracking::GroupTracking::default();
                groups.seed(files, lazy, roots, keys, rename);
                groups
            })
            .clone();
        chosen
    }
    /// Note that the regular input at `file` defines `entry`'s name
    /// strongly, including before the first archive's COMMON provider.
    pub fn note_strong_definer(&mut self, entry: EntryRef<'_>, file: usize) {
        let first = self.strong_definers.entry(entry.key()).or_insert(file);
        *first = (*first).min(file);
    }
    /// Whether a common in the member at input `member` keeps its storage
    /// rather than take `upgrade`'s definition: a regular input that GNU
    /// ld reads before it scans `upgrade` defines the name strongly, and a
    /// strong definition replaces a common, so the scan finds it defined.
    #[inline]
    pub fn upgrade_blocked(&self, order: &ScanOrder, entry: EntryRef<'_>, member: usize, upgrade: usize) -> bool {
        self.strong_definers
            .get(&entry.key())
            .is_some_and(|&definer| definer < member || order.key(definer, member) < order.key(upgrade, member))
            || self.shared_commons.blocks(order, entry.key(), member, upgrade, self.visit)
    }

    /// The archive map finds a regular strong definition already read.
    pub fn strong_before(&self, order: &ScanOrder, entry: EntryRef<'_>, visit: Visit) -> bool {
        self.strong_definers.get(&entry.key()).is_some_and(|&file| order.read(file) <= visit)
            || !order.is_lld() && self.shared_commons.before(order, entry.key(), visit)
    }

    /// Note that `input`, inside a group, defines the name with table key
    /// `key` after its first provider (as an object, if `regular`).
    pub fn note_group_shadow(&mut self, key: usize, input: usize, regular: bool) {
        let first = self.group_shadows.entry(key).or_insert([usize::MAX; 2]);
        let first = &mut first[usize::from(regular)];
        *first = (*first).min(input);
    }

    /// Whether a reference from `member` to `entry`'s name, which `member`'s
    /// pick precedes in the scan, binds to a later input of `member`'s
    /// group instead: GNU ld reads that input in the group's first pass,
    /// and extracts `member` before or after it. Draining in scan order,
    /// `visit` tells; otherwise, as rarely needed, the drain contests.
    #[inline]
    pub fn group_shadow(
        &self,
        order: &ScanOrder,
        entry: EntryRef<'_>,
        member: usize,
        local: impl FnOnce() -> bool,
    ) -> bool {
        if self.group_shadows.is_empty() {
            return false;
        }
        self.group_shadowed(order, entry, member, local())
    }

    #[cold]
    #[inline(never)]
    fn group_shadowed(&self, order: &ScanOrder, entry: EntryRef<'_>, member: usize, local: bool) -> bool {
        let Some(&definer) = self.group_shadows.get(&entry.key()).map(|first| &first[usize::from(local)]) else {
            return false;
        };
        if definer == usize::MAX || definer < member || order.key(definer, member).0 != 0 {
            return false;
        }
        if self.in_order() {
            return order.read(definer) < self.visit;
        }
        self.contest();
        false
    }

    /// Note that `member` is extracted for `entry`, draining breadth first
    /// as ld.lld. lld settles each reference depth first, so a name another
    /// member defines may be defined when lld takes the reference up, and
    /// then nothing is extracted for it: draining in lld's order decides
    /// where the name is defined already, or was extracted for before.
    #[inline]
    pub fn note_lld_pick(&mut self, lazy: &LazyTable, entry: &QueueEntry<'_>, member: usize) {
        let name = entry.entry;
        if !self.lld_watch() {
            return;
        }
        if entry.after_provider || self.last_lld_load.is_some_and(|last| member < last) {
            *self.lld_conflict.get_mut() = true;
        }
        self.last_lld_load = Some(member);
        if entry.upgrade_common {
            return;
        }
        // An input defining the name after its first provider may have
        // been read when lld takes up the reference.
        if self.lld_shadowed.contains(&name.key()) {
            *self.lld_conflict.get_mut() = true;
        }
        if !(name.multi() || name.dup()) {
            return;
        }
        let pick = *self.lld_picks.entry(name.key()).or_insert(member);
        if pick != member || name.definition_state(lazy) != Definition::None {
            *self.lld_conflict.get_mut() = true;
        }
    }

    /// Note that `member`, just extracted, defines what `symbols` define:
    /// a name another member was extracted for (`note_lld_pick`) may have
    /// been defined by this one first in lld's order.
    #[inline]
    pub fn note_lld_definitions(&self, member: usize, (symbols, _, resolved): MemberSymbols<'_, '_, '_>) {
        if self.lld_picks.is_empty() {
            return;
        }
        let conflict = symbols.iter().zip(resolved).any(|(symbol, entry)| {
            matches!(symbol, LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_))
                && entry.is_some_and(|entry| {
                    (entry.multi() || entry.dup())
                        && self.lld_picks.get(&entry.key()).is_some_and(|&pick| pick != member)
                })
        });
        if conflict {
            self.lld_conflict.store(true, Ordering::Relaxed);
        }
    }

    /// Whether the breadth-first drain as ld.lld may have extracted other
    /// members than lld's order does.
    pub fn lld_conflict(&self) -> bool {
        self.lld_conflict.load(Ordering::Relaxed)
    }

    /// Whether the drain follows GNU ld's scan order.
    pub fn in_order(&self) -> bool {
        matches!(self.order, DrainOrder::Scan(_))
    }

    /// Draining in lld's depth-first order.
    pub fn lld_order(&self) -> bool {
        matches!(self.order, DrainOrder::LldDepthFirst)
    }

    /// Draining breadth first as ld.lld, watching lld's picks.
    pub fn lld_watch(&self) -> bool {
        matches!(self.order, DrainOrder::LldWatched)
    }

    /// When GNU ld's scan reads each input or extracts each member, while
    /// draining in its scan order.
    pub fn visits(&self) -> Option<&[Visit]> {
        match &self.order {
            DrainOrder::Scan(visits) => Some(visits),
            DrainOrder::Speculative | DrainOrder::LldDepthFirst | DrainOrder::LldWatched => None,
        }
    }

    pub fn visits_mut(&mut self) -> Option<&mut [Visit]> {
        match &mut self.order {
            DrainOrder::Scan(visits) => Some(visits),
            DrainOrder::Speculative | DrainOrder::LldDepthFirst | DrainOrder::LldWatched => None,
        }
    }

    /// Whether the extraction order may have chosen another provider than
    /// GNU ld's scan order would: draining again `in_scan_order` decides.
    pub fn contested(&self) -> bool {
        self.contested.load(Ordering::Relaxed)
    }

    /// Stop speculation only when the owner guarantees an ordered replay.
    pub fn needs_restart(&self) -> bool {
        self.restart_on_conflict && if self.lld_watch() { self.lld_conflict() } else { self.contested() }
    }

    #[cold]
    #[inline(never)]
    pub fn contest(&self) {
        self.contested.store(true, Ordering::Relaxed);
    }

    /// Note a plain reference member `referrer` makes to a name more than
    /// one member of an archive provides, `defined` already or not. Where
    /// another member than its pick defined it, GNU ld's walk may have met
    /// the pick first. Where the pick is a member of `referrer`'s own
    /// archive, which provides the name first there, GNU ld's walk takes
    /// it, or the next provider after `referrer`, or none, as the name is
    /// undefined or not when the walk extracts `referrer`: the order the
    /// drain met the members in does not tell. All lead to the same members
    /// where the walk extracts the pick all the same, which
    /// `settle_unproved` checks: then it defines the name before reaching
    /// `referrer`, or is the next provider after it. So they do where the
    /// pick is extracted already and the next provider after `referrer`, if
    /// there is one, is extracted too: the walk extracts nothing else for
    /// the name, whether it goes on to that provider or not.
    #[cold]
    #[inline(never)]
    pub fn note_dup(
        &self,
        order: &ScanOrder,
        entry: &QueueEntry<'_>,
        referrer: usize,
        (defined, live): (bool, &[bool]),
    ) {
        let pick = entry.target();
        if defined && !live[pick] {
            self.contest();
        } else if order.archive_start(pick) == order.archive_start(referrer) {
            let unless = live[pick].then(|| (entry.entry.key(), referrer));
            if let Ok(mut unproved) = self.unproved.lock() {
                unproved.push((pick, unless));
            } else {
                self.contest();
            }
        }
    }

    /// Note that `member` was extracted for a name another member of its
    /// archive had defined already. GNU ld's scan may have defined it the
    /// same way first, and extracted nothing for it, on an earlier visit of
    /// the archive in its group, or earlier in its walk of the archive map
    /// where what extracted the other member came first.
    #[cold]
    #[inline(never)]
    pub fn note_redefined(&mut self, order: &ScanOrder, member: usize) {
        if order.grouped(member) {
            self.contest();
        } else if !self.in_order() {
            self.redefined.push(member);
        }
    }

    /// Contest unless GNU ld's scan extracts every member `note_redefined`
    /// and `note_dup` noted all the same, in the first sweep of its
    /// archive's visit (see `FirstSweep`), as `queue` shows once the drain
    /// is done, or its walk extracts no other member for the reference
    /// `note_dup` noted (`live` shows the members extracted).
    #[inline]
    pub fn settle_unproved<'a, 'link, 'table, M>(
        &mut self,
        (lazy, members): (&LazyTable, &M),
        queue: &[QueueEntry<'_>],
        live: &[bool],
    ) where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        for (first, second) in std::mem::take(&mut self.weak_pairs) {
            let order = lazy.order();
            if order.archive_start(first) == order.archive_start(second)
                && self.first_swept((lazy, members), queue, first)
                && self.first_swept((lazy, members), queue, second)
            {
                self.weak_order.extend([first, second]);
            } else {
                self.contest();
            }
        }
        let mut noted: Vec<Unproved> =
            std::mem::take(&mut self.redefined).into_iter().map(|member| (member, None)).collect();
        match self.unproved.get_mut() {
            Ok(unproved) => noted.append(unproved),
            Err(_) => self.contest(),
        }
        if !noted.is_empty() {
            self.settle_noted((lazy, members), (queue, live), noted);
        }
    }

    #[cold]
    #[inline(never)]
    fn settle_noted<'a, 'link, 'table, M>(
        &mut self,
        (lazy, members): (&LazyTable, &M),
        (queue, live): (&[QueueEntry<'_>], &[bool]),
        mut noted: Vec<Unproved>,
    ) where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        noted.sort_unstable();
        noted.dedup();
        let order = lazy.order();
        for (member, unless) in noted {
            if self.contested() {
                return;
            }
            // GNU ld's walk takes the next provider after the referrer, if
            // it takes any: where that one is extracted all the same, the
            // walk extracts the members the drain did.
            let walked_on =
                |(key, referrer)| next_provider(members, order, key, referrer).is_some_and(|next| !live[next]);
            if !self.first_swept((lazy, members), queue, member) && unless.is_none_or(walked_on) {
                self.contest();
            }
        }
    }

    /// Members proven to be extracted in the first map sweep follow map order.
    pub fn reorder_weaks(&self, order: &ScanOrder, extracted: &mut [usize]) {
        if self.weak_order.is_empty() {
            return;
        }
        let mut archives: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
        for (position, &member) in extracted.iter().enumerate() {
            if self.weak_order.contains(&member) {
                archives.entry(order.archive_start(member)).or_default().push(position);
            }
        }
        for positions in archives.values() {
            let mut members: Vec<_> = positions.iter().map(|&i| extracted[i]).collect();
            members.sort_unstable();
            for (&position, member) in positions.iter().zip(members) {
                extracted[position] = member;
            }
        }
    }

    /// Note that a drain starts with `queued` references left to settle.
    pub fn start_drain(&mut self, queued: usize) {
        if let Some(index) = &mut self.reasons {
            index.clear();
        }
        if self.drains == 0 {
            self.seeds = queued;
        }
        self.drains += 1;
    }

    /// Whether `member` is in the first sweep of its archive's only visit,
    /// as far as `queue` shows: then GNU ld's scan extracts it. Not where
    /// the archive is visited more than once, or after the first drain.
    fn first_swept<'a, 'link, 'table, M>(
        &mut self,
        (lazy, members): (&LazyTable, &M),
        queue: &[QueueEntry<'_>],
        member: usize,
    ) -> bool
    where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let order = lazy.order();
        if self.drains != 1 || self.seeds > queue.len() || order.grouped(member) {
            return false;
        }
        let archive = order.archive_start(member);
        let swept = |sweep: &FirstSweep| sweep.first[member - sweep.archive];
        match self.sweeps.get(&archive) {
            Some(sweep) if swept(sweep) || sweep.found_at == queue.len() => swept(sweep),
            _ => {
                let sweep = FirstSweep::find((lazy, members), queue, self.seeds, archive);
                let first = swept(&sweep);
                self.sweeps.insert(archive, sweep);
                first
            }
        }
    }

    /// Note a reference from `referrer` to a name more than one archive
    /// provides that is defined already. Its pick may be the provider GNU
    /// ld's scan extracts unless what was chosen comes from an archive the
    /// scan passed before reading `referrer`.
    #[cold]
    #[inline(never)]
    pub fn note_defined(&self, lazy: &LazyTable, entry: EntryRef<'_>, referrer: usize) {
        let Some(&(provider, _)) = self.providers.get(&entry.key()) else {
            return;
        };
        if !self.in_order()
            && lazy.pick(entry, referrer).index() != provider
            && !lazy.order().backward(provider, referrer)
        {
            self.contest();
        }
    }

    /// Whether a plain reference may extract `member`, its pick: no
    /// reference before it extracted another provider of the name, and no
    /// member extracted since defines it, unless that member came by lld's
    /// choice and this pick is lld's choice too (lld extracts both then).
    /// The scan reads the reference after the provider chosen when that
    /// provider's archive comes before the pick's: the pick would be it
    /// otherwise. Where another member of its archive has defined the name
    /// since, GNU ld may have extracted that one first, on an earlier visit
    /// of the archive or earlier in its walk, and found the name defined
    /// (`note_redefined`).
    #[inline]
    pub fn admits(&mut self, lazy: &LazyTable, entry: &QueueEntry<'_>, member: usize) -> bool {
        let order = lazy.order();
        if entry.entry.dup() && (entry.upgrade_common || entry.entry.definition_state(lazy) != Definition::None) {
            self.note_redefined(order, member);
        }
        if entry.upgrade_common || !entry.entry.multi() {
            return true;
        }
        let chosen = self.providers.entry(entry.entry.key()).or_insert((member, Claim::Picked));
        match *chosen {
            (provider, _) if provider == member => true,
            // lld extracts both; GNU ld's scan may find the name defined.
            (provider, claim) => {
                let both = claim == Claim::Lld && !Self::scan_pick(lazy, entry, member);
                *self.contested.get_mut() |= !order.backward(provider, member);
                if both {
                    *chosen = (member, Claim::Picked);
                }
                both
            }
        }
    }

    /// Whether a plain reference's pick `member` is one only GNU ld's scan
    /// order makes: not the name's first provider, which lld takes.
    #[inline]
    fn scan_pick(lazy: &LazyTable, entry: &QueueEntry<'_>, member: usize) -> bool {
        !entry.upgrade_common && entry.entry.multi() && entry.entry.as_match(lazy).member.index() != member
    }

    /// Record `member`, just extracted for `entry`, as the provider of every
    /// name more than one archive provides that it defines: GNU ld finds
    /// those names defined from then on, so no later reference extracts
    /// another provider of one of them (an archive and its twin built with
    /// other flags define the same names in different members, and an
    /// archive named twice has two copies of each member). Where both
    /// `entry` and a later reference to such a name take lld's choice,
    /// lld extracts both members, and so does bald. Where GNU ld's scan
    /// may extract `member` before the provider a reference to the name
    /// chose, it extracts no other.
    pub fn claim_names(
        &mut self,
        lazy: &LazyTable,
        entry: &QueueEntry<'_>,
        member: usize,
        names: impl IntoIterator<Item = (usize, u8)>,
    ) {
        let order = lazy.order();
        let claim = if Self::scan_pick(lazy, entry, member) { Claim::Scan } else { Claim::Lld };
        for (key, weak) in names {
            if weak != 0 && !self.in_order() {
                if let Some(&first) = self.weak_definers.get(&key) {
                    if first != member {
                        self.weak_pairs.push((first, member));
                        if self.lld_watch() {
                            *self.lld_conflict.get_mut() = true;
                        }
                    }
                } else if weak == 2 {
                    self.weak_definers.insert(key, member);
                }
            }

            self.claim_name(order, member, claim, key);
        }
    }
    /// Ordered extraction has no speculative weak-definer bookkeeping.
    /// Classify the member once, before sharing its definition-state walk.
    /// The claim depends on immutable metadata, not definition states.
    #[inline]
    pub fn ordered_claim(&self, lazy: &LazyTable, entry: &QueueEntry<'_>, member: usize) -> OrderedClaim {
        debug_assert!(self.in_order());
        OrderedClaim(if Self::scan_pick(lazy, entry, member) { Claim::Scan } else { Claim::Lld })
    }
    #[inline]
    pub fn claim_ordered_name(&mut self, order: &ScanOrder, member: usize, key: usize, claim: OrderedClaim) {
        self.claim_name(order, member, claim.0, key);
    }
    #[inline]
    fn claim_name(&mut self, order: &ScanOrder, member: usize, claim: Claim, key: usize) {
        let chosen = *self.providers.entry(key).or_insert((member, claim));
        // A provider extracted for another name stays either way.
        if chosen.1 == Claim::Picked && chosen.0 != member && !order.backward(chosen.0, member) {
            *self.contested.get_mut() = true;
        }
    }
    /// The table keys of the names more than one archive provides that a
    /// member defines, as a common symbol too: GNU ld finds such a name
    /// defined, so only a common upgrade extracts another provider.
    pub fn multi_names<'a, 'link: 'a, 'table: 'a>(
        lazy: &'a LazyTable,
        (symbols, metadata, resolved): MemberSymbols<'a, 'link, 'table>,
    ) -> impl Iterator<Item = (usize, u8)> + 'a {
        symbols
            .iter()
            .zip(resolved)
            .enumerate()
            .flat_map(move |(index, (symbol, entry))| {
                [*entry, entry.and_then(|entry| entry.default_plain(lazy))]
                    .into_iter()
                    .map(move |entry| (index, (symbol, entry)))
            })
            .filter_map(move |(index, (symbol, entry))| match (symbol, entry) {
                (LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_), Some(entry))
                    if entry.multi() || (entry.dup() && matches!(symbol, LazySym::Def(_))) =>
                {
                    Some((
                        entry.key(),
                        if matches!(symbol, LazySym::Def(_))
                            && !metadata.get(index).is_some_and(|m| m.flags & GsymMeta::GROUPED_DEFINITION != 0)
                        {
                            1 + u8::from(entry.regular_state(lazy) == Definition::None)
                        } else {
                            0
                        },
                    ))
                }
                _ => None,
            })
    }
}

/// A lazy member's symbols, their metadata and their resolved table
/// entries, in symbol order.
pub type MemberSymbols<'a, 'link, 'table> =
    (&'link [LazySym<'link>], &'link [GsymMeta], &'a [Option<EntryRef<'table>>]);

/// The first member after `extracted` in its archive that defines the name
/// `entry` refers to (with a real definition, for a common's upgrade):
/// where GNU ld's walk of the archive map goes on to find it.
pub fn later_provider<'a, 'link, 'table, M>(
    members: &M,
    order: &ScanOrder,
    entry: &QueueEntry<'_>,
    extracted: usize,
) -> Option<usize>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
{
    let archive = order.archive_start(extracted);
    (extracted + 1..order.inputs())
        .take_while(|&member| order.archive_start(member) == archive)
        .find(|&member| provides(members, member, entry))
}

/// Whether `member` is the first member of its archive to provide the name
/// of `entry`, which no other archive does: the table keeps the first
/// provider it met, in input order.
fn leads(lazy: &LazyTable, entry: EntryRef<'_>, member: usize) -> bool {
    !entry.multi() && entry.as_match(lazy).member.index() == member
}

/// The first member after `referrer` in its archive that provides the name
/// with table key `key`.
#[cold]
fn next_provider<'a, 'link, 'table, M>(members: &M, order: &ScanOrder, key: usize, referrer: usize) -> Option<usize>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
{
    let archive = order.archive_start(referrer);
    (referrer + 1..order.inputs())
        .take_while(|&member| order.archive_start(member) == archive)
        .find(|&member| defines(members, member, key, false))
}

/// Whether `member` defines the name `entry` refers to (with a real
/// definition, for a common's upgrade).
pub fn provides<'a, 'link, 'table, M>(members: &M, member: usize, entry: &QueueEntry<'_>) -> bool
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
{
    defines(members, member, entry.entry.key(), entry.upgrade_common)
}

/// Whether `member` defines the name with table key `key` (with a real
/// definition, if `real`).
fn defines<'a, 'link, 'table, M>(members: &M, member: usize, key: usize, real: bool) -> bool
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
{
    let defines = |symbol: &LazySym<'_>| match symbol {
        LazySym::StrongDef(_) => true,
        LazySym::Def(_) | LazySym::Common(_) => !real,
        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => false,
    };
    members(member).is_some_and(|(symbols, _, resolved)| {
        symbols.iter().zip(resolved).any(|(symbol, slot)| defines(symbol) && slot.is_some_and(|e| e.key() == key))
    })
}

/// Reset only per-attempt table state and extraction reporting.
pub fn forget_attempt(
    lazy: &LazyTable,
    why: Option<&mut Vec<bald_resolve_extract_types::WhyExtract<'_>>>,
    recorded: usize,
) {
    lazy.reset_states();
    if let Some(records) = why {
        records.truncate(recorded);
    }
}
