//! Which provider each name with several takes, as the archive-extraction
//! drain chooses them, and where GNU ld's scan may have chosen another.

use rustc_hash::{FxHashMap, FxHashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_queue::{NO_DEF, QueueEntry};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::{ScanOrder, Visit};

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
/// table entry, and how; kept across the drain's rounds.
#[derive(Default)]
pub struct Chosen {
    providers: FxHashMap<usize, (usize, Claim)>,
    /// A reference took, or found, another provider of such a name than
    /// the one chosen, and GNU ld's scan may have met it first.
    contested: AtomicBool,
    /// Draining in GNU ld's scan order: when its scan reads each input
    /// or extracts each member.
    pub visits: Option<Vec<Visit>>,
    /// The names more than one member of an archive provides that one of
    /// its extracted members defines, with the archive, in scan order.
    pub walked: FxHashSet<(usize, usize)>,
    /// A member queued a reference that `walks_ahead`: whether the name is
    /// still undefined once the member's speculative segment settles
    /// decides whether it contests.
    walk_ahead: AtomicBool,
    /// How many drains have started, and the first one's queue length: the
    /// references the eager inputs and the command line make.
    drains: u32,
    seeds: usize,
    /// Members extracted for a name another member of their archive, which
    /// GNU ld's scan visits once, had defined: see `settle_redefined`.
    redefined: Vec<usize>,
    /// The first regular input that defines each such name, or any name an
    /// archive provides, strongly after its first provider, by entry key.
    strong_definers: FxHashMap<usize, usize>,
}

/// Members of one archive that `settle_in_scan_order` extracts in the first
/// sweep of the archive's only visit, as far as the queue shows. A member
/// is when an input read before the archive refers to a name that it
/// provides first in the archive, as no other archive does, or a member
/// before it in the sweep does to such a name that was still undefined
/// after the drain started (a reference queued since shows it, and what is
/// defined before the drain is the same in either order). The sweep then
/// reaches it with the name undefined: only later members provide it.
pub struct FirstSweep {
    /// The archive's first input and the queue length it was found at.
    found_at: (usize, usize),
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
        let end = (archive..order.inputs())
            .find(|&member| order.archive_start(member) != archive)
            .unwrap_or(order.inputs());
        let within = |member: usize| (archive..end).contains(&member);
        let first_in = |entry: EntryRef<'_>, target: usize| leads(entry, target) && within(target);
        let mut first = vec![false; end - archive];
        // A seed not read after its provider extracts it whatever is
        // defined since, unless a member the visit extracted before
        // defines the name.
        for seed in &queue[..seeds] {
            let target = seed.target();
            if !seed.after_provider && !seed.upgrade_common && first_in(seed.entry, target) {
                first[target - archive] = true;
            }
        }
        let undefined: FxHashSet<usize> = queue[seeds..]
            .iter()
            .filter(|queued| !queued.upgrade_common && within(queued.target()))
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
                    && entry.shared_state().load(Ordering::Relaxed) == NO_DEF
                    && undefined.contains(&entry.key())
                {
                    let provider = lazy.pick(*entry, member).index();
                    if provider > member && first_in(*entry, provider) {
                        first[provider - archive] = true;
                    }
                }
            }
        }
        Self {
            found_at: (archive, queue.len()),
            archive,
            first,
        }
    }
}

impl Chosen {
    /// Drain in GNU ld's scan order, so that the first reference to choose
    /// a provider is the one its scan meets first.
    pub fn in_scan_order(lazy: &LazyTable, inputs: usize) -> Self {
        Self {
            visits: Some((0..inputs).map(|input| lazy.order().read(input)).collect()),
            ..Self::default()
        }
    }

    /// Note that the regular input at `file` defines `entry`'s name
    /// strongly after its first provider.
    pub fn note_strong_definer(&mut self, entry: EntryRef<'_>, file: usize) {
        let first = self.strong_definers.entry(entry.key()).or_insert(file);
        *first = (*first).min(file);
    }

    /// Whether a common in the member at input `member` keeps its storage
    /// rather than take `upgrade`'s definition: a regular input that GNU
    /// ld reads before it scans `upgrade` defines the name strongly, and a
    /// strong definition replaces a common, so the scan finds it defined.
    #[inline]
    pub fn upgrade_blocked(
        &self,
        order: &ScanOrder,
        entry: EntryRef<'_>,
        member: usize,
        upgrade: usize,
    ) -> bool {
        if self.strong_definers.is_empty() {
            return false;
        }
        self.strong_definers
            .get(&entry.key())
            .is_some_and(|&definer| {
                definer < member || order.key(definer, member) < order.key(upgrade, member)
            })
    }

    /// Whether the drain follows GNU ld's scan order.
    pub fn in_order(&self) -> bool {
        self.visits.is_some()
    }

    /// Whether the extraction order may have chosen another provider than
    /// GNU ld's scan order would: draining again `in_scan_order` decides.
    pub fn contested(&self) -> bool {
        self.contested.load(Ordering::Relaxed)
    }

    #[cold]
    #[inline(never)]
    pub fn contest(&self) {
        self.contested.store(true, Ordering::Relaxed);
    }

    /// Note a plain reference member `referrer` makes to a name more than
    /// one member of an archive provides, `defined` already or not. Where
    /// another member than its pick defined it, GNU ld's walk may have met
    /// the pick first. Where it is undefined, see `walks_ahead`.
    #[cold]
    #[inline(never)]
    pub fn note_dup<'a, 'link, 'table, M>(
        &self,
        (order, members): (&ScanOrder, &M),
        entry: &QueueEntry<'_>,
        referrer: usize,
        (defined, live): (bool, &[bool]),
    ) where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        if defined && !live[entry.target()] {
            self.contest();
        } else if !defined && Self::walks_ahead((order, members), entry, referrer, live) {
            self.walk_ahead.store(true, Ordering::Relaxed);
        }
    }

    /// Whether GNU ld's walk of the archive map, having extracted member
    /// `referrer` for which `entry` is undefined, goes on to a later member
    /// providing the name rather than round to the pick, which comes before
    /// `referrer` in `referrer`'s own archive. Not where the pick is `live`
    /// already: what extracted it reached it before `referrer`.
    pub fn walks_ahead<'a, 'link, 'table, M>(
        (order, members): (&ScanOrder, &M),
        entry: &QueueEntry<'_>,
        referrer: usize,
        live: &[bool],
    ) -> bool
    where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let pick = entry.target();
        entry.entry.dup()
            && pick < referrer
            && !live[pick]
            && order.archive_start(pick) == order.archive_start(referrer)
            && later_provider(members, order, entry, referrer).is_some()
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
        } else if self.visits.is_none() {
            self.redefined.push(member);
        }
    }

    /// Contest each member `note_redefined` noted since last asked unless
    /// GNU ld's scan extracts it all the same, in the first sweep of its
    /// archive's visit (see `FirstSweep`).
    #[inline]
    pub fn settle_redefined<'a, 'link, 'table, M>(
        &mut self,
        (lazy, members): (&LazyTable, &M),
        queue: &[QueueEntry<'_>],
    ) where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        if !self.redefined.is_empty() {
            self.settle_noted_redefinitions((lazy, members), queue);
        }
    }

    #[cold]
    #[inline(never)]
    fn settle_noted_redefinitions<'a, 'link, 'table, M>(
        &mut self,
        (lazy, members): (&LazyTable, &M),
        queue: &[QueueEntry<'_>],
    ) where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let mut cache = None;
        for member in std::mem::take(&mut self.redefined) {
            if !self.first_swept((lazy, members), (queue, &mut cache), member) {
                self.contest();
            }
        }
    }

    /// Note that a drain starts with `queued` references left to settle.
    pub fn start_drain(&mut self, queued: usize) {
        if self.drains == 0 {
            self.seeds = queued;
        }
        self.drains += 1;
    }

    /// Whether, where `entry` `walks_ahead` from `referrer`, GNU ld's scan
    /// defines the name before it extracts `referrer` all the same, as
    /// `settle_in_scan_order` models it, so the walk takes the pick after
    /// all. So it does where the pick is the archive's first provider of
    /// the name and a member before it in the first sweep of the archive's
    /// only visit (see `FirstSweep`) refers to the name, or is the pick:
    /// the sweep reaches the pick before `referrer` and extracts it, unless
    /// the name is defined by then.
    pub fn defined_before<'a, 'link, 'table, M>(
        &self,
        (lazy, members): (&LazyTable, &M),
        (queue, cache): (&[QueueEntry<'_>], &mut Option<FirstSweep>),
        entry: &QueueEntry<'_>,
        referrer: usize,
    ) -> bool
    where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let pick = entry.target();
        if entry.upgrade_common
            || entry.entry.multi()
            || entry.entry.shared_state().load(Ordering::Relaxed) != NO_DEF
            || lazy.order().archive_start(referrer) != lazy.order().archive_start(pick)
        {
            return false;
        }
        let key = entry.entry.key();
        let Some(sweep) = self.first_sweep((lazy, members), (queue, cache), pick) else {
            return false;
        };
        leads(entry.entry, pick)
            && (sweep.archive..=pick).any(|member| {
                sweep.first[member - sweep.archive]
                    && (member == pick || refers(members, member, key))
            })
    }

    /// Whether `member` is in the first sweep of its archive's only visit,
    /// as far as `queue` shows: then GNU ld's scan extracts it.
    fn first_swept<'a, 'link, 'table, M>(
        &self,
        (lazy, members): (&LazyTable, &M),
        (queue, cache): (&[QueueEntry<'_>], &mut Option<FirstSweep>),
        member: usize,
    ) -> bool
    where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        self.first_sweep((lazy, members), (queue, cache), member)
            .is_some_and(|sweep| sweep.first[member - sweep.archive])
    }

    /// The first sweep of the visit of `member`'s archive, found anew
    /// unless `cache` holds it for this archive and queue length. None
    /// where the archive is visited more than once, or after the first
    /// drain.
    fn first_sweep<'s, 'a, 'link, 'table, M>(
        &self,
        (lazy, members): (&LazyTable, &M),
        (queue, cache): (&[QueueEntry<'_>], &'s mut Option<FirstSweep>),
        member: usize,
    ) -> Option<&'s FirstSweep>
    where
        'link: 'a,
        'table: 'a,
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let order = lazy.order();
        let archive = order.archive_start(member);
        if self.drains != 1 || self.seeds > queue.len() || order.grouped(member) {
            return None;
        }
        if cache
            .as_ref()
            .is_none_or(|sweep| sweep.found_at != (archive, queue.len()))
        {
            *cache = Some(FirstSweep::find(
                (lazy, members),
                queue,
                self.seeds,
                archive,
            ));
        }
        cache.as_ref()
    }

    /// Whether a reference that `walks_ahead` was queued since last asked.
    pub fn take_walk_ahead(&self) -> bool {
        self.walk_ahead.swap(false, Ordering::Relaxed)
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
        if self.visits.is_none()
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
    pub fn admits(&mut self, order: &ScanOrder, entry: &QueueEntry<'_>, member: usize) -> bool {
        if entry.entry.dup()
            && (entry.upgrade_common || entry.entry.state_and_members().0 != NO_DEF)
        {
            self.note_redefined(order, member);
        }
        if entry.upgrade_common || !entry.entry.multi() {
            return true;
        }
        let chosen = self
            .providers
            .entry(entry.entry.key())
            .or_insert((member, Claim::Picked));
        match *chosen {
            (provider, _) if provider == member => true,
            // lld extracts both; GNU ld's scan may find the name defined.
            (provider, claim) => {
                let both = claim == Claim::Lld && !Self::scan_pick(entry, member);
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
    /// lld extracts both members, and so does bald. Where GNU ld's scan
    /// may extract `member` before the provider a reference to the name
    /// chose, it extracts no other.
    pub fn claim_names(
        &mut self,
        order: &ScanOrder,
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
            let chosen = *self.providers.entry(key).or_insert((member, claim));
            // A provider extracted for another name stays either way.
            if chosen.1 == Claim::Picked && chosen.0 != member && !order.backward(chosen.0, member)
            {
                *self.contested.get_mut() = true;
            }
        }
    }

    /// The table keys of the names more than one archive provides that a
    /// member defines, as a common symbol too: GNU ld finds such a name
    /// defined, so only a common upgrade extracts another provider.
    pub fn multi_names(
        (symbols, _, resolved): MemberSymbols<'_, '_, '_>,
    ) -> impl Iterator<Item = usize> {
        symbols
            .iter()
            .zip(resolved)
            .filter_map(|(symbol, entry)| match (symbol, entry) {
                (LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_), Some(entry))
                    if entry.multi() =>
                {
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
fn leads(entry: EntryRef<'_>, member: usize) -> bool {
    !entry.multi() && entry.as_match().member.index() == member
}

/// Whether `member` makes a strong reference to the name with table key
/// `key`.
fn refers<'a, 'link, 'table, M>(members: &M, member: usize, key: usize) -> bool
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
{
    members(member).is_some_and(|(symbols, _, resolved)| {
        let mut slots = symbols.iter().zip(resolved);
        slots.any(|(symbol, slot)| {
            matches!(symbol, LazySym::StrongUndef(_)) && slot.is_some_and(|e| e.key() == key)
        })
    })
}

/// Whether `member` defines the name `entry` refers to (with a real
/// definition, for a common's upgrade).
pub fn provides<'a, 'link, 'table, M>(members: &M, member: usize, entry: &QueueEntry<'_>) -> bool
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
{
    let key = entry.entry.key();
    let defines = |symbol: &LazySym<'_>| match symbol {
        LazySym::StrongDef(_) => true,
        LazySym::Def(_) | LazySym::Common(_) => !entry.upgrade_common,
        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => false,
    };
    members(member).is_some_and(|(symbols, _, resolved)| {
        let mut slots = symbols.iter().zip(resolved);
        slots.any(|(symbol, slot)| defines(symbol) && slot.is_some_and(|e| e.key() == key))
    })
}
