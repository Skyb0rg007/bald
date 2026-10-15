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

    /// Note a reference from eager input `file` read after its pick in the
    /// pick's group: the drain settles it last, where GNU ld's scan takes
    /// it up on the group's next pass, which matters only where another
    /// provider of the name may be extracted in between.
    #[inline]
    pub fn note_seed(&self, order: &ScanOrder, entry: &QueueEntry<'_>, file: usize) {
        if entry.after_provider
            && (entry.entry.multi() || entry.entry.dup())
            && !order.backward(entry.target(), file)
        {
            self.contest();
        }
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
    /// archive had defined already. Within one visit GNU ld's walk reaches
    /// the first provider of a name before any other, so the two orders
    /// differ only for an archive its group's passes visit again.
    #[cold]
    #[inline(never)]
    pub fn note_redefined(&self, order: &ScanOrder, member: usize) {
        if order.grouped(member) {
            self.contest();
        }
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
    /// since, GNU ld may have extracted that one on an earlier visit of the
    /// archive, in its group, and found the name defined (`note_redefined`).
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
    /// member defines.
    pub fn multi_names(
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
