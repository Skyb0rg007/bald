//! The archive-extraction worklist's entries, and the provider chosen for
//! each name more than one archive provides, which the drain consults.

use rustc_hash::FxHashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{EntryRef, LazyTable, MemberIndex};
use bald_resolve_scan_order::{ScanOrder, Visit};

/// Definition states, in the order a definition overrides another.
pub const NO_DEF: u8 = 0;
pub const WEAK_DEF: u8 = 1;
pub const COMMON_DEF: u8 = 2;
pub const REAL_DEF: u8 = 3;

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
    /// The input shares a group with that archive, which GNU ld scans
    /// again before anything after the group.
    pub in_group: bool,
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
            in_group: false,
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
            in_group: false,
            local: false,
        }
    }

    /// A plain reference from the eager input at position `file`.
    #[inline]
    pub fn reference_from(lazy: &LazyTable, entry: EntryRef<'table>, file: usize) -> Self {
        let member = lazy.pick(entry, file);
        let after_provider = file > member.index();
        Self {
            after_provider,
            in_group: after_provider && !lazy.order().backward(member.index(), file),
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
    /// The first regular input that defines each such name, or any name an
    /// archive provides, strongly after its first provider, by entry key.
    strong_definers: FxHashMap<usize, usize>,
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
    /// otherwise.
    #[inline]
    pub fn admits(&mut self, order: &ScanOrder, entry: &QueueEntry<'_>, member: usize) -> bool {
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
