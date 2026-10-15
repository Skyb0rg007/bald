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
//! defines are defined. Which reference comes first is GNU ld's scan order,
//! not the queue's: where a reference meets another provider than the one
//! chosen and the scan may have met it first, `Chosen` records the contest,
//! and the caller drains again `in_scan_order`.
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
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicBool, Ordering};

use bald_input_types::{FileId, GsymMeta, LazySym};
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{EntryRef, LazyTable, MemberIndex, raise_definition_state};
use bald_resolve_scan_order::{ScanOrder, Visit};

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
    visits: Option<Vec<Visit>>,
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
    fn contest(&self) {
        self.contested.store(true, Ordering::Relaxed);
    }

    /// Note a reference from `referrer` to a name more than one archive
    /// provides that is defined already. Its pick may be the provider GNU
    /// ld's scan extracts unless what was chosen comes from an archive the
    /// scan passed before reading `referrer`.
    #[cold]
    #[inline(never)]
    fn note_defined(&self, lazy: &LazyTable, entry: EntryRef<'_>, referrer: usize) {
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
    fn admits(&mut self, order: &ScanOrder, entry: &QueueEntry<'_>, member: usize) -> bool {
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
    fn claim_names(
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
    fn multi_names(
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

/// The drain's mutable state. `causes` is kept in lockstep with `queue` only
/// when `want_why` is set.
pub struct DrainState<'s, 'link, 'table> {
    pub lazy: &'table LazyTable,
    pub queue: &'s mut Vec<QueueEntry<'table>>,
    pub causes: &'s mut Vec<Cause<'link>>,
    pub live: &'s mut [bool],
    pub chosen: &'s mut Chosen,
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
        chosen,
        own_pool,
    } = state;

    let late = take_late_references(queue, causes, want_why, chosen.in_order());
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
        own_pool,
        &mut head,
        &mut on_extract,
        speculation_min,
    )?;
    // Each late reference is decided once everything read before it has
    // settled, and what it extracts settles before the next one.
    for (entry, cause) in late {
        if entry.settled() && entry.in_group {
            // What defines the name may come after the group, where GNU
            // ld's next pass over it extracts the member first.
            chosen.contest();
        }
        if entry.settled() || live[entry.target()] {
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
            own_pool,
            &mut head,
            &mut on_extract,
            speculation_min,
        )?;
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
    if chosen.visits.is_some() {
        return settle_in_scan_order(
            lazy, chosen, members, rename, queue, causes, live, head, on_extract,
        );
    }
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

/// Drain the queue from `head` in GNU ld's scan order: each reference
/// extracts its member when the scan next visits the member's archive after
/// reading or extracting the referrer, so the first reference to take a
/// provider of a name more than one archive provides is the one GNU ld's
/// scan meets first, and no member that only another provider pulls in is
/// extracted. Within a visit GNU ld walks the archive's map in member
/// order, again until a sweep extracts nothing, and extracts a member for
/// a name still undefined then: a reference to a member before the one
/// that made it waits for the next sweep, and one to a name a member
/// extracted in the visit defines extracts nothing. Serial, and `causes`
/// name every reference's referrer.
#[expect(clippy::too_many_arguments)]
#[cold]
#[inline(never)]
fn settle_in_scan_order<'a, 'link, 'table, M, R, E>(
    lazy: &'table LazyTable,
    chosen: &mut Chosen,
    members: &M,
    rename: &R,
    queue: &mut Vec<QueueEntry<'table>>,
    causes: &mut Vec<Cause<'link>>,
    live: &mut [bool],
    head: &mut usize,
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
    let mut pending = BinaryHeap::new();
    for (position, entry) in queue.iter().enumerate().skip(*head) {
        let from = match (causes.get(position), &chosen.visits) {
            (Some(&(_, WhyReferrer::File(file))), Some(visits)) => visits[file.index()],
            _ => Visit::default(),
        };
        let target = entry.target();
        pending.push(Reverse((
            order.next_visit(target, from),
            0u32,
            target,
            position,
        )));
    }
    *head = queue.len();
    // The names the members extracted in the current visit define, as
    // commons too.
    let mut defined: (Visit, FxHashSet<usize>) = Default::default();
    while let Some(Reverse((visit, sweep, _, position))) = pending.pop() {
        if defined.0 != visit {
            defined = (visit, FxHashSet::default());
        }
        let entry = queue[position];
        if !entry.upgrade_common && defined.1.contains(&entry.entry.key()) {
            continue;
        }
        let extracted = serial_step(
            lazy, chosen, members, rename, true, queue, causes, live, position, on_extract,
        )?;
        let Some(extracted) = extracted else {
            continue;
        };
        if let Some(visits) = &mut chosen.visits {
            visits[extracted] = visit;
        }
        if let Some((symbols, _, resolved)) = members(extracted) {
            let definitions = symbols.iter().zip(resolved).filter_map(|(symbol, entry)| {
                let definition = !matches!(symbol, LazySym::StrongUndef(_) | LazySym::WeakUndef(_));
                entry.filter(|_| definition).map(|entry| entry.key())
            });
            defined.1.extend(definitions);
        }
        for (position, entry) in queue.iter().enumerate().skip(*head) {
            let (next, sweep) = order.next_sweep(entry.target(), (visit, sweep), extracted);
            pending.push(Reverse((next, sweep, entry.target(), position)));
        }
        *head = queue.len();
    }
    Ok(())
}

/// Decide the reference at `position`, and return the member it extracts.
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
) -> Result<Option<usize>>
where
    'link: 'a,
    'table: 'a,
    M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
    E: FnMut(usize, Option<Cause<'link>>),
{
    let none = Ok(None);
    if let Some(ahead) = queue.get(position + 16) {
        ahead.entry.prefetch();
    }
    let entry = queue[position];
    // A plain reference was queued while its symbol had no definition; one
    // raised since does not stop it from extracting its provider, unless
    // the reference was read after that provider's archive.
    let member = if entry.upgrade_common {
        if entry.entry.state_and_members().0 != COMMON_DEF {
            // A member another upgrade took defines the name: GNU ld's scan
            // may reach this one's archive first.
            if entry.entry.multi() && entry.member.is_some_and(|m| !live[m.index()]) {
                chosen.contest();
            }
            return none;
        }
        entry.member
    } else if entry.settled() {
        return none;
    } else {
        entry.member
    };
    let Some(member) = member else {
        return none;
    };
    let member = member.index();
    if live[member] || !chosen.admits(lazy.order(), &entry, member) {
        return none;
    }
    live[member] = true;
    on_extract(member, causes.get(position).copied());
    if let Some(symbols) = members(member) {
        chosen.claim_names(lazy.order(), &entry, member, Chosen::multi_names(symbols));
        raise_definitions(symbols)?;
        let (entries, member_causes) =
            references(lazy, chosen, symbols, rename, want_why, member, live);
        queue.extend(entries);
        causes.extend(member_causes);
    }
    Ok(Some(member))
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
    chosen: &Chosen,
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
                    if entry.multi() {
                        chosen.note_defined(lazy, entry, member);
                    }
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
                // GNU ld scans no archive it has passed for the upgrade.
                if let Some(entry) = entry {
                    let upgrade = lazy.pick_strong(entry, member);
                    entries.push(QueueEntry {
                        member: upgrade
                            .filter(|upgrade| !lazy.order().backward(upgrade.index(), member)),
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
        on_drain_pool(pool, || {
            claim_segment(segment, live, (chosen, lazy.order()), members)
        })
    };
    for &(offset, member) in &claimed {
        live[member] = true;
        on_extract(member, causes.get(head + offset).copied());
    }
    let live: &[bool] = live;
    let chosen: &Chosen = chosen;
    let found = on_drain_pool(pool, || -> Result<Vec<_>> {
        // References are found before any claimed member's definitions are
        // raised, so each sees the state at the segment start.
        let mut found: Vec<_> = claimed
            .par_iter()
            .map(|&(_, member)| {
                members(member).map_or_else(Default::default, |symbols| {
                    references(lazy, chosen, symbols, rename, want_why, member, live)
                })
            })
            .collect();
        let raised: Vec<Result<()>> = claimed
            .par_iter()
            .map(|&(_, member)| members(member).map_or(Ok(()), raise_definitions))
            .collect();
        raised.into_iter().collect::<Result<()>>()?;
        drop_defined_earlier(members, (lazy, chosen), &claimed, &mut found, want_why);
        Ok(found)
    })?;
    bald_parallel_write::append_runs(
        pool,
        queue,
        found.iter().map(|(entries, _)| entries.as_slice()),
    );
    bald_parallel_write::append_runs(
        pool,
        causes,
        found
            .iter()
            .map(|(_, member_causes)| member_causes.as_slice()),
    );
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
    (chosen, order): (&mut Chosen, &ScanOrder),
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
            if taken[slot] || !chosen.admits(order, &segment[offset], member) {
                return false;
            }
            taken[slot] = true;
            chosen.claim_names(order, &segment[offset], member, names[slot].iter().copied());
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
    (lazy, chosen): (&LazyTable, &Chosen),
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
                let kept = (first_definer.get(&entry.entry.key()))
                    .is_none_or(|&definer| definer > position);
                if !kept && entry.entry.multi() {
                    chosen.note_defined(lazy, entry.entry, claimed[position].1);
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

#[cold]
#[inline(never)]
fn missing_lazy_definition() -> anyhow::Error {
    bald_error::internal("lazy definition is missing from its extraction table")
}
