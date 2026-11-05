//! Preserve parse-time names before extraction and wrapping rewrite file maps.
use bald_input_types::{FileRef, GsymMeta, LazySym, RawInput};
use rustc_hash::{FxHashMap, FxHashSet};
mod epochs;
/// How an input inserts a name into lld's symbol table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Insertion {
    Defined = 0,
    /// An archive member's definition, available to extract.
    Lazy = 1,
    StrongUndef = 2,
    WeakUndef = 3,
}
impl Insertion {
    /// The steering bit this insertion sets on its name (see `Slot`).
    fn steering(self) -> u8 {
        match self {
            Self::Lazy => AVAILABLE,
            Self::StrongUndef => DEMANDED,
            Self::Defined | Self::WeakUndef => 0,
        }
    }
}
/// Steering bits: a name loads its first defining member once it is both
/// available lazily and demanded by a strong reference.
const AVAILABLE: u8 = 1;
const DEMANDED: u8 = 2;
const LOADS: u8 = AVAILABLE | DEMANDED;
fn kind(undefined: bool, weak: bool) -> Insertion {
    if !undefined {
        Insertion::Defined
    } else if weak {
        Insertion::WeakUndef
    } else {
        Insertion::StrongUndef
    }
}
/// (input position, name, insertion kind, the name's parse-time hashes);
/// a 32-bit position keeps millions of these at 32 bytes.
pub type Name<'a> = (u32, &'a [u8], Insertion, Option<&'a GsymMeta>);
pub fn names<'a>(storage: &'a bald_input_storage::LinkStorage, raw: &[RawInput<'a>]) -> Vec<Name<'a>> {
    use rayon::prelude::*;
    // Only the first member of an indexed archive contributes, with the
    // whole index: decide that in input order, then collect in parallel.
    enum Source<'a> {
        Skip,
        /// The archive whose recorded index this member stands for; its
        /// names are split out in the parallel pass.
        Index(&'a str),
        Own,
    }
    let mut archives = FxHashSet::default();
    let sources: Vec<Source<'a>> = (raw.iter())
        .map(|unit| {
            let RawInput::Member(member) = unit else {
                return Source::Own;
            };
            let archive = &member.name[..member.archive_name_len as usize];
            if archive.is_empty() {
                return Source::Own;
            }
            if archives.contains(archive) {
                return Source::Skip;
            }
            if storage.has_archive_symbols(archive) {
                archives.insert(archive);
                Source::Index(archive)
            } else {
                Source::Own
            }
        })
        .collect();
    // Millions of names: count each input's first, then write every input's
    // names straight into its own slice of the result, in parallel. Indexed
    // archives, few and costly to split, are materialized while counting.
    enum Part<'a> {
        Count(usize),
        Names(Vec<Name<'a>>),
    }
    let defines = |s: &LazySym<'_>| matches!(s, LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_));
    let parts: Vec<Part<'a>> = (raw.par_iter().zip(&sources).enumerate())
        .map(|(position, (unit, source))| match (unit, source) {
            (_, Source::Skip) | (RawInput::Lto(_), Source::Own) => Part::Count(0),
            (_, Source::Index(archive)) => {
                let position = u32::try_from(position).expect("fewer than 2^32 inputs");
                Part::Names(
                    (storage.archive_symbols(archive).into_iter().flatten())
                        .map(|name| (position, name, Insertion::Lazy, None))
                        .collect(),
                )
            }
            (RawInput::Object(file), Source::Own) => Part::Count(file.symbols.len() - file.first_global),
            (RawInput::Member(member), Source::Own) => Part::Count(member.syms.iter().filter(|s| defines(s)).count()),
            (RawInput::Dso(dso), Source::Own) => {
                Part::Count(dso.defs.len() + dso.refs.iter().filter(|reference| reference.symbol_index != 0).count())
            }
        })
        .collect();
    let total = parts.iter().map(|part| match part {
        Part::Count(count) => *count,
        Part::Names(names) => names.len(),
    });
    let total: usize = total.sum();
    let mut out: Vec<Name<'a>> = Vec::with_capacity(total);
    let mut rest = &mut out.spare_capacity_mut()[..total];
    let mut slots = Vec::with_capacity(parts.len());
    for part in &parts {
        let len = match part {
            Part::Count(count) => *count,
            Part::Names(names) => names.len(),
        };
        let (head, tail) = std::mem::take(&mut rest).split_at_mut(len);
        slots.push(head);
        rest = tail;
    }
    (slots.into_par_iter().zip(parts).zip(raw.par_iter().zip(sources)).enumerate()).for_each(
        |(position, ((slot, part), (unit, source)))| {
            let position = u32::try_from(position).expect("fewer than 2^32 inputs");
            let mut written = 0;
            let mut put = |name: Name<'a>| {
                slot[written].write(name);
                written += 1;
            };
            match (part, unit, source) {
                (Part::Names(names), _, _) => names.into_iter().for_each(&mut put),
                (Part::Count(_), RawInput::Object(file), Source::Own) => {
                    let symbols = &file.symbols[file.first_global..];
                    let meta = |at: usize| file.gsym_meta.get(at).filter(|_| file.gsym_meta.len() == symbols.len());
                    for (at, s) in symbols.iter().enumerate() {
                        put((position, file.sym_name(s), kind(s.is_undef(), s.binding() == 2), meta(at)));
                    }
                }
                (Part::Count(_), RawInput::Member(member), Source::Own) => {
                    let meta = |at: usize| member.meta.get(at).filter(|_| member.meta.len() == member.syms.len());
                    for (at, s) in member.syms.iter().enumerate() {
                        if let LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) = s {
                            put((position, *n, Insertion::Lazy, meta(at)));
                        }
                    }
                }
                (Part::Count(count), RawInput::Dso(dso), Source::Own) => {
                    let mut names = Vec::with_capacity(count);
                    names.extend(dso.defs.iter().map(|(&name, symbol)| (dso.definition_index(symbol), name)));
                    // Undefined dynsyms rank names without steering archive
                    // extraction, in the same order as the definitions.
                    names.extend(dso.refs.iter().filter(|r| r.symbol_index != 0).map(|r| (r.symbol_index, r.name)));
                    names.sort_unstable_by_key(|&(index, _)| index);
                    names.into_iter().for_each(|(_, name)| put((position, name, Insertion::Defined, None)));
                }
                (Part::Count(_), RawInput::Lto(_), _) | (Part::Count(_), _, Source::Skip | Source::Index(_)) => {}
            }
            assert_eq!(written, slot.len(), "an input's LLD insertion names changed while written");
        },
    );
    // SAFETY: every slot partitions `out`'s first `total` elements and was
    // fully written, as each assertion above checked.
    unsafe { out.set_len(total) };
    out
}

const NONE: u32 = u32::MAX;
/// LLD symbol-table ranks: `leading`, then `names` in the order LLD inserts
/// them (expanding each selected archive member where the parse of its lazy
/// definition caused it to load), then every remaining global in file order.
/// Names resolve to globals in parallel and the replay tracks globals: a
/// name with no global gets no rank, and it steers the replay only when a
/// loaded member defines it, so only those names are interned.
pub fn insertion_ranks<'a>(
    resolution: &bald_resolve_types::Resolution<'_>,
    leading: impl Iterator<Item = &'a [u8]>,
    names: &[Name<'a>],
    members: &[(usize, FileRef<'a>)],
    roots: impl Iterator<Item = &'a [u8]>,
) -> Vec<usize> {
    plan(resolution, leading, names, members, roots).replay(true).finish(resolution)
}
/// `insertion_ranks` with its name lookups done: what the serial member
/// replay needs, which reads no resolution state, so it can run alongside
/// later passes that leave the global identities and file maps alone.
pub struct RankPlan<'m, 'a> {
    table: Table,
    keys: Vec<u32>,
    names: &'m [Name<'a>],
    members: &'m [(usize, FileRef<'a>)],
    /// Each member's global keys, or `None` when no member replay is needed.
    member_keys: Option<Vec<Vec<u32>>>,
}
/// Ranks assigned by the replay; `finish` ranks the remaining globals.
pub struct Replayed {
    table: Table,
}
pub fn plan<'m, 'a>(
    resolution: &bald_resolve_types::Resolution<'_>,
    leading: impl Iterator<Item = &'a [u8]>,
    names: &'m [Name<'a>],
    members: &'m [(usize, FileRef<'a>)],
    roots: impl Iterator<Item = &'a [u8]>,
) -> RankPlan<'m, 'a> {
    use rayon::prelude::*;
    let globals = resolution.globals.len();
    let id = |name: &[u8]| resolution.lookup_idx(name).map_or(NONE, |id| id.index() as u32);
    // Parse-time hashes, when a name has them, spare rehashing millions of
    // long mangled names; a lookup by them is the same table probe.
    let hashed = |name: &[u8], meta: Option<&GsymMeta>| match meta {
        Some(meta) if meta.len as usize == name.len() => {
            resolution.lookup_hashed(meta.h, meta.c, name.len()).map_or(NONE, |id| id.index() as u32)
        }
        _ => id(name),
    };
    let mut table = Table { slots: vec![Slot::EMPTY; globals], globals, next: 0 };
    for name in leading {
        table.rank(id(name));
    }
    let mut keys: Vec<u32> = if rayon::current_num_threads() == 1 {
        names.iter().map(|&(_, name, _, meta)| hashed(name, meta)).collect()
    } else {
        names.par_iter().map(|&(_, name, _, meta)| hashed(name, meta)).collect()
    };
    let single_lazy = |members: &[(usize, FileRef<'a>)]| {
        if let [(at, file)] = members
            && let [symbol] = &file.symbols[file.first_global..]
            && !symbol.is_undef()
        {
            let defined = file.sym_name(symbol);
            return names.iter().any(|&(position, name, kind, _)| {
                kind == Insertion::Lazy && position as usize <= *at && name == defined
            });
        }
        false
    };
    if members.is_empty() || single_lazy(members) {
        return RankPlan { table, keys, names, members, member_keys: None };
    }
    // A few members can hold most of the globals: split those too.
    let mut member_keys: Vec<Vec<u32>> = members
        .par_iter()
        .map(|(_, file)| {
            let symbols = &file.symbols[file.first_global..];
            let meta = (file.gsym_meta.len() == symbols.len()).then_some(file.gsym_meta);
            // The parse-time row carries the length too: no strlen per symbol.
            let key = |(at, s): (usize, &_)| match meta {
                Some(meta) => (resolution.lookup_hashed(meta[at].h, meta[at].c, meta[at].len as usize))
                    .map_or(NONE, |id| id.index() as u32),
                None => id(file.sym_name(s)),
            };
            if symbols.len() >= 1 << 14 {
                symbols.par_iter().enumerate().map(key).collect()
            } else {
                symbols.iter().enumerate().map(key).collect()
            }
        })
        .collect();
    // Definitions with no global are interned in first-occurrence order;
    // find them in parallel and intern only those, in order.
    let unnamed: Vec<Vec<&'a [u8]>> = (members.par_iter().zip(&member_keys))
        .map(|((_, file), keys)| {
            (file.symbols[file.first_global..].iter().zip(keys))
                .filter(|&(symbol, &key)| key == NONE && !symbol.is_undef())
                .map(|(symbol, _)| file.sym_name(symbol))
                .collect()
        })
        .collect();
    let mut extra: FxHashMap<&'a [u8], u32> = FxHashMap::default();
    for name in unnamed.into_iter().flatten() {
        let next = (globals + extra.len()) as u32;
        extra.entry(name).or_insert(next);
    }
    let interned = |key: u32, name: &[u8]| if key == NONE { extra.get(name).copied().unwrap_or(NONE) } else { key };
    if !extra.is_empty() {
        keys.par_iter_mut().zip(names).for_each(|(key, &(_, name, _, _))| *key = interned(*key, name));
        member_keys.par_iter_mut().zip(members).for_each(|(keys, (_, file))| {
            for (key, symbol) in keys.iter_mut().zip(&file.symbols[file.first_global..]) {
                *key = interned(*key, file.sym_name(symbol));
            }
        });
    }
    table.slots.resize(globals + extra.len(), Slot::EMPTY);
    // Each key's first defining member: the least member index, found in parallel.
    {
        use std::sync::atomic::{AtomicU32, Ordering};
        let first: Vec<AtomicU32> = (0..table.slots.len()).into_par_iter().map(|_| AtomicU32::new(NONE)).collect();
        (members.par_iter().zip(&member_keys).enumerate()).for_each(|(index, ((_, file), keys))| {
            for (symbol, &key) in file.symbols[file.first_global..].iter().zip(keys) {
                if key != NONE && !symbol.is_undef() {
                    first[key as usize].fetch_min(index as u32, Ordering::Relaxed);
                }
            }
        });
        (table.slots.par_iter_mut().zip(first)).for_each(|(slot, first)| slot.definition = first.into_inner());
    }
    for root in roots {
        let key = interned(id(root), root);
        if key != NONE {
            table.slots[key as usize].steering |= DEMANDED;
        }
    }
    RankPlan { table, keys, names, members, member_keys: Some(member_keys) }
}
impl RankPlan<'_, '_> {
    /// Insert `names` in LLD's order, expanding members as their lazy
    /// definitions load them. `parallel` replays only the events that steer
    /// member loading serially and ranks with parallel passes; without it,
    /// one thread does everything, which suits running beside other work.
    pub fn replay(self, parallel: bool) -> Replayed {
        let RankPlan { mut table, keys, names, members, member_keys } = self;
        let parallel = parallel && rayon::current_num_threads() > 1;
        let Some(member_keys) = member_keys else {
            if parallel && keys.len() < (u32::MAX - 1) as usize {
                epochs::rank(&mut table, &[keys.as_slice()], |&key| key);
            } else {
                keys.into_iter().for_each(|key| table.rank(key));
            }
            return Replayed { table };
        };
        if parallel && epochs::replay(&mut table, &keys, names, members, &member_keys) {
            return Replayed { table };
        }
        let mut replay =
            IdReplay { members, member_keys: &member_keys, emitted: vec![false; members.len()], pending: Vec::new() };
        let mut next_member = 0;
        for (&(position, _, kind, _), &key) in names.iter().zip(&keys) {
            let position = position as usize;
            while next_member < members.len() && members[next_member].0 < position {
                replay.expand(next_member, &mut table);
                replay.drain(position, &mut table);
                next_member += 1;
            }
            replay.pending.push((key, kind));
            replay.drain(position, &mut table);
        }
        for index in 0..members.len() {
            replay.expand(index, &mut table);
            replay.drain(usize::MAX, &mut table);
        }
        Replayed { table }
    }
}
impl Replayed {
    /// Every global's rank: the replay's, then every remaining global in file order.
    pub fn finish(self, resolution: &bald_resolve_types::Resolution<'_>) -> Vec<usize> {
        use rayon::prelude::*;
        let mut table = self.table;
        let files: Vec<&[bald_input_types::GlobalId]> = resolution.file_globals.iter().map(|ids| &**ids).collect();
        if rayon::current_num_threads() > 1
            && files.iter().map(|ids| ids.len()).sum::<usize>() < (u32::MAX - 1) as usize - table.next as usize
        {
            // Every remaining global in file order: a first-occurrence rank.
            epochs::rank(&mut table, &files, |id| id.index() as u32);
            return table.slots[..table.globals]
                .par_iter()
                .map(|slot| if slot.rank == NONE { usize::MAX } else { slot.rank as usize })
                .collect();
        }
        let mut next = table.next as usize;
        let rank = |slot: &Slot| {
            if slot.rank == NONE { usize::MAX } else { slot.rank as usize }
        };
        let mut ranks: Vec<usize> = if rayon::current_num_threads() == 1 {
            table.slots[..table.globals].iter().map(rank).collect()
        } else {
            table.slots[..table.globals].par_iter().map(rank).collect()
        };
        for id in resolution.file_globals.iter().flat_map(|ids| ids.iter()) {
            if ranks[id.index()] == usize::MAX {
                ranks[id.index()] = next;
                next += 1;
            }
        }
        ranks
    }
}
/// What the ranking and the member replay know of one global (or interned)
/// identity, kept together so each replayed name touches one slot.
#[derive(Clone, Copy)]
struct Slot {
    /// Its rank, or `NONE`; only globals are ranked.
    rank: u32,
    /// The first member defining it, or `NONE`.
    definition: u32,
    /// `AVAILABLE` and `DEMANDED` bits, as the parallel replay folds them.
    steering: u8,
}
impl Slot {
    const EMPTY: Self = Self { rank: NONE, definition: NONE, steering: 0 };
}
struct Table {
    slots: Vec<Slot>,
    globals: usize,
    next: u32,
}
impl Table {
    /// Rank a global the first time it is inserted; `NONE` and interned
    /// names get no rank.
    fn rank(&mut self, key: u32) {
        if (key as usize) < self.globals && self.slots[key as usize].rank == NONE {
            self.slots[key as usize].rank = self.next;
            self.next += 1;
        }
    }
}
/// The member replay over global (or interned) identities; `NONE` steers nothing.
struct IdReplay<'m, 'a> {
    members: &'m [(usize, FileRef<'a>)],
    member_keys: &'m [Vec<u32>],
    emitted: Vec<bool>,
    pending: Vec<(u32, Insertion)>,
}
impl IdReplay<'_, '_> {
    fn expand(&mut self, index: usize, table: &mut Table) {
        if self.emitted[index] {
            return;
        }
        self.emitted[index] = true;
        // ObjFile inserts all globals before resolving any undefineds that
        // can recursively extract another member.
        for &key in &self.member_keys[index] {
            table.rank(key);
        }
        let file = self.members[index].1;
        let symbols = file.symbols[file.first_global..].iter().zip(&self.member_keys[index]);
        self.pending.extend(symbols.rev().map(|(s, &key)| (key, kind(s.is_undef(), s.binding() == 2))));
    }
    fn drain(&mut self, position: usize, table: &mut Table) {
        while let Some((key, kind)) = self.pending.pop() {
            table.rank(key);
            if key == NONE {
                continue;
            }
            let slot = &mut table.slots[key as usize];
            let bit = kind.steering();
            slot.steering |= bit;
            if bit != 0 && slot.steering == LOADS {
                let index = slot.definition;
                if index != NONE && self.members[index as usize].0 <= position {
                    self.expand(index as usize, table);
                }
            }
        }
    }
}
