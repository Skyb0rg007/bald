//! Preserve parse-time names before extraction and wrapping rewrite file maps.
use bald_dynamic::DsoRefKind;
use bald_input_types::{FileRef, GlobalId, GsymMeta, LazySym, RawInput};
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
/// An inserted name's input position and kind: what the replay reads.
// Object names are inserted as a whole before resolving their undefineds.
type Entry = (u32, Insertion, bool);

/// The names lld inserts, in input order. An input object's names are its
/// own global symbols, which resolution maps to globals already: those stay
/// unmaterialized (`Part::Object`) until `plan` reads their globals.
#[derive(Default)]
pub struct Insertions<'a> {
    names: Vec<Name<'a>>,
    parts: Vec<Part<'a>>,
}

#[derive(Clone)]
enum Part<'a> {
    /// A run of `Insertions::names`.
    Names(std::ops::Range<usize>),
    /// An input object at this position.
    Object(u32, FileRef<'a>),
}

/// Runs longer than this are split: one indexed archive can name hundreds
/// of thousands of symbols, each looked up in a parallel pass by part.
const NAMES_PER_PART: usize = 1 << 13;

/// Append `range` of the names as parts of at most `NAMES_PER_PART`.
fn push_names(parts: &mut Vec<Part<'_>>, range: std::ops::Range<usize>) {
    parts.extend(
        (range.clone().step_by(NAMES_PER_PART))
            .map(|start| Part::Names(start..(start + NAMES_PER_PART).min(range.end))),
    );
}

impl<'a> Part<'a> {
    fn len(&self) -> usize {
        match self {
            Part::Names(range) => range.len(),
            Part::Object(_, file) => file.symbols.len() - file.first_global,
        }
    }
}

impl<'a> Insertions<'a> {
    /// Names already materialized, in input order.
    pub fn from_names(names: Vec<Name<'a>>) -> Self {
        let mut parts = Vec::new();
        push_names(&mut parts, 0..names.len());
        Self { names, parts }
    }
}

pub fn names<'a>(storage: &'a bald_input_storage::LinkStorage, raw: &[RawInput<'a>]) -> Insertions<'a> {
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
    let mut direct_objects = raw.len() <= NAMES_PER_PART;
    let sources: Vec<Source<'a>> = (raw.iter())
        .map(|unit| {
            let member = match unit {
                RawInput::Object(_) => return Source::Own,
                RawInput::Member(member) => member,
                RawInput::Lto(_) | RawInput::Dso(_) => {
                    direct_objects = false;
                    return Source::Own;
                }
            };
            direct_objects = false;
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
    // Direct objects already carry their lazy name view; small homogeneous
    // input sets need no archive counting or name-materialization passes.
    if direct_objects {
        let parts = raw
            .iter()
            .enumerate()
            .filter_map(|(position, unit)| match unit {
                RawInput::Object(file) if file.symbols.len() > file.first_global => {
                    Some(Part::Object(u32::try_from(position).expect("fewer than 2^32 inputs"), file))
                }
                RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
            })
            .collect();
        return Insertions { names: Vec::new(), parts };
    }
    // Count each other input's names first, then write them straight into
    // its own slice of the result, in parallel. Indexed archives, few and
    // costly to split, are materialized while counting.
    enum Pending<'a> {
        Counted(usize),
        Names(Vec<Name<'a>>),
        Object,
    }
    impl Pending<'_> {
        fn len(&self) -> usize {
            match self {
                Pending::Counted(count) => *count,
                Pending::Names(names) => names.len(),
                Pending::Object => 0,
            }
        }
    }
    let defines = |s: &LazySym<'_>| matches!(s, LazySym::Def(_) | LazySym::StrongDef(_) | LazySym::Common(_));
    let counts: Vec<Pending<'a>> = (raw.par_iter().zip(&sources).enumerate())
        .map(|(position, (unit, source))| match (unit, source) {
            (_, Source::Skip) | (RawInput::Lto(_), Source::Own) => Pending::Counted(0),
            (_, Source::Index(archive)) => {
                let position = u32::try_from(position).expect("fewer than 2^32 inputs");
                Pending::Names(
                    (storage.archive_symbols(archive).into_iter().flatten())
                        .map(|name| (position, name, Insertion::Lazy, None))
                        .collect(),
                )
            }
            (RawInput::Object(_), Source::Own) => Pending::Object,
            (RawInput::Member(member), Source::Own) => {
                Pending::Counted(member.syms.iter().filter(|s| defines(s)).count())
            }
            (RawInput::Dso(dso), Source::Own) => {
                Pending::Counted(dso.defs.len() + dso.refs.iter().filter(|r| r.kind != DsoRefKind::Needed).count())
            }
        })
        .collect();
    let total: usize = counts.iter().map(Pending::len).sum();
    let mut out: Vec<Name<'a>> = Vec::with_capacity(total);
    let mut rest = &mut out.spare_capacity_mut()[..total];
    let mut slots = Vec::with_capacity(counts.len());
    let mut parts = Vec::new();
    let mut at = 0;
    for (position, (count, unit)) in counts.iter().zip(raw).enumerate() {
        let len = count.len();
        let (head, tail) = std::mem::take(&mut rest).split_at_mut(len);
        slots.push(head);
        rest = tail;
        match (count, unit) {
            (Pending::Object, RawInput::Object(file)) => {
                let position = u32::try_from(position).expect("fewer than 2^32 inputs");
                if file.symbols.len() > file.first_global {
                    parts.push(Part::Object(position, file));
                }
            }
            _ if len != 0 => push_names(&mut parts, at..at + len),
            _ => {}
        }
        at += len;
    }
    (slots.into_par_iter().zip(counts).zip(raw.par_iter().zip(sources)).enumerate()).for_each(
        |(position, ((slot, count), (unit, source)))| {
            let position = u32::try_from(position).expect("fewer than 2^32 inputs");
            let mut written = 0;
            let mut put = |name: Name<'a>| {
                slot[written].write(name);
                written += 1;
            };
            match (count, unit, source) {
                (Pending::Names(names), _, _) => names.into_iter().for_each(&mut put),
                (Pending::Counted(_), RawInput::Member(member), Source::Own) => {
                    let meta = |at: usize| member.meta.get(at).filter(|_| member.meta.len() == member.syms.len());
                    for (at, s) in member.syms.iter().enumerate() {
                        if let LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) = s {
                            put((position, *n, Insertion::Lazy, meta(at)));
                        }
                    }
                }
                (Pending::Counted(_), RawInput::Dso(dso), Source::Own) => {
                    let mut symbols: Vec<_> = dso
                        .defs
                        .iter()
                        .map(|(&name, symbol)| (dso.definition_index(symbol), name, Insertion::Defined))
                        .chain(
                            dso.refs
                                .iter()
                                .filter(|r| r.kind != DsoRefKind::Needed)
                                .map(|r| (r.symbol_index, r.name, kind(true, r.kind == DsoRefKind::Weak))),
                        )
                        .collect();
                    symbols.sort_unstable_by_key(|symbol| symbol.0);
                    symbols.into_iter().for_each(|(_, name, kind)| put((position, name, kind, None)));
                }
                (Pending::Object, _, _)
                | (Pending::Counted(_), RawInput::Object(_) | RawInput::Lto(_), _)
                | (Pending::Counted(_), _, Source::Skip | Source::Index(_)) => {}
            }
            assert_eq!(written, slot.len(), "an input's LLD insertion names changed while written");
        },
    );
    // SAFETY: every slot partitions `out`'s first `total` elements and was
    // fully written, as each assertion above checked.
    unsafe { out.set_len(total) };
    Insertions { names: out, parts }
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
    let insertions = Insertions::from_names(names.to_vec());
    plan(resolution, (None, &[]), leading, &insertions, members, roots).replay(true).finish(resolution)
}
/// `insertion_ranks` with its name lookups done: what the serial member
/// replay needs, which reads no resolution state, so it can run alongside
/// later passes that leave the global identities and file maps alone.
pub struct RankPlan<'m, 'a> {
    table: Table,
    keys: Vec<u32>,
    entries: Vec<Entry>,
    members: &'m [(usize, FileRef<'a>)],
    /// Each member's global keys, or `None` when no member replay is needed.
    member_keys: Option<Vec<Vec<u32>>>,
}
/// Ranks assigned by the replay; `finish` ranks the remaining globals.
pub struct Replayed {
    table: Table,
}
/// `files`, when given, are the resolved inputs: an input object's names
/// then take the globals resolution stored for its symbols, unless its
/// names may resolve otherwise than as written (versioned names, and the
/// spellings `--wrap` renames: `wrap` lists its names).
pub fn plan<'m, 'a>(
    resolution: &bald_resolve_types::Resolution<'_>,
    (files, wrap): (Option<&[FileRef<'_>]>, &[String]),
    leading: impl Iterator<Item = &'a [u8]>,
    insertions: &'m Insertions<'a>,
    members: &'m [(usize, FileRef<'a>)],
    roots: impl Iterator<Item = &'a [u8]>,
) -> RankPlan<'m, 'a> {
    use rayon::prelude::*;
    let Insertions { names, parts } = insertions;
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
    // Resolved objects by their parse-time metadata rows, which an input
    // object shares with its resolved (possibly edited) copy.
    let direct: FxHashMap<usize, usize> = (files.into_iter().flatten().enumerate())
        .filter(|(fi, file)| {
            let count = file.symbols.len() - file.first_global;
            count != 0
                && !file.versioned_globals
                && file.gsym_meta.len() == count
                && resolution.file_globals.get(*fi).is_some_and(|ids| ids.len() == count)
        })
        .map(|(fi, file)| (file.gsym_meta.as_ptr() as usize, fi))
        .collect();
    let spellings: Vec<Vec<u8>> = (wrap.iter())
        .flat_map(|name| ["", "__real_", "__wrap_"].map(|prefix| format!("{prefix}{name}").into_bytes()))
        .collect();
    let renamed = bald_name_routes::Routes::new(spellings.iter().map(|name| (name.as_slice(), 0)));
    let object_key = |file: FileRef<'_>, symbol, at: usize, meta: Option<&GsymMeta>, ids: Option<&[GlobalId]>| {
        match (ids, meta) {
            (Some(ids), Some(meta))
                if meta.len != 0
                    && (wrap.is_empty() || renamed.find(meta.len, meta.h, || file.sym_name(symbol)).is_none()) =>
            {
                // Default-version aliases use resolution's stored identity.
                ids[at].index() as u32
            }
            _ => hashed(file.sym_name(symbol), meta),
        }
    };
    let total: usize = parts.iter().map(Part::len).sum();
    // With no loaded member, replay only ranks keys. Do that directly for
    // one small part's worth, avoiding unused entry and partition buffers.
    // Only the private table changes; public ranks are still installed after finish.
    if members.is_empty() && total <= NAMES_PER_PART {
        for part in parts {
            match part {
                Part::Names(range) => {
                    for &(_, name, _, meta) in &names[range.clone()] {
                        table.rank(hashed(name, meta));
                    }
                }
                Part::Object(_, file) => {
                    let symbols = &file.symbols[file.first_global..];
                    let meta = (file.gsym_meta.len() == symbols.len()).then_some(file.gsym_meta);
                    let ids = direct.get(&(file.gsym_meta.as_ptr() as usize)).map(|&fi| &*resolution.file_globals[fi]);
                    for (at, symbol) in symbols.iter().enumerate() {
                        table.rank(object_key(file, symbol, at, meta.map(|rows| &rows[at]), ids));
                    }
                }
            }
        }
        return RankPlan { table, keys: Vec::new(), entries: Vec::new(), members, member_keys: None };
    }
    let mut keys: Vec<u32> = Vec::with_capacity(total);
    let mut entries: Vec<Entry> = Vec::with_capacity(total);
    {
        let (mut key_rest, mut entry_rest) =
            (&mut keys.spare_capacity_mut()[..total], &mut entries.spare_capacity_mut()[..total]);
        let mut slots = Vec::with_capacity(parts.len());
        for part in parts {
            let (key_head, key_tail) = std::mem::take(&mut key_rest).split_at_mut(part.len());
            let (entry_head, entry_tail) = std::mem::take(&mut entry_rest).split_at_mut(part.len());
            slots.push((part, key_head, entry_head));
            (key_rest, entry_rest) = (key_tail, entry_tail);
        }
        let fill = |(part, keys, entries): (
            &Part<'a>,
            &mut [std::mem::MaybeUninit<u32>],
            &mut [std::mem::MaybeUninit<Entry>],
        )| {
            match part {
                Part::Names(range) => {
                    for ((key, entry), &(position, name, kind, meta)) in
                        keys.iter_mut().zip(entries).zip(&names[range.clone()])
                    {
                        key.write(hashed(name, meta));
                        entry.write((position, kind, false));
                    }
                }
                Part::Object(position, file) => {
                    let symbols = &file.symbols[file.first_global..];
                    let meta = (file.gsym_meta.len() == symbols.len()).then_some(file.gsym_meta);
                    let ids = direct.get(&(file.gsym_meta.as_ptr() as usize)).map(|&fi| &*resolution.file_globals[fi]);
                    for (at, ((key, entry), symbol)) in keys.iter_mut().zip(entries).zip(symbols).enumerate() {
                        let meta = meta.map(|meta| &meta[at]);
                        // A measured length is the name's: parse found its end.
                        let id = object_key(file, symbol, at, meta, ids);
                        key.write(id);
                        entry.write((*position, kind(symbol.is_undef(), symbol.binding() == 2), true));
                    }
                }
            }
        };
        if rayon::current_num_threads() == 1 {
            slots.into_iter().for_each(fill);
        } else {
            slots.into_par_iter().with_min_len(4).for_each(fill);
        }
    }
    // SAFETY: the parts partition both vectors' first `total` elements, and
    // each part wrote every element of its slices.
    unsafe {
        keys.set_len(total);
        entries.set_len(total);
    }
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
        return RankPlan { table, keys, entries, members, member_keys: None };
    }
    // A few members can hold most of the globals: split those too.
    let mut member_keys: Vec<Vec<u32>> = members
        .par_iter()
        .map(|(_, file)| {
            let symbols = &file.symbols[file.first_global..];
            let meta = (file.gsym_meta.len() == symbols.len()).then_some(file.gsym_meta);
            // A loaded member is a resolved input too: take its stored ids
            // as an input object's, instead of probing the table per name.
            let ids = direct.get(&(file.gsym_meta.as_ptr() as usize)).map(|&fi| &*resolution.file_globals[fi]);
            // The parse-time row carries the length too: no strlen per symbol.
            let key = |(at, s): (usize, &_)| match (ids, meta) {
                (Some(ids), Some(meta))
                    if meta[at].len != 0
                        && (wrap.is_empty()
                            || renamed.find(meta[at].len, meta[at].h, || file.sym_name(s)).is_none()) =>
                {
                    ids[at].index() as u32
                }
                (_, Some(meta)) => (resolution.lookup_hashed(meta[at].h, meta[at].c, meta[at].len as usize))
                    .map_or(NONE, |id| id.index() as u32),
                (_, None) => id(file.sym_name(s)),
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
        let mut rest = keys.as_mut_slice();
        let mut slots = Vec::with_capacity(parts.len());
        for part in parts {
            let (head, tail) = std::mem::take(&mut rest).split_at_mut(part.len());
            slots.push((part, head));
            rest = tail;
        }
        slots.into_par_iter().for_each(|(part, keys)| match part {
            Part::Names(range) => {
                for (key, &(_, name, _, _)) in keys.iter_mut().zip(&names[range.clone()]) {
                    *key = interned(*key, name);
                }
            }
            Part::Object(_, file) => {
                for (key, symbol) in keys.iter_mut().zip(&file.symbols[file.first_global..]) {
                    if *key == NONE {
                        *key = interned(*key, file.sym_name(symbol));
                    }
                }
            }
        });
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
    RankPlan { table, keys, entries, members, member_keys: Some(member_keys) }
}
impl RankPlan<'_, '_> {
    /// Insert `names` in LLD's order, expanding members as their lazy
    /// definitions load them. `parallel` replays only the events that steer
    /// member loading serially and ranks with parallel passes; without it,
    /// one thread does everything, which suits running beside other work.
    pub fn replay(self, parallel: bool) -> Replayed {
        let RankPlan { mut table, keys, entries, members, member_keys } = self;
        let parallel = parallel && rayon::current_num_threads() > 1;
        let Some(member_keys) = member_keys else {
            if parallel && keys.len() < (u32::MAX - 1) as usize {
                epochs::rank(&mut table, &[keys.as_slice()], |&key| key);
            } else {
                keys.into_iter().for_each(|key| table.rank(key));
            }
            return Replayed { table };
        };
        if parallel && epochs::replay(&mut table, &keys, &entries, members, &member_keys) {
            return Replayed { table };
        }
        let mut replay =
            IdReplay { members, member_keys: &member_keys, emitted: vec![false; members.len()], pending: Vec::new() };
        let mut next_member = 0;
        let mut at = 0;
        while at < entries.len() {
            let position = entries[at].0 as usize;
            let mut end = at + 1;
            while end < entries.len() && entries[end].0 as usize == position {
                end += 1;
            }
            while next_member < members.len() && members[next_member].0 < position {
                replay.expand(next_member, &mut table);
                replay.drain(position, &mut table);
                next_member += 1;
            }
            if entries[at].2 {
                for &key in &keys[at..end] {
                    table.rank(key);
                }
            }
            for (entry, &key) in entries[at..end].iter().zip(&keys[at..end]) {
                replay.pending.push((key, entry.1));
                replay.drain(position, &mut table);
            }
            at = end;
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
        self.pending.extend(
            symbols
                .rev()
                .filter(|(s, _)| s.is_undef() && s.binding() != 2)
                .map(|(s, &key)| (key, kind(s.is_undef(), false))),
        );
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
