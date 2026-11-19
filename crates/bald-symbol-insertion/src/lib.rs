//! Preserve parse-time names before extraction and wrapping rewrite file maps.
use bald_input_types::{FileRef, GlobalId, GsymMeta};
use bald_symbol_insertion_names::{DEMANDED, Insertion, Insertions, LOADS, NAMES_PER_PART, Name, Part, kind};
use rustc_hash::FxHashMap;
mod epochs;
/// An inserted name's input position and kind: what the replay reads.
// Object names are inserted as a whole before resolving their undefineds.
type Entry = (u32, Insertion, bool);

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
    let Insertions { names, parts, .. } = insertions;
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
    // Millions of slots: fault their pages in on every core.
    let slots = if globals >= 1 << 16 {
        (0..globals).into_par_iter().map(|_| Slot::EMPTY).collect()
    } else {
        vec![Slot::EMPTY; globals]
    };
    let mut table = Table { slots, globals, next: 0 };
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
    // A loaded member's definitions take its resolved ids as well: their
    // metadata rows say which of its globals each one is.
    let member_ids =
        |rows: usize| (rows != 0).then(|| direct.get(&rows)).flatten().map(|&fi| &*resolution.file_globals[fi]);
    let named = |(rows, ids): (usize, Option<&[GlobalId]>), name: &[u8], meta: Option<&GsymMeta>| match (ids, meta) {
        (Some(ids), Some(row))
            if row.len != 0
                && row.len as usize == name.len()
                && (wrap.is_empty() || renamed.find(row.len, row.h, || name).is_none()) =>
        {
            let at = (std::ptr::from_ref(row) as usize - rows) / std::mem::size_of::<GsymMeta>();
            ids.get(at).map_or_else(|| hashed(name, meta), |id| id.index() as u32)
        }
        _ => hashed(name, meta),
    };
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
                Part::Names(range, rows) => {
                    let ids = member_ids(*rows);
                    for &(_, name, _, meta) in &names[range.clone()] {
                        table.rank(named((*rows, ids), name, meta));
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
                Part::Names(range, rows) => {
                    let ids = member_ids(*rows);
                    for ((key, entry), &(position, name, kind, meta)) in
                        keys.iter_mut().zip(entries).zip(&names[range.clone()])
                    {
                        key.write(named((*rows, ids), name, meta));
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
            Part::Names(range, _) => {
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
                // Most keys are defined by an earlier member already: write
                // only a smaller index.
                if key != NONE && !symbol.is_undef() && (index as u32) < first[key as usize].load(Ordering::Relaxed) {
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
        let parallel = rayon::current_num_threads() > 1;
        // The replay usually ranks nearly every global: then collect just
        // the rest, in file order, instead of a first-occurrence pass over all.
        let unranked = if parallel {
            table.slots[..table.globals].par_iter().filter(|slot| slot.rank == NONE).count()
        } else {
            usize::MAX
        };
        if unranked <= table.globals / 64 {
            let rest: Vec<Vec<u32>> = files
                .par_iter()
                .map(|ids| {
                    if unranked == 0 {
                        return Vec::new();
                    }
                    let unranked = ids.iter().map(|id| id.index() as u32);
                    unranked.filter(|&id| table.slots[id as usize].rank == NONE).collect()
                })
                .collect();
            for id in rest.into_iter().flatten() {
                table.rank(id);
            }
            return table.slots[..table.globals]
                .par_iter()
                .map(|slot| if slot.rank == NONE { usize::MAX } else { slot.rank as usize })
                .collect();
        }
        if parallel && files.iter().map(|ids| ids.len()).sum::<usize>() < (u32::MAX - 1) as usize - table.next as usize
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
