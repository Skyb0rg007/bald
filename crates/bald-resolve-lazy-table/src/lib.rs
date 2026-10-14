//! Archive definition index with stable command order inside hash shards.
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_parallel_write::prefetch_read;
use bald_resolve_extract_types::{DefinitionRoutes, ExtractionInput, ExtractionView};
use bald_resolve_types::{NSHARDS, name_confirm, name_hash, same_name};
use rayon::prelude::*;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

const NO_DEF: u8 = 0;
const BLOOM_WORDS: usize = 1 << 13;

#[inline]
pub fn raise_definition_state(target: &AtomicU8, state: u8) {
    let current = target.load(Ordering::Relaxed);
    if state > current {
        target.store(state, Ordering::Relaxed);
    }
}

/// A compact optional file index for the extraction table. Encoding
/// `index + 1` lets `Option<MemberIndex>` remain four bytes without reserving
/// a valid raw index as a magic value.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct MemberIndex(NonZeroU32);

impl MemberIndex {
    #[inline(always)]
    fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index < u32::MAX as usize);
        // SAFETY: the phase-entry check proves `index + 1` is in
        // `1..=u32::MAX`, so the compact optional representation is non-zero.
        Self(unsafe { NonZeroU32::new_unchecked(index as u32 + 1) })
    }

    #[inline]
    pub fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<Option<MemberIndex>>()];
const _: [(); 24] = [(); std::mem::size_of::<LazyEntry>()];

struct LazyEntry {
    confirm: u64,
    name_len: u32,
    any_member: MemberIndex,
    real_member: Option<MemberIndex>,
    /// The definition state the regular inputs give the name.
    state: AtomicU8,
    /// The same from shared libraries, which satisfy only references of
    /// default visibility. It fits in the entry's padding.
    shared: AtomicU8,
}

/// A resolved table entry. The table is never restructured while drained, so
/// a worklist can carry entries instead of re-probing names.
#[derive(Clone, Copy)]
pub struct EntryRef<'table>(&'table LazyEntry);

impl<'table> EntryRef<'table> {
    #[inline]
    pub fn state(self) -> &'table AtomicU8 {
        &self.0.state
    }

    /// The state shared libraries raise.
    #[inline]
    pub fn shared_state(self) -> &'table AtomicU8 {
        &self.0.shared
    }

    /// The definition state any input gives the name, and its providers.
    #[inline]
    pub fn state_and_members(self) -> (u8, MemberIndex, Option<MemberIndex>) {
        let state = self.0.state.load(Ordering::Relaxed);
        (
            state.max(self.0.shared.load(Ordering::Relaxed)),
            self.0.any_member,
            self.0.real_member,
        )
    }

    /// The definition state the regular inputs alone give the name, which
    /// is what a non-default-visibility reference binds to.
    #[inline]
    pub fn regular_state(self) -> u8 {
        self.0.state.load(Ordering::Relaxed)
    }

    /// Hint that this entry is about to be read. The drain follows entries in
    /// queue order, which scatters them across the table.
    #[inline(always)]
    pub fn prefetch(self) {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: a prefetch hint for a live reference; it never faults.
        unsafe {
            use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
            _mm_prefetch((self.0 as *const LazyEntry).cast(), _MM_HINT_T0);
        }
    }

    /// Identity of the table entry, stable while the table lives.
    #[inline]
    pub fn key(self) -> usize {
        self.0 as *const LazyEntry as usize
    }

    #[inline]
    pub fn as_match(self) -> LazyMatch<'table> {
        LazyMatch {
            state: &self.0.state,
            member: self.0.any_member,
        }
    }
}

#[derive(Clone, Copy)]
pub struct LazyMatch<'table> {
    pub state: &'table AtomicU8,
    pub member: MemberIndex,
}

pub struct LazyTable {
    shards: Vec<hashbrown::HashTable<LazyEntry>>,
    shard_mask: usize,
    bloom: Vec<u64>,
}

impl LazyTable {
    #[inline]
    fn bloom_slot(hash: u64) -> (usize, u64) {
        let bit = (hash >> 45) as usize;
        (bit >> 6, 1u64 << (bit & 63))
    }

    #[inline]
    fn probe(&self, hash: u64, confirm: u64, name_len: usize) -> Option<&LazyEntry> {
        self.shards[(hash as usize) & self.shard_mask].find(confirm, |entry| {
            same_name(entry.confirm, entry.name_len as usize, confirm, name_len)
        })
    }

    #[inline]
    pub fn may_contain(&self, hash: u64) -> bool {
        let (word, mask) = Self::bloom_slot(hash);
        self.bloom[word] & mask != 0
    }

    #[inline]
    pub fn find(&self, hash: u64, confirm: u64, name_len: usize) -> Option<LazyMatch<'_>> {
        if !self.may_contain(hash) {
            return None;
        }
        self.probe(hash, confirm, name_len)
            .map(|entry| EntryRef(entry).as_match())
    }

    #[inline]
    pub fn entry(&self, hash: u64, confirm: u64, name_len: usize) -> Option<EntryRef<'_>> {
        if !self.may_contain(hash) {
            return None;
        }
        self.probe(hash, confirm, name_len).map(EntryRef)
    }

    #[inline]
    pub fn find_name(&self, keys: &NameHashKeys, name: &[u8]) -> Option<LazyMatch<'_>> {
        self.entry_by_name(keys, name).map(EntryRef::as_match)
    }

    #[inline]
    pub fn entry_by_name(&self, keys: &NameHashKeys, name: &[u8]) -> Option<EntryRef<'_>> {
        let hash = name_hash(name);
        // Test the Bloom filter before paying for the confirmation hash.
        if !self.may_contain(hash) {
            return None;
        }
        self.probe(hash, name_confirm(keys, name), name.len())
            .map(EntryRef)
    }

    #[inline]
    #[cfg(test)]
    fn state_and_members(
        &self,
        hash: u64,
        confirm: u64,
        name_len: usize,
    ) -> Option<(u8, MemberIndex, Option<MemberIndex>)> {
        // Drain work is hit-heavy; a Bloom check only adds a load here.
        self.probe(hash, confirm, name_len)
            .map(|entry| EntryRef(entry).state_and_members())
    }
}

/// Preserve the direct scan for small archives; partition only a parallel namespace.
pub fn build_lazy_table<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
) -> LazyTable {
    let definitions = lazy_metadata.iter().map(|(_, count)| *count).sum();
    // Twice the workers in shards: with NSHARDS / 2 (8), the table took 3 ms
    // with eight of Godot's 24 workers busy.
    let wide = (rayon::current_num_threads() * 2)
        .next_power_of_two()
        .clamp(NSHARDS / 2, 128);
    let shards = bald_performance_policy::extraction::PRODUCTION.lazy_shards(definitions, wide);
    if shards == 1 {
        build_table::<T, false>(keys, files, lazy_metadata, definitions, 1)
    } else {
        build_table::<T, true>(keys, files, lazy_metadata, definitions, shards)
    }
}

fn build_table<'link, T: ExtractionInput<'link>, const PARTITION: bool>(
    keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    definition_count: usize,
    shard_count: usize,
) -> LazyTable {
    let bloom: Vec<AtomicU64> = (0..BLOOM_WORDS).map(|_| AtomicU64::new(0)).collect();
    let routes: Vec<_> = if PARTITION {
        files
            .par_iter()
            .zip(lazy_metadata)
            .map(|(file, (meta, _))| DefinitionRoutes::for_input(file, meta, shard_count))
            .collect()
    } else {
        Vec::new()
    };
    let shards = (0..shard_count)
        .into_par_iter()
        .map(|shard| {
            let mut table = hashbrown::HashTable::with_capacity(definition_count / shard_count + 1);
            // `foo@@V` definitions, (file, symbol, strong): rare.
            let mut versioned = Vec::new();
            let mut ahead =
                PARTITION.then(|| RouteCursor::new(files, lazy_metadata, &routes, shard));
            for (file_index, &(metadata, _)) in lazy_metadata.iter().enumerate() {
                let ExtractionView::Summary {
                    syms, lazy: true, ..
                } = files[file_index].extraction_view()
                else {
                    continue;
                };
                let indices = PARTITION.then(|| routes[file_index].shard(shard));
                let count = indices.map_or(syms.len().min(metadata.len()), |v| v.len());
                for position in 0..count {
                    let index = indices.map_or(position, |v| v[position]);
                    if let Some(ahead) = &mut ahead {
                        ahead.step();
                    }
                    let meta = &metadata[index];
                    let real = if PARTITION {
                        matches!(syms[index], LazySym::StrongDef(_))
                    } else {
                        match syms[index] {
                            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
                            LazySym::Def(_) | LazySym::Common(_) => false,
                            LazySym::StrongDef(_) => true,
                        }
                    };
                    if meta.flags & GsymMeta::DEFAULT_VERSION != 0 {
                        versioned.push((file_index, index, real));
                    }
                    let (word, mask) = LazyTable::bloom_slot(meta.h);
                    // Every shard sets bits in the one shared filter, and on
                    // big links most are already set: test first, so the
                    // lines stay shared instead of bouncing between cores.
                    if bloom[word].load(Ordering::Relaxed) & mask == 0 {
                        bloom[word].fetch_or(mask, Ordering::Relaxed);
                    }
                    match table.entry(
                        meta.c,
                        |entry: &LazyEntry| {
                            same_name(
                                entry.confirm,
                                entry.name_len as usize,
                                meta.c,
                                meta.len as usize,
                            )
                        },
                        |entry| entry.confirm,
                    ) {
                        hashbrown::hash_table::Entry::Occupied(mut occupied) => {
                            let entry = occupied.get_mut();
                            if real && entry.real_member.is_none() {
                                entry.real_member =
                                    Some(MemberIndex::from_usize_unchecked(file_index));
                            }
                        }
                        hashbrown::hash_table::Entry::Vacant(vacant) => {
                            vacant.insert(LazyEntry {
                                confirm: meta.c,
                                name_len: meta.len,
                                any_member: MemberIndex::from_usize_unchecked(file_index),
                                real_member: real
                                    .then(|| MemberIndex::from_usize_unchecked(file_index)),
                                state: AtomicU8::new(NO_DEF),
                                shared: AtomicU8::new(NO_DEF),
                            });
                        }
                    }
                }
            }
            (table, versioned)
        })
        .collect::<Vec<_>>();
    let (mut shards, versioned): (Vec<_>, Vec<_>) = shards.into_iter().unzip();
    let mut versioned: Vec<_> = versioned.into_iter().flatten().collect();
    if !versioned.is_empty() {
        versioned.sort_unstable();
        add_default_version_aliases(keys, files, &versioned, &mut shards, &bloom);
    }
    LazyTable {
        shard_mask: shards.len() - 1,
        shards,
        bloom: bloom.into_iter().map(|word| word.into_inner()).collect(),
    }
}

/// Let a member's `foo@@V` answer for `foo` and `foo@V` as well, as GNU
/// ld's and lld's archive lookups do, where no member defines those names
/// themselves; resolution then binds both to the default version.
fn add_default_version_aliases<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    versioned: &[(usize, usize, bool)],
    shards: &mut [hashbrown::HashTable<LazyEntry>],
    bloom: &[AtomicU64],
) {
    let mask = shards.len() - 1;
    for &(file_index, index, real) in versioned {
        let ExtractionView::Summary { syms, .. } = files[file_index].extraction_view() else {
            continue;
        };
        let (LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name)) = syms[index]
        else {
            continue;
        };
        let Some(at) = bald_byte_search::find(b'@', name) else {
            continue;
        };
        let mut single = name.to_vec();
        single.remove(at);
        for alias in [&name[..at], single.as_slice()] {
            let (hash, confirm) = (name_hash(alias), name_confirm(keys, alias));
            let (word, bit) = LazyTable::bloom_slot(hash);
            bloom[word].fetch_or(bit, Ordering::Relaxed);
            let member = MemberIndex::from_usize_unchecked(file_index);
            shards[hash as usize & mask]
                .entry(
                    confirm,
                    |entry| same_name(entry.confirm, entry.name_len as usize, confirm, alias.len()),
                    |entry| entry.confirm,
                )
                .or_insert(LazyEntry {
                    confirm,
                    name_len: alias.len() as u32,
                    any_member: member,
                    real_member: real.then_some(member),
                    state: AtomicU8::new(NO_DEF),
                    shared: AtomicU8::new(NO_DEF),
                });
        }
    }
}

/// Definitions ahead of the partitioned build whose metadata and symbol
/// rows are fetched: a shard reads every member's rows scattered by route.
const DEFINITION_AHEAD: usize = 12;
/// Members ahead whose shard offsets are fetched; the first routed index
/// follows at half the distance. Wide links route under one definition per
/// member to each shard, so the walk is mostly member changes.
const MEMBER_AHEAD: usize = 8;

/// A cursor over one shard's routed definitions, kept a fixed distance ahead
/// of the table build.
struct RouteCursor<'a, 'link, T> {
    files: &'a [T],
    lazy_metadata: &'a [(&'link [GsymMeta], usize)],
    routes: &'a [DefinitionRoutes],
    shard: usize,
    /// The file `rest` belongs to (`usize::MAX` before the first).
    file: usize,
    rest: &'a [usize],
    metadata: &'link [GsymMeta],
    syms: &'link [LazySym<'link>],
}

impl<'a, 'link, T: ExtractionInput<'link>> RouteCursor<'a, 'link, T> {
    fn new(
        files: &'a [T],
        lazy_metadata: &'a [(&'link [GsymMeta], usize)],
        routes: &'a [DefinitionRoutes],
        shard: usize,
    ) -> Self {
        let mut ahead = Self {
            files,
            lazy_metadata,
            routes,
            shard,
            file: usize::MAX,
            rest: &[],
            metadata: &[],
            syms: &[],
        };
        for _ in 0..DEFINITION_AHEAD {
            ahead.step();
        }
        ahead
    }

    #[inline(always)]
    fn step(&mut self) {
        loop {
            if let Some((&index, rest)) = self.rest.split_first() {
                self.rest = rest;
                if let Some(meta) = self.metadata.get(index) {
                    prefetch_read(meta);
                }
                if let Some(sym) = self.syms.get(index) {
                    prefetch_read(sym);
                }
                return;
            }
            if !self.next_file() {
                return;
            }
        }
    }

    #[inline(never)]
    fn next_file(&mut self) -> bool {
        loop {
            let file = self.file.wrapping_add(1);
            let (Some(&(metadata, _)), Some(input), Some(routes)) = (
                self.lazy_metadata.get(file),
                self.files.get(file),
                self.routes.get(file),
            ) else {
                self.file = self.lazy_metadata.len();
                return false;
            };
            self.file = file;
            if let Some(far) = self.routes.get(file + MEMBER_AHEAD)
                && let Some(start) = far.shard_start(self.shard)
            {
                prefetch_read(start);
            }
            if let Some(near) = self.routes.get(file + MEMBER_AHEAD / 2)
                && let Some(first) = near.shard(self.shard).first()
            {
                prefetch_read(first);
            }
            if let ExtractionView::Summary {
                syms, lazy: true, ..
            } = input.extraction_view()
            {
                self.rest = routes.shard(self.shard);
                self.metadata = metadata;
                self.syms = syms;
                return true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Input<'a> {
        syms: &'a [LazySym<'a>],
        meta: &'a [GsymMeta],
    }
    impl<'a> ExtractionInput<'a> for Input<'a> {
        fn extraction_view(&self) -> ExtractionView<'_, 'a> {
            ExtractionView::Summary {
                name: "test",
                data: &[],
                syms: self.syms,
                meta: self.meta,
                lazy: true,
            }
        }
    }

    #[test]
    fn direct_and_partitioned_tables_preserve_first_member_and_strong_upgrade() {
        let keys = bald_input_name::NameHashContext::default();
        let syms = [
            vec![
                LazySym::Def(b"x"),
                LazySym::Common(b"y"),
                LazySym::WeakUndef(b"z"),
            ],
            vec![LazySym::StrongDef(b"x"), LazySym::StrongDef(b"y")],
            vec![LazySym::StrongDef(b"x"), LazySym::StrongUndef(b"z")],
        ];
        let metadata: Vec<Vec<_>> = syms
            .iter()
            .map(|syms| {
                syms.iter()
                    .map(|sym| {
                        let name = match sym {
                            LazySym::Def(n)
                            | LazySym::Common(n)
                            | LazySym::StrongDef(n)
                            | LazySym::StrongUndef(n)
                            | LazySym::WeakUndef(n) => *n,
                        };
                        GsymMeta {
                            len: name.len() as u32,
                            flags: 0,
                            h: name_hash(name),
                            c: name_confirm(keys.keys(), name),
                        }
                    })
                    .collect()
            })
            .collect();
        let files: Vec<_> = syms
            .iter()
            .zip(&metadata)
            .map(|(syms, meta)| Input { syms, meta })
            .collect();
        let meta: Vec<_> = metadata
            .iter()
            .zip([2, 2, 1])
            .map(|(meta, count)| (meta.as_slice(), count))
            .collect();
        let direct = build_table::<_, false>(keys.keys(), &files, &meta, 5, 1);
        let partitioned = build_table::<_, true>(keys.keys(), &files, &meta, 5, 8);
        for table in [&direct, &partitioned] {
            for name in [b"x".as_slice(), b"y"] {
                let (state, any, real) = table
                    .state_and_members(name_hash(name), name_confirm(keys.keys(), name), name.len())
                    .unwrap();
                assert_eq!(state, NO_DEF);
                assert_eq!(any.index(), 0);
                assert_eq!(real.unwrap().index(), 1);
            }
            assert!(table.find_name(keys.keys(), b"z").is_none());
        }
    }
}
