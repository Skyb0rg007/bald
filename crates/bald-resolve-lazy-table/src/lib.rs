//! Archive definition index with stable command order inside hash shards.
use bald_input_name::NameHashKeys;
use bald_input_types::{GsymMeta, LazySym};
use bald_parallel_write::prefetch_read;
use bald_resolve_extract_types::lookahead::DefinitionLookahead;
use bald_resolve_extract_types::{DefinitionRoutes, ExtractionInput, ExtractionView};
use bald_resolve_lazy_buffers::{NameOrdinal, Slots};
use bald_resolve_lazy_providers::{MemberIndex, Metadata as ProviderMetadata, Provider};
use bald_resolve_queries::NameQueries;
use bald_resolve_scan_order::ScanOrder;
use bald_resolve_types::{NSHARDS, name_confirm, name_hash, same_name};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
const BLOOM_WORDS: usize = 1 << 13;

/// How a name is defined so far, in the order a definition overrides
/// another. Stored in an `AtomicU8` per name and table side.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Definition {
    None = 0,
    Weak = 1,
    Common = 2,
    Real = 3,
}

impl Definition {
    #[inline]
    pub fn load(state: &AtomicU8) -> Self {
        match state.load(Ordering::Relaxed) {
            0 => Self::None,
            1 => Self::Weak,
            2 => Self::Common,
            _ => Self::Real,
        }
    }

    #[inline]
    pub fn is_defined(self) -> bool {
        self != Self::None
    }
}

#[inline]
pub fn raise_definition_state(target: &AtomicU8, state: Definition) {
    let current = target.load(Ordering::Relaxed);
    if state as u8 > current {
        target.store(state as u8, Ordering::Relaxed);
    }
}
/// The alignment of each hash shard's index range in a partitioned table.
pub const KEY_WORD: usize = bald_resolve_names::KEY_WORD;
struct LazyEntry {
    confirm: u64,
    ordinal: NameOrdinal,
    name_len: u32,
}
const _: [(); 24] = [(); std::mem::size_of::<LazyEntry>()];
type ProviderShard = FxHashMap<(u64, u32), Vec<Provider>>;
/// Later definers a table build records for order-free extraction: Rust
/// links have tens of thousands (Zed: 25k); C++ links' repeated inline
/// definitions run to millions, which cost the build more than the walk
/// they would save.
const LATER_DEFINERS: usize = 1 << 18;
/// A resolved name ordinal. The lifetime keeps handles inside the table's
/// immutable phase; state and provider access explicitly receives that table.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct EntryRef<'table> {
    ordinal: NameOrdinal,
    marker: PhantomData<&'table LazyTable>,
}
impl<'table> EntryRef<'table> {
    fn new(entry: &'table LazyEntry) -> Self {
        Self { ordinal: entry.ordinal, marker: PhantomData }
    }
    #[inline]
    pub fn state(self, table: &'table LazyTable) -> &'table AtomicU8 {
        &table.slots.state(self.ordinal.index()).regular
    }
    pub fn default_plain(self, table: &'table LazyTable) -> Option<Self> {
        table.default_plain.get(&self.key()).map(|&ordinal| Self { ordinal, marker: PhantomData })
    }
    /// Settle both lookup spellings of a default-version definition.
    #[inline]
    pub fn raise_definition(self, table: &'table LazyTable, state: Definition) {
        raise_definition_state(self.state(table), state);
        if let Some(ordinal) = table.default_plain.get(&self.key()) {
            raise_definition_state(&table.slots.state(ordinal.index()).regular, state);
        }
    }
    /// [`Self::raise_definition`] for several concurrent writers of one
    /// name: an atomic maximum, so the result does not depend on their order.
    #[inline]
    pub fn raise_definition_shared(self, table: &'table LazyTable, state: Definition) {
        self.state(table).fetch_max(state as u8, Ordering::Relaxed);
        if let Some(ordinal) = table.default_plain.get(&self.key()) {
            table.slots.state(ordinal.index()).regular.fetch_max(state as u8, Ordering::Relaxed);
        }
    }
    #[inline]
    pub fn shared_state(self, table: &'table LazyTable) -> &'table AtomicU8 {
        &table.slots.state(self.ordinal.index()).shared
    }
    #[inline]
    pub fn definition_state(self, table: &LazyTable) -> Definition {
        let pair = table.slots.state(self.ordinal.index());
        Definition::load(&pair.regular).max(Definition::load(&pair.shared))
    }
    #[inline]
    pub fn state_and_members(self, table: &LazyTable) -> (Definition, MemberIndex, Option<MemberIndex>) {
        let meta = table.slots.metadata(self.ordinal.index());
        (self.definition_state(table), meta.any_member, meta.real_member)
    }
    #[inline]
    pub fn regular_state(self, table: &LazyTable) -> Definition {
        Definition::load(&table.slots.state(self.ordinal.index()).regular)
    }
    #[inline(always)]
    pub fn prefetch(self, table: &LazyTable) {
        prefetch_read(table.slots.state(self.ordinal.index()));
    }
    #[inline]
    pub fn multi(self) -> bool {
        self.ordinal.multi()
    }
    #[inline]
    pub fn dup(self) -> bool {
        self.ordinal.dup()
    }
    #[inline]
    pub fn key(self) -> usize {
        self.ordinal.key()
    }
    #[inline]
    pub fn as_match(self, table: &'table LazyTable) -> LazyMatch<'table> {
        LazyMatch { state: self.state(table), member: table.slots.metadata(self.ordinal.index()).any_member }
    }
}
const _: [(); 8] = [(); std::mem::size_of::<Option<EntryRef<'_>>>()];
#[derive(Clone, Copy)]
pub struct LazyMatch<'table> {
    pub state: &'table AtomicU8,
    pub member: MemberIndex,
}
pub struct LazyTable {
    default_guards: FxHashMap<(usize, usize), NameOrdinal>,
    default_plain: FxHashMap<usize, NameOrdinal>,
    /// Each plain spelling's default-version entries (`default_plain` reversed).
    plain_versions: FxHashMap<usize, Vec<NameOrdinal>>,
    queries: Option<NameQueries>,
    slots: Slots<ProviderMetadata>,
    shards: Vec<hashbrown::HashTable<LazyEntry>>,
    /// Partitioned tables: shard `t`'s names hold the indexes
    /// `key_ranges[t]..key_ranges[t + 1]` (key = index + 1).
    key_ranges: Option<Box<[usize]>>,
    shard_mask: usize,
    bloom: Vec<u64>,
    /// The providers of names more than one archive provides, by entry key.
    providers: FxHashMap<usize, Box<[Provider]>>,
    /// `(entry key, member)` for every definition after a name's first
    /// (the listed provider), in no particular order; None past
    /// [`LATER_DEFINERS`].
    later_definers: Option<Vec<(usize, usize)>>,
    order: ScanOrder,
}
impl bald_resolve_names::KeyProbe for LazyTable {
    #[inline]
    fn key(&self, hash: u64, confirm: u64, len: usize) -> Option<usize> {
        self.entry(hash, confirm, len).map(EntryRef::key)
    }
}
impl LazyTable {
    /// Exclusive bound for immutable name keys, including version aliases.
    /// A dense index for this table's definition-state cells (regular and
    /// shared alike), below [`Self::state_cell_bound`].
    #[inline]
    pub fn state_cell(&self, state: &AtomicU8) -> Option<usize> {
        self.slots.state_offset(state)
    }
    pub fn state_cell_bound(&self) -> usize {
        self.slots.state_offset_bound()
    }
    pub fn name_key_bound(&self) -> usize {
        self.slots.key_bound()
    }
    /// For a partitioned table, the index bounds of each hash shard's names:
    /// shard `t` (the names whose hash has `t` in its low bits) holds the
    /// indexes `ranges[t]..ranges[t + 1]`, where a key is its index plus
    /// one. Every bound is a multiple of [`KEY_WORD`], so each run of
    /// `KEY_WORD` indexes belongs to one shard. Names added after the
    /// partition (version aliases) lie at or past the last bound.
    pub fn key_ranges(&self) -> Option<&[usize]> {
        self.key_ranges.as_deref()
    }
    pub fn filters_definitions(&self) -> bool {
        self.queries.is_some()
    }
    /// Whether this literal spelling may be queried. Definition aliases still
    /// require `definition_is_unused`, which keeps default-version providers.
    #[inline]
    pub fn may_query(&self, confirm: u64) -> bool {
        self.queries.as_ref().is_none_or(|q| q.may_contain(confirm))
    }
    pub fn has_common_queries(&self) -> bool {
        self.queries.as_ref().is_none_or(NameQueries::has_commons)
    }
    #[inline]
    pub fn may_query_common(&self, confirm: u64) -> bool {
        self.queries.as_ref().is_none_or(|q| q.may_contain_common(confirm))
    }
    #[inline]
    pub fn definition_is_unused(&self, meta: &GsymMeta) -> bool {
        self.queries.as_ref().is_some_and(|q| !q.relevant(meta))
    }
    #[inline]
    fn bloom_slot(hash: u64) -> (usize, u64) {
        let bit = (hash >> 45) as usize;
        (bit >> 6, 1u64 << (bit & 63))
    }
    #[inline]
    fn probe(&self, hash: u64, confirm: u64, name_len: usize) -> Option<&LazyEntry> {
        self.shards[(hash as usize) & self.shard_mask]
            .find(confirm, |entry| same_name(entry.confirm, entry.name_len as usize, confirm, name_len))
    }
    #[inline]
    pub fn may_contain(&self, hash: u64) -> bool {
        let (word, mask) = Self::bloom_slot(hash);
        self.bloom[word] & mask != 0
    }
    /// Whether the namespace already uses the parallel partitioned path.
    pub fn is_partitioned(&self) -> bool {
        self.shard_mask != 0
    }
    #[inline]
    pub fn find(&self, hash: u64, confirm: u64, name_len: usize) -> Option<LazyMatch<'_>> {
        if !self.may_contain(hash) {
            return None;
        }
        self.probe(hash, confirm, name_len).map(|entry| EntryRef::new(entry).as_match(self))
    }
    #[inline]
    pub fn entry(&self, hash: u64, confirm: u64, name_len: usize) -> Option<EntryRef<'_>> {
        if !self.may_contain(hash) {
            return None;
        }
        self.probe(hash, confirm, name_len).map(EntryRef::new)
    }
    #[inline]
    pub fn find_name(&self, keys: &NameHashKeys, name: &[u8]) -> Option<LazyMatch<'_>> {
        self.entry_by_name(keys, name).map(|entry| entry.as_match(self))
    }
    #[inline]
    pub fn entry_by_name(&self, keys: &NameHashKeys, name: &[u8]) -> Option<EntryRef<'_>> {
        let hash = name_hash(name);
        // Test the Bloom filter before paying for the confirmation hash.
        if !self.may_contain(hash) {
            return None;
        }
        self.probe(hash, name_confirm(keys, name), name.len()).map(EntryRef::new)
    }
    pub fn skip_backward(&mut self) {
        self.order.skip_backward();
    }
    pub fn skip_backward_from_dsos(&mut self) {
        self.order.skip_backward_from_dsos();
    }
    pub fn order(&self) -> &ScanOrder {
        &self.order
    }
    /// Pick providers as lld does: the first on the command line.
    pub fn choose_as_lld(&mut self) {
        self.order.choose_as_lld();
    }
    pub fn keep_commons(&mut self) {
        self.order.keep_commons();
    }

    /// Clear every definition state, for extraction to start over.
    pub fn reset_states(&self) {
        self.slots.reset_states();
    }

    /// GNU checks an armap default's explicit version before its plain alias.
    #[inline]
    /// Visit every member providing a default version of `plain`, whose
    /// definition also defines `plain`.
    pub fn for_each_version_provider(&self, plain: EntryRef<'_>, mut visit: impl FnMut(usize)) {
        for &ordinal in self.plain_versions.get(&plain.key()).map_or(&[][..], Vec::as_slice) {
            self.for_each_provider(EntryRef { ordinal, marker: PhantomData }, &mut visit);
        }
    }

    /// `(entry key, member)` for every member defining a name that an
    /// earlier member already provided, and the first provider of each name
    /// more than one archive provides: every definer the archive maps do
    /// not list as the one provider, as `Definers` in extraction wants.
    /// None where the build stopped recording: C++ archives repeat inline
    /// definitions in many members, and only order-free extraction asks.
    pub fn unlisted_definers(&self) -> Option<Vec<(usize, usize)>> {
        let mut definers = self.later_definers.clone()?;
        for (&key, providers) in &self.providers {
            definers.extend(providers.iter().map(|provider| (key, provider.member.index())));
        }
        Some(definers)
    }

    /// Whether some default-version definition also defines `plain`.
    pub fn has_version_providers(&self, plain: EntryRef<'_>) -> bool {
        self.plain_versions.contains_key(&plain.key())
    }

    /// Some default-version definition guards a plain spelling, so
    /// `default_blocked` depends on states raised during extraction.
    pub fn has_default_guards(&self) -> bool {
        !self.default_guards.is_empty()
    }

    pub fn default_blocked(&self, entry: EntryRef<'_>, member: usize) -> bool {
        if self.default_guards.is_empty() {
            return false;
        }
        self.default_guards
            .get(&(entry.key(), member))
            .is_some_and(|&ordinal| EntryRef { ordinal, marker: PhantomData }.definition_state(self).is_defined())
    }

    /// The member a plain reference from input `referrer` extracts: the
    /// first provider GNU ld's scan reaches from there, so the one it would
    /// extract; failing that, as in lld, the first on the command line.
    #[inline]
    pub fn pick(&self, entry: EntryRef<'_>, referrer: usize) -> MemberIndex {
        if !entry.multi() {
            return self.slots.metadata(entry.ordinal.index()).any_member;
        }
        self.pick_among(entry, referrer, |provider| {
            (!self.default_blocked(entry, provider.member.index())).then_some(provider.member)
        })
        .or_else(|| self.pick_among(entry, referrer, |provider| Some(provider.member)))
        .unwrap_or(self.slots.metadata(entry.ordinal.index()).any_member)
    }

    /// LLD has forgotten lazy providers read while a shared definition held
    /// the name. A later local reference can see only newly read providers.
    pub fn pick_after(&self, entry: EntryRef<'_>, boundary: usize) -> Option<MemberIndex> {
        if !entry.multi() {
            let member = self.slots.metadata(entry.ordinal.index()).any_member;
            return self.order.precedes(boundary, member.index()).then_some(member);
        }
        self.pick_among(entry, boundary, |provider| {
            self.order.precedes(boundary, provider.member.index()).then_some(provider.member)
        })
    }

    /// The member whose real definition upgrades a common symbol in input
    /// `referrer`, chosen in the same order.
    #[inline]
    pub fn pick_strong(&self, entry: EntryRef<'_>, referrer: usize) -> Option<MemberIndex> {
        if !entry.multi() {
            return self.slots.metadata(entry.ordinal.index()).real_member;
        }
        self.pick_among(entry, referrer, |provider| provider.strong)
    }

    /// Visit the member identifying every possible provider archive.
    pub fn for_each_provider(&self, entry: EntryRef<'_>, mut visit: impl FnMut(usize)) {
        visit(self.slots.metadata(entry.ordinal.index()).any_member.index());
        if let Some(providers) = self.providers.get(&entry.key()) {
            for provider in providers {
                visit(provider.member.index());
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn pick_among(
        &self,
        entry: EntryRef<'_>,
        referrer: usize,
        member: impl Fn(&Provider) -> Option<MemberIndex>,
    ) -> Option<MemberIndex> {
        self.providers
            .get(&entry.key())?
            .iter()
            .filter_map(member)
            .min_by_key(|member| self.order.key(member.index(), referrer))
    }

    #[inline]
    #[cfg(test)]
    fn state_and_members(
        &self,
        hash: u64,
        confirm: u64,
        name_len: usize,
    ) -> Option<(Definition, MemberIndex, Option<MemberIndex>)> {
        // Drain work is hit-heavy; a Bloom check only adds a load here.
        self.probe(hash, confirm, name_len).map(|entry| EntryRef::new(entry).state_and_members(self))
    }
}

/// Preserve the direct scan for small archives; partition only a parallel namespace.
pub fn build_lazy_table<'link, T: ExtractionInput<'link>>(
    keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
) -> LazyTable {
    build_lazy_table_query(keys, files, lazy_metadata, None::<fn() -> Option<NameQueries>>)
}

pub fn build_lazy_table_query<'link, T: ExtractionInput<'link>, F: FnOnce() -> Option<NameQueries>>(
    keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    queries: Option<F>,
) -> LazyTable {
    build_lazy_table_query_for(keys, files, lazy_metadata, (false, queries))
}

/// Compatibility entry point with explicit driver after the query factory.
pub fn build_lazy_table_query_for_driver<'link, T: ExtractionInput<'link>, F: FnOnce() -> Option<NameQueries>>(
    keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    queries: Option<F>,
    lld: bool,
) -> LazyTable {
    build_lazy_table_query_for(keys, files, lazy_metadata, (lld, queries))
}

/// LLD's COMMON upgrade candidates include global function definitions.
fn build_lazy_table_query_for<'link, T: ExtractionInput<'link>, F: FnOnce() -> Option<NameQueries>>(
    keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    (lld, queries): (bool, Option<F>),
) -> LazyTable {
    let mut order = ScanOrder::new(files);
    if lld {
        order.choose_as_lld();
    }
    let definitions = lazy_metadata.iter().map(|(_, count)| *count).sum();
    // A fixed shard count: names' keys, and so the link's global numbering,
    // must not depend on the worker count. Several resolution shards' worth
    // keeps workers busy (with fewer, most sat idle), and each resolution
    // shard owns whole key ranges (`LazyTable::key_ranges`).
    let wide = NSHARDS;
    let shards = bald_performance_policy::extraction::PRODUCTION.lazy_shards(definitions, wide);
    if shards == 1 {
        build_table::<T, false, false>(keys, files, lazy_metadata, definitions, 1, order, None)
    } else {
        let queries = queries.and_then(|make| make());
        if queries.is_some() {
            build_table::<T, true, true>(keys, files, lazy_metadata, definitions, shards, order, queries)
        } else {
            build_table::<T, true, false>(keys, files, lazy_metadata, definitions, shards, order, None)
        }
    }
}

fn build_table<'link, T: ExtractionInput<'link>, const PARTITION: bool, const FILTER: bool>(
    keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    definition_count: usize,
    shard_count: usize,
    order: ScanOrder,
    queries: Option<NameQueries>,
) -> LazyTable {
    let bloom: Vec<AtomicU64> = (0..BLOOM_WORDS).map(|_| AtomicU64::new(0)).collect();
    let routes: Vec<_> = if PARTITION {
        files
            .par_iter()
            .zip(lazy_metadata)
            .map(|(file, (meta, _))| {
                if FILTER {
                    DefinitionRoutes::for_input_matching(file, meta, shard_count, &|meta| {
                        queries.as_ref().is_none_or(|q| q.relevant(meta))
                    })
                } else {
                    DefinitionRoutes::for_input(file, meta, shard_count)
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    let capacities: Vec<usize> = (0..shard_count)
        .into_par_iter()
        .map(|shard| {
            if PARTITION {
                // Whole 64-key words per shard: see `LazyTable::key_ranges`.
                routes.iter().map(|route| route.shard(shard).len()).sum::<usize>().next_multiple_of(KEY_WORD)
            } else {
                definition_count
            }
        })
        .collect();
    let mut slots: Slots<ProviderMetadata> = Slots::new(capacities.iter().sum());
    let key_ranges = PARTITION.then(|| {
        let mut starts = Vec::with_capacity(shard_count + 1);
        starts.push(0);
        for &capacity in &capacities {
            starts.push(starts.last().copied().unwrap_or(0) + capacity);
        }
        starts.into_boxed_slice()
    });
    let shards = slots
        .metadata_parts(&capacities)
        .into_par_iter()
        .enumerate()
        .map(|(shard, (start, metadata_slots))| {
            let mut used = 0;
            let reserve = if FILTER { capacities[shard] + 1 } else { definition_count / shard_count + 1 };
            let mut table = hashbrown::HashTable::with_capacity(reserve);
            // `foo@@V` definitions, (file, symbol, strong): rare.
            let mut versioned = Vec::new();
            // Names more than one archive provides: rare too.
            let mut providers = FxHashMap::default();
            let mut later_definers = Some(Vec::new());
            let later_limit = LATER_DEFINERS / shard_count + 1;
            let mut ahead = PARTITION.then(|| DefinitionLookahead::new(files, lazy_metadata, &routes, shard));
            for (file_index, &(metadata, _)) in lazy_metadata.iter().enumerate() {
                let ExtractionView::Summary { syms, lazy: true, .. } = files[file_index].extraction_view() else {
                    continue;
                };
                let indices = PARTITION.then(|| routes[file_index].shard(shard));
                let archive = order.archive_start(file_index);
                let count = indices.map_or(syms.len().min(metadata.len()), |v| v.len());
                for position in 0..count {
                    let index = indices.map_or(position, |v| v[position]);
                    if let Some(ahead) = &mut ahead {
                        ahead.step();
                    }
                    let meta = &metadata[index];
                    // The row's kind is in its metadata (archive scans record
                    // it), so most rows never read the summary itself.
                    let kind = bald_input_types::LazyKind::of(syms, metadata, index);
                    let real = if PARTITION {
                        kind == Some(bald_input_types::LazyKind::StrongDef)
                    } else {
                        match kind {
                            Some(bald_input_types::LazyKind::StrongUndef | bald_input_types::LazyKind::WeakUndef)
                            | None => continue,
                            Some(bald_input_types::LazyKind::Def | bald_input_types::LazyKind::Common) => false,
                            Some(bald_input_types::LazyKind::StrongDef) => true,
                        }
                    };
                    // Only a strong data definition upgrades COMMON. A
                    // plugin claim of weak/common IR is not extraction.
                    let real = real && (order.is_lld() || meta.flags & GsymMeta::NON_DATA_DEFINITION == 0);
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
                            same_name(entry.confirm, entry.name_len as usize, meta.c, meta.len as usize)
                        },
                        |entry| entry.confirm,
                    ) {
                        hashbrown::hash_table::Entry::Occupied(mut occupied) => {
                            let entry = occupied.get_mut();
                            let provider = metadata_slots[entry.ordinal.index() - start].as_mut().unwrap();
                            if provider.any_member.index() != file_index
                                && let Some(list) = &mut later_definers
                            {
                                if list.len() < later_limit {
                                    list.push((entry.ordinal.key(), file_index));
                                } else {
                                    later_definers = None;
                                }
                            }
                            if real && provider.real_member.is_none() {
                                provider.real_member =
                                    // SAFETY: extraction checked all compact file indexes.
                                    Some(unsafe { MemberIndex::from_usize_unchecked(file_index) });
                            }
                            if entry.ordinal.multi() || provider.any_member.index() < archive {
                                note_provider(&order, &mut providers, entry, provider, file_index, real);
                            } else {
                                entry.ordinal =
                                    entry.ordinal.with_flags(false, provider.any_member.index() != file_index);
                            }
                        }
                        hashbrown::hash_table::Entry::Vacant(vacant) => {
                            metadata_slots[used] = Some(ProviderMetadata {
                                /* SAFETY: extraction checked all compact file indexes. */
                                any_member: unsafe { MemberIndex::from_usize_unchecked(file_index) },
                                real_member: real
                                    // SAFETY: extraction checked all compact file indexes.
                                    .then(|| unsafe { MemberIndex::from_usize_unchecked(file_index) }),
                            });
                            vacant.insert(LazyEntry {
                                confirm: meta.c,
                                name_len: meta.len,
                                ordinal: NameOrdinal::new(start + used, false, false)
                                    .expect("archive-name ordinal fits allocated slots"),
                            });
                            used += 1;
                        }
                    }
                }
            }
            (table, ((versioned, providers), later_definers))
        })
        .collect::<Vec<_>>();
    let (mut shards, rare): (Vec<_>, Vec<_>) = shards.into_iter().unzip();
    let (rare, later_definers): (Vec<_>, Vec<_>) = rare.into_iter().unzip();
    let (versioned, mut providers): (Vec<_>, Vec<_>) = rare.into_iter().unzip();
    let later_definers: Option<Vec<(usize, usize)>> =
        later_definers.into_iter().collect::<Option<Vec<_>>>().map(|lists| lists.into_iter().flatten().collect());
    let mut versioned: Vec<_> = versioned.into_iter().flatten().collect();
    if !versioned.is_empty() {
        versioned.sort_unstable();
        add_default_version_aliases(keys, files, &versioned, &mut shards, &bloom, &mut slots, (&order, &mut providers));
    }
    // Entries stay where they are from here on: key the lists by them.
    // Find and box each shard's in parallel.
    let lists: Vec<Vec<(usize, Box<[Provider]>)>> = (shards.par_iter().zip(providers))
        .map(|(shard, providers)| {
            let keyed = providers.into_iter().filter_map(|((confirm, name_len), list)| {
                let entry = shard.find(confirm, |entry| {
                    same_name(entry.confirm, entry.name_len as usize, confirm, name_len as usize)
                })?;
                Some((EntryRef::new(entry).key(), list.into_boxed_slice()))
            });
            keyed.collect()
        })
        .collect();
    let mut providers = FxHashMap::with_capacity_and_hasher(lists.iter().map(Vec::len).sum(), Default::default());
    providers.extend(lists.into_iter().flatten());
    let mut table = LazyTable {
        default_guards: FxHashMap::default(),
        default_plain: FxHashMap::default(),
        plain_versions: FxHashMap::default(),
        queries,
        slots,
        shard_mask: shards.len() - 1,
        shards,
        key_ranges,
        bloom: bloom.into_iter().map(|word| word.into_inner()).collect(),
        providers,
        later_definers,
        order,
    };
    let mut independent_names: FxHashMap<usize, FxHashSet<&[u8]>> = FxHashMap::default();
    for &(file_index, index, _) in &versioned {
        let ExtractionView::Summary { syms, .. } = files[file_index].extraction_view() else {
            continue;
        };
        let (LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name)) = syms[index] else {
            continue;
        };
        let Some(at) = name.windows(2).position(|p| p == b"@@") else {
            continue;
        };
        if let (Some(version), Some(plain)) = (table.entry_by_name(keys, name), table.entry_by_name(keys, &name[..at]))
        {
            let (version_key, version_ordinal, plain_key, plain_ordinal) =
                (version.key(), version.ordinal, plain.key(), plain.ordinal);
            if table.default_plain.insert(version_key, plain_ordinal).is_none() {
                table.plain_versions.entry(plain_key).or_default().push(version_ordinal);
            }
            if !table.order.is_lld() {
                let mut single = name.to_vec();
                single.remove(at);
                let names = independent_names.entry(file_index).or_insert_with(|| {
                    syms.iter()
                        .filter_map(|symbol| match symbol {
                            LazySym::Def(n) | LazySym::StrongDef(n) | LazySym::Common(n) => Some(*n),
                            LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => None,
                        })
                        .collect()
                });
                let independent = names.contains(&name[..at]);
                if !independent && let Some(guard) = table.entry_by_name(keys, &single) {
                    let ordinal = guard.ordinal;
                    table.default_guards.insert((plain_key, file_index), ordinal);
                }
            }
        }
    }
    table
}

/// Record a provider of `entry`'s name in another archive than the ones
/// before it, with the first archive's when it is the second.
#[cold]
#[inline(never)]
fn note_provider(
    order: &ScanOrder,
    providers: &mut FxHashMap<(u64, u32), Vec<Provider>>,
    entry: &mut LazyEntry,
    metadata: &ProviderMetadata,
    file_index: usize,
    real: bool,
) {
    // SAFETY: extraction checked all compact file indexes.
    let member = unsafe { MemberIndex::from_usize_unchecked(file_index) };
    let list = providers
        .entry((entry.confirm, entry.name_len))
        .or_insert_with(|| vec![bald_resolve_lazy_providers::first(order, *metadata)]);
    let duplicate = bald_resolve_lazy_providers::insert(order, list, member, real);
    entry.ordinal = entry.ordinal.with_flags(list.len() > 1, duplicate);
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
    slots: &mut Slots<ProviderMetadata>,
    (order, providers): (&ScanOrder, &mut [ProviderShard]),
) {
    let mask = shards.len() - 1;
    for &(file_index, index, real) in versioned {
        let ExtractionView::Summary { syms, .. } = files[file_index].extraction_view() else {
            continue;
        };
        let (LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name)) = syms[index] else {
            continue;
        };
        let Some(at) = bald_byte_search::find(b'@', name) else {
            continue;
        };
        let mut single = name.to_vec();
        single.remove(at);
        for alias in [&name[..at], single.as_slice()].into_iter().take(if order.is_lld() { 1 } else { 2 }) {
            let (hash, confirm) = (name_hash(alias), name_confirm(keys, alias));
            let (word, bit) = LazyTable::bloom_slot(hash);
            bloom[word].fetch_or(bit, Ordering::Relaxed);
            // SAFETY: extraction checked all compact file indexes.
            let member = unsafe { MemberIndex::from_usize_unchecked(file_index) };
            let shard = hash as usize & mask;
            match shards[shard].entry(
                confirm,
                |entry| same_name(entry.confirm, entry.name_len as usize, confirm, alias.len()),
                |entry| entry.confirm,
            ) {
                hashbrown::hash_table::Entry::Vacant(vacant) => {
                    vacant.insert(LazyEntry {
                        confirm,
                        name_len: alias.len() as u32,
                        ordinal: NameOrdinal::new(
                            slots.push(ProviderMetadata { any_member: member, real_member: real.then_some(member) }),
                            false,
                            false,
                        )
                        .expect("archive-name ordinal fits allocated slots"),
                    });
                }
                hashbrown::hash_table::Entry::Occupied(mut occupied) => {
                    let entry = occupied.get_mut();
                    let index = entry.ordinal.index();
                    let list = providers[shard]
                        .entry((confirm, alias.len() as u32))
                        .or_insert_with(|| vec![bald_resolve_lazy_providers::first(order, *slots.metadata(index))]);
                    let duplicate = bald_resolve_lazy_providers::insert(order, list, member, real);
                    slots.set_metadata(index, bald_resolve_lazy_providers::metadata(list));
                    entry.ordinal = entry.ordinal.with_flags(list.len() > 1, duplicate);
                }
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
        name: &'a str,
        rank: u32,
    }
    impl<'a> ExtractionInput<'a> for Input<'a> {
        fn extraction_view(&self) -> ExtractionView<'_, 'a> {
            ExtractionView::Summary { name: self.name, data: &[], syms: self.syms, meta: self.meta, lazy: true }
        }
        fn archive_name_len(&self) -> u32 {
            self.name.find('(').unwrap_or(0) as u32
        }
        fn rank(&self) -> u32 {
            self.rank
        }
    }

    fn metadata(keys: &NameHashKeys, syms: &[LazySym<'_>]) -> Vec<GsymMeta> {
        syms.iter()
            .map(|sym| {
                let name = sym.name();
                GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) }
            })
            .collect()
    }

    /// One archive's members keep the first of their definitions; a later
    /// archive's are listed too, and a reference takes the provider GNU
    /// ld's scan reaches first: its own archive's, a later one's, and only
    /// failing those the first on the command line.
    #[test]
    fn references_pick_the_provider_the_archive_scan_reaches_first() {
        let keys = bald_input_name::NameHashContext::default();
        let x = |strong: bool| {
            if strong { LazySym::StrongDef(b"x") } else { LazySym::Def(b"x") }
        };
        let members = [
            ("a.a(0.o)", 2, vec![x(false)]),
            ("a.a(1.o)", 2, vec![x(true)]),
            ("b.a(2.o)", 4, vec![LazySym::StrongUndef(b"x")]),
            ("c.a(3.o)", 6, vec![x(false)]),
            ("c.a(4.o)", 6, vec![x(true)]),
            ("d.o", 8, vec![LazySym::StrongUndef(b"x")]),
        ];
        let metas: Vec<_> = members.iter().map(|(_, _, syms)| metadata(keys.keys(), syms)).collect();
        let files: Vec<_> = members
            .iter()
            .zip(&metas)
            .map(|((name, rank, syms), meta)| Input { syms, meta, name, rank: *rank })
            .collect();
        let meta: Vec<_> = metas.iter().map(|meta| (meta.as_slice(), 1)).collect();
        for shards in [1, 8] {
            let order = ScanOrder::new(&files);
            let table = if shards == 1 {
                build_table::<_, false, false>(keys.keys(), &files, &meta, 4, 1, order, None)
            } else {
                build_table::<_, true, false>(keys.keys(), &files, &meta, 4, 8, order, None)
            };
            let entry = table.entry_by_name(keys.keys(), b"x").unwrap();
            // Two members of each archive define it.
            assert!(entry.multi() && entry.dup());
            assert_eq!(table.providers[&entry.key()].len(), 2);
            let pick = |referrer: usize| table.pick(entry, referrer).index();
            let strong = |referrer: usize| table.pick_strong(entry, referrer).unwrap().index();
            assert_eq!((pick(0), pick(1), pick(2), pick(3), pick(4)), (0, 0, 3, 3, 3));
            assert_eq!((strong(1), strong(2), strong(4)), (1, 4, 4));
            // Nothing after d.o provides x: lld's choice.
            assert_eq!((pick(5), strong(5)), (0, 1));
        }
    }

    #[test]
    fn direct_and_partitioned_tables_preserve_first_member_and_strong_upgrade() {
        let keys = bald_input_name::NameHashContext::default();
        let syms = [
            vec![LazySym::Def(b"x"), LazySym::Common(b"y"), LazySym::WeakUndef(b"z")],
            vec![LazySym::StrongDef(b"x"), LazySym::StrongDef(b"y")],
            vec![LazySym::StrongDef(b"x"), LazySym::StrongUndef(b"z")],
        ];
        let mut metadata: Vec<Vec<_>> = syms
            .iter()
            .map(|syms| {
                syms.iter()
                    .map(|sym| {
                        let name = sym.name();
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
        metadata[0][0].flags |= GsymMeta::PLUGIN_IR_DEFINITION;
        let files: Vec<_> =
            syms.iter().zip(&metadata).map(|(syms, meta)| Input { syms, meta, name: "test", rank: 0 }).collect();
        let meta: Vec<_> = metadata.iter().zip([2, 2, 1]).map(|(meta, count)| (meta.as_slice(), count)).collect();
        let direct = build_table::<_, false, false>(keys.keys(), &files, &meta, 5, 1, ScanOrder::new(&files), None);
        let partitioned = build_table::<_, true, false>(keys.keys(), &files, &meta, 5, 8, ScanOrder::new(&files), None);
        for table in [&direct, &partitioned] {
            for name in [b"x".as_slice(), b"y"] {
                let (state, any, real) =
                    table.state_and_members(name_hash(name), name_confirm(keys.keys(), name), name.len()).unwrap();
                assert_eq!(state, Definition::None);
                assert_eq!(any.index(), 0);
                assert_eq!(real.unwrap().index(), 1);
                // Each input is an archive of its own.
                assert!(!table.entry_by_name(keys.keys(), name).unwrap().dup());
            }
            assert!(table.find_name(keys.keys(), b"z").is_none());
        }
    }
    #[test]
    fn indexed_states_survive_alias_growth_provider_rebinding_and_move() {
        let context = bald_input_name::NameHashContext::default();
        let keys = context.keys();
        let names: Vec<_> = (0..512).map(|i| format!("name{i}@@V")).collect();
        let symbols: Vec<_> = names.iter().map(|n| LazySym::StrongDef(n.as_bytes())).collect();
        let mut meta = metadata(keys, &symbols);
        for row in &mut meta {
            row.flags |= GsymMeta::DEFAULT_VERSION;
        }
        let files = [
            Input { syms: &symbols, meta: &meta, name: "a.a(x)", rank: 1 },
            Input { syms: &symbols, meta: &meta, name: "b.a(x)", rank: 2 },
        ];
        let lazy_meta = [(&meta[..], symbols.len()), (&meta[..], symbols.len())];
        for shards in [1, 8] {
            let table = if shards == 1 {
                build_table::<_, false, false>(keys, &files, &lazy_meta, 1024, 1, ScanOrder::new(&files), None)
            } else {
                build_table::<_, true, false>(keys, &files, &lazy_meta, 1024, 8, ScanOrder::new(&files), None)
            };
            let aliases: Vec<_> = names
                .iter()
                .flat_map(|n| [n.clone(), n.replace("@@", "@"), n.split('@').next().unwrap().to_owned()])
                .collect();
            let mut keys_seen = std::collections::HashSet::new();
            let ids: Vec<_> = aliases
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    let entry = table.entry_by_name(keys, name.as_bytes()).unwrap();
                    assert!(keys_seen.insert(entry.key()));
                    entry.state(&table).store((i % 4) as u8, Ordering::Relaxed);
                    entry.shared_state(&table).store((i % 3) as u8, Ordering::Relaxed);
                    assert!(entry.multi());
                    assert_eq!(table.providers[&entry.key()].len(), 2);
                    assert_eq!(table.pick(entry, 1).index(), 1);
                    entry.key()
                })
                .collect();
            let moved = table;
            for (i, name) in aliases.iter().enumerate() {
                let entry = moved.entry_by_name(keys, name.as_bytes()).unwrap();
                assert_eq!(entry.key(), ids[i]);
                assert_eq!(entry.regular_state(&moved) as u8, (i % 4) as u8);
                assert_eq!(entry.definition_state(&moved) as u8, ((i % 4) as u8).max((i % 3) as u8));
                let hit = entry.as_match(&moved);
                assert_eq!(hit.member.index(), 0);
                assert_eq!(hit.state.load(Ordering::Relaxed), (i % 4) as u8);
            }
            moved.reset_states();
            for name in &aliases {
                assert_eq!(
                    moved.entry_by_name(keys, name.as_bytes()).unwrap().definition_state(&moved),
                    Definition::None
                );
            }
        }
    }
}
