use anyhow::{Context, Result};
use rayon::prelude::*;
use std::num::NonZeroU32;

use bald_elf::STB_WEAK;
use bald_elf_abi::Sym;
use bald_input_materialize::PreParsed;
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, GsymMeta, LazySym, ObjectFile};
use bald_resolve_types::{NSHARDS, name_confirm, name_hash, same_name};

use bald_resolve_extract_types::ExtractionInput;
use bald_resolve_extract_types::ExtractionView;
use bald_resolve_extract_types::WhyExtract;
use bald_resolve_extract_types::WhyReferrer;

const NO_DEF: u8 = 0;
const WEAK_DEF: u8 = 1;
const COMMON_DEF: u8 = 2;
const REAL_DEF: u8 = 3;
const BLOOM_WORDS: usize = 1 << 13;

type Cause<'link> = (&'link [u8], WhyReferrer);

#[repr(C)]
#[derive(Clone, Copy)]
struct QueueEntry {
    hash: u64,
    confirm: u64,
    name_len: u32,
    upgrade_common: bool,
}

impl QueueEntry {
    fn new(hash: u64, confirm: u64, name_len: u32, upgrade_common: bool) -> Self {
        Self {
            hash,
            confirm,
            name_len,
            upgrade_common,
        }
    }
}

const _: [(); std::mem::size_of::<(u64, u64, u32, bool)>()] =
    [(); std::mem::size_of::<QueueEntry>()];

#[derive(Clone, Copy)]
struct DefinitionSeed<'table> {
    target: &'table std::sync::atomic::AtomicU8,
    state: u8,
}

impl<'table> DefinitionSeed<'table> {
    fn new(target: LazyMatch<'table>, state: u8) -> Self {
        Self {
            target: target.state,
            state,
        }
    }

    #[inline]
    fn apply(&self) {
        raise_definition_state(self.target, self.state);
    }
}

#[inline]
fn raise_definition_state(target: &std::sync::atomic::AtomicU8, state: u8) {
    // Seed collection only reads targets in parallel; all state transitions
    // happen on the extraction worklist thread. Relaxed loads/stores preserve
    // the old plain max operation while AtomicU8 carries the shared-read
    // capability through the type system.
    let current = target.load(std::sync::atomic::Ordering::Relaxed);
    if state > current {
        target.store(state, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A compact optional file index for the extraction table. Encoding
/// `index + 1` lets `Option<MemberIndex>` remain four bytes without reserving
/// a valid raw index as a magic value.
#[repr(transparent)]
#[derive(Clone, Copy)]
struct MemberIndex(NonZeroU32);

impl MemberIndex {
    /// Construct after `select_live_inputs` has bounded the owning file list.
    #[inline(always)]
    fn from_usize_unchecked(index: usize) -> Self {
        debug_assert!(index < u32::MAX as usize);
        // SAFETY: the phase-entry check proves `index + 1` is in
        // `1..=u32::MAX`, so the compact optional representation is non-zero.
        Self(unsafe { NonZeroU32::new_unchecked(index as u32 + 1) })
    }

    #[inline]
    fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

const _: [(); 4] = [(); std::mem::size_of::<Option<MemberIndex>>()];

struct LazyEntry {
    confirm: u64,
    name_len: u32,
    any_member: MemberIndex,
    real_member: Option<MemberIndex>,
    state: std::sync::atomic::AtomicU8,
}

#[derive(Clone, Copy)]
struct LazyMatch<'table> {
    state: &'table std::sync::atomic::AtomicU8,
}

struct LazyTable {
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
    fn may_contain(&self, hash: u64) -> bool {
        let (word, mask) = Self::bloom_slot(hash);
        self.bloom[word] & mask != 0
    }

    #[inline]
    fn find(&self, hash: u64, confirm: u64, name_len: usize) -> Option<LazyMatch<'_>> {
        if !self.may_contain(hash) {
            return None;
        }
        self.shards[(hash as usize) & self.shard_mask]
            .find(confirm, |entry| {
                same_name(entry.confirm, entry.name_len as usize, confirm, name_len)
            })
            .map(|entry| LazyMatch {
                state: &entry.state,
            })
    }

    #[inline]
    fn find_name(&self, keys: &NameHashKeys, name: &[u8]) -> Option<LazyMatch<'_>> {
        let hash = name_hash(name);
        // The routing sample is only a negative filter. A possible match
        // still needs the independent keyed identity and length check.
        if !self.may_contain(hash) {
            return None;
        }
        self.find(hash, name_confirm(keys, name), name.len())
    }

    #[inline]
    fn state_and_members(
        &self,
        hash: u64,
        confirm: u64,
        name_len: usize,
    ) -> Option<(u8, MemberIndex, Option<MemberIndex>)> {
        // Drain work is hit-heavy; a Bloom check only adds a load here.
        self.shards[(hash as usize) & self.shard_mask]
            .find(confirm, |entry| {
                same_name(entry.confirm, entry.name_len as usize, confirm, name_len)
            })
            .map(|entry| {
                (
                    entry.state.load(std::sync::atomic::Ordering::Relaxed),
                    entry.any_member,
                    entry.real_member,
                )
            })
    }

    #[inline]
    fn raise_existing(&self, hash: u64, confirm: u64, name_len: usize, state: u8) -> Result<()> {
        let Some(target) = self.find(hash, confirm, name_len) else {
            return Err(missing_lazy_definition());
        };
        raise_definition_state(target.state, state);
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn missing_lazy_definition() -> anyhow::Error {
    bald_error::internal("lazy definition is missing from its extraction table")
}

struct FileSeed<'link, 'table> {
    definitions: Vec<DefinitionSeed<'table>>,
    queue: Vec<QueueEntry>,
    /// Lockstep with `queue`, and populated only under --why-extract.
    names: Vec<&'link [u8]>,
}

impl FileSeed<'_, '_> {
    fn new() -> Self {
        Self {
            definitions: Vec::new(),
            queue: Vec::new(),
            names: Vec::new(),
        }
    }
}

struct Worklist<'link> {
    lazy: LazyTable,
    queue: Vec<QueueEntry>,
    causes: Vec<Cause<'link>>,
    live: Vec<bool>,
}

struct Pipeline<'a, 'link> {
    pre: Option<&'a PreParsed<'link>>,
    on_parsed: Option<&'a (dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&'a mut Vec<WhyExtract<'link>>>,
}

pub(super) fn select_live_inputs<'link, T: ExtractionInput<'link>>(
    storage: &'link bald_input_storage::LinkStorage,
    files: &[T],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&PreParsed<'link>>,
    on_parsed: Option<&(dyn Fn(usize, &'link ObjectFile<'link>) + Sync)>,
    why: Option<&mut Vec<WhyExtract<'link>>>,
) -> Result<Vec<bool>> {
    u32::try_from(files.len()).context("linker input count exceeds u32")?;
    let name_hash_keys = storage.name_hash().keys();
    let want_why = why.is_some();
    let live: Vec<bool> = files
        .iter()
        .map(|file| {
            !matches!(
                file.extraction_view(),
                ExtractionView::Summary { lazy: true, .. }
            )
        })
        .collect();
    if live.iter().all(|is_live| *is_live) {
        return Ok(live);
    }
    let wrap_rename = bald_resolve_types::build_wrap_rename(storage, wrap);
    let rename = |name: &[u8]| wrap_rename.get(name).copied();
    let lazy_metadata = collect_lazy_metadata(files, pre);
    let lazy = build_lazy_table(files, &lazy_metadata);
    let mut worklist = Worklist {
        lazy,
        queue: Vec::new(),
        causes: Vec::new(),
        live,
    };
    seed_command_line(storage, name_hash_keys, undefined, want_why, &mut worklist);
    let file_seeds = collect_eager_seeds(
        name_hash_keys,
        files,
        &worklist.lazy,
        &rename,
        !wrap_rename.is_empty(),
        want_why,
    );
    merge_file_seeds(
        file_seeds,
        want_why,
        &worklist.lazy,
        &mut worklist.queue,
        &mut worklist.causes,
    );
    drain_with_pipeline(
        storage,
        name_hash_keys,
        files,
        &lazy_metadata,
        &rename,
        want_why,
        Pipeline {
            pre,
            on_parsed,
            why,
        },
        &mut worklist,
    )?;
    Ok(worklist.live)
}

fn collect_lazy_metadata<'link, T: ExtractionInput<'link>>(
    files: &[T],
    pre: Option<&PreParsed<'link>>,
) -> Vec<(&'link [GsymMeta], usize)> {
    files
        .iter()
        .enumerate()
        .map(|(index, file)| {
            let ExtractionView::Summary {
                syms,
                meta,
                lazy: true,
                ..
            } = file.extraction_view()
            else {
                return (&[][..], 0);
            };
            debug_assert_eq!(syms.len(), meta.len());
            let definition_count = syms
                .iter()
                .filter(|&&symbol| {
                    matches!(
                        symbol,
                        LazySym::Def(_) | LazySym::Common(_) | LazySym::StrongDef(_)
                    )
                })
                .count();
            if let Some(parsed) = pre {
                parsed.remember_globals(index, meta);
            }
            (meta, definition_count)
        })
        .collect()
}

fn build_lazy_table<'link, T: ExtractionInput<'link>>(
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
) -> LazyTable {
    let definition_count: usize = lazy_metadata.iter().map(|(_, count)| *count).sum();
    // Eight shards win once the lazy namespace is large enough to amortize
    // their tasks and rescans; small archives stay serial.
    let shard_count =
        bald_performance_policy::extraction::PRODUCTION.lazy_shards(definition_count, NSHARDS / 2);
    let bloom: Vec<std::sync::atomic::AtomicU64> = (0..BLOOM_WORDS)
        .map(|_| std::sync::atomic::AtomicU64::new(0))
        .collect();
    let shards = (0..shard_count)
        .into_par_iter()
        .map(|shard| {
            let mut table = hashbrown::HashTable::with_capacity(definition_count / shard_count + 1);
            for (file_index, &(metadata, _)) in lazy_metadata.iter().enumerate() {
                let ExtractionView::Summary {
                    syms, lazy: true, ..
                } = files[file_index].extraction_view()
                else {
                    continue;
                };
                for (symbol, meta) in syms.iter().zip(metadata) {
                    let real = match *symbol {
                        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
                        LazySym::Def(_) | LazySym::Common(_) => false,
                        LazySym::StrongDef(_) => true,
                    };
                    if (meta.h as usize) & (shard_count - 1) != shard {
                        continue;
                    }
                    let (word, mask) = LazyTable::bloom_slot(meta.h);
                    bloom[word].fetch_or(mask, std::sync::atomic::Ordering::Relaxed);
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
                                state: std::sync::atomic::AtomicU8::new(NO_DEF),
                            });
                        }
                    }
                }
            }
            table
        })
        .collect::<Vec<_>>();
    LazyTable {
        shard_mask: shards.len() - 1,
        shards,
        bloom: bloom.into_iter().map(|word| word.into_inner()).collect(),
    }
}

fn seed_command_line<'link>(
    storage: &'link bald_input_storage::LinkStorage,
    name_hash_keys: &NameHashKeys,
    undefined: &[String],
    want_why: bool,
    worklist: &mut Worklist<'link>,
) {
    // GNU does not apply --wrap to option-level -u names.
    for name in undefined {
        let name: &'link [u8] = storage.retain(name.clone().into_bytes());
        worklist.queue.push(QueueEntry::new(
            name_hash(name),
            name_confirm(name_hash_keys, name),
            name.len() as u32,
            false,
        ));
        if want_why {
            worklist.causes.push((name, WhyReferrer::CommandLine));
        }
    }
}

fn collect_eager_seeds<'link, 'table, T, R>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    lazy: &'table LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
) -> Vec<FileSeed<'link, 'table>>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    files
        .par_iter()
        .map(|file| {
            let mut seed = FileSeed::new();
            match file.extraction_view() {
                ExtractionView::Object(object) => {
                    collect_object_seed(
                        name_hash_keys,
                        object,
                        lazy,
                        rename,
                        has_wrap,
                        want_why,
                        &mut seed,
                    );
                }
                ExtractionView::Summary {
                    syms,
                    meta,
                    lazy: false,
                    ..
                } => {
                    collect_summary_seed(
                        name_hash_keys,
                        syms,
                        meta,
                        lazy,
                        rename,
                        has_wrap,
                        want_why,
                        &mut seed,
                    );
                }
                ExtractionView::Dso(dso) => {
                    collect_dso_definitions(name_hash_keys, dso, lazy, &mut seed)
                }
                ExtractionView::Summary { lazy: true, .. } => {}
            }
            debug_assert!(!want_why || seed.names.len() == seed.queue.len());
            seed
        })
        .collect()
}

fn collect_object_seed<'link, 'table, R>(
    name_hash_keys: &NameHashKeys,
    object: &ObjectFile<'link>,
    lazy: &'table LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) where
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let first_global = object.first_global.min(object.symbols.len());
    let metadata = object.gsym_meta_all();
    if !has_wrap {
        // Drive the ordinary path from compact metadata. Most symbols die at
        // the Bloom before the larger Sym and string-table streams are read.
        for index in 0..object.symbols.len() - first_global {
            let hash = match metadata.get(index) {
                Some(meta) => meta.h,
                None => {
                    object
                        .sym_name_hashed2_at(name_hash_keys, first_global + index)
                        .1
                }
            };
            if !lazy.may_contain(hash) {
                continue;
            }
            let symbol = &object.symbols[first_global + index];
            let (name, hash, confirm) =
                object.sym_name_hashed2_at(name_hash_keys, first_global + index);
            let Some(target) = lazy.find(hash, confirm, name.len()) else {
                continue;
            };
            record_object_hit(symbol, name, hash, confirm, target, want_why, seed);
        }
        return;
    }
    for index in 0..object.symbols.len() - first_global {
        let symbol = &object.symbols[first_global + index];
        let (mut name, mut hash, mut confirm) =
            object.sym_name_hashed2_at(name_hash_keys, first_global + index);
        if symbol.is_undef()
            && let Some(renamed) = rename(name)
        {
            name = renamed;
            hash = name_hash(renamed);
            confirm = name_confirm(name_hash_keys, renamed);
        }
        if !lazy.may_contain(hash) {
            continue;
        }
        let Some(target) = lazy.find(hash, confirm, name.len()) else {
            continue;
        };
        record_object_hit(symbol, name, hash, confirm, target, want_why, seed);
    }
}

#[inline(always)]
fn record_object_hit<'link, 'table>(
    symbol: &Sym,
    name: &'link [u8],
    hash: u64,
    confirm: u64,
    target: LazyMatch<'table>,
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) {
    if symbol.is_undef() {
        if symbol.binding() != STB_WEAK {
            seed.queue
                .push(QueueEntry::new(hash, confirm, name.len() as u32, false));
            if want_why {
                seed.names.push(name);
            }
        }
    } else if symbol.is_common() {
        seed.definitions
            .push(DefinitionSeed::new(target, COMMON_DEF));
        seed.queue
            .push(QueueEntry::new(hash, confirm, name.len() as u32, true));
        if want_why {
            seed.names.push(name);
        }
    } else {
        let state = if symbol.binding() == STB_WEAK {
            WEAK_DEF
        } else {
            REAL_DEF
        };
        seed.definitions.push(DefinitionSeed::new(target, state));
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "summary scanning keeps independent hash, rename, and reporting inputs explicit"
)]
fn collect_summary_seed<'link, 'table, R>(
    name_hash_keys: &NameHashKeys,
    symbols: &[LazySym<'link>],
    metadata: &[GsymMeta],
    lazy: &'table LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
    seed: &mut FileSeed<'link, 'table>,
) where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    debug_assert_eq!(symbols.len(), metadata.len());
    for (symbol, meta) in symbols.iter().zip(metadata) {
        if has_wrap
            && let LazySym::StrongUndef(name) = *symbol
            && let Some(renamed) = rename(name)
        {
            let (hash, confirm) = (name_hash(renamed), name_confirm(name_hash_keys, renamed));
            if lazy.find(hash, confirm, renamed.len()).is_some() {
                seed.queue
                    .push(QueueEntry::new(hash, confirm, renamed.len() as u32, false));
                if want_why {
                    seed.names.push(renamed);
                }
            }
            continue;
        }
        let (name, state, upgrade) = match *symbol {
            LazySym::StrongUndef(name) => (name, NO_DEF, false),
            LazySym::WeakUndef(_) => continue,
            LazySym::Common(name) => (name, COMMON_DEF, true),
            LazySym::Def(name) => (name, WEAK_DEF, false),
            LazySym::StrongDef(name) => (name, REAL_DEF, false),
        };
        let Some(target) = lazy.find(meta.h, meta.c, name.len()) else {
            continue;
        };
        match *symbol {
            LazySym::StrongUndef(_) => {
                seed.queue
                    .push(QueueEntry::new(meta.h, meta.c, name.len() as u32, false));
                if want_why {
                    seed.names.push(name);
                }
            }
            LazySym::Common(_) => {
                seed.definitions.push(DefinitionSeed::new(target, state));
                seed.queue
                    .push(QueueEntry::new(meta.h, meta.c, name.len() as u32, upgrade));
                if want_why {
                    seed.names.push(name);
                }
            }
            LazySym::Def(_) | LazySym::StrongDef(_) => {
                seed.definitions.push(DefinitionSeed::new(target, state));
            }
            LazySym::WeakUndef(_) => unreachable!(),
        }
    }
}

fn collect_dso_definitions<'link, 'table>(
    name_hash_keys: &NameHashKeys,
    dso: &bald_dynamic::SharedObject<'link>,
    lazy: &'table LazyTable,
    seed: &mut FileSeed<'link, 'table>,
) {
    for name in dso.defs.keys() {
        if let Some(target) = lazy.find_name(name_hash_keys, name) {
            seed.definitions.push(DefinitionSeed::new(target, REAL_DEF));
        }
    }
}

fn merge_file_seeds<'link>(
    file_seeds: Vec<FileSeed<'link, '_>>,
    want_why: bool,
    lazy: &LazyTable,
    queue: &mut Vec<QueueEntry>,
    causes: &mut Vec<Cause<'link>>,
) {
    // Definition states form a monotone max lattice, so this fold is order
    // independent. Queue seeds remain in file/symbol order.
    for file in &file_seeds {
        for definition in &file.definitions {
            definition.apply();
        }
    }
    for (file_index, file) in file_seeds.iter().enumerate() {
        for (symbol_index, entry) in file.queue.iter().enumerate() {
            let state = lazy
                .state_and_members(entry.hash, entry.confirm, entry.name_len as usize)
                .map_or(NO_DEF, |(state, _, _)| state);
            let keep = if entry.upgrade_common {
                state != REAL_DEF
            } else {
                state == NO_DEF
            };
            if keep {
                queue.push(*entry);
                if want_why {
                    causes.push((
                        file.names[symbol_index],
                        WhyReferrer::File(FileId::from_usize_unchecked(file_index)),
                    ));
                }
            }
        }
    }
}

fn scan_member<'link, R>(
    name_hash_keys: &NameHashKeys,
    symbols: &[LazySym<'link>],
    metadata: &[GsymMeta],
    rename: &R,
    want_why: bool,
    referrer: WhyReferrer,
    worklist: &mut Worklist<'link>,
) -> Result<()>
where
    R: Fn(&[u8]) -> Option<&'link [u8]>,
{
    debug_assert_eq!(symbols.len(), metadata.len());
    for (symbol, meta) in symbols.iter().zip(metadata) {
        match *symbol {
            LazySym::StrongUndef(name) => {
                let (name, hash, confirm) = match rename(name) {
                    Some(renamed) => (
                        renamed,
                        name_hash(renamed),
                        name_confirm(name_hash_keys, renamed),
                    ),
                    None => (name, meta.h, meta.c),
                };
                worklist
                    .queue
                    .push(QueueEntry::new(hash, confirm, name.len() as u32, false));
                if want_why {
                    worklist.causes.push((name, referrer));
                }
            }
            LazySym::WeakUndef(_) => {}
            LazySym::Common(name) => {
                worklist
                    .lazy
                    .raise_existing(meta.h, meta.c, name.len(), COMMON_DEF)?;
                worklist
                    .queue
                    .push(QueueEntry::new(meta.h, meta.c, name.len() as u32, true));
                if want_why {
                    worklist.causes.push((name, referrer));
                }
            }
            LazySym::Def(name) => {
                worklist
                    .lazy
                    .raise_existing(meta.h, meta.c, name.len(), WEAK_DEF)?;
            }
            LazySym::StrongDef(name) => {
                worklist
                    .lazy
                    .raise_existing(meta.h, meta.c, name.len(), REAL_DEF)?;
            }
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the extraction worklist keeps independent pipeline capabilities explicit"
)]
fn drain_with_pipeline<'link, T, R>(
    storage: &'link bald_input_storage::LinkStorage,
    name_hash_keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    rename: &R,
    want_why: bool,
    pipeline: Pipeline<'_, 'link>,
    worklist: &mut Worklist<'link>,
) -> Result<()>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let Pipeline {
        pre,
        on_parsed,
        why,
    } = pipeline;
    match pre {
        Some(parsed) => rayon::scope(|scope| {
            let mut extracted_bytes = 0usize;
            drain(
                name_hash_keys,
                files,
                lazy_metadata,
                rename,
                want_why,
                why,
                worklist,
                |member, name, data| {
                    extracted_bytes += data.len();
                    if bald_performance_policy::extraction::PRODUCTION
                        .spawn_parsed_member(extracted_bytes, data.len())
                    {
                        scope.spawn(move |_| {
                            if let Some(object) = parsed.fill(storage, member, name, data)
                                && let Some(analyze) = on_parsed
                            {
                                analyze(member, object);
                            }
                        });
                    }
                },
            )
        }),
        None => drain(
            name_hash_keys,
            files,
            lazy_metadata,
            rename,
            want_why,
            why,
            worklist,
            |_, _, _| {},
        ),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the extraction worklist keeps independent callbacks and state explicit"
)]
fn drain<'link, T, R, S>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    lazy_metadata: &[(&'link [GsymMeta], usize)],
    rename: &R,
    want_why: bool,
    mut why: Option<&mut Vec<WhyExtract<'link>>>,
    worklist: &mut Worklist<'link>,
    mut spawn: S,
) -> Result<()>
where
    T: ExtractionInput<'link>,
    R: Fn(&[u8]) -> Option<&'link [u8]>,
    S: FnMut(usize, &'link str, &'link [u8]),
{
    let mut queue_head = 0usize;
    while queue_head < worklist.queue.len() {
        let entry = worklist.queue[queue_head];
        queue_head += 1;
        let Some((state, any_member, real_member)) =
            worklist
                .lazy
                .state_and_members(entry.hash, entry.confirm, entry.name_len as usize)
        else {
            continue;
        };
        let member = if entry.upgrade_common {
            if state != COMMON_DEF {
                continue;
            }
            real_member
        } else {
            if state != NO_DEF {
                continue;
            }
            Some(any_member)
        };
        let Some(member) = member else {
            continue;
        };
        let member_index = member.index();
        if worklist.live[member_index] {
            continue;
        }
        worklist.live[member_index] = true;
        if let Some(records) = why.as_deref_mut() {
            let (symbol, referrer) = worklist.causes[queue_head - 1];
            records.push(WhyExtract {
                member: FileId::from_usize_unchecked(member_index),
                referrer,
                symbol,
            });
        }
        if let ExtractionView::Summary {
            syms,
            name,
            data,
            lazy: true,
            ..
        } = files[member_index].extraction_view()
        {
            scan_member(
                name_hash_keys,
                syms,
                lazy_metadata[member_index].0,
                rename,
                want_why,
                WhyReferrer::File(FileId::from_usize_unchecked(member_index)),
                worklist,
            )?;
            spawn(member_index, name, data);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_input_name::NameHashContext;
    use bald_input_types::LoadedFile;

    #[test]
    fn route_filter_collisions_still_require_keyed_name_identity() {
        let context = NameHashContext::default();
        let keys = context.keys();
        let mut first = [b'x'; 40];
        let mut collision = first;
        // Outside the beginning/middle/end words sampled by name_hash.
        first[10] = b'a';
        collision[10] = b'b';
        let hash = name_hash(&first);
        let confirm = name_confirm(keys, &first);
        assert_eq!(hash, name_hash(&collision));
        assert_ne!(confirm, name_confirm(keys, &collision));

        let symbols = [LazySym::StrongDef(&first)];
        let metadata = [GsymMeta {
            len: first.len() as u32,
            _pad: 0,
            h: hash,
            c: confirm,
        }];
        let files = [LoadedFile::Lazy {
            name: "archive(member)",
            data: &[],
            syms: &symbols,
            meta: &metadata,
        }];
        let table = build_lazy_table(&files, &[(&metadata, 1)]);
        assert!(table.may_contain(hash));
        let hit = table.find_name(keys, &first).unwrap();
        raise_definition_state(hit.state, REAL_DEF);
        let cached = table.find(hash, confirm, first.len()).unwrap();
        assert_eq!(
            cached.state.load(std::sync::atomic::Ordering::Relaxed),
            REAL_DEF
        );
        assert!(table.find_name(keys, &collision).is_none());
        assert!(table.find_name(keys, b"unrelated").is_none());
    }
}
