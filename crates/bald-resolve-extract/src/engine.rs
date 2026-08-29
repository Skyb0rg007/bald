use anyhow::{Context, Result};
use rayon::prelude::*;
use std::num::NonZeroU32;

use bald_elf::STB_WEAK;
use bald_elf_abi::Sym;
use bald_input_materialize::PreParsed;
use bald_input_name::NameHashKeys;
use bald_input_types::{FileId, GsymMeta, LazySym, ObjectFile};
use bald_resolve_types::{NSHARDS, name_confirm, name_hash, same_name};

use crate::{ExtractionInput, ExtractionView, WhyExtract, WhyReferrer};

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
struct DefinitionSeed {
    hash: u64,
    confirm: u64,
    name_len: u32,
    state: u8,
}

impl DefinitionSeed {
    fn new(hash: u64, confirm: u64, name_len: u32, state: u8) -> Self {
        Self {
            hash,
            confirm,
            name_len,
            state,
        }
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
    state: u8,
}

struct LazyTable {
    shards: Vec<hashbrown::HashTable<LazyEntry>>,
    shard_mask: usize,
    bloom: Vec<u64>,
}

impl LazyTable {
    #[inline]
    fn bloom_slot(confirm: u64) -> (usize, u64) {
        let bit = (confirm >> 45) as usize;
        (bit >> 6, 1u64 << (bit & 63))
    }

    #[inline]
    fn may_contain(&self, confirm: u64) -> bool {
        let (word, mask) = Self::bloom_slot(confirm);
        self.bloom[word] & mask != 0
    }

    #[inline]
    fn find(
        &self,
        hash: u64,
        confirm: u64,
        name_len: usize,
    ) -> Option<(MemberIndex, Option<MemberIndex>)> {
        if !self.may_contain(confirm) {
            return None;
        }
        self.shards[(hash as usize) & self.shard_mask]
            .find(confirm, |entry| {
                same_name(entry.confirm, entry.name_len as usize, confirm, name_len)
            })
            .map(|entry| (entry.any_member, entry.real_member))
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
            .map(|entry| (entry.state, entry.any_member, entry.real_member))
    }

    #[inline]
    fn raise_state(&mut self, hash: u64, confirm: u64, name_len: usize, state: u8) {
        // SAFETY: eager seeds are recorded only after `LazyTable::find`
        // succeeds, while member seeds come from the same lazy summaries that
        // built this table. The table is not structurally mutated afterward.
        let entry = unsafe {
            self.shards[(hash as usize) & self.shard_mask]
                .find_mut(confirm, |entry| {
                    same_name(entry.confirm, entry.name_len as usize, confirm, name_len)
                })
                .unwrap_unchecked()
        };
        entry.state = entry.state.max(state);
    }
}

struct FileSeed<'link> {
    definitions: Vec<DefinitionSeed>,
    queue: Vec<QueueEntry>,
    /// Lockstep with `queue`, and populated only under --why-extract.
    names: Vec<&'link [u8]>,
}

impl FileSeed<'_> {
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
    merge_file_seeds(file_seeds, want_why, &mut worklist);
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
    );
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
    const SHARD_ABOVE: usize = 1 << 14;
    const LARGE_LAZY_SHARDS: usize = NSHARDS / 2;
    let shard_count = if definition_count >= SHARD_ABOVE {
        LARGE_LAZY_SHARDS
    } else {
        1
    };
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
                    let (word, mask) = LazyTable::bloom_slot(meta.c);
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
                                state: NO_DEF,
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

fn collect_eager_seeds<'link, T, R>(
    name_hash_keys: &NameHashKeys,
    files: &[T],
    lazy: &LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
) -> Vec<FileSeed<'link>>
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

fn collect_object_seed<'link, R>(
    name_hash_keys: &NameHashKeys,
    object: &ObjectFile<'link>,
    lazy: &LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
    seed: &mut FileSeed<'link>,
) where
    R: Fn(&[u8]) -> Option<&'link [u8]> + Sync,
{
    let first_global = object.first_global.min(object.symbols.len());
    let metadata = object.gsym_meta_all();
    if !has_wrap {
        // Drive the ordinary path from compact metadata. Most symbols die at
        // the Bloom before the larger Sym and string-table streams are read.
        for index in 0..object.symbols.len() - first_global {
            let confirm = match metadata.get(index) {
                Some(meta) => meta.c,
                None => {
                    object
                        .sym_name_hashed2_at(name_hash_keys, first_global + index)
                        .2
                }
            };
            if !lazy.may_contain(confirm) {
                continue;
            }
            let symbol = &object.symbols[first_global + index];
            let (name, hash, confirm) =
                object.sym_name_hashed2_at(name_hash_keys, first_global + index);
            if lazy.find(hash, confirm, name.len()).is_none() {
                continue;
            }
            record_object_hit(symbol, name, hash, confirm, want_why, seed);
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
        if !lazy.may_contain(confirm) || lazy.find(hash, confirm, name.len()).is_none() {
            continue;
        }
        record_object_hit(symbol, name, hash, confirm, want_why, seed);
    }
}

#[inline(always)]
fn record_object_hit<'link>(
    symbol: &Sym,
    name: &'link [u8],
    hash: u64,
    confirm: u64,
    want_why: bool,
    seed: &mut FileSeed<'link>,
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
        seed.definitions.push(DefinitionSeed::new(
            hash,
            confirm,
            name.len() as u32,
            COMMON_DEF,
        ));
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
        seed.definitions
            .push(DefinitionSeed::new(hash, confirm, name.len() as u32, state));
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "summary scanning keeps independent hash, rename, and reporting inputs explicit"
)]
fn collect_summary_seed<'link, R>(
    name_hash_keys: &NameHashKeys,
    symbols: &[LazySym<'link>],
    metadata: &[GsymMeta],
    lazy: &LazyTable,
    rename: &R,
    has_wrap: bool,
    want_why: bool,
    seed: &mut FileSeed<'link>,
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
        if lazy.find(meta.h, meta.c, name.len()).is_none() {
            continue;
        }
        match *symbol {
            LazySym::StrongUndef(_) => {
                seed.queue
                    .push(QueueEntry::new(meta.h, meta.c, name.len() as u32, false));
                if want_why {
                    seed.names.push(name);
                }
            }
            LazySym::Common(_) => {
                seed.definitions.push(DefinitionSeed::new(
                    meta.h,
                    meta.c,
                    name.len() as u32,
                    state,
                ));
                seed.queue
                    .push(QueueEntry::new(meta.h, meta.c, name.len() as u32, upgrade));
                if want_why {
                    seed.names.push(name);
                }
            }
            LazySym::Def(_) | LazySym::StrongDef(_) => {
                seed.definitions.push(DefinitionSeed::new(
                    meta.h,
                    meta.c,
                    name.len() as u32,
                    state,
                ));
            }
            LazySym::WeakUndef(_) => unreachable!(),
        }
    }
}

fn collect_dso_definitions<'link>(
    name_hash_keys: &NameHashKeys,
    dso: &bald_dynamic::SharedObject<'link>,
    lazy: &LazyTable,
    seed: &mut FileSeed<'link>,
) {
    for name in dso.defs.keys() {
        let hash = name_hash(name);
        let confirm = name_confirm(name_hash_keys, name);
        if lazy.find(hash, confirm, name.len()).is_some() {
            seed.definitions.push(DefinitionSeed::new(
                hash,
                confirm,
                name.len() as u32,
                REAL_DEF,
            ));
        }
    }
}

fn merge_file_seeds<'link>(
    file_seeds: Vec<FileSeed<'link>>,
    want_why: bool,
    worklist: &mut Worklist<'link>,
) {
    // Definition states form a monotone max lattice, so this fold is order
    // independent. Queue seeds remain in file/symbol order.
    for file in &file_seeds {
        for definition in &file.definitions {
            worklist.lazy.raise_state(
                definition.hash,
                definition.confirm,
                definition.name_len as usize,
                definition.state,
            );
        }
    }
    for (file_index, file) in file_seeds.iter().enumerate() {
        for (symbol_index, entry) in file.queue.iter().enumerate() {
            let state = worklist
                .lazy
                .state_and_members(entry.hash, entry.confirm, entry.name_len as usize)
                .map_or(NO_DEF, |(state, _, _)| state);
            let keep = if entry.upgrade_common {
                state != REAL_DEF
            } else {
                state == NO_DEF
            };
            if keep {
                worklist.queue.push(*entry);
                if want_why {
                    worklist.causes.push((
                        file.names[symbol_index],
                        WhyReferrer::File(FileId::from_usize(file_index)),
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
) where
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
                    .raise_state(meta.h, meta.c, name.len(), COMMON_DEF);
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
                    .raise_state(meta.h, meta.c, name.len(), WEAK_DEF);
            }
            LazySym::StrongDef(name) => {
                worklist
                    .lazy
                    .raise_state(meta.h, meta.c, name.len(), REAL_DEF);
            }
        }
    }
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
) where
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
            const SPAWN_AFTER_BYTES: usize = 8 << 20;
            const MIN_SPAWN_MEMBER_BYTES: usize = 4 << 10;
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
                    if extracted_bytes >= SPAWN_AFTER_BYTES && data.len() >= MIN_SPAWN_MEMBER_BYTES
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
            );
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
) where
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
                member: FileId::from_usize(member_index),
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
                WhyReferrer::File(FileId::from_usize(member_index)),
                worklist,
            );
            spawn(member_index, name, data);
        }
    }
}
