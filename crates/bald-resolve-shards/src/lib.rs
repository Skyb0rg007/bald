//! Parallel final ELF symbol resolution.
use anyhow::{Result, bail};
use bald_cardinality::Cardinality;
use bald_elf_types::{SHF_TLS, STB_WEAK, STT_NOTYPE, STT_TLS};
use bald_error::implementation::{
    integer_context as int_context, integer_context_message as int_context_message,
};
use bald_input_name::NameHashKeys;
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::{FileId, FileRef, InputSymbolId};
use bald_parallel_write::{SharedMut, assume_init_prefix, prefetch_ahead, prefetch_read};
use bald_resolve_shard_state::undefined::{Declaration, UndefinedTypes};
use bald_resolve_shard_state::{
    LOCAL_MASK, SHARD_SHIFT, ShardGlobalId, ShardOut, ShardedGlobalId, UnrebasedPositionalHistory,
};
use bald_resolve_types::{
    Definition, FileOccurrences, Global, NSHARDS, Occ, OccName, RANK_COMMON, RANK_STRONG,
    RANK_UNDEF, RANK_WEAK, Shard, ShardEntry, StrongReference, TLS_PLAIN_REFERENCE, TLS_REFERENCE,
    UniqueState, WrappedOccurrence, build_wrap_rename, merge_visibility, name_confirm, name_hash,
    shard_of_hash,
};
use rayon::prelude::*;
use std::sync::atomic::{AtomicU8, Ordering};
/// Phase 1 reads symbols only, allowing concurrent COMDAT dedup; phase 2 reads discard masks.
pub struct Phase1<'link> {
    per_file: Vec<FileOccurrences<'link>>,
    /// Per file: (symbol index, renamed name, route, identity) for
    /// --wrap-redirected occurrences, in symbol order. The hashes let the
    /// counting and scatter passes share the one rename lookup. Empty on
    /// links without --wrap.
    wrapped: Vec<Vec<WrappedOccurrence<'link>>>,
    /// Per shard, the estimated distinct names on links large enough to
    /// sketch them.
    distinct: Option<[usize; NSHARDS]>,
}
const SKETCH_REGISTERS: usize = 512;
/// One HyperLogLog register set per resolution shard, shared by the phase-1
/// workers. Registers saturate after a few hundred names, so nearly every
/// update is a shared read.
struct NameSketches(Box<[AtomicU8]>);
impl NameSketches {
    fn new() -> Self {
        Self(
            (0..NSHARDS * SKETCH_REGISTERS)
                .map(|_| AtomicU8::new(0))
                .collect(),
        )
    }
    #[inline]
    fn insert(&self, shard: usize, confirm: u64) {
        let (index, value) = Cardinality::register_of(confirm);
        let register = &self.0[shard * SKETCH_REGISTERS + index];
        if register.load(Ordering::Relaxed) < value {
            register.fetch_max(value, Ordering::Relaxed);
        }
    }
    fn estimates(&self) -> [usize; NSHARDS] {
        std::array::from_fn(|shard| {
            let registers = &self.0[shard * SKETCH_REGISTERS..][..SKETCH_REGISTERS];
            Cardinality::from_registers(std::array::from_fn(|i| {
                registers[i].load(Ordering::Relaxed)
            }))
            .capacity()
        })
    }
}
/// Phase 1 (parallel per file): resolve each global symbol's final name
/// (after --wrap) and route it, preserving symbol order. Parse already
/// supplied the normal names' route and keyed identity metadata.
/// Each file's occurrences are counting-sorted by shard into a single
/// slice, with `offsets[s]..offsets[s+1]` delimiting shard `s`'s bucket.
/// Occurrences stay in symbol order within a bucket and shards visit files
/// in command-line order, so the resolution outcome is bit-for-bit
/// identical to a single-list scan.
/// Symbols ahead of the --wrap rename scan whose names are fetched.
const WRAP_NAME_AHEAD: usize = 8;
pub fn resolve_phase1<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    wrap: &[String],
) -> Result<Phase1<'link>> {
    let name_hash_keys = storage.name_hash().keys();
    // --wrap: redirect *undefined references* only. `sym` -> `__wrap_sym`,
    // `__real_sym` -> `sym`. Definitions keep their own names, so the
    // wrapper (`__wrap_sym`) and the real target (`sym`) still resolve
    // normally. LinkStorage retains the derived names for the symbol-name
    // lifetime.
    let wrap_rename = build_wrap_rename(storage, wrap);
    // Establish representation bounds before the parallel counting/scatter.
    u32::try_from(files.len())
        .map_err(|e| int_context(e, "regular input-file count exceeds u32"))?;
    let mut occurrences = 0usize;
    for obj in files {
        u32::try_from(obj.symbols.len()).map_err(|conversion_error| {
            int_context_message(
                conversion_error,
                format!("{}: symbol count exceeds u32", obj.name),
            )
        })?;
        let global_count = obj.symbols.len() - obj.first_global.min(obj.symbols.len());
        if obj.gsym_meta_all().len() != global_count {
            bail!("{}: global-symbol metadata count is inconsistent", obj.name);
        }
        occurrences += global_count;
    }
    let sketches = bald_performance_policy::symbols::PRODUCTION
        .sketch_shard_names(occurrences)
        .then(NameSketches::new);
    let sketches = sketches.as_ref();
    let per_file = files
        .par_iter()
        .map(|obj| {
            storage.with_arena(|arena| {
                let fg = obj.first_global.min(obj.symbols.len());
                let n = obj.symbols.len() - fg;
                let metas = obj.gsym_meta_all();
                if wrap_rename.is_empty() {
                    let mut counts = [0u32; NSHARDS];
                    if let Some(sketches) = sketches {
                        for m in metas {
                            let shard = shard_of_hash(m.h);
                            counts[shard] += 1;
                            sketches.insert(shard, m.c);
                        }
                    } else {
                        for m in metas {
                            counts[shard_of_hash(m.h)] += 1;
                        }
                    }
                    let offsets = shard_offsets(&counts);
                    let mut cursor = offsets;
                    let sorted = arena.slice_sparse_prefault::<Occ>(n);
                    for (i, m) in metas.iter().enumerate() {
                        let p = cursor[shard_of_hash(m.h)] as usize;
                        cursor[shard_of_hash(m.h)] += 1;
                        sorted[p].write(Occ::original((fg + i) as u32, m.len, m.c));
                    }
                    // SAFETY: the per-shard counts partition `0..n`, and the
                    // second metadata walk advances one matching cursor per row.
                    let sorted = unsafe { assume_init_prefix(sorted, sorted.len()) };
                    // SAFETY: metadata teardown drops owned containers without reading borrowed input.
                    return (
                        (sorted, &*unsafe { arena.boxed_borrowed(offsets) }),
                        Vec::new(),
                    );
                }
                // --wrap is the only case whose final route differs from the
                // parse-time metadata. Record just those exceptional rows while
                // counting; the ordinary rows still scatter directly from
                // `metas`, so this path also needs no all-symbol scratch table.
                let mut wrapped = Vec::new();
                let mut counts = [0u32; NSHARDS];
                for (i, m) in metas.iter().enumerate() {
                    let sym_idx = fg + i;
                    // Each undefined name is hashed for the rename lookup;
                    // fetch it a few symbols ahead from the cold strtab.
                    if let Some(ahead) = obj.symbols.get(sym_idx + WRAP_NAME_AHEAD)
                        && ahead.is_undef()
                        && let Some(byte) = obj.strtab.get(ahead.st_name as usize)
                    {
                        prefetch_read(byte);
                    }
                    let sym = &obj.symbols[sym_idx];
                    let mut hash = m.h;
                    let mut confirm = m.c;
                    if sym.is_undef() && m.len != 0 {
                        // SAFETY: a non-zero `m.len` means parse reached the
                        // scanning path in `c_str_hash2`, so `st_name` is inside
                        // `strtab` and the NUL scan bounded the length by the
                        // remainder: `st_name + m.len <= strtab.len()`. The string
                        // table is immutable after parse. A zero length is the
                        // out-of-range early return, whose empty range would be
                        // out of bounds here; no `--wrap` name is empty, so
                        // skipping the lookup is also semantically identical.
                        let name = unsafe {
                            obj.strtab.get_unchecked(
                                sym.st_name as usize..sym.st_name as usize + m.len as usize,
                            )
                        };
                        if let Some(&renamed) = wrap_rename.get(name) {
                            hash = name_hash(renamed);
                            confirm = name_confirm(name_hash_keys, renamed);
                            wrapped.push(WrappedOccurrence {
                                sym: sym_idx as u32,
                                name: renamed,
                                hash,
                                confirm,
                            });
                        }
                    }
                    counts[shard_of_hash(hash)] += 1;
                    if let Some(sketches) = sketches {
                        sketches.insert(shard_of_hash(hash), confirm);
                    }
                }
                let offsets = shard_offsets(&counts);
                let mut cursor = offsets;
                let sorted = arena.slice_sparse_prefault::<Occ>(n);
                let mut next_wrapped = wrapped.iter().enumerate().peekable();
                for (i, m) in metas.iter().enumerate() {
                    let sym = (fg + i) as u32;
                    let (occ, hash) = match next_wrapped.peek().copied() {
                        Some((wrapped_index, wrapped)) if wrapped.sym == sym => {
                            // `peek` just proved that advancing yields this row.
                            let _ = next_wrapped.next();
                            (Occ::wrapped(sym, wrapped_index as u32), wrapped.hash)
                        }
                        _ => (Occ::original(sym, m.len, m.c), m.h),
                    };
                    let p = cursor[shard_of_hash(hash)] as usize;
                    cursor[shard_of_hash(hash)] += 1;
                    sorted[p].write(occ);
                }
                // SAFETY: the per-shard counts partition `0..n`, and every
                // metadata row advances exactly one matching cursor.
                let sorted = unsafe { assume_init_prefix(sorted, sorted.len()) };
                // SAFETY: metadata teardown drops owned containers without reading borrowed input.
                (
                    (sorted, &*unsafe { arena.boxed_borrowed(offsets) }),
                    wrapped,
                )
            })
        })
        .collect::<Vec<_>>();
    let (per_file, wrapped) = per_file.into_iter().unzip();
    let distinct = sketches.map(NameSketches::estimates);
    Ok(Phase1 {
        per_file,
        wrapped,
        distinct,
    })
}
/// Prefix sums of per-shard counts: shard `s` owns `offsets[s]..offsets[s + 1]`.
#[inline]
fn shard_offsets(counts: &[u32; NSHARDS]) -> [u32; NSHARDS + 1] {
    let mut offsets = [0u32; NSHARDS + 1];
    for s in 0..NSHARDS {
        offsets[s + 1] = offsets[s] + counts[s];
    }
    offsets
}
/// Record the history a new winner displaces from `g`.
fn record_displaced(
    history: &mut Vec<UnrebasedPositionalHistory>,
    g: &Global<'_>,
    global: ShardGlobalId,
) {
    match g.rank {
        RANK_UNDEF => {
            if let Some(StrongReference::File(file)) = g.strong_ref {
                history.push(UnrebasedPositionalHistory::Demand { global, file });
            }
        }
        RANK_WEAK => {
            let Definition::Section(definition) = g.def else {
                unreachable!("weak winner is a section definition")
            };
            history.push(UnrebasedPositionalHistory::WeakDefinition {
                global,
                file: definition.file,
            });
        }
        RANK_COMMON => history.push(UnrebasedPositionalHistory::CommonDefinition { global }),
        _ => {}
    }
}
/// Resolution state at the phase2/merge boundary. Every OBJECT-file
/// definition is final here — the finish tail only refines undefined
/// names into DSO imports, linker-defined values, or --defsym absolutes,
/// none of which is a section definition — so a gc mark can resolve its
/// section targets from this view while `resolve_finish` runs.
pub struct ResolveMid<'link> {
    pub name_hash_keys: &'link NameHashKeys,
    pub shard_out: Vec<ShardOut<'link>>,
    pub file_globals: Vec<&'link mut [ShardedGlobalId]>,
    pub errors: Vec<String>,
}
impl ResolveMid<'_> {
    /// The phase-2 definition of `symbols[first_global + local_idx]` of
    /// `file`, decoded through the shard-encoded per-file table.
    #[inline]
    pub fn peek_def(&self, file: usize, local_idx: usize) -> &Definition {
        let v = self.file_globals[file][local_idx];
        &self.shard_out[v.shard()].globals[v.local().index()].def
    }
    /// Where the phase-2 definition `peek_def` returns lives: its shard and
    /// its index in that shard's `globals`.
    #[inline]
    pub fn def_slot(&self, file: usize, local_idx: usize) -> (usize, usize) {
        let v = self.file_globals[file][local_idx];
        (v.shard(), v.local().index())
    }

    /// Phase-2 lookup by name (shard-local probe). Section definitions are
    /// final; anything else may still be refined by the finish tail.
    pub fn lookup_def(&self, name: &[u8]) -> Option<&Definition> {
        bald_resolve_shard_state::lookup_global(self.name_hash_keys, &self.shard_out, name)
            .map(|g| &g.def)
    }
}

/// Occurrences ahead of the resolving walk whose symbol records are fetched.
const SYMBOL_AHEAD: usize = 16;
/// Files ahead whose occurrence-offset row is fetched; the first occurrence
/// and the symbol-table header are fetched half as far ahead.
const FILE_AHEAD: usize = 8;

/// A second walk over one shard's occurrences, kept a fixed distance ahead
/// of the resolving walk. That walk is memory-latency bound: each occurrence
/// reads a symbol record scattered through its file's table, each file
/// starts a fresh occurrence slice, and definitions read the file's COMDAT
/// discard flags. The cursors request those lines early. Only large links
/// run it (`prefetch_ahead`): it cost 7% of w1's instructions.
struct Cursor<'a, 'link> {
    files: &'a [FileRef<'link>],
    per_file: &'a [FileOccurrences<'link>],
    shard: usize,
    /// The file `rest` belongs to (`usize::MAX` before the first).
    file: usize,
    rest: &'a [Occ],
}

impl<'a, 'link> Cursor<'a, 'link> {
    fn new(
        files: &'a [FileRef<'link>],
        per_file: &'a [FileOccurrences<'link>],
        shard: usize,
    ) -> Self {
        Self {
            files,
            per_file,
            shard,
            file: usize::MAX,
            rest: &[],
        }
    }

    /// The next occurrence and its file, or `None` past the last.
    #[inline(always)]
    fn next(&mut self) -> Option<(usize, &'a Occ)> {
        loop {
            if let Some((occ, rest)) = self.rest.split_first() {
                self.rest = rest;
                return Some((self.file, occ));
            }
            if !self.next_file() {
                return None;
            }
        }
    }

    #[inline(never)]
    fn next_file(&mut self) -> bool {
        let file = self.file.wrapping_add(1);
        let Some((occs, offsets)) = self.per_file.get(file) else {
            self.file = self.per_file.len();
            return false;
        };
        self.file = file;
        self.rest = occs
            .get(offsets[self.shard] as usize..offsets[self.shard + 1] as usize)
            .unwrap_or(&[]);
        true
    }
}

struct Lookahead<'a, 'link> {
    symbols: Cursor<'a, 'link>,
}

impl<'a, 'link> Lookahead<'a, 'link> {
    fn new(
        files: &'a [FileRef<'link>],
        per_file: &'a [FileOccurrences<'link>],
        shard: usize,
    ) -> Self {
        let mut ahead = Self {
            symbols: Cursor::new(files, per_file, shard),
        };
        for _ in 0..SYMBOL_AHEAD {
            ahead.step();
        }
        ahead
    }

    /// Move the symbol cursor one occurrence ahead.
    #[inline(always)]
    fn step(&mut self) {
        let cursor = &mut self.symbols;
        let before = cursor.file;
        if let Some((file, occ)) = cursor.next() {
            if file != before {
                Self::prefetch_files(cursor, file);
            }
            if let Some(sym) = cursor.files[file].symbols.get(occ.sym as usize) {
                prefetch_read(sym);
            }
        }
    }

    #[inline(never)]
    fn prefetch_files(cursor: &Cursor<'a, 'link>, file: usize) {
        let s = cursor.shard;
        if let Some((_, far)) = cursor.per_file.get(file + FILE_AHEAD) {
            prefetch_read(&far[s]);
        }
        let near = file + FILE_AHEAD / 2;
        if let Some((occs, offsets)) = cursor.per_file.get(near)
            && let Some(first) = occs.get(offsets[s] as usize)
        {
            prefetch_read(first);
        }
        if let Some(object) = cursor.files.get(near) {
            prefetch_read(&object.symbols);
        }
    }
}

/// A tentative definition's alignment, from its `st_value`. GNU ld rounds
/// one that is not a power of two up to the next (`bfd_log2`); lld rejects it.
fn common_align(value: u64) -> u64 {
    value.max(1).checked_next_power_of_two().unwrap_or(1 << 63)
}

/// Phases 1–2 of resolution: every object-file definition decided, the
/// per-file tables written shard-encoded. The merge and the classify tail
/// live in `resolve_finish` so a gc mark can run between (and concurrent
/// with) them.
pub struct ResolvePolicy<'a> {
    pub relocatable: bool,
    pub allow_multiple_def: bool,
    pub duplicate_warnings: Option<&'a bald_args_diagnostics::Diagnostics>,
    pub lld_duplicates: bool,
    pub demangle: bool,
}

pub fn resolve_mid<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    phase1: Phase1<'link>,
    policy: ResolvePolicy,
) -> ResolveMid<'link> {
    if !policy.relocatable
        && files
            .iter()
            .any(|file| file.section_features.has_excluded(policy.lld_duplicates))
    {
        resolve_mid_exclusions::<true>(storage, files, discarded, phase1, policy)
    } else {
        resolve_mid_exclusions::<false>(storage, files, discarded, phase1, policy)
    }
}

fn resolve_mid_exclusions<'link, const EXCLUDE: bool>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    phase1: Phase1<'link>,
    policy: ResolvePolicy,
) -> ResolveMid<'link> {
    let ResolvePolicy {
        relocatable: _,
        allow_multiple_def,
        duplicate_warnings,
        lld_duplicates,
        demangle,
    } = policy;
    let name_hash_keys = storage.name_hash().keys();
    let Phase1 {
        per_file,
        wrapped,
        distinct,
    } = phase1;

    // Each name belongs to one parallel shard. Walking occurrences in
    // (file, symbol) order preserves serial ELF precedence and duplicate errors.
    // Shards write disjoint (file, symbol) entries as (shard << 28) | local
    // index, then rebase after the prefix sum, avoiding a scatter replay.
    let mut file_globals: Vec<&'link mut [ShardedGlobalId]> = files
        .par_iter()
        .map(|o| {
            storage.with_arena(|arena| {
                arena
                    .slice_zeroed::<ShardedGlobalId>(o.symbols.len().saturating_sub(o.first_global))
            })
        })
        .collect();
    // Each file slice is one retained allocation. Shards share its capability
    // but own disjoint symbol indices selected by the symbol-name hash.
    let fg_out: Vec<(SharedMut<'_, ShardedGlobalId>, usize)> = file_globals
        .iter_mut()
        .zip(files)
        .map(|(slots, object)| (SharedMut::new(slots), object.first_global))
        .collect();
    let fg_out = &fg_out;
    let shard_out: Vec<ShardOut<'link>> = (0..NSHARDS)
        .into_par_iter()
        .map(|s| {
            // Exact occurrence count for THIS shard (hash imbalance made the
            // average-based capacity grow-and-rehash the unlucky shards).
            // The final input count and every per-file offset are u32-bounded,
            // so their sum cannot overflow usize on Bald's 64-bit hosts.
            let cap: usize = per_file
                .iter()
                .map(|(_, off)| (off[s + 1] - off[s]) as usize)
                .sum();
            // A file-global entry packs the shard-local GlobalId below the
            // shard tag. The occurrence count is an upper bound on distinct
            // names, so validating it once proves every `globals.len() as
            // u32` in this shard without a branch per new symbol.
            assert!(
                cap <= LOCAL_MASK as usize + 1,
                "too many global symbols in one resolution shard"
            );
            // Size from distinct names or 9/16 occurrences to avoid power-of-two overreservation.
            let reserve = distinct.map_or(cap * 9 / 16, |distinct| distinct[s].min(cap));
            let mut map: Shard = Shard::with_capacity_in(reserve, ArenaAlloc::new(storage));
            let mut globals: Vec<Global<'link>> = Vec::with_capacity(cap);
            let mut errors: Vec<String> = Vec::new();
            let mut unique_sources = None;
            let mut saw_common = false;
            let mut positional_history = Vec::new();
            let mut tls_touched = Vec::new();
            let mut undefined_types = UndefinedTypes::default();
            let mut ahead = prefetch_ahead().then(|| Lookahead::new(files, &per_file, s));

            for (file_idx, obj) in files.iter().enumerate() {
                let (occs, offsets) = &per_file[file_idx];
                let occurrences = &occs[offsets[s] as usize..offsets[s + 1] as usize];
                if occurrences.is_empty() {
                    continue;
                }
                let comdat_mask = discarded[file_idx].as_deref();
                let excludes = EXCLUDE && obj.section_features.has_excluded(lld_duplicates);
                let (slots, fg) = fg_out[file_idx];
                for occ in occurrences {
                    if let Some(ahead) = &mut ahead {
                        ahead.step();
                    }
                    let sym_idx = occ.sym as usize;
                    let sym = &obj.symbols[sym_idx];
                    // Rebuild the name slice from the strtab (phase 1 stored
                    // only its length); --wrap renames live in the side list.
                    let (name, confirm): (&'link [u8], u64) = match occ.name() {
                        OccName::Wrapped { index } => {
                            let wrapped = &wrapped[file_idx][index];
                            debug_assert_eq!(wrapped.sym, occ.sym);
                            (wrapped.name, wrapped.confirm)
                        }
                        OccName::Original { len: 0, confirm } => (b"", confirm),
                        OccName::Original {
                            len: name_len,
                            confirm,
                        } => {
                            // SAFETY: this non-zero `occ.len` was copied from the
                            // parse-time `GsymMeta` row, which is only non-zero
                            // when `c_str_hash2` found `st_name` inside `strtab`
                            // and bounded its NUL scan by the remainder — hence
                            // `st_name + occ.len <= strtab.len()`. The string
                            // table is immutable after parse, so that proof still
                            // holds here; the zero case took the branch above.
                            // Reuse it instead of checking both slice bounds
                            // again for every occurrence.
                            let name = unsafe {
                                obj.strtab.get_unchecked(
                                    sym.st_name as usize..sym.st_name as usize + name_len,
                                )
                            };
                            (name, confirm)
                        }
                    };

                    // Reuse both the parse-time identity and the vacant probe
                    // position when this occurrence introduces a new name.
                    let entry = map
                        .entry(
                            confirm,
                            |entry| entry.matches(confirm, name.len()),
                            |entry| entry.table_hash(),
                        )
                        .or_insert_with(|| {
                            let g = ShardGlobalId::from_usize_unchecked(globals.len());
                            globals.push(Global::undefined(name));
                            ShardEntry::new(confirm, name.len() as u32, g.get())
                        });
                    let gidx = ShardGlobalId::from_u32(entry.get().global_index());
                    debug_assert!(
                        gidx.get() <= LOCAL_MASK && (s as u32) < (1 << (32 - SHARD_SHIFT))
                    );
                    let idx = occ.sym as usize - fg;
                    debug_assert!(idx < slots.len());
                    // SAFETY: in-bounds (parse validated the symbol index;
                    // idx < slots.len() by construction) and disjoint — this
                    // (file, sym)'s name belongs to this shard alone.
                    unsafe { slots.write(idx, ShardedGlobalId::new(s, gidx)) };
                    let g = &mut globals[gidx.index()];
                    if excludes
                        && obj.sym_real_section(sym_idx).is_some_and(|section| {
                            obj.sections[section.index()].sh_flags & bald_elf_types::SHF_EXCLUDE
                                != 0
                        })
                    {
                        continue;
                    }
                    if sym.st_other & 0x80 != 0
                        && matches!(
                            obj.e_machine,
                            bald_elf_types::EM_AARCH64 | bald_elf_types::EM_RISCV
                        )
                    {
                        g.variant_cc = true;
                    }

                    // Visibility is independent of binding strength. Even a
                    // weak declaration can constrain a strong definition,
                    // regardless of which one appears first.
                    let discarded_copy = comdat_mask.is_some_and(|mask| {
                        obj.sym_real_section(sym_idx)
                            .is_some_and(|x| mask[x.index()])
                    });
                    let visibility =
                        if lld_duplicates && matches!(occ.name(), OccName::Wrapped { .. }) {
                            0
                        } else {
                            sym.st_other & 0x3
                        };
                    // Incoming DEFAULT cannot relax an existing constraint,
                    // and is by far the common case. Keep both the Global
                    // load and the merge work off that hot path.
                    if visibility != 0
                        && !(!lld_duplicates
                            && !discarded_copy
                            && (allow_multiple_def
                                || same_absolute(files, g.def, obj, sym_idx, false))
                            && g.rank == RANK_STRONG
                            && !sym.is_undef()
                            && !sym.is_common()
                            && sym.binding() != STB_WEAK)
                    {
                        g.visibility = merge_visibility(g.visibility, visibility);
                    }

                    if sym.is_undef() {
                        // Visibility and variant conventions were merged above.
                        // Another plain NOTYPE reference cannot refine this state.
                        if sym.sym_type() == STT_NOTYPE
                            && g.strong_ref.is_some()
                            && g.tls & TLS_PLAIN_REFERENCE != 0
                        {
                            continue;
                        }
                        if sym.sym_type() == STT_TLS {
                            g.tls |= TLS_REFERENCE;
                            tls_touched.push(gidx.get());
                        } else {
                            g.tls |= TLS_PLAIN_REFERENCE;
                        }
                        undefined_types.observe(
                            lld_duplicates,
                            gidx.index(),
                            g,
                            Declaration {
                                file: FileId::from_usize_unchecked(file_idx),
                                symbol_type: sym.sym_type(),
                                weak: sym.binding() == STB_WEAK,
                            },
                        );
                        continue;
                    }

                    // A definition inside a discarded COMDAT group section does
                    // not exist for resolution purposes; the winning group's
                    // copy (identical by the ODR) defines the symbol instead.
                    if discarded_copy {
                        // If the winning group does not define it too (an ODR
                        // violation), this file's own references are left
                        // pointing at nothing: count the lost definition as a
                        // reference, so an unresolved name is an error rather
                        // than a silent zero, as with ld, lld and mold. A
                        // weak copy is only a weak reference: GNU ld and lld
                        // bind other weak references to zero. Its own file's
                        // references are still refused, as GNU ld refuses
                        // them when the group lost to an LTO object that
                        // internalized the name.
                        if g.lost_copy == bald_resolve_types::LostCopy::None {
                            g.lost_copy = bald_resolve_types::LostCopy::Strong;
                        }
                        if sym.binding() == STB_WEAK {
                            g.lost_copy = bald_resolve_types::LostCopy::Weak;
                        } else if g.strong_ref.is_none() {
                            g.strong_ref = Some(StrongReference::File(
                                FileId::from_usize_unchecked(file_idx),
                            ));
                            g.undef_type = sym.sym_type();
                        }
                        if g.undef_type == STT_NOTYPE {
                            g.undef_type = sym.sym_type();
                        }
                        continue;
                    }

                    // Defined symbols can carry references too: overriding
                    // a weak definition must not change its addressing model.
                    // Ordinary definitions keep TLS bookkeeping off this path.
                    if sym.sym_type() == STT_TLS || g.tls & TLS_REFERENCE != 0 {
                        record_tls_definition(
                            files,
                            file_idx,
                            sym_idx,
                            g,
                            gidx.get(),
                            &mut tls_touched,
                        );
                    }
                    if sym.is_common() {
                        saw_common = true;
                        match g.rank {
                            RANK_STRONG => {} // real definition wins
                            RANK_WEAK if g.unique == UniqueState::SELECTED => {}
                            RANK_COMMON => {
                                // Merge tentative definitions: largest size, strictest alignment.
                                if let Definition::Common { size, align } = &mut g.def {
                                    *size = (*size).max(sym.st_size);
                                    *align = (*align).max(common_align(sym.st_value));
                                }
                            }
                            _ => {
                                record_displaced(&mut positional_history, g, gidx);
                                g.def = Definition::Common {
                                    size: sym.st_size,
                                    align: common_align(sym.st_value),
                                };
                                g.rank = RANK_COMMON;
                            }
                        }
                        continue;
                    }

                    let unique = lld_duplicates && sym.binding() == bald_elf_types::STB_GNU_UNIQUE;
                    if g.rank == RANK_UNDEF {
                        record_displaced(&mut positional_history, g, gidx);
                        g.def = Definition::Section(InputSymbolId::from_usize_unchecked(
                            file_idx, sym_idx,
                        ));
                        g.unique = if unique {
                            UniqueState::SELECTED
                        } else {
                            UniqueState::NONE
                        };
                        g.rank = if sym.binding() == STB_WEAK || unique {
                            RANK_WEAK
                        } else {
                            RANK_STRONG
                        };
                        continue;
                    }
                    // An ordinary UNIQUE loses to the selected WEAK in arrival order.
                    // Only extracted archive members can reverse that weak ordering.
                    if unique
                        && g.rank == RANK_WEAK
                        && g.unique != UniqueState::SELECTED
                        && obj.origin.extraction_order() == 0
                        && !matches!(g.def, Definition::Section(previous) if obj.origin.loaded_before(files[previous.file.index()].origin))
                    {
                        if g.unique == UniqueState::NONE {
                            g.unique = UniqueState::lost(file_idx);
                        }
                        continue;
                    }
                    let rank = if sym.binding() == STB_WEAK || unique {
                        RANK_WEAK
                    } else {
                        RANK_STRONG
                    };
                    let previous_unique = (unique || (lld_duplicates && rank == RANK_STRONG))
                        && matches!(g.rank, RANK_WEAK | RANK_COMMON)
                        && (g.unique == UniqueState::SELECTED
                            || (g.unique.is_lost() && !(unique && g.rank == RANK_WEAK)));
                    let unique_collision = (unique && g.rank == RANK_STRONG) || previous_unique;
                    if (rank == RANK_STRONG && g.rank == RANK_STRONG || unique_collision)
                        && !(allow_multiple_def
                            && unique_collision
                            && (rank > g.rank || (unique && g.rank == RANK_COMMON)))
                    {
                        if allow_multiple_def
                            || (!lld_duplicates && (just_section(obj, sym_idx) || matches!(g.def, Definition::Section(previous) if just_section(files[previous.file.index()], previous.sym.index()))))
                            || same_absolute(files, g.def, obj, sym_idx, lld_duplicates)
                            || lld_duplicates
                                && bald_resolve_shard_state::glibc_thunk_duplicate(
                                    files, g.def, obj, sym_idx,
                                )
                        {
                            continue; // keep the first definition, ignore the rest
                        }
                        let prev = if previous_unique && g.unique.is_lost() {
                            g.unique.lost_file().map_or_else(
                                || {
                                    unique_sources.get_or_insert_with(|| {
                                        bald_resolve_shard_state::unique_sources(
                                            files, discarded, &per_file, &wrapped, s,
                                        )
                                    })[name]
                                },
                                |file| files[file].name,
                            )
                        } else {
                            match g.def {
                                Definition::Section(r) => files[r.file.index()].name,
                                Definition::Common { .. }
                                | Definition::LinkerDefined
                                | Definition::Absolute { .. }
                                | Definition::WeakUndef
                                | Definition::DeferredUndef
                                | Definition::Dynamic { .. }
                                | Definition::DiscardedCommon { .. } => "<internal>",
                            }
                        };
                        let report = format!(
                            "duplicate symbol: {}\n>>> defined in {}\n>>> defined in {}",
                            bald_args_diagnostics::symbol_name(name, demangle),
                            prev,
                            obj.name
                        );
                        if let Some(diagnostics) = duplicate_warnings {
                            let _ = bald_elf_error_policy::report(
                                Some(diagnostics),
                                lld_duplicates,
                                anyhow::Error::msg(report),
                            );
                        } else { errors.push(report); }
                        continue;
                    }
                    let earlier_weak = rank == RANK_WEAK
                        && g.rank == RANK_WEAK
                        && matches!(g.def, Definition::Section(previous) if {
                            let previous = files[previous.file.index()];
                            obj.origin.loaded_before(previous.origin)
                        });
                    if unique
                        && g.rank == RANK_WEAK
                        && !earlier_weak
                        && g.unique == UniqueState::NONE
                    {
                        g.unique = UniqueState::lost(file_idx);
                    }
                    // UNIQUE ties WEAK in arrival order but outranks COMMON.
                    // A scalar rank cannot express both relations.
                    if rank > g.rank || earlier_weak || (unique && g.rank == RANK_COMMON) {
                        let lost_unique = if g.unique == UniqueState::SELECTED {
                            match g.def {
                                Definition::Section(r) => UniqueState::lost(r.file.index()),
                                Definition::Common { .. }
                                | Definition::LinkerDefined
                                | Definition::Absolute { .. }
                                | Definition::WeakUndef
                                | Definition::DeferredUndef
                                | Definition::Dynamic { .. }
                                | Definition::DiscardedCommon { .. } => unreachable!(),
                            }
                        } else {
                            g.unique
                        };
                        record_displaced(&mut positional_history, g, gidx);
                        g.def = Definition::Section(InputSymbolId::from_usize_unchecked(
                            file_idx, sym_idx,
                        ));
                        g.rank = rank;
                        g.unique = if unique {
                            UniqueState::SELECTED
                        } else if rank == RANK_WEAK {
                            lost_unique
                        } else {
                            UniqueState::NONE
                        };
                    }
                }
            }
            let undefined = (globals.iter().enumerate())
                .filter(|(_, global)| global.rank == RANK_UNDEF)
                .map(|(index, _)| index as u32)
                .collect();
            tls_touched.sort_unstable();
            tls_touched.dedup();
            tls_touched.retain(|&index| globals[index as usize].rank != RANK_UNDEF);
            ShardOut {
                map,
                globals,
                errors,
                saw_common,
                positional_history,
                undefined,
                tls_candidates: tls_touched,
            }
        })
        .collect();
    ResolveMid {
        name_hash_keys,
        shard_out,
        file_globals,
        errors: Vec::new(),
    }
}

/// A second definition of an absolute symbol with the same value is not a
/// duplicate: GNU ld ignores it as harmless, and lld does so for a non-zero
/// value (its check reads a zero offset as "no offset"). Both keep the first.
/// Only a strong/strong collision reaches this.
#[cold]
#[inline(never)]
fn same_absolute(
    files: &[FileRef<'_>],
    previous: Definition,
    file: FileRef<'_>,
    symbol: usize,
    lld: bool,
) -> bool {
    let Definition::Section(previous) = previous else {
        return false;
    };
    let previous = &files[previous.file.index()].symbols[previous.sym.index()];
    let symbol = &file.symbols[symbol];
    previous.is_abs()
        && symbol.is_abs()
        && previous.st_value == symbol.st_value
        && !(lld && symbol.st_value == 0)
}

/// Only TLS definitions/references need this check. No extra table walk or
/// type lookup is charged to an ordinary definition's resolution.
#[cold]
#[inline(never)]
fn record_tls_definition(
    files: &[FileRef<'_>],
    file: usize,
    symbol: usize,
    global: &mut Global<'_>,
    index: u32,
    touched: &mut Vec<u32>,
) {
    // An earlier COMMON is TLS only if it was a TLS COMMON.
    let plain_common = matches!(global.def, Definition::Common { .. })
        && global.tls & bald_resolve_types::TLS_COMMON == 0;
    if files[file].symbols[symbol].is_common() {
        if files[file].symbols[symbol].sym_type() == STT_TLS {
            global.tls |= TLS_REFERENCE | bald_resolve_types::TLS_COMMON;
            if plain_common {
                global.tls |= TLS_PLAIN_REFERENCE;
            }
        } else {
            global.tls |= TLS_PLAIN_REFERENCE;
        }
        touched.push(index);
        return;
    }
    let is_tls = |file: FileRef<'_>, index: usize| {
        let symbol = &file.symbols[index];
        symbol.sym_type() == STT_TLS
            || (symbol.sym_type() == STT_NOTYPE
                && file
                    .sym_real_section(index)
                    .is_some_and(|section| file.sections[section.index()].sh_flags & SHF_TLS != 0))
    };
    if is_tls(files[file], symbol) {
        global.tls |= TLS_REFERENCE;
        touched.push(index);
        let plain = match global.def {
            Definition::Section(previous) => {
                !is_tls(files[previous.file.index()], previous.sym.index())
            }
            Definition::Common { .. } => plain_common,
            Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => false,
        };
        if plain {
            global.tls |= TLS_PLAIN_REFERENCE;
        }
    } else {
        global.tls |= TLS_PLAIN_REFERENCE;
    }
}

fn just_section(file: FileRef<'_>, symbol: usize) -> bool {
    symbol
        .checked_sub(file.first_global)
        .and_then(|global| file.gsym_meta_all().get(global))
        .is_some_and(|meta| meta.flags & bald_input_types::GsymMeta::JUST_SYMBOLS_SECTION != 0)
}
