//! Parallel final ELF symbol resolution.

use anyhow::{Context, Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

use bald_elf::{SHF_ALLOC, STB_WEAK, STT_NOTYPE};
use bald_input_name::NameHashKeys;
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::{DsoId, FileId, FileRef, GlobalId, InputSymbolId, SectionId, SymbolValue};
use bald_parallel_write::{SharedMut, UninitVec, assume_init_prefix};
use bald_resolve_types::{
    Definition, DynamicSource, FileOccurrences, Global, NSHARDS, Occ, OccName, PositionalHistory,
    RANK_COMMON, RANK_STRONG, RANK_UNDEF, RANK_WEAK, Resolution, Shard, ShardEntry,
    StrongReference, WrappedOccurrence, build_wrap_rename, intern_extra, is_linker_defined,
    lookup_gidx, merge_visibility, name_confirm, name_hash, shard_of_hash, start_stop_target,
    visibility_name,
};

/// Phase 1 of resolution, split out so the caller can run it CONCURRENTLY
/// with COMDAT dedup: phase 1 reads only the symbol tables (never the
/// discard masks, which only phase 2 consults).
pub struct Phase1<'link> {
    per_file: Vec<FileOccurrences<'link>>,
    /// Per file: (symbol index, renamed name, route, identity) for
    /// --wrap-redirected occurrences, in symbol order. The hashes let the
    /// counting and scatter passes share the one rename lookup. Empty on
    /// links without --wrap.
    wrapped: Vec<Vec<WrappedOccurrence<'link>>>,
}

/// Phase 1 (parallel per file): resolve each global symbol's final name
/// (after --wrap) and route it, preserving symbol order. Parse already
/// supplied the normal names' route and keyed identity metadata.
/// Each file's occurrences are counting-sorted by shard into a single
/// slice, with `offsets[s]..offsets[s+1]` delimiting shard `s`'s bucket.
/// Occurrences stay in symbol order within a bucket and shards visit files
/// in command-line order, so the resolution outcome is bit-for-bit
/// identical to a single-list scan.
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
    // The workers can then keep their compact plain-item iterator instead of
    // paying Result collection machinery for every input file.
    u32::try_from(files.len()).context("regular input-file count exceeds u32")?;
    for obj in files {
        u32::try_from(obj.symbols.len())
            .with_context(|| format!("{}: symbol count exceeds u32", obj.name))?;
        let global_count = obj.symbols.len() - obj.first_global.min(obj.symbols.len());
        if obj.gsym_meta_all().len() != global_count {
            bail!("{}: global-symbol metadata count is inconsistent", obj.name);
        }
    }

    let per_file = files
        .par_iter()
        .map(|obj| {
            storage.with_arena(|arena| {
                let fg = obj.first_global.min(obj.symbols.len());
                let n = obj.symbols.len() - fg;
                if wrap_rename.is_empty() {
                    let metas = obj.gsym_meta_all();
                    let mut counts = [0u32; NSHARDS];
                    for m in metas {
                        counts[shard_of_hash(m.h)] += 1;
                    }
                    let mut offsets = [0u32; NSHARDS + 1];
                    for s in 0..NSHARDS {
                        offsets[s + 1] = offsets[s] + counts[s];
                    }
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
                    return ((sorted, &*arena.boxed(offsets)), Vec::new());
                }
                // --wrap is the only case whose final route differs from the
                // parse-time metadata. Record just those exceptional rows while
                // counting; the ordinary rows still scatter directly from
                // `metas`, so this path also needs no all-symbol scratch table.
                let metas = obj.gsym_meta_all();
                let mut wrapped = Vec::new();
                let mut counts = [0u32; NSHARDS];
                for (i, m) in metas.iter().enumerate() {
                    let sym_idx = fg + i;
                    let sym = &obj.symbols[sym_idx];
                    let mut hash = m.h;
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
                            let confirm = name_confirm(name_hash_keys, renamed);
                            wrapped.push(WrappedOccurrence {
                                sym: sym_idx as u32,
                                name: renamed,
                                hash,
                                confirm,
                            });
                        }
                    }
                    counts[shard_of_hash(hash)] += 1;
                }
                let mut offsets = [0u32; NSHARDS + 1];
                for s in 0..NSHARDS {
                    offsets[s + 1] = offsets[s] + counts[s];
                }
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
                ((sorted, &*arena.boxed(offsets)), wrapped)
            })
        })
        .collect::<Vec<_>>();
    let (per_file, wrapped) = per_file.into_iter().unzip();
    Ok(Phase1 { per_file, wrapped })
}

/// Per-shard phase-2 output, held between `resolve_mid` and
/// `resolve_finish` so gc can peek at section definitions mid-resolution.
struct ShardOut<'link> {
    map: Shard,
    globals: Vec<Global<'link>>,
    errors: Vec<String>,
    saw_common: bool,
    positional_history: Vec<UnrebasedPositionalHistory>,
}

/// Shard-local history recorded before global-table concatenation. Keeping
/// this private prevents an unrebased index from escaping as a `GlobalId`.
#[derive(Clone, Copy)]
enum UnrebasedPositionalHistory {
    Demand { global: ShardGlobalId, file: FileId },
    WeakDefinition { global: ShardGlobalId, file: FileId },
    CommonDefinition { global: ShardGlobalId },
}

const SHARD_SHIFT: u32 = 28;
const LOCAL_MASK: u32 = (1 << SHARD_SHIFT) - 1;
// A global reference packs (shard, index-within-shard) into one u32, so the
// shard count must fit in the bits above SHARD_SHIFT. Raising NSHARDS without
// lowering SHARD_SHIFT silently overwrites the index field — release builds
// have only a debug_assert to catch it, and it manifests as an out-of-bounds
// panic far from the cause. Fail the build instead.
const _: () = assert!(
    NSHARDS <= 1 << (32 - SHARD_SHIFT),
    "NSHARDS exceeds the shard bits above SHARD_SHIFT: lower SHARD_SHIFT"
);

/// Index of a global within one resolution shard, before the shard tables
/// are concatenated into the final global table.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ShardGlobalId(u32);

impl ShardGlobalId {
    #[inline(always)]
    const fn from_u32(value: u32) -> Self {
        Self(value)
    }

    /// Construct after the shard's occurrence-count bound has proved that
    /// every distinct-name index fits below `LOCAL_MASK`.
    #[inline(always)]
    const fn from_usize_unchecked(value: usize) -> Self {
        debug_assert!(value <= LOCAL_MASK as usize);
        Self(value as u32)
    }

    #[inline(always)]
    const fn get(self) -> u32 {
        self.0
    }

    #[inline(always)]
    const fn index(self) -> usize {
        self.0 as usize
    }

    #[inline(always)]
    const fn rebase(self, base: u32) -> GlobalId {
        GlobalId::from_u32(base + self.0)
    }
}

const _: [(); 4] = [(); std::mem::size_of::<ShardGlobalId>()];

/// A shard-local global plus its resolution shard, packed into the per-file
/// symbol map between phase 2 and the final prefix-sum rebase.
#[repr(transparent)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct ShardedGlobalId(u32);

impl ShardedGlobalId {
    #[inline(always)]
    const fn new(shard: usize, local: ShardGlobalId) -> Self {
        debug_assert!(shard < NSHARDS);
        debug_assert!(local.get() <= LOCAL_MASK);
        Self(((shard as u32) << SHARD_SHIFT) | local.get())
    }

    #[inline(always)]
    const fn shard(self) -> usize {
        (self.0 >> SHARD_SHIFT) as usize
    }

    #[inline(always)]
    const fn local(self) -> ShardGlobalId {
        ShardGlobalId(self.0 & LOCAL_MASK)
    }

    /// Rebase immediately before the backing slice is representation-cast to
    /// `GlobalId`; this private phase type cannot escape into the resolution.
    #[inline(always)]
    fn rebase_in_place(&mut self, shard_base: &[u32; NSHARDS]) {
        self.0 = self.local().rebase(shard_base[self.shard()]).get();
    }
}

const _: [(); 4] = [(); std::mem::size_of::<ShardedGlobalId>()];

/// Resolution state at the phase2/merge boundary. Every OBJECT-file
/// definition is final here — the finish tail only refines undefined
/// names into DSO imports, linker-defined values, or --defsym absolutes,
/// none of which is a section definition — so a gc mark can resolve its
/// section targets from this view while `resolve_finish` runs.
pub struct ResolveMid<'link> {
    name_hash_keys: &'link NameHashKeys,
    shard_out: Vec<ShardOut<'link>>,
    file_globals: Vec<&'link mut [ShardedGlobalId]>,
    errors: Vec<String>,
}

impl ResolveMid<'_> {
    /// The phase-2 definition of `symbols[first_global + local_idx]` of
    /// `file`, decoded through the shard-encoded per-file table.
    #[inline]
    pub fn peek_def(&self, file: usize, local_idx: usize) -> &Definition {
        let v = self.file_globals[file][local_idx];
        &self.shard_out[v.shard()].globals[v.local().index()].def
    }

    /// Phase-2 lookup by name (shard-local probe). Section definitions are
    /// final; anything else may still be refined by the finish tail.
    pub fn lookup_def(&self, name: &[u8]) -> Option<&Definition> {
        let h = name_hash(name);
        let c = name_confirm(self.name_hash_keys, name);
        let s = shard_of_hash(h);
        self.shard_out[s]
            .map
            .find(c, |entry| entry.matches(c, name.len()))
            .map(|entry| {
                &self.shard_out[s].globals[ShardGlobalId::from_u32(entry.global_index()).index()]
                    .def
            })
    }
}

/// Phases 1–2 of resolution: every object-file definition decided, the
/// per-file tables written shard-encoded. The merge and the classify tail
/// live in `resolve_finish` so a gc mark can run between (and concurrent
/// with) them.
pub fn resolve_mid<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    phase1: Phase1<'link>,
    allow_multiple_def: bool,
) -> ResolveMid<'link> {
    let name_hash_keys = storage.name_hash().keys();
    let errors: Vec<String> = Vec::new();

    let per_file = phase1.per_file;
    let wrapped = phase1.wrapped;

    // Phase 2 (parallel per shard): resolve every name whose route lands in the
    // shard. Every occurrence of a name shares one shard, and each shard walks
    // the occurrences in (file, symbol) command-line order, so the ELF
    // precedence outcome — strong > common > weak, first-of-equal-rank wins,
    // duplicate-strong is an error — is bit-for-bit identical to a single
    // serial pass, just split across cores by name.
    // Dense per-file symbol -> global-index tables, written DIRECTLY by the
    // shards below (a (file, sym) pair's name belongs to exactly one shard,
    // so the writes are disjoint). Each entry is written shard-encoded —
    // (shard << 28) | shard-local index — and rebased in place after the
    // prefix sum, replacing what was a 500k-entry scatter list per link:
    // building it, then replaying it as random writes, cost more than the
    // sequential in-place rebase pass.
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
            // Distinct names run well under the occurrence count (a name
            // repeats across the objects that reference it — ~50% distinct
            // on mold-scale C++, less with more files), and hashbrown
            // rounds buckets up to a power of two, so full-cap sizing built
            // tables ~2x larger than needed — real pages, real faults. Size
            // for 9/16 of the occurrences: still generous for typical
            // links, and the rare denser shard just grows once.
            let mut map: Shard = Shard::with_capacity_in(cap * 9 / 16, ArenaAlloc::new(storage));
            let mut globals: Vec<Global<'link>> = Vec::with_capacity(cap);
            let mut errors: Vec<String> = Vec::new();
            let mut saw_common = false;
            let mut positional_history = Vec::new();

            for (file_idx, obj) in files.iter().enumerate() {
                let comdat_mask = discarded[file_idx].as_deref();
                let (slots, fg) = fg_out[file_idx];
                let (occs, offsets) = &per_file[file_idx];
                for occ in &occs[offsets[s] as usize..offsets[s + 1] as usize] {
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

                    // Probe with the phase-1 keyed identity: no name is ever
                    // hashed here, and metadata equality screens probes
                    // without reading a byte of the name.
                    // (`find` + `insert_unique` rather than the `entry` API:
                    // the Entry machinery measured ~5 instructions more per
                    // occurrence, and the double lookup below only happens on
                    // the first occurrence of each name.)
                    let gidx = match map.find(confirm, |entry| entry.matches(confirm, name.len())) {
                        Some(entry) => ShardGlobalId::from_u32(entry.global_index()),
                        None => {
                            let g = ShardGlobalId::from_usize_unchecked(globals.len());
                            globals.push(Global {
                                name,
                                def: Definition::WeakUndef,
                                value: SymbolValue::ZERO,
                                rank: RANK_UNDEF,
                                strong_ref: None,
                                undef_type: STT_NOTYPE,
                                visibility: 0,
                            });
                            map.insert_unique(
                                confirm,
                                ShardEntry::new(confirm, name.len() as u32, g.get()),
                                |entry| entry.table_hash(),
                            );
                            g
                        }
                    };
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

                    // Visibility is independent of binding strength. Even a
                    // weak declaration can constrain a strong definition,
                    // regardless of which one appears first.
                    let visibility = sym.st_other & 0x3;
                    // Incoming DEFAULT cannot relax an existing constraint,
                    // and is by far the common case. Keep both the Global
                    // load and the merge work off that hot path.
                    if visibility != 0 {
                        g.visibility = merge_visibility(g.visibility, visibility);
                    }

                    if sym.is_undef() {
                        if sym.binding() != STB_WEAK {
                            if g.strong_ref.is_none() {
                                // A strong declaration supersedes any weak
                                // declaration's type, including with NOTYPE.
                                g.strong_ref = Some(StrongReference::File(
                                    FileId::from_usize_unchecked(file_idx),
                                ));
                                g.undef_type = sym.sym_type();
                            } else if g.undef_type == STT_NOTYPE {
                                g.undef_type = sym.sym_type();
                            }
                        } else if g.strong_ref.is_none() && g.undef_type == STT_NOTYPE {
                            g.undef_type = sym.sym_type();
                        }
                        continue;
                    }

                    // A definition inside a discarded COMDAT group section does
                    // not exist for resolution purposes; the winning group's
                    // copy (identical by the ODR) defines the symbol instead.
                    if let Some(x) = obj.sym_real_shndx(sym_idx)
                        && comdat_mask.is_some_and(|m| m[SectionId::from_u32(x).index()])
                    {
                        continue;
                    }

                    if sym.is_common() {
                        saw_common = true;
                        match g.rank {
                            RANK_STRONG => {} // real definition wins
                            RANK_COMMON => {
                                // Merge tentative definitions: largest size, strictest alignment.
                                if let Definition::Common { size, align } = &mut g.def {
                                    *size = (*size).max(sym.st_size);
                                    *align = (*align).max(sym.st_value.max(1));
                                }
                            }
                            _ => {
                                if g.rank == RANK_UNDEF
                                    && let Some(StrongReference::File(file)) = g.strong_ref
                                {
                                    positional_history.push(UnrebasedPositionalHistory::Demand {
                                        global: gidx,
                                        file,
                                    });
                                }
                                if g.rank == RANK_WEAK {
                                    let Definition::Section(definition) = g.def else {
                                        unreachable!("weak winner is a section definition")
                                    };
                                    positional_history.push(
                                        UnrebasedPositionalHistory::WeakDefinition {
                                            global: gidx,
                                            file: definition.file,
                                        },
                                    );
                                }
                                g.def = Definition::Common {
                                    size: sym.st_size,
                                    align: sym.st_value.max(1),
                                };
                                g.rank = RANK_COMMON;
                            }
                        }
                        continue;
                    }

                    let rank = if sym.binding() == STB_WEAK {
                        RANK_WEAK
                    } else {
                        RANK_STRONG
                    };
                    if rank == RANK_STRONG && g.rank == RANK_STRONG {
                        if allow_multiple_def {
                            continue; // keep the first definition, ignore the rest
                        }
                        let prev = match g.def {
                            Definition::Section(r) => files[r.file.index()].name,
                            _ => "<internal>",
                        };
                        errors.push(format!(
                            "duplicate symbol: {} defined in both {} and {}",
                            String::from_utf8_lossy(name),
                            prev,
                            obj.name
                        ));
                        continue;
                    }
                    if rank > g.rank {
                        if g.rank == RANK_UNDEF
                            && let Some(StrongReference::File(file)) = g.strong_ref
                        {
                            positional_history
                                .push(UnrebasedPositionalHistory::Demand { global: gidx, file });
                        }
                        match g.rank {
                            RANK_WEAK => {
                                let Definition::Section(definition) = g.def else {
                                    unreachable!("weak winner is a section definition")
                                };
                                positional_history.push(
                                    UnrebasedPositionalHistory::WeakDefinition {
                                        global: gidx,
                                        file: definition.file,
                                    },
                                );
                            }
                            RANK_COMMON => positional_history.push(
                                UnrebasedPositionalHistory::CommonDefinition { global: gidx },
                            ),
                            _ => {}
                        }
                        g.def = Definition::Section(InputSymbolId::from_usize_unchecked(
                            file_idx, sym_idx,
                        ));
                        g.rank = rank;
                    }
                }
            }
            ShardOut {
                map,
                globals,
                errors,
                saw_common,
                positional_history,
            }
        })
        .collect();
    ResolveMid {
        name_hash_keys,
        shard_out,
        file_globals,
        errors,
    }
}

/// Inputs consumed by the merge-and-classify tail of symbol resolution.
#[derive(Clone, Copy)]
pub struct ResolveInputs<'a, 'link> {
    pub storage: &'link LinkStorage,
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub shared: bool,
    pub relocatable: bool,
    pub defsyms: &'a [(String, u64)],
    pub defsym_aliases: &'a [(String, String)],
    pub undefined: &'a [String],
    pub no_undefined: bool,
    pub unresolved: bald_args_elf::Unresolved,
    pub undef_action: bald_args_elf::UndefAction,
    /// Names whose absence `--ignore-unresolved-symbol` suppresses.
    pub ignore_unresolved: &'a [String],
    /// `--just-symbols` names and addresses borrowed from another program.
    pub just_symbols: &'a [(Vec<u8>, u64)],
    /// Names assigned by a linker script: `(name, PROVIDE, HIDDEN)`.
    pub script_symbols: &'a [(&'a str, bool, bool)],
}

#[derive(Clone, Copy)]
struct ExplicitDefinitionInputs<'a, 'link> {
    storage: &'link LinkStorage,
    defsyms: &'a [(String, u64)],
    just_symbols: &'a [(Vec<u8>, u64)],
    script_symbols: &'a [(&'a str, bool, bool)],
    undefined: &'a [String],
}

#[derive(Clone, Copy)]
struct UndefinedBindingInputs<'a, 'link> {
    files: &'a [FileRef<'link>],
    dsos: &'a [bald_dynamic::SharedObject<'link>],
    shared: bool,
    relocatable: bool,
    no_undefined: bool,
    unresolved: bald_args_elf::Unresolved,
}

#[derive(Clone, Copy)]
struct UndefinedDiagnosticInputs<'a, 'link> {
    files: &'a [FileRef<'link>],
    unresolved: bald_args_elf::Unresolved,
    undef_action: bald_args_elf::UndefAction,
    ignore_unresolved: &'a [String],
}

struct MergedResolution<'link> {
    name_hash_keys: &'link NameHashKeys,
    globals: Vec<Global<'link>>,
    file_globals: Vec<&'link mut [GlobalId]>,
    shards: Vec<Shard>,
    errors: Vec<String>,
    positional_history: Vec<PositionalHistory>,
    has_common: bool,
}

/// Concatenate the shard-local tables and rebase every encoded global index.
/// Keeping this mechanical merge separate leaves `resolve_finish` responsible
/// only for the semantic classification stages that follow it.
fn merge_mid<'link>(mid: ResolveMid<'link>) -> Result<MergedResolution<'link>> {
    let ResolveMid {
        name_hash_keys,
        shard_out,
        mut file_globals,
        mut errors,
    } = mid;
    // This may conservatively remain true when a later strong definition
    // overrides every COMMON, which is harmless.
    let has_common = shard_out.iter().any(|out| out.saw_common);
    let mut shard_base = [0u32; NSHARDS];
    let mut acc = 0usize;
    for (shard, out) in shard_out.iter().enumerate() {
        shard_base[shard] = u32::try_from(acc).context("global-symbol count exceeds u32")?;
        acc = acc
            .checked_add(out.globals.len())
            .context("global-symbol count overflows usize")?;
        u32::try_from(acc).context("global-symbol count exceeds u32")?;
    }
    let mut globals = UninitVec::<Global<'link>>::new(acc);
    let globals_out = globals.writer();
    let merged_shards = shard_out
        .into_par_iter()
        .enumerate()
        .map(|(shard, out)| {
            let base = shard_base[shard];
            let ShardOut {
                map,
                globals: mut shard_globals,
                errors,
                saw_common: _,
                positional_history,
            } = out;
            // SAFETY: this shard owns [base, base + len), every Global is
            // moved exactly once, and the source is forgotten before drop.
            unsafe {
                globals_out.copy_from_nonoverlapping(
                    base as usize,
                    shard_globals.as_ptr(),
                    shard_globals.len(),
                );
                shard_globals.set_len(0);
            }
            let mut map = map;
            for entry in map.iter_mut() {
                entry.rebase(base);
            }
            let positional_history: Vec<PositionalHistory> = positional_history
                .into_iter()
                .map(|history| match history {
                    UnrebasedPositionalHistory::Demand { global, file } => {
                        PositionalHistory::Demand {
                            global: global.rebase(base),
                            file,
                        }
                    }
                    UnrebasedPositionalHistory::WeakDefinition { global, file } => {
                        PositionalHistory::WeakDefinition {
                            global: global.rebase(base),
                            file,
                        }
                    }
                    UnrebasedPositionalHistory::CommonDefinition { global } => {
                        PositionalHistory::CommonDefinition {
                            global: global.rebase(base),
                        }
                    }
                })
                .collect();
            (map, errors, positional_history)
        })
        .collect::<Vec<_>>();
    let mut positional_history = Vec::new();
    let shards = merged_shards
        .into_iter()
        .map(|(map, shard_errors, history)| {
            errors.extend(shard_errors);
            positional_history.extend(history);
            map
        })
        .collect();
    // SAFETY: shard prefix sums partition [0, acc), each shard moved its full
    // local vector into its assigned range, and all workers have joined.
    let globals = unsafe { globals.assume_init() };
    file_globals.par_iter_mut().for_each(|symbols| {
        for value in symbols.iter_mut() {
            value.rebase_in_place(&shard_base);
        }
    });
    let file_globals = file_globals
        .into_iter()
        .map(bytemuck::cast_slice_mut)
        .collect();
    Ok(MergedResolution {
        name_hash_keys,
        globals,
        file_globals,
        shards,
        errors,
        positional_history,
        has_common,
    })
}

/// Install definitions supplied outside object symbol tables before ordinary
/// undefined-name classification.
fn inject_explicit_definitions<'link>(
    shards: &mut [Shard],
    globals: &mut Vec<Global<'link>>,
    name_hash_keys: &NameHashKeys,
    inputs: ExplicitDefinitionInputs<'_, 'link>,
) {
    inputs.storage.with_arena(|arena| {
        for (name, value) in inputs.defsyms {
            let name = arena.aligned_copy(name.as_bytes());
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            global.def = Definition::Absolute(*value);
            global.value = SymbolValue::resolved(*value);
            global.rank = RANK_STRONG;
        }
        // --just-symbols is a reference rather than an override: keep definitions
        // supplied by this link and fill only names that remain undefined.
        for (name, value) in inputs.just_symbols {
            let name = arena.aligned_copy(name);
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            if global.rank == RANK_UNDEF {
                global.def = Definition::Absolute(*value);
                global.value = SymbolValue::resolved(*value);
                global.rank = RANK_STRONG;
            }
        }
        for &(name, provide, _hidden) in inputs.script_symbols {
            if provide {
                let Some(index) = lookup_gidx(shards, name_hash_keys, name.as_bytes()) else {
                    continue;
                };
                let global = &mut globals[index.index()];
                if global.rank == RANK_UNDEF {
                    global.def = Definition::LinkerDefined;
                    global.rank = RANK_STRONG;
                }
            } else {
                let name = arena.aligned_copy(name.as_bytes());
                let index = intern_extra(shards, globals, name_hash_keys, name);
                let global = &mut globals[index.index()];
                global.def = Definition::LinkerDefined;
                global.rank = RANK_STRONG;
            }
        }
        // -u/--require-defined is a strong reference in its own right.
        for name in inputs.undefined {
            let name = arena.aligned_copy(name.as_bytes());
            let index = intern_extra(shards, globals, name_hash_keys, name);
            let global = &mut globals[index.index()];
            if global.strong_ref.is_none() {
                if global.rank == RANK_UNDEF {
                    global.visibility = 0;
                }
                global.strong_ref = Some(StrongReference::Forced);
            }
        }
    });
}

struct UndefinedClassification {
    candidates: Vec<(GlobalId, StrongReference, u8)>,
    start_stop_defined: Vec<GlobalId>,
    strong_dynamic_references: Vec<GlobalId>,
}

/// Bind names left undefined after object resolution to DSOs, synthetic
/// linker definitions, deferred TLS, or the diagnostics pass.
fn classify_undefined<'link>(
    globals: &mut [Global<'link>],
    inputs: UndefinedBindingInputs<'_, 'link>,
) -> UndefinedClassification {
    let dso_lookup = |name: &[u8], weak: bool| -> Option<Definition> {
        for (index, dso) in inputs.dsos.iter().enumerate() {
            if let Some(definition) = dso.defs.get(name) {
                return Some(Definition::Dynamic {
                    source: DynamicSource::provider(DsoId::from_usize_unchecked(index)),
                    sym_type: definition.import_type(),
                    size: definition.size,
                    weak,
                });
            }
        }
        None
    };
    // Built lazily because most links reference no __start_/__stop_ names.
    let mut alloc_section_names: Option<FxHashSet<&'link [u8]>> = None;
    let mut have_section = |name: &[u8]| -> bool {
        alloc_section_names
            .get_or_insert_with(|| {
                let mut names = FxHashSet::default();
                for object in inputs.files {
                    for section in object.sections {
                        if section.sh_flags & SHF_ALLOC != 0 {
                            names.insert(object.section_name(section));
                        }
                    }
                }
                names
            })
            .contains(name)
    };
    let mut candidates = Vec::new();
    let mut start_stop_defined = Vec::new();
    let mut strong_dynamic_references = Vec::new();
    for (index, global) in globals.iter_mut().enumerate() {
        let index = GlobalId::from_usize_unchecked(index);
        if global.rank != RANK_UNDEF {
            continue;
        }
        let weak_ref = global.strong_ref.is_none();
        if is_linker_defined(global.name) {
            global.def = Definition::LinkerDefined;
        } else if start_stop_target(global.name).is_some_and(&mut have_section) {
            global.def = Definition::LinkerDefined;
            start_stop_defined.push(index);
        } else if (global.visibility == 0 || inputs.relocatable)
            && let Some(dynamic) = dso_lookup(global.name, weak_ref)
        {
            global.def = dynamic;
            if matches!(global.strong_ref, Some(StrongReference::File(_))) {
                strong_dynamic_references.push(index);
            }
        } else if (global.visibility == 0 || inputs.relocatable)
            && global.name == b"__tls_get_addr"
            && !inputs.shared
        {
            global.def = Definition::DeferredUndef;
        } else if (global.visibility == 0 || inputs.relocatable)
            && inputs.shared
            && !inputs.no_undefined
            && !matches!(
                inputs.unresolved,
                bald_args_elf::Unresolved::ReportAll
                    | bald_args_elf::Unresolved::IgnoreInSharedLibs
            )
        {
            global.def = Definition::Dynamic {
                source: DynamicSource::UNRESOLVED,
                sym_type: global.undef_type,
                size: 0,
                weak: weak_ref,
            };
            if matches!(global.strong_ref, Some(StrongReference::File(_))) {
                strong_dynamic_references.push(index);
            }
        } else if let Some(file) = global.strong_ref {
            candidates.push((index, file, global.visibility));
        }
    }
    UndefinedClassification {
        candidates,
        start_stop_defined,
        strong_dynamic_references,
    }
}

/// Resolve --defsym alias chains to a fixed point after all direct values are
/// installed. Unresolved and cyclic chains become stable diagnostics.
fn resolve_defsym_aliases<'link>(
    storage: &'link LinkStorage,
    name_hash_keys: &NameHashKeys,
    aliases: &[(String, String)],
    shards: &mut [Shard],
    globals: &mut Vec<Global<'link>>,
    start_stop_defined: &mut Vec<GlobalId>,
    errors: &mut Vec<String>,
) {
    storage.with_arena(|arena| {
        let mut pending: Vec<usize> = (0..aliases.len()).collect();
        while !pending.is_empty() {
            let previous_len = pending.len();
            let mut unresolved = Vec::new();
            for index in pending {
                let (alias, target) = &aliases[index];
                let target = lookup_gidx(shards, name_hash_keys, target.as_bytes()).map(|target| {
                    let global = &globals[target.index()];
                    (global.def, global.value, global.rank)
                });
                let Some((definition, value, rank)) = target else {
                    unresolved.push(index);
                    continue;
                };
                if rank == RANK_UNDEF {
                    unresolved.push(index);
                    continue;
                }
                let name = arena.aligned_copy(alias.as_bytes());
                let index = intern_extra(shards, globals, name_hash_keys, name);
                let global = &mut globals[index.index()];
                global.def = definition;
                global.value = value;
                global.rank = RANK_STRONG;
                if matches!(definition, Definition::LinkerDefined)
                    && start_stop_target(name).is_some()
                {
                    start_stop_defined.push(index);
                }
            }
            if unresolved.len() == previous_len {
                for index in unresolved {
                    let (alias, target) = &aliases[index];
                    errors.push(format!(
                        "--defsym {alias}={target}: target symbol `{target}` is undefined or cyclic"
                    ));
                }
                break;
            }
            pending = unresolved;
        }
    });
}

/// Confirm unresolved candidates are actually relocation-referenced, then
/// apply the requested ignore/warn/report/fail policy.
fn diagnose_undefined<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    candidates: Vec<(GlobalId, StrongReference, u8)>,
    globals: &[Global<'link>],
    file_globals: &[&'link mut [GlobalId]],
    inputs: UndefinedDiagnosticInputs<'_, 'link>,
    strong_dynamic_references: &mut Vec<GlobalId>,
    errors: &mut Vec<String>,
) {
    if candidates.is_empty() {
        return;
    }
    let mut referenced: FxHashSet<GlobalId> = FxHashSet::default();
    for (file_index, object) in inputs.files.iter().enumerate() {
        for section in 0..object.sections.len() {
            let Ok(relocations) = object.relas_for(section) else {
                continue;
            };
            for relocation in relocations {
                let symbol = bald_input_types::SymbolId::from_u32(relocation.sym()).index();
                if symbol >= object.first_global
                    && let Some(&global) =
                        file_globals[file_index].get(symbol - object.first_global)
                {
                    referenced.insert(global);
                }
            }
        }
    }
    let mut warnings = Vec::new();
    let mut reports = Vec::new();
    for (index, reference, visibility) in candidates {
        let global = &globals[index.index()];
        // A --defsym alias may have defined this name after classification.
        if global.rank != RANK_UNDEF {
            continue;
        }
        if visibility != 0 {
            errors.push(format!(
                "{} symbol `{}` isn't defined",
                visibility_name(visibility),
                String::from_utf8_lossy(global.name)
            ));
            continue;
        }
        if matches!(reference, StrongReference::File(_)) && !referenced.contains(&index) {
            strong_dynamic_references.push(index);
            continue;
        }
        let referenced_by = match reference {
            StrongReference::Forced => "-u/--require-defined",
            StrongReference::File(file) => inputs.files[file.index()].name,
        };
        let ignored = match inputs.unresolved {
            bald_args_elf::Unresolved::IgnoreAll => true,
            bald_args_elf::Unresolved::IgnoreInObjectFiles => {
                matches!(reference, StrongReference::File(_))
            }
            _ => false,
        } || inputs
            .ignore_unresolved
            .iter()
            .any(|name| name.as_bytes() == global.name);
        if ignored {
            continue;
        }
        let text = format!(
            "undefined symbol: {} (referenced by {})",
            String::from_utf8_lossy(global.name),
            referenced_by
        );
        match inputs.undef_action {
            bald_args_elf::UndefAction::Fail => errors.push(text),
            bald_args_elf::UndefAction::Warn => warnings.push(text),
            bald_args_elf::UndefAction::ReportOnly => reports.push(text),
        }
    }
    warnings.sort();
    for text in warnings {
        diagnostics.warn(format_args!("{text}"));
    }
    reports.sort();
    for text in reports {
        eprintln!("bald: error: {text} (--noinhibit-exec: writing the output anyway)");
    }
}

/// The merge and classify tail of resolution: concatenate the shard tables,
/// rebase the per-file indices, then bind DSO imports, linker-defined names,
/// --defsym injections, and undefined-symbol diagnostics.
pub fn resolve_finish<'link>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    mid: ResolveMid<'link>,
    inputs: ResolveInputs<'_, 'link>,
) -> Result<Resolution<'link>> {
    let ResolveInputs {
        storage,
        files,
        dsos,
        shared,
        relocatable,
        defsyms,
        defsym_aliases,
        undefined,
        no_undefined,
        unresolved,
        undef_action,
        ignore_unresolved,
        just_symbols,
        script_symbols,
    } = inputs;
    let MergedResolution {
        name_hash_keys,
        mut globals,
        file_globals,
        mut shards,
        mut errors,
        positional_history,
        has_common,
    } = merge_mid(mid)?;
    inject_explicit_definitions(
        &mut shards,
        &mut globals,
        name_hash_keys,
        ExplicitDefinitionInputs {
            storage,
            defsyms,
            just_symbols,
            script_symbols,
            undefined,
        },
    );

    let UndefinedClassification {
        candidates: undef_candidates,
        mut start_stop_defined,
        mut strong_dynamic_references,
    } = classify_undefined(
        &mut globals,
        UndefinedBindingInputs {
            files,
            dsos,
            shared,
            relocatable,
            no_undefined,
            unresolved,
        },
    );
    resolve_defsym_aliases(
        storage,
        name_hash_keys,
        defsym_aliases,
        &mut shards,
        &mut globals,
        &mut start_stop_defined,
        &mut errors,
    );
    diagnose_undefined(
        diagnostics,
        undef_candidates,
        &globals,
        &file_globals,
        UndefinedDiagnosticInputs {
            files,
            unresolved,
            undef_action,
            ignore_unresolved,
        },
        &mut strong_dynamic_references,
        &mut errors,
    );

    if !errors.is_empty() {
        // Shards resolve in parallel, so duplicate-symbol diagnostics can be
        // produced in any order; sort for a stable, reproducible message.
        errors.sort();
        bail!("{}", diagnostics.apply_error_limit(errors).join("\n"));
    }

    Ok(Resolution {
        name_hash_keys,
        globals,
        file_globals,
        shards,
        start_stop_defined,
        has_common,
        positional_history,
        strong_dynamic_references,
    })
}
