//! Parallel final ELF symbol resolution.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

use bald_elf::*;
use bald_input_storage::{ArenaAlloc, arena_box, arena_slice_sparse_prefault, arena_slice_zeroed};
use bald_input_types::FileRef;
use bald_resolve_types::*;

/// Phase 1 of resolution, split out so the caller can run it CONCURRENTLY
/// with COMDAT dedup: phase 1 reads only the symbol tables (never the
/// discard masks, which only phase 2 consults).
pub struct Phase1 {
    per_file: Vec<FileOccurrences>,
    /// Per file: (symbol index, renamed name, route, identity) for
    /// --wrap-redirected occurrences, in symbol order. The hashes let the
    /// counting and scatter passes share the one rename lookup. Empty on
    /// links without --wrap.
    wrapped: Vec<Vec<WrappedOccurrence>>,
}

/// Phase 1 (parallel per file): resolve each global symbol's final name
/// (after --wrap) and route it, preserving symbol order. Parse already
/// supplied the normal names' route and keyed identity metadata.
/// Each file's occurrences are counting-sorted by shard into a single
/// slice, with `offsets[s]..offsets[s+1]` delimiting shard `s`'s bucket.
/// Occurrences stay in symbol order within a bucket and shards visit files
/// in command-line order, so the resolution outcome is bit-for-bit
/// identical to a single-list scan.
pub fn resolve_phase1(files: &[FileRef], wrap: &[String]) -> Phase1 {
    // --wrap: redirect *undefined references* only. `sym` -> `__wrap_sym`,
    // `__real_sym` -> `sym`. Definitions keep their own names, so the
    // wrapper (`__wrap_sym`) and the real target (`sym`) still resolve
    // normally. The derived names are leaked for the 'static lifetime
    // symbol names use.
    let wrap_rename = build_wrap_rename(wrap);

    let per_file = files
        .par_iter()
        .map(|obj| {
            let fg = obj.first_global.min(obj.symbols.len());
            let n = obj.symbols.len() - fg;
            if wrap_rename.is_empty() {
                let metas = obj.gsym_meta_all();
                assert_eq!(metas.len(), n, "missing global-symbol metadata");
                let mut counts = [0u32; NSHARDS];
                for m in metas {
                    counts[shard_of_hash(m.h)] += 1;
                }
                let mut offsets = [0u32; NSHARDS + 1];
                for s in 0..NSHARDS {
                    offsets[s + 1] = offsets[s] + counts[s];
                }
                let mut cursor = offsets;
                let sorted = arena_slice_sparse_prefault::<Occ>(n);
                for (i, m) in metas.iter().enumerate() {
                    let p = cursor[shard_of_hash(m.h)] as usize;
                    cursor[shard_of_hash(m.h)] += 1;
                    sorted[p].write(Occ {
                        sym: (fg + i) as u32,
                        len: m.len,
                        confirm: m.c,
                    });
                }
                // SAFETY: the per-shard counts partition `0..n`, and the
                // second metadata walk advances one matching cursor per row.
                let sorted = unsafe {
                    std::slice::from_raw_parts(sorted.as_ptr().cast::<Occ>(), sorted.len())
                };
                return ((sorted, &*arena_box(offsets)), Vec::new());
            }
            // --wrap is the only case whose final route differs from the
            // parse-time metadata. Record just those exceptional rows while
            // counting; the ordinary rows still scatter directly from
            // `metas`, so this path also needs no all-symbol scratch table.
            let metas = obj.gsym_meta_all();
            assert_eq!(metas.len(), n, "missing global-symbol metadata");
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
                        let confirm = name_confirm(renamed);
                        wrapped.push((sym_idx as u32, renamed, hash, confirm));
                    }
                }
                counts[shard_of_hash(hash)] += 1;
            }
            let mut offsets = [0u32; NSHARDS + 1];
            for s in 0..NSHARDS {
                offsets[s + 1] = offsets[s] + counts[s];
            }
            let mut cursor = offsets;
            let sorted = arena_slice_sparse_prefault::<Occ>(n);
            let mut next_wrapped = wrapped.iter().peekable();
            for (i, m) in metas.iter().enumerate() {
                let sym = (fg + i) as u32;
                let (len, hash, confirm) = match next_wrapped.peek() {
                    Some((wsym, _, _, _)) if *wsym == sym => {
                        let (_, _, hash, confirm) = next_wrapped.next().unwrap();
                        (OCC_WRAPPED, *hash, *confirm)
                    }
                    _ => (m.len, m.h, m.c),
                };
                let p = cursor[shard_of_hash(hash)] as usize;
                cursor[shard_of_hash(hash)] += 1;
                sorted[p].write(Occ { sym, len, confirm });
            }
            // SAFETY: the per-shard counts partition `0..n`, and every
            // metadata row advances exactly one matching cursor.
            let sorted =
                unsafe { std::slice::from_raw_parts(sorted.as_ptr().cast::<Occ>(), sorted.len()) };
            ((sorted, &*arena_box(offsets)), wrapped)
        })
        .collect::<Vec<_>>();
    let (per_file, wrapped) = per_file.into_iter().unzip();
    Phase1 { per_file, wrapped }
}

/// Per-shard phase-2 output, held between `resolve_mid` and
/// `resolve_finish` so gc can peek at section definitions mid-resolution.
struct ShardOut {
    map: Shard,
    globals: Vec<Global>,
    errors: Vec<String>,
    saw_common: bool,
    positional_history: Vec<PositionalHistory>,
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

/// Resolution state at the phase2/merge boundary. Every OBJECT-file
/// definition is final here — the finish tail only refines undefined
/// names into DSO imports, linker-defined values, or --defsym absolutes,
/// none of which is a section definition — so a gc mark can resolve its
/// section targets from this view while `resolve_finish` runs.
pub struct ResolveMid {
    shard_out: Vec<ShardOut>,
    file_globals: Vec<&'static mut [u32]>,
    errors: Vec<String>,
}

impl ResolveMid {
    /// The phase-2 definition of `symbols[first_global + local_idx]` of
    /// `file`, decoded through the shard-encoded per-file table.
    #[inline]
    pub fn peek_def(&self, file: usize, local_idx: usize) -> &Definition {
        let v = self.file_globals[file][local_idx];
        let (s, l) = ((v >> SHARD_SHIFT) as usize, (v & LOCAL_MASK) as usize);
        &self.shard_out[s].globals[l].def
    }

    /// Phase-2 lookup by name (shard-local probe). Section definitions are
    /// final; anything else may still be refined by the finish tail.
    pub fn lookup_def(&self, name: &[u8]) -> Option<&Definition> {
        let h = name_hash(name);
        let c = name_confirm(name);
        let s = shard_of_hash(h);
        self.shard_out[s]
            .map
            .find(c, |e| same_name(e.0, e.1 as usize, c, name.len()))
            .map(|e| &self.shard_out[s].globals[e.2 as usize].def)
    }
}

/// Phases 1–2 of resolution: every object-file definition decided, the
/// per-file tables written shard-encoded. The merge and the classify tail
/// live in `resolve_finish` so a gc mark can run between (and concurrent
/// with) them.
pub fn resolve_mid(
    files: &[FileRef],
    discarded: &[Option<Vec<bool>>],
    phase1: Phase1,
    allow_multiple_def: bool,
) -> ResolveMid {
    let dbg_stats = std::env::var_os("BALD_RESOLVE_STATS").is_some();
    let mut t0 = std::time::Instant::now();
    let mut mark = |what: &str| {
        if dbg_stats {
            let now = std::time::Instant::now();
            eprintln!("resolve.{what}: {:.3} ms", (now - t0).as_secs_f64() * 1e3);
            t0 = now;
        }
    };
    let errors: Vec<String> = Vec::new();

    let per_file = phase1.per_file;
    let wrapped = phase1.wrapped;
    mark("phase1");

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
    let mut file_globals: Vec<&'static mut [u32]> = files
        .par_iter()
        .map(|o| {
            arena_slice_zeroed::<u32>(o.symbols.len().saturating_sub(o.first_global))
        })
        .collect();
    struct FileGlobalsOut(Vec<(*mut u32, usize, usize)>); // (ptr, len, first_global)
    unsafe impl Sync for FileGlobalsOut {}
    impl FileGlobalsOut {
        fn slot(&self, file: usize) -> (*mut u32, usize, usize) {
            self.0[file]
        }
    }
    let fg_out = FileGlobalsOut(
        file_globals
            .iter_mut()
            .zip(files)
            .map(|(sl, o)| (sl.as_mut_ptr(), sl.len(), o.first_global))
            .collect(),
    );
    let fg_out = &fg_out;
    let shard_out: Vec<ShardOut> = (0..NSHARDS)
        .into_par_iter()
        .map(|s| {
            // Exact occurrence count for THIS shard (hash imbalance made the
            // average-based capacity grow-and-rehash the unlucky shards).
            let cap: usize = per_file
                .iter()
                .map(|(_, off)| (off[s + 1] - off[s]) as usize)
                .sum();
            // Distinct names run well under the occurrence count (a name
            // repeats across the objects that reference it — ~50% distinct
            // on mold-scale C++, less with more files), and hashbrown
            // rounds buckets up to a power of two, so full-cap sizing built
            // tables ~2x larger than needed — real pages, real faults. Size
            // for 9/16 of the occurrences: still generous for typical
            // links, and the rare denser shard just grows once.
            let mut map: Shard = Shard::with_capacity_in(cap * 9 / 16, ArenaAlloc);
            let mut globals: Vec<Global> = Vec::with_capacity(cap);
            let mut errors: Vec<String> = Vec::new();
            let mut saw_common = false;
            let mut positional_history = Vec::new();

            for (file_idx, obj) in files.iter().enumerate() {
                let comdat_mask = discarded[file_idx].as_deref();
                let (ptr, len, fg) = fg_out.slot(file_idx);
                let (occs, offsets) = &per_file[file_idx];
                for occ in &occs[offsets[s] as usize..offsets[s + 1] as usize] {
                    let sym_idx = occ.sym as usize;
                    let sym = &obj.symbols[sym_idx];
                    // Rebuild the name slice from the strtab (phase 1 stored
                    // only its length); --wrap renames live in the side list.
                    let name: &'static [u8] = if occ.len == OCC_WRAPPED {
                        let w = &wrapped[file_idx];
                        w[w.binary_search_by_key(&occ.sym, |e| e.0)
                            .expect("wrapped occ")]
                        .1
                    } else if occ.len == 0 {
                        b""
                    } else {
                        // SAFETY: this non-zero `occ.len` was copied from the
                        // parse-time `GsymMeta` row, which is only non-zero
                        // when `c_str_hash2` found `st_name` inside `strtab`
                        // and bounded its NUL scan by the remainder — hence
                        // `st_name + occ.len <= strtab.len()`. The string
                        // table is immutable after parse, so that proof still
                        // holds here; the zero case took the branch above.
                        // Reuse it instead of checking both slice bounds
                        // again for every occurrence.
                        unsafe {
                            obj.strtab.get_unchecked(
                                sym.st_name as usize..sym.st_name as usize + occ.len as usize,
                            )
                        }
                    };

                    // Probe with the phase-1 keyed identity: no name is ever
                    // hashed here, and metadata equality screens probes
                    // without reading a byte of the name.
                    // (`find` + `insert_unique` rather than the `entry` API:
                    // the Entry machinery measured ~5 instructions more per
                    // occurrence, and the double lookup below only happens on
                    // the first occurrence of each name.)
                    let gidx = match map.find(occ.confirm, |e| {
                        same_name(e.0, e.1 as usize, occ.confirm, name.len())
                    }) {
                        Some(e) => e.2,
                        None => {
                            let g = globals.len() as u32;
                            globals.push(Global {
                                name,
                                def: Definition::WeakUndef,
                                value: 0,
                                rank: RANK_UNDEF,
                                strong_ref: None,
                                undef_type: STT_NOTYPE,
                                visibility: 0,
                            });
                            map.insert_unique(
                                occ.confirm,
                                (occ.confirm, name.len() as u32, g),
                                |e| e.0,
                            );
                            g
                        }
                    };
                    debug_assert!(gidx <= LOCAL_MASK && (s as u32) < (1 << (32 - SHARD_SHIFT)));
                    let idx = occ.sym as usize - fg;
                    debug_assert!(idx < len);
                    // SAFETY: in-bounds (parse validated the symbol index;
                    // idx < len by construction) and disjoint — this
                    // (file, sym)'s name belongs to this shard alone.
                    unsafe { ptr.add(idx).write(((s as u32) << SHARD_SHIFT) | gidx) };
                    let g = &mut globals[gidx as usize];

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
                                g.strong_ref = Some(file_idx as u32);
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
                        && comdat_mask.is_some_and(|m| m[x as usize])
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
                                    && let Some(file) = g.strong_ref
                                {
                                    positional_history
                                        .push(PositionalHistory::Demand { global: gidx, file });
                                }
                                if g.rank == RANK_WEAK {
                                    let Definition::Section(definition) = g.def else {
                                        unreachable!("weak winner is a section definition")
                                    };
                                    positional_history.push(PositionalHistory::WeakDefinition {
                                        global: gidx,
                                        file: definition.file,
                                    });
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
                            Definition::Section(r) => files[r.file as usize].name,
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
                            && let Some(file) = g.strong_ref
                        {
                            positional_history
                                .push(PositionalHistory::Demand { global: gidx, file });
                        }
                        match g.rank {
                            RANK_WEAK => {
                                let Definition::Section(definition) = g.def else {
                                    unreachable!("weak winner is a section definition")
                                };
                                positional_history.push(PositionalHistory::WeakDefinition {
                                    global: gidx,
                                    file: definition.file,
                                });
                            }
                            RANK_COMMON => positional_history
                                .push(PositionalHistory::CommonDefinition { global: gidx }),
                            _ => {}
                        }
                        g.def = Definition::Section(SymRef {
                            file: file_idx as u32,
                            sym: sym_idx as u32,
                        });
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
    mark("phase2");
    ResolveMid {
        shard_out,
        file_globals,
        errors,
    }
}

/// Inputs consumed by the merge-and-classify tail of symbol resolution.
#[derive(Clone, Copy)]
pub struct ResolveInputs<'a> {
    pub files: &'a [FileRef],
    pub dsos: &'a [bald_dynamic::SharedObject],
    pub shared: bool,
    pub relocatable: bool,
    pub defsyms: &'a [(String, u64)],
    pub defsym_aliases: &'a [(String, String)],
    pub undefined: &'a [String],
    pub no_undefined: bool,
    pub unresolved: bald_args_types::Unresolved,
    pub undef_action: bald_args_types::UndefAction,
    /// Names whose absence `--ignore-unresolved-symbol` suppresses.
    pub ignore_unresolved: &'a [String],
    /// `--just-symbols` names and addresses borrowed from another program.
    pub just_symbols: &'a [(String, u64)],
    /// Names assigned by a linker script: `(name, PROVIDE, HIDDEN)`.
    pub script_symbols: &'a [(&'a str, bool, bool)],
}

/// The merge and classify tail of resolution: concatenate the shard tables,
/// rebase the per-file indices, then bind DSO imports, linker-defined names,
/// --defsym injections, and undefined-symbol diagnostics.
pub fn resolve_finish(mid: ResolveMid, inputs: ResolveInputs<'_>) -> Result<Resolution> {
    let ResolveInputs {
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
        script_symbols: script_syms,
    } = inputs;
    let dbg_stats = std::env::var_os("BALD_RESOLVE_STATS").is_some();
    let mut t0 = std::time::Instant::now();
    let mut mark = |what: &str| {
        if dbg_stats {
            let now = std::time::Instant::now();
            eprintln!("resolve.{what}: {:.3} ms", (now - t0).as_secs_f64() * 1e3);
            t0 = now;
        }
    };
    let ResolveMid {
        shard_out,
        mut file_globals,
        mut errors,
    } = mid;
    // This may conservatively remain true when a later strong definition
    // overrides every COMMON, which is harmless. Recording the bit in the
    // already-hot per-shard pass keeps the ordinary resolution tail free of
    // another branch per global.
    let has_common = shard_out.iter().any(|out| out.saw_common);

    // Merge (serial, but only cheap concatenation + indexed scatter, no
    // hashing): lay the per-shard global tables end to end, fold each shard's
    // base offset into its map values and scatter targets, and fill the dense
    // per-file index arrays.
    let mut shard_base = [0u32; NSHARDS];
    let mut acc = 0u32;
    for (s, out) in shard_out.iter().enumerate() {
        shard_base[s] = acc;
        acc += out.globals.len() as u32;
    }
    let mut globals: Vec<Global> = Vec::with_capacity(acc as usize);

    // The merge itself is parallel per shard: each shard's globals move into
    // a disjoint range of the dense table (bases from the prefix sum above)
    // and its map rebases its own entries. On a real 700-object C++ link
    // (mold itself) this fold was megabytes of serial memcpy + scatter.
    struct GlobalsOut(*mut Global);
    unsafe impl Sync for GlobalsOut {}
    impl GlobalsOut {
        // Accessor so closures capture &GlobalsOut (Sync), not the raw field.
        fn ptr(&self) -> *mut Global {
            self.0
        }
    }
    let globals_out = GlobalsOut(globals.as_mut_ptr());
    let merged_shards = shard_out
        .into_par_iter()
        .enumerate()
        .map(|(s, out)| {
            let base = shard_base[s];
            let ShardOut {
                map,
                globals: mut shard_globals,
                errors,
                saw_common: _,
                mut positional_history,
            } = out;
            // SAFETY: this shard's globals occupy the disjoint range
            // [base, base + len) of the reserved dense table; the source Vec
            // is moved in and forgotten, so each Global is moved exactly
            // once (bitwise, no double drop).
            unsafe {
                let dst = globals_out.ptr().add(base as usize);
                std::ptr::copy_nonoverlapping(shard_globals.as_ptr(), dst, shard_globals.len());
                shard_globals.set_len(0);
            }
            let mut m = map;
            for e in m.iter_mut() {
                e.2 += base;
            }
            for history in &mut positional_history {
                match history {
                    PositionalHistory::Demand { global, .. }
                    | PositionalHistory::WeakDefinition { global, .. }
                    | PositionalHistory::CommonDefinition { global } => *global += base,
                }
            }
            (m, errors, positional_history)
        })
        .collect::<Vec<_>>();
    let mut positional_history = Vec::new();
    let mut shards: Vec<Shard> = merged_shards
        .into_iter()
        .map(|(m, errs, history)| {
            errors.extend(errs);
            positional_history.extend(history);
            m
        })
        .collect();
    // SAFETY: every slot in [0, acc) was written by exactly one shard above.
    unsafe { globals.set_len(acc as usize) };
    // Rebase the shard-encoded per-file tables in place — sequential
    // read/modify/write per file, instead of replaying a scatter list.
    file_globals.par_iter_mut().for_each(|sl| {
        for v in sl.iter_mut() {
            *v = shard_base[(*v >> SHARD_SHIFT) as usize] + (*v & LOCAL_MASK);
        }
    });
    mark("merge");

    // --defsym name=value: inject an absolute definition. It satisfies
    // references and, if the name was already strongly defined, overrides it
    // (ld treats a --defsym as authoritative). The name is leaked for 'static.
    for (name, value) in defsyms {
        let sname: &'static [u8] = Box::leak(name.clone().into_bytes().into_boxed_slice());
        let gidx = intern_extra(&mut shards, &mut globals, sname);
        let g = &mut globals[gidx as usize];
        g.def = Definition::Absolute(*value);
        g.value = *value;
        g.rank = RANK_STRONG;
    }

    // --just-symbols: another program's symbols, at its addresses. Unlike a
    // --defsym these do not outrank anything — the file is a reference, not
    // an instruction — so a name this link defines for itself keeps its own
    // definition, and only the rest become absolute. ld interns them all,
    // referenced or not, and they show up in the output symbol table as the
    // absolute addresses they are.
    for (name, value) in just_symbols {
        let sname: &'static [u8] = Box::leak(name.clone().into_bytes().into_boxed_slice());
        let gidx = intern_extra(&mut shards, &mut globals, sname);
        let g = &mut globals[gidx as usize];
        if g.rank == RANK_UNDEF {
            g.def = Definition::Absolute(*value);
            g.value = *value;
            g.rank = RANK_STRONG;
        }
    }

    // Symbols a linker script assigns. Their VALUE comes from layout — most
    // are relative to `.` — so they resolve as linker-defined names, and
    // like a --defsym they outrank an object's definition. A PROVIDE is the
    // conditional form: it defines only a name that something referenced and
    // nothing else defined, so it never interns a name of its own.
    for &(name, provide, _hidden) in script_syms {
        if provide {
            let Some(gidx) = lookup_gidx(&shards, name.as_bytes()) else {
                continue;
            };
            let g = &mut globals[gidx as usize];
            if g.rank == RANK_UNDEF {
                g.def = Definition::LinkerDefined;
                g.rank = RANK_STRONG;
            }
            continue;
        }
        let sname: &'static [u8] = Box::leak(name.to_string().into_bytes().into_boxed_slice());
        let gidx = intern_extra(&mut shards, &mut globals, sname);
        let g = &mut globals[gidx as usize];
        g.def = Definition::LinkerDefined;
        g.rank = RANK_STRONG;
    }

    // -u/--require-defined names are strong references in their own right:
    // if nothing (object, archive member, DSO) ends up defining one, that is
    // an undefined-symbol error like any other.
    for name in undefined {
        let sname: &'static [u8] = Box::leak(name.clone().into_bytes().into_boxed_slice());
        let gidx = intern_extra(&mut shards, &mut globals, sname);
        let g = &mut globals[gidx as usize];
        if g.strong_ref.is_none() {
            // -u supplies a default-visible strong reference but no ELF type.
            // It therefore resets visibility collected only from weak UND
            // declarations while preserving their useful type metadata.
            if g.rank == RANK_UNDEF {
                g.visibility = 0;
            }
            g.strong_ref = Some(FORCED_REF);
        }
    }

    // Classify anything that never got a regular definition: shared-object
    // definitions bind here, at lower precedence than any object file's.
    let dso_lookup = |name: &[u8], weak: bool| -> Option<Definition> {
        for (i, dso) in dsos.iter().enumerate() {
            if let Some(d) = dso.defs.get(name) {
                return Some(Definition::Dynamic {
                    dso: i as u32,
                    sym_type: d.import_type(),
                    size: d.size,
                    weak,
                });
            }
        }
        None
    };
    // Alloc section names present in the link, for __start_/__stop_
    // encapsulation symbols (built lazily: most links reference none).
    let mut alloc_sec_names: Option<FxHashSet<&'static [u8]>> = None;
    let mut have_section = |name: &[u8]| -> bool {
        alloc_sec_names
            .get_or_insert_with(|| {
                let mut set = FxHashSet::default();
                for obj in files {
                    for shdr in obj.sections {
                        if shdr.sh_flags & SHF_ALLOC != 0 {
                            set.insert(obj.section_name(shdr));
                        }
                    }
                }
                set
            })
            .contains(name)
    };
    // Strong undefs with no definition anywhere: candidates for an
    // undefined-symbol error, but only if a relocation actually references
    // them (checked below). Objects — notably profiling CRTs like gcrt1.o —
    // carry spurious UND globals (__GI_memset, __GI_memmove) that no relocation
    // touches; GNU ld drops those silently rather than failing the link.
    let mut undef_candidates: Vec<(u32, u32, u8)> = Vec::new(); // (gidx, ref_file, visibility)
    let mut start_stop_defined: Vec<u32> = Vec::new();
    let mut strong_dynamic_references: Vec<u32> = Vec::new();
    for (gidx, g) in globals.iter_mut().enumerate() {
        if g.rank != RANK_UNDEF {
            continue;
        }
        let weak_ref = g.strong_ref.is_none();
        if is_linker_defined(g.name) {
            g.def = Definition::LinkerDefined;
        } else if start_stop_target(g.name).is_some_and(&mut have_section) {
            g.def = Definition::LinkerDefined;
            start_stop_defined.push(gidx as u32);
        } else if (g.visibility == 0 || relocatable)
            && let Some(dynamic) = dso_lookup(g.name, weak_ref)
        {
            g.def = dynamic;
            if g.strong_ref.is_some_and(|file| file != FORCED_REF) {
                strong_dynamic_references.push(gidx as u32);
            }
        } else if (g.visibility == 0 || relocatable) && g.name == b"__tls_get_addr" && !shared {
            // Referenced by GD/LD TLS code sequences. Executables always
            // relax those to LE/IE, which consumes the call; defer the
            // undefined-symbol error to relocation time, where any surviving
            // reference is diagnosed. (A shared library keeps the calls, so
            // the name falls through to the ordinary import path below.)
            g.def = Definition::DeferredUndef;
        } else if (g.visibility == 0 || relocatable)
            && shared
            && !no_undefined
            && !matches!(
                unresolved,
                // Both of these ask for object-file references to be
                // reported, and asking for that overrides the allowance a
                // shared library otherwise has: GNU ld fails such a link
                // under either mode, which is where the second one stops
                // being a no-op.
                bald_args_types::Unresolved::ReportAll
                    | bald_args_types::Unresolved::IgnoreInSharedLibs
            )
        {
            // A shared library may leave symbols undefined; they become
            // runtime imports (bound from wherever loads the library).
            // -z defs / --no-undefined turns them into errors instead.
            g.def = Definition::Dynamic {
                dso: NO_DSO,
                sym_type: g.undef_type,
                size: 0,
                weak: weak_ref,
            };
            if g.strong_ref.is_some_and(|file| file != FORCED_REF) {
                strong_dynamic_references.push(gidx as u32);
            }
        } else if let Some(file) = g.strong_ref {
            undef_candidates.push((gidx as u32, file, g.visibility));
        }
        // else: weak undef, stays Definition::WeakUndef => address 0
    }
    // --defsym alias=target: define `alias` to share `target`'s definition, so
    // it resolves to the same address. GNU ld permits chains whose terminal
    // value is supplied by another --defsym assignment, including a later
    // absolute assignment. Resolve the handful of command-line aliases to a
    // fixed point after absolute defsyms are final. Anything left is undefined
    // or cyclic.
    //
    // A now-defined alias that was also an undefined-reference candidate is
    // skipped by the rank guard below.
    let mut pending: Vec<usize> = (0..defsym_aliases.len()).collect();
    while !pending.is_empty() {
        let previous_len = pending.len();
        let mut unresolved = Vec::new();
        for index in pending {
            let (alias, target) = &defsym_aliases[index];
            let tgt = lookup_gidx(&shards, target.as_bytes()).map(|ti| {
                (
                    globals[ti as usize].def,
                    globals[ti as usize].value,
                    globals[ti as usize].rank,
                )
            });
            let Some((def, value, rank)) = tgt else {
                unresolved.push(index);
                continue;
            };
            if rank == RANK_UNDEF {
                unresolved.push(index);
                continue;
            }

            let sname: &'static [u8] = Box::leak(alias.clone().into_bytes().into_boxed_slice());
            let gidx = intern_extra(&mut shards, &mut globals, sname);
            let g = &mut globals[gidx as usize];
            g.def = def;
            g.value = value;
            g.rank = RANK_STRONG;
            // An alias can copy a LinkerDefined definition under a
            // __start_/__stop_ name; keep the recorded list complete.
            if matches!(def, Definition::LinkerDefined) && start_stop_target(sname).is_some() {
                start_stop_defined.push(gidx);
            }
        }
        if unresolved.len() == previous_len {
            for index in unresolved {
                let (alias, target) = &defsym_aliases[index];
                errors.push(format!(
                    "--defsym {alias}={target}: target symbol `{target}` is undefined or cyclic"
                ));
            }
            break;
        }
        pending = unresolved;
    }
    // Undefined references the link chose not to fail on: warnings under
    // --warn-unresolved-symbols, errors that do not stop the write under
    // --noinhibit-exec.
    let mut warnings: Vec<String> = Vec::new();
    let mut reports: Vec<String> = Vec::new();
    // Which candidates does a relocation actually reference? -u/--require-defined
    // (FORCED_REF) always requires a definition; the rest error only if some
    // relocation names them, matching GNU ld's relocation-driven diagnostics.
    if !undef_candidates.is_empty() {
        let mut referenced: FxHashSet<u32> = FxHashSet::default();
        for (fi, obj) in files.iter().enumerate() {
            for shndx in 0..obj.sections.len() {
                let Ok(relas) = obj.relas_for(shndx) else {
                    continue;
                };
                for r in relas {
                    let s = r.sym() as usize;
                    if s >= obj.first_global
                        && let Some(&gidx) = file_globals[fi].get(s - obj.first_global)
                    {
                        referenced.insert(gidx);
                    }
                }
            }
        }
        for (gidx, file, visibility) in undef_candidates {
            // A --defsym alias may have defined this name after it was queued.
            if globals[gidx as usize].rank != RANK_UNDEF {
                continue;
            }
            if visibility != 0 {
                errors.push(format!(
                    "{} symbol `{}` isn't defined",
                    visibility_name(visibility),
                    String::from_utf8_lossy(globals[gidx as usize].name)
                ));
                continue;
            }
            if file != FORCED_REF && !referenced.contains(&gidx) {
                // Usually GNU drops a naked strong UND. It becomes a dynamic
                // import, however, when a participating DSO defines OR merely
                // references the same name. Layout knows which as-needed DSOs
                // survived, so retain this sparse candidate for that decision.
                strong_dynamic_references.push(gidx);
                continue;
            }
            let by = if file == FORCED_REF {
                "-u/--require-defined"
            } else {
                files[file as usize].name
            };
            // --unresolved-symbols: ignore-all drops every report;
            // ignore-in-object-files drops the ones a regular object caused,
            // which is what these are, but keeps a -u/--require-defined name
            // the link was told to require. ignore-in-shared-libs leaves them
            // alone, matching GNU ld, whose link still fails in that mode.
            let ignored = match unresolved {
                bald_args_types::Unresolved::IgnoreAll => true,
                bald_args_types::Unresolved::IgnoreInObjectFiles => file != FORCED_REF,
                _ => false,
                // --ignore-unresolved-symbol names one symbol whose absence is
                // neither an error nor a warning: the link knows something the
                // linker does not about where it comes from.
            } || ignore_unresolved
                .iter()
                .any(|n| n.as_bytes() == globals[gidx as usize].name);
            if ignored {
                continue;
            }
            let text = format!(
                "undefined symbol: {} (referenced by {})",
                String::from_utf8_lossy(globals[gidx as usize].name),
                by
            );
            // --warn-unresolved-symbols and --noinhibit-exec both keep
            // linking; they differ in whether the report is a warning or the
            // error it would otherwise have been. The reference is left at
            // zero either way, which is what makes the output "still usable"
            // in ld's phrase and no more than that.
            match undef_action {
                bald_args_types::UndefAction::Fail => errors.push(text),
                bald_args_types::UndefAction::Warn => warnings.push(text),
                bald_args_types::UndefAction::ReportOnly => reports.push(text),
            }
        }
    }

    mark("classify");
    // Sorted for the same reason the errors are: shards resolve in parallel.
    warnings.sort();
    for text in warnings {
        bald_args_diagnostics::warn(format_args!("{text}"));
    }
    reports.sort();
    for text in reports {
        eprintln!("bald: error: {text} (--noinhibit-exec: writing the output anyway)");
    }
    if !errors.is_empty() {
        // Shards resolve in parallel, so duplicate-symbol diagnostics can be
        // produced in any order; sort for a stable, reproducible message.
        errors.sort();
        bail!(
            "{}",
            bald_args_diagnostics::apply_error_limit(errors).join("\n")
        );
    }

    Ok(Resolution {
        globals,
        file_globals,
        shards,
        start_stop_defined,
        has_common,
        positional_history,
        strong_dynamic_references,
    })
}
