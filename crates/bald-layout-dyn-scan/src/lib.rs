use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::*;
use bald_input_storage::par_collect_ok;
use bald_input_types::FileRef;
use bald_layout_dyn_common::{excluded_from_exports, quick_tag, split_symver};
use bald_layout_types::{GlobalSet, Options, Placement};
use bald_reloc::{ScanContext, ScanResult, scan_file};
use bald_resolve::{Definition, Resolution};

pub struct ScanPre {
    pub exports: Vec<u32>,
    pub export_node: FxHashMap<u32, usize>,
    pub explicit_ver: FxHashMap<u32, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    pub global_flags: Vec<u8>,
    pub per_file_got: Vec<ScanResult>,
}

/// The resolution-dependent, section-independent half of the dynamic scan.
///
/// This deliberately contains no placement or output-section input: layout
/// can run it alongside `bin_core`, then hand the resulting dense symbol
/// flags to the live-section relocation walk once placements exist.
pub struct ScanPrepare {
    pub exports: Vec<u32>,
    pub export_node: FxHashMap<u32, usize>,
    pub explicit_ver: FxHashMap<u32, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    gflags: Vec<u8>,
    has_interposable: bool,
    has_ifuncs: bool,
}

pub fn scan_prepare(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    opts: &Options,
) -> Result<ScanPrepare> {
    let Options {
        shared,
        export_dynamic,
        version_script,
        dynamic_list,
        dynamic_list_symbolic,
        dynamic_data,
        no_undefined_version,
        bsymbolic,
        exclude_libs,
        excluded_lto_symbols,
        ..
    } = *opts;
    // An executable given only a dynamic list exports exactly the symbols the
    // list names: a selective --export-dynamic.
    let list_only_exports = !shared && !export_dynamic && dynamic_list.is_some();
    // Settled once: this classification runs per global, and an
    // export-dynamic Rust executable has hundreds of thousands of them.
    let has_excluded_lto = !excluded_lto_symbols.is_empty();
    // This used to be the serial prefix of the relocation-scan arm after
    // bin_core. Keep its stages visible now that it overlaps binning.
    let pdbg = std::env::var_os("BALD_LAYOUT_STATS").is_some();
    let mut pt0 = std::time::Instant::now();
    let mut pmark = |what: &str| {
        if pdbg {
            let now = std::time::Instant::now();
            eprintln!("scanpre.{what}: {:.3} ms", (now - pt0).as_secs_f64() * 1e3);
            pt0 = now;
        }
    };
    let mut exports: Vec<u32> = Vec::new();
    let mut export_node: FxHashMap<u32, usize> = FxHashMap::default();
    // Symbols carrying an explicit `.symver` version: gidx -> (version, default).
    // Their versym comes from this version, not the version-script node.
    let mut explicit_ver: FxHashMap<u32, (Vec<u8>, bool)> = FxHashMap::default();
    if shared || export_dynamic || list_only_exports {
        // Export-dynamic Rust executables can have hundreds of thousands of
        // resolved globals. Classification is independent per global and the
        // indexed parallel collect preserves resolution order, which is also
        // dynsym order. Keep ordinary export tables serial to avoid paying a
        // pool dispatch for a sub-millisecond scan.
        let exported_vis = |g: &bald_resolve::Global| {
            // A dynamic list on an executable is an export filter, not an
            // export switch: only the named symbols join .dynsym. In a shared
            // library, or beside --export-dynamic, it filters nothing — there
            // it only decides what stays interposable.
            if list_only_exports
                && !dynamic_list.is_some_and(|list| {
                    list.matches(
                        g.name,
                        matches!(g.def, Definition::Common { .. }) || {
                            match g.def {
                                Definition::Section(r) => {
                                    files[r.file as usize].symbols[r.sym as usize].sym_type()
                                        == STT_OBJECT
                                }
                                _ => false,
                            }
                        },
                    )
                })
            {
                return false;
            }

            match g.def {
                Definition::Section(r) => {
                    let obj = &files[r.file as usize];
                    // --exclude-libs: definitions pulled from the named
                    // archives are treated as hidden for export purposes.
                    // After LTO the defining file is the plugin's own object,
                    // so the file-name test cannot see where the symbol came
                    // from; the names recorded at claim time carry it across.
                    if excluded_from_exports(obj.name, exclude_libs)
                        || (has_excluded_lto && excluded_lto_symbols.contains(g.name))
                    {
                        return false;
                    }
                    // STV_DEFAULT (0) and STV_PROTECTED (3) are both exported;
                    // protected additionally binds non-interposably (below).
                    // STV_HIDDEN (2) / STV_INTERNAL (1) stay module-internal.
                    matches!(g.visibility(), 0 | 3)
                }
                Definition::Common { .. } => matches!(g.visibility(), 0 | 3),
                // Linker-defined symbols (_GLOBAL_OFFSET_TABLE_, _end, …)
                // are module-internal; real linkers keep them out of a
                // shared library's exported dynsym.
                _ => false,
            }
        };
        if version_script.is_none() {
            // The overwhelmingly common path needs only the global index.
            // Keeping `Option<node>` and `Option<(Vec, bool)>` beside every
            // one made the temporary classified table roughly ten times
            // wider than its final export vector on giant generated DSOs.
            // Detect the rare `.symver` spelling during the same parallel
            // pass, and only build its owned side table when one exists.
            use std::sync::atomic::{AtomicBool, Ordering};
            let has_symver = AtomicBool::new(false);
            let classify = |(gidx, g): (usize, &bald_resolve::Global)| {
                if !exported_vis(g) {
                    return None;
                }
                if g.name.contains(&b'@') {
                    has_symver.store(true, Ordering::Relaxed);
                }
                Some(gidx as u32)
            };
            exports = if resolution.globals.len() >= 4_096 {
                resolution
                    .globals
                    .par_iter()
                    .enumerate()
                    .filter_map(classify)
                    .collect()
            } else {
                resolution
                    .globals
                    .iter()
                    .enumerate()
                    .filter_map(classify)
                    .collect()
            };
            if has_symver.load(Ordering::Relaxed) {
                let versions: Vec<_> = exports
                    .par_iter()
                    .filter_map(|&gidx| {
                        split_symver(resolution.globals[gidx as usize].name)
                            .1
                            .map(|(version, default)| (gidx, version.to_vec(), default))
                    })
                    .collect();
                explicit_ver.reserve(versions.len());
                for (gidx, version, default) in versions {
                    explicit_ver.insert(gidx, (version, default));
                }
            }
        } else if let Some(vs) = version_script {
            let classify = |(gidx, g): (usize, &bald_resolve::Global)| {
                if !exported_vis(g) {
                    return None;
                }
                // A `.symver` name (foo@VER / foo@@VER) exports under its
                // base name; version scripts match that base too.
                let (base, symver) = split_symver(g.name);
                Some((
                    gidx as u32,
                    vs.classify(base)?,
                    symver.map(|(version, default)| (version.to_vec(), default)),
                ))
            };
            let classified: Vec<_> = if resolution.globals.len() >= 4_096 {
                resolution
                    .globals
                    .par_iter()
                    .enumerate()
                    .filter_map(classify)
                    .collect()
            } else {
                resolution
                    .globals
                    .iter()
                    .enumerate()
                    .filter_map(classify)
                    .collect()
            };
            exports.reserve(classified.len());
            export_node.reserve(classified.len().min(64));
            explicit_ver.reserve(classified.len().min(64));
            for (gidx, node, symver) in classified {
                exports.push(gidx);
                export_node.insert(gidx, node);
                if let Some(symver) = symver {
                    explicit_ver.insert(gidx, symver);
                }
            }
        }
    }

    // --no-undefined-version: every EXACT name a version script mentions
    // must correspond to a defined symbol (globs are exempt — they may
    // match nothing). rustc passes this on every dylib it links.
    if no_undefined_version && let Some(vs) = version_script {
        for name in vs.exact_global_names() {
            let defined = resolution.lookup(name).is_some_and(|g| {
                !matches!(
                    g.def,
                    Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. }
                )
            });
            if !defined {
                bail!(
                    "version script assigns version to undefined symbol `{}` (--no-undefined-version)",
                    String::from_utf8_lossy(name)
                );
            }
        }
    }

    // --- Auto-exports for executables. A regular definition (section or
    // common) whose name a participating shared library also DEFINES or
    // REFERENCES must appear in the executable's dynsym even without
    // --export-dynamic: the runtime linker resolves the library's
    // references through the global scope, and the executable's copy —
    // which every internal reference already binds to — has to be findable
    // there or the library binds its own interposable copy and the two
    // halves of the program silently disagree (found by differential
    // fuzzing: a common split across the boundary read as zero on one
    // side). GNU ld and mold both export exactly this set. Internal
    // binding is unaffected — these names never enter `preemptible`.
    if !shared && !export_dynamic && !dsos.is_empty() {
        let mut seen: FxHashSet<u32> = exports.iter().copied().collect();
        let mut consider = |name: &[u8]| {
            let Some(gidx) = resolution.lookup_idx(name) else {
                return;
            };
            if !seen.insert(gidx) {
                return;
            }
            let g = &resolution.globals[gidx as usize];
            let exported_vis = match g.def {
                Definition::Section(r) => {
                    let obj = &files[r.file as usize];
                    !excluded_from_exports(obj.name, exclude_libs)
                        && matches!(g.visibility(), 0 | 3)
                }
                Definition::Common { .. } => matches!(g.visibility(), 0 | 3),
                _ => false,
            };
            if exported_vis {
                exports.push(gidx);
            }
        };
        // Virtually every DSO name misses the regular-definition table
        // (62 of ~11k on the mold link), and each miss still pays a
        // full-name hash inside lookup_idx. When the walk is big enough
        // to matter, a Bloom bitmap over the global names — probed with
        // the O(1) quick_tag — screens out guaranteed misses first.
        // False positives just fall through to the exact lookup; false
        // negatives are impossible (identical tag on both sides), so
        // the export set is byte-for-byte what the plain walk produces.
        //
        // The walk below stays serial on purpose. Splitting it per DSO is
        // sound — everything a name costs is a pure function of that name,
        // leaving only `seen` and the push to merge in DSO order — and it was
        // written and verified byte-identical, but it bought 0.395 -> 0.352 ms
        // on the mold self-link. Two reasons, both structural: the Bloom above
        // has already reduced the walk to ~0.4 ms, and a link has few DSOs
        // with wildly uneven name counts (W6 has ~10, dominated by libstdc++
        // and libc), so per-DSO tasks cap out at 2-3x no matter how many cores
        // are free. Splitting WITHIN a DSO would need the names collected and
        // chunked first, which costs more than the 0.35 ms left to win.
        let candidates: usize = dsos.iter().map(|d| d.defs.len() + d.refs.len()).sum();
        if pdbg {
            eprintln!(
                "scanpre.autoexport: globals={} dso_candidates={} bloom={}",
                resolution.globals.len(),
                candidates,
                candidates > 512 && candidates * 4 >= resolution.globals.len()
            );
        }
        if candidates > 512 && candidates * 4 >= resolution.globals.len() {
            let bits = (resolution.globals.len() * 16)
                .next_power_of_two()
                .clamp(1 << 17, 1 << 21);
            let mask = bits - 1;
            // Built in parallel with relaxed atomic ORs. Setting a bit is
            // idempotent and order-free, so the bitmap is bit-identical to the
            // serial fold — and the walk is two dependent cache misses per
            // global (the globals array, then the name bytes), which is
            // latency the pool can overlap. It was 1.8-2.1 ms serial on the
            // mold self-link, the single largest item left in that link.
            //
            // Round 163 read this sub-phase as scaling NEGATIVELY (0.371 ms in
            // a --no-threads run against 0.512 ms at 12 threads) and suspected
            // cache-line contention: the bitmap is 64 KB, i.e. 1024 lines, and
            // 25k globals put ~50 atomic ORs on each. A controlled A/B --
            // serial fold against parallel fold at the SAME thread count --
            // says the opposite: 0.682 ms serial against 0.469 ms parallel.
            // The apparent regression was clock, not contention. A one-thread
            // run holds single-core turbo (5.7 GHz here) where a twelve-thread
            // run sits at all-core turbo, so every per-thread number in a
            // 1-vs-N comparison is inflated. 1-vs-N is a valid measure of
            // SCALING; it is not evidence that a parallel construct is losing
            // to its serial form. Only a fixed-thread-count A/B shows that.
            use std::sync::atomic::{AtomicU64, Ordering};
            let bloom: Vec<AtomicU64> = (0..bits / 64).map(|_| AtomicU64::new(0)).collect();
            resolution.globals.par_iter().for_each(|g| {
                let t = quick_tag(g.name);
                let (b1, b2) = (t as usize & mask, (t >> 21) as usize & mask);
                bloom[b1 / 64].fetch_or(1 << (b1 % 64), Ordering::Relaxed);
                bloom[b2 / 64].fetch_or(1 << (b2 % 64), Ordering::Relaxed);
            });
            pmark("bloom_build");
            let hit = |name: &[u8]| {
                let t = quick_tag(name);
                let (b1, b2) = (t as usize & mask, (t >> 21) as usize & mask);
                bloom[b1 / 64].load(Ordering::Relaxed) & (1 << (b1 % 64)) != 0
                    && bloom[b2 / 64].load(Ordering::Relaxed) & (1 << (b2 % 64)) != 0
            };
            for dso in dsos {
                for name in dso.defs.keys() {
                    if hit(name) {
                        consider(name);
                    }
                }
                for reference in &dso.refs {
                    if reference.kind != bald_dynamic::DsoRefKind::Needed && hit(reference.name) {
                        consider(reference.name);
                    }
                }
            }
        } else {
            for dso in dsos {
                for name in dso.defs.keys() {
                    consider(name);
                }
                for reference in &dso.refs {
                    if reference.kind != bald_dynamic::DsoRefKind::Needed {
                        consider(reference.name);
                    }
                }
            }
        }
    }

    pmark("exports");
    // --- Preemptibility. An exported definition in a shared library can be
    // interposed at load time (LD_PRELOAD, link order), so references to it
    // must stay loader-mediated: calls through a PLT, GOT slots as GLOB_DAT,
    // 64-bit data references as symbolic dynamic relocations. -Bsymbolic
    // (everything) and -Bsymbolic-functions (functions) opt back into direct
    // binding; IFUNCs always bind directly (their canonical-stub protocol is
    // module-internal).
    // A --dynamic-list* option binds every unlisted export directly, which is
    // -Bsymbolic carrying an exception list. --export-dynamic-symbol* names
    // exceptions without switching that binding on, so a library given only
    // those keeps ordinary interposable exports.
    // Every form of symbolic binding is the same rule with a different
    // exception list: -Bsymbolic has none, -Bsymbolic-functions exempts data,
    // a --dynamic-list* names its own, and the explicit list replaces the
    // implicit data one rather than adding to it (settled in `dynamic_data`).
    let symbolic_all = bsymbolic != bald_args_types::Bsymbolic::Off || dynamic_list_symbolic;
    let listed = |gidx: u32, is_data: bool| {
        (dynamic_data && is_data)
            || dynamic_list
                .is_some_and(|list| list.matches(resolution.globals[gidx as usize].name, is_data))
    };
    let preemptible = if shared && (!symbolic_all || dynamic_list.is_some() || dynamic_data) {
        let classify = |&gidx: &u32| {
            let (is_ifunc, is_protected) = match resolution.globals[gidx as usize].def {
                Definition::Section(r) => {
                    let s = &files[r.file as usize].symbols[r.sym as usize];
                    (
                        s.sym_type() == STT_GNU_IFUNC,
                        resolution.globals[gidx as usize].visibility() == 3,
                    )
                }
                _ => (false, false),
            };
            // Protected symbols cannot be interposed, so they bind directly
            // within the module — never preemptible. A listed symbol is the
            // exception to symbolic binding, but not to visibility: a
            // protected or hidden definition stays non-interposable however
            // the list names it.
            if is_ifunc || is_protected {
                return false;
            }
            // --dynamic-list-data names data symbols, which is STT_OBJECT and
            // COMMON — not merely "everything that is not a function".
            let is_data = match resolution.globals[gidx as usize].def {
                Definition::Section(r) => {
                    files[r.file as usize].symbols[r.sym as usize].sym_type() == STT_OBJECT
                }
                Definition::Common { .. } => true,
                _ => false,
            };
            if listed(gidx, is_data) {
                return true;
            }
            !symbolic_all
        };
        let indices = if exports.len() >= 4_096 {
            exports.par_iter().copied().filter(classify).collect()
        } else {
            exports.iter().copied().filter(classify).collect()
        };
        GlobalSet::from_indices(indices, resolution.globals.len())
    } else {
        GlobalSet::default()
    };

    // IFUNC references are rare (glibc, a few crypto libraries); most links
    // define none. When there are none, scan_file's per-relocation ifunc probe
    // is pure overhead, so settle it once here and let the scan skip it.
    let has_ifuncs = files
        .par_iter()
        .any(|obj| obj.symbols.iter().any(|s| s.sym_type() == STT_GNU_IFUNC));
    // One dense flag byte per global answers every per-relocation predicate
    // below — the scan's hottest loads were the three-deep resolution
    // chains this replaces.
    pmark("preempt+ifunc");
    let loader_present = shared || !dsos.is_empty();
    let gflags = bald_reloc::build_global_flags(files, resolution, &preemptible, loader_present);
    pmark("gflags");
    // A fully static link has no interposable symbol anywhere; the scan's
    // fast path skips import collection wholesale on that basis.
    let has_interposable = gflags.iter().any(|&f| f & bald_reloc::GF_INTERPOSABLE != 0);
    Ok(ScanPrepare {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        gflags,
        has_interposable,
        has_ifuncs,
    })
}

pub fn scan_pre(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    placements: &[(usize, usize)],
    sec_flags: &[u64],
    opts: &Options,
    prepared: Option<ScanPrepare>,
) -> Result<ScanPre> {
    let pic = opts.pie || opts.shared;
    let pdbg = std::env::var_os("BALD_LAYOUT_STATS").is_some();
    let pt0 = std::time::Instant::now();
    let ScanPrepare {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        gflags,
        has_interposable,
        has_ifuncs,
    } = match prepared {
        Some(p) => p,
        None => scan_prepare(files, dsos, resolution, opts)?,
    };
    // --- Scan relocations: decide which symbols need GOT slots, and reject
    // unsupported relocation types before spending time on layout.
    // The scan is parallel per file; per-file GOT demands are merged
    // sequentially so slot order is deterministic.
    //
    // Per-FILE is fine here and does not need wild's group abstraction, which
    // batches inputs until a group hits a symbol-count budget so every task
    // carries roughly equal work. That solves straggler imbalance; bald does
    // not have any. Instrumented per-file work against a perfect 16-way
    // split: this scan is 17.66 ms over 1010 files on a debug Rust link with
    // the longest file at 0.793 ms against a 1.10 ms ideal, and 9.34 ms over
    // 760 files on the mold self-link with the longest at 0.203 ms against
    // 0.58 ms. The slowest single item finishes BEFORE the ideal split time,
    // so there is nothing for balancing to recover. `expand_inputs` measures
    // the same way (max input 1.68 ms against a 1.51 ms ideal), and the write
    // phase fans out over ~60k jobs, finer still. bald's items are simply
    // numerous and small relative to the worker count, and rayon steals.
    // Indexed collect + serial unwrap; see `par_collect_ok` for why the
    // direct `Result<Vec<_>>` collect is avoided.
    let scan_context = ScanContext {
        arch: opts.arch,
        files,
        resolution,
        section_flags: sec_flags,
        global_flags: &gflags,
        has_interposable,
        pie: pic,
        shared: opts.shared,
        has_ifuncs,
    };
    let per_file_got: Vec<ScanResult> =
        par_collect_ok(files.par_iter().enumerate().map(|(file_idx, obj)| {
            scan_file(&scan_context, file_idx as u32, obj, {
                let (addr, len) = placements[file_idx];
                // SAFETY: the caller guarantees the slices stay alive for
                // the call and that any concurrent mutation touches only
                // the `offset` field (the scan reads only `out_sec`).
                unsafe { std::slice::from_raw_parts(addr as *const Placement, len) }
            })
        }))?;

    if pdbg {
        eprintln!(
            "scanpre.scan_files: {:.3} ms",
            pt0.elapsed().as_secs_f64() * 1e3
        );
    }
    Ok(ScanPre {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        global_flags: gflags,
        per_file_got,
    })
}
