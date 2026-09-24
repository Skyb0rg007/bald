use anyhow::Result;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::{Arch, STT_GNU_IFUNC, STT_OBJECT};
use bald_input_name::archive_member_is_excluded;
use bald_input_storage::par_collect_ok;
use bald_input_types::{FileId, FileRef, GlobalId};
use bald_layout_dyn_common::{quick_tag, split_symver};
use bald_layout_placement::Placement;
use bald_layout_types::GlobalSet;
use bald_reloc::scan_file;
use bald_reloc_scan::{ScanCommonInputs, ScanContext, ScanInputs, ScanResult, X86ScanOptions};
use bald_resolve_types::{Definition, Resolution};

pub struct ScanPre {
    pub exports: Vec<GlobalId>,
    pub export_node: FxHashMap<GlobalId, usize>,
    pub explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    pub global_flags: Vec<u8>,
    pub per_file_got: Vec<ScanResult>,
}

#[derive(Clone, Copy)]
pub struct ScanPrepareOptions<'a> {
    pub shared: bool,
    pub export_dynamic: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    pub dynamic_list_symbolic: bool,
    pub dynamic_data: bool,
    pub no_undefined_version: bool,
    pub bsymbolic: bald_args_elf::Bsymbolic,
    pub exclude_libs: &'a [String],
    pub excluded_lto_symbols: &'a FxHashSet<Vec<u8>>,
    pub dynamic_undefined_weak: Option<bool>,
}

#[derive(Clone, Copy)]
pub struct ScanOptions<'a> {
    pub arch: Arch,
    pub pie: bool,
    pub prepare: ScanPrepareOptions<'a>,
}

/// The resolution-dependent, section-independent half of the dynamic scan.
///
/// This deliberately contains no placement or output-section input: layout
/// can run it alongside `bin_core`, then hand the resulting dense symbol
/// flags to the live-section relocation walk once placements exist.
pub struct ScanPrepare {
    pub exports: Vec<GlobalId>,
    pub export_node: FxHashMap<GlobalId, usize>,
    pub explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    gflags: Vec<u8>,
    has_interposable: bool,
    has_ifuncs: bool,
}

pub fn scan_prepare(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    opts: ScanPrepareOptions<'_>,
) -> Result<ScanPrepare> {
    let ScanPrepareOptions {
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
        dynamic_undefined_weak,
    } = opts;
    // An executable given only a dynamic list exports exactly the symbols the
    // list names: a selective --export-dynamic.
    let list_only_exports = !shared && !export_dynamic && dynamic_list.is_some();
    // Settled once: this classification runs per global, and an
    // export-dynamic Rust executable has hundreds of thousands of them.
    let has_excluded_lto = !excluded_lto_symbols.is_empty();
    let mut exports: Vec<GlobalId> = Vec::new();
    let mut export_node: FxHashMap<GlobalId, usize> = FxHashMap::default();
    // Symbols carrying an explicit `.symver` version: gidx -> (version, default).
    // Their versym comes from this version, not the version-script node.
    let mut explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)> = FxHashMap::default();
    if shared || export_dynamic || list_only_exports {
        // Export-dynamic Rust executables can have hundreds of thousands of
        // resolved globals. Classification is independent per global and the
        // indexed parallel collect preserves resolution order, which is also
        // dynsym order. Keep ordinary export tables serial to avoid paying a
        // pool dispatch for a sub-millisecond scan.
        let exported_vis = |g: &bald_resolve_types::Global| {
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
                                    files[r.file.index()].symbols[r.sym.index()].sym_type()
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
                    let obj = &files[r.file.index()];
                    let definition_name = obj.sym_name(&obj.symbols[r.sym.index()]);
                    if definition_name != g.name && definition_name.contains(&b'@') {
                        // Lookup aliases for a default version share its
                        // definition; only the canonical spelling is exported.
                        return false;
                    }
                    // --exclude-libs: definitions pulled from the named
                    // archives are treated as hidden for export purposes.
                    // After LTO the defining file is the plugin's own object,
                    // so the file-name test cannot see where the symbol came
                    // from; the names recorded at claim time carry it across.
                    if archive_member_is_excluded(obj.name, exclude_libs)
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
                Definition::LinkerDefined
                    if bald_resolve_types::start_stop_suffix(g.name).is_some() =>
                {
                    matches!(g.visibility(), 0 | 3)
                }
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
            let classify = |(gidx, g): (usize, &bald_resolve_types::Global)| {
                if !exported_vis(g) {
                    return None;
                }
                if g.name.contains(&b'@') {
                    has_symver.store(true, Ordering::Relaxed);
                }
                Some(GlobalId::from_usize_unchecked(gidx))
            };
            exports = if bald_performance_policy::symbols::PRODUCTION
                .parallel_export_scan(resolution.globals.len())
            {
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
                        split_symver(resolution.globals[gidx.index()].name)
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
            let classify = |(gidx, g): (usize, &bald_resolve_types::Global)| {
                if !exported_vis(g) {
                    return None;
                }
                // A `.symver` name (foo@VER / foo@@VER) exports under its
                // base name; version scripts match that base too.
                let (base, symver) = split_symver(g.name);
                Some((
                    GlobalId::from_usize_unchecked(gidx),
                    vs.classify(base)?,
                    symver.map(|(version, default)| (version.to_vec(), default)),
                ))
            };
            let classified: Vec<_> = if bald_performance_policy::symbols::PRODUCTION
                .parallel_export_scan(resolution.globals.len())
            {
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
            for (gidx, version, symver) in classified {
                exports.push(gidx);
                if let bald_version_script::ExportVersion::Node(node) = version {
                    export_node.insert(gidx, node);
                }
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
                return Err(bald_error::invalid_invocation(format!(
                    "version script assigns version to undefined symbol `{}` (--no-undefined-version)",
                    String::from_utf8_lossy(name)
                )));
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
        let mut seen: FxHashSet<GlobalId> = exports.iter().copied().collect();
        let mut consider = |name: &[u8]| {
            let Some(gidx) = resolution.lookup_idx(name) else {
                return;
            };
            if !seen.insert(gidx) {
                return;
            }
            let g = &resolution.globals[gidx.index()];
            let exported_vis = match g.def {
                Definition::Section(r) => {
                    let obj = &files[r.file.index()];
                    !archive_member_is_excluded(obj.name, exclude_libs)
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
    let symbolic_all = bsymbolic != bald_args_elf::Bsymbolic::Off || dynamic_list_symbolic;
    let listed = |gidx: GlobalId, is_data: bool| {
        (dynamic_data && is_data)
            || dynamic_list
                .is_some_and(|list| list.matches(resolution.globals[gidx.index()].name, is_data))
    };
    let preemptible = if shared && (!symbolic_all || dynamic_list.is_some() || dynamic_data) {
        let classify = |&gidx: &GlobalId| {
            let (is_ifunc, is_protected) = match resolution.globals[gidx.index()].def {
                Definition::Section(r) => {
                    let s = &files[r.file.index()].symbols[r.sym.index()];
                    (
                        s.sym_type() == STT_GNU_IFUNC,
                        resolution.globals[gidx.index()].visibility() == 3,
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
            let is_data = match resolution.globals[gidx.index()].def {
                Definition::Section(r) => {
                    files[r.file.index()].symbols[r.sym.index()].sym_type() == STT_OBJECT
                }
                Definition::Common { .. } => true,
                _ => false,
            };
            if listed(gidx, is_data) {
                return true;
            }
            !symbolic_all
        };
        let indices: Vec<GlobalId> =
            if bald_performance_policy::symbols::PRODUCTION.parallel_export_filter(exports.len()) {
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
    // A weak reference nothing defines is the loader's to bind when there
    // is a loader — unless `-z nodynamic-undefined-weak` settles it to zero.
    let loader_present = shared || !dsos.is_empty();
    let dynamic_weak_undefs = loader_present && dynamic_undefined_weak != Some(false);
    let gflags =
        bald_reloc::build_global_flags(files, resolution, &preemptible, dynamic_weak_undefs);
    // A fully static link has no interposable symbol anywhere; the scan's
    // fast path skips import collection wholesale on that basis.
    let has_interposable = gflags
        .iter()
        .any(|&f| f & bald_reloc_scan::GF_INTERPOSABLE != 0);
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
    opts: ScanOptions<'_>,
    prepared: Option<ScanPrepare>,
) -> Result<ScanPre> {
    let pic = opts.pie || opts.prepare.shared;
    let ScanPrepare {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        mut gflags,
        has_interposable,
        has_ifuncs,
    } = match prepared {
        Some(p) => p,
        None => scan_prepare(files, dsos, resolution, opts.prepare)?,
    };
    // A ppc64 call to a global lands on its definition's local entry point,
    // which the definition's st_other gives; keep it in the flag byte too.
    if opts.arch == Arch::Ppc64 {
        bald_reloc_scan_ppc64::record_local_entries(files, resolution, &mut gflags);
    }
    // Scan relocations per file, then merge GOT demands in input order for
    // deterministic slot assignment. Indexed collect + serial unwrap preserves
    // diagnostic order; see `par_collect_ok`.
    let scan_context = ScanContext {
        arch: opts.arch,
        inputs: ScanInputs {
            files,
            common: ScanCommonInputs {
                resolution,
                section_flags: sec_flags,
                global_flags: &gflags,
                shared: opts.prepare.shared,
                has_ifuncs,
            },
        },
        x86: X86ScanOptions {
            has_interposable,
            pie: pic,
        },
    };
    let per_file_got: Vec<ScanResult> =
        par_collect_ok(files.par_iter().enumerate().map(|(file_idx, obj)| {
            scan_file(
                &scan_context,
                FileId::from_usize_unchecked(file_idx),
                obj,
                {
                    let (addr, len) = placements[file_idx];
                    // SAFETY: the caller guarantees the slices stay alive for
                    // the call and that any concurrent mutation touches only
                    // the `offset` field (the scan reads only `out_sec`).
                    unsafe { std::slice::from_raw_parts(addr as *const Placement, len) }
                },
            )
        }))?;

    Ok(ScanPre {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        global_flags: gflags,
        per_file_got,
    })
}
