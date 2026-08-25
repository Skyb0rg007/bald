//! Layout phase 2: the dynamic shape of the output. Classifies exports and
//! preemptibility, runs the relocation scan, merges GOT/IPLT demands,
//! builds DynInfo (dynsym, versioning, PLT, COPY relocations), counts every
//! dynamic relocation, and sizes the synthetic sections.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf::*;
use bald_input::FileRef;
use bald_layout_types::*;
pub use bald_reloc::relr_addresses;
use bald_reloc::{
    ScanContext, ScanResult, base_relative_target_cached, interposable_gidx, scan_file,
};
use bald_resolve::{Definition, Resolution};

/// O(1) name tag for the auto-export Bloom prescreen: length plus the
/// boundary bytes, mixed with one multiply. Deliberately NOT a full-name
/// hash — avoiding that scan for the ~99% of DSO names that cannot match
/// a regular definition is the whole point.
#[inline]
fn quick_tag(name: &[u8]) -> u64 {
    let n = name.len();
    let (a, b) = if n >= 8 {
        (
            u64::from_le_bytes(name[..8].try_into().unwrap()),
            u64::from_le_bytes(name[n - 8..].try_into().unwrap()),
        )
    } else {
        let mut buf = [0u8; 8];
        buf[..n].copy_from_slice(name);
        (u64::from_le_bytes(buf), 0)
    };
    (a ^ b.rotate_left(32) ^ n as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// Split a possibly-versioned symbol name produced by `.symver`. GNU as
/// encodes the version directly in the name: `foo@VER` is a non-default
/// binding (matched only by an explicit version request), `foo@@VER` is the
/// default (what an unversioned reference binds to). Returns the base name and,
/// when versioned, `(version, is_default)`. The base name is what goes in
/// .dynsym / .gnu.hash and what a version-script pattern matches; the version
/// drives the .gnu.version (versym) index.
fn split_symver(name: &[u8]) -> (&[u8], Option<(&[u8], bool)>) {
    match name.iter().position(|&b| b == b'@') {
        Some(at) => {
            let base = &name[..at];
            let rest = &name[at + 1..];
            match rest.split_first() {
                Some((b'@', ver)) => (base, Some((ver, true))),
                _ => (base, Some((rest, false))),
            }
        }
        None => (name, None),
    }
}

/// DSO parsing indexes a versioned definition twice: once by its base name
/// (when it is the default version) and once by a synthetic `base@version`
/// lookup key for explicit requests. The latter is not an ELF symbol alias
/// and must never become an extra copy-relocation export.
fn is_version_lookup_key(name: &[u8], version: Option<&[u8]>) -> bool {
    version.is_some_and(|version| {
        name.len() > version.len()
            && name[name.len() - version.len() - 1] == b'@'
            && name[name.len() - version.len()..] == *version
    })
}

/// Compute the requested loader-visible name hashes while `name` is hot.
#[inline]
fn dynamic_symbol_hashes(name: &[u8], style: bald_args::HashStyle) -> (u32, u32) {
    match style {
        bald_args::HashStyle::Sysv => (elf_hash(name), 0),
        bald_args::HashStyle::Gnu => (0, gnu_hash(name)),
        bald_args::HashStyle::Both => {
            let mut elf: u32 = 0;
            let mut gnu: u32 = 5381;
            for &b in name {
                elf = (elf << 4).wrapping_add(b as u32);
                let high = elf & 0xf000_0000;
                elf ^= high >> 24;
                elf &= !high;
                gnu = gnu.wrapping_mul(33).wrapping_add(b as u32);
            }
            (elf, gnu)
        }
    }
}

/// Everything phase 2 decides.
pub struct DynShape {
    pub got: GotTable,
    pub iplt: IpltTable,
    /// Per file: (section, relocation index) of every abs64 site in the
    /// scanned sections — the write-phase dynamic-relocation emitters walk
    /// this instead of re-streaming every relocation.
    pub abs64_sites: Vec<Vec<(u32, u32)>>,
    pub global_flags: Vec<u8>,
    pub dyn_info: Option<DynInfo>,
    pub iplt_sec: Option<u32>,
    pub igot_sec: Option<u32>,
    pub rela_iplt_sec: Option<u32>,
    pub eh: EhFrames,
    pub eh_sec: Option<u32>,
    pub eh_hdr_sec: Option<u32>,
    pub got_sec: Option<u32>,
}

/// Everything the relocation scan produces, computed WITHOUT touching the
/// parts of the layout that finish_bin still mutates: it reads only each
/// placement's `out_sec` (finish_bin's ctor re-sort writes `offset`) and a
/// flags snapshot taken before finish_bin appends output sections. That
/// disjointness is what lets bald-layout run this scan CONCURRENTLY with
/// binning's serial tail (COMDAT-merge dedup, common allocation, ctor
/// sort) instead of after it.
pub struct ScanPre {
    exports: Vec<u32>,
    export_node: FxHashMap<u32, usize>,
    explicit_ver: FxHashMap<u32, (Vec<u8>, bool)>,
    preemptible: GlobalSet,
    global_flags: Vec<u8>,
    per_file_got: Vec<ScanResult>,
}

/// The resolution-dependent, section-independent half of the dynamic scan.
///
/// This deliberately contains no placement or output-section input: layout
/// can run it alongside `bin_core`, then hand the resulting dense symbol
/// flags to the live-section relocation walk once placements exist.
pub struct ScanPrepare {
    exports: Vec<u32>,
    export_node: FxHashMap<u32, usize>,
    explicit_ver: FxHashMap<u32, (Vec<u8>, bool)>,
    preemptible: GlobalSet,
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
                    list.matches(g.name, matches!(g.def, Definition::Common { .. }) || {
                        match g.def {
                            Definition::Section(r) => {
                                files[r.file as usize].symbols[r.sym as usize].sym_type()
                                    == STT_OBJECT
                            }
                            _ => false,
                        }
                    })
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
    let symbolic_all = bsymbolic != bald_args::Bsymbolic::Off || dynamic_list_symbolic;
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
        bald_input::par_collect_ok(files.par_iter().enumerate().map(|(file_idx, obj)| {
            scan_file(
                &scan_context,
                file_idx as u32,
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

/// Mark an explicitly retained DSO and the explicitly supplied libraries in
/// its immediate DT_NEEDED list. GNU ld uses that one-hop set to decide whether
/// a repeated --as-needed input needs a direct dependency; it does not recurse
/// through the runtime loader's full dependency closure.
fn mark_available_dsos(
    dsos: &[bald_dynamic::SharedObject],
    identities: &[u32],
    start: usize,
    available: &mut FxHashSet<u32>,
) -> Vec<u32> {
    let mut added = Vec::new();
    if available.insert(identities[start]) {
        added.push(identities[start]);
    }
    // Scan even when `start` was already available as somebody else's
    // dependency. Encountering it explicitly now — whether it stays indirect
    // or becomes direct — exposes its immediate dependencies to subsequent
    // --as-needed decisions.
    for reference in &dsos[start].refs {
        if reference.kind != bald_dynamic::DsoRefKind::Needed {
            continue;
        }
        if let Some(provider) = dsos
            .iter()
            .position(|dso| dso.soname.as_bytes() == reference.name)
            && available.insert(identities[provider])
        {
            added.push(identities[provider]);
        }
    }
    added
}

pub fn build_dynamic_shape(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &mut OutSecs,
    placements: &[&'static mut [Placement]],
    opts: &Options,
    pre: Option<ScanPre>,
) -> Result<DynShape> {
    // Out-of-band `.relr.dyn` size hint (see `bald_layout::compute`): 0 on
    // pass 1, exact encoded byte size on pass 2.
    let relr_hint = opts.relr_hint.load(std::sync::atomic::Ordering::Relaxed);
    let Options {
        interp,
        pie,
        relro,
        now,
        pack_relative_relocs,
        hash_style,
        shared,
        soname,
        rpath,
        ref audit,
        ref depaudit,
        filter,
        auxiliary,
        version_script,
        dynamic_list,
        output_basename,
        bsymbolic,
        init,
        fini,
        ..
    } = *opts;
    let pic = pie || shared;
    // RELR needs the loader to support DT_RELR. glibc gates this behind a
    // versioned dependency GLIBC_ABI_DT_RELR: a dynamic exe or shared lib
    // MUST carry a verneed for it (so an old loader refuses rather than
    // mis-loads); a static-pie self-relocates with no loader check. If a
    // marker is required but no linked DSO provides it, RELR is unsafe and
    // we fall back to .rela.dyn.
    let relr_needs_marker = pack_relative_relocs && pic && (shared || !dsos.is_empty());
    let relr_provider: Option<u32> = if relr_needs_marker {
        dsos.iter()
            .position(|d| d.provides_relr_ver)
            .map(|i| i as u32)
    } else {
        None
    };
    // RELR is safe to emit when: requested + PIC, and either no marker is
    // needed (static-pie) or a provider was found.
    let relr_ok = pack_relative_relocs && pic && (!relr_needs_marker || relr_provider.is_some());
    let sdbg = std::env::var_os("BALD_LAYOUT_STATS").is_some();
    let mut st0 = std::time::Instant::now();
    let mut smark = |what: &str| {
        if sdbg {
            let now = std::time::Instant::now();
            eprintln!("shape.{what}: {:.3} ms", (now - st0).as_secs_f64() * 1e3);
            st0 = now;
        }
    };
    // --- Exported defined globals: every shared library exports its defined,
    // default-visibility globals; an executable does the same only under
    // -E/--export-dynamic (so a dlopen'd plugin or a DSO can bind back to
    // the main program). A --version-script further filters this set (its
    // `local:` patterns hide symbols) and versions what remains.
    let pre = match pre {
        Some(p) => p,
        None => {
            let views: Vec<(usize, usize)> = placements
                .iter()
                .map(|p| (p.as_ptr() as usize, p.len()))
                .collect();
            let flags: Vec<u64> = outsecs.iter().map(|s| s.flags).collect();
            scan_pre(files, dsos, resolution, &views, &flags, opts, None)?
        }
    };
    let ScanPre {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        mut global_flags,
        per_file_got,
    } = pre;
    smark("exports+preempt+scan");
    let mut got = GotTable::new(opts.arch);
    let mut iplt = IpltTable::default();
    // Per-import reference flags: (direct, got, tls, plt_call, abs_ref).
    #[derive(Default, Clone, Copy)]
    struct RefFlags {
        direct: bool,
        got: bool,
        tls: bool,
        plt_call: bool,
        abs_ref: bool,
    }
    let mut import_flags: FxHashMap<u32, RefFlags> = FxHashMap::default();
    let mut import_order: Vec<u32> = Vec::new();
    // Per-file abs64 relocation sites, kept for the RELATIVE/symbolic count
    // below and handed to the writer via the layout — the scan already
    // streamed every relocation to find these, so nobody walks the full
    // relocation set for them again.
    let mut abs64_sites: Vec<Vec<(u32, u32)>> = Vec::with_capacity(files.len());
    for (keys, itargets, imports, abs64) in per_file_got {
        abs64_sites.push(abs64);
        for key in keys {
            got.add(key);
        }
        for t in itargets {
            iplt.add(t);
        }
        for (gidx, kind) in imports {
            let e = import_flags.entry(gidx).or_insert_with(|| {
                import_order.push(gidx);
                RefFlags::default()
            });
            match kind {
                ImportKind::Direct => e.direct = true,
                ImportKind::Got => e.got = true,
                ImportKind::Tls => e.tls = true,
                ImportKind::PltCall => e.plt_call = true,
                ImportKind::AbsRef => e.abs_ref = true,
            }
        }
    }
    // A strong undefined symbol-table entry can retain an as-needed provider
    // even when no relocation names it. Keep those naked imports separate:
    // unlike relocation-backed imports, GNU omits one from an executable when
    // no loaded DSO defines or references it; shared outputs publish all.
    let naked_dynamic_imports: Vec<u32> = resolution
        .strong_dynamic_references
        .iter()
        .copied()
        .filter(|gidx| !import_flags.contains_key(gidx))
        .collect();
    smark("scan-fold");

    // --- Classify imports: functions get canonical PLT entries; data with
    // direct references gets COPY relocations; GOT-only references get
    // GLOB_DAT slots the dynamic loader fills.
    // Dynamic machinery exists for shared libraries, executables linked
    // against DSOs, and static PIE (which needs .dynamic + RELATIVE records
    // for its self-relocating startup, but no interpreter).
    // A script that discards `.dynamic` is saying this image has no dynamic
    // apparatus — the kernel's boot decompressor does exactly that, links
    // `-pie --no-dynamic-linker` and is then turned into a flat binary. ld
    // honours it because its own `.dynamic` goes through the same section
    // matching; here the sections are synthesised, so the question is asked
    // outright.
    let dynamic_discarded = opts.script.is_some_and(|sc| {
        sc.insert().is_none()
            && sc.place("", b".dynamic", SHF_ALLOC | SHF_WRITE)
                == Some(bald_script::Place::Discard)
    });
    let mut dyn_info = if (!shared && !pie && dsos.is_empty()) || dynamic_discarded {
        None
    } else {
        // DT_NEEDED is positional. Merge strong regular-object imports and
        // definitions into the DSO occurrence walk at their original input
        // positions (a weak reference alone does not retain a DSO). Once
        // retained, a DSO's own strong undefined names can retain a later
        // provider; a regular definition can satisfy that demand only after
        // the definition is encountered. This is deliberately separate from
        // global symbol binding: resolution still chooses the process-wide
        // definition, while this pass decides only which explicit libraries
        // the loader must map.
        #[derive(Default)]
        struct Demand {
            regular: bool,
            // A naked strong UND symbol retains a provider but, unlike a
            // relocation-backed import, GNU permits it to remain unresolved.
            regular_diagnostic: bool,
            dso: bool,
            // A tentative COMMON definition prefers a later real DSO
            // definition, but remains a valid fallback if none appears.
            // It therefore retains providers without producing an undefined
            // diagnostic at the end of the walk.
            common: bool,
        }
        let mut used_dsos: FxHashSet<u32> = FxHashSet::default();
        let mut available_dsos: FxHashSet<u32> = FxHashSet::default();
        // The same library may occur more than once on the command line,
        // possibly under different --as-needed modes. GNU treats occurrences
        // with the same SONAME as one dependency identity: a later occurrence
        // can retain or activate an earlier one, and DT_NEEDED is emitted at
        // most once. Keep positional indices for retention, but canonicalize
        // availability and output de-duplication by SONAME.
        let mut identity_by_soname: FxHashMap<&str, u32> = FxHashMap::default();
        let dso_identities: Vec<u32> = dsos
            .iter()
            .enumerate()
            .map(|(i, dso)| {
                *identity_by_soname
                    .entry(dso.soname.as_str())
                    .or_insert(i as u32)
            })
            .collect();
        #[derive(Clone, Copy)]
        enum RegularEvent {
            Demand(&'static [u8], bool),
            Definition(&'static [u8]),
            CommonDefinition(&'static [u8]),
        }
        let mut unresolved: FxHashMap<&'static [u8], Demand> = FxHashMap::default();
        let mut available_regular_defs: FxHashSet<&'static [u8]> = FxHashSet::default();
        let mut regular_events: Vec<(usize, RegularEvent)> = Vec::new();
        let mut scheduled_definitions: FxHashSet<u32> = FxHashSet::default();
        let mut definition_events: std::collections::BinaryHeap<
            std::cmp::Reverse<(usize, u32)>,
        > = std::collections::BinaryHeap::new();
        for &gidx in &import_order {
            let g = &resolution.globals[gidx as usize];
            if let Definition::Dynamic {
                dso, weak: false, ..
            } = g.def
                && dso != bald_resolve::NO_DSO
            {
                if opts.positional_input_order {
                    let position = match g.strong_reference() {
                        Some(bald_resolve::StrongReference::File(file)) => opts
                            .file_input_indices
                            .get(file as usize)
                            .copied()
                            .unwrap_or(0),
                        // -u is global rather than tied to an input operand,
                        // including when the first operand itself is a DSO.
                        Some(bald_resolve::StrongReference::Forced) | None => {
                            let demand = unresolved.entry(g.name).or_default();
                            demand.regular = true;
                            demand.regular_diagnostic = true;
                            continue;
                        }
                    };
                    let flags = import_flags[&gidx];
                    let diagnostic = flags.direct
                        || flags.got
                        || flags.tls
                        || flags.plt_call
                        || flags.abs_ref;
                    regular_events.push((position, RegularEvent::Demand(g.name, diagnostic)));
                } else {
                    unresolved.entry(g.name).or_default().regular = true;
                }
            }
        }
        for &gidx in &naked_dynamic_imports {
            let g = &resolution.globals[gidx as usize];
            let Definition::Dynamic { dso, .. } = g.def else {
                continue;
            };
            if dso == bald_resolve::NO_DSO {
                continue;
            }
            if opts.positional_input_order {
                let Some(bald_resolve::StrongReference::File(file)) = g.strong_reference() else {
                    continue;
                };
                regular_events.push((
                    opts.file_input_indices
                        .get(file as usize)
                        .copied()
                        .unwrap_or(0),
                    RegularEvent::Demand(g.name, false),
                ));
            } else {
                unresolved.entry(g.name).or_default().regular = true;
            }
        }

        if opts.positional_input_order
            && (resolution.has_common || !resolution.positional_history.is_empty())
        {
            // Final global resolution deliberately forgets definitions and
            // references displaced by a later winner. --as-needed cannot: a
            // provider is judged between those input positions. Keep the
            // normal lazy Section path below, and prebuild events only for
            // the sparse names whose resolution history is non-trivial.
            let mut historical_globals: FxHashSet<u32> = FxHashSet::default();
            let mut prior_common_globals: FxHashSet<u32> = FxHashSet::default();
            let mut after_ref = Vec::new();
            for &history in &resolution.positional_history {
                match history {
                    bald_resolve::PositionalHistory::Demand { global, file } => {
                        after_ref.push((global, file));
                    }
                    bald_resolve::PositionalHistory::WeakDefinition { global, .. } => {
                        historical_globals.insert(global);
                    }
                    bald_resolve::PositionalHistory::CommonDefinition { global } => {
                        historical_globals.insert(global);
                        prior_common_globals.insert(global);
                    }
                }
            }
            let mut relevant_globals: FxHashSet<u32> = FxHashSet::default();
            let mut common_globals: FxHashSet<u32> = FxHashSet::default();

            // Earlier weak/COMMON definitions matter when the name is either
            // imported strongly by a DSO or offered by an explicit DSO.
            // Final COMMON has the same two relevance tests.
            if resolution.has_common || !historical_globals.is_empty() {
                let mut consider = |name| {
                    let Some(gidx) = resolution.lookup_idx(name) else {
                        return;
                    };
                    let final_common = matches!(
                        resolution.globals[gidx as usize].def,
                        Definition::Common { .. }
                    );
                    if final_common || historical_globals.contains(&gidx) {
                        relevant_globals.insert(gidx);
                    }
                    if final_common || prior_common_globals.contains(&gidx) {
                        common_globals.insert(gidx);
                    }
                };
                for dso in dsos {
                    for reference in &dso.refs {
                        if reference.kind == bald_dynamic::DsoRefKind::Strong {
                            consider(reference.name);
                        }
                    }
                    for name in dso.defs.keys() {
                        consider(name);
                    }
                }
            }

            // A strong object reference followed by a regular definition is
            // common enough that its sparse list can still be sizeable. Find
            // only the names also defined by a DSO, choosing the smaller side
            // of the intersection to avoid an unconditional all-DSO scan.
            let dso_definition_count: usize = dsos.iter().map(|dso| dso.defs.len()).sum();
            if after_ref.len().saturating_mul(dsos.len()) <= dso_definition_count {
                for &(gidx, _) in &after_ref {
                    let name = resolution.globals[gidx as usize].name;
                    if dsos.iter().any(|dso| dso.defs.contains_key(name)) {
                        relevant_globals.insert(gidx);
                    }
                }
            } else if !after_ref.is_empty() {
                // Histories can contain hundreds of thousands of displaced
                // demands. Mark their already-dense global indices directly;
                // hashing every full symbol name here made large archive
                // links spend tens of milliseconds building a temporary map.
                let mut in_after_ref = vec![false; resolution.globals.len()];
                for &(gidx, _) in &after_ref {
                    in_after_ref[gidx as usize] = true;
                }
                for dso in dsos {
                    for &name in dso.defs.keys() {
                        if let Some(gidx) = resolution.lookup_idx(name)
                            && in_after_ref[gidx as usize]
                        {
                            relevant_globals.insert(gidx);
                        }
                    }
                }
            }
            if !relevant_globals.is_empty() {
                for &(gidx, file) in &after_ref {
                    if !relevant_globals.contains(&gidx) {
                        continue;
                    }
                    historical_globals.insert(gidx);
                    let g = &resolution.globals[gidx as usize];
                    regular_events.push((
                        opts.file_input_indices
                            .get(file as usize)
                            .copied()
                            .unwrap_or(0),
                        RegularEvent::Demand(g.name, false),
                    ));
                }
            }
            if !relevant_globals.is_empty() {
                for &history in &resolution.positional_history {
                    if let bald_resolve::PositionalHistory::WeakDefinition { global, file } = history
                        && relevant_globals.contains(&global)
                    {
                        regular_events.push((
                            opts.file_input_indices
                                .get(file as usize)
                                .copied()
                                .unwrap_or(0),
                            RegularEvent::Definition(resolution.globals[global as usize].name),
                        ));
                    }
                }
            }

            // COMMON does not retain a source SymRef. Recover the first
            // definition position only for relevant final or displaced
            // COMMON names, then represent it directly in the event stream.
            if !common_globals.is_empty() {
                let mut positioned_common: FxHashSet<u32> = FxHashSet::default();
                for (file, globals) in resolution.file_globals.iter().enumerate() {
                    let obj = files[file];
                    for (local, &gidx) in globals.iter().enumerate() {
                        if positioned_common.contains(&gidx)
                            || !common_globals.contains(&gidx)
                            || !obj.symbols[obj.first_global + local].is_common()
                        {
                            continue;
                        }
                        positioned_common.insert(gidx);
                        regular_events.push((
                            opts.file_input_indices.get(file).copied().unwrap_or(0),
                            RegularEvent::CommonDefinition(
                                resolution.globals[gidx as usize].name,
                            ),
                        ));
                    }
                }
            }

            // A final Section definition must close any earlier regular or
            // COMMON demand at its own position. Prebuilding it also prevents
            // the lazy DSO-reference path from scheduling a duplicate.
            for gidx in historical_globals {
                if !relevant_globals.contains(&gidx) {
                    continue;
                }
                let g = &resolution.globals[gidx as usize];
                if let Definition::Section(definition) = g.def {
                    scheduled_definitions.insert(gidx);
                    regular_events.push((
                        opts.file_input_indices
                            .get(definition.file as usize)
                            .copied()
                            .unwrap_or(0),
                        RegularEvent::Definition(g.name),
                    ));
                }
            }
        } else if !opts.positional_input_order && resolution.has_common {
            // LTO plugin output cannot currently be placed at its original IR
            // operand position. Preserve the conservative global-order
            // fallback, including COMMON's preference for a DSO definition.
            for dso in dsos {
                for name in dso.defs.keys() {
                    if resolution
                        .lookup(name)
                        .is_some_and(|g| matches!(g.def, Definition::Common { .. }))
                    {
                        unresolved.entry(name).or_default().common = true;
                        available_regular_defs.insert(name);
                    }
                }
            }
        }
        regular_events.sort_unstable_by_key(|event| event.0);
        let add_regular = |name,
                           diagnostic,
                           used: &FxHashSet<u32>,
                           demands: &mut FxHashMap<&'static [u8], Demand>| {
            let already_direct = used
                .iter()
                .any(|provider| dsos[*provider as usize].defs.contains_key(name));
            if !already_direct {
                let demand = demands.entry(name).or_default();
                demand.regular = true;
                demand.regular_diagnostic |= diagnostic;
            }
        };
        let apply_regular_event =
            |event,
             used: &FxHashSet<u32>,
             available_defs: &mut FxHashSet<&'static [u8]>,
             demands: &mut FxHashMap<&'static [u8], Demand>| {
                match event {
                    RegularEvent::Demand(name, diagnostic) => {
                        add_regular(name, diagnostic, used, demands)
                    }
                    RegularEvent::Definition(name) => {
                        available_defs.insert(name);
                        if let Some(demand) = demands.get_mut(name) {
                            demand.regular = false;
                            demand.regular_diagnostic = false;
                            demand.dso = false;
                            demand.common = false;
                            if !demand.regular && !demand.dso && !demand.common {
                                demands.remove(name);
                            }
                        }
                    }
                    RegularEvent::CommonDefinition(name) => {
                        available_defs.insert(name);
                        let already_direct = used
                            .iter()
                            .any(|provider| dsos[*provider as usize].defs.contains_key(name));
                        let demand = demands.entry(name).or_default();
                        demand.regular = false;
                        demand.regular_diagnostic = false;
                        demand.dso = false;
                        demand.common = !already_direct;
                        if !demand.regular && !demand.dso && !demand.common {
                            demands.remove(name);
                        }
                    }
                }
            };
        let apply_definitions_before =
            |before: usize,
             events: &mut std::collections::BinaryHeap<std::cmp::Reverse<(usize, u32)>>,
             used: &FxHashSet<u32>,
             available_defs: &mut FxHashSet<&'static [u8]>,
             demands: &mut FxHashMap<&'static [u8], Demand>| {
                while events
                    .peek()
                    .is_some_and(|std::cmp::Reverse((position, _))| *position < before)
                {
                    let std::cmp::Reverse((_, gidx)) = events.pop().unwrap();
                    let g = &resolution.globals[gidx as usize];
                    let event = if matches!(g.def, Definition::Common { .. }) {
                        RegularEvent::CommonDefinition(g.name)
                    } else {
                        RegularEvent::Definition(g.name)
                    };
                    apply_regular_event(event, used, available_defs, demands);
                }
            };
        let mut next_regular = 0usize;
        for (i, dso) in dsos.iter().enumerate() {
            let dso_position = opts
                .dso_input_indices
                .get(i)
                .copied()
                .unwrap_or(usize::MAX);
            if opts.positional_input_order {
                while next_regular < regular_events.len()
                    && regular_events[next_regular].0 < dso_position
                {
                    apply_regular_event(
                        regular_events[next_regular].1,
                        &used_dsos,
                        &mut available_regular_defs,
                        &mut unresolved,
                    );
                    next_regular += 1;
                }
                apply_definitions_before(
                    dso_position,
                    &mut definition_events,
                    &used_dsos,
                    &mut available_regular_defs,
                    &mut unresolved,
                );
            }
            let already_available = available_dsos.contains(&dso_identities[i]);
            // Availability is applied when a direct DSO is retained or an
            // already-available explicit DSO is encountered. Both operations
            // clear every DSO-only demand they satisfy, so anything left in
            // this map really does require a direct provider. Regular demands
            // deliberately survive availability until their provider becomes
            // direct.
            let demanded_directly = unresolved.keys().any(|name| dso.defs.contains_key(*name));
            let keep = !dso.as_needed || demanded_directly;
            if !keep {
                // An explicitly repeated DSO that is already an immediate
                // dependency stays indirect, but encountering it activates
                // its own immediate dependencies for later positional
                // decisions. Inputs that appeared before becoming available
                // are not revisited, matching GNU ld.
                if already_available {
                    let added = mark_available_dsos(dsos, &dso_identities, i, &mut available_dsos);
                    // A newly reachable dependency can satisfy demands from
                    // retained DSOs, including demands recorded before the
                    // dependency path itself became reachable. Keep regular
                    // object demands: those intentionally promote an
                    // indirect dependency to a direct DT_NEEDED entry.
                    unresolved.retain(|name, demand| {
                        if added
                            .iter()
                            .any(|provider| dsos[*provider as usize].defs.contains_key(*name))
                        {
                            demand.dso = false;
                        }
                        demand.regular || demand.dso || demand.common
                    });
                }
                continue;
            }
            used_dsos.insert(i as u32);
            let added = mark_available_dsos(dsos, &dso_identities, i, &mut available_dsos);
            unresolved.retain(|name, demand| {
                // The direct DSO satisfies both regular and DSO demands. Its
                // newly reachable dependencies satisfy only DSO demands;
                // regular demands must still produce a direct dependency.
                if dso.defs.contains_key(*name) {
                    return false;
                }
                if added
                    .iter()
                    .any(|provider| dsos[*provider as usize].defs.contains_key(*name))
                {
                    demand.dso = false;
                }
                demand.regular || demand.dso || demand.common
            });

            // A dependency not supplied explicitly on this command line may
            // satisfy strong imports at runtime. Bald deliberately does not
            // chase the loader's search path and parse that transitive DSO,
            // so absence from `available_dsos` is not evidence of an error in
            // this case. Explicit dependencies are modelled exactly by the
            // positional availability set above.
            let has_unseen_dependency = dso.refs.iter().any(|candidate| {
                candidate.kind == bald_dynamic::DsoRefKind::Needed
                    && !dsos
                        .iter()
                        .any(|provider| provider.soname.as_bytes() == candidate.name)
            });
            for reference in &dso.refs {
                if reference.kind != bald_dynamic::DsoRefKind::Strong {
                    continue;
                }
                // A definition in the output itself, or in an already-kept
                // DSO, satisfies this import without retaining another DSO.
                let regular = if opts.positional_input_order {
                    if let Some(gidx) = resolution.lookup_idx(reference.name) {
                        let g = &resolution.globals[gidx as usize];
                        match g.def {
                            Definition::Section(r) => {
                                if available_regular_defs.contains(reference.name) {
                                    true
                                } else {
                                    let position = opts
                                        .file_input_indices
                                        .get(r.file as usize)
                                        .copied()
                                        .unwrap_or(0);
                                    if position < dso_position {
                                        available_regular_defs.insert(g.name);
                                        true
                                    } else {
                                        if scheduled_definitions.insert(gidx) {
                                            definition_events
                                                .push(std::cmp::Reverse((position, gidx)));
                                        }
                                        false
                                    }
                                }
                            }
                            // Its prebuilt event supplies both availability
                            // and the optional preference for a real provider.
                            Definition::Common { .. } => {
                                available_regular_defs.contains(reference.name)
                            }
                            Definition::LinkerDefined | Definition::Absolute(_) => true,
                            _ => false,
                        }
                    } else {
                        false
                    }
                } else {
                    resolution.lookup(reference.name).is_some_and(|g| {
                        matches!(
                            g.def,
                            Definition::Section(_)
                                | Definition::Common { .. }
                                | Definition::LinkerDefined
                                | Definition::Absolute(_)
                        )
                    })
                };
                let available_dso = available_dsos
                    .iter()
                    .any(|provider| dsos[*provider as usize].defs.contains_key(reference.name));
                if !regular && !available_dso && !has_unseen_dependency {
                    unresolved.entry(reference.name).or_default().dso = true;
                }
            }
        }
        while next_regular < regular_events.len() {
            apply_regular_event(
                regular_events[next_regular].1,
                &used_dsos,
                &mut available_regular_defs,
                &mut unresolved,
            );
            next_regular += 1;
        }
        apply_definitions_before(
            usize::MAX,
            &mut definition_events,
            &used_dsos,
            &mut available_regular_defs,
            &mut unresolved,
        );
        // A naked strong UND in the executable is enough for GNU ld to stop
        // diagnosing the same strong UND from a retained DSO, even under
        // -z defs / --unresolved-symbols=report-all. Keep the DSO demand live
        // throughout the positional walk so it can still retain a provider
        // encountered before the naked declaration; only forgive a demand
        // which remains at the end. Relocation-backed regular imports are not
        // in `naked_dynamic_imports` and retain their normal diagnostics.
        for &gidx in &naked_dynamic_imports {
            let name = resolution.globals[gidx as usize].name;
            if let Some(demand) = unresolved.get_mut(name) {
                demand.dso = false;
            }
        }
        let report_regular = opts.no_undefined
            || match opts.unresolved {
                bald_args::Unresolved::Default => !shared,
                bald_args::Unresolved::IgnoreAll
                | bald_args::Unresolved::IgnoreInObjectFiles => false,
                bald_args::Unresolved::ReportAll
                | bald_args::Unresolved::IgnoreInSharedLibs => true,
            };
        let report_dso = !opts.allow_shlib_undefined && match opts.unresolved {
            bald_args::Unresolved::Default => !shared,
            bald_args::Unresolved::IgnoreAll
            | bald_args::Unresolved::IgnoreInSharedLibs => false,
            bald_args::Unresolved::ReportAll
            | bald_args::Unresolved::IgnoreInObjectFiles => true,
        };
        let mut missing: Vec<_> = unresolved
            .iter()
            .filter_map(|(name, demand)| {
                let regular_bound_indirectly = demand.regular
                    && !demand.regular_diagnostic
                    && available_dsos
                        .iter()
                        .any(|provider| dsos[*provider as usize].defs.contains_key(*name));
                let common_bound_indirectly = demand.common
                    && available_dsos
                        .iter()
                        .any(|provider| dsos[*provider as usize].defs.contains_key(*name));
                ((demand.regular && demand.regular_diagnostic && report_regular)
                    || (demand.dso && report_dso)
                    || (regular_bound_indirectly && report_dso)
                    || (common_bound_indirectly && report_dso))
                    .then_some(*name)
            })
            .collect();
        if !missing.is_empty() {
            missing.sort_unstable();
            bail!(
                "undefined reference to `{}'",
                String::from_utf8_lossy(missing[0])
            );
        }

        // A shared library publishes all of its strong undefined entries: its
        // loader is supplied only later, by whatever maps it. An executable's
        // naked strong UND becomes a real dynamic import only if a DSO in its
        // runtime closure defines OR references the name. The latter matters
        // for a retained weak-UND observer after the resolver's first defining
        // DSO was dropped: GNU still publishes the executable's GLOBAL/UND so
        // the loader can place it in the process-wide lookup scope. Follow
        // explicit DT_NEEDED edges recursively here; positional availability
        // above is deliberately only one hop and answers a different question.
        // Build the loader's breadth-first lookup scope in DT_NEEDED order for
        // naked-name participation. Keep the direct prefix separately below:
        // GNU takes output symbol metadata only from direct dependencies, not
        // from their transitive closure.
        let mut loaded_identities: FxHashSet<u32> = FxHashSet::default();
        let mut retained_dsos = Vec::new();
        let mut loaded_dsos = Vec::new();
        let mut pending_dsos = std::collections::VecDeque::new();
        for i in 0..dsos.len() {
            let identity = dso_identities[i];
            if used_dsos.contains(&(i as u32))
                && !retained_dsos
                    .iter()
                    .any(|&retained| dso_identities[retained as usize] == identity)
            {
                retained_dsos.push(i as u32);
                pending_dsos.push_back(i as u32);
            }
        }
        while let Some(index) = pending_dsos.pop_front() {
            let identity = dso_identities[index as usize];
            if !loaded_identities.insert(identity) {
                continue;
            }
            loaded_dsos.push(index);
            for reference in &dsos[index as usize].refs {
                if reference.kind != bald_dynamic::DsoRefKind::Needed {
                    continue;
                }
                if let Some(provider) = dsos
                    .iter()
                    .position(|dso| dso.soname.as_bytes() == reference.name)
                {
                    pending_dsos.push_back(provider as u32);
                }
            }
        }
        let participating_naked: Vec<u32> = if shared {
            naked_dynamic_imports.clone()
        } else if naked_dynamic_imports.is_empty() {
            Vec::new()
        } else {
            naked_dynamic_imports
                .iter()
                .copied()
                .filter(|&gidx| {
                    let name = resolution.globals[gidx as usize].name;
                    loaded_dsos.iter().any(|loaded| {
                        let dso = &dsos[*loaded as usize];
                        dso.defs.contains_key(name)
                            || dso.refs.iter().any(|reference| {
                                reference.kind != bald_dynamic::DsoRefKind::Needed
                                    && reference.name == name
                            })
                    })
                })
                .collect()
        };
        #[derive(Clone, Copy, PartialEq, Eq)]
        struct EffectiveDynamic {
            dso: u32,
            sym_type: u8,
            size: u64,
        }
        // Global resolution sees every DSO before positional --as-needed
        // selection and therefore records the first definition on the link
        // line. Rebind sparse import metadata to the retained direct
        // dependencies before deciding PLT versus COPY. GNU takes type from
        // their first definition, then their first typed undefined
        // declaration, and finally from the regular object; transitive DSOs
        // make a naked name participate but do not contribute its metadata.
        let mut effective_dynamic: FxHashMap<u32, EffectiveDynamic> = FxHashMap::default();
        for &gidx in import_order.iter().chain(&naked_dynamic_imports) {
            if effective_dynamic.contains_key(&gidx) {
                continue;
            }
            let g = &resolution.globals[gidx as usize];
            if !matches!(
                g.def,
                Definition::Dynamic { .. }
                    | Definition::WeakUndef
                    | Definition::DeferredUndef
            ) {
                continue;
            }
            let original = match g.def {
                Definition::Dynamic {
                    dso,
                    sym_type,
                    size,
                    ..
                } => EffectiveDynamic {
                    dso,
                    sym_type,
                    size,
                },
                Definition::WeakUndef | Definition::DeferredUndef => EffectiveDynamic {
                    dso: bald_resolve::NO_DSO,
                    sym_type: g.unresolved_type(),
                    size: 0,
                },
                _ => unreachable!(),
            };
            let definition = retained_dsos.iter().find_map(|&index| {
                dsos[index as usize]
                    .defs
                    .get(g.name)
                    .map(|symbol| (index, *symbol))
            });
            let metadata = if let Some((dso, symbol)) = definition {
                EffectiveDynamic {
                    dso,
                    sym_type: symbol.import_type(),
                    size: symbol.size,
                }
            } else {
                let sym_type = retained_dsos
                    .iter()
                    .find_map(|&index| {
                        dsos[index as usize].refs.iter().find_map(|reference| {
                            (reference.kind != bald_dynamic::DsoRefKind::Needed
                                && reference.name == g.name)
                                .then_some(reference.sym_type)
                                .filter(|sym_type| *sym_type != STT_NOTYPE)
                        })
                    })
                    .unwrap_or_else(|| g.unresolved_type());
                EffectiveDynamic {
                    dso: bald_resolve::NO_DSO,
                    sym_type,
                    size: 0,
                }
            };
            if metadata != original {
                effective_dynamic.insert(gidx, metadata);
            }
        }
        let dynamic_metadata = |gidx: u32| {
            effective_dynamic.get(&gidx).copied().or_else(|| {
                let g = &resolution.globals[gidx as usize];
                match g.def {
                    Definition::Dynamic {
                        dso,
                        sym_type,
                        size,
                        ..
                    } => Some(EffectiveDynamic {
                        dso,
                        sym_type,
                        size,
                    }),
                    Definition::WeakUndef | Definition::DeferredUndef => {
                        Some(EffectiveDynamic {
                            dso: bald_resolve::NO_DSO,
                            sym_type: g.unresolved_type(),
                            size: 0,
                        })
                    }
                    _ => None,
                }
            })
        };
        let mut d = DynInfo {
            arch: opts.arch,
            shared,
            preemptible: preemptible.clone(),
            dt_flags: 0,
            dt_flags_1: 0,
            relacount: 0,
            plt_syms: Vec::new(),
            plt_map: FxHashMap::default(),
            canonical_plts: GlobalSet::default(),
            glob_dat: Vec::new(),
            copies: Vec::new(),
            exports: Vec::new(),
            abs_imports: Vec::new(),
            dynsyms: Vec::new(),
            dynsym_undef_overrides: FxHashMap::default(),
            dynsym_hashes: Vec::new(),
            dynsym_map: DynsymMap::default(),
            dynstr: vec![0],
            dynsym_name_offs: Vec::new(),
            needed_off: Vec::new(),
            copy_aliases: Vec::new(),
            interp_sec: None,
            init_name: None,
            fini_name: None,
            soname_off: None,
            runpath_off: None,
            audit_off: None,
            depaudit_off: None,
            filter_offs: Vec::new(),
            auxiliary_offs: Vec::new(),
            dynsym_sec: 0,
            dynstr_sec: 0,
            hash_sec: None,
            gnu_hash_sec: None,
            gnu_hash_symoffset: 0,
            gnu_hash_nexports: 0,
            rela_dyn_sec: None,
            relr_dyn_sec: None,
            rela_plt_sec: None,
            plt_sec: None,
            got_plt_sec: None,
            dynamic_sec: 0,
            init_sec: None,
            fini_sec: None,
            init_array_sec: None,
            fini_array_sec: None,
            versym: Vec::new(),
            verneeds: Vec::new(),
            verdefs: Vec::new(),
            gnu_version_sec: None,
            gnu_version_r_sec: None,
            gnu_version_d_sec: None,
            dyn_count: 0,
        };
        for (&gidx, metadata) in &effective_dynamic {
            let original = match resolution.globals[gidx as usize].def {
                Definition::Dynamic { sym_type, size, .. } => (sym_type, size),
                Definition::WeakUndef | Definition::DeferredUndef => {
                    (resolution.globals[gidx as usize].unresolved_type(), 0)
                }
                _ => continue,
            };
            let effective = (metadata.sym_type, metadata.size);
            if effective != original {
                d.dynsym_undef_overrides.insert(gidx, effective);
            }
        }
        let mut canonical: Vec<u32> = Vec::new();
        for &gidx in &import_order {
            let f = import_flags[&gidx];
            let g = &resolution.globals[gidx as usize];
            // A gidx lands here either as a DSO import or as a preemptible
            // export of this shared library (interposable_gidx).
            // A referenced weak undefined symbol earns its dynsym entry (the
            // writer emits WEAK/NOTYPE/UND) and, for a GOT reference, a
            // GLOB_DAT slot the loader fills if anything defines it. Calls
            // are left alone: they resolve to zero as before, which is the
            // one case a canonical PLT would turn into a published address
            // for a symbol that has no definition.
            if matches!(g.def, bald_resolve::Definition::WeakUndef) {
                if f.got {
                    d.glob_dat.push(gidx);
                }
                continue;
            }
            let (sym_type, size, is_import) = match dynamic_metadata(gidx) {
                Some(metadata) => (metadata.sym_type, metadata.size, true),
                None => match g.def {
                    bald_resolve::Definition::Section(r) => {
                        let sym = &files[r.file as usize].symbols[r.sym as usize];
                        (sym.sym_type(), sym.st_size, false)
                    }
                    bald_resolve::Definition::Common { size, .. } => (STT_OBJECT, size, false),
                    _ => continue,
                },
            };
            if f.tls {
                // Imported/preemptible thread-local: it needs only its dynsym
                // entry (created below); the TPOFF64/DTPMOD64/DTPOFF64
                // records are derived from the GOT entries directly.
                continue;
            }
            if f.got {
                d.glob_dat.push(gidx);
            }
            if shared {
                // Shared library: calls go through a PLT (JUMP_SLOT), data
                // pointers through a symbolic R_X86_64_64 (bare dynsym entry).
                // No COPY relocations in a library.
                if f.plt_call || f.direct {
                    if sym_type == STT_OBJECT && f.direct {
                        bail!(
                            "direct reference to interposable data symbol `{}` cannot be \
                             used when making a shared object (recompile with -fPIC, or \
                             bind it locally with -Bsymbolic or a version script)",
                            String::from_utf8_lossy(g.name)
                        );
                    }
                    let i = d.plt_syms.len() as u32;
                    d.plt_map.insert(gidx, i);
                    d.plt_syms.push(gidx);
                } else if f.abs_ref && is_import {
                    d.abs_imports.push(gidx);
                }
            } else if f.direct || f.plt_call || f.abs_ref {
                // Executable: canonical PLT for functions, COPY for data.
                // (On x86-64 a call is R_X86_64_PLT32 → Direct; on aarch64 a
                // CALL26 → PltCall. Data references are always Direct.)
                //
                // An absolute reference counts here too. x86-64 classifies one
                // as Direct as well, but aarch64's ABS64 and RISC-V's
                // R_RISCV_64 are AbsRef alone, and ignoring them left an
                // address-taken import with no PLT entry and an imported data
                // object with no copy: the executable resolved both against
                // its own image while the library kept its definition, so
                // pointer identity silently failed and a write through an
                // imported data symbol faulted.
                if sym_type == STT_OBJECT && (f.direct || f.abs_ref) {
                    if size == 0 {
                        bail!(
                            "cannot copy-relocate zero-sized object {} from a shared library",
                            String::from_utf8_lossy(g.name)
                        );
                    }
                    d.copies.push((gidx, 0)); // address assigned below
                } else {
                    let i = d.plt_syms.len() as u32;
                    d.plt_map.insert(gidx, i);
                    d.plt_syms.push(gidx);
                    // Only an address-taking reference needs this stub to be
                    // the symbol's process-wide address; a call does not, and
                    // publishing it there makes the library's own references
                    // resolve back into this executable. GNU ld's aarch64
                    // backend agrees with x86-64 here — a call-only import
                    // carries st_value 0 — while its RISC-V backend publishes
                    // the stub for any non-weak reference. Both were measured
                    // against the real linkers rather than assumed.
                    if f.abs_ref || opts.arch == Arch::Riscv64 {
                        canonical.push(gidx);
                    }
                }
            }
        }
        d.canonical_plts = GlobalSet::from_indices(canonical, resolution.globals.len());
        smark("import-classify");
        // --version-script: assign a version index to each node. Named nodes
        // get indices 2.. (index 1 is the base "filename" version, defined only
        // when at least one named version exists); anonymous nodes map to
        // VER_NDX_GLOBAL. export_ver records the version each exported gidx
        // carries, consumed when the versym array is built below.
        let mut export_ver: FxHashMap<u32, u16> = FxHashMap::default();
        let mut node_ndx: Vec<u16> = Vec::new();
        // Version name -> versym index, for resolving explicit .symver versions.
        let mut ver_by_name: FxHashMap<Vec<u8>, u16> = FxHashMap::default();
        if let Some(vs) = version_script {
            if vs.has_named_version() {
                // Base version (index 1): identifies this object; named after
                // the soname, or the output file if none.
                let base_name = soname.unwrap_or(output_basename);
                let name_off = d.dynstr.len() as u32;
                d.dynstr.extend_from_slice(base_name.as_bytes());
                d.dynstr.push(0);
                d.verdefs.push(VerDef {
                    ndx: VER_NDX_GLOBAL,
                    flags: VER_FLG_BASE,
                    name_off,
                    hash: elf_hash(base_name.as_bytes()),
                    parent_name_off: None,
                });
                let mut next: u16 = 2;
                // First pass: allocate indices + record name offsets by name.
                let mut name_offs: FxHashMap<&str, u32> = FxHashMap::default();
                for node in &vs.nodes {
                    match &node.name {
                        Some(n) => {
                            let off = d.dynstr.len() as u32;
                            d.dynstr.extend_from_slice(n.as_bytes());
                            d.dynstr.push(0);
                            name_offs.insert(n.as_str(), off);
                            ver_by_name.insert(n.clone().into_bytes(), next);
                            node_ndx.push(next);
                            next += 1;
                        }
                        None => node_ndx.push(VER_NDX_GLOBAL),
                    }
                }
                // Second pass: emit a Verdef per named node, resolving parents.
                for (i, node) in vs.nodes.iter().enumerate() {
                    if node.name.is_some() {
                        let n = node.name.as_deref().unwrap();
                        d.verdefs.push(VerDef {
                            ndx: node_ndx[i],
                            flags: 0,
                            name_off: name_offs[n],
                            hash: elf_hash(n.as_bytes()),
                            parent_name_off: node
                                .parent
                                .as_deref()
                                .and_then(|p| name_offs.get(p).copied()),
                        });
                    }
                }
            } else {
                node_ndx = vec![VER_NDX_GLOBAL; vs.nodes.len()];
            }
        }

        // Exported defined symbols were classified before the relocation
        // scan (the preemptible set derives from them); attach each export's
        // version-script node index here, where the Verdef table exists.
        d.exports = exports.clone();
        for (&gidx, &node) in &export_node {
            let v = node_ndx.get(node).copied().unwrap_or(VER_NDX_GLOBAL);
            if v != VER_NDX_GLOBAL {
                export_ver.insert(gidx, v);
            }
        }
        // An explicit `.symver` version wins over the node-derived one. A
        // non-default (single-@) binding sets VERSYM_HIDDEN so the loader only
        // matches it on an explicit version request; the default (@@) stays
        // visible and satisfies unversioned references.
        for (&gidx, (ver, default)) in &explicit_ver {
            if let Some(&idx) = ver_by_name.get(ver) {
                export_ver.insert(gidx, if *default { idx } else { idx | VERSYM_HIDDEN });
            }
        }
        // dynsym: undefined imports first (plt, glob_dat, tls), then the
        // symbols we define and export (copies). This keeps every exported
        // symbol contiguous at the tail, which .gnu.hash requires (its symbol
        // offset splits imports from the hashed exports). Aliases, also
        // exports, are appended after in the writer.
        // One dynsym entry per symbol: undefined imports first (a gidx may sit
        // in several slot lists — plt and glob for one function — but is
        // imported once), then the defined tail (copies for an executable /
        // exports for a shared library) which .gnu.hash requires contiguous.
        let copy_set: FxHashSet<u32> = d.copies.iter().map(|(g, _)| *g).collect();
        // Preemptible exports appear in import_order too (their references
        // are loader-mediated); their dynsym entry is the DEFINED export at
        // the tail, not an extra UNDEF at the head.
        let export_set = GlobalSet::from_slice(&d.exports, resolution.globals.len());
        // A canonical PLT is undefined but still has to be *found*: the loader
        // only searches the hashed region, so leaving one in the import prefix
        // publishes an address nothing can look up, and every other object
        // quietly keeps its own definition instead.
        let tail_import = |g: &u32| {
            d.canonical_plts.contains(g) && !copy_set.contains(g) && !export_set.contains(g)
        };
        let undef_imports: Vec<u32> = import_order
            .iter()
            .copied()
            .filter(|g| !copy_set.contains(g) && !export_set.contains(g) && !tail_import(g))
            .collect();
        let canonical_imports: Vec<u32> =
            import_order.iter().copied().filter(tail_import).collect();
        let canonical_dynsyms = canonical_imports.len() as u32;
        let dynsym_order: Vec<u32> = undef_imports
            .iter()
            .copied()
            .chain(canonical_imports)
            .chain(d.copies.iter().map(|(g, _)| *g))
            .chain(d.exports.iter().copied())
            .collect();
        // At ordinary dynsym sizes the writer's hash walk overlaps the much
        // larger content copy and retaining another vector is counter-
        // productive. Export-dynamic Rust executables can publish hundreds
        // of thousands of symbols, making the two serial name scans the
        // write-phase tail; cache only that qualitatively different shape.
        let cache_dynsym_hashes = d.copies.len() + d.exports.len() >= 4_096;
        let dynsym_count = dynsym_order.len();
        if cache_dynsym_hashes {
            d.dynsym_map.make_dense(resolution.globals.len());
        } else {
            d.dynsyms.reserve(dynsym_count);
            d.dynsym_name_offs.reserve(dynsym_count);
            d.dynsym_map.reserve(dynsym_count);
        }
        if cache_dynsym_hashes {
            // At this scale the names occupy many MiB. Determine their exact
            // offsets in dynsym order, resize once, then copy and hash the
            // disjoint strings in parallel. The serial fold below only fills
            // the index table; it no longer scans or copies name bytes.
            // For a shared or -E link, export classification already parsed
            // every `.symver` spelling and populated `explicit_ver`. When that
            // table is empty, the contiguous export tail is therefore known
            // to contain no `@` suffixes: use its names directly instead of
            // rescanning hundreds of thousands of byte strings. Imports, COPY
            // definitions and executable auto-exports are not covered by that
            // invariant and retain the general parser.
            let names: Vec<&[u8]> = if (shared || opts.export_dynamic) && explicit_ver.is_empty() {
                let export_start = dynsym_order.len() - d.exports.len();
                let (prefix, exports) = dynsym_order.split_at(export_start);
                prefix
                    .par_iter()
                    .map(|&gidx| split_symver(resolution.globals[gidx as usize].name).0)
                    .chain(exports.par_iter().map(|&gidx| {
                        let name = resolution.globals[gidx as usize].name;
                        debug_assert!(!name.contains(&b'@'));
                        name
                    }))
                    .collect()
            } else {
                dynsym_order
                    .par_iter()
                    .map(|&gidx| split_symver(resolution.globals[gidx as usize].name).0)
                    .collect()
            };
            let mut name_offsets = Vec::with_capacity(names.len());
            let mut next = d.dynstr.len();
            for name in &names {
                name_offsets.push(next as u32);
                next += name.len() + 1;
            }
            // Leave room for DT_NEEDED/version strings appended below. An
            // exact-capacity resize made the first small append reallocate
            // and copy the entire multi-MiB dynstr.
            d.dynstr.reserve(next - d.dynstr.len() + (64 << 10));
            d.dynstr.resize(next, 0);
            struct DynstrOut(*mut u8);
            unsafe impl Sync for DynstrOut {}
            impl DynstrOut {
                unsafe fn write(&self, off: usize, name: &[u8]) {
                    // SAFETY: guaranteed by the caller.
                    unsafe {
                        std::ptr::copy_nonoverlapping(name.as_ptr(), self.0.add(off), name.len());
                        *self.0.add(off + name.len()) = 0;
                    }
                }
            }
            let dynstr = DynstrOut(d.dynstr.as_mut_ptr());
            d.dynsym_hashes = names
                .par_iter()
                .zip(name_offsets.par_iter())
                .map(|(&name, &off)| {
                    // SAFETY: the prefix sum assigns every name its own
                    // in-bounds range, including one trailing NUL byte.
                    unsafe {
                        dynstr.write(off as usize, name);
                    }
                    dynamic_symbol_hashes(name, hash_style)
                })
                .collect();
            let first_idx = d.dynsyms.len() as u32 + 1;
            for (i, &gidx) in dynsym_order.iter().enumerate() {
                d.dynsym_map.insert(gidx, first_idx + i as u32);
            }
            d.dynsyms = dynsym_order;
            d.dynsym_name_offs = name_offsets;
        } else {
            for gidx in dynsym_order {
                let idx = d.dynsyms.len() as u32 + 1;
                d.dynsym_map.insert(gidx, idx);
                d.dynsyms.push(gidx);
                let off = d.dynstr.len() as u32;
                d.dynsym_name_offs.push(off);
                // .dynsym carries the base name; any .symver version lives in
                // the parallel .gnu.version (versym) entry, not the string.
                let base = split_symver(resolution.globals[gidx as usize].name).0;
                d.dynstr.extend_from_slice(base);
                d.dynstr.push(0);
            }
        }
        smark("dynsym-names");
        // Insert participating names at the end of the ordinary undefined
        // prefix, then rebuild the dynsym indices shifted by that insertion.
        if !participating_naked.is_empty() {
            let insertion = undef_imports.len();
            let mut name_offsets = Vec::with_capacity(participating_naked.len());
            let mut hashes = Vec::with_capacity(participating_naked.len());
            for &gidx in &participating_naked {
                let name = split_symver(resolution.globals[gidx as usize].name).0;
                name_offsets.push(d.dynstr.len() as u32);
                if cache_dynsym_hashes {
                    hashes.push(dynamic_symbol_hashes(name, hash_style));
                }
                d.dynstr.extend_from_slice(name);
                d.dynstr.push(0);
            }
            d.dynsyms
                .splice(insertion..insertion, participating_naked.iter().copied());
            d.dynsym_name_offs
                .splice(insertion..insertion, name_offsets);
            if cache_dynsym_hashes {
                d.dynsym_hashes.splice(insertion..insertion, hashes);
            }
            d.dynsym_map = DynsymMap::default();
            if cache_dynsym_hashes {
                d.dynsym_map.make_dense(resolution.globals.len());
            } else {
                d.dynsym_map.reserve(d.dynsyms.len());
            }
            for (index, &gidx) in d.dynsyms.iter().enumerate() {
                d.dynsym_map.insert(gidx, index as u32 + 1);
            }
        }
        let mut emitted_dsos: FxHashSet<u32> = FxHashSet::default();
        for (i, dso) in dsos.iter().enumerate() {
            if dso.as_needed && !used_dsos.contains(&(i as u32)) {
                continue;
            }
            if !emitted_dsos.insert(dso_identities[i]) {
                continue;
            }
            d.needed_off.push(d.dynstr.len() as u32);
            d.dynstr.extend_from_slice(dso.soname.as_bytes());
            d.dynstr.push(0);
        }
        // DT_SONAME for a shared library built with -soname.
        if let Some(name) = soname {
            let off = d.dynstr.len() as u32;
            d.dynstr.extend_from_slice(name.as_bytes());
            d.dynstr.push(0);
            d.soname_off = Some(off);
        }
        // DT_RUNPATH: colon-separated loader search paths from -rpath. We emit
        // the modern DT_RUNPATH (searched after LD_LIBRARY_PATH, not applied to
        // transitive deps) rather than legacy DT_RPATH, matching --enable-new-dtags.
        if let Some(paths) = rpath.filter(|p| !p.is_empty()) {
            let off = d.dynstr.len() as u32;
            d.dynstr.extend_from_slice(paths.as_bytes());
            d.dynstr.push(0);
            d.runpath_off = Some(off);
        }
        // Audit and filter names: the loader reads them out of .dynamic, so
        // the linker's whole job is to intern the strings.
        let mut intern = |text: &str| -> u32 {
            let off = d.dynstr.len() as u32;
            d.dynstr.extend_from_slice(text.as_bytes());
            d.dynstr.push(0);
            off
        };
        d.audit_off = audit.as_deref().map(&mut intern);
        d.depaudit_off = depaudit.as_deref().map(&mut intern);
        d.filter_offs = filter.iter().map(|f| intern(f)).collect();
        d.auxiliary_offs = auxiliary.iter().map(|f| intern(f)).collect();

        // DSO-side aliases of copy-relocated objects must be exported at the
        // same copy address: glibc writes environ through __environ, and both
        // live at one address in libc.so — every alias has to resolve to the
        // executable's copy or such writes land in the DSO's own storage.
        let mut copy_alias_versions: Vec<Option<(u32, &'static [u8])>> = Vec::new();
        for ci in 0..d.copies.len() {
            let gidx = d.copies[ci].0;
            let g = &resolution.globals[gidx as usize];
            let Some(metadata) = dynamic_metadata(gidx) else {
                continue;
            };
            let dso = metadata.dso;
            if dso == bald_resolve::NO_DSO {
                continue;
            }
            let src = &dsos[dso as usize];
            let Some(orig) = src.defs.get(g.name) else {
                continue;
            };
            let (copy_base, explicit_version) = split_symver(g.name);
            for (name, ds) in &src.defs {
                // If the regular object explicitly requested the provider's
                // default version, g.name is itself the synthetic lookup key
                // and the base-name entry is the other half of that same
                // symbol. Neither direction is a genuine ELF alias.
                let is_explicit_base = *name == copy_base
                    && explicit_version
                        .is_some_and(|(version, _)| ds.version == Some(version));
                if ds.value == orig.value
                    && *name != g.name
                    && ds.sym_type == STT_OBJECT
                    && !is_version_lookup_key(name, ds.version)
                    && !is_explicit_base
                {
                    let off = d.dynstr.len() as u32;
                    if cache_dynsym_hashes {
                        d.dynsym_hashes
                            .push(dynamic_symbol_hashes(name, hash_style));
                    }
                    d.dynstr.extend_from_slice(name);
                    d.dynstr.push(0);
                    d.copy_aliases.push((off, ci as u32, ds.sym_type, ds.size));
                    copy_alias_versions.push(ds.version.map(|version| (dso, version)));
                }
            }
        }
        smark("copy-aliases");

        // Symbol versioning: assign an index to each (DSO, version) an import
        // binds to, grouped into per-DSO Verneed entries, and build the
        // versym array (one u16 per .dynsym entry). Undefined imports carry
        // their provider version. Ordinary definitions we export use their
        // output version-script node (or VER_NDX_GLOBAL).
        {
            let mut versym: Vec<u16> = vec![VER_NDX_LOCAL]; // null dynsym entry
            let mut per_dso: FxHashMap<u32, Vec<(u32, u16, u32)>> = FxHashMap::default();
            let mut seen: FxHashMap<(u32, &'static [u8]), u16> = FxHashMap::default();
            // The versym index space is SHARED between .gnu.version_d and
            // .gnu.version_r: the named verdef nodes above took 2..2+n, so
            // needed-version indices continue after them. Starting both at
            // 2 collided the spaces — found by zlib (version script +
            // versioned libc imports): free@GLIBC_2.2.5 read back as
            // free@ZLIB_1.2.0 and the loader refused to bind it.
            let mut next_ver: u16 = 2 + d
                .verdefs
                .iter()
                .filter(|v| v.flags & VER_FLG_BASE == 0)
                .count() as u16;
            let dynsyms = d.dynsyms.clone();
            for gidx in dynsyms {
                let g = &resolution.globals[gidx as usize];
                let ver = match dynamic_metadata(gidx) {
                    // NO_DSO: a symbol left undefined in a shared library or
                    // mentioned only by another DSO (no owning definition,
                    // hence no version) — bound at load time.
                    Some(metadata) if metadata.dso != bald_resolve::NO_DSO => dsos
                        [metadata.dso as usize]
                        .defs
                        .get(g.name)
                        .and_then(|s| s.version)
                        .map(|v| (metadata.dso, v)),
                    _ => None,
                };
                match ver {
                    Some((dso, v)) => {
                        let idx = *seen.entry((dso, v)).or_insert_with(|| {
                            let i = next_ver;
                            next_ver += 1;
                            let name_off = d.dynstr.len() as u32;
                            d.dynstr.extend_from_slice(v);
                            d.dynstr.push(0);
                            per_dso
                                .entry(dso)
                                .or_default()
                                .push((elf_hash(v), i, name_off));
                            i
                        });
                        versym.push(idx);
                    }
                    // A defined export carries the version its --version-script
                    // node assigned (else the base/global version).
                    None => versym.push(export_ver.get(&gidx).copied().unwrap_or(VER_NDX_GLOBAL)),
                }
            }
            for version in copy_alias_versions {
                match version {
                    Some((dso, v)) => {
                        let idx = *seen.entry((dso, v)).or_insert_with(|| {
                            let i = next_ver;
                            next_ver += 1;
                            let name_off = d.dynstr.len() as u32;
                            d.dynstr.extend_from_slice(v);
                            d.dynstr.push(0);
                            per_dso
                                .entry(dso)
                                .or_default()
                                .push((elf_hash(v), i, name_off));
                            i
                        });
                        versym.push(idx);
                    }
                    None => versym.push(VER_NDX_GLOBAL),
                }
            }
            // RELR bare version dependency: add GLIBC_ABI_DT_RELR to the
            // providing DSO's verneed. No versym references it — it exists
            // only so the loader verifies DT_RELR support before mapping.
            if let Some(dso) = relr_provider {
                const RELR_VER: &[u8] = b"GLIBC_ABI_DT_RELR";
                seen.entry((dso, RELR_VER)).or_insert_with(|| {
                    let i = next_ver;
                    next_ver += 1;
                    let name_off = d.dynstr.len() as u32;
                    d.dynstr.extend_from_slice(RELR_VER);
                    d.dynstr.push(0);
                    per_dso
                        .entry(dso)
                        .or_default()
                        .push((elf_hash(RELR_VER), i, name_off));
                    i
                });
            }
            // Emit versioning if any import is versioned or we define our own
            // versions (a --version-script with named nodes).
            if next_ver > 2 || !d.verdefs.is_empty() {
                d.versym = versym;
                // Verneed entries in DSO order for determinism.
                for (dso, obj) in dsos.iter().enumerate() {
                    if let Some(auxes) = per_dso.remove(&(dso as u32)) {
                        let soname_off = d.dynstr.len() as u32;
                        d.dynstr.extend_from_slice(obj.soname.as_bytes());
                        d.dynstr.push(0);
                        d.verneeds.push(VerNeed { soname_off, auxes });
                    }
                }
            }
        }
        smark("versions");

        // Reserve .bss space for COPY-relocated objects (offsets for now;
        // converted to addresses once .bss has one). Copies of aliased DSO
        // symbols (same source address) share one .bss slot.
        if !d.copies.is_empty() {
            let bss = outsecs.get_sec(b".bss", SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
            let mut by_src: FxHashMap<(u32, u64), u64> = FxHashMap::default();
            for i in 0..d.copies.len() {
                let gidx = d.copies[i].0;
                let metadata = dynamic_metadata(gidx)
                    .expect("COPY relocation without a dynamic provider");
                let dso = metadata.dso;
                let size = metadata.size;
                debug_assert_ne!(dso, bald_resolve::NO_DSO);
                let src_val = dsos[dso as usize]
                    .defs
                    .get(resolution.globals[gidx as usize].name)
                    .map(|s| s.value)
                    .unwrap_or(0);
                if let Some(&shared) = by_src.get(&(dso, src_val)) {
                    d.copies[i].1 = shared;
                    continue;
                }
                let align = if size >= 32 { 32 } else { 16 };
                let osec = &mut outsecs[bss as usize];
                osec.align = osec.align.max(align);
                osec.size = align_up(osec.size, align);
                d.copies[i].1 = osec.size;
                osec.size += size;
                by_src.insert((dso, src_val), d.copies[i].1);
            }
        }
        smark("copies");
        // Defined exports (copies + aliases for an executable, or the export
        // set for a shared library) occupy the dynsym tail; the preceding
        // entries (null + undefined imports) are not hashed.
        let defined = (d.copies.len() + d.exports.len()) as u32 + canonical_dynsyms;
        d.gnu_hash_nexports = defined + d.copy_aliases.len() as u32;
        d.gnu_hash_symoffset = 1 + d.dynsyms.len() as u32 - defined;
        Some(d)
    };

    // Finalize the dense base-relative bit now that canonical PLT/COPY and
    // preemption decisions are known. The scan built every non-dynamic
    // definition's answer already; only DSO definitions with executable-local
    // canonical addresses need setting, while preemptible exports must clear.
    if let Some(d) = &dyn_info
        && !d.shared
    {
        for &gidx in d.plt_map.keys() {
            if matches!(
                resolution.globals[gidx as usize].def,
                Definition::Dynamic { .. }
            ) {
                global_flags[gidx as usize] |= bald_reloc::GF_BASE_REL;
            }
        }
        for &(gidx, _) in &d.copies {
            global_flags[gidx as usize] |= bald_reloc::GF_BASE_REL;
        }
    }
    for gidx in preemptible.iter() {
        global_flags[gidx as usize] &= !bald_reloc::GF_BASE_REL;
    }
    #[cfg(debug_assertions)]
    for gidx in 0..resolution.globals.len() as u32 {
        debug_assert_eq!(
            global_flags[gidx as usize] & bald_reloc::GF_BASE_REL != 0,
            bald_reloc::base_relative_global(files, resolution, dyn_info.as_ref(), gidx),
            "cached base-relative classification differs for global {gidx}"
        );
    }

    // --- Count, in one pass over the absolute-64 data relocations, the two
    // kinds of dynamic reloc they can turn into:
    //   * an image-slide RELATIVE reloc when the target is base-relative
    //     (PIE/PIC only — the loader adds the load bias); and
    //   * a symbolic reloc when the target is instead an interposable import
    //     (dynamic output only) — a 64-bit data pointer to an external or
    //     preemptible symbol that cannot be baked in, e.g. the `DW.ref.*` slots
    //     GCC emits for C++ typeinfo/personality.
    // The two are mutually exclusive by base-relativeness, and both share the
    // section filter and the r_abs64 gate, so a single scan replaces what were
    // two full passes over every relocation, each recomputing
    // base_relative_target. Predicates match the apply pass exactly so counting
    // and emission agree — a mismatch would corrupt .rela.dyn.
    smark("base-relative");
    let mut relative_count: u64 = 0;
    let mut symbolic_count: u64 = 0;
    if pic || dyn_info.is_some() {
        // Parallel per file: the pass only sums two counters, so per-file
        // partial sums merge trivially and order can't matter.
        let dyn_ref = dyn_info.as_ref();
        let abs64_ref = &abs64_sites;
        let per_file: Vec<(u64, u64)> =
            bald_input::par_collect_ok(files.par_iter().enumerate().map(
                |(fi, obj)| -> Result<(u64, u64)> {
                    let (mut rel, mut sym) = (0u64, 0u64);
                    // The scan collected these under exactly this pass's section
                    // filter (placed, allocated, non-merge/eh) — walk the short
                    // list instead of every relocation in the file.
                    for &(shndx, ri) in &abs64_ref[fi] {
                        let rela = &obj.relas_for(shndx as usize)?[ri as usize];
                        let base_rel = base_relative_target_cached(
                            fi as u32,
                            obj,
                            resolution,
                            &global_flags,
                            rela.sym(),
                        );
                        if pic && base_rel {
                            rel += 1;
                        } else if dyn_ref.is_some()
                            && !base_rel
                            && interposable_gidx(
                                fi as u32,
                                obj,
                                resolution,
                                &preemptible,
                                rela.sym(),
                            )
                            .is_some()
                        {
                            sym += 1;
                        }
                    }
                    Ok((rel, sym))
                },
            ))?;
        for (r, s) in per_file {
            relative_count += r;
            symbolic_count += s;
        }
    }
    // GOT slots holding base-relative addresses need a RELATIVE reloc in any
    // PIC output (PIE or shared); this mirrors the writer's GOT-slot pass,
    // which is gated on the same `pic` condition.
    if pic {
        for &(entry, _) in &got.entries {
            let GotEntry::Addr(target) = entry else {
                continue;
            };
            match target {
                GotTarget::Global(gidx) => {
                    let is_glob = dyn_info
                        .as_ref()
                        .is_some_and(|d| d.glob_dat.contains(&gidx));
                    if !is_glob && global_flags[gidx as usize] & bald_reloc::GF_BASE_REL != 0 {
                        relative_count += 1;
                    }
                }
                GotTarget::Local(f, s) => {
                    let sym = &files[f as usize].symbols[s as usize];
                    if !sym.is_abs() && !sym.is_undef() {
                        relative_count += 1;
                    }
                }
            }
        }
    }
    // In a dynamic (incl. PIE) executable, IFUNC IRELATIVE records are
    // processed by ld.so out of the PLT relocation table, not the static
    // __rela_iplt path.
    //
    // They go in JMPREL rather than .rela.dyn because of WHEN the loader
    // reads each: .rela.dyn first, JMPREL last. A resolver that calls
    // anything through the PLT — legal, if unusual — would otherwise run
    // while those slots still hold their lazy stubs, and on i386 that is a
    // jump to an unrelocated address. ld puts them in JMPREL for the same
    // reason, and glibc always applies the IRELATIVE entries it finds there
    // eagerly, lazy binding or not.
    //
    // A static PIE is the exception: nothing reads JMPREL there, because
    // there is no loader. It self-relocates out of `.rela.dyn`, which is
    // therefore where its records stay.
    let loader_present = dyn_info.is_some() && (shared || !dsos.is_empty());
    let ifunc_in_jmprel = loader_present;
    let ifunc_in_rela_dyn = dyn_info.is_some() && !loader_present;
    let irelative_count = if ifunc_in_rela_dyn {
        iplt.keys.len() as u64
    } else {
        0
    };

    smark("relcount");
    // --- Synthetic sections for the dynamic executable machinery.
    if let Some(d) = &mut dyn_info {
        // d.dynsyms already includes copies and exports (built from
        // dynsym_order); only the null entry and the copy aliases are extra.
        let nsym = (d.dynsyms.len() + d.copy_aliases.len()) as u64 + 1;
        // Shared libraries have no interpreter; neither does a static PIE
        // (its rcrt startup self-relocates via _DYNAMIC).
        if !shared && !dsos.is_empty() {
            d.interp_sec = Some(outsecs.get_sec(b".interp", SHF_ALLOC, SHT_PROGBITS));
            outsecs[d.interp_sec.unwrap() as usize].size = interp.len() as u64 + 1;
        }
        // Every table below is a different size at 32 bits: a symbol is 16
        // bytes, a dynamic tag 8, a relocation 8 (REL, addend in the
        // content), a GOT slot 4.
        let word = opts.arch.word_size();
        let sym_bytes = bald_layout_types::sym_size(opts.arch);
        let rel_bytes = if opts.arch.is_32bit() {
            bald_elf::REL32_SIZE
        } else {
            24
        };
        d.dynsym_sec = outsecs.get_sec(b".dynsym", SHF_ALLOC, SHT_DYNSYM);
        let o = &mut outsecs[d.dynsym_sec as usize];
        o.align = word;
        o.size = nsym * sym_bytes;
        d.dynstr_sec = outsecs.get_sec(b".dynstr", SHF_ALLOC, SHT_STRTAB);
        outsecs[d.dynstr_sec as usize].size = d.dynstr.len() as u64;
        if hash_style != bald_args::HashStyle::Gnu {
            let hash = outsecs.get_sec(b".hash", SHF_ALLOC, SHT_HASH);
            let o = &mut outsecs[hash as usize];
            o.align = word;
            o.size = 8 + 4 * (nsym.max(1) + nsym); // nbucket = nsym
            d.hash_sec = Some(hash);
        }
        // .gnu.hash: header(16) + 1 bloom word(8) + 1 bucket(4) + chain per
        // export(4). One bucket keeps every export consecutive from the symbol
        // offset (no dynsym sort needed); still a valid, loader-usable table.
        if hash_style != bald_args::HashStyle::Sysv {
            let gh = outsecs.get_sec(b".gnu.hash", SHF_ALLOC, SHT_GNU_HASH);
            let o = &mut outsecs[gh as usize];
            o.align = word;
            // The bloom filter is one WORD wide, which is what the loader
            // reads it as: 8 bytes at 64 bits, 4 at 32.
            o.size = 16 + word + 4 + d.gnu_hash_nexports as u64 * 4;
            d.gnu_hash_sec = Some(gh);
        }
        // Symbol version tables. .gnu.version (versym) is needed whenever we
        // reference or define any version; .gnu.version_r holds imported
        // (Verneed) versions, .gnu.version_d our own defined (Verdef) versions.
        if !d.verneeds.is_empty() || !d.verdefs.is_empty() {
            let vs = outsecs.get_sec(b".gnu.version", SHF_ALLOC, SHT_GNU_VERSYM);
            let o = &mut outsecs[vs as usize];
            o.align = 2;
            o.size = nsym * 2;
            d.gnu_version_sec = Some(vs);
        }
        if !d.verneeds.is_empty() {
            let vr = outsecs.get_sec(b".gnu.version_r", SHF_ALLOC, SHT_GNU_VERNEED);
            let sz: u64 = d
                .verneeds
                .iter()
                .map(|v| 16 + v.auxes.len() as u64 * 16)
                .sum();
            let o = &mut outsecs[vr as usize];
            o.align = word;
            o.size = sz;
            d.gnu_version_r_sec = Some(vr);
        }
        if !d.verdefs.is_empty() {
            // Verdef is 20 bytes; each Verdaux is 8. Every record has one aux
            // for its own name plus one for a parent version, if any.
            let vd = outsecs.get_sec(b".gnu.version_d", SHF_ALLOC, SHT_GNU_VERDEF);
            let sz: u64 = d
                .verdefs
                .iter()
                .map(|v| 20 + 8 + if v.parent_name_off.is_some() { 8 } else { 0 })
                .sum();
            let o = &mut outsecs[vd as usize];
            o.align = 4;
            o.size = sz;
            d.gnu_version_d_sec = Some(vd);
        }
        // TLS records derived from the GOT entries. This predicate must
        // mirror the writer's emission pass exactly:
        //   TpOff against a dynsym-bound symbol → TPOFF64(sym);
        //   TpOff resolved locally in a shared library → TPOFF64(0, addend);
        //   TlsIndex → DTPMOD64(sym) + DTPOFF64(sym), or DTPMOD64(0) with a
        //   link-time offset for module-local symbols;
        //   TlsLdIndex → DTPMOD64(0).
        let dynsym_tls = |t: GotTarget| -> bool {
            matches!(t, GotTarget::Global(g) if matches!(
                resolution.globals[g as usize].def,
                Definition::Dynamic { .. }
            ) || d.preemptible.contains(&g))
        };
        let tls_reloc_count: u64 = got
            .entries
            .iter()
            .map(|&(e, _)| match e {
                GotEntry::TpOff(t) => (dynsym_tls(t) || shared) as u64,
                GotEntry::TlsIndex(t) => 1 + dynsym_tls(t) as u64,
                GotEntry::TlsLdIndex => 1,
                GotEntry::TlsDesc(_) => 1,
                GotEntry::Addr(_) => 0,
            })
            .sum();
        // RELR: R_*_RELATIVE relocs leave .rela.dyn and pack into
        // .relr.dyn (DT_RELR). Only PIC outputs have relative relocs, and
        // the encoded size is supplied by the layout two-pass (relr_hint);
        // it is shift-invariant, so the pass-1 hint (0) yields the correct
        // count that pass 2 sizes with.
        let use_relr = relr_ok && relative_count > 0;
        let relr_relative = if use_relr { relative_count } else { 0 };
        let n_rela_dyn = (d.glob_dat.len() + d.copies.len()) as u64
            + tls_reloc_count
            + (relative_count - relr_relative)
            + irelative_count
            + symbolic_count;
        d.relacount = relative_count - relr_relative;
        if n_rela_dyn > 0 {
            // i386's dynamic relocations are REL, and the section is named
            // for the form it holds — the loader finds it through DT_REL
            // either way, but every reader of the section table would be
            // lied to by the other name.
            let (name, sh_type) = if opts.arch.is_32bit() {
                (b".rel.dyn".as_slice(), SHT_REL)
            } else {
                (b".rela.dyn".as_slice(), SHT_RELA)
            };
            let s = outsecs.get_sec(name, SHF_ALLOC, sh_type);
            let o = &mut outsecs[s as usize];
            o.align = word;
            o.size = n_rela_dyn * rel_bytes;
            d.rela_dyn_sec = Some(s);
        }
        if use_relr {
            let s = outsecs.get_sec(
                b".relr.dyn",
                SHF_ALLOC,
                if opts.android_relr_tags {
                    SHT_ANDROID_RELR
                } else {
                    SHT_RELR
                },
            );
            let o = &mut outsecs[s as usize];
            o.align = 8;
            o.size = relr_hint;
            d.relr_dyn_sec = Some(s);
        }
        // The PLT relocation table also carries the IFUNC records in a
        // dynamic link, so it can exist for them alone.
        let n_irelative = if ifunc_in_jmprel {
            iplt.keys.len() as u64
        } else {
            0
        };
        if !d.plt_syms.is_empty() || n_irelative > 0 {
            let n = d.plt_syms.len() as u64 + n_irelative;
            let (name, sh_type) = if opts.arch.is_32bit() {
                (b".rel.plt".as_slice(), SHT_REL)
            } else {
                (b".rela.plt".as_slice(), SHT_RELA)
            };
            let s = outsecs.get_sec(name, SHF_ALLOC, sh_type);
            let o = &mut outsecs[s as usize];
            o.align = word;
            o.size = n * rel_bytes;
            d.rela_plt_sec = Some(s);
            if !d.plt_syms.is_empty() {
                let n = d.plt_syms.len() as u64;
                let s = outsecs.get_sec(b".plt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
                let o = &mut outsecs[s as usize];
                o.align = 16;
                o.size = opts.arch.plt0_size() + n * PLT_ENTRY_SIZE; // + PLT0
                d.plt_sec = Some(s);
                let s = outsecs.get_sec(b".got.plt", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
                let o = &mut outsecs[s as usize];
                o.align = word;
                o.size = (opts.arch.got_plt_reserved() + n) * word;
                d.got_plt_sec = Some(s);
            }
        }
        // Locate init/fini sections so the loader can run
        // constructors/destructors (DT_INIT_ARRAY etc.) — without these,
        // ctors silently don't run in dynamic/PIE executables.
        let find = |name: &[u8]| {
            outsecs
                .iter()
                .position(|s| s.name == name)
                .map(|i| i as u32)
        };
        d.init_sec = find(b".init");
        d.fini_sec = find(b".fini");
        d.init_array_sec = find(b".init_array");
        d.fini_array_sec = find(b".fini_array");
        // -init/-fini: a *defined* named symbol overrides the section
        // address as the DT_INIT/DT_FINI target (GNU semantics: an
        // undefined name silently falls back).
        let defined_sym = |name: Option<&str>| -> Option<Vec<u8>> {
            let n = name?;
            matches!(
                resolution.lookup(n.as_bytes())?.def,
                Definition::Section(_) | Definition::Absolute(_)
            )
            .then(|| n.as_bytes().to_vec())
        };
        d.init_name = defined_sym(init);
        d.fini_name = defined_sym(fini);
        let init_fini_tags = (d.init_name.is_some() || d.init_sec.is_some()) as u64
            + (d.fini_name.is_some() || d.fini_sec.is_some()) as u64
            + d.init_array_sec.is_some() as u64 * 2 // ARRAY + ARRAYSZ
            + d.fini_array_sec.is_some() as u64 * 2;

        // DT_FLAGS accumulates DF_BIND_NOW (-z now under RELRO), DF_SYMBOLIC
        // (-Bsymbolic), and DF_STATIC_TLS (a shared library whose TLS access
        // relaxed to initial-exec must live in the loader's static TLS
        // reserve).
        d.dt_flags = 0;
        if now && relro {
            d.dt_flags |= DF_BIND_NOW;
        }
        // DF_SYMBOLIC is all-or-nothing at the loader, so it cannot express
        // a dynamic list's exceptions: with one present the binding is
        // settled here at link time and the flag is dropped, as GNU ld drops
        // it. Emitting it anyway would make the loader bind the exceptions
        // locally too, which is the whole thing the list asks not to happen.
        if shared && bsymbolic == bald_args::Bsymbolic::All && dynamic_list.is_none() {
            d.dt_flags |= DF_SYMBOLIC;
        }
        if shared
            && got
                .entries
                .iter()
                .any(|(e, _)| matches!(e, GotEntry::TpOff(_)))
        {
            d.dt_flags |= DF_STATIC_TLS;
        }

        // DT_FLAGS_1 carries DF_1_PIE for a main program and repeats
        // BIND_NOW as DF_1_NOW, which is the bit hardening scanners read:
        // an image that resolved eagerly and said so only in DT_FLAGS was
        // reported as lazy-binding. GNU ld sets both, for libraries too.
        d.dt_flags_1 = (u64::from(pie && !shared) * DF_1_PIE) | (u64::from(d.dt_flags & DF_BIND_NOW != 0) * DF_1_NOW)
            // Bits the link line asked for by name (-z nodelete and the
            // rest): promises to the loader, carried through verbatim.
            | opts.dt_flags_1;
        d.dt_flags |= opts.dt_flags;

        // .dynamic entry count: NEEDED×k + fixed tags + optional groups + NULL.
        d.dyn_count = d.needed_off.len() as u64
            + 4 // SYMTAB SYMENT STRTAB STRSZ
            // DT_DEBUG is the loader's slot for the r_debug pointer in a
            // main program; GNU ld does not give a shared library one.
            + u64::from(!shared)
            + d.hash_sec.is_some() as u64 // DT_HASH
            + d.gnu_hash_sec.is_some() as u64 // DT_GNU_HASH
            + d.soname_off.is_some() as u64 // DT_SONAME
            + d.runpath_off.is_some() as u64 // DT_RUNPATH
            + d.audit_off.is_some() as u64 // DT_AUDIT
            + d.depaudit_off.is_some() as u64 // DT_DEPAUDIT
            + d.filter_offs.len() as u64 // DT_FILTER
            + d.auxiliary_offs.len() as u64 // DT_AUXILIARY
            + init_fini_tags
            + if n_rela_dyn > 0 { 3 } else { 0 }
            + u64::from(d.relacount > 0) // DT_RELACOUNT
            + if use_relr { 3 } else { 0 } // DT_RELR RELRSZ RELRENT
            + if d.plt_sec.is_some() { 4 } else { 0 }
            + d.gnu_version_sec.is_some() as u64 // DT_VERSYM
            + if d.gnu_version_r_sec.is_some() { 2 } else { 0 } // VERNEED VERNEEDNUM
            + if d.gnu_version_d_sec.is_some() { 2 } else { 0 } // VERDEF VERDEFNUM
            + u64::from(d.dt_flags_1 != 0) // DT_FLAGS_1
            + u64::from(d.dt_flags != 0) // DT_FLAGS
            + 1
            // --spare-dynamic-tags: room past the terminator for a
            // post-link tool to add entries without moving .dynamic.
            + opts.spare_dynamic_tags; // NULL
        d.dynamic_sec = outsecs.get_sec(b".dynamic", SHF_ALLOC | SHF_WRITE, SHT_DYNAMIC);
        let o = &mut outsecs[d.dynamic_sec as usize];
        o.align = 8;
        o.size = d.dyn_count * word * 2;
    }

    // --- IFUNC machinery: .iplt stubs and writable .igot slots. In a static
    // link the IRELATIVE records go in .rela.iplt (processed by crt via
    // __rela_iplt_start/end); in a dynamic/PIE link ld.so processes them out
    // of .rela.dyn instead (folded in above via irelative_count).
    let (iplt_sec, igot_sec, rela_iplt_sec) = if iplt.keys.is_empty() {
        (None, None, None)
    } else {
        let n = iplt.keys.len() as u64;
        let word = opts.arch.word_size();
        let rel_bytes = if opts.arch.is_32bit() {
            bald_elf::REL32_SIZE
        } else {
            24
        };
        let i = outsecs.get_sec(b".iplt", SHF_ALLOC | SHF_EXECINSTR, SHT_PROGBITS);
        outsecs[i as usize].align = 16;
        outsecs[i as usize].size = n * IPLT_ENTRY_SIZE;
        let g = outsecs.get_sec(b".igot", SHF_ALLOC | SHF_WRITE, SHT_PROGBITS);
        outsecs[g as usize].align = word;
        outsecs[g as usize].size = n * word;
        let rela = if ifunc_in_jmprel || ifunc_in_rela_dyn {
            None
        } else {
            let (name, sh_type) = if opts.arch.is_32bit() {
                (b".rel.iplt".as_slice(), SHT_REL)
            } else {
                (b".rela.iplt".as_slice(), SHT_RELA)
            };
            let r = outsecs.get_sec(name, SHF_ALLOC, sh_type);
            outsecs[r as usize].align = word;
            outsecs[r as usize].size = n * rel_bytes;
            Some(r)
        };
        (Some(i), Some(g), rela)
    };

    // .eh_frame collection is independent of this entire dynamic-shape
    // build. The layout driver runs it alongside us and attaches its two
    // synthetic sections afterwards; keeping it here serialized ~0.9 ms of
    // parallel parsing after the mostly-serial merge/classify block.
    smark("synthetic");
    let got_sec = if got.entries.is_empty() && resolution.lookup(b"_GLOBAL_OFFSET_TABLE_").is_none()
    {
        None
    } else {
        // In a dynamic executable the loader writes GLOB_DAT slots, so
        // .got must be writable (no RELRO support yet).
        let got_flags = if dyn_info.is_some() {
            SHF_ALLOC | SHF_WRITE
        } else {
            SHF_ALLOC
        };
        let idx = outsecs.get_sec(b".got", got_flags, SHT_PROGBITS);
        let osec = &mut outsecs[idx as usize];
        osec.flags |= got_flags;
        osec.align = 8;
        osec.size = got.size;
        Some(idx)
    };

    Ok(DynShape {
        got,
        iplt,
        abs64_sites,
        global_flags,
        dyn_info,
        iplt_sec,
        igot_sec,
        rela_iplt_sec,
        eh: Default::default(),
        eh_sec: None,
        eh_hdr_sec: None,
        got_sec,
    })
}

/// Does this input file's name identify an archive member from a library
/// listed in --exclude-libs? Member names carry their origin as
/// "path/libfoo.a(member.o)"; entries match the archive basename with or
/// without the lib prefix / .a suffix, and "ALL" matches every archive.
fn excluded_from_exports(file_name: &str, exclude_libs: &[String]) -> bool {
    if exclude_libs.is_empty() {
        return false;
    }
    let Some(paren) = file_name.rfind('(') else {
        return false; // not an archive member
    };
    let archive = &file_name[..paren];
    let base = archive.rsplit('/').next().unwrap_or(archive);
    exclude_libs
        .iter()
        .any(|e| e == "ALL" || base == e || base == format!("lib{e}.a") || base == format!("{e}.a"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_dynamic_hashes_match_independent_hashes() {
        for name in [
            b"".as_slice(),
            b"main".as_slice(),
            b"_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$".as_slice(),
        ] {
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args::HashStyle::Both),
                (elf_hash(name), gnu_hash(name))
            );
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args::HashStyle::Sysv),
                (elf_hash(name), 0)
            );
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args::HashStyle::Gnu),
                (0, gnu_hash(name))
            );
        }
    }
}
