mod dispatch;
mod noload;

use anyhow::Result;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf_types::{Arch, SHT_NOBITS, STB_WEAK, STT_GNU_IFUNC, STT_OBJECT};
use bald_input_origin::archive_member_is_excluded;
use bald_input_storage::par_collect_ok;
use bald_input_types::{DsoId, FileId, FileRef, GlobalId, InputSectionId, SectionFold};
use bald_layout_dyn_common::split_symver;
use bald_layout_placement::Placement;
use bald_layout_types::GlobalSet;
use bald_reloc_scan::{ScanCommonInputs, ScanContext, ScanInputs, ScanResult, X86ScanOptions};
use bald_resolve_types::{Definition, Global, Resolution};

use dispatch::scan_file;

pub struct ScanPre {
    pub exports: Vec<GlobalId>,
    /// Where `exports` turns to what only a shared library asked for.
    pub library_exports: usize,
    pub export_node: bald_version_script::ExportNodes,
    pub explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    pub global_flags: Vec<u8>,
    pub per_file_got: Vec<ScanResult>,
}

/// Classify every global in index order, across threads once the table is
/// large enough to pay for it.
#[inline]
fn scan_globals<'g, T: Send>(
    globals: &'g [Global],
    classify: impl Fn((usize, &'g Global)) -> Option<T> + Sync + Send,
) -> Vec<T> {
    if bald_performance_policy::symbols::PRODUCTION.parallel_export_scan(globals.len()) {
        globals
            .par_iter()
            .enumerate()
            .filter_map(classify)
            .collect()
    } else {
        globals.iter().enumerate().filter_map(classify).collect()
    }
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
    /// A PIE with a named interpreter (`DynamicOutputOptions::pie_loader`).
    pub pie_loader: bool,
    /// The linker script, whose assigned symbols are exported like any
    /// other definition.
    pub script: Option<&'a bald_script_sections::Sections>,
    /// `--gc-sections`: only relocations in live sections make imports.
    pub gc_sections: bool,
    /// `--allow-shlib-undefined`: an executable leaves what its shared
    /// libraries need to the loader.
    pub allow_shlib_undefined: bool,
    /// Export what a dropped --as-needed library references too, as lld
    /// does (see `drop_unneeded_exports`).
    pub lld_exports: bool,
    /// The libraries GNU ld loads for the DT_NEEDED of those on the line.
    pub needed: &'a bald_layout_dyn_common::needed::NeededLibraries<'a>,
}

#[derive(Clone, Copy)]
pub struct ScanOptions<'a> {
    pub arch: Arch,
    pub pie: bool,
    pub pack_relative_relocs: bool,
    pub arm: bald_args_elf::ArmOptions,
    pub x86_no_reloc_overflow: bool,
    /// x86-64 GOT-load relaxation (off under `--no-relax`).
    pub x86_relax: bool,
    /// Targets whose relaxed GOT loads an earlier layout found out of reach.
    pub x86_far_got: Option<&'a rustc_hash::FxHashSet<bald_layout_types::GotTarget>>,
    pub prepare: ScanPrepareOptions<'a>,
}

/// The resolution-dependent, section-independent half of the dynamic scan.
///
/// This deliberately contains no placement or output-section input: layout
/// can run it alongside `bin_core`, then hand the resulting dense symbol
/// flags to the live-section relocation walk once placements exist.
pub struct ScanPrepare {
    exports: Vec<GlobalId>,
    library_exports: usize,
    export_node: bald_version_script::ExportNodes,
    explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    preemptible: GlobalSet,
    gflags: Vec<u8>,
    has_interposable: bool,
    has_absolute: bool,
    has_ifuncs: bool,
}

impl ScanPrepare {
    /// An executable without --export-dynamic exports what a shared library
    /// or a dynamic list names, and --gc-sections roots exactly those
    /// definitions. Refuse one it collected anyway rather than export it as
    /// an absolute zero. (An ICF fold is no collection: the symbol moves to
    /// its representative.)
    pub fn check_collected_exports(
        &self,
        files: &[FileRef],
        resolution: &Resolution,
        discarded: &[Option<Vec<bool>>],
        folds: &[SectionFold],
    ) -> Result<()> {
        for &gidx in &self.exports {
            let g = &resolution.globals[gidx.index()];
            let Definition::Section(r) = g.def else {
                continue;
            };
            let obj = &files[r.file.index()];
            let Some(section) = obj.sym_real_section(r.sym.index()) else {
                continue;
            };
            let id = InputSectionId::new(r.file, section);
            if discarded[r.file.index()]
                .as_ref()
                .is_some_and(|mask| mask.get(section.index()) == Some(&true))
                && !folds.iter().any(|fold| fold.removed() == id)
            {
                return Err(bald_error::internal(format!(
                    "exported symbol {} is defined in {}({}), which --gc-sections collected",
                    String::from_utf8_lossy(g.name),
                    obj.name,
                    String::from_utf8_lossy(obj.section_name(&obj.sections[section.index()]))
                )));
            }
        }
        Ok(())
    }
}
/// A shared library's strong reference that no shared library answers
/// cannot bind to what --exclude-libs keeps out of an executable's .dynsym:
/// lld refuses the link (GNU ld too, even under --allow-shlib-undefined)
/// rather than leave the loader to fail. Only a library the output depends
/// on counts: an --as-needed one the link drops takes its references with
/// it, in both. `used_dsos` holds the --as-needed libraries kept. GNU ld
/// counts a library it loads for a kept one's DT_NEEDED too.
pub fn check_excluded_references(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    opts: &ScanPrepareOptions<'_>,
    used_dsos: &FxHashSet<DsoId>,
) -> Result<()> {
    let exclude_libs = opts.exclude_libs;
    if opts.shared || opts.allow_shlib_undefined || exclude_libs.is_empty() {
        return Ok(());
    }
    let needed = opts.needed;
    let kept = bald_layout_dyn_common::kept_libraries(dsos, used_dsos, needed, opts.lld_exports);
    for dso in kept {
        for reference in &dso.refs {
            if reference.kind != bald_dynamic::DsoRefKind::Strong
                || (dsos.iter().chain(&needed.libraries))
                    .any(|other| other.defs.contains_key(reference.name))
            {
                continue;
            }
            let Some(gidx) = resolution.lookup_idx(reference.name) else {
                continue;
            };
            let g = &resolution.globals[gidx.index()];
            let excluded = |obj: &&FileRef| {
                archive_member_is_excluded(obj.name, obj.origin.archive_name_len(), exclude_libs)
            };
            let definer = match g.def {
                Definition::Section(r) => Some(&files[r.file.index()]).filter(excluded),
                // A COMMON is hidden if any excluded member declares it.
                Definition::Common { .. } => files.iter().enumerate().find_map(|(i, obj)| {
                    (excluded(&obj)
                        && (resolution.file_globals[i].iter())
                            .zip(&obj.symbols[obj.first_global..])
                            .any(|(&id, symbol)| id == gidx && symbol.is_common()))
                    .then_some(obj)
                }),
                _ => None,
            };
            if let Some(obj) = definer {
                anyhow::bail!(
                    "non-exported symbol '{}' in '{}' is referenced by DSO '{}'",
                    String::from_utf8_lossy(g.name),
                    obj.name,
                    dso.name
                );
            }
        }
    }
    Ok(())
}

/// The global an executable exports for `gidx`: a plain name `foo@@V`
/// answers is only that definition's lookup alias, and the versioned global
/// is the one to export.
fn exported_spelling(files: &[FileRef], resolution: &Resolution, gidx: GlobalId) -> GlobalId {
    if let Definition::Section(r) = resolution.globals[gidx.index()].def
        && files[r.file.index()].versioned_globals
        && let Some(&canonical) = (r.sym.index())
            .checked_sub(files[r.file.index()].first_global)
            .and_then(|index| resolution.file_globals[r.file.index()].get(index))
    {
        return canonical;
    }
    gidx
}

/// GNU ld takes in an --as-needed library's symbols only once it knows the
/// output depends on it, so an executable exports what the libraries it
/// keeps (`kept_by_selection`, with those loaded for DT_NEEDED) define or
/// reference, not what one it drops does; lld exports both. `exports[library_exports..]` are the exports only a
/// library asked for.
pub fn drop_unneeded_exports(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    opts: &ScanPrepareOptions<'_>,
    used_dsos: &FxHashSet<DsoId>,
    (exports, library_exports): (&mut Vec<GlobalId>, usize),
    explicit_ver: &mut FxHashMap<GlobalId, (Vec<u8>, bool)>,
) {
    if opts.lld_exports || library_exports == exports.len() {
        return;
    }
    let needed = opts.needed;
    let Some(kept) = bald_layout_dyn_common::needed::kept_by_selection(dsos, used_dsos, needed)
    else {
        return;
    };
    let wanted: FxHashSet<GlobalId> = (kept.libraries(dsos, needed).into_iter())
        .flat_map(|dso| bald_dynamic::export_candidate_names(std::slice::from_ref(dso), &[]))
        .filter_map(|name| resolution.lookup_idx(name))
        .map(|gidx| exported_spelling(files, resolution, gidx))
        .collect();
    let mut index = 0;
    exports.retain(|gidx| {
        index += 1;
        let keep = index <= library_exports || wanted.contains(gidx);
        if !keep {
            explicit_ver.remove(gidx);
        }
        keep
    });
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
        pie_loader,
        script,
        gc_sections: _,
        allow_shlib_undefined: _,
        lld_exports: _,
        needed,
    } = opts;
    // A script's assignments define symbols as an object would, and ld
    // exports them alike: `g = 5;` in a shared library's script is in
    // its .dynsym. (HIDDEN ones are hidden by now.)
    let mut script_defined: FxHashSet<&[u8]> = script
        .map(|sc| {
            sc.symbols()
                .iter()
                .map(|(name, ..)| name.as_bytes())
                .collect()
        })
        .unwrap_or_default();
    for (&id, original) in resolution.rejected_symbols.iter() {
        if original.original.is_none() {
            script_defined.remove(resolution.globals[id.index()].name);
        }
    }
    // An executable given only a dynamic list exports exactly the symbols the
    // list names: a selective --export-dynamic.
    let list_only_exports = !shared && !export_dynamic && dynamic_list.is_some();
    // Settled once: this classification runs per global, and an
    // export-dynamic Rust executable has hundreds of thousands of them.
    let has_excluded_lto = !excluded_lto_symbols.is_empty();
    let mut exports: Vec<GlobalId> = Vec::new();
    let mut export_node = bald_version_script::ExportNodes::default();
    // Symbols carrying an explicit `.symver` version: gidx -> (version, default).
    // Their versym comes from this version, not the version-script node.
    let mut explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)> = FxHashMap::default();
    if shared || export_dynamic || list_only_exports {
        // Export-dynamic Rust executables can have hundreds of thousands of
        // resolved globals. Classification is independent per global and the
        // indexed parallel collect preserves resolution order, which is also
        // dynsym order. Keep ordinary export tables serial to avoid paying a
        // pool dispatch for a sub-millisecond scan.
        let exported_vis = |g: &Global| {
            // A dynamic list on an executable is an export filter, not an
            // export switch: only the named symbols join .dynsym. In a shared
            // library, or beside --export-dynamic, it filters nothing — there
            // it only decides what stays interposable.
            if list_only_exports
                && !dynamic_list.is_some_and(|list| {
                    list.matches(
                        g.name,
                        matches!(
                            g.def,
                            Definition::Common { .. } | Definition::DiscardedCommon { .. }
                        ) || {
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
                    // Lookup aliases for a default version share its
                    // definition; only the canonical spelling is exported.
                    // An object naming no versions has no such alias, and
                    // skips measuring every (long, mangled) definition name.
                    if obj.versioned_globals {
                        let definition_name = obj.sym_name(&obj.symbols[r.sym.index()]);
                        if definition_name != g.name && definition_name.contains(&b'@') {
                            return false;
                        }
                    }
                    // --exclude-libs: definitions pulled from the named
                    // archives are treated as hidden for export purposes.
                    // After LTO the defining file is the plugin's own object,
                    // so the file-name test cannot see where the symbol came
                    // from; the names recorded at claim time carry it across.
                    if archive_member_is_excluded(
                        obj.name,
                        obj.origin.archive_name_len(),
                        exclude_libs,
                    ) || (has_excluded_lto && excluded_lto_symbols.contains(g.name))
                    {
                        return false;
                    }
                    // STV_DEFAULT (0) and STV_PROTECTED (3) are both exported;
                    // protected additionally binds non-interposably (below).
                    // STV_HIDDEN (2) / STV_INTERNAL (1) stay module-internal.
                    matches!(g.visibility(), 0 | 3)
                }
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => {
                    matches!(g.visibility(), 0 | 3)
                }
                // A `--defsym` alias of a symbol the linker makes is a
                // definition the command line asked for, which GNU ld and
                // lld export.
                Definition::LinkerDefined
                    if bald_resolve_types::start_stop_suffix(g.name).is_some()
                        || script_defined.contains(g.name)
                        || (resolution.linker_aliases.iter())
                            .any(|&(alias, _)| alias == g.name) =>
                {
                    matches!(g.visibility(), 0 | 3)
                }
                // `--defsym name=value` (and `--just-symbols`) names a fixed
                // address the library exports as SHN_ABS, as GNU ld does.
                Definition::Absolute(_) => matches!(g.visibility(), 0 | 3),
                // Linker-defined symbols (_GLOBAL_OFFSET_TABLE_, _end, …)
                // are module-internal; real linkers keep them out of a
                // shared library's exported dynsym.
                _ => false,
            }
        };
        if version_script.is_none() {
            // The overwhelmingly common path needs only the global index, so
            // keep the classified table narrow: detect the rare `.symver`
            // spelling during the same pass, and only then build its owned
            // side table.
            use std::sync::atomic::{AtomicBool, Ordering};
            let has_symver = AtomicBool::new(false);
            let classify = |(gidx, g): (usize, &Global)| {
                if !exported_vis(g) {
                    return None;
                }
                if g.name.contains(&b'@') {
                    has_symver.store(true, Ordering::Relaxed);
                }
                Some(GlobalId::from_usize_unchecked(gidx))
            };
            exports = scan_globals(&resolution.globals, classify);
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
            let classify = |(gidx, g): (usize, &Global)| {
                if !exported_vis(g) {
                    return None;
                }
                // A `.symver` name (foo@VER / foo@@VER) exports under its
                // base name, which only VER's own node may hide.
                let symver = split_symver(g.name).1;
                Some((
                    GlobalId::from_usize_unchecked(gidx),
                    vs.classify_global(&resolution.globals, gidx, g.name, false)?,
                    symver.map(|(version, default)| (version.to_vec(), default)),
                ))
            };
            let classified = scan_globals(&resolution.globals, classify);
            exports.reserve(classified.len());
            explicit_ver.reserve(classified.len().min(64));
            for (gidx, version, symver) in classified {
                exports.push(gidx);
                if let bald_version_script::ExportVersion::Node(node) = version {
                    export_node.insert(resolution.globals.len(), gidx.index(), node);
                }
                if let Some(symver) = symver {
                    explicit_ver.insert(gidx, symver);
                }
            }
        }
    }

    // A shared library cannot define a version nothing declares: GNU ld
    // ("version node not found") and lld both refuse `foo@VER` when no
    // version-script node is named VER, script or no script.
    if shared {
        let declared = |version: &[u8]| {
            version_script.is_some_and(|script| {
                (script.nodes.iter())
                    .any(|node| node.name.as_deref().map(str::as_bytes) == Some(version))
            })
        };
        if let Some(&global) = (explicit_ver.iter())
            .filter(|(_, (version, _))| !declared(version))
            .map(|(global, _)| global)
            .min()
        {
            let g = &resolution.globals[global.index()];
            let file = match g.def {
                Definition::Section(r) => files[r.file.index()].name,
                _ => "<internal>",
            };
            return Err(bald_error::message(
                bald_error::ErrorKind::MalformedInput,
                format!(
                    "{file}: version node not found for symbol {} (no version script node defines its version)",
                    String::from_utf8_lossy(g.name)
                ),
            )
            .into_anyhow());
        }
    }

    // --no-undefined-version: every EXACT name a version script mentions
    // must correspond to a defined symbol (globs are exempt — they may
    // match nothing). rustc passes this on every dylib it links.
    // Like GNU ld, a name counts as defined for its node when the plain name
    // takes that node's version, or when `name@VER`/`name@@VER` is defined.
    if no_undefined_version && let Some(vs) = version_script {
        let defined = |name: &[u8]| {
            resolution.lookup(name).is_some_and(|g| {
                !matches!(
                    g.def,
                    Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. }
                )
            })
        };
        for (name, version, assigned) in vs.exact_globals() {
            let versioned = |separator: &[u8]| {
                version
                    .is_some_and(|version| defined(&[name, separator, version.as_bytes()].concat()))
            };
            if !(assigned && defined(name)) && !versioned(b"@") && !versioned(b"@@") {
                return Err(bald_error::invalid_invocation(format!(
                    "version script assigns version to undefined symbol `{}` (--no-undefined-version)",
                    String::from_utf8_lossy(name)
                )));
            }
        }
    }

    let library_exports = exports.len();
    // Auto-exports for executables. A regular definition (section or
    // common) whose name a participating shared library also DEFINES or
    // REFERENCES must appear in the executable's dynsym even without
    // --export-dynamic: the runtime linker resolves the library's
    // references through the global scope, and the executable's copy —
    // which every internal reference already binds to — has to be findable
    // there or the library binds its own interposable copy and the two
    // halves of the program silently disagree. GNU ld and mold both export
    // exactly this set. Internal
    // binding is unaffected — these names never enter `preemptible`.
    if !shared && !export_dynamic && !dsos.is_empty() {
        let mut seen: FxHashSet<GlobalId> = exports.iter().copied().collect();
        let mut consider = |gidx: GlobalId| {
            let gidx = exported_spelling(files, resolution, gidx);
            if !seen.insert(gidx) {
                return;
            }
            let g = &resolution.globals[gidx.index()];
            let exported_vis = match g.def {
                Definition::Section(r) => {
                    let obj = &files[r.file.index()];
                    !archive_member_is_excluded(
                        obj.name,
                        obj.origin.archive_name_len(),
                        exclude_libs,
                    ) && matches!(g.visibility(), 0 | 3)
                }
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => {
                    matches!(g.visibility(), 0 | 3)
                }
                _ => false,
            };
            if !exported_vis {
                return;
            }
            // A version script binds these as it binds any export: its node
            // versions the name, so a library asking for its own `foo@V`
            // is not handed this one, and `local:` keeps the name in (as
            // lld does; GNU ld refuses the link).
            if let Some(script) = version_script {
                let Some(version) =
                    script.classify_global(&resolution.globals, gidx.index(), g.name, false)
                else {
                    return;
                };
                if let bald_version_script::ExportVersion::Node(node) = version {
                    export_node.insert(resolution.globals.len(), gidx.index(), node);
                }
            }
            if let Some((version, default)) = split_symver(g.name).1 {
                explicit_ver.insert(gidx, (version.to_vec(), default));
            }
            exports.push(gidx);
        };
        // Nearly every DSO name misses the regular-definition table. Probe
        // them all in parallel, then admit the hits serially in DSO order,
        // which is the export order.
        // `--gc-sections` may have probed the same list already.
        let names = bald_dynamic::export_candidate_names(dsos, &needed.libraries);
        let found: Vec<Option<GlobalId>> = if resolution.dso_name_globals.len() == names.len() {
            resolution.dso_name_globals.clone()
        } else {
            names
                .par_iter()
                .map(|name| resolution.lookup_idx(name))
                .collect()
        };
        for gidx in found.into_iter().flatten() {
            consider(gidx);
        }
    }

    // Preemptibility. An exported definition in a shared library can be
    // interposed at load time (LD_PRELOAD, link order), so references to it
    // must stay loader-mediated: calls through a PLT, GOT slots as GLOB_DAT,
    // 64-bit data references as symbolic dynamic relocations. IFUNCs always
    // bind directly (their canonical-stub protocol is module-internal).
    //
    // Symbolic binding opts back into direct binding for every export except
    // an exception list: -Bsymbolic has none, -Bsymbolic-functions exempts
    // data, and a --dynamic-list* names its own, which replaces the data
    // exemption rather than adding to it (settled in `dynamic_data`).
    // --export-dynamic-symbol* names exceptions without switching symbolic
    // binding on, so a library given only those keeps interposable exports.
    let symbolic_all = bsymbolic != bald_args_elf::Bsymbolic::Off || dynamic_list_symbolic;
    // -Bsymbolic-non-weak(-functions) leave WEAK definitions interposable,
    // as lld does: being overridable is what weak means.
    let weak_interposable = matches!(
        bsymbolic,
        bald_args_elf::Bsymbolic::NonWeak | bald_args_elf::Bsymbolic::NonWeakFunctions
    );
    let ifunc_interposable = dynamic_list.is_none()
        && matches!(
            bsymbolic,
            bald_args_elf::Bsymbolic::Functions | bald_args_elf::Bsymbolic::NonWeakFunctions
        );
    let listed = |gidx: GlobalId, is_data: bool| {
        (dynamic_data && is_data)
            || dynamic_list
                .is_some_and(|list| list.matches(resolution.globals[gidx.index()].name, is_data))
    };
    let preemptible = if shared
        && (!symbolic_all || dynamic_list.is_some() || dynamic_data || weak_interposable)
    {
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
            // An IFUNC is interposable like any default-visibility export, as
            // in GNU ld: the library reaches it through its GOT and exports
            // the resolver; only a protected one binds here.
            if is_protected {
                return false;
            }
            // -Bsymbolic-functions binds STT_FUNC only, as in lld: an IFUNC
            // stays interposable so its address is the same in every module.
            if is_ifunc && ifunc_interposable {
                return true;
            }
            // --dynamic-list-data names data symbols, which is STT_OBJECT and
            // COMMON — not merely "everything that is not a function".
            let is_data = match resolution.globals[gidx.index()].def {
                Definition::Section(r) => {
                    files[r.file.index()].symbols[r.sym.index()].sym_type() == STT_OBJECT
                }
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => true,
                _ => false,
            };
            if listed(gidx, is_data) {
                return true;
            }
            if weak_interposable
                && let Definition::Section(r) = resolution.globals[gidx.index()].def
                && files[r.file.index()].symbols[r.sym.index()].binding() == STB_WEAK
            {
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
    let has_ifuncs = files.par_iter().any(|obj| obj.has_ifunc);
    // One dense flag byte per global answers every per-relocation predicate
    // below — the scan's hottest loads were the three-deep resolution
    // chains this replaces.
    // A weak reference nothing defines is the loader's to bind when there
    // is a loader — unless `-z nodynamic-undefined-weak` settles it to zero.
    let loader_present = shared || !dsos.is_empty() || pie_loader;
    let dynamic_weak_undefs = loader_present && dynamic_undefined_weak != Some(false);
    let gflags =
        bald_reloc::build_global_flags(files, resolution, &preemptible, dynamic_weak_undefs);
    // A fully static link has no interposable symbol anywhere; the scan's
    // fast path skips import collection wholesale on that basis.
    let has_interposable = gflags
        .iter()
        .any(|&f| f & bald_reloc_scan::GF_INTERPOSABLE != 0);
    // Few links define an absolute symbol; only those check PC-relative
    // references for one. (Folded a chunk at a time, which vectorizes.)
    let has_absolute = gflags.chunks(256).any(|chunk| {
        chunk.iter().fold(false, |found, &f| {
            found | bald_reloc_scan::absolute_global(f)
        })
    });
    Ok(ScanPrepare {
        exports,
        library_exports,
        export_node,
        explicit_ver,
        preemptible,
        gflags,
        has_interposable,
        has_absolute,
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
        library_exports,
        export_node,
        explicit_ver,
        preemptible,
        mut gflags,
        has_interposable,
        has_absolute,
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
                pic,
                has_ifuncs,
                has_interposable,
            },
        },
        x86: X86ScanOptions {
            has_interposable,
            has_absolute,
            pie: pic,
            no_reloc_overflow: opts.x86_no_reloc_overflow,
            relax: opts.x86_relax,
            far_got: opts.x86_far_got,
            keep_slots: !opts.x86_relax || !pic || opts.x86_far_got.is_some(),
        },
        arm: opts.arm,
    };
    // Preserve GNU ld's GOT/PLT demands and imports from NOLOAD inputs,
    // while suppressing their ordinary source-word relocations.
    let noload = opts
        .prepare
        .script
        .filter(|script| bald_layout_script_flags::has_noload(script));
    let per_file_got: Vec<ScanResult> =
        par_collect_ok(files.par_iter().enumerate().map(|(file_idx, obj)| {
            let mut result = scan_file(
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
            )?;
            if !result.absolute_sites.is_empty()
                && (noload.is_some()
                    || obj.sections.iter().enumerate().any(|(index, section)| {
                        section.sh_type == SHT_NOBITS && !obj.relas.get(index).is_empty()
                    }))
            {
                noload::filter_sites(
                    &mut result,
                    noload,
                    obj,
                    resolution,
                    &gflags,
                    FileId::from_usize_unchecked(file_idx),
                    opts,
                )?;
            }
            Ok(result)
        }))?;

    Ok(ScanPre {
        exports,
        library_exports,
        export_node,
        explicit_ver,
        preemptible,
        global_flags: gflags,
        per_file_got,
    })
}
