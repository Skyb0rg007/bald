mod dispatch;
mod noload;

use anyhow::Result;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_elf_types::{Arch, SHT_NOBITS, STT_OBJECT};
use bald_input_origin::archive_member_is_excluded;
use bald_input_storage::par_collect_ok;
use bald_input_types::{DsoId, FileId, FileRef, GlobalId, InputSectionId, SectionFold};
use bald_layout_dyn_common::split_symver;
use bald_layout_placement::Placement;
use bald_layout_types::GlobalSet;
use bald_reloc_scan::{
    GF_INTERPOSABLE, GF_NOTEXT_WORD, GF_UNDEFINED_WEAK, ScanCommonInputs, ScanContext, ScanInputs,
    ScanResult, X86ScanOptions,
};
use bald_resolve_types::{Definition, Global, Resolution};

use dispatch::scan_file;

pub struct ScanPre {
    pub exports: Vec<GlobalId>,
    /// Lookups in `export_candidate_names` order, when the export scan made them.
    pub dso_name_globals: Vec<Option<GlobalId>>,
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
    pub diagnostics: Option<&'a bald_args_diagnostics::Diagnostics>,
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
    pub pie: bool,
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
    /// A PIC image whose `-z notext` would keep read-only words dynamic
    /// (`bald_reloc_scan::notext_words`): a loader-bound weak reference's
    /// too (`GF_NOTEXT_WORD`), which `-z text` then refuses.
    pub notext_weak_words: bool,
}

#[derive(Clone, Copy)]
pub struct ScanOptions<'a> {
    pub arch: Arch,
    pub pie: bool,
    pub pack_relative_relocs: bool,
    pub arm: bald_args_elf::ArmOptions,
    pub x86_no_reloc_overflow: bool,
    /// `-z notext` keeps read-only absolute words dynamic
    /// (`bald_reloc_scan::notext_words`).
    pub notext_words: bool,
    /// `bald_reloc_scan::notext_protected_words`.
    pub notext_protected: bool,
    pub no_copy_reloc: bool,
    /// x86-64 and AArch64 GOT-load relaxation (off under `--no-relax`).
    pub x86_relax: bool,
    /// Targets whose relaxed GOT loads an earlier layout found out of reach.
    pub x86_far_got: Option<&'a rustc_hash::FxHashSet<bald_got_types::GotTarget>>,
    pub prepare: ScanPrepareOptions<'a>,
}

/// The resolution-dependent, section-independent half of the dynamic scan.
///
/// This deliberately contains no placement or output-section input: layout
/// can run it alongside `bin_core`, then hand the resulting dense symbol
/// flags to the live-section relocation walk once placements exist.
pub struct ScanPrepare {
    exports: Vec<GlobalId>,
    dso_name_globals: Vec<Option<GlobalId>>,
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
/// The global an executable exports for `gidx`: a plain name `foo@@V`
/// answers is only that definition's lookup alias, and the versioned global
/// is the one to export.
fn exported_spelling(files: &[FileRef], resolution: &Resolution, gidx: GlobalId) -> GlobalId {
    if let Definition::Section(r) = resolution.globals[gidx.index()].def
        && (resolution.globals[gidx.index()].version_alias
            || files[r.file.index()].versioned_globals)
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
        diagnostics,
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
        pie,
        script,
        gc_sections: _,
        allow_shlib_undefined: _,
        lld_exports,
        needed,
        notext_weak_words,
    } = opts;
    // A script's assignments define symbols as an object would, and ld
    // exports them alike: `g = 5;` in a shared library's script is in
    // its .dynsym. (HIDDEN ones are hidden by now.)
    let mut script_defined: FxHashSet<&[u8]> = script
        .map(|sc| sc.symbols().iter().map(|(name, ..)| *name).collect())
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
    let mut dso_name_globals = Vec::new();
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
            if g.version_alias {
                return false;
            }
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
                                Definition::Common { .. }
                                | Definition::LinkerDefined
                                | Definition::Absolute { .. }
                                | Definition::WeakUndef
                                | Definition::DeferredUndef
                                | Definition::Dynamic { .. }
                                | Definition::DiscardedCommon { .. } => false,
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
                    // --exclude-libs: definitions pulled from the named
                    // archives are treated as hidden for export purposes.
                    // After LTO the defining file is the plugin's own object,
                    // so the file-name test cannot see where the symbol came
                    // from; the names recorded at claim time carry it across.
                    if archive_member_is_excluded(
                        obj.name,
                        obj.origin.archive_name_len(),
                        exclude_libs,
                        lld_exports,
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
                // lld export; so is a standard bound (`_end`, `__bss_start`).
                Definition::LinkerDefined
                    if bald_resolve_types::start_stop_suffix(g.name).is_some()
                        || bald_resolve_types::STANDARD_LINKER_SYMBOLS.contains(&g.name)
                        || script_defined.contains(g.name)
                        || (resolution.linker_aliases.iter())
                            .any(|&(alias, _)| alias == g.name) =>
                {
                    matches!(g.visibility(), 0 | 3)
                }
                // `--defsym name=value` (and `--just-symbols`) names a fixed
                // address the library exports as SHN_ABS, as GNU ld does.
                Definition::Absolute { .. } => matches!(g.visibility(), 0 | 3),
                // Other linker-defined symbols (_GLOBAL_OFFSET_TABLE_,
                // __ehdr_start, …) are module-internal; real linkers keep
                // them out of a shared library's exported dynsym.
                Definition::LinkerDefined
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. } => false,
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
                if lld_exports && !shared {
                    let defaults: FxHashSet<_> = exports
                        .iter()
                        .filter_map(|&id| {
                            let (base, version) = split_symver(resolution.globals[id.index()].name);
                            version.is_some_and(|(_, default)| default).then_some(base)
                        })
                        .collect();
                    exports.retain(|&id| {
                        let (base, version) = split_symver(resolution.globals[id.index()].name);
                        !version.is_some_and(|(_, default)| !default && defaults.contains(base))
                    });
                }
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
                let version = if lld_exports
                    && matches!(g.def, Definition::LinkerDefined)
                    && bald_resolve_types::start_stop_suffix(g.name).is_some()
                {
                    bald_version_script::ExportVersion::Base
                } else if matches!(
                    g.def,
                    Definition::Absolute {
                        version_name: true,
                        ..
                    }
                ) {
                    bald_version_script::ExportVersion::Node(
                        vs.nodes
                            .iter()
                            .position(|node| node.name().is_some_and(|name| name == g.name))
                            .expect("version-name definition has a version node"),
                    )
                } else {
                    vs.classify_global(&resolution.globals, gidx, g.name, false)?
                };
                Some((
                    GlobalId::from_usize_unchecked(gidx),
                    version,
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
            version.is_empty()
                || version_script.is_some_and(|script| {
                    (script.nodes.iter())
                        .any(|node| node.name().map(|name| name.as_ref()) == Some(version))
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
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => "<internal>",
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

    explicit_ver.retain(|_, (version, _)| !version.is_empty());

    if let Some(script) = version_script {
        bald_layout_version_checks::check(
            script,
            resolution,
            no_undefined_version,
            &explicit_ver,
            diagnostics,
        )?;
    }

    // GNU emits version-node ABS symbols even without --export-dynamic.
    if !shared
        && !export_dynamic
        && !lld_exports
        && let Some(script) = version_script
    {
        for (index, node) in script.nodes.iter().enumerate() {
            if let Some(id) = node
                .name()
                .and_then(|name| resolution.lookup_idx(name.as_ref()))
                && matches!(
                    resolution.globals[id.index()].def,
                    Definition::Absolute {
                        version_name: true,
                        ..
                    }
                )
            {
                exports.push(id);
                export_node.insert(resolution.globals.len(), id.index(), index);
            }
        }
    }
    let library_exports = exports.len();
    // Auto-exports for executables. An output definition (including a
    // script or command-line one) a participating shared library DEFINES or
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
                    // After LTO the names recorded at claim time say what
                    // --exclude-libs hides, as in the export scan above.
                    !archive_member_is_excluded(
                        obj.name,
                        obj.origin.archive_name_len(),
                        exclude_libs,
                        lld_exports,
                    ) && !(has_excluded_lto && excluded_lto_symbols.contains(g.name))
                        && matches!(g.visibility(), 0 | 3)
                }
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => {
                    matches!(g.visibility(), 0 | 3)
                }
                Definition::LinkerDefined => {
                    matches!(g.visibility(), 0 | 3)
                        && (script_defined.contains(g.name)
                            || resolution.is_defsym_alias(gidx)
                            || resolution.start_stop_defined.contains(&gidx)
                            || bald_resolve_types::STANDARD_LINKER_SYMBOLS.contains(&g.name))
                }
                Definition::Absolute { .. } => matches!(g.visibility(), 0 | 3),
                Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. } => {
                    false
                }
            };
            if !exported_vis {
                return;
            }
            // A version script binds these as it binds any export: its node
            // versions the name, so a library asking for its own `foo@V`
            // is not handed this one, and `local:` keeps the name in (as
            // lld does; GNU ld refuses the link).
            if let Some(script) = version_script.filter(|_| {
                !(lld_exports
                    && matches!(g.def, Definition::LinkerDefined)
                    && bald_resolve_types::start_stop_suffix(g.name).is_some())
            }) {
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
        // GC or ICF may have probed this complete, immutable input list
        // already. Reuse its answers without rebuilding the name list.
        let found: Vec<Option<GlobalId>> = if !resolution.dso_name_globals.is_empty() {
            resolution.dso_name_globals.clone()
        } else {
            bald_dynamic::export_candidate_names(dsos, &needed.libraries)
                .par_iter()
                .map(|name| resolution.lookup_idx(name))
                .collect()
        };
        for gidx in found.iter().copied().flatten() {
            consider(gidx);
        }
        dso_name_globals = found;
    }

    let binding = bald_layout_dyn_common::binding::BindingPolicy {
        shared,
        bsymbolic,
        dynamic_list,
        dynamic_list_symbolic,
        dynamic_data,
        version_script,
        exclude_libs,
        lld: lld_exports,
        excluded_lto_symbols,
    };
    let preemptible = if binding.may_preempt_any(files) {
        let classify = |&gidx: &GlobalId| binding.preemptible_export(files, resolution, gidx);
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
    // LLD binds weak references to zero when only an interpreter is present.
    // Preserve an explicit request for dynamic weak binding in that case.
    let loader_present = shared
        || !dsos.is_empty()
        || pie_loader && (!lld_exports || dynamic_undefined_weak == Some(true))
        || pie && lld_exports && dynamic_undefined_weak == Some(true);
    let loader_weak = if !loader_present || dynamic_undefined_weak == Some(false) {
        0
    } else if notext_weak_words {
        GF_INTERPOSABLE | GF_UNDEFINED_WEAK | GF_NOTEXT_WORD
    } else {
        GF_INTERPOSABLE | GF_UNDEFINED_WEAK
    };
    let gflags = bald_reloc::build_global_flags(
        files,
        resolution,
        &preemptible,
        loader_weak,
        shared || lld_exports,
        !lld_exports
            && !shared
            && dynamic_undefined_weak != Some(true)
            && files
                .iter()
                .find(|file| file.e_machine != 0)
                .is_some_and(|file| {
                    matches!(
                        file.e_machine,
                        bald_elf_types::EM_386 | bald_elf_types::EM_X86_64
                    )
                }),
    );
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
        dso_name_globals,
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
        dso_name_globals,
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
    if matches!(opts.arch, Arch::Ppc64 | Arch::Ppc64Be) {
        bald_reloc_scan_ppc64::record_local_entries(files, resolution, &mut gflags);
    }
    // Scan relocations per file, then merge GOT demands in input order for
    // deterministic slot assignment. Indexed collect + serial unwrap preserves
    // diagnostic order; see `par_collect_ok`.
    let scan_context = ScanContext {
        arch: opts.arch,
        lld: opts.prepare.lld_exports,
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
                lld: opts.prepare.lld_exports,
                no_copy_reloc: opts.no_copy_reloc,
                notext_words: opts.notext_words,
                notext_protected: opts.notext_protected,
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
        dso_name_globals,
        library_exports,
        export_node,
        explicit_ver,
        preemptible,
        global_flags: gflags,
        per_file_got,
    })
}
