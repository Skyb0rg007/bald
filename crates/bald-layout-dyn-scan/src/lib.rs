mod dispatch;
mod ifunc_binding;
mod noload;
use anyhow::Result;
use bald_elf_types::{Arch, EM_ARM, EM_PPC, EM_SPARCV9, SHT_NOBITS, STT_OBJECT};
use bald_input_origin::archive_member_is_excluded;
use bald_input_storage::par_collect_ok;
use bald_input_types::{DsoId, FileId, FileRef, GlobalId, InputSymbolId};
use bald_layout_dyn_common::export_versions::{exported_spelling, lookup_export};
use bald_layout_dyn_common::split_symver;
use bald_layout_placement::Placement;
use bald_layout_types::GlobalSet;
use bald_reloc_scan::{GF_INTERPOSABLE, GF_NOTEXT_WORD, GF_UNDEFINED_WEAK};
use bald_reloc_scan::{ScanCommonInputs, ScanContext, ScanInputs, ScanResult, X86ScanOptions};
use bald_resolve_types::{Definition, Global, Resolution};
use dispatch::scan_file;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
pub struct ScanPre {
    pub direct_sites: Option<Box<bald_reloc_recovery_records::DirectSites>>,
    pub exports: Vec<GlobalId>,
    pub dso_name_globals: Vec<Option<GlobalId>>,
    pub library_exports: usize,
    pub export_node: bald_version_script::ExportNodes,
    pub explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    pub global_flags: Vec<u8>,
    pub per_file_got: Vec<ScanResult>,
    pub ifunc_exports: Vec<InputSymbolId>,
}
#[derive(Clone, Copy)]
pub struct ScanPrepareOptions<'a> {
    pub memtag: bool,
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
    pub pie_loader: bool,
    pub no_dynamic_linker: bool,
    pub pie: bool,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub gc_sections: bool,
    pub allow_shlib_undefined: bool,
    pub lld_exports: bool,
    pub needed: &'a bald_layout_dyn_common::needed::NeededLibraries<'a>,
    pub notext_weak_words: bool,
}
#[derive(Clone, Copy)]
pub struct ScanOptions<'a> {
    pub emit_symtab: bool,
    pub tls_ie_layout: bool,
    pub noinhibit_exec: bool,
    pub arch: Arch,
    pub pie: bool,
    pub pack_relative_relocs: bool,
    pub arm: bald_args_elf::ArmOptions,
    pub x86_no_reloc_overflow: bool,
    pub notext_words: bool,
    pub notext_protected: bool,
    pub no_copy_reloc: bool,
    pub x86_relax: bool,
    pub x86_far_got: Option<&'a rustc_hash::FxHashSet<bald_got_types::GotTarget>>,
    pub prepare: ScanPrepareOptions<'a>,
}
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
    ifunc_exports: Vec<InputSymbolId>,
}
mod collected;
pub fn drop_unneeded_exports(
    (files, dsos): (&[FileRef], &[bald_dynamic::SharedObject]),
    resolution: &Resolution,
    opts: &ScanPrepareOptions<'_>,
    used_dsos: &FxHashSet<DsoId>,
    (exports, library_exports): (&mut Vec<GlobalId>, usize),
    explicit_ver: &mut FxHashMap<GlobalId, (Vec<u8>, bool)>,
    bindings: (&mut GlobalSet, &mut [u8], &mut Vec<GlobalId>),
) {
    bald_layout_gnu_got_exports::drop_unneeded_exports(
        (files, dsos),
        resolution,
        (opts.lld_exports, opts.shared, opts.needed, opts.script, opts.dynamic_undefined_weak == Some(true)),
        used_dsos,
        (exports, library_exports),
        explicit_ver,
        bindings,
    );
}
pub fn scan_prepare(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    opts: ScanPrepareOptions<'_>,
) -> Result<ScanPrepare> {
    let ScanPrepareOptions {
        memtag,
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
        no_dynamic_linker,
        pie,
        script,
        lld_exports,
        needed,
        notext_weak_words,
        ..
    } = opts;
    let mut script_defined: FxHashSet<&[u8]> =
        script.map(|sc| sc.symbols().iter().map(|(name, ..)| *name).collect()).unwrap_or_default();
    for (&id, original) in resolution.rejected_symbols.iter() {
        if original.original.is_none() {
            script_defined.remove(resolution.globals[id.index()].name());
        }
    }
    let (gnu_executable_tls, gnu_weak_executable_tls) =
        bald_layout_gnu_got_exports::tls_binding(files, !lld_exports && !shared, pie_loader || !dsos.is_empty(), pie);
    let list_only_exports = !shared && !export_dynamic && dynamic_list.is_some();
    let has_ifuncs = files.par_iter().any(|obj| obj.symbol_features.has_ifunc());
    let collect_ifuncs = shared
        && !lld_exports
        && has_ifuncs
        && files.first().is_some_and(|file| matches!(file.e_machine, EM_ARM | EM_PPC | EM_SPARCV9));
    let ifunc_exports = std::sync::Mutex::new(Vec::new());
    let record_ifunc = |global: &Global| {
        if let Definition::Section(origin) = global.def
            && files[origin.file.index()].symbols[origin.sym.index()].sym_type() == bald_elf_types::STT_GNU_IFUNC
            && (global.visibility() == 3 || files[origin.file.index()].e_machine == EM_ARM)
        {
            ifunc_exports.lock().unwrap().push(origin);
        }
    };
    let has_excluded_lto = !excluded_lto_symbols.is_empty();
    let discarded_script = script.filter(|script| {
        lld_exports
            && (script.discards_orphans()
                || script.commands().iter().any(|command| matches!(command, bald_script_sections::Command::Discard(_))))
    });
    let discarded = |origin: InputSymbolId| {
        let object = files[origin.file.index()];
        discarded_script.is_some_and(|script| {
            object.sym_real_section(origin.sym.index()).is_some_and(|section| {
                let header = &object.sections[section.index()];
                matches!(
                    script.place(object.origin.source(object.name), object.section_name(header), header.sh_flags),
                    Some(bald_script_sections::Place::Discard)
                )
            })
        })
    };
    let mut exports: Vec<GlobalId> = Vec::new();
    let mut dso_name_globals = Vec::new();
    let mut export_node = bald_version_script::ExportNodes::default();
    let mut explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)> = FxHashMap::default();
    if shared || export_dynamic || list_only_exports {
        let nonexported_versions = std::sync::Mutex::new(Vec::new());
        let remember_nonexported = |index: usize, global: &Global, parsed: Option<Option<(&[u8], bool)>>| {
            let unversioned_input =
                matches!(global.def, Definition::Section(origin) if !files[origin.file.index()].versioned_globals);
            let excluded = lld_exports
                && matches!(global.def, Definition::Section(origin) if {
                    let obj = &files[origin.file.index()];
                    archive_member_is_excluded(obj.name, obj.origin.archive_name_len(), exclude_libs, true)
                        || has_excluded_lto && excluded_lto_symbols.contains(global.name())
                });
            if !excluded
                && !global.version_alias
                && !unversioned_input
                && (shared || lld_exports)
                && !matches!(global.def, Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. })
                && let Some((version, default)) = parsed.unwrap_or_else(|| split_symver(global.name()).1)
            {
                nonexported_versions
                    .lock()
                    .unwrap()
                    .push((GlobalId::from_usize_unchecked(index), (version.to_vec(), default)));
            }
        };
        let exported_vis = |id: GlobalId, g: &Global| {
            if g.version_alias {
                return false;
            }
            if list_only_exports
                && !dynamic_list.is_some_and(|list| {
                    list.matches(
                        g.name(),
                        matches!(g.def, Definition::Common { .. } | Definition::DiscardedCommon { .. }) || {
                            g.def
                                .section()
                                .is_some_and(|r| files[r.file.index()].symbols[r.sym.index()].sym_type() == STT_OBJECT)
                        },
                    )
                })
            {
                return false;
            }
            let visible = matches!(g.visibility(), 0 | 3);
            match g.def {
                Definition::Section(r) => {
                    let obj = &files[r.file.index()];
                    if discarded(r) {
                        return false;
                    }
                    if (archive_member_is_excluded(obj.name, obj.origin.archive_name_len(), exclude_libs, lld_exports)
                        || (has_excluded_lto && excluded_lto_symbols.contains(g.name())))
                        && !(lld_exports
                            && resolution.lookup_idx(g.name()).is_some_and(|id| resolution.is_defsym_alias(id)))
                    {
                        return false;
                    }
                    visible
                }
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => visible,
                Definition::LinkerDefined
                    if bald_resolve_types::start_stop_suffix(g.name()).is_some()
                        || ((bald_resolve_types::STANDARD_LINKER_SYMBOLS.contains(&g.name())
                            || !lld_exports && bald_elf_reserved_symbols::gnu_export_bound(g.name()))
                            || !lld_exports && !shared && g.name() == b"__executable_start")
                        || g.name() == b"__global_pointer$"
                        || script_defined.contains(g.name())
                        || (resolution.linker_aliases.iter()).any(|&(alias, _)| alias == g.name()) =>
                {
                    visible
                        || !lld_exports
                            && resolution.start_stop_defined.contains(&id)
                            && !resolution.is_defsym_alias(id)
                }
                Definition::Absolute { .. } => visible,
                Definition::WeakUndef if gnu_weak_executable_tls && g.tls & bald_resolve_types::TLS_REFERENCE != 0 => {
                    visible
                }
                Definition::LinkerDefined | Definition::WeakUndef => false,
                Definition::DeferredUndef | Definition::Dynamic { .. } => false,
            }
        };
        if version_script.is_none() {
            use std::sync::atomic::{AtomicBool, Ordering};
            let has_symver = AtomicBool::new(false);
            let classify = |(gidx, g): (usize, &Global)| {
                if !exported_vis(GlobalId::from_usize_unchecked(gidx), g) {
                    remember_nonexported(gidx, g, None);
                    return None;
                }
                if g.name().contains(&b'@') {
                    has_symver.store(true, Ordering::Relaxed);
                }
                Some(GlobalId::from_usize_unchecked(gidx))
            };
            exports = bald_layout_gnu_got_exports::scan_exports(
                &resolution.globals,
                classify,
                collect_ifuncs.then_some(&record_ifunc),
            );
            if has_symver.load(Ordering::Relaxed) {
                if lld_exports && !shared {
                    let defaults: FxHashSet<_> = exports
                        .iter()
                        .filter_map(|&id| {
                            let (base, version) = split_symver(resolution.globals[id.index()].name());
                            version.is_some_and(|(_, default)| default).then_some(base)
                        })
                        .collect();
                    exports.retain(|&id| {
                        let (base, version) = split_symver(resolution.globals[id.index()].name());
                        !version.is_some_and(|(_, default)| !default && defaults.contains(base))
                    });
                }
                let versions: Vec<_> = exports
                    .par_iter()
                    .filter_map(|&gidx| {
                        split_symver(resolution.globals[gidx.index()].name())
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
                if !exported_vis(GlobalId::from_usize_unchecked(gidx), g) {
                    remember_nonexported(gidx, g, None);
                    return None;
                }
                // A definition from a string table without '@' has an unversioned name.
                let unversioned = matches!(g.def, Definition::Section(o) if !files[o.file.index()].versioned_globals);
                let symver = if unversioned { None } else { split_symver(g.name()).1 };
                let version = if lld_exports
                    && matches!(g.def, Definition::LinkerDefined)
                    && bald_resolve_types::start_stop_suffix(g.name()).is_some()
                {
                    Some(bald_version_script::ExportVersion::Base)
                } else if matches!(g.def, Definition::Absolute { version_name: true, .. }) {
                    vs.nodes
                        .iter()
                        .position(|node| node.name().is_some_and(|name| name == g.name()))
                        .map(bald_version_script::ExportVersion::Node)
                } else if !lld_exports && symver.is_some() && shared && export_dynamic {
                    Some(bald_version_script::ExportVersion::Base)
                } else if !lld_exports && symver.is_some() && !shared {
                    vs.classify_full(g.name())
                } else {
                    vs.classify_global(&resolution.globals, gidx, g.name(), false)
                };
                let Some(version) = version else {
                    remember_nonexported(gidx, g, Some(symver));
                    return None;
                };
                Some((
                    GlobalId::from_usize_unchecked(gidx),
                    version,
                    symver.map(|(version, default)| (version.to_vec(), default)),
                ))
            };
            let classified = bald_layout_gnu_got_exports::scan_exports(
                &resolution.globals,
                classify,
                collect_ifuncs.then_some(&record_ifunc),
            );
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
        explicit_ver.extend(nonexported_versions.into_inner().unwrap());
    }
    if shared {
        let declared = |version: &[u8]| {
            version.is_empty()
                || version_script.is_some_and(|script| {
                    script.nodes.iter().enumerate().any(|(index, node)| {
                        script.default_node() != Some(index) && node.name().map(|name| name.as_ref()) == Some(version)
                    })
                })
        };
        // lld reports every such symbol; GNU ld stops at the first.
        let mut undeclared: Vec<_> = (explicit_ver.iter()).filter(|(_, (version, _))| !declared(version)).collect();
        undeclared.sort_unstable_by_key(|(global, _)| **global);
        undeclared.truncate(if lld_exports { usize::MAX } else { 1 });
        let report = |(global, (version, _)): &(&bald_input_types::GlobalId, &(Vec<u8>, bool))| {
            let g = &resolution.globals[global.index()];
            let file = g.def.section().map_or("<internal>", |r| files[r.file.index()].name);
            let (name, version) = (String::from_utf8_lossy(g.name()), String::from_utf8_lossy(version));
            match lld_exports {
                true => format!("{file}: symbol {name} has undefined version {version}"),
                false => format!("{file}: version node not found for symbol {name}"),
            }
        };
        if !undeclared.is_empty() {
            let text = undeclared.iter().map(report).collect::<Vec<_>>().join("\n");
            return Err(bald_error::message(bald_error_core::ErrorKind::InvalidInput, text).into_anyhow());
        }
    }
    explicit_ver.retain(|_, (version, _)| !version.is_empty());
    if let Some(script) = version_script {
        bald_layout_version_checks::check(script, resolution, files, no_undefined_version, &explicit_ver, diagnostics)?;
    }
    if !shared
        && !export_dynamic
        && !lld_exports
        && let Some(script) = version_script
    {
        for (index, node) in script.nodes.iter().enumerate() {
            if let Some(id) = node.name().and_then(|name| resolution.lookup_idx(name.as_ref()))
                && matches!(resolution.globals[id.index()].def, Definition::Absolute { version_name: true, .. })
            {
                exports.push(id);
                export_node.insert(resolution.globals.len(), id.index(), index);
            }
        }
    }
    if !shared
        && !pie
        && !lld_exports
        && let Some(id) = resolution.lookup_idx(b"__global_pointer$")
        && files.iter().find(|file| file.e_machine != 0).is_some_and(|file| file.e_machine == bald_elf_types::EM_RISCV)
        && matches!(resolution.globals[id.index()].def, Definition::LinkerDefined)
        && !exports.contains(&id)
    {
        exports.push(id);
    }
    let library_exports = exports.len();
    if !shared && !dsos.is_empty() {
        let mut seen: FxHashSet<GlobalId> = exports.iter().copied().collect();
        let mut consider = |gidx: GlobalId| {
            let gidx = exported_spelling(files, resolution, gidx);
            if !seen.insert(gidx) {
                return;
            }
            let g = &resolution.globals[gidx.index()];
            let visible = matches!(g.visibility(), 0 | 3);
            let exported_vis = match g.def {
                Definition::Section(r) => {
                    let obj = &files[r.file.index()];
                    if discarded(r) {
                        return;
                    }
                    (lld_exports && resolution.is_defsym_alias(gidx)
                        || !archive_member_is_excluded(
                            obj.name,
                            obj.origin.archive_name_len(),
                            exclude_libs,
                            lld_exports,
                        ) && !(has_excluded_lto && excluded_lto_symbols.contains(g.name())))
                        && visible
                }
                Definition::Common { .. } | Definition::DiscardedCommon { .. } => visible,
                Definition::LinkerDefined => {
                    !lld_exports && resolution.start_stop_defined.contains(&gidx) && !resolution.is_defsym_alias(gidx)
                        || visible
                            && (g.name() == b"__global_pointer$"
                                || script_defined.contains(g.name())
                                || resolution.is_defsym_alias(gidx)
                                || resolution.start_stop_defined.contains(&gidx)
                                || ((bald_resolve_types::STANDARD_LINKER_SYMBOLS.contains(&g.name())
                                    || !lld_exports && bald_elf_reserved_symbols::gnu_export_bound(g.name()))
                                    || !lld_exports && !shared && g.name() == b"__executable_start"))
                }
                Definition::Absolute { .. } => visible,
                Definition::WeakUndef => {
                    gnu_weak_executable_tls && g.tls & bald_resolve_types::TLS_REFERENCE != 0 && g.visibility() == 0
                }
                Definition::DeferredUndef | Definition::Dynamic { .. } => false,
            };
            if !exported_vis {
                return;
            }
            if let Some(script) = version_script.filter(|_| {
                !(!lld_exports && export_dynamic && split_symver(g.name()).1.is_some())
                    && !(lld_exports
                        && matches!(g.def, Definition::LinkerDefined)
                        && bald_resolve_types::start_stop_suffix(g.name()).is_some())
            }) {
                let Some(version) = script.classify_global(&resolution.globals, gidx.index(), g.name(), false) else {
                    return;
                };
                if let bald_version_script::ExportVersion::Node(node) = version {
                    export_node.insert(resolution.globals.len(), gidx.index(), node);
                }
            }
            if let Some((version, default)) = split_symver(g.name()).1 {
                explicit_ver.insert(gidx, (version.to_vec(), default));
            }
            exports.push(gidx);
        };
        let found: Vec<Option<GlobalId>> = if !resolution.dso_name_globals.is_empty() {
            resolution.dso_name_globals.clone()
        } else {
            bald_dynamic::export_candidate_names(dsos, &needed.libraries)
                .par_iter()
                .map(|name| lookup_export(resolution, name, version_script, lld_exports, dsos))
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
    let preempt_exports = binding.may_preempt_any(files);
    let preemptible = if preempt_exports || gnu_executable_tls {
        let classify = |&gidx: &GlobalId| {
            preempt_exports && binding.preemptible_export(files, resolution, gidx, true)
                || gnu_executable_tls
                    && matches!(resolution.globals[gidx.index()].def,
                    Definition::Section(r) if files[r.file.index()].symbols[r.sym.index()].sym_type() == bald_elf_types::STT_TLS)
                || gnu_weak_executable_tls
                    && resolution.globals[gidx.index()].is_undefined_weak()
                    && resolution.globals[gidx.index()].tls & bald_resolve_types::TLS_REFERENCE != 0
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
    let loader_present = shared
        || !dsos.is_empty()
        || pie_loader && (!lld_exports || dynamic_undefined_weak == Some(true))
        || pie && lld_exports && dynamic_undefined_weak == Some(true);
    let loader_weak =
        if !loader_present || no_dynamic_linker && !lld_exports && !shared || dynamic_undefined_weak == Some(false) {
            0
        } else if notext_weak_words || bald_layout_gnu_got_exports::waived::readonly_weak(files, lld_exports, pie) {
            GF_INTERPOSABLE | GF_UNDEFINED_WEAK | GF_NOTEXT_WORD
        } else {
            GF_INTERPOSABLE | GF_UNDEFINED_WEAK
        };
    let mut gflags = bald_reloc::build_global_flags(
        files,
        resolution,
        &preemptible,
        loader_weak,
        bald_reloc::imports_ignored_strong(files, shared, lld_exports, loader_present),
        !lld_exports
            && !shared
            && dynamic_undefined_weak != Some(true)
            && files
                .iter()
                .find(|file| file.e_machine != 0)
                .is_some_and(|file| matches!(file.e_machine, bald_elf_types::EM_386 | bald_elf_types::EM_X86_64)),
    );
    if memtag {
        for (fi, file) in files.iter().enumerate().filter(|(_, file)| file.name_flags.memtag()) {
            bald_aarch64_memtag::for_each_symbol(file, |si| {
                if let Some(local) = si.checked_sub(file.first_global) {
                    let id = resolution.file_globals[fi][local];
                    gflags[id.index()] &= !bald_reloc_scan::GF_RELAXABLE;
                }
            })?;
        }
    }
    bald_layout_gnu_got_exports::waived::mark(
        resolution,
        &mut gflags,
        (files, dsos),
        loader_present && !shared && !lld_exports,
        export_dynamic,
        dynamic_list,
    );
    let has_interposable = gflags.iter().any(|&f| {
        f & bald_reloc_scan::GF_INTERPOSABLE != 0 || !lld_exports && pie && f & bald_reloc_scan::GF_UNDEFINED_WEAK != 0
    });
    let has_absolute = gflags
        .chunks(256)
        .any(|chunk| chunk.iter().fold(false, |found, &f| found | bald_reloc_scan::absolute_global(f)));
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
        ifunc_exports: ifunc_exports.into_inner().unwrap(),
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
    let (pic, lld) = (opts.pie || opts.prepare.shared, opts.prepare.lld_exports);
    let ScanPrepare {
        mut exports,
        dso_name_globals,
        mut library_exports,
        mut export_node,
        mut explicit_ver,
        preemptible,
        mut gflags,
        has_interposable,
        has_absolute,
        has_ifuncs,
        ifunc_exports,
    } = match prepared {
        Some(p) => p,
        None => scan_prepare(files, dsos, resolution, opts.prepare)?,
    };
    if opts.arch.is_ppc64() {
        bald_reloc_scan_ppc64::record_attributes(files, dsos, resolution, &mut gflags, !pic && !lld, !lld);
    }
    if opts.arch == Arch::Ppc32 && !pic && !lld {
        bald_reloc_scan_ppc32::protected::mark(dsos, resolution, &mut gflags);
    }
    let eh = unsafe { bald_reloc_scan::EhInputs::new(files, placements) };
    let symbolic_ifuncs = (has_ifuncs && opts.prepare.shared && !lld && opts.arch == Arch::X86_64)
        .then(|| ifunc_binding::local_ifuncs(files, resolution, opts.prepare, &preemptible, &[]));
    let tls_ie = (opts.tls_ie_layout && !opts.prepare.shared && (opts.arch.is_aarch64() || opts.arch.is_loongarch()))
        .then(|| {
            bald_tls_ie_bounds::prepare(files, resolution, opts.arch, |id| gflags[id.index()] & GF_INTERPOSABLE == 0)
        })
        .flatten();
    let gnu_got_exports =
        bald_layout_gnu_got_exports::objects::candidates(files, resolution, &exports, opts.arch, !pic && !lld);
    let scan_context = ScanContext {
        tls_ie: tls_ie.as_ref().map(|(targets, limit)| (targets, *limit)),
        memtag: opts.prepare.memtag,
        diagnostics: opts.prepare.diagnostics,
        arch: opts.arch,
        lld,
        no_dynamic_linker: opts.prepare.no_dynamic_linker,
        inputs: ScanInputs {
            files,
            ifunc_dsos: (opts.arch.is_riscv() && dsos.iter().any(|dso| dso.has_ifunc_definitions)).then_some(dsos),
            common: ScanCommonInputs {
                gnu_hidden_calls: opts.emit_symtab && !lld && opts.pie && !opts.prepare.shared,
                defer_global_got: true,
                scripted: opts.prepare.script.is_some(),
                eh: Some(&eh),
                report_errors: opts.prepare.diagnostics.filter(|_| opts.noinhibit_exec),
                resolution,
                section_flags: sec_flags,
                global_flags: &gflags,
                gnu_got_exports: gnu_got_exports.as_ref(),
                preemptible: &preemptible,
                shared: opts.prepare.shared,
                pic,
                has_ifuncs,
                has_interposable,
                lld,
                no_copy_reloc: opts.no_copy_reloc,
                notext_words: opts.notext_words,
                notext_protected: opts.notext_protected,
            },
        },
        x86: X86ScanOptions {
            symbolic_ifuncs: symbolic_ifuncs.as_ref(),
            files,
            has_interposable,
            publish_weak: opts.prepare.dynamic_undefined_weak == Some(true),
            has_absolute,
            pie: pic,
            no_reloc_overflow: opts.x86_no_reloc_overflow,
            relax: opts.x86_relax,
            far_got: opts.x86_far_got,
            initial_exec: None,
            keep_slots: !opts.x86_relax || !pic || opts.x86_far_got.is_some(),
        },
        arm: opts.arm,
    };
    let noload = opts.prepare.script.filter(|script| bald_layout_script_flags::has_noload(script));
    let mut per_file_got: Vec<ScanResult> = par_collect_ok(files.par_iter().enumerate().map(|(file_idx, obj)| {
        let mut result = scan_file(&scan_context, FileId::from_usize_unchecked(file_idx), obj, {
            let (addr, len) = placements[file_idx];
            unsafe { std::slice::from_raw_parts(addr as *const Placement, len) }
        })?;
        if !result.absolute_sites.is_empty()
            && (noload.is_some()
                || obj
                    .sections
                    .iter()
                    .enumerate()
                    .any(|(index, section)| section.sh_type == SHT_NOBITS && !obj.relas.get(index).is_empty()))
        {
            noload::filter_sites(
                &mut result,
                noload,
                files,
                resolution,
                (&gflags, &ifunc_exports),
                FileId::from_usize_unchecked(file_idx),
                opts,
            )?;
        }
        Ok(result)
    }))?;
    if !lld && opts.arch == Arch::X86 {
        bald_reloc_scan_i386::tls_models::merge(&scan_context, placements, &mut per_file_got)?;
    } else if !lld && opts.arch.is_aarch64() && opts.prepare.shared {
        bald_reloc_scan_aarch64::tls_models::merge(&scan_context, placements, &mut per_file_got)?;
    } else if !lld && opts.arch == Arch::X86_64 && opts.prepare.shared {
        bald_reloc_scan_x86_64::tls_models::merge(&scan_context, placements, &mut per_file_got)?;
    } else if !lld && opts.arch.is_loongarch() && opts.prepare.shared {
        bald_reloc_scan_loongarch64::tls_models::merge(&scan_context, placements, &mut per_file_got)?;
    }
    if has_ifuncs && opts.prepare.shared && !lld {
        let local = ifunc_binding::local_ifuncs(files, resolution, opts.prepare, &preemptible, &per_file_got);
        if !local.is_empty() {
            let indices = preemptible.iter().filter(|id| !local.contains(id)).collect();
            for &id in &local {
                gflags[id.index()] = (gflags[id.index()] & !GF_INTERPOSABLE)
                    | if matches!(opts.arch, Arch::X86 | Arch::X86_64 | Arch::Ppc64 | Arch::Ppc64Be)
                        || opts.arch.is_riscv()
                    {
                        GF_INTERPOSABLE
                    } else {
                        0
                    }
                    | bald_reloc_scan::GF_IFUNC
                    | bald_reloc_scan::GF_RELAXABLE;
            }
            let mut rescanned = scan_pre(
                files,
                dsos,
                resolution,
                placements,
                sec_flags,
                opts,
                Some(ScanPrepare {
                    exports,
                    dso_name_globals,
                    library_exports,
                    export_node,
                    explicit_ver,
                    preemptible: GlobalSet::from_indices(indices, resolution.globals.len()),
                    gflags,
                    has_interposable,
                    has_absolute,
                    has_ifuncs,
                    ifunc_exports,
                }),
            )?;
            if opts.arch == Arch::Ppc64V1 {
                ifunc_binding::retain_calls(&per_file_got, &mut rescanned.per_file_got, &local);
            }
            return Ok(rescanned);
        }
    }
    if bald_layout_gnu_got_exports::enabled(
        opts.arch,
        opts.prepare.shared || opts.prepare.export_dynamic || lld,
        opts.prepare.pie_loader || !dsos.is_empty(),
    ) {
        bald_layout_gnu_got_exports::append(
            (opts.arch, files),
            resolution,
            &per_file_got,
            opts.prepare.version_script,
            opts.prepare.exclude_libs,
            opts.prepare.excluded_lto_symbols,
            (&mut exports, &mut library_exports, &mut export_node, &mut explicit_ver),
        );
    }
    let direct_sites = (opts.noinhibit_exec && lld)
        .then(|| bald_reloc_recovery::capture(&scan_context, dsos, &per_file_got, placements, scan_file))
        .transpose()?
        .flatten();
    Ok(ScanPre {
        direct_sites,
        exports,
        dso_name_globals,
        library_exports,
        export_node,
        explicit_ver,
        preemptible,
        global_flags: gflags,
        per_file_got,
        ifunc_exports,
    })
}
