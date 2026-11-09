use anyhow::Result;
use bald_got_types::GotTable;
use bald_input_types::{FileId, FileRef, GlobalId, SectionFold, SectionRelocationId};
use bald_layout_dyn_scan::{ScanOptions, ScanPre, scan_pre};
use bald_layout_dyn_select::{ImportFlags, RefFlags};
use bald_layout_import_flags::{bit, dense_imports};
use bald_layout_placement::Placement;
use bald_layout_script_types::OutSecs;
use bald_layout_types::{GlobalSet, ImportKind, IpltTable};
use bald_resolve_types::{Definition, Resolution};
use rustc_hash::FxHashMap;
pub struct DynamicInputs {
    pub direct_sites: Option<Box<bald_reloc_recovery_records::DirectSites>>,
    pub exports: Vec<GlobalId>,
    pub dso_name_globals: Vec<Option<GlobalId>>,
    /// Where `exports` turns to what only a shared library asked for.
    pub library_exports: usize,
    pub export_node: bald_version_script::ExportNodes,
    pub explicit_ver: FxHashMap<GlobalId, (Vec<u8>, bool)>,
    pub preemptible: GlobalSet,
    pub global_flags: Vec<u8>,
    pub got: GotTable,
    pub iplt: IpltTable,
    pub import_flags: ImportFlags,
    pub import_order: Vec<GlobalId>,
    pub naked_dynamic_imports: Vec<GlobalId>,
    pub abs64_sites: Vec<Vec<SectionRelocationId>>,
    pub auth_data_sites: Option<Box<bald_layout_types::AuthDataSites>>,
    pub has_pc_relative_imports: bool,
    /// Some file's Power10 call goes through the PLT (`ScanResult::notoc_plt`).
    pub notoc_plt: bool,
    /// Some file makes a TOC-relative reference (`ScanResult::toc_base`).
    pub toc_base: bool,
}
/// Fold the static TLS bound into the flags walk already needed by the scan.
/// Scripts and COMMON allocation can add space later, so retain their IE slots.
pub fn section_flags(outsecs: &OutSecs, resolution: &Resolution, opts: &mut ScanOptions<'_>) -> Vec<u64> {
    if opts.prepare.shared
        || opts.prepare.script.is_some()
        || resolution.has_common
        || !(opts.arch.is_aarch64() || opts.arch.is_loongarch())
    {
        return outsecs.secs.iter().map(|s| s.flags).collect();
    }
    let mut bound = 16u64;
    let flags = outsecs
        .secs
        .iter()
        .map(|s| {
            if s.flags & bald_elf_types::SHF_TLS != 0 {
                bound = bound.saturating_add(s.size).saturating_add(s.align);
            }
            s.flags
        })
        .collect();
    opts.relax_local_ie = bound <= i32::MAX as u64;
    flags
}
pub fn collect(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &OutSecs,
    (placements, folds): (&[&mut [Placement]], &[SectionFold]),
    mut scan_options: ScanOptions<'_>,
    pre: Option<ScanPre>,
) -> Result<DynamicInputs> {
    let pre = match pre {
        Some(pre) => pre,
        None => {
            let views: Vec<(usize, usize)> =
                placements.iter().map(|placement| (placement.as_ptr() as usize, placement.len())).collect();
            let flags = section_flags(outsecs, resolution, &mut scan_options);
            scan_pre(files, dsos, resolution, &views, &flags, scan_options, None)?
        }
    };
    let ScanPre {
        direct_sites,
        exports,
        dso_name_globals,
        library_exports,
        export_node,
        explicit_ver,
        preemptible,
        mut global_flags,
        mut per_file_got,
        ifunc_exports,
    } = pre;
    let mut got = GotTable::new(scan_options.arch);
    got.no_relaxable_addresses = true;
    let reserved = if !scan_options.prepare.lld_exports && scan_options.arch.is_arm() {
        3
    } else if !scan_options.prepare.lld_exports && scan_options.arch.is_loongarch() {
        1
    } else {
        scan_options.arch.got_reserved()
    };
    got.size = reserved * got.word;
    if scan_options.arch == bald_elf_types::Arch::M68k && per_file_got.iter().any(|scan| scan.narrow_got) {
        bald_reloc_scan_m68k::allocate_narrow(files, placements, resolution, &mut got)?;
    }
    let mut iplt = IpltTable::default();
    let mut ifunc_aliases = FxHashMap::default();
    let mut direct_ifuncs = rustc_hash::FxHashSet::default();
    let pic = scan_options.pie || scan_options.prepare.shared;
    let gnu_canonical =
        !scan_options.prepare.lld_exports && !pic && (scan_options.arch.is_aarch64() || scan_options.arch.is_riscv());
    // ELFv1 direct addresses retain the canonical descriptor; data-only
    // references still take the IFUNC resolver's result in place.
    let descriptor_direct = !pic && scan_options.arch == bald_elf_types::Arch::Ppc64V1;
    let separate_direct = !pic
        && (!scan_options.prepare.lld_exports && scan_options.arch == bald_elf_types::Arch::X86_64
            || descriptor_direct);
    let has_ifuncs = files.iter().any(|file| file.symbol_features.has_ifunc());
    let mut largest_got: &[bald_got_types::GotEntry] = &[];
    for scan in &per_file_got {
        if scan.got.len() > largest_got.len() {
            largest_got = &scan.got;
        }
        if let Some(targets) = &scan.canonical_ifuncs {
            if gnu_canonical && iplt.canonical.is_empty() {
                iplt.canonical.reserve(targets.len());
            }
            if separate_direct && direct_ifuncs.is_empty() {
                direct_ifuncs.reserve(targets.len());
            }
            for &target in targets.iter() {
                if separate_direct {
                    direct_ifuncs.insert(target);
                }
                if descriptor_direct {
                    continue;
                }
                if !scan_options.prepare.lld_exports {
                    if gnu_canonical {
                        iplt.canonical.insert(target);
                    }
                    continue;
                }
                iplt.canonical.insert(target);
                if let bald_got_types::GotTarget::Global(global) = target {
                    global_flags[global.index()] &= !bald_reloc_scan::GF_IFUNC;
                }
            }
        }
        if iplt.keys.is_empty() && !scan.ifunc_targets.is_empty() {
            iplt.slots.reserve(scan.ifunc_targets.len());
            iplt.keys.reserve(scan.ifunc_targets.len());
        }
        for &target in &scan.ifunc_targets {
            if !scan_options.prepare.lld_exports
                && let bald_got_types::GotTarget::Global(global) = target
                && let Definition::Section(reference) = resolution.globals[global.index()].def
            {
                let object = &files[reference.file.index()];
                let symbol = &object.symbols[reference.sym.index()];
                let identity = (reference.file, object.sym_real_section(reference.sym.index()), symbol.st_value);
                if ifunc_aliases.is_empty() {
                    ifunc_aliases.reserve(scan.ifunc_targets.len());
                }
                if let Some(&slot) = ifunc_aliases.get(&identity) {
                    iplt.slots.insert(target, slot);
                    continue;
                }
                if !iplt.try_add(target) {
                    return Err(bald_error::unsupported("too many IPLT slots"));
                }
                ifunc_aliases.insert(identity, iplt.slots[&target]);
                continue;
            }
            if !iplt.try_add(target) {
                return Err(bald_error::unsupported("too many IPLT slots"));
            }
        }
    }
    bald_layout_ifunc_aliases::exported::mark_words(files, resolution, &ifunc_exports, &mut iplt);
    if largest_got.len() >= 64 {
        got.reserve(largest_got, resolution.globals.len());
    }
    let (mut import_flags, mut import_order) =
        dense_imports(&per_file_got, resolution.globals.len()).unwrap_or_else(|| {
            let mut flags: FxHashMap<GlobalId, RefFlags> = FxHashMap::default();
            let mut order = Vec::new();
            for scan in &per_file_got {
                for &(gidx, kind) in &scan.imports {
                    let flags = flags.entry(gidx).or_insert_with(|| {
                        order.push(gidx);
                        RefFlags::default()
                    });
                    set_kind(flags, kind);
                }
            }
            (ImportFlags::Sparse(flags), order)
        });
    let symbol_order = bald_layout_import_flags::order::ranks(
        resolution,
        scan_options.prepare.lld_exports,
        import_order.len(),
        &per_file_got,
    );
    if let Some(ranks) = &symbol_order {
        import_order.sort_by_key(|id| ranks[id.index()]);
    } else if scan_options.prepare.shared && (scan_options.arch.is_aarch64() || scan_options.arch.is_riscv()) {
        bald_layout_import_flags::order::gnu_ifuncs_last(files, resolution, &mut import_order);
    }
    let mut abs64_sites = Vec::with_capacity(files.len());
    let mut auth_data_sites: Option<Box<bald_layout_types::AuthDataSites>> = None;
    let mut has_pc_relative_imports = false;
    let mut notoc_plt = false;
    let mut toc_base = false;
    let mut relaxed_imports = Vec::new();
    let folded = bald_folded_sections::FoldedSections::new(folds, files.iter().map(|object| object.sections.len()));
    let excluded = files.iter().any(|file| file.section_features.has_excluded(scan_options.prepare.lld_exports));
    if separate_direct && !descriptor_direct && direct_ifuncs.len() > 1 && iplt.slots.len() != iplt.keys.len() {
        let ordered: Vec<_> = per_file_got
            .iter()
            .filter_map(|scan| scan.canonical_ifuncs.as_deref())
            .flat_map(|targets| targets.iter().copied())
            .collect();
        if !bald_layout_ifunc_aliases::split_direct_slots(&mut iplt, &ordered) {
            return Err(bald_error::unsupported("too many IPLT slots"));
        }
    }
    if let Some(ranks) = &symbol_order {
        bald_layout_import_flags::order::iplt(&mut iplt, ranks);
    }
    if !iplt.canonical.is_empty() {
        bald_layout_ifunc_aliases::canonicalize(files, resolution, &mut iplt, &mut global_flags);
    }
    if separate_direct {
        bald_layout_ifunc_aliases::retain_direct(&mut iplt, direct_ifuncs);
    }
    let tls_offset_words = scan_options.prepare.lld_exports
        && outsecs.secs.iter().any(|section| section.flags & bald_elf_types::SHF_TLS != 0);
    // Each input's absolute sites are filtered independently of the others,
    // so filter them in parallel; each result is raised at its input's turn.
    let filtered: Vec<Result<()>> = {
        use rayon::prelude::*;
        (per_file_got.par_iter_mut().enumerate())
            .map(|(file, scan)| {
                crate::eligibility::retain_local_targets(
                    files[file],
                    placements[file],
                    FileId::from_usize_unchecked(file),
                    &folded,
                    &mut scan.absolute_sites,
                )?;
                if excluded && !scan.absolute_sites.is_empty() {
                    bald_reloc_recovery::excluded::retain(
                        files,
                        placements,
                        FileId::from_usize_unchecked(file),
                        resolution,
                        scan_options.prepare.lld_exports,
                        &mut scan.absolute_sites,
                    )?;
                }
                // Authenticated sites leave the list first; keep those inputs serial.
                if tls_offset_words && !scan.has_auth_data && !scan.absolute_sites.is_empty() {
                    bald_reloc_recovery::tls::retain(files, resolution, &global_flags, file, &mut scan.absolute_sites);
                }
                Ok(())
            })
            .collect()
    };
    for ((file, mut scan), filtered) in per_file_got.into_iter().enumerate().zip(filtered) {
        got.no_relaxable_addresses &= !scan.relaxable_got;
        filtered?;
        if scan.has_auth_data {
            let mut authenticated = Vec::new();
            let obj = &files[file];
            scan.absolute_sites.retain(|site| {
                let auth = obj.relas_for(site.section().index()).unwrap().at(site.relocation().index()).rtype()
                    == bald_aarch64_pauth::R_AARCH64_AUTH_ABS64;
                if auth {
                    authenticated.push(*site);
                }
                !auth
            });
            auth_data_sites
                .get_or_insert_with(Default::default)
                .push((bald_input_types::FileId::from_usize_unchecked(file), authenticated));
        }
        relaxed_imports.extend(scan.relaxed_imports);
        // Inputs without authenticated data had TLS words dropped in parallel.
        if tls_offset_words && scan.has_auth_data && !scan.absolute_sites.is_empty() {
            bald_reloc_recovery::tls::retain(files, resolution, &global_flags, file, &mut scan.absolute_sites);
        }
        abs64_sites.push(scan.absolute_sites);
        has_pc_relative_imports |= scan.has_pc_relative_imports;
        notoc_plt |= scan.notoc_plt;
        toc_base |= scan.toc_base;
        for key in scan.got {
            if let bald_got_types::GotEntry::Addr(target) = key
                && (has_ifuncs || matches!(target, bald_got_types::GotTarget::Global(_)))
                && bald_layout_ifunc_aliases::is_ifunc(files, &global_flags, &iplt, target)
                && !matches!(target, bald_got_types::GotTarget::Global(id) if import_flags.contains_key(&id) && import_flags[&id].got())
                && bald_layout_ifunc_aliases::resolver_got(
                    scan_options.arch,
                    scan_options.prepare.lld_exports,
                    pic,
                    (gnu_canonical || separate_direct || scan_options.prepare.lld_exports)
                        && iplt.canonical.contains(&target),
                )
            {
                continue;
            }
            if let bald_got_types::GotEntry::AddrAt(file, site)
            | bald_got_types::GotEntry::DtpOffAt(file, site)
            | bald_got_types::GotEntry::TpOffAt(file, site) = key
            {
                let object = &files[file.index()];
                let relocation = object.relas_for(site.section().index())?.at(site.relocation().index());
                let symbol = bald_input_types::SymbolId::from_u32(relocation.sym());
                let target = if symbol.index() < object.first_global {
                    bald_got_types::GotTarget::Local(file, symbol)
                } else {
                    bald_got_types::GotTarget::Global(
                        resolution.file_globals[file.index()][symbol.index() - object.first_global],
                    )
                };
                if matches!(key, bald_got_types::GotEntry::DtpOffAt(..)) {
                    got.add_dtpoff_at(key, target, relocation.r_addend);
                } else if matches!(key, bald_got_types::GotEntry::TpOffAt(..)) {
                    got.add_tpoff_at(key, target, relocation.r_addend);
                } else {
                    got.add_address_at(key, target, relocation.r_addend);
                }
            } else {
                got.add(key);
            }
        }
    }
    let mut naked_dynamic_imports: Vec<GlobalId> = match scan_options.prepare.gc_sections {
        true => {
            let mut seen = rustc_hash::FxHashSet::default();
            (relaxed_imports.iter().copied())
                .filter(|gidx| !import_flags.contains_key(gidx) && seen.insert(*gidx))
                .collect()
        }
        false => (resolution.strong_dynamic_references.iter())
            .copied()
            .filter(|gidx| !import_flags.contains_key(gidx))
            .collect(),
    };
    if scan_options.prepare.lld_exports
        && !scan_options.prepare.gc_sections
        && (scan_options.prepare.shared || !dsos.is_empty())
    {
        // With GC, only the live relocation demands collected above qualify;
        // whole-input declarations can belong solely to discarded sections.
        // Without GC, LLD publishes regular undefined declarations even when their only
        // relocations were settled statically (including weak absolute uses).
        // Strong declarations are already in strong_dynamic_references above.
        let mut weak = resolution
            .undefined
            .iter()
            .copied()
            .filter(|id| {
                let global = &resolution.globals[id.index()];
                !global.version_alias
                    && global.visibility() == 0
                    && matches!(
                        global.def,
                        Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { weak: true, .. }
                    )
            })
            .peekable();
        if weak.peek().is_some() {
            let mut seen: rustc_hash::FxHashSet<_> = naked_dynamic_imports.iter().copied().collect();
            naked_dynamic_imports.extend(weak.filter(|id| !import_flags.contains_key(id) && seen.insert(*id)));
        }
    }
    if scan_options.prepare.gc_sections && !scan_options.prepare.lld_exports {
        let mut seen: rustc_hash::FxHashSet<_> = naked_dynamic_imports.iter().copied().collect();
        naked_dynamic_imports.extend(resolution.strong_dynamic_references.iter().copied().filter(|id| {
            let global = &resolution.globals[id.index()];
            global.strong_ref == Some(bald_resolve_types::StrongReference::Forced)
                && matches!(global.def, Definition::Dynamic { source, .. } if source.dso().is_some())
                && !import_flags.contains_key(id)
                && seen.insert(*id)
        }));
    }
    // A --defsym reference that became regular is no longer a naked import.
    if !resolution.defsym_aliases.is_empty() {
        naked_dynamic_imports.retain(|id| matches!(resolution.globals[id.index()].def, Definition::Dynamic { .. }));
    }
    // Outside x86, settle only data-only words; GOT/call/TLS uses stay loader-bound.
    let x86 = matches!(scan_options.arch, bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86);
    if x86 && !scan_options.prepare.lld_exports && scan_options.prepare.dynamic_undefined_weak == Some(true) {
        for id in relaxed_imports {
            if global_flags[id.index()] & bald_reloc_scan::GF_UNDEFINED_WEAK != 0
                && resolution.globals[id.index()].strong_reference().is_none()
                && !import_flags.contains_key(&id)
            {
                let flags = RefFlags(RefFlags::ABS_REF);
                match &mut import_flags {
                    bald_layout_dyn_select::ImportFlags::Sparse(table) => {
                        table.insert(id, flags);
                    }
                    bald_layout_dyn_select::ImportFlags::Dense(table) => table[id.index()] = flags,
                }
                import_order.push(id);
            }
        }
    }
    let data_zero = !scan_options.pie || scan_options.arch == bald_elf_types::Arch::Sparc64;
    if !scan_options.prepare.shared
        && !scan_options.prepare.lld_exports
        && (x86 || data_zero && !scan_options.arch.is_ppc64() && scan_options.arch != bald_elf_types::Arch::Ppc32)
    {
        crate::weak::direct_zero(
            &mut import_order,
            &import_flags,
            &mut global_flags,
            scan_options.pie || !x86,
            x86 && scan_options.prepare.dynamic_undefined_weak == Some(true),
        );
    }
    if scan_options.arch == bald_elf_types::Arch::Ppc32 && !scan_options.prepare.lld_exports {
        got.arrange_ppc32();
    }
    Ok(DynamicInputs {
        direct_sites,
        exports,
        dso_name_globals,
        library_exports,
        export_node,
        explicit_ver,
        preemptible,
        global_flags,
        got,
        iplt,
        import_flags,
        import_order,
        naked_dynamic_imports,
        abs64_sites,
        auth_data_sites,
        has_pc_relative_imports,
        notoc_plt,
        toc_base,
    })
}
fn set_kind(flags: &mut RefFlags, kind: ImportKind) {
    flags.set(bit(kind));
}
