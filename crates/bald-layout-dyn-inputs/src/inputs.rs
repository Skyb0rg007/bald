use anyhow::Result;
use bald_got_types::GotTable;
use bald_input_types::{FileId, FileRef, GlobalId, SectionFold, SectionRelocationId};
use bald_layout_dyn_scan::{ScanOptions, ScanPre, scan_pre};
use bald_layout_dyn_select::{ImportFlags, RefFlags};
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
    /// Some file's Power10 call goes through the PLT (`ScanResult::notoc_plt`).
    pub notoc_plt: bool,
    /// Some file makes a TOC-relative reference (`ScanResult::toc_base`).
    pub toc_base: bool,
}
pub fn collect(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &OutSecs,
    (placements, folds): (&[&mut [Placement]], &[SectionFold]),
    scan_options: ScanOptions<'_>,
    pre: Option<ScanPre>,
) -> Result<DynamicInputs> {
    let pre = match pre {
        Some(pre) => pre,
        None => {
            let views: Vec<(usize, usize)> = placements
                .iter()
                .map(|placement| (placement.as_ptr() as usize, placement.len()))
                .collect();
            let flags: Vec<u64> = outsecs.secs.iter().map(|section| section.flags).collect();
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
        per_file_got,
    } = pre;
    let mut got = GotTable::new(scan_options.arch);
    got.no_relaxable_addresses = true;
    // ppc64's `.TOC.` word and s390x's three psABI words head the GOT.
    let reserved = if !scan_options.prepare.lld_exports && scan_options.arch.is_arm() {
        3
    } else if !scan_options.prepare.lld_exports && scan_options.arch.is_loongarch() {
        1
    } else {
        scan_options.arch.got_reserved()
    };
    got.size = reserved * got.word;
    let mut iplt = IpltTable::default();
    let mut ifunc_aliases = FxHashMap::default();
    let mut largest_got: &[bald_got_types::GotEntry] = &[];
    for scan in &per_file_got {
        if scan.got.len() > largest_got.len() {
            largest_got = &scan.got;
        }
        if let Some(targets) = &scan.canonical_ifuncs {
            for &target in targets.iter() {
                iplt.canonical.insert(target);
                if let bald_got_types::GotTarget::Global(global) = target {
                    global_flags[global.index()] &= !bald_reloc_scan::GF_IFUNC;
                }
            }
        }
    }
    if largest_got.len() >= 64 {
        got.reserve(largest_got, resolution.globals.len());
    }
    // Gather flags and first-reference order in parallel for repeated large import sets.
    let (import_flags, mut import_order) = dense_imports(&per_file_got, resolution.globals.len())
        .unwrap_or_else(|| {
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
    let mut abs64_sites = Vec::with_capacity(files.len());
    let mut auth_data_sites: Option<Box<bald_layout_types::AuthDataSites>> = None;
    let mut notoc_plt = false;
    let mut toc_base = false;
    let mut relaxed_imports = Vec::new();
    let folded = bald_folded_sections::FoldedSections::new(
        folds,
        files.iter().map(|object| object.sections.len()),
    );
    let excluded = files.iter().any(|file| {
        file.section_features
            .has_excluded(scan_options.prepare.lld_exports)
    });
    for (file, mut scan) in per_file_got.into_iter().enumerate() {
        got.no_relaxable_addresses &= !scan.relaxable_got;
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
        if scan.has_auth_data {
            let mut authenticated = Vec::new();
            let obj = &files[file];
            scan.absolute_sites.retain(|site| {
                let auth = obj
                    .relas_for(site.section().index())
                    .unwrap()
                    .at(site.relocation().index())
                    .rtype()
                    == bald_aarch64_pauth::R_AARCH64_AUTH_ABS64;
                if auth {
                    authenticated.push(*site);
                }
                !auth
            });
            auth_data_sites.get_or_insert_with(Default::default).push((
                bald_input_types::FileId::from_usize_unchecked(file),
                authenticated,
            ));
        }
        relaxed_imports.extend(scan.relaxed_imports);
        abs64_sites.push(scan.absolute_sites);
        notoc_plt |= scan.notoc_plt;
        toc_base |= scan.toc_base;
        for key in scan.got {
            if scan_options.prepare.lld_exports
                && (scan_options.pie || scan_options.prepare.shared)
                && scan_options.arch == bald_elf_types::Arch::X86_64
                && let bald_got_types::GotEntry::Addr(target) = key
                && match target {
                    bald_got_types::GotTarget::Global(global) => {
                        global_flags[global.index()] & bald_reloc_scan::GF_IFUNC != 0
                    }
                    bald_got_types::GotTarget::Local(file, symbol) => {
                        files[file.index()].symbols[symbol.index()].sym_type()
                            == bald_elf_types::STT_GNU_IFUNC
                            && !iplt.canonical.contains(&target)
                    }
                }
            {
                continue;
            }
            if let bald_got_types::GotEntry::AddrAt(file, site)
            | bald_got_types::GotEntry::DtpOffAt(file, site)
            | bald_got_types::GotEntry::TpOffAt(file, site) = key
            {
                let object = &files[file.index()];
                let relocation = object
                    .relas_for(site.section().index())?
                    .at(site.relocation().index());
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
        for target in scan.ifunc_targets {
            if !scan_options.prepare.lld_exports
                && let bald_got_types::GotTarget::Global(global) = target
                && let Definition::Section(reference) = resolution.globals[global.index()].def
            {
                let object = &files[reference.file.index()];
                let symbol = &object.symbols[reference.sym.index()];
                let identity = (
                    reference.file,
                    object.sym_real_section(reference.sym.index()),
                    symbol.st_value,
                );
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

    // Symbol-table-only strong references retain as-needed providers separately
    // from relocation imports. Under GC only live relocations import a symbol:
    // LLD drops both symbol and provider used solely by collected code, whereas
    // GNU drops the symbol but keeps the provider. Live calls removed by TLS
    // relaxation still count in both.
    let mut naked_dynamic_imports: Vec<GlobalId> = match scan_options.prepare.gc_sections {
        true => {
            let mut seen = rustc_hash::FxHashSet::default();
            (relaxed_imports.into_iter())
                .filter(|gidx| !import_flags.contains_key(gidx) && seen.insert(*gidx))
                .collect()
        }
        false => (resolution.strong_dynamic_references.iter())
            .copied()
            .filter(|gidx| !import_flags.contains_key(gidx))
            .collect(),
    };
    // Undefined classification precedes direct --defsym binding. A reference
    // that became a regular definition is no longer a naked import: exports
    // already select it, or intentionally keep it private.
    if !resolution.defsym_aliases.is_empty() {
        naked_dynamic_imports.retain(|id| {
            matches!(
                resolution.globals[id.index()].def,
                Definition::Dynamic { .. }
            )
        });
    }

    if (scan_options.arch == bald_elf_types::Arch::X86_64
        || scan_options.arch == bald_elf_types::Arch::X86 && scan_options.pie)
        && !scan_options.prepare.shared
        && !scan_options.prepare.lld_exports
        && (!scan_options.pie || scan_options.prepare.dynamic_undefined_weak != Some(true))
    {
        crate::weak::direct_zero(
            &mut import_order,
            &import_flags,
            &mut global_flags,
            scan_options.pie,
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
        notoc_plt,
        toc_base,
    })
}

fn set_kind(flags: &mut RefFlags, kind: ImportKind) {
    flags.set(bit(kind));
}

fn bit(kind: ImportKind) -> u8 {
    match kind {
        ImportKind::Direct => RefFlags::DIRECT,
        ImportKind::Got => RefFlags::GOT,
        ImportKind::Tls => RefFlags::TLS,
        ImportKind::PltCall => RefFlags::PLT_CALL,
        ImportKind::AbsRef => RefFlags::ABS_REF,
        ImportKind::Size => RefFlags::SIZE,
        ImportKind::TextWord => RefFlags::TEXT_WORD,
        ImportKind::NotextDirect => RefFlags::NOTEXT_DIRECT,
    }
}

/// Import flags by global and the order of each import's first reference,
/// for links with many import references; `None` for the rest.
fn dense_imports(
    per_file: &[bald_reloc_scan::ScanResult],
    globals: usize,
) -> Option<(ImportFlags, Vec<GlobalId>)> {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU8, Ordering};
    const DENSE: usize = 1 << 17;
    let references: usize = per_file.iter().map(|scan| scan.imports.len()).sum();
    if references < DENSE || rayon::current_num_threads() == 1 {
        return None;
    }
    let kinds: Vec<AtomicU8> = (0..globals)
        .into_par_iter()
        .map(|_| AtomicU8::new(0))
        .collect();
    // Chunks of files, in order, list the globals they reference first,
    // while setting each global's kind bits once; a serial pass over those
    // short lists then keeps each global's first chunk.
    let chunk = per_file
        .len()
        .div_ceil(rayon::current_num_threads())
        .max(16);
    let chunk_firsts: Vec<Vec<GlobalId>> = per_file
        .par_chunks(chunk)
        .map(|scans| {
            let mut seen = vec![0u64; globals.div_ceil(64)];
            let mut firsts = Vec::new();
            for scan in scans {
                for &(gidx, kind) in &scan.imports {
                    let index = gidx.index();
                    let bit = bit(kind);
                    if kinds[index].load(Ordering::Relaxed) & bit == 0 {
                        kinds[index].fetch_or(bit, Ordering::Relaxed);
                    }
                    let word = &mut seen[index / 64];
                    if *word & (1 << (index % 64)) == 0 {
                        *word |= 1 << (index % 64);
                        firsts.push(gidx);
                    }
                }
            }
            firsts
        })
        .collect();
    let mut seen = vec![0u64; globals.div_ceil(64)];
    let mut order = Vec::new();
    for gidx in chunk_firsts.into_iter().flatten() {
        let word = &mut seen[gidx.index() / 64];
        if *word & (1 << (gidx.index() % 64)) == 0 {
            *word |= 1 << (gidx.index() % 64);
            order.push(gidx);
        }
    }
    let flags = RefFlags::from_atomic(kinds);
    Some((ImportFlags::Dense(flags), order))
}
