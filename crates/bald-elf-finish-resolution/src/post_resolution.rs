use anyhow::Result;
use bald_args_common::IcfArg;
use bald_args_diagnostics::Diagnostics;
use bald_elf_reports::write_symbol_counts;
use bald_input_types::{FileRef, InputSectionId, SectionFold};
use bald_resolve_types as resolve;
use bald_timing::Timer;
use rayon::prelude::*;
use std::path::Path;
#[derive(Clone, Copy)]
pub struct WhyLiveOptions<'a> {
    pub symbols: &'a [String],
    pub gc_sections: bool,
    pub entry: &'a [u8],
}
#[derive(Clone, Copy)]
pub struct IcfOptions<'a> {
    pub binding: bald_layout_dyn_common::binding::BindingPolicy<'a>,
    pub merge_prescan: Option<&'a bald_layout_bin_merge_dedup::Prescanned<'a>>,
    pub prescan: Option<&'a bald_layout_bin_classify::PreClass<'a>>,
    pub stats: bool,
    pub mode: IcfArg,
    pub relocatable: bool,
    pub keep_unique: &'a [String],
    pub keep_text_prefix: bool,
    pub print_sections: bool,
    pub ignore_data_address_equality: bool,
    /// -shared or --export-dynamic: every eligible definition is exported.
    pub exports_all: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    pub script: Option<&'a bald_script_sections::Sections>,
}
#[derive(Clone, Copy)]
pub struct PostResolutionOptions<'a> {
    pub no_define_common: bool,
    pub why_live: WhyLiveOptions<'a>,
    pub symbol_counts: Option<&'a Path>,
    pub icf: IcfOptions<'a>,
}
pub struct PostResolutionRequest<'a, 'link> {
    pub options: PostResolutionOptions<'a>,
    pub timer: &'a mut Timer,
    pub output_transaction: &'a bald_output_io::OutputTransaction,
    pub files: &'a [FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub needed: &'a [bald_dynamic::SharedObject<'link>],
    pub archive_counts: &'a [(String, usize, usize)],
    pub arch: bald_elf_types::Arch,
    pub resolution: &'a mut resolve::Resolution<'link>,
    pub discarded: &'a mut [Option<Vec<bool>>],
}

pub fn apply(diagnostics: &Diagnostics, request: PostResolutionRequest<'_, '_>) -> Result<Vec<SectionFold>> {
    let PostResolutionRequest {
        options,
        timer,
        output_transaction,
        files,
        dsos,
        needed,
        archive_counts,
        arch,
        resolution,
        discarded,
    } = request;
    if options.no_define_common {
        for global in &mut resolution.globals {
            if matches!(global.def, resolve::Definition::Common { .. }) {
                global.def = resolve::Definition::Dynamic {
                    source: resolve::DynamicSource::UNRESOLVED,
                    sym_type: bald_elf_types::STT_OBJECT,
                    size: 0,
                    weak: false,
                };
            }
        }
    }
    report_why_live(diagnostics, options.why_live, files, resolution, discarded, options.icf.binding.lld)?;
    timer.phase("gc");
    if let Some(path) = options.symbol_counts {
        timer.exclude(|| write_symbol_counts(path, output_transaction, files, dsos, resolution, archive_counts))?;
    }
    let folds = compute_icf(diagnostics, options.icf, files, (dsos, needed), resolution, discarded, arch)?;
    if options.icf.mode != IcfArg::None && !options.icf.relocatable {
        timer.phase("icf");
    }
    Ok(folds)
}

fn report_why_live(
    diagnostics: &Diagnostics,
    options: WhyLiveOptions<'_>,
    files: &[FileRef<'_>],
    resolution: &resolve::Resolution<'_>,
    discarded: &[Option<Vec<bool>>],
    lld: bool,
) -> Result<()> {
    if options.symbols.is_empty() {
        return Ok(());
    }
    if !options.gc_sections {
        diagnostics.warn(format_args!("--why-live: nothing was collected, so everything is live (--gc-sections)"));
    }
    for chain in bald_gc_why_live::why_live(files, resolution, discarded, options.entry, options.symbols, lld)? {
        let place = |&section: &InputSectionId| section_label(files, section);
        println!("bald: live symbol: {} in {}", String::from_utf8_lossy(&chain.symbol), place(&chain.section));
        for step in &chain.referrers {
            println!(">>> referenced by {}", place(step));
        }
        println!(">>> which is {}", chain.root_reason);
    }
    Ok(())
}

fn compute_icf(
    diagnostics: &Diagnostics,
    options: IcfOptions<'_>,
    files: &[FileRef<'_>],
    (dsos, needed): (&[bald_dynamic::SharedObject<'_>], &[bald_dynamic::SharedObject<'_>]),
    resolution: &mut resolve::Resolution<'_>,
    discarded: &mut [Option<Vec<bool>>],
    arch: bald_elf_types::Arch,
) -> Result<Vec<SectionFold>> {
    if options.mode == IcfArg::None || options.relocatable {
        return Ok(Vec::new());
    }
    let mode = match options.mode {
        IcfArg::Safe => bald_icf_types::IcfMode::Safe,
        IcfArg::All => bald_icf_types::IcfMode::All,
        IcfArg::None => unreachable!(),
    };
    // Share GC's answers, including misses, with the later dynamic export scan. Without GC, ICF performs those same lookups early, once.
    if !options.exports_all
        && (mode == bald_icf_types::IcfMode::Safe || !options.ignore_data_address_equality)
        && resolution.dso_name_globals.is_empty()
        && !dsos.is_empty()
    {
        resolution.dso_name_globals = bald_dynamic::export_candidate_names(dsos, needed)
            .par_iter()
            .map(|name| resolution.lookup_idx(name))
            .collect();
    }
    let keep_unique = options
        .keep_unique
        .iter()
        .filter_map(|name| {
            let global = resolution.lookup(name.as_bytes())?;
            let resolve::Definition::Section(reference) = global.def else {
                return None;
            };
            Some(InputSectionId::new(
                reference.file,
                files[reference.file.index()].sym_real_section(reference.sym.index())?,
            ))
        })
        .collect::<rustc_hash::FxHashSet<_>>();
    let exported = exported_sections(options, files, resolution);
    let policy = bald_icf::AddressPolicy {
        binding: options.binding,
        merge_prescan: options.merge_prescan,
        keep_unique: &keep_unique,
        exported: &exported,
        ignore_data_address_equality: options.ignore_data_address_equality,
        diagnostics,
        script: options.script,
        keep_text_prefix: options.keep_text_prefix,
        prescan: options.prescan,
    };
    let folds = bald_icf::compute(files, discarded, resolution, mode, arch, &policy)?;
    if options.print_sections {
        report_icf(files, &folds, options.binding.lld);
    }
    for fold in &folds {
        let removed = fold.removed();
        discarded[removed.file().index()]
            .get_or_insert_with(|| vec![false; files[removed.file().index()].sections.len()])
            [removed.section().index()] = true;
    }
    discard_link_order_dependents(files, &folds, discarded, arch);
    Ok(folds)
}

/// SHF_LINK_ORDER and `.ARM.exidx` dependents follow the representative of a folded section.
fn discard_link_order_dependents(
    files: &[FileRef<'_>],
    folds: &[SectionFold],
    discarded: &mut [Option<Vec<bool>>],
    arch: bald_elf_types::Arch,
) {
    const SHT_ARM_EXIDX: u32 = 0x7000_0001;
    use rayon::prelude::*;
    let mut removed: Vec<InputSectionId> = folds.iter().map(|fold| fold.removed()).collect();
    removed.sort_unstable();
    // Each input's folded sections; inputs are independent, so walk them in parallel.
    let mut by_file: Vec<&[InputSectionId]> = vec![&[]; files.len()];
    for chunk in removed.chunk_by(|a, b| a.file() == b.file()) {
        by_file[chunk[0].file().index()] = chunk;
    }
    (discarded.par_iter_mut().zip(files).zip(by_file)).for_each(|((gone, file), chunk)| {
        if chunk.is_empty() {
            return;
        }
        let mut folded = vec![false; file.sections.len()];
        for id in chunk {
            folded[id.section().index()] = true;
        }
        let Some(gone) = gone.as_mut() else {
            return;
        };
        // Skip without reading the header: sections already gone, and linker
        // metadata (relocations, symbol and string tables, groups), whose
        // sh_link names a table ICF never folds.
        let classes = (file.sec_class.len() == file.sections.len()).then_some(file.sec_class);
        for (index, shdr) in file.sections.iter().enumerate() {
            if gone[index] || classes.is_some_and(|classes| !classes[index].named()) {
                continue;
            }
            if arch == bald_elf_types::Arch::Ppc64V1 && file.section_name(shdr).starts_with(b".opd") {
                continue;
            }
            if (shdr.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0 || shdr.sh_type == SHT_ARM_EXIDX)
                && folded.get(shdr.sh_link as usize) == Some(&true)
            {
                gone[index] = true;
            }
        }
    });
}

/// Known export sections: GC export roots for -shared/--export-dynamic, otherwise
/// --dynamic-list and DSO definitions/references, including definitions without relocations.
fn exported_sections(
    options: IcfOptions<'_>,
    files: &[FileRef<'_>],
    resolution: &resolve::Resolution<'_>,
) -> Vec<InputSectionId> {
    if options.exports_all {
        return bald_gc_start_stop::exports::exported_section_roots(files, resolution, options.version_script);
    }
    let section_of = |id: bald_input_types::GlobalId| {
        let global = &resolution.globals[id.index()];
        if !matches!(global.visibility(), 0 | 3)
            || options.version_script.is_some_and(|script| {
                script.classify_global(&resolution.globals, id.index(), global.name(), false).is_none()
            })
        {
            return None;
        }
        let resolve::Definition::Section(reference) = global.def else {
            return None;
        };
        let object = &files[reference.file.index()];
        let symbol = object.symbols.get(reference.sym.index())?;
        let section = object.sym_real_section(reference.sym.index())?;
        Some((InputSectionId::new(reference.file, section), symbol.sym_type()))
    };
    let mut exported: Vec<InputSectionId> = resolution
        .dso_name_globals
        .iter()
        .flatten()
        .filter_map(|id| section_of(*id))
        .map(|(section, _)| section)
        .collect();
    if let Some(list) = options.dynamic_list {
        exported.extend(resolution.globals.iter().enumerate().filter_map(|(id, global)| {
            let (section, sym_type) = section_of(bald_input_types::GlobalId::from_usize_unchecked(id))?;
            list.matches(global.name(), sym_type == bald_elf_types::STT_OBJECT).then_some(section)
        }));
    }
    exported
}

fn report_icf(files: &[FileRef<'_>], folds: &[SectionFold], lld: bool) {
    let mut by_representative: rustc_hash::FxHashMap<InputSectionId, Vec<InputSectionId>> =
        rustc_hash::FxHashMap::default();
    for fold in folds {
        by_representative.entry(fold.representative()).or_default().push(fold.removed());
    }
    let describe = |section| section_label(files, section);
    let mut representatives = by_representative.into_iter().collect::<Vec<_>>();
    representatives.sort();
    for (representative, mut gone) in representatives {
        let prefix = if lld { "" } else { "bald: " };
        println!("{prefix}selected section {}", describe(representative));
        gone.sort();
        for section in gone {
            println!("{prefix}  removing identical section {}", describe(section));
        }
    }
}

/// `file:(section)`, as ld names an input section.
fn section_label(files: &[FileRef<'_>], section: InputSectionId) -> String {
    let object = &files[section.file().index()];
    format!(
        "{}:({})",
        object.name,
        String::from_utf8_lossy(object.section_name(&object.sections[section.section().index()]))
    )
}

/// Most folded classes already share alignment and need no replacement headers.
pub fn icf_needs_alignment(files: &[FileRef<'_>], folds: &[SectionFold]) -> bool {
    folds.iter().any(|fold| {
        let a = fold.removed();
        let b = fold.representative();
        files[a.file().index()].sections[a.section().index()].sh_addralign
            > files[b.file().index()].sections[b.section().index()].sh_addralign
    })
}

/// Raise the retained first member's alignment without changing its identity.
/// Only files with a stricter folded member receive copied section headers.
/// Returns whether a merge section's alignment changed: only that can
/// stale the pre-layout's merge-string prescan, since classification reads
/// no alignment.
pub fn align_icf_members<'link>(files: &mut [FileRef<'link>], folds: &[SectionFold], enabled: bool) -> bool {
    if !enabled {
        return false;
    }
    // Every fold reads two cold section headers, and few are stricter than
    // the member kept: find those in parallel (Chrome release: 10 ms serial).
    let stricter: Vec<_> = {
        use rayon::prelude::*;
        let files: &[FileRef<'link>] = files;
        folds
            .par_iter()
            .filter_map(|fold| {
                let (removed, kept) = (fold.removed(), fold.representative());
                let align = files[removed.file().index()].sections[removed.section().index()].sh_addralign;
                let section = &files[kept.file().index()].sections[kept.section().index()];
                (align > section.sh_addralign).then_some((kept, align))
            })
            .collect()
    };
    let merge = stricter.iter().any(|(kept, _)| {
        files[kept.file().index()].sections[kept.section().index()].sh_flags & bald_elf_types::SHF_MERGE != 0
    });
    let mut changes = rustc_hash::FxHashMap::default();
    for (kept, align) in stricter {
        let headers =
            changes.entry(kept.file().index()).or_insert_with(|| files[kept.file().index()].sections.to_vec());
        headers[kept.section().index()].sh_addralign = headers[kept.section().index()].sh_addralign.max(align);
    }
    for (index, headers) in changes {
        let file = files[index];
        let mut object = (*file).clone();
        // SAFETY: replacement headers and original slices share link storage.
        object.sections = unsafe { file.storage.retain_borrowed(headers) }.as_slice();
        files[index] = unsafe { file.storage.retain_borrowed(object) };
    }
    merge
}
