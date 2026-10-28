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
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub merge_prescan: Option<&'a bald_layout_bin_merge_dedup::Prescanned<'a>>,
    pub prescan: Option<&'a bald_layout_bin_classify::PreClass<'a>>,
    pub stats: bool,
    pub mode: IcfArg,
    pub relocatable: bool,
    pub keep_unique: &'a [String],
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

pub fn apply(
    diagnostics: &Diagnostics,
    request: PostResolutionRequest<'_, '_>,
) -> Result<Vec<SectionFold>> {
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
    report_why_live(
        diagnostics,
        options.why_live,
        files,
        resolution,
        discarded,
        options.icf.binding.lld,
    )?;
    timer.phase("gc");
    if let Some(path) = options.symbol_counts {
        timer.exclude(|| {
            write_symbol_counts(
                path,
                output_transaction,
                files,
                dsos,
                resolution,
                archive_counts,
            )
        })?;
    }
    let folds = compute_icf(
        diagnostics,
        options.icf,
        files,
        (dsos, needed),
        resolution,
        discarded,
        arch,
    )?;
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
        diagnostics.warn(format_args!(
            "--why-live: nothing was collected, so everything is live (--gc-sections)"
        ));
    }
    for chain in bald_gc_why_live::why_live(
        files,
        resolution,
        discarded,
        options.entry,
        options.symbols,
        lld,
    )? {
        let place = |&section: &InputSectionId| section_label(files, section);
        println!(
            "bald: live symbol: {} in {}",
            String::from_utf8_lossy(&chain.symbol),
            place(&chain.section)
        );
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
    (dsos, needed): (
        &[bald_dynamic::SharedObject<'_>],
        &[bald_dynamic::SharedObject<'_>],
    ),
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
    let reuse = options.reuse;
    let policy = bald_icf::AddressPolicy {
        binding: options.binding,
        reuse,
        merge_prescan: options.merge_prescan,
        keep_unique: &keep_unique,
        exported: &exported,
        ignore_data_address_equality: options.ignore_data_address_equality,
        diagnostics,
        script: options.script,
        prescan: options.prescan,
    };
    let folds = bald_icf::compute(files, discarded, resolution, mode, arch, &policy)?;
    if let Some(reuse) = reuse {
        reuse.save();
        if options.stats {
            reuse.report_phase("icf-candidates");
            reuse.report_plans();
        }
    }
    if options.print_sections {
        report_icf(files, &folds);
    }
    for fold in &folds {
        let removed = fold.removed();
        discarded[removed.file().index()]
            .get_or_insert_with(|| vec![false; files[removed.file().index()].sections.len()])
            [removed.section().index()] = true;
    }
    discard_link_order_dependents(files, &folds, discarded);
    Ok(folds)
}

/// SHF_LINK_ORDER dependents (`__patchable_function_entries`, `.stack_sizes`) follow their folded section,
/// as in lld, so its representative is described once (`.ARM.exidx`, flagged or not, too).
fn discard_link_order_dependents(
    files: &[FileRef<'_>],
    folds: &[SectionFold],
    discarded: &mut [Option<Vec<bool>>],
) {
    const SHT_ARM_EXIDX: u32 = 0x7000_0001;
    let mut removed: Vec<InputSectionId> = folds.iter().map(|fold| fold.removed()).collect();
    removed.sort_unstable();
    for chunk in removed.chunk_by(|a, b| a.file() == b.file()) {
        let file = chunk[0].file().index();
        let mut folded = vec![false; files[file].sections.len()];
        for id in chunk {
            folded[id.section().index()] = true;
        }
        let Some(gone) = discarded[file].as_mut() else {
            continue;
        };
        for (index, shdr) in files[file].sections.iter().enumerate() {
            if (shdr.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0
                || shdr.sh_type == SHT_ARM_EXIDX)
                && folded.get(shdr.sh_link as usize) == Some(&true)
            {
                gone[index] = true;
            }
        }
    }
}

/// Sections defining a symbol the output exports, as far as that is known
/// before layout: under -shared or --export-dynamic, the gc's exported roots;
/// otherwise the names an input shared library defines or references, or
/// --dynamic-list selects. Definitions also cause executable exports, even
/// when the library itself has no relocation naming them.
fn exported_sections(
    options: IcfOptions<'_>,
    files: &[FileRef<'_>],
    resolution: &resolve::Resolution<'_>,
) -> Vec<InputSectionId> {
    if options.exports_all {
        return bald_gc_mark::exported_section_roots(files, resolution, options.version_script);
    }
    let section_of = |id: bald_input_types::GlobalId| {
        let global = &resolution.globals[id.index()];
        if !matches!(global.visibility(), 0 | 3)
            || options.version_script.is_some_and(|script| {
                script
                    .classify_global(&resolution.globals, id.index(), global.name, false)
                    .is_none()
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
        Some((
            InputSectionId::new(reference.file, section),
            symbol.sym_type(),
        ))
    };
    let mut exported: Vec<InputSectionId> = resolution
        .dso_name_globals
        .iter()
        .flatten()
        .filter_map(|id| section_of(*id))
        .map(|(section, _)| section)
        .collect();
    if let Some(list) = options.dynamic_list {
        exported.extend(
            resolution
                .globals
                .iter()
                .enumerate()
                .filter_map(|(id, global)| {
                    let (section, sym_type) =
                        section_of(bald_input_types::GlobalId::from_usize_unchecked(id))?;
                    list.matches(global.name, sym_type == bald_elf_types::STT_OBJECT)
                        .then_some(section)
                }),
        );
    }
    exported
}

fn report_icf(files: &[FileRef<'_>], folds: &[SectionFold]) {
    let mut by_representative: rustc_hash::FxHashMap<InputSectionId, Vec<InputSectionId>> =
        rustc_hash::FxHashMap::default();
    for fold in folds {
        by_representative
            .entry(fold.representative())
            .or_default()
            .push(fold.removed());
    }
    let describe = |section| section_label(files, section);
    let mut representatives = by_representative.into_iter().collect::<Vec<_>>();
    representatives.sort();
    for (representative, mut gone) in representatives {
        println!("bald: selected section {}", describe(representative));
        gone.sort();
        for section in gone {
            println!("bald:   removing identical section {}", describe(section));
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
