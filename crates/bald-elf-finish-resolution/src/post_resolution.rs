use anyhow::Result;
use bald_args_common::IcfArg;
use bald_elf_reports::write_symbol_counts;
use bald_input_types::{InputSectionId, SectionFold};
use bald_resolve_types as resolve;
use bald_timing::Timer;
use std::path::Path;

type Fold = SectionFold;

#[derive(Clone, Copy)]
pub struct WhyLiveOptions<'a> {
    pub symbols: &'a [String],
    pub gc_sections: bool,
    pub entry: &'a str,
}

#[derive(Clone, Copy)]
pub struct IcfOptions<'a> {
    pub mode: IcfArg,
    pub relocatable: bool,
    pub keep_unique: &'a [String],
    pub print_sections: bool,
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
    pub files: &'a [bald_input_types::FileRef<'link>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub archive_counts: &'a [(String, usize, usize)],
    pub arch: bald_elf::Arch,
    pub resolution: &'a mut resolve::Resolution<'link>,
    pub discarded: &'a mut [Option<Vec<bool>>],
}

pub fn apply(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    request: PostResolutionRequest<'_, '_>,
) -> Result<Vec<Fold>> {
    let PostResolutionRequest {
        options,
        timer,
        output_transaction,
        files,
        dsos,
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
                    sym_type: bald_elf::STT_OBJECT,
                    size: 0,
                    weak: false,
                };
            }
        }
    }
    report_why_live(diagnostics, options.why_live, files, resolution, discarded)?;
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
    compute_icf(options.icf, files, resolution, discarded, arch)
}

fn report_why_live(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    options: WhyLiveOptions<'_>,
    files: &[bald_input_types::FileRef<'_>],
    resolution: &resolve::Resolution<'_>,
    discarded: &[Option<Vec<bool>>],
) -> Result<()> {
    if options.symbols.is_empty() {
        return Ok(());
    }
    if !options.gc_sections {
        diagnostics.warn(format_args!(
            "--why-live: nothing was collected, so everything is live (--gc-sections)"
        ));
    }
    for chain in
        bald_gc_why_live::why_live(files, resolution, discarded, options.entry, options.symbols)?
    {
        let place = |&section: &bald_input_types::InputSectionId| {
            let object = &files[section.file().index()];
            format!(
                "{}:({})",
                object.name,
                String::from_utf8_lossy(
                    object.section_name(&object.sections[section.section().index()])
                )
            )
        };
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
    options: IcfOptions<'_>,
    files: &[bald_input_types::FileRef<'_>],
    resolution: &resolve::Resolution<'_>,
    discarded: &mut [Option<Vec<bool>>],
    arch: bald_elf::Arch,
) -> Result<Vec<Fold>> {
    if options.mode == IcfArg::None
        || !matches!(arch, bald_elf::Arch::X86_64 | bald_elf::Arch::Aarch64)
        || options.relocatable
    {
        return Ok(Vec::new());
    }
    let mode = match options.mode {
        IcfArg::Safe => bald_icf::IcfMode::Safe,
        IcfArg::All => bald_icf::IcfMode::All,
        IcfArg::None => unreachable!(),
    };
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
    let folds = bald_icf::compute(files, discarded, resolution, mode, arch, &keep_unique)?;
    if options.print_sections {
        report_icf(files, &folds);
    }
    for fold in &folds {
        let removed = fold.removed();
        discarded[removed.file().index()]
            .get_or_insert_with(|| vec![false; files[removed.file().index()].sections.len()])
            [removed.section().index()] = true;
    }
    Ok(folds)
}

fn report_icf(files: &[bald_input_types::FileRef<'_>], folds: &[Fold]) {
    let mut by_representative: rustc_hash::FxHashMap<InputSectionId, Vec<InputSectionId>> =
        rustc_hash::FxHashMap::default();
    for fold in folds {
        by_representative
            .entry(fold.representative())
            .or_default()
            .push(fold.removed());
    }
    let describe = |section: InputSectionId| {
        let object = &files[section.file().index()];
        format!(
            "{}:({})",
            object.name,
            String::from_utf8_lossy(
                object.section_name(&object.sections[section.section().index()])
            )
        )
    };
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
