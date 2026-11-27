use anyhow::{Context, Result, bail};
use bald_coff::CoffObject;
use bald_error::implementation::integer_context as int_context;
use bald_parallel_write::SharedMut;
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};
use bald_pe_incr_refs::RelocationOptions;
use bald_pe_relocation_routing::{maybe_write_range_thunk, target_section};
use bald_pe_resolve_target::{DiscardedLocal, RelocTargetContext, resolve_target};
use bald_pe_write_plan::Placement;
use bald_pe_write_prepare::Prepared;
use bald_pe_write_reloc::RelocInput;
use bald_pe_write_types::RelocationSite;
use rayon::prelude::*;
#[derive(Default)]
pub struct Applied {
    pub base_relocations: Vec<(u64, u16)>,
    /// SECTION fields using the provisional absolute-symbol sentinel.
    pub absolute_sections: Vec<usize>,
    deferred: Vec<(usize, usize)>,
}
struct SectionJob {
    object: usize,
    section: usize,
    file_start: usize,
    file_end: usize,
    rva: u64,
}
#[expect(clippy::too_many_arguments, reason = "runtime-owned fields retain their reserved pseudo-relocation proof")]
pub fn apply(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    opts: RelocationOptions<'_>,
    pseudo_relocs: &crate::pseudo_reloc::Table<'_>,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
) -> Result<Applied> {
    // Small images retain section parallelism: discovery is cheap, even for one object.
    if file.len() < 8 * 1024 * 1024 {
        return apply_by_section(file, objects, opts, pseudo_relocs, prepared, symbols, imports, section_numbers);
    }
    let stage_debug = bald_pe_image_layout::layout::debug_tail(prepared, objects).is_some();
    let output = SharedMut::new(file);
    let results: Vec<Result<Applied>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            let mut applied = Applied::default();
            object_jobs(object_index, object, prepared, output.len(), |job| {
                apply_section(
                    output,
                    objects,
                    opts,
                    pseudo_relocs,
                    prepared,
                    symbols,
                    imports,
                    section_numbers,
                    &job,
                    &mut applied,
                    stage_debug,
                )
            })?;
            Ok(applied)
        })
        .collect();
    concat(results)
}
fn concat(results: Vec<Result<Applied>>) -> Result<Applied> {
    let mut applied = Applied::default();
    for result in results {
        let result = result?;
        applied.base_relocations.extend(result.base_relocations);
        applied.absolute_sections.extend(result.absolute_sections);
        applied.deferred.extend(result.deferred);
    }
    Ok(applied)
}
/// Run `each` on every retained, file-backed section relocation job in one object.
fn object_jobs(
    object_index: usize,
    object: &CoffObject<'_>,
    prepared: &Prepared<'_>,
    file_len: usize,
    mut each: impl FnMut(SectionJob) -> Result<()>,
) -> Result<()> {
    let placements = prepared
        .placements
        .get(object_index)
        .with_context(|| format!("{}: PE placement state is missing object {object_index}", object.name))?;
    for section_index in 0..object.sections.len() {
        let placement = *placements
            .get(section_index)
            .with_context(|| format!("{}: PE placement state is missing section {section_index}", object.name))?;
        if let Some(job) = section_job(object_index, section_index, object, placement, prepared, file_len)? {
            each(job)?;
        }
    }
    Ok(())
}
#[expect(clippy::too_many_arguments, reason = "the relocation job keeps its immutable link contexts explicit")]
fn apply_section(
    output: SharedMut<'_, u8>,
    objects: &[CoffObject<'_>],
    opts: RelocationOptions<'_>,
    pseudo_relocs: &crate::pseudo_reloc::Table<'_>,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
    job: &SectionJob,
    applied: &mut Applied,
    stage_debug: bool,
) -> Result<()> {
    let object = &objects[job.object];
    if stage_debug && object.is_kept_dwarf(job.section) {
        applied.deferred.push((job.object, job.section));
        return Ok(());
    }
    let mut deferred = false;
    let source = object.section_data(&object.sections[job.section]);
    // SAFETY: section_job derives the destination length from this immutable
    // source and checks image bounds. Both dispatch paths assign each retained
    // section to one worker; finalized placements and thunk slots are disjoint.
    let file = unsafe { output.range(job.file_start..job.file_end) };
    // SAFETY: section_job used the same object's section_data length.
    unsafe { bald_output_bytes::copy_bytes_unchecked(file, source) };
    if let Some(crcs) = opts.data_crcs {
        crcs.record(objects, job.object, job.section);
    }
    let relocs = object.relocs(job.section);
    if relocs.len() == 0 {
        return Ok(());
    }
    if !stage_debug
        && opts.interiors.is_none()
        && symbols.local_rvas.get(job.object).is_some_and(|local| {
            bald_pe_resolve_target::import_rva::local(object, job.section, opts.machine, local)
                .is_some_and(|(field, target)| bald_pe_write_reloc::imports::write_local_rva(file, field, target))
        })
    {
        return Ok(());
    }
    // Debug information is not loaded: its addresses need no base relocation.
    let mut unloaded = Vec::new();
    let dwarf = object.is_kept_dwarf(job.section);
    let discarded_local = if opts.mingw || dwarf { DiscardedLocal::Ignore } else { DiscardedLocal::Forbid };
    let base_relocations = if dwarf { &mut unloaded } else { &mut applied.base_relocations };
    let placements = &prepared.placements[job.object];
    let local_rvas = symbols
        .local_rvas
        .get(job.object)
        .with_context(|| format!("{}: PE symbol state is missing object {}", object.name, job.object))?;
    let context = RelocTargetContext {
        objects,
        absolutes: &symbols.absolutes,
        unresolved: &symbols.unresolved,
        definitions: &symbols.definitions,
        alternate_names: &prepared.alternate_by_source,
        coff_weak: &prepared.coff_weak_by_source,
        local_rvas,
        placements,
        import_slot_rvas: &imports.slots,
        thunk_rvas: &imports.thunks,
    };
    let roles = &prepared.comdats[job.object];
    let mut proof = opts.proof(object, job.object, job.section, roles);
    for (reloc_index, reloc) in relocs.enumerate() {
        let site_rva =
            job.rva.checked_add(u64::from(reloc.virtual_address)).context("PE relocation site RVA overflows u64")?;
        let symbol = object.symbols.get(reloc.symbol.index()).with_context(|| {
            format!(
                "{}: relocation names symbol {} but the table has {}",
                object.name,
                reloc.symbol.get(),
                object.symbols.len()
            )
        })?;
        if opts.mingw && bald_pe_resolve_target::absent_symbol(object, symbol, placements) {
            continue;
        }
        let mut target = match resolve_target(object, symbol, reloc.symbol, &context, discarded_local) {
            // A GC-collected target has no address. GNU clears debug
            // relocation fields including their in-place addends, just as
            // for a discarded COMDAT, rather than leaving stale addresses.
            Err(_)
                if dwarf
                    && symbol.section_number > 0
                    && placements.get(symbol.section_number as usize - 1).is_some_and(|p| p.dropped) =>
            {
                bald_pe_relocation_routing::discarded::field(
                    file,
                    reloc,
                    opts.machine,
                    opts.gnu,
                    true,
                    site_rva,
                    base_relocations,
                )?;
                continue;
            }
            // GCC retains ordinary jump tables and unwind sections belonging
            // to losing COMDAT copies. Their dead edges keep their input
            // fields, as with lld-link's MinGW mode and GNU ld.
            Err(_)
                if opts.mingw
                    && symbol.section_number > 0
                    && placements
                        .get(symbol.section_number as usize - 1)
                        .is_some_and(|placement| placement.dropped)
                    && symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                    && symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL =>
            {
                continue;
            }
            // Debug information about code COMDAT selection or GC dropped
            // names address zero, as in GNU ld.
            Err(_) if dwarf && symbol.section_number > 0 => {
                continue;
            }
            Err(error) if opts.gnu && prepared.demangle && error.to_string().starts_with("undefined symbol `") => {
                return Err(bald_error::resolution(format!(
                    "undefined symbol `{}`",
                    bald_pe_names::diagnostic_symbol(object.symbol_name(symbol), prepared.i386, true)
                )));
            }
            target => target?,
        };
        if discarded_local == DiscardedLocal::Ignore
            && target.absolute
            && target.rva == 0
            && bald_pe_resolve_target::ignored_local(symbol, placements)
        {
            bald_pe_relocation_routing::discarded::field(
                file,
                reloc,
                opts.machine,
                opts.gnu,
                dwarf || object.section_name_at(job.section) == b".eh_frame",
                site_rva,
                base_relocations,
            )?;
            continue;
        }
        if opts.gnu && opts.machine != bald_coff_types::IMAGE_FILE_MACHINE_ARM64 {
            target = bald_pe_gnu_reach::section_target(target, reloc.rtype, opts.image_base);
        }
        let gnu_unresolved = opts.gnu && target.absolute && {
            let out = placements[job.section].out;
            bald_pe_gnu_reach::bind_unresolved(&mut target, (prepared.outsecs[out.index()].rva, out))
        };
        deferred |= stage_debug
            && target
                .out
                .is_some_and(|out| bald_coff_types::section_family::is_dwarf(&prepared.outsecs[out.index()].name));
        if let Some(proof) = &mut proof {
            let code = target
                .out
                .is_some_and(|out| prepared.outsecs[out.index()].chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0);
            proof.record(reloc, local_rvas[reloc.symbol.index()], target.rva, code);
        }
        let gnu_section_relative = opts.gnu
            && (target.absolute || gnu_unresolved)
            && opts.machine != bald_coff_types::IMAGE_FILE_MACHINE_ARM64
            && matches!(reloc.rtype, 10 | 11);
        let (target_section_offset, target_section_number) = if gnu_section_relative {
            if gnu_unresolved && !dwarf {
                base_relocations.push((site_rva, if reloc.rtype == 10 { 2 } else { 3 }));
            }
            (
                Some(bald_pe_gnu_reach::section_value(
                    target.rva,
                    if dwarf { 0 } else { opts.image_base },
                    gnu_unresolved,
                    opts.machine,
                    placements.first().and_then(|p| prepared.outsecs.get(p.out.index())),
                )),
                Some(0),
            )
        } else {
            target_section(target, prepared, section_numbers, opts.machine, reloc.rtype)?
        };
        if target.out.is_none()
            && target_section_offset.is_none()
            && matches!((opts.machine, reloc.rtype), (0x8664 | 0x14c, 10) | (0xaa64, 13))
        {
            applied.absolute_sections.push(job.file_start + reloc.virtual_address as usize);
        }
        let (target_rva, target_absolute) = maybe_write_range_thunk(
            output,
            prepared,
            RelocationSite::from_indices_unchecked(job.object, job.section, reloc_index),
            reloc.rtype,
            site_rva,
            target,
        )?;
        let target_absolute = target_absolute && !gnu_section_relative;
        // DWARF-to-DWARF references are section offsets even for absolute COFF relocs.
        // lld-link's debug RVAs cancel image_base because debug sections are not loaded.
        let debug_target = dwarf
            && matches!(
                (opts.machine, reloc.rtype),
                (
                    bald_coff_types::IMAGE_FILE_MACHINE_AMD64,
                    bald_coff_types::IMAGE_REL_AMD64_ADDR32 | bald_coff_types::IMAGE_REL_AMD64_ADDR64
                ) | (
                    bald_coff_types::IMAGE_FILE_MACHINE_ARM64,
                    bald_coff_types::IMAGE_REL_ARM64_ADDR32 | bald_coff_types::IMAGE_REL_ARM64_ADDR64
                ) | (bald_coff_types::IMAGE_FILE_MACHINE_I386, bald_coff_types::IMAGE_REL_I386_DIR32)
            )
            && target
                .out
                .is_some_and(|out| bald_coff_types::section_family::is_dwarf(&prepared.outsecs[out.index()].name));
        let (target_rva, target_absolute) =
            if debug_target { (target_section_offset.unwrap_or(0), true) } else { (target_rva, target_absolute) };
        if opts.gnu
            && !gnu_unresolved
            && !debug_target
            && bald_pe_gnu_reach::checked(opts.machine, reloc.rtype, target_absolute)
            && !matches!(
                reloc.rtype,
                bald_coff_types::IMAGE_REL_AMD64_ADDR32 | bald_coff_types::IMAGE_REL_AMD64_ADDR32NB
            )
        {
            if !target_absolute
                && opts.machine == bald_coff_types::IMAGE_FILE_MACHINE_AMD64
                && bald_pe_gnu_reach::apply_relative(file, reloc, (target_rva, site_rva))
            {
                continue;
            }
            bald_pe_gnu_reach::check(
                file,
                object,
                job.section,
                reloc,
                symbol,
                (opts.machine, opts.image_base),
                site_rva,
                target_rva,
                target_absolute,
            )?;
        }
        // Applied directly: a retained memo per field made cached links
        // many times slower.
        let input = RelocInput {
            target_absolute,
            machine: opts.machine,
            field: reloc.virtual_address as usize,
            rtype: reloc.rtype,
            target_rva,
            target_section_offset,
            target_section_number,
            site_rva,
            image_base: opts.image_base,
        };
        if opts.gnu
            && (0x0f..=0x14).contains(&input.rtype)
            && bald_pe_write_reloc::gnu_extensions::apply(file, input, base_relocations, opts.fixed)?
        {
            continue;
        }
        if let Err(error) = bald_pe_write_reloc::apply_reloc_with_weak(file, input, base_relocations, || {
            object.sections[job.section].characteristics & bald_coff_types::IMAGE_SCN_CNT_CODE != 0
                && object
                    .weak_fallback_index(reloc.symbol)
                    .and_then(|index| object.symbols.get(index.index()))
                    .is_some_and(|fallback| {
                        fallback.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE && fallback.value == 0
                    })
        }) {
            if target.unresolved
                && (bald_pe_write_reloc::apply_unresolved_rva(file, input)?
                    || bald_pe_write_reloc::apply_unresolved_relative(file, input)?)
            {
                continue;
            }
            // MinGW's runtime owns these exact fields and adjusts their low
            // word after loading. Keep this exception off the successful path
            // and preserve GNU ld's checked-overflow policy.
            if !opts.gnu
                && pseudo_relocs.apply_narrow_address(
                    file,
                    input,
                    (job.object, job.section, reloc_index),
                    base_relocations,
                )?
            {
                continue;
            }
            // The shared writer checks addresses and RVAs. Preserve GNU's detailed
            // diagnostic on failure without checking every valid field twice.
            if opts.gnu
                && matches!(
                    reloc.rtype,
                    bald_coff_types::IMAGE_REL_AMD64_ADDR32 | bald_coff_types::IMAGE_REL_AMD64_ADDR32NB
                )
            {
                bald_pe_gnu_reach::check(
                    file,
                    object,
                    job.section,
                    reloc,
                    symbol,
                    (opts.machine, opts.image_base),
                    site_rva,
                    target_rva,
                    target_absolute,
                )?;
            }
            return Err(error);
        }
    }
    if deferred {
        applied.deferred.push((job.object, job.section));
    }
    Ok(())
}
#[expect(clippy::too_many_arguments, reason = "section dispatch carries the reserved runtime ownership proof")]
fn apply_by_section(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    opts: RelocationOptions<'_>,
    pseudo_relocs: &crate::pseudo_reloc::Table<'_>,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
) -> Result<Applied> {
    let mut jobs = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        object_jobs(object_index, object, prepared, file.len(), |job| {
            jobs.push(job);
            Ok(())
        })?;
    }
    let stage_debug = bald_pe_image_layout::layout::debug_tail(prepared, objects).is_some();
    let output = SharedMut::new(file);
    let results: Vec<Result<Applied>> = jobs
        .par_iter()
        .map(|job| {
            let mut applied = Applied::default();
            apply_section(
                output,
                objects,
                opts,
                pseudo_relocs,
                prepared,
                symbols,
                imports,
                section_numbers,
                job,
                &mut applied,
                stage_debug,
            )?;
            Ok(applied)
        })
        .collect();
    concat(results)
}
#[inline]
fn section_job(
    object_index: usize,
    section_index: usize,
    object: &CoffObject<'_>,
    placement: Placement,
    prepared: &Prepared<'_>,
    file_len: usize,
) -> Result<Option<SectionJob>> {
    if placement.dropped || placement.folded || object.section_data(&object.sections[section_index]).is_empty() {
        return Ok(None);
    }
    let output_section = prepared.outsecs.get(placement.out.index()).with_context(|| {
        format!("{}: PE placement references missing output section {}", object.name, placement.out.index())
    })?;
    if !output_section.has_raw {
        return Ok(None);
    }
    let file_start =
        output_section.file_off.checked_add(placement.off).context("PE input-section file offset overflows u64")?;
    let file_start =
        usize::try_from(file_start).map_err(|e| int_context(e, "PE input-section file offset exceeds usize"))?;
    let file_end = file_start
        .checked_add(object.section_data(&object.sections[section_index]).len())
        .context("PE input-section file range overflows usize")?;
    if file_end > file_len {
        bail!(
            "{}: PE input section {section_index} range {file_start:#x}..{file_end:#x} exceeds the {:#x}-byte image",
            object.name,
            file_len
        );
    }
    let rva = output_section.rva.checked_add(placement.off).context("PE input-section RVA overflows u64")?;
    Ok(Some(SectionJob { object: object_index, section: section_index, file_start, file_end, rva }))
}
/// Write deferred DWARF once, and refresh the rare loaded section referencing it.
#[expect(clippy::too_many_arguments, reason = "same explicit contexts as the first pass")]
pub fn finish_deferred(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    opts: RelocationOptions<'_>,
    pseudo_relocs: &crate::pseudo_reloc::Table<'_>,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
    applied: &mut Applied,
) -> Result<()> {
    let deferred = std::mem::take(&mut applied.deferred);
    if deferred.is_empty() {
        return Ok(());
    }
    let output = SharedMut::new(file);
    let results: Vec<Result<Applied>> = deferred
        .par_iter()
        .map(|&(oi, si)| {
            let mut result = Applied::default();
            if let Some(job) = section_job(oi, si, &objects[oi], prepared.placements[oi][si], prepared, output.len())? {
                apply_section(
                    output,
                    objects,
                    opts,
                    pseudo_relocs,
                    prepared,
                    symbols,
                    imports,
                    section_numbers,
                    &job,
                    &mut result,
                    false,
                )?;
            }
            Ok(result)
        })
        .collect();
    for result in results {
        applied.absolute_sections.extend(result?.absolute_sections);
    }
    Ok(())
}
/// Resolve absolute/image-base/import entries through ordinary name resolution.
pub fn entry_rva(
    name: &str,
    image_base: u64,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
) -> Option<u64> {
    let context = RelocTargetContext {
        objects: &[],
        absolutes: &symbols.absolutes,
        unresolved: &symbols.unresolved,
        definitions: &symbols.definitions,
        alternate_names: &prepared.alternate_by_source,
        coff_weak: &prepared.coff_weak_by_source,
        local_rvas: &[],
        placements: &[],
        import_slot_rvas: &imports.slots,
        thunk_rvas: &imports.thunks,
    };
    let target = bald_pe_resolve_target::resolve_name(name.as_bytes(), &context, || None).ok()?;
    Some(if target.absolute { target.rva.wrapping_sub(image_base) & u64::from(u32::MAX) } else { target.rva })
}

/// Include the generated .reloc header in SECTION's absolute-symbol sentinel.
pub fn finish_absolute_sections(file: &mut [u8], sites: &[usize], has_reloc: bool) {
    if has_reloc {
        for &at in sites {
            let value = u16::from_le_bytes(file[at..at + 2].try_into().unwrap());
            file[at..at + 2].copy_from_slice(&value.wrapping_add(1).to_le_bytes());
        }
    }
}
