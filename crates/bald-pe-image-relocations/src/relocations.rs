use anyhow::{Context, Result, bail};
use bald_coff::CoffObject;
use bald_parallel_write::SharedMut;
use bald_pe_write_plan::Placement;
use bald_pe_write_prepare::Prepared;
use bald_pe_write_reloc::{
    RelocInput, RelocTargetContext, apply_reloc, arm64_branch_bits, arm64_branch_offset_fits,
    fits_signed, resolve_target, write_arm64_range_thunk,
};
use bald_pe_write_types::RelocationSite;
use rayon::prelude::*;

use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};

#[derive(Clone, Copy)]
pub struct RelocationOptions {
    pub machine: u16,
    pub image_base: u64,
}

struct SectionJob {
    object: usize,
    section: usize,
    file_start: usize,
    file_end: usize,
    rva: u64,
}

pub fn apply(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    opts: RelocationOptions,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
) -> Result<Vec<(u64, u16)>> {
    // Small images have little job-discovery work to eliminate. Keep their
    // section-level parallelism, including large contributions from one object.
    if file.len() < 8 * 1024 * 1024 {
        return apply_by_section(
            file,
            objects,
            opts,
            prepared,
            symbols,
            imports,
            section_numbers,
        );
    }
    let output = SharedMut::new(file);
    let results: Vec<Result<Vec<(u64, u16)>>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            let mut base_relocations = Vec::new();
            object_jobs(object_index, object, prepared, output.len(), |job| {
                apply_section(
                    output,
                    objects,
                    opts,
                    prepared,
                    symbols,
                    imports,
                    section_numbers,
                    &job,
                    &mut base_relocations,
                )
            })?;
            Ok(base_relocations)
        })
        .collect();
    concat(results)
}

fn concat(results: Vec<Result<Vec<(u64, u16)>>>) -> Result<Vec<(u64, u16)>> {
    let mut base_relocations = Vec::new();
    for result in results {
        base_relocations.extend(result?);
    }
    Ok(base_relocations)
}

/// Run `each` on the relocation job of every retained, file-backed section
/// of one object.
fn object_jobs(
    object_index: usize,
    object: &CoffObject<'_>,
    prepared: &Prepared<'_>,
    file_len: usize,
    mut each: impl FnMut(SectionJob) -> Result<()>,
) -> Result<()> {
    let placements = prepared.placements.get(object_index).with_context(|| {
        format!(
            "{}: PE placement state is missing object {object_index}",
            object.name
        )
    })?;
    for section_index in 0..object.sections.len() {
        let placement = *placements.get(section_index).with_context(|| {
            format!(
                "{}: PE placement state is missing section {section_index}",
                object.name
            )
        })?;
        if let Some(job) = section_job(
            object_index,
            section_index,
            object,
            placement,
            prepared,
            file_len,
        )? {
            each(job)?;
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the relocation job keeps its immutable link contexts explicit"
)]
fn apply_section(
    output: SharedMut<'_, u8>,
    objects: &[CoffObject<'_>],
    opts: RelocationOptions,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
    job: &SectionJob,
    base_relocations: &mut Vec<(u64, u16)>,
) -> Result<()> {
    let object = &objects[job.object];
    let source = object.section_data(&object.sections[job.section]);
    // SAFETY: section_job derives the destination length from this immutable
    // source and checks image bounds. Both dispatch paths assign each retained
    // section to one worker; finalized placements and thunk slots are disjoint.
    let file = unsafe { output.range(job.file_start..job.file_end) };
    // SAFETY: section_job used the same object's section_data length.
    unsafe { bald_output_bytes::copy_bytes_unchecked(file, source) };
    let relocs = object.relocs(job.section);
    if relocs.len() == 0 {
        return Ok(());
    }
    // Debug information is not loaded: its addresses need no base relocation.
    let mut unloaded = Vec::new();
    let dwarf = object.is_kept_dwarf(job.section);
    let base_relocations = if dwarf {
        &mut unloaded
    } else {
        base_relocations
    };
    let placements = &prepared.placements[job.object];
    let local_rvas = symbols.local_rvas.get(job.object).with_context(|| {
        format!(
            "{}: PE symbol state is missing object {}",
            object.name, job.object
        )
    })?;
    let context = RelocTargetContext {
        absolutes: &symbols.absolutes,
        definitions: &symbols.definitions,
        alternate_names: &prepared.alternate_by_source,
        coff_weak: &prepared.coff_weak_by_source,
        local_rvas,
        placements,
        import_slot_rvas: &imports.slots,
        thunk_rvas: &imports.thunks,
    };
    for (reloc_index, reloc) in relocs.enumerate() {
        let site_rva = job
            .rva
            .checked_add(u64::from(reloc.virtual_address))
            .context("PE relocation site RVA overflows u64")?;
        let symbol = object.symbols.get(reloc.symbol.index()).with_context(|| {
            format!(
                "{}: relocation names symbol {} but the table has {}",
                object.name,
                reloc.symbol.get(),
                object.symbols.len()
            )
        })?;
        let target = match resolve_target(object, symbol, reloc.symbol, &context) {
            // Debug information about code COMDAT selection or GC dropped
            // names address zero, as in GNU ld.
            Err(_) if dwarf && symbol.section_number > 0 => bald_pe_write_plan::RelocTarget {
                absolute: true,
                rva: 0,
                out: None,
            },
            target => target?,
        };
        let (target_section_offset, target_section_number) =
            target_section(target, prepared, section_numbers)?;
        let target_rva = maybe_write_range_thunk(
            output,
            prepared,
            RelocationSite::from_indices_unchecked(job.object, job.section, reloc_index),
            reloc.rtype,
            site_rva,
            target.rva,
        )?;
        apply_reloc(
            file,
            RelocInput {
                target_absolute: target.absolute,
                machine: opts.machine,
                field: reloc.virtual_address as usize,
                rtype: reloc.rtype,
                target_rva,
                target_section_offset,
                target_section_number,
                site_rva,
                image_base: opts.image_base,
            },
            base_relocations,
        )?;
    }
    Ok(())
}

fn target_section(
    target: bald_pe_write_plan::RelocTarget,
    prepared: &Prepared<'_>,
    section_numbers: &[u16],
) -> Result<(Option<u64>, Option<u16>)> {
    let Some(out) = target.out else {
        return Ok((None, None));
    };
    let offset = target
        .rva
        .checked_sub(prepared.outsecs[out.index()].rva)
        .context("relocation target precedes its PE section")?;
    let number = section_numbers[out.index()];
    Ok((Some(offset), (number != 0).then_some(number)))
}

fn maybe_write_range_thunk(
    file: SharedMut<'_, u8>,
    prepared: &Prepared<'_>,
    location: RelocationSite,
    reloc_type: u16,
    site_rva: u64,
    target_rva: u64,
) -> Result<u64> {
    let Some(bits) = prepared
        .arm64
        .then(|| arm64_branch_bits(reloc_type))
        .flatten()
    else {
        return Ok(target_rva);
    };
    let delta = i64::try_from(i128::from(target_rva) - i128::from(site_rva))
        .context("PE ARM64 branch delta exceeds i64")?;
    if delta & 3 != 0 || fits_signed(delta, bits) {
        return Ok(target_rva);
    }
    let &(thunk_out, thunk_offset) = prepared
        .arm64_range_thunks
        .get(&location)
        .context("ARM64 branch relocation is out of range and has no thunk")?;
    let thunk_rva = prepared.outsecs[thunk_out.index()].rva + thunk_offset;
    let thunk_delta = i64::try_from(i128::from(thunk_rva) - i128::from(site_rva))
        .context("PE ARM64 range-thunk delta exceeds i64")?;
    if !arm64_branch_offset_fits(thunk_delta, bits) {
        bail!("ARM64 range-extension thunk is out of range of its branch");
    }
    let thunk_file = usize::try_from(
        prepared.outsecs[thunk_out.index()]
            .file_off
            .checked_add(thunk_offset)
            .context("PE range-thunk file offset overflows u64")?,
    )
    .context("PE range-thunk file offset exceeds usize")?;
    let thunk_end = thunk_file
        .checked_add(12)
        .filter(|&end| end <= file.len())
        .context("PE range-thunk extends past the output image")?;
    // SAFETY: range-thunk planning appends one distinct 12-byte slot per
    // relocation site after all input contributions in the text section.
    let thunk = unsafe { file.range(thunk_file..thunk_end) };
    write_arm64_range_thunk(thunk, 0, thunk_rva, target_rva)?;
    Ok(thunk_rva)
}

fn apply_by_section(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    opts: RelocationOptions,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
) -> Result<Vec<(u64, u16)>> {
    let mut jobs = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        object_jobs(object_index, object, prepared, file.len(), |job| {
            jobs.push(job);
            Ok(())
        })?;
    }

    let output = SharedMut::new(file);
    let results: Vec<Result<Vec<(u64, u16)>>> = jobs
        .par_iter()
        .map(|job| {
            let mut base_relocations = Vec::new();
            apply_section(
                output,
                objects,
                opts,
                prepared,
                symbols,
                imports,
                section_numbers,
                job,
                &mut base_relocations,
            )?;
            Ok(base_relocations)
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
    if placement.dropped || placement.folded {
        return Ok(None);
    }
    let output_section = prepared
        .outsecs
        .get(placement.out.index())
        .with_context(|| {
            format!(
                "{}: PE placement references missing output section {}",
                object.name,
                placement.out.index()
            )
        })?;
    if !output_section.has_raw {
        return Ok(None);
    }
    let file_start = output_section
        .file_off
        .checked_add(placement.off)
        .context("PE input-section file offset overflows u64")?;
    let file_start =
        usize::try_from(file_start).context("PE input-section file offset exceeds usize")?;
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
    let rva = output_section
        .rva
        .checked_add(placement.off)
        .context("PE input-section RVA overflows u64")?;
    Ok(Some(SectionJob {
        object: object_index,
        section: section_index,
        file_start,
        file_end,
        rva,
    }))
}

/// `/FORCE:UNRESOLVED`: each relocation target no definition, import or
/// alias resolves, with the first object referencing it, in input order.
/// The caller defines them as absolute zero, as lld-link does.
pub fn unresolved<'a>(
    objects: &'a [CoffObject<'a>],
    prepared: &Prepared<'a>,
    symbols: &Symbols<'a>,
    imports: &ImportAddresses,
) -> Vec<(&'a [u8], usize)> {
    let mut seen = rustc_hash::FxHashSet::default();
    let mut missing = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        let context = RelocTargetContext {
            absolutes: &symbols.absolutes,
            definitions: &symbols.definitions,
            alternate_names: &prepared.alternate_by_source,
            coff_weak: &prepared.coff_weak_by_source,
            local_rvas: &symbols.local_rvas[object_index],
            placements: &prepared.placements[object_index],
            import_slot_rvas: &imports.slots,
            thunk_rvas: &imports.thunks,
        };
        for (section, placement) in prepared.placements[object_index].iter().enumerate() {
            if placement.dropped || placement.folded {
                continue;
            }
            for reloc in object.relocs(section) {
                let Some(symbol) = object.symbols.get(reloc.symbol.index()) else {
                    continue;
                };
                if resolve_target(object, symbol, reloc.symbol, &context).is_err() {
                    let name = object.symbol_name(symbol);
                    if seen.insert(name) {
                        missing.push((name, object_index));
                    }
                }
            }
        }
    }
    missing
}
