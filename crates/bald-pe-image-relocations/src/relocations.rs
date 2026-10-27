use anyhow::{Context, Result, bail};
use bald_coff::CoffObject;
use bald_parallel_write::SharedMut;
use bald_pe_write_plan::Placement;
use bald_pe_write_prepare::Prepared;
use bald_pe_write_reloc::{RelocInput, RelocTargetContext, arm64_branch_bits, resolve_target};
use bald_pe_write_types::RelocationSite;
use rayon::prelude::*;

use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};

use bald_pe_incr_refs::RelocationOptions;

#[derive(Default)]
pub struct Applied {
    pub base_relocations: Vec<(u64, u16)>,
    /// SECTION fields using the provisional absolute-symbol sentinel.
    pub absolute_sections: Vec<usize>,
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
    opts: RelocationOptions<'_>,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
) -> Result<Applied> {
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
                    prepared,
                    symbols,
                    imports,
                    section_numbers,
                    &job,
                    &mut applied,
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
    }
    Ok(applied)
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
    opts: RelocationOptions<'_>,
    prepared: &Prepared<'_>,
    symbols: &Symbols<'_>,
    imports: &ImportAddresses,
    section_numbers: &[u16],
    job: &SectionJob,
    applied: &mut Applied,
) -> Result<()> {
    let object = &objects[job.object];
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
    // Debug information is not loaded: its addresses need no base relocation.
    let mut unloaded = Vec::new();
    let dwarf = object.is_kept_dwarf(job.section);
    let base_relocations = if dwarf {
        &mut unloaded
    } else {
        &mut applied.base_relocations
    };
    let placements = &prepared.placements[job.object];
    let local_rvas = symbols.local_rvas.get(job.object).with_context(|| {
        format!(
            "{}: PE symbol state is missing object {}",
            object.name, job.object
        )
    })?;
    let context = RelocTargetContext {
        objects,
        absolutes: &symbols.absolutes,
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
            Err(_) if dwarf && symbol.section_number > 0 => bald_pe_write_plan::RelocTarget {
                absolute: true,
                rva: 0,
                out: None,
            },
            target => target?,
        };
        if let Some(proof) = &mut proof {
            let code = target.out.is_some_and(|out| {
                prepared.outsecs[out.index()].chars & bald_coff_types::IMAGE_SCN_CNT_CODE != 0
            });
            proof.record(reloc, local_rvas[reloc.symbol.index()], target.rva, code);
        }
        // GNU ld: x86 SECREL to an absolute symbol is its value; SECTION, 0.
        let gnu_section_relative = opts.gnu
            && target.absolute
            && opts.machine != bald_coff_types::IMAGE_FILE_MACHINE_ARM64
            && matches!(reloc.rtype, 10 | 11);
        let (target_section_offset, target_section_number) = if gnu_section_relative {
            (Some(target.rva), Some(0))
        } else {
            target_section(target, prepared, section_numbers, opts.machine, reloc.rtype)?
        };
        if target.out.is_none()
            && target_section_offset.is_none()
            && matches!(
                (opts.machine, reloc.rtype),
                (0x8664 | 0x14c, 10) | (0xaa64, 13)
            )
        {
            applied
                .absolute_sections
                .push(job.file_start + reloc.virtual_address as usize);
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
        // DWARF's references between debug sections are section offsets,
        // even when COFF encodes them as absolute address relocations. These
        // sections are not loaded at image_base, as lld-link's debug RVAs
        // model by cancelling the image base.
        let debug_target = dwarf
            && matches!(
                (opts.machine, reloc.rtype),
                (
                    bald_coff_types::IMAGE_FILE_MACHINE_AMD64,
                    bald_coff_types::IMAGE_REL_AMD64_ADDR32
                        | bald_coff_types::IMAGE_REL_AMD64_ADDR64
                ) | (
                    bald_coff_types::IMAGE_FILE_MACHINE_ARM64,
                    bald_coff_types::IMAGE_REL_ARM64_ADDR32
                        | bald_coff_types::IMAGE_REL_ARM64_ADDR64
                ) | (
                    bald_coff_types::IMAGE_FILE_MACHINE_I386,
                    bald_coff_types::IMAGE_REL_I386_DIR32
                )
            )
            && target
                .out
                .is_some_and(|out| prepared.outsecs[out.index()].name.starts_with(b".debug_"));
        let (target_rva, target_absolute) = if debug_target {
            (target_section_offset.unwrap_or(0), true)
        } else {
            (target_rva, target_absolute)
        };
        if opts.gnu
            && !debug_target
            && bald_pe_gnu_reach::checked(opts.machine, reloc.rtype, target_absolute)
        {
            gnu_reach(
                file,
                object,
                job,
                reloc,
                symbol,
                opts,
                site_rva,
                target_rva,
                target_absolute,
            )?;
        }
        // Applied directly: a retained memo per field made Rust's MinGW
        // std link 30x slower through the cache than without it.
        bald_pe_write_reloc::apply_reloc(
            file,
            RelocInput {
                target_absolute,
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

/// GNU ld refuses a field out of reach (see `bald_pe_gnu_reach`), where
/// lld-link and LLD's MinGW driver truncate it.
#[expect(
    clippy::too_many_arguments,
    reason = "the diagnostic names the site, the symbol and the value"
)]
fn gnu_reach(
    file: &[u8],
    object: &CoffObject<'_>,
    job: &SectionJob,
    reloc: bald_coff_types::Reloc,
    symbol: &bald_coff_types::Symbol,
    opts: RelocationOptions<'_>,
    site_rva: u64,
    target: u64,
    absolute: bool,
) -> Result<()> {
    let at = reloc.virtual_address as usize;
    let Some(&addend) = file.get(at..).and_then(<[u8]>::first_chunk::<4>) else {
        return Ok(());
    };
    // An unresolved weak reference reaches its absolute fallback (BFD's undefweak).
    let undefined_weak = absolute
        && (object.weak_fallback_index(reloc.symbol))
            .and_then(|fallback| object.symbols.get(fallback.index()))
            .is_some_and(|fallback| {
                fallback.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                    && u64::from(fallback.value) == target
            });
    let Some(name) = bald_pe_gnu_reach::truncated(bald_pe_gnu_reach::Field {
        machine: opts.machine,
        rtype: reloc.rtype,
        addend: i32::from_le_bytes(addend),
        target,
        absolute,
        undefined_weak,
        site_rva,
        image_base: opts.image_base,
    }) else {
        return Ok(());
    };
    let mut symbol_name = object.symbol_name(symbol);
    if opts.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 {
        symbol_name = symbol_name.strip_prefix(b"_").unwrap_or(symbol_name);
    }
    let symbol_name = String::from_utf8_lossy(symbol_name);
    let against = if undefined_weak {
        format!("undefined symbol `{symbol_name}'")
    } else if absolute {
        format!("symbol `{symbol_name}' defined in *ABS* section")
    } else if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
        format!("symbol `{symbol_name}'")
    } else {
        format!("`{symbol_name}'")
    };
    bail!(
        "{}:({}+{:#x}): relocation truncated to fit: {name} against {against}",
        object.name,
        String::from_utf8_lossy(object.section_name_at(job.section)),
        reloc.virtual_address,
    )
}

fn target_section(
    target: bald_pe_write_plan::RelocTarget,
    prepared: &Prepared<'_>,
    section_numbers: &[u16],
    machine: u16,
    rtype: u16,
) -> Result<(Option<u64>, Option<u16>)> {
    let synthetic = || {
        (!target.absolute && bald_pe_write_reloc::section_relative(machine, rtype))
            .then(|| {
                bald_pe_write_reloc::section_at_rva(&prepared.outsecs, section_numbers, target.rva)
            })
            .flatten()
    };
    let Some(out) = target.out.or_else(synthetic) else {
        // MSVC's SECTION sentinel for absolute and synthetic header symbols.
        return Ok((
            None,
            matches!(rtype, 10 | 13).then(|| {
                section_numbers
                    .iter()
                    .copied()
                    .max()
                    .unwrap_or(0)
                    .wrapping_add(1)
            }),
        ));
    };
    let out = prepared.canonical(out);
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
    target: bald_pe_write_plan::RelocTarget,
) -> Result<(u64, bool)> {
    // The relocation writer already checks direct branch ranges and applies
    // their addends. No routing work is needed when no veneers were reserved.
    let unrouted = Ok((target.rva, target.absolute));
    if !prepared.arm64 || prepared.arm64_range_thunks.is_empty() {
        return unrouted;
    }
    let thunks = &prepared.arm64_range_thunks;
    match arm64_branch_bits(reloc_type) {
        // A thunk reserved for a branch to an absolute address (a symbol
        // /FORCE:UNRESOLVED leaves at zero) loads it whole.
        Some(_) if target.absolute && thunks.contains_key(&location) => {
            let thunk = bald_pe_range_thunks::route_absolute(
                file,
                thunks,
                &prepared.outsecs,
                location,
                target.rva,
            )?;
            Ok((thunk, false))
        }
        Some(_) if target.absolute => unrouted,
        Some(bits) => bald_pe_range_thunks::route(
            file,
            thunks,
            &prepared.outsecs,
            (location, bits),
            site_rva,
            target.rva,
        )
        .map(|rva| (rva, false)),
        None => unrouted,
    }
}

fn apply_by_section(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    opts: RelocationOptions<'_>,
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

    let output = SharedMut::new(file);
    let results: Vec<Result<Applied>> = jobs
        .par_iter()
        .map(|job| {
            let mut applied = Applied::default();
            apply_section(
                output,
                objects,
                opts,
                prepared,
                symbols,
                imports,
                section_numbers,
                job,
                &mut applied,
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

/// Entry symbols may also name an absolute, the image base or an import.
/// Keep those uncommon forms on the ordinary relocation name-resolution path.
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
        definitions: &symbols.definitions,
        alternate_names: &prepared.alternate_by_source,
        coff_weak: &prepared.coff_weak_by_source,
        local_rvas: &[],
        placements: &[],
        import_slot_rvas: &imports.slots,
        thunk_rvas: &imports.thunks,
    };
    let target = bald_pe_write_reloc::resolve_name(name.as_bytes(), &context, || None).ok()?;
    Some(if target.absolute {
        target.rva.wrapping_sub(image_base) & u64::from(u32::MAX)
    } else {
        target.rva
    })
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
