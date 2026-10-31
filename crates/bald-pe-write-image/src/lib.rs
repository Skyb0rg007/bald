//! PE image storage and input copying.
#![forbid(clippy::pub_use)]
use anyhow::{Context, Result};
use bald_binary_write::write_u32_le as write_u32;
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SCN_CNT_CODE;
use bald_error::implementation::integer_context as int_context;
use bald_pe_import as import;
use bald_pe_write_plan::{aligned_size, output_range};
use bald_pe_write_prepare::{IdataSection, Prepared};
use bald_pe_write_reloc::imports::write_import_thunk;

use bald_pe_image_layout::layout::ImageLayout;
use bald_pe_image_layout::symbols::ImportAddresses;

pub fn build(prepared: &Prepared<'_>, layout: &ImageLayout) -> Result<Vec<u8>> {
    let file_size = usize::try_from(layout.next_file_offset)
        .map_err(|e| int_context(e, "PE file size exceeds usize"))?;
    let mut file = vec![0; file_size];
    fill_code_padding(&mut file, prepared)?;
    write_list_sentinels(&mut file, prepared)?;
    write_debug_directory(&mut file, prepared)?;
    Ok(file)
}

fn fill_code_padding(file: &mut [u8], prepared: &Prepared<'_>) -> Result<()> {
    for &id in &prepared.order {
        let section = &prepared.outsecs[id.index()];
        if !section.has_raw || section.chars & IMAGE_SCN_CNT_CODE == 0 {
            continue;
        }
        let width = usize::try_from(aligned_size(section.raw_size(), prepared.file_align)?)
            .map_err(|e| int_context(e, "PE code-section size exceeds usize"))?;
        let range = output_range(file.len(), section.file_off, width, "code section")?;
        if prepared.arm64 {
            for word in file[range].as_chunks_mut::<4>().0 {
                word.copy_from_slice(&0xd420_0020u32.to_le_bytes());
            }
        } else {
            file[range].fill(0xcc);
        }
    }
    Ok(())
}

fn write_list_sentinels(file: &mut [u8], prepared: &Prepared<'_>) -> Result<()> {
    for out in [prepared.ctor_list_out, prepared.dtor_list_out]
        .into_iter()
        .flatten()
    {
        let section = prepared
            .outsecs
            .get(out.index())
            .context("PE constructor list references a missing output section")?;
        // A pointer of all ones: 4 bytes in a 32-bit x86 image.
        let width = if prepared.i386 { 4 } else { 8 };
        let range = output_range(
            file.len(),
            section.file_off,
            width,
            "constructor-list sentinel",
        )?;
        file[range].fill(0xff);
        let used = prepared
            .reserves
            .get(out.index())
            .filter(|reserve| reserve.1 != 0)
            .map_or(prepared.original_size(out), |reserve| reserve.0);
        let range = output_range(
            file.len(),
            section.file_off + used - width as u64,
            width,
            "constructor-list terminator",
        )?;
        file[range].fill(0);
    }
    Ok(())
}

fn write_debug_directory(file: &mut [u8], prepared: &Prepared<'_>) -> Result<()> {
    let Some(debug) = &prepared.debug_plan else {
        return Ok(());
    };
    let section = prepared
        .outsecs
        .get(debug.out.index())
        .context("PE debug plan references a missing output section")?;
    let directory_offset = section
        .file_off
        .checked_add(debug.directory_off)
        .context("PE debug-directory file offset overflows u64")?;
    // A code section merged over them was trap-filled: zero what the debug
    // data leaves zero (reserved fields, the path's NUL, a zeroed record).
    let end = (debug.cet_off).map_or(debug.record_off + u64::from(debug.record_size), |at| at + 4);
    let span = usize::try_from(end - debug.directory_off)?;
    let zeroed = output_range(file.len(), directory_offset, span, "debug directory")?;
    file[zeroed].fill(0);
    if let Some(cet) = debug.cet_off {
        let directory = directory_offset + if debug.record_size == 0 { 0 } else { 28 };
        let directory = output_range(
            file.len(),
            directory,
            28,
            "extended DLL characteristics directory",
        )?
        .start;
        let payload = output_range(
            file.len(),
            section.file_off + cet,
            4,
            "extended DLL characteristics record",
        )?
        .start;
        write_u32(file, directory + 4, debug.timestamp);
        write_u32(file, directory + 12, 20); // IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
        write_u32(file, directory + 16, 4);
        write_u32(file, directory + 20, u32::try_from(section.rva + cet)?);
        write_u32(file, directory + 24, u32::try_from(payload)?);
        write_u32(file, payload, debug.ex_characteristics);
    }
    if debug.record_size == 0 {
        return Ok(());
    }
    let record_offset = section
        .file_off
        .checked_add(debug.record_off)
        .context("PE CodeView-record file offset overflows u64")?;
    let directory_range = output_range(file.len(), directory_offset, 28, "debug directory")?;
    let directory = directory_range.start;
    let record_size = usize::try_from(debug.record_size)
        .map_err(|e| int_context(e, "PE CodeView record exceeds usize"))?;
    let record_range = output_range(file.len(), record_offset, record_size, "CodeView record")?;
    let record = record_range.start;
    let required_record_size = 24usize
        .checked_add(bald_input_file_name::decode(&debug.pdb_path).len())
        .and_then(|size| size.checked_add(1))
        .context("PE CodeView record size overflows usize")?;
    if required_record_size > record_size {
        anyhow::bail!(
            "PE CodeView record is {record_size} bytes, but its path requires {required_record_size}"
        );
    }
    let record_rva = section
        .rva
        .checked_add(debug.record_off)
        .context("PE CodeView-record RVA overflows u64")?;
    let record_rva = u32::try_from(record_rva)
        .map_err(|e| int_context(e, "PE CodeView-record RVA exceeds u32"))?;
    let record_pointer =
        u32::try_from(record).map_err(|e| int_context(e, "PE CodeView file offset exceeds u32"))?;
    write_u32(file, directory + 4, debug.timestamp);
    write_u32(file, directory + 12, 2);
    write_u32(file, directory + 16, debug.record_size);
    write_u32(file, directory + 20, record_rva);
    write_u32(file, directory + 24, record_pointer);
    if !debug.unsigned_record {
        file[record..record + 4].copy_from_slice(b"RSDS");
        file[record + 4..record + 20].copy_from_slice(&debug.guid);
        write_u32(file, record + 20, 1);
    }
    let path = bald_input_file_name::decode(&debug.pdb_path);
    file[record + 24..record + 24 + path.len()].copy_from_slice(&path);
    Ok(())
}

/// Write the import thunks and tables. `i386_base`: a 32-bit x86 image's
/// base, whose thunks name their slot by address, each with the HIGHLOW
/// base relocation returned.
pub fn write_imports(
    file: &mut [u8],
    prepared: &Prepared<'_>,
    addresses: &ImportAddresses,
    i386_base: Option<u64>,
) -> Result<Vec<(u64, u16)>> {
    let mut base_relocations = Vec::new();
    if let Some(text) = prepared.text_idx {
        for (index, name) in prepared.thunk_syms.iter().enumerate() {
            let offset = u64::try_from(index)
                .ok()
                .and_then(|index| index.checked_mul(prepared.thunk_size))
                .and_then(|offset| prepared.thunk_base.checked_add(offset))
                .context("PE import-thunk offset overflows u64")?;
            let text_section = prepared
                .outsecs
                .get(text.index())
                .context("PE import thunks reference a missing text section")?;
            let file_offset = text_section
                .file_off
                .checked_add(offset)
                .context("PE import-thunk file offset overflows u64")?;
            let thunk_size = usize::try_from(prepared.thunk_size)
                .map_err(|e| int_context(e, "PE import-thunk size exceeds usize"))?;
            let range = output_range(file.len(), file_offset, thunk_size, "import thunk")?;
            let thunk_rva = text_section
                .rva
                .checked_add(offset)
                .context("PE import-thunk RVA overflows u64")?;
            let slot_rva = addresses
                .slots
                .get(name)
                .with_context(|| format!("PE import thunk `{name}` has no IAT slot"))?;
            if let Some(image_base) = i386_base {
                // jmp dword [slot]: the slot's address, which the loader
                // moves with the image.
                let slot = u32::try_from(image_base + *slot_rva).map_err(|error| {
                    int_context(error, "a 32-bit import slot's address exceeds u32")
                })?;
                let thunk = &mut file[range];
                thunk[..2].copy_from_slice(&[0xff, 0x25]);
                thunk[2..6].copy_from_slice(&slot.to_le_bytes());
                base_relocations.push((thunk_rva + 2, bald_pe_write_plan::IMAGE_REL_BASED_HIGHLOW));
                continue;
            }
            write_import_thunk(&mut file[range], prepared.arm64, thunk_rva, *slot_rva)?;
        }
    }
    if let Some(idata_section) = prepared.idata_section {
        let idata = idata_section.id().index();
        let at = usize::try_from(prepared.outsecs[idata].file_off)
            .map_err(|e| int_context(e, "PE import-table file offset exceeds usize"))?;
        if matches!(idata_section, IdataSection::Mixed(_)) {
            let size = usize::try_from(prepared.original_size(idata_section.id()))
                .map_err(|e| int_context(e, "PE import-table size exceeds usize"))?;
            let end = at
                .checked_add(size)
                .context("PE import-table output range overflows usize")?;
            let output = file
                .get_mut(at..end)
                .context("PE import-table output range exceeds the image")?;
            import::write_into(&prepared.idata_plan, addresses.idata_rva, output)?;
        } else {
            let bytes = import::write(&prepared.idata_plan, addresses.idata_rva)?;
            let end = at
                .checked_add(bytes.len())
                .context("PE import-table output range overflows usize")?;
            let output = file
                .get_mut(at..end)
                .context("PE import-table output range exceeds the image")?;
            output.copy_from_slice(&bytes);
        }
    }
    Ok(base_relocations)
}

/// The image edits that follow the headers: `/DEPENDENTLOADFLAG`, then the
/// `/Brepro` timestamps and the `/RELEASE` checksum, which cover the rest.
pub fn finish(
    file: &mut [u8],
    objects: &[CoffObject<'_>],
    opts: &bald_pe_write_plan::PeOptions,
    prepared: &Prepared<'_>,
    symbols: &bald_pe_image_layout::symbols::Symbols<'_>,
    warnings: &mut Vec<String>,
) {
    let load_config = bald_pe_security::config_definition(objects, prepared.i386, symbols);
    if opts.guard_cf && load_config.is_none() {
        warnings.push(bald_pe_write_headers::MISSING_GUARD_CONFIG_WARNING.into());
    }
    warnings.extend(bald_pe_security::config_warning(
        file,
        opts,
        prepared,
        load_config,
    ));
    if let Some(flags) = opts.dependent_load_flags {
        let load_config = load_config.map(|def| {
            let section = &prepared.outsecs[def.out.index()];
            (section.file_off + def.rva - section.rva) as usize
        });
        warnings.extend(bald_pe_write_headers::write_dependent_load_flags(
            file,
            load_config,
            flags,
            prepared.i386,
        ));
    }
    if opts.repro {
        let entries: Vec<usize> = prepared.debug_plan.as_ref().map_or_else(Vec::new, |debug| {
            let start = prepared.outsecs[debug.out.index()].file_off + debug.directory_off;
            (0..debug.directory_size / 28)
                .map(|entry| (start + u64::from(entry) * 28) as usize)
                .collect()
        });
        // The last entry, otherwise empty, is IMAGE_DEBUG_TYPE_REPRO: it says
        // the timestamps are a hash, as lld-link and link.exe write it.
        if let Some(&last) = entries.last() {
            write_u32(file, last + 12, 16);
        }
        bald_pe_write_headers::write_reproducible_timestamp(file, &entries);
    }
    if opts.checksum {
        bald_pe_write_headers::write_checksum(file);
    }
}
