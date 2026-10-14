use anyhow::{Context, Result};
use bald_coff_types::IMAGE_SCN_CNT_CODE;
use bald_pe_import as import;
use bald_pe_write_prepare::{IdataSection, Prepared};
use bald_pe_write_reloc::write_u32;

use crate::layout::ImageLayout;
use crate::symbols::ImportAddresses;

pub fn build(prepared: &Prepared<'_>, layout: &ImageLayout) -> Result<Vec<u8>> {
    let file_size =
        usize::try_from(layout.next_file_offset).context("PE file size exceeds usize")?;
    let mut file = vec![0; file_size];
    fill_code_padding(&mut file, prepared)?;
    write_list_sentinels(&mut file, prepared)?;
    write_debug_directory(&mut file, prepared)?;
    Ok(file)
}

fn output_range(
    file_len: usize,
    offset: u64,
    width: usize,
    field: &str,
) -> Result<std::ops::Range<usize>> {
    let start =
        usize::try_from(offset).with_context(|| format!("PE {field} offset exceeds usize"))?;
    let end = start
        .checked_add(width)
        .with_context(|| format!("PE {field} range overflows usize"))?;
    if end > file_len {
        anyhow::bail!("PE {field} range {start:#x}..{end:#x} exceeds the {file_len:#x}-byte image");
    }
    Ok(start..end)
}

fn aligned_size(value: u64, alignment: u64) -> Result<u64> {
    bald_arithmetic::checked_align_up(value, alignment)
        .context("PE section size overflows while aligning")
}

fn fill_code_padding(file: &mut [u8], prepared: &Prepared<'_>) -> Result<()> {
    for section in &prepared.outsecs {
        if !section.has_raw || section.chars & IMAGE_SCN_CNT_CODE == 0 {
            continue;
        }
        let width = usize::try_from(aligned_size(section.size, prepared.file_align)?)
            .context("PE code-section size exceeds usize")?;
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
    let record_size =
        usize::try_from(debug.record_size).context("PE CodeView record exceeds usize")?;
    let record_range = output_range(file.len(), record_offset, record_size, "CodeView record")?;
    let record = record_range.start;
    let required_record_size = 24usize
        .checked_add(debug.pdb_path.len())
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
    let record_rva = u32::try_from(record_rva).context("PE CodeView-record RVA exceeds u32")?;
    let record_pointer = u32::try_from(record).context("PE CodeView file offset exceeds u32")?;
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
    let path = &debug.pdb_path;
    file[record + 24..record + 24 + path.len()].copy_from_slice(path.as_bytes());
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
                .context("PE import-thunk size exceeds usize")?;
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
                let slot = u32::try_from(image_base + *slot_rva)
                    .context("a 32-bit import slot's address exceeds u32")?;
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
            .context("PE import-table file offset exceeds usize")?;
        if matches!(idata_section, IdataSection::Mixed(_)) {
            let size = usize::try_from(prepared.outsecs[idata].size)
                .context("PE import-table size exceeds usize")?;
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

fn write_import_thunk(file: &mut [u8], arm64: bool, thunk_rva: u64, slot_rva: u64) -> Result<()> {
    if arm64 {
        if file.len() < 12 {
            anyhow::bail!("ARM64 PE import thunk is shorter than 12 bytes");
        }
        let slot_page = i64::try_from(slot_rva >> 12).context("PE IAT page exceeds i64")?;
        let thunk_page = i64::try_from(thunk_rva >> 12).context("PE thunk page exceeds i64")?;
        let page = slot_page
            .checked_sub(thunk_page)
            .context("PE ARM64 import-thunk page delta overflows i64")?;
        if !(-(1 << 20)..(1 << 20)).contains(&page) {
            anyhow::bail!("PE ARM64 import thunk cannot reach its IAT page");
        }
        let adrp = bald_aarch64_encoding::patch_adr(0x9000_0010, page);
        let page_offset = slot_rva & 0xfff;
        if !page_offset.is_multiple_of(8) {
            anyhow::bail!("PE ARM64 IAT slot is not eight-byte aligned");
        }
        let ldr_offset = u32::try_from(page_offset >> 3).expect("page offset fits u32");
        let ldr = bald_aarch64_encoding::patch_field(0xf940_0210, 10, 12, ldr_offset);
        write_u32(file, 0, adrp);
        write_u32(file, 4, ldr);
        write_u32(file, 8, 0xd61f_0200);
    } else {
        if file.len() < 6 {
            anyhow::bail!("AMD64 PE import thunk is shorter than six bytes");
        }
        let next_instruction = thunk_rva
            .checked_add(6)
            .context("PE AMD64 import-thunk RVA overflows u64")?;
        let displacement = i128::from(slot_rva) - i128::from(next_instruction);
        let displacement = i32::try_from(displacement)
            .context("PE AMD64 import thunk cannot reach its IAT slot")?;
        file[0] = 0xff;
        file[1] = 0x25;
        file[2..6].copy_from_slice(&displacement.to_le_bytes());
    }
    Ok(())
}

pub fn write_delay_imports(
    file: &mut [u8],
    prepared: &Prepared<'_>,
    symbols: &crate::symbols::Symbols<'_>,
    image_base: u64,
) -> Result<Vec<(u64, u16)>> {
    let Some(layout) = prepared.delay_layout else {
        return Ok(Vec::new());
    };
    // The helper is stdcall on x86: `___delayLoadHelper2@8`.
    let helper_name: &[u8] = if prepared.i386 {
        b"___delayLoadHelper2@8"
    } else {
        b"__delayLoadHelper2"
    };
    let helper = symbols.definitions.get(helper_name).with_context(|| {
        format!(
            "undefined delay import helper {}",
            String::from_utf8_lossy(helper_name)
        )
    })?;
    let rva = |id: bald_pe_write_types::OutputSectionId, offset| {
        prepared.outsecs[id.index()].rva + offset
    };
    let output = import::delay::write(
        &prepared.delay_plan,
        rva(layout.data, 0),
        rva(layout.text, layout.text_off),
        rva(layout.xdata, layout.xdata_off),
        image_base,
        helper.rva,
    )?;
    for (id, offset, bytes) in [
        (layout.data, 0, &output.data),
        (layout.text, layout.text_off, &output.text),
        (layout.pdata, layout.pdata_off, &output.pdata),
        (layout.xdata, layout.xdata_off, &output.xdata),
    ] {
        let range = output_range(
            file.len(),
            prepared.outsecs[id.index()].file_off + offset,
            bytes.len(),
            "delayed imports",
        )?;
        file[range].copy_from_slice(bytes);
    }
    Ok(output.base_relocations)
}

/// The image edits that follow the headers: `/DEPENDENTLOADFLAG`, then the
/// `/Brepro` timestamps and the `/RELEASE` checksum, which cover the rest.
pub fn finish(
    file: &mut [u8],
    opts: &bald_pe_write_plan::PeOptions,
    prepared: &Prepared<'_>,
    symbols: &crate::symbols::Symbols<'_>,
    warnings: &mut Vec<String>,
) {
    // /GUARD:CF marks the image, but the loader reads the guard tables from
    // the load configuration: without one, the protection never starts.
    // i386's C name for the load configuration has one more underscore.
    let load_config_name: &[u8] = if prepared.i386 {
        b"__load_config_used"
    } else {
        b"_load_config_used"
    };
    if opts.guard_cf && !symbols.definitions.contains_key(load_config_name) {
        warnings.push("Control Flow Guard is enabled but '_load_config_used' is missing".into());
    }
    if let Some(flags) = opts.dependent_load_flags {
        let load_config = symbols.definitions.get(load_config_name).map(|def| {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amd64_import_thunk_checks_its_reach() {
        let mut thunk = [0u8; 6];
        write_import_thunk(&mut thunk, false, 0x1000, 0x2000).unwrap();
        assert_eq!(&thunk[..2], &[0xff, 0x25]);
        assert_eq!(i32::from_le_bytes(thunk[2..].try_into().unwrap()), 0xffa);

        let error = write_import_thunk(&mut thunk, false, 0, u64::MAX).unwrap_err();
        assert!(error.to_string().contains("cannot reach"), "{error}");
    }

    #[test]
    fn arm64_import_thunk_requires_reachable_aligned_slots() {
        let mut thunk = [0u8; 12];
        write_import_thunk(&mut thunk, true, 0x1000, 0x2000).unwrap();
        assert_eq!(
            u32::from_le_bytes(thunk[8..12].try_into().unwrap()),
            0xd61f_0200
        );

        let error = write_import_thunk(&mut thunk, true, 0x1000, 0x2001).unwrap_err();
        assert!(error.to_string().contains("eight-byte aligned"), "{error}");

        let error = write_import_thunk(&mut thunk, true, 0, 1 << 33).unwrap_err();
        assert!(error.to_string().contains("cannot reach"), "{error}");
    }
}
