use anyhow::{Context, Result};
use bald_coff::{CoffObject, IMAGE_SCN_CNT_CODE};
use bald_pe_import as import;
use bald_pe_write_plan::{PeOptions, align_up};
use bald_pe_write_prepare::{IdataSection, Prepared};
use bald_pe_write_reloc::write_u32;

use crate::layout::ImageLayout;
use crate::symbols::ImportAddresses;

pub fn build(
    objects: &[CoffObject<'_>],
    opts: &PeOptions,
    prepared: &Prepared<'_>,
    layout: &ImageLayout,
) -> Vec<u8> {
    let mut file = vec![0; layout.next_file_offset as usize];
    fill_code_padding(&mut file, prepared);
    write_list_sentinels(&mut file, prepared);
    copy_sections(&mut file, objects, prepared);
    write_debug_directory(&mut file, opts, prepared);
    file
}

fn fill_code_padding(file: &mut [u8], prepared: &Prepared<'_>) {
    let file_len = file.len();
    for section in &prepared.outsecs {
        if !section.has_raw || section.chars & IMAGE_SCN_CNT_CODE == 0 {
            continue;
        }
        let start = section.file_off as usize;
        let end = (start + align_up(section.size, prepared.file_align) as usize).min(file_len);
        if prepared.arm64 {
            for word in file[start..end].chunks_exact_mut(4) {
                word.copy_from_slice(&0xd420_0020u32.to_le_bytes());
            }
        } else {
            file[start..end].fill(0xcc);
        }
    }
}

fn write_list_sentinels(file: &mut [u8], prepared: &Prepared<'_>) {
    for out in [prepared.ctor_list_out, prepared.dtor_list_out]
        .into_iter()
        .flatten()
    {
        let start = prepared.outsecs[out].file_off as usize;
        file[start..start + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    }
}

fn copy_sections(file: &mut [u8], objects: &[CoffObject<'_>], prepared: &Prepared<'_>) {
    for (object_index, object) in objects.iter().enumerate() {
        for (section_index, section) in object.sections.iter().enumerate() {
            let placement = prepared.placements[object_index][section_index];
            if placement.dropped || !prepared.outsecs[placement.out].has_raw {
                continue;
            }
            let data = object.section_data(section);
            let start = (prepared.outsecs[placement.out].file_off + placement.off) as usize;
            file[start..start + data.len()].copy_from_slice(data);
        }
    }
}

fn write_debug_directory(file: &mut [u8], _opts: &PeOptions, prepared: &Prepared<'_>) {
    let Some(debug) = &prepared.debug_plan else {
        return;
    };
    let section = &prepared.outsecs[debug.out];
    let directory = (section.file_off + debug.directory_off) as usize;
    let record = (section.file_off + debug.record_off) as usize;
    write_u32(file, directory + 12, 2);
    write_u32(file, directory + 16, debug.record_size);
    write_u32(
        file,
        directory + 20,
        (section.rva + debug.record_off) as u32,
    );
    write_u32(file, directory + 24, record as u32);
    file[record..record + 4].copy_from_slice(b"RSDS");
    file[record + 4..record + 20].copy_from_slice(&debug.guid);
    write_u32(file, record + 20, 1);
    let path = &debug.pdb_path;
    file[record + 24..record + 24 + path.len()].copy_from_slice(path.as_bytes());
}

pub fn write_imports(
    file: &mut [u8],
    prepared: &Prepared<'_>,
    addresses: &ImportAddresses,
) -> Result<()> {
    if let Some(text) = prepared.text_idx {
        for (index, name) in prepared.thunk_syms.iter().enumerate() {
            let offset = prepared.thunk_base + index as u64 * prepared.thunk_size;
            let at = (prepared.outsecs[text].file_off + offset) as usize;
            let thunk_rva = prepared.outsecs[text].rva + offset;
            write_import_thunk(
                &mut file[at..at + prepared.thunk_size as usize],
                prepared.arm64,
                thunk_rva,
                addresses.slots[name],
            );
        }
    }
    if let Some(idata_section) = prepared.idata_section {
        let idata = idata_section.index();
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
            import::write_into(&prepared.idata_plan, addresses.idata_rva, output)
                .map_err(anyhow::Error::msg)?;
        } else {
            let bytes = import::write(&prepared.idata_plan, addresses.idata_rva)
                .map_err(anyhow::Error::msg)?;
            let end = at
                .checked_add(bytes.len())
                .context("PE import-table output range overflows usize")?;
            let output = file
                .get_mut(at..end)
                .context("PE import-table output range exceeds the image")?;
            output.copy_from_slice(&bytes);
        }
    }
    Ok(())
}

fn write_import_thunk(file: &mut [u8], arm64: bool, thunk_rva: u64, slot_rva: u64) {
    if arm64 {
        let page = ((slot_rva >> 12) as i64 - (thunk_rva >> 12) as i64) & 0x1f_ffff;
        let adrp =
            0x9000_0010u32 | ((page as u32 & 0x3) << 29) | (((page as u32 >> 2) & 0x7ffff) << 5);
        let ldr = 0xf940_0210u32 | ((((slot_rva & 0xfff) >> 3) as u32) << 10);
        write_u32(file, 0, adrp);
        write_u32(file, 4, ldr);
        write_u32(file, 8, 0xd61f_0200);
    } else {
        let displacement = slot_rva as i64 - (thunk_rva as i64 + 6);
        file[0] = 0xff;
        file[1] = 0x25;
        file[2..6].copy_from_slice(&(displacement as i32).to_le_bytes());
    }
}
