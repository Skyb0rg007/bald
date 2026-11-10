//! Resolver records for address words in a static executable.
use crate::DynamicLayout;
use anyhow::Result;
use bald_elf_types::{Arch, R_X86_64_64, R_X86_64_IRELATIVE};
use bald_input_types::{FileId, FileRef, InputSectionId, InputSymbolId, SymbolId};
use bald_resolve_types::Resolution;

pub fn write(
    out: &mut [u8],
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    layout: DynamicLayout<'_, '_>,
) -> Result<()> {
    if layout.arch != Arch::X86_64 {
        return Ok(());
    }
    let Some(section) = layout.ifunc_sections.and_then(|sections| sections.rela_iplt) else {
        return Ok(());
    };
    let section = &layout.outsecs[section];
    if section.is_nobits() {
        return Ok(());
    }
    // The synthetic writer owns the initial GOT-slot records. Only append
    // input-word records here, so parallel synthetic writes do not overlap.
    let mut offset = section.offset.get() as usize + layout.ifuncs.0.keys.len() * 24;
    for (file, object) in files.iter().enumerate() {
        let file_id = FileId::from_usize_unchecked(file);
        for site in &layout.abs64_sites[file] {
            let relocation = object.relas_for(site.section().index())?.at(site.relocation().index());
            if relocation.rtype() != R_X86_64_64 || relocation.r_addend != 0 {
                continue;
            }
            let target = InputSymbolId::new(file_id, SymbolId::from_u32(relocation.sym()));
            let Some(ifunc) =
                bald_reloc::irelative_site(object, resolution, (layout.global_flags, Some(layout.ifuncs.0)), target)
            else {
                continue;
            };
            let slot = layout.ifuncs.0.slots[&ifunc];
            let placement = layout.placements[file][site.section().index()];
            let output = &layout.outsecs[placement.out_sec.output_index()];
            let input_offset =
                layout.deletions.remap(InputSectionId::new(file_id, site.section()), relocation.r_offset);
            let input_offset = bald_layout_placement::legacy::offset(
                object,
                site.section().index(),
                &output.name,
                input_offset,
                layout.lld,
            )?;
            let address = output.addr + placement.offset + input_offset;
            for value in [address, R_X86_64_IRELATIVE as u64, layout.ifuncs.1[slot.index()]] {
                out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
                offset += 8;
            }
        }
    }
    Ok(())
}
