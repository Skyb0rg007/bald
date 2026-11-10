//! MTE RELATIVE places carry tag-derivation offsets, never pointer addends.
use anyhow::{Context, Result};
use bald_input_types::{FileId, FileRef, InputSectionId, InputSymbolId, SymbolId};
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

/// Run after input copying and dynamic-place clearing, so the loader's
/// tag metadata is the last write to each place. Ordinary links skip the walk.
pub fn patch(output: &mut [u8], files: &[FileRef<'_>], resolution: &Resolution<'_>, layout: &Layout<'_>) -> Result<()> {
    let Some(dynamic) = layout.dynamic.info.as_ref().filter(|info| info.layout.memtag_globals.is_some()) else {
        return Ok(());
    };
    if !layout.image.pie || !layout.target.arch.is_aarch64() {
        return Ok(());
    }
    let tags = &dynamic.layout.memtag_globals.as_ref().unwrap().tags;
    let write = |output: &mut [u8], offset: u64, addend: i64, size: u64| -> Result<()> {
        let value = if addend < 0 || addend as u64 >= size { addend.wrapping_neg() as u64 } else { 0 };
        let bytes = if layout.target.arch.big_endian() { value.to_be_bytes() } else { value.to_le_bytes() };
        output
            .get_mut(offset as usize..offset as usize + 8)
            .context("MTE relocation place outside image")?
            .copy_from_slice(&bytes);
        Ok(())
    };
    for (fi, file) in files.iter().enumerate() {
        for site in &layout.relocations.abs64_sites[fi] {
            let relocation = file.relas_for(site.section().index())?.at(site.relocation().index());
            let target = InputSymbolId::new(FileId::from_usize_unchecked(fi), SymbolId::from_u32(relocation.sym()));
            let Some(size) = tags.size(files, resolution, target) else { continue };
            if !crate::base_relative_site(
                file,
                resolution,
                (&layout.relocations.global_flags, Some(&layout.synthetic.iplt)),
                target,
                layout.target.arch,
                (relocation.rtype(), relocation.r_addend),
            ) {
                continue;
            }
            let placed = &layout.sections.placements[fi][site.section().index()];
            let Some(section) = placed.out_sec.output_section().map(|id| &layout.sections.outsecs[id]) else {
                continue;
            };
            if section.is_nobits() {
                continue;
            }
            let offset = layout
                .relocations
                .deletions
                .remap(InputSectionId::new(FileId::from_usize_unchecked(fi), site.section()), relocation.r_offset);
            let offset = bald_layout_placement::legacy::offset(
                file,
                site.section().index(),
                &section.name,
                offset,
                layout.target.lld,
            )?;
            write(output, section.offset.get() + placed.offset + offset, relocation.r_addend, size)?;
        }
    }

    Ok(())
}
