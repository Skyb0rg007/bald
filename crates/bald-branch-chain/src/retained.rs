use anyhow::Result;
use bald_elf_types::{Arch, R_AARCH64_CALL26, R_AARCH64_JUMP26, R_X86_64_PLT32, STT_SECTION};
use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_output_apply_types::RelocationLayout;
use bald_resolve_types::Resolution;
use rustc_hash::FxHashMap;

/// Retained relocations name the destination's output section and offset.
/// Re-derive decisions from input records: retained locals may already have
/// been rewritten to section symbols, which changes PLT32 addend interpretation.
pub(super) fn rewrite<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution,
    layout: &mut Layout<'link>,
) -> Result<()> {
    if layout.relocations.emit_relocs.is_empty()
        || (layout.relocations.branch_routes.is_empty()
            && layout.relocations.x86_jump_flips.is_empty())
    {
        return Ok(());
    }
    let view = RelocationLayout::from_layout(layout, files);
    let mut sites = FxHashMap::default();
    for (fi, file) in files.iter().enumerate() {
        for (si, placement) in view.placements[fi].iter().enumerate() {
            let Some(out) = placement.out_sec.output_section() else {
                continue;
            };
            let base = view.outsecs[out.index()].addr + placement.offset;
            let id = bald_input_types::InputSectionId::from_usize_unchecked(fi, si);
            for original in file.relas_for(si)? {
                if view
                    .deletions
                    .section(id)
                    .is_some_and(|d| d.erased(original.r_offset))
                {
                    continue;
                }
                let flip = view
                    .x86_jump_flips
                    .get(&id)
                    .filter(|f| f.offset == original.r_offset);
                let rewritten;
                let rela = if let Some(flip) = flip {
                    rewritten = bald_elf_abi::Rela {
                        r_offset: original.r_offset,
                        r_info: flip.target_info,
                        r_addend: flip.target_addend,
                    };
                    &rewritten
                } else {
                    &original
                };
                let x86 =
                    view.arch == Arch::X86_64 && (rela.rtype() == R_X86_64_PLT32 || flip.is_some());
                if x86
                    && (file.sections[si].sh_flags & bald_elf_types::SHF_EXECINSTR == 0
                        || !bald_output_apply_util::x86_branch_field(
                            file.section_bytes(si)?,
                            rela.r_offset as usize,
                        ))
                {
                    continue;
                }
                let arm = view.arch.is_aarch64()
                    && matches!(rela.rtype(), R_AARCH64_CALL26 | R_AARCH64_JUMP26);
                if !x86 && !arm {
                    continue;
                }
                let sym = rela.sym() as usize;
                let Some((value, addend)) =
                    super::resolved_target(files, resolution, &view, fi, sym, rela.r_addend)
                else {
                    continue;
                };
                let key = value
                    .wrapping_add_signed(addend)
                    .wrapping_add(if x86 { 4 } else { 0 });
                let destination = match layout
                    .relocations
                    .branch_routes
                    .get(key)
                    .filter(|_| !x86 || rela.rtype() == R_X86_64_PLT32)
                {
                    Some(destination) => destination,
                    None if flip.is_some() => key,
                    None => continue,
                };
                let extra = if x86 { -4 } else { 0 };
                let place = base + rela.r_offset;
                let displacement =
                    destination.wrapping_add_signed(extra).wrapping_sub(place) as i64;
                let fits = if x86 {
                    i32::try_from(displacement).is_ok()
                } else {
                    (-(1 << 27)..(1 << 27)).contains(&displacement) && displacement & 3 == 0
                };
                if fits {
                    sites.insert(place, (destination, extra));
                }
            }
        }
    }
    let section_symbols: Vec<_> = layout
        .symbols
        .symtab
        .local_chunks
        .iter()
        .flat_map(|chunk| chunk.iter())
        .enumerate()
        .filter(|(_, (symbol, _))| symbol.sym_type() == STT_SECTION)
        .map(|(index, (symbol, _))| ((index + 1) as u32, *symbol))
        .collect();
    for table in &mut layout.relocations.emit_relocs {
        for rela in &mut table.entries {
            let Some(&(destination, extra)) = sites.get(&{ rela.r_offset }) else {
                continue;
            };
            let anchor = section_symbols.iter().find(|(_, symbol)| {
                layout.sections.outsecs.iter().any(|out| {
                    out.addr == symbol.st_value
                        && destination >= out.addr
                        && destination - out.addr < out.size
                        && out.flags & bald_elf_types::SHF_ALLOC != 0
                })
            });
            let (symbol, base) = anchor.map_or((0, 0), |(index, symbol)| (*index, symbol.st_value));
            rela.r_info = (u64::from(symbol) << 32) | u64::from(rela.rtype());
            rela.r_addend = destination.wrapping_sub(base).wrapping_add_signed(extra) as i64;
        }
    }
    Ok(())
}
