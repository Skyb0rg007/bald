//! `-z report-relative-reloc` (GNU ld, x86): name each base-relative
//! dynamic relocation the output's data needs, with the symbol and the
//! input section it came from.

use anyhow::Result;
mod slots;
use bald_elf_arch_dynamic::{r_irelative, r_relative};
use bald_elf_types::{Arch, STT_SECTION};
use bald_input_types::{FileId, FileRef, InputSymbolId, SymbolId};
use bald_layout_placement::MERGE_SEC;
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

/// The report lines, in input order, for an output named `output`. Empty
/// unless the image has a loader to relocate it and RELATIVE records to
/// show (including sites encoded by RELR).
#[expect(clippy::wildcard_enum_match_arm)]
pub fn report(
    output: &str,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    layout: &Layout<'_>,
) -> Result<Vec<String>> {
    let arch = layout.target.arch;
    if layout.dynamic.info.is_none() && layout.synthetic.iplt.keys.is_empty() {
        return Ok(Vec::new());
    }
    let name = match arch {
        Arch::X86_64 => "R_X86_64_RELATIVE",
        Arch::X86 => "R_386_RELATIVE",
        _ => return Ok(Vec::new()),
    };
    let mut lines = Vec::new();
    for (file_index, object) in files.iter().enumerate() {
        for &site in &layout.relocations.abs64_sites[file_index] {
            let section = site.section().index();
            let placement = &layout.sections.placements[file_index][section];
            let output_section = &layout.sections.outsecs[placement.out_sec.output_index()];
            let relocation = &object.relas_for(section)?.at(site.relocation().index());
            let target =
                InputSymbolId::new(FileId::from_usize_unchecked(file_index), SymbolId::from_u32(relocation.sym()));
            // Use the writers' distinction between base-relative words and
            // resolver-filled IFUNC words (IRELATIVE).
            let flags = &layout.relocations.global_flags;
            let relative = (layout.image.pie || layout.dynamic.shared)
                && bald_reloc::base_relative_site(
                    object,
                    resolution,
                    (flags, Some(&layout.synthetic.iplt)),
                    target,
                    arch,
                    (relocation.rtype(), relocation.r_addend),
                );
            let ifunc = (!relative)
                .then(|| bald_reloc::irelative_site(object, resolution, (flags, Some(&layout.synthetic.iplt)), target))
                .flatten();
            if !relative && ifunc.is_none() {
                continue;
            }
            let symbol = &object.symbols[target.sym.index()];
            let symbol_section = object.sym_real_section(target.sym.index());
            let value = if let Some(ifunc) = ifunc {
                let slot = layout.synthetic.iplt.slots[&ifunc];
                layout.synthetic.iplt_resolvers[slot.index()].wrapping_add_signed(relocation.r_addend)
            } else {
                match symbol_section {
                    Some(index)
                        if symbol.sym_type() == STT_SECTION
                            && layout.sections.placements[file_index][index.index()].out_sec == MERGE_SEC =>
                    {
                        let merged = &layout.sections.placements[file_index][index.index()];
                        layout.sections.merge[merged.merge_map().index()]
                            .map_addr(
                                &layout.sections.outsecs,
                                symbol.st_value.wrapping_add(relocation.r_addend as u64),
                            )
                            .map_err(|error| anyhow::anyhow!("{}: {error}", object.name))?
                    }
                    _ => layout.symbols.values[file_index][target.sym.index()]
                        .resolved_value()
                        .wrapping_add(relocation.r_addend as u64),
                }
            };
            let against = match symbol_section {
                Some(index) if symbol.sym_type() == STT_SECTION => object.section_name(&object.sections[index.index()]),
                _ => object.sym_name(symbol),
            };
            // `.ctors`/`.dtors` words placed in `.init_array`/`.fini_array`
            // move, as the writer moves their records.
            let offset = output_section.addr
                + placement.offset
                + bald_layout_placement::legacy::offset(
                    object,
                    section,
                    &output_section.name,
                    relocation.r_offset,
                    layout.target.lld,
                )?;
            let (name, info) = if ifunc.is_some() {
                (if arch == Arch::X86_64 { "R_X86_64_IRELATIVE" } else { "R_386_IRELATIVE" }, r_irelative(arch))
            } else {
                (name, r_relative(arch))
            };
            let addend = if arch.uses_rela() { format!(", addend: {value:#x}") } else { String::new() };
            lines.push(format!(
                "{output}: {name} (offset: {offset:#x}, info: {info:#x}{addend}) against '{}' \
                 for section '{}' in {}",
                String::from_utf8_lossy(against),
                String::from_utf8_lossy(object.section_name(&object.sections[section])),
                object.name,
            ));
        }
    }
    slots::report(output, files, resolution, layout, &mut lines)?;
    Ok(lines)
}
