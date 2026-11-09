//! Slot records inherit the first live input reference's diagnostic provenance.
use anyhow::Result;
use bald_elf_arch_dynamic::{r_irelative, r_relative};
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_got_types::GotTarget;
use bald_input_types::{FileId, FileRef, SymbolId};
use bald_layout_placement::{DROPPED, MERGE_SEC};
use bald_layout_types::{GlobalSet, Layout};
use bald_resolve_types::Resolution;
use rustc_hash::FxHashMap;

pub fn report(
    output: &str,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    layout: &Layout<'_>,
    lines: &mut Vec<String>,
) -> Result<()> {
    let arch = layout.target.arch;
    let mut records: FxHashMap<GotTarget, Vec<(u64, u64, bool)>> = FxHashMap::default();
    let imports = GlobalSet::from_slice(
        layout.dynamic.info.as_ref().map_or(&[], |dynamic| dynamic.metadata.glob_dat.as_slice()),
        resolution.globals.len(),
    );
    for &(entry, offset) in &layout.synthetic.got.entries {
        if !(layout.image.pie || layout.dynamic.shared) {
            break;
        }
        let Some((target, addend)) = layout.synthetic.got.address_entry(entry) else {
            continue;
        };
        let value = match target {
            GotTarget::Global(id) => {
                if imports.contains(&id)
                    || layout.relocations.global_flags[id.index()] & bald_reloc_scan::GF_BASE_REL == 0
                {
                    continue;
                }
                resolution.globals[id.index()].value.resolved_value()
            }
            GotTarget::Local(file, symbol) => {
                let sym = &files[file.index()].symbols[symbol.index()];
                if sym.is_abs() || sym.is_undef() {
                    continue;
                }
                layout.symbols.values[file.index()][symbol.index()].resolved_value()
            }
        };
        records.entry(target).or_default().push((
            layout.synthetic.got_addr + offset,
            value.wrapping_add_signed(addend),
            false,
        ));
    }
    for (index, &target) in layout.synthetic.iplt.keys.iter().enumerate() {
        records.entry(target).or_default().push((
            layout.synthetic.igot_addr + index as u64 * arch.word_size(),
            layout.synthetic.iplt_resolvers[index],
            true,
        ));
    }
    for (fi, file) in files.iter().enumerate() {
        for (si, section) in file.sections.iter().enumerate() {
            if records.is_empty() {
                return Ok(());
            }
            let placement = &layout.sections.placements[fi][si];
            if section.sh_flags & SHF_ALLOC == 0 || placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC {
                continue;
            }
            for relocation in file.relas_for(si)?.iter() {
                let symbol = SymbolId::from_u32(relocation.sym());
                let target = if symbol.index() < file.first_global {
                    GotTarget::local(FileId::from_usize_unchecked(fi), symbol)
                } else {
                    GotTarget::global(resolution.file_globals[fi][symbol.index() - file.first_global])
                };
                let Some(rows) = records.remove(&target) else {
                    continue;
                };
                for (offset, value, ifunc) in rows {
                    let name = if arch == Arch::X86_64 {
                        if ifunc { "R_X86_64_IRELATIVE" } else { "R_X86_64_RELATIVE" }
                    } else if ifunc {
                        "R_386_IRELATIVE"
                    } else {
                        "R_386_RELATIVE"
                    };
                    let info = if ifunc { r_irelative(arch) } else { r_relative(arch) };
                    let addend = if arch.uses_rela() { format!(", addend: {value:#x}") } else { String::new() };
                    lines.push(format!("{output}: {name} (offset: {offset:#x}, info: {info:#x}{addend}) against '{}' for section '{}' in {}", String::from_utf8_lossy(file.sym_name(&file.symbols[symbol.index()])), String::from_utf8_lossy(file.section_name(section)), file.name));
                }
            }
        }
    }
    Ok(())
}
