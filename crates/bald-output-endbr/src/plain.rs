//! A rewrite without recording needs addresses, not owner proof records.
use super::{EndbrLayout, References, address_offset, code_offset_min, global_offset, placed};
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, STT_SECTION};
use bald_input_types::FileRef;
use rayon::prelude::*;

pub(super) fn referenced(layout: EndbrLayout<'_, '_>) -> References {
    let mut kept: Vec<usize> = layout
        .files
        .par_iter()
        .enumerate()
        .flat_map_iter(|(file, object)| heads(layout, file, object))
        .collect();
    kept.extend(
        layout
            .keep_globals
            .iter()
            .filter_map(|&g| global_offset(layout, g)),
    );
    kept.extend(
        layout
            .keep_addresses
            .iter()
            .filter_map(|&a| address_offset(layout.outsecs, a)),
    );
    kept.par_sort_unstable();
    kept.dedup();
    References {
        kept,
        ..References::default()
    }
}

fn heads(layout: EndbrLayout<'_, '_>, file: usize, object: &FileRef<'_>) -> Vec<usize> {
    let mut heads = Vec::new();
    for (section, header) in object.sections.iter().enumerate() {
        if header.sh_flags & SHF_ALLOC == 0 || placed(layout, file, section).is_none() {
            continue;
        }
        let Ok(relocations) = object.relas_for(section) else {
            continue;
        };
        let source = object.section_bytes(section).unwrap_or_default();
        for relocation in relocations {
            if bald_elf_incr_endbr::references::direct(
                layout.arch,
                relocation.rtype(),
                header.sh_flags & SHF_EXECINSTR != 0,
                source,
                relocation.r_offset,
            ) {
                continue;
            }
            let index = relocation.sym() as usize;
            let Some(symbol) = object.symbols.get(index) else {
                continue;
            };
            if symbol.sym_type() == STT_SECTION {
                let target = object.sym_real_section(index);
                for bias in [0, 4] {
                    heads.extend(code_offset_min(
                        layout,
                        file,
                        target,
                        (relocation.r_addend + bias) as u64,
                        0,
                    ));
                }
            } else if index >= object.first_global {
                let global = layout.resolution.file_globals[file][index - object.first_global];
                heads.extend(global_offset(layout, global));
            } else {
                heads.extend(code_offset_min(
                    layout,
                    file,
                    object.sym_real_section(index),
                    symbol.st_value,
                    0,
                ));
            }
        }
    }
    heads
}
