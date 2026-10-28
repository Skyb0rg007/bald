//! Allocate tentative definitions only for an explicit partial-link -d.
use anyhow::{Context, Result};
use bald_macho_core::checked_align_up;
use bald_macho_ids::{InputSectionId, InputSymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_types::{N_EXT, N_NO_DEAD_STRIP, N_PEXT, N_SECT, S_ZEROFILL};
use rustc_hash::{FxHashMap, FxHashSet};

pub fn allocate(objects: &mut [MachoObject], demangle: bool, max_default_align: u8) -> Result<()> {
    // Merge before allocating: strong definitions win, and duplicate commons
    // require their maximum size/alignment and combined visibility.
    let assignments = {
        let merged = crate::merge(objects, demangle, max_default_align)?;
        let mut seen = FxHashSet::default();
        let mut assignments = Vec::new();
        for (oi, object) in objects.iter().enumerate() {
            for (si, symbol) in object.symbols.iter().enumerate() {
                if !symbol.is_common() {
                    continue;
                }
                let id = merged.global_of[object.sym_name(symbol)];
                let global = &merged.globals[id.index()];
                if global.def.is_none() && seen.insert(id) {
                    assignments.push((
                        InputSymbolId::from_indices_unchecked(oi, si),
                        global.common.unwrap(),
                    ));
                }
            }
        }
        assignments
    };
    let mut sections = FxHashMap::default();
    for (id, (size, align, private, pinned)) in assignments {
        let object = &mut objects[id.object().index()];
        let section = match sections.get(&id.object()).copied() {
            Some(section) => section,
            None => {
                let index = object.sections.len();
                object.sections.push(MachoSection {
                    segname: "__DATA".into(),
                    sectname: "__common".into(),
                    addr: 0,
                    size: 0,
                    offset: 0,
                    align_pow2: 0,
                    flags: S_ZEROFILL,
                    alignment_offset: 0,
                    input_section: InputSectionId::from_usize_unchecked(index),
                    relocs: Vec::new(),
                    rewritten: None,
                });
                sections.insert(id.object(), index);
                index
            }
        };
        let output = &mut object.sections[section];
        let offset = checked_align_up(output.size, 1u64 << align, "Mach-O common allocation")?;
        output.size = offset
            .checked_add(size)
            .context("Mach-O common allocation overflows")?;
        output.align_pow2 = output.align_pow2.max(align);
        let symbol = &mut object.symbols[id.symbol().index()];
        symbol.n_type = N_SECT | N_EXT | if private { N_PEXT } else { 0 };
        symbol.n_sect = u8::try_from(section + 1).unwrap_or(0);
        symbol.n_desc = (symbol.n_desc & !0x0f00) | if pinned { N_NO_DEAD_STRIP } else { 0 };
        symbol.n_value = offset;
        object.sym_sect[id.symbol().index()] = InputSectionId::from_usize_unchecked(section);
    }
    Ok(())
}
