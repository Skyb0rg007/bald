//! Script-readable object definitions, including frontend GC-discard policy.
use bald_elf_types::SHN_ABS;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_placement::Placement;
use bald_layout_script_state::ObjSym;
use bald_resolve_types::{Definition, Resolution};
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;

#[expect(clippy::wildcard_enum_match_arm)]
pub fn object_symbols(
    sc: Option<&Sections>,
    resolution: &Resolution,
    files: &[FileRef],
    placements: &[&mut [Placement]],
    merge: &[bald_layout_merge_types::FragMap<'_>],
    blocks: &[bald_layout_script_types::ScriptMergeBlock],
) -> FxHashMap<Vec<u8>, ObjSym> {
    let Some(sc) = sc else {
        return FxHashMap::default();
    };
    sc.symbol_refs()
        .into_iter()
        .filter_map(|name| {
            let g = resolution.lookup(name)?;
            let definition = resolution
                .lookup_idx(name)
                .and_then(|id| {
                    resolution
                        .original_script_defs
                        .get(&id)
                        .copied()
                        .or_else(|| resolution.rejected_symbols.get(&id).and_then(|original| original.original))
                })
                .unwrap_or(g.def);
            let value = match definition {
                Definition::Absolute { value, .. } => ObjSym::Abs(value),
                Definition::DiscardedCommon { .. } => ObjSym::Abs(0),
                Definition::Common { .. } => ObjSym::Abs(0),
                Definition::Section(reference) => {
                    let object = &files[reference.file.index()];
                    let symbol = object.symbols.get(reference.sym.index())?;
                    // GNU ARM expressions address the instruction, while
                    // relocations and symbol tables retain the Thumb bit.
                    let value = if !sc.lld
                        && object.e_machine == bald_elf_types::EM_ARM
                        && symbol.sym_type() == bald_elf_types::STT_FUNC
                    {
                        symbol.st_value & !1
                    } else {
                        symbol.st_value
                    };
                    if symbol.st_shndx == SHN_ABS {
                        ObjSym::Abs(value)
                    } else {
                        let section = object.sym_real_section(reference.sym.index())?;
                        let placement = placements[reference.file.index()].get(section.index())?;
                        if placement.out_sec == bald_layout_placement::MERGE_SEC {
                            let index = placement.merge_map().index();
                            let map = &merge[index];
                            let off = map.map_offset(value).ok()?;
                            let block = blocks.iter().enumerate().find(|(_, b)| b.maps.contains(&index));
                            return Some((
                                name.to_vec(),
                                ObjSym::Merged {
                                    sec: map.outsec,
                                    off,
                                    block: block.map_or(u32::MAX, |(i, _)| i as u32),
                                    base: block.map_or(0, |(_, b)| b.base),
                                },
                            ));
                        }
                        let Some(sec) = placement.out_sec.output_section() else {
                            return if matches!(g.def, Definition::LinkerDefined) {
                                Some((name.to_vec(), ObjSym::Undefined(value)))
                            } else if !sc.lld {
                                Some((name.to_vec(), ObjSym::Abs(0)))
                            } else {
                                None
                            };
                        };
                        ObjSym::Sec {
                            sec,
                            off: placement.offset + value,
                            input: InputSectionId::new(reference.file, section),
                            val: value,
                        }
                    }
                }
                _ => return None,
            };
            Some((name.to_vec(), value))
        })
        .collect()
}
