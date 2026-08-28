use bald_macho::RelocationInfo;
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_table::ObjectTable;

use crate::{Atom, graph::subtractor_type};

pub fn add_lsda_edges(objects: &[MachoObject], edges: &mut ObjectTable<Vec<Atom>>) {
    add_compact_unwind_edges(objects, edges);
    add_eh_frame_edges(objects, edges);
}

fn add_compact_unwind_edges(objects: &[MachoObject], edges: &mut ObjectTable<Vec<Atom>>) {
    for (object_index, object) in objects.iter().enumerate() {
        for section in object
            .sections
            .iter()
            .filter(|section| section.sectname == "__compact_unwind")
        {
            for record in 0..section.size / 32 {
                let offset = record * 32;
                let function = relocation_at(section, offset).and_then(|reloc| atom(object, reloc));
                let lsda =
                    relocation_at(section, offset + 24).and_then(|reloc| atom(object, reloc));
                if let (Some(function), Some(lsda)) = (function, lsda) {
                    edges[object_index][function].push((object_index, lsda));
                }
            }
        }
    }
}

fn add_eh_frame_edges(objects: &[MachoObject], edges: &mut ObjectTable<Vec<Atom>>) {
    for (object_index, object) in objects.iter().enumerate() {
        for section in object
            .sections
            .iter()
            .filter(|section| section.sectname == "__eh_frame")
        {
            index_eh_frame(object, object_index, section, edges);
        }
    }
}

fn index_eh_frame(
    object: &MachoObject,
    object_index: usize,
    section: &MachoSection,
    edges: &mut ObjectTable<Vec<Atom>>,
) {
    let bytes = object.section_bytes(section);
    let subtractor = subtractor_type(object);
    let mut offset = 0;
    while offset + 8 <= bytes.len() {
        let length = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        if length == 0 {
            break;
        }
        let Some(end) = offset
            .checked_add(4)
            .and_then(|value| value.checked_add(length))
            .filter(|&end| end <= bytes.len())
        else {
            break;
        };
        let is_cie = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap()) == 0;
        if !is_cie {
            let references = frame_references(object, section, offset, end, subtractor);
            if let Some(&function) = references.first() {
                for &other in &references[1..] {
                    if object
                        .sections
                        .get(other)
                        .is_some_and(|section| section.sectname == "__gcc_except_tab")
                    {
                        edges[object_index][function].push((object_index, other));
                    }
                }
            }
        }
        offset = end;
    }
}

fn frame_references(
    object: &MachoObject,
    section: &MachoSection,
    start: usize,
    end: usize,
    subtractor: u8,
) -> Vec<usize> {
    let mut references: Vec<_> = section
        .relocs
        .iter()
        .filter(|reloc| {
            let address = reloc.r_address as usize;
            address >= start && address < end && reloc.r_type() != subtractor
        })
        .filter_map(|reloc| atom(object, reloc).map(|target| (reloc.r_address, target)))
        .collect();
    references.sort_unstable();
    references.into_iter().map(|(_, atom)| atom).collect()
}

fn relocation_at(section: &MachoSection, address: u64) -> Option<&RelocationInfo> {
    section
        .relocs
        .iter()
        .find(|reloc| reloc.r_address as u64 == address)
}

fn atom(object: &MachoObject, reloc: &RelocationInfo) -> Option<usize> {
    if reloc.is_extern() {
        let symbol = object.symbols.get(reloc.symbolnum() as usize)?;
        if !symbol.is_defined_sect() {
            return None;
        }
        object
            .sym_sect
            .get(reloc.symbolnum() as usize)
            .map(|&section| section as usize)
    } else {
        (reloc.symbolnum() as usize).checked_sub(1)
    }
}
