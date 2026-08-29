use bald_macho::RelocationInfo;
use bald_macho_ids::{AtomId, InputSectionId, ObjectId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_ragged_table::RaggedTable;

use crate::graph::subtractor_type;

pub fn add_lsda_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) {
    add_compact_unwind_edges(objects, edges);
    add_eh_frame_edges(objects, edges);
}

fn add_compact_unwind_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) {
    for (object_index, object) in objects.iter().enumerate() {
        let object_id = ObjectId::from_usize(object_index);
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
                    edges[object_index][function.index()].push(AtomId::new(object_id, lsda));
                }
            }
        }
    }
}

fn add_eh_frame_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) {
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
    edges: &mut RaggedTable<Vec<AtomId>>,
) {
    let object_id = ObjectId::from_usize(object_index);
    let bytes = object.section_bytes(section);
    let subtractor = subtractor_type(object);
    for entry in bald_eh_frame_read::records(bytes) {
        let Ok(bald_eh_frame_read::Entry::Record(record)) = entry else {
            break;
        };
        if record.format() != bald_eh_frame_read::Format::Dwarf32 {
            break;
        }
        if record.is_fde() {
            let references =
                frame_references(object, section, record.offset(), record.end(), subtractor);
            if let Some(&function) = references.first() {
                for &other in &references[1..] {
                    if object
                        .sections
                        .get(other.index())
                        .is_some_and(|section| section.sectname == "__gcc_except_tab")
                    {
                        edges[object_index][function.index()].push(AtomId::new(object_id, other));
                    }
                }
            }
        }
    }
}

fn frame_references(
    object: &MachoObject,
    section: &MachoSection,
    start: usize,
    end: usize,
    subtractor: u8,
) -> Vec<InputSectionId> {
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

fn atom(object: &MachoObject, reloc: &RelocationInfo) -> Option<InputSectionId> {
    if reloc.is_extern() {
        let symbol = object.symbols.get(reloc.symbolnum() as usize)?;
        if !symbol.is_defined_sect() {
            return None;
        }
        object
            .sym_sect
            .get(reloc.symbolnum() as usize)
            .map(|&section| InputSectionId::from_usize(section as usize))
    } else {
        (reloc.symbolnum() as usize)
            .checked_sub(1)
            .map(InputSectionId::from_usize)
    }
}
