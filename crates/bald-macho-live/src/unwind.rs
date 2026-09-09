use bald_macho::RelocationInfo;
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_ragged_table::RaggedTable;

use crate::graph::subtractor_type;

pub fn add_lsda_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) {
    add_compact_unwind_edges(objects, edges);
    add_eh_frame_edges(objects, edges);
}

fn add_compact_unwind_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) {
    for (object_index, object) in objects.iter().enumerate() {
        let object_id = ObjectId::from_usize_unchecked(object_index);
        for section in object
            .sections
            .iter()
            .filter(|section| section.sectname == "__compact_unwind")
        {
            let record_count = section.size / 32;
            // A section without LSDA relocations cannot add any edges here.
            // Detect that once instead of searching its full relocation list
            // twice per record. Leave single-record sections on the small path.
            if record_count > 1
                && !section
                    .relocs
                    .iter()
                    .any(|reloc| reloc.r_address as u64 % 32 == 24)
            {
                continue;
            }
            for record in 0..record_count {
                let offset = record * 32;
                let function = relocation_at(section, offset).and_then(|reloc| atom(object, reloc));
                let lsda =
                    relocation_at(section, offset + 24).and_then(|reloc| atom(object, reloc));
                if let (Some(function), Some(lsda)) = (function, lsda) {
                    edges[object_id.index()][function.index()].push(AtomId::new(object_id, lsda));
                }
            }
        }
    }
}

fn add_eh_frame_edges(objects: &[MachoObject], edges: &mut RaggedTable<Vec<AtomId>>) {
    for (object_index, object) in objects.iter().enumerate() {
        let object_id = ObjectId::from_usize_unchecked(object_index);
        for section in object
            .sections
            .iter()
            .filter(|section| section.sectname == "__eh_frame")
        {
            index_eh_frame(object, object_id, section, edges);
        }
    }
}

fn index_eh_frame(
    object: &MachoObject,
    object_id: ObjectId,
    section: &MachoSection,
    edges: &mut RaggedTable<Vec<AtomId>>,
) {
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
                        edges[object_id.index()][function.index()]
                            .push(AtomId::new(object_id, other));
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
        let symbol_id = SymbolId::from_raw(reloc.symbolnum());
        let symbol = object.symbols.get(symbol_id.index())?;
        if !symbol.is_defined_sect() {
            return None;
        }
        object.sym_sect.get(symbol_id.index()).copied()
    } else {
        InputSectionId::from_macho_ordinal(reloc.symbolnum())
    }
}
