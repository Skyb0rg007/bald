use bald_macho::{
    ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_SUBTRACTOR,
};
use bald_macho_ids::{AtomId, InputSectionId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_ragged_table::RaggedTable;
use rustc_hash::FxHashMap;

use crate::unwind;

pub type Definitions<'a> = FxHashMap<&'a [u8], Vec<AtomId>>;
type Edges = RaggedTable<Vec<AtomId>>;

pub fn definitions<'a>(objects: &'a [MachoObject<'_>]) -> Definitions<'a> {
    let mut definitions = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() {
                continue;
            }
            let section = object.sym_sect[symbol_index];
            if section.index() < object.sections.len() {
                definitions
                    .entry(object.sym_name(symbol))
                    .or_insert_with(Vec::new)
                    .push(AtomId::new(
                        ObjectId::from_usize_unchecked(object_index),
                        section,
                    ));
            }
        }
    }
    definitions
}

pub fn unwind_edges(objects: &[MachoObject]) -> Edges {
    let mut edges = RaggedTable::from_fn(
        objects.iter().map(|object| object.sections.len()),
        |_, _| Vec::new(),
    );
    unwind::add_lsda_edges(objects, &mut edges);
    edges
}

/// Called once per reached atom. Named definition lists are consumed only
/// here: every target is then marked live, so later references to the same
/// name need not copy or walk that list again. Unreached atoms consume nothing.
pub fn add_dependencies(
    objects: &[MachoObject],
    source: AtomId,
    definitions: &mut Definitions<'_>,
    dependencies: &mut Vec<AtomId>,
) {
    let object = &objects[source.object().index()];
    let section = &object.sections[source.section().index()];
    match section.sectname.as_str() {
        "__eh_frame" => add_eh_frame_dependencies(object, definitions, section, dependencies),
        "__compact_unwind" => {
            add_compact_unwind_dependencies(object, definitions, section, dependencies)
        }
        _ => add_section_dependencies(
            object,
            source.object(),
            definitions,
            &section.relocs,
            dependencies,
        ),
    }
}

fn add_eh_frame_dependencies(
    object: &MachoObject,
    definitions: &mut Definitions<'_>,
    section: &bald_macho_input::MachoSection,
    dependencies: &mut Vec<AtomId>,
) {
    let subtractor = subtractor_type(object);
    let mut index = 0;
    while index < section.relocs.len() {
        let reloc = section.relocs[index];
        if reloc.r_type() == subtractor {
            index += 2;
            continue;
        }
        index += 1;
        add_named_target(object, definitions, &reloc, dependencies);
    }
}

fn add_compact_unwind_dependencies(
    object: &MachoObject,
    definitions: &mut Definitions<'_>,
    section: &bald_macho_input::MachoSection,
    dependencies: &mut Vec<AtomId>,
) {
    for reloc in &section.relocs {
        if !(reloc.r_address as u64).is_multiple_of(32) {
            add_named_target(object, definitions, reloc, dependencies);
        }
    }
}

fn add_section_dependencies(
    object: &MachoObject,
    object_index: ObjectId,
    definitions: &mut Definitions<'_>,
    relocations: &[RelocationInfo],
    dependencies: &mut Vec<AtomId>,
) {
    for reloc in relocations {
        if reloc.is_extern() {
            let symbol_id = SymbolId::from_raw(reloc.symbolnum());
            let Some(symbol) = object.symbols.get(symbol_id.index()) else {
                continue;
            };
            if symbol.is_defined_sect()
                && let Some(&section) = object.sym_sect.get(symbol_id.index())
                && section.index() < object.sections.len()
            {
                dependencies.push(AtomId::new(object_index, section));
            }
            if let Some(atoms) = definitions.get_mut(object.sym_name(symbol)) {
                dependencies.append(atoms);
            }
        } else if let Some(section_id) = InputSectionId::from_macho_ordinal(reloc.symbolnum())
            && section_id.index() < object.sections.len()
        {
            dependencies.push(AtomId::new(object_index, section_id));
        }
    }
}

fn add_named_target(
    object: &MachoObject,
    definitions: &mut Definitions<'_>,
    reloc: &RelocationInfo,
    dependencies: &mut Vec<AtomId>,
) {
    if !reloc.is_extern() {
        return;
    }
    let symbol_id = SymbolId::from_raw(reloc.symbolnum());
    let Some(symbol) = object.symbols.get(symbol_id.index()) else {
        return;
    };
    if let Some(atoms) = definitions.get_mut(object.sym_name(symbol)) {
        dependencies.append(atoms);
    }
}

pub fn subtractor_type(object: &MachoObject) -> u8 {
    if object.cputype == CPU_TYPE_X86_64 {
        X86_64_RELOC_SUBTRACTOR
    } else {
        ARM64_RELOC_SUBTRACTOR
    }
}
