use bald_macho::{
    ARM64_RELOC_SUBTRACTOR, CPU_TYPE_X86_64, RelocationInfo, X86_64_RELOC_SUBTRACTOR,
};
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::ObjectNames;
use bald_ragged_table::RaggedTable;

use crate::unwind;

/// Most names have one definition. Keep that target inline and allocate only
/// when another definition of the same name needs to be retained.
#[derive(Clone, Copy, Default)]
enum DefinitionTargets {
    #[default]
    Empty,
    One(AtomId),
    Many(usize),
}

pub struct Definitions {
    targets: Vec<DefinitionTargets>,
    // Keep the uncommon vectors out of the densely indexed name table.
    multiple: Vec<Vec<AtomId>>,
}

impl Definitions {
    fn push(&mut self, name: usize, atom: AtomId) {
        match self.targets[name] {
            DefinitionTargets::Empty => self.targets[name] = DefinitionTargets::One(atom),
            DefinitionTargets::One(first) => {
                let index = self.multiple.len();
                self.multiple.push(vec![first, atom]);
                self.targets[name] = DefinitionTargets::Many(index);
            }
            DefinitionTargets::Many(index) => self.multiple[index].push(atom),
        }
    }

    pub fn get(&self, name: usize) -> Option<&[AtomId]> {
        Some(match self.targets.get(name)? {
            DefinitionTargets::Empty => &[],
            DefinitionTargets::One(atom) => std::slice::from_ref(atom),
            DefinitionTargets::Many(index) => &self.multiple[*index],
        })
    }
}

/// The definitions reachability has not asked for yet. Each name's atoms
/// join the first dependency list that names it, from whichever thread; a
/// later reference adds nothing, as the atoms are already on their way.
pub struct Taken<'a> {
    pub definitions: &'a Definitions,
    pub taken: &'a [std::sync::atomic::AtomicBool],
}

impl Taken<'_> {
    pub fn take_into(&self, name: usize, dependencies: &mut Vec<AtomId>) {
        let first = self
            .taken
            .get(name)
            .is_some_and(|taken| !taken.swap(true, std::sync::atomic::Ordering::Relaxed));
        if first && let Some(atoms) = self.definitions.get(name) {
            dependencies.extend_from_slice(atoms);
        }
    }
}

type Edges = RaggedTable<Vec<AtomId>>;

pub fn definitions(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    name_count: usize,
) -> Definitions {
    // Name IDs are already contiguous within the link; indexing them directly
    // avoids hashing for every definition and every reached named relocation.
    let mut definitions = Definitions {
        targets: vec![DefinitionTargets::Empty; name_count],
        multiple: Vec::new(),
    };
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() {
                continue;
            }
            let section = object.sym_sect[symbol_index];
            if section.index() < object.sections.len() {
                let name = object_names.get(InputSymbolId::new(
                    ObjectId::from_usize_unchecked(object_index),
                    SymbolId::from_usize_unchecked(symbol_index),
                ));
                definitions.push(
                    name.index(),
                    AtomId::new(ObjectId::from_usize_unchecked(object_index), section),
                );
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
    definitions: &Taken<'_>,
    object_names: &ObjectNames,
    dependencies: &mut Vec<AtomId>,
) {
    let object = &objects[source.object().index()];
    let section = &object.sections[source.section().index()];
    match section.sectname.as_str() {
        "__eh_frame" => add_eh_frame_dependencies(
            object,
            source.object(),
            definitions,
            object_names,
            section,
            dependencies,
        ),
        "__compact_unwind" => add_compact_unwind_dependencies(
            object,
            source.object(),
            definitions,
            object_names,
            section,
            dependencies,
        ),
        _ => add_section_dependencies(
            object,
            source.object(),
            definitions,
            object_names,
            &section.relocs,
            dependencies,
        ),
    }
}

fn add_eh_frame_dependencies(
    object: &MachoObject,
    object_id: ObjectId,
    definitions: &Taken<'_>,
    object_names: &ObjectNames,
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
        add_named_target(
            object,
            object_id,
            definitions,
            object_names,
            &reloc,
            dependencies,
        );
    }
}

fn add_compact_unwind_dependencies(
    object: &MachoObject,
    object_id: ObjectId,
    definitions: &Taken<'_>,
    object_names: &ObjectNames,
    section: &bald_macho_input::MachoSection,
    dependencies: &mut Vec<AtomId>,
) {
    for reloc in &section.relocs {
        if !(reloc.r_address as u64).is_multiple_of(32) {
            add_named_target(
                object,
                object_id,
                definitions,
                object_names,
                reloc,
                dependencies,
            );
        }
    }
}

fn add_section_dependencies(
    object: &MachoObject,
    object_index: ObjectId,
    definitions: &Taken<'_>,
    object_names: &ObjectNames,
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
            let name = object_names.get(InputSymbolId::new(object_index, symbol_id));
            definitions.take_into(name.index(), dependencies);
        } else if let Some(section_id) = InputSectionId::from_macho_ordinal(reloc.symbolnum())
            && section_id.index() < object.sections.len()
        {
            dependencies.push(AtomId::new(object_index, section_id));
        }
    }
}

fn add_named_target(
    object: &MachoObject,
    object_id: ObjectId,
    definitions: &Taken<'_>,
    object_names: &ObjectNames,
    reloc: &RelocationInfo,
    dependencies: &mut Vec<AtomId>,
) {
    if !reloc.is_extern() {
        return;
    }
    let symbol_id = SymbolId::from_raw(reloc.symbolnum());
    if symbol_id.index() >= object.symbols.len() {
        return;
    }
    let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
    definitions.take_into(name.index(), dependencies);
}

pub fn subtractor_type(object: &MachoObject) -> u8 {
    if object.cputype == CPU_TYPE_X86_64 {
        X86_64_RELOC_SUBTRACTOR
    } else {
        ARM64_RELOC_SUBTRACTOR
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_preserve_order_and_are_taken_once() {
        let mut definitions = Definitions {
            targets: vec![DefinitionTargets::Empty; 3],
            multiple: Vec::new(),
        };
        let a = AtomId::from_indices_unchecked(0, 1);
        let b = AtomId::from_indices_unchecked(1, 0);
        definitions.push(1, a);
        assert!(definitions.multiple.is_empty());
        assert_eq!(definitions.get(1), Some([a].as_slice()));
        definitions.push(2, b);
        definitions.push(2, a);
        definitions.push(2, b);
        assert_eq!(definitions.get(0), Some([].as_slice()));
        assert_eq!(definitions.get(2), Some([b, a, b].as_slice()));
        assert_eq!(definitions.get(3), None);

        let taken: Vec<_> = (0..3)
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        let taker = Taken {
            definitions: &definitions,
            taken: &taken,
        };
        let mut dependencies = vec![b];
        for name in [0, 1, 1, 2, 2, 3] {
            taker.take_into(name, &mut dependencies);
        }
        assert_eq!(dependencies, [b, a, b, a, b]);
        assert!(
            taken
                .iter()
                .all(|taken| taken.load(std::sync::atomic::Ordering::Relaxed))
        );
    }
}
