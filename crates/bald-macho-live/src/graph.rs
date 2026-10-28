use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::{NameTable, ObjectNames};
use bald_macho_types::{ARM64_RELOC_ADDEND, CPU_TYPE_X86_64, RelocationInfo};
use bald_macho_unwind_graph::subtractor_type;
use bald_ragged_table::RaggedTable;

use crate::unwind;

/// Each external name's definition as resolution will choose it: the first
/// strong one, else the first weak one. Every reference resolves to that
/// one, so reaching the name keeps only it alive, not every weak copy.
/// Local names are left out: they are reached only from their own object,
/// which adds the atom directly, and names such as rustc's `ltmp4` labels
/// recur in every object.
pub struct Definitions {
    targets: Vec<Option<(AtomId, bool)>>,
}

impl Definitions {
    pub fn add_aliases(&mut self, aliases: &[(String, String)], names: &NameTable) {
        // Resolve chains in either input order. Cycles and missing targets
        // remain undefined; symbol resolution diagnoses them if live.
        for _ in 0..aliases.len() {
            let mut changed = false;
            for (real, alias) in aliases {
                if let (Some(real), Some(alias)) =
                    (names.find(real.as_bytes()), names.find(alias.as_bytes()))
                    && let Some(target) = self.targets[real.index()]
                    && self.targets[alias.index()] != Some(target)
                {
                    self.targets[alias.index()] = Some(target);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    pub fn from_selected(targets: Vec<Option<(AtomId, bool)>>) -> Self {
        Self { targets }
    }

    fn push(&mut self, name: usize, atom: AtomId, weak: bool) {
        match self.targets[name] {
            None => self.targets[name] = Some((atom, weak)),
            Some((_, true)) if !weak => self.targets[name] = Some((atom, weak)),
            Some(_) => {}
        }
    }

    pub fn get(&self, name: usize) -> Option<&[AtomId]> {
        Some(match self.targets.get(name)? {
            None => &[],
            Some((atom, _)) => std::slice::from_ref(atom),
        })
    }

    pub fn is_weak(&self, name: usize) -> bool {
        matches!(self.targets.get(name), Some(Some((_, true))))
    }
}

/// The definitions reachability has not asked for yet. Each name's atoms
/// join the first dependency list that names it, from whichever thread; a
/// later reference adds nothing, as the atoms are already on their way.
/// With no `taken` list, every name yields its atoms and none is consumed:
/// a probe of an atom's references that leaves reachability unchanged.
pub struct Taken<'a> {
    pub definitions: &'a Definitions,
    pub taken: Option<&'a [std::sync::atomic::AtomicBool]>,
}

impl Taken<'_> {
    pub fn take_into(&self, name: usize, dependencies: &mut Vec<AtomId>) {
        use std::sync::atomic::Ordering::Relaxed;
        // As with atoms, a name already taken is only read.
        let first = self.taken.is_none_or(|taken| {
            taken
                .get(name)
                .is_some_and(|taken| !taken.load(Relaxed) && !taken.swap(true, Relaxed))
        });
        if first && let Some(atoms) = self.definitions.get(name) {
            dependencies.extend_from_slice(atoms);
        }
    }
}

type Edges = RaggedTable<Vec<AtomId>>;

pub fn definitions(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    names: &NameTable,
) -> Definitions {
    // Name IDs are already contiguous within the link; indexing them directly
    // avoids hashing for every definition and every reached named relocation.
    let mut definitions = Definitions {
        targets: vec![None; names.len()],
    };
    for (object_index, object) in objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() || !symbol.is_defined_sect() {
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
                    symbol.is_weak_def(),
                );
            }
        }
    }
    definitions
}

pub fn add_objc_dispatcher(
    definitions: &mut Definitions,
    objects: &[MachoObject],
    object_names: &ObjectNames,
    names: &NameTable,
) {
    // Selector stubs synthesize a call to the dispatcher. When it is defined
    // locally, a live selector call must retain it even with export filtering.
    if let Some(dispatcher) = names.find(b"_objc_msgSend")
        && let Some(target) = definitions.targets[dispatcher.index()]
    {
        for (oi, object) in objects.iter().enumerate() {
            for (si, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_undef()
                    && !symbol.is_stab()
                    && object.sym_name(symbol).starts_with(b"_objc_msgSend$")
                {
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(oi, si));
                    definitions.targets[name.index()].get_or_insert(target);
                }
            }
        }
    }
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
            section,
            dependencies,
        ),
    }
}

fn add_eh_frame_dependencies(
    object: &MachoObject,
    object_id: ObjectId,
    definitions: &Taken<'_>,
    object_names: &ObjectNames,
    section: &MachoSection,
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
    section: &MachoSection,
    dependencies: &mut Vec<AtomId>,
) {
    for reloc in &section.relocs {
        // Local metadata follows its function through unwind edges; rooting
        // it from the table would retain dead functions' LSDAs/personalities.
        if !(reloc.r_address as u64).is_multiple_of(32)
            && reloc.is_extern()
            && object
                .symbols
                .get(reloc.symbolnum() as usize)
                .is_some_and(|s| s.is_ext())
        {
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
    source: &MachoSection,
    dependencies: &mut Vec<AtomId>,
) {
    let arm64 = object.cputype != CPU_TYPE_X86_64;
    // ARM64_RELOC_ADDEND is no relocation of its own: it carries the next
    // entry's addend in the field a section-based relocation uses for its
    // section, and must not be read as a section ordinal.
    let mut addend = 0;
    for (index, reloc) in source.relocs.iter().enumerate() {
        if arm64 && reloc.r_type() == ARM64_RELOC_ADDEND {
            addend = reloc.arm64_addend();
            continue;
        }
        let offset = std::mem::take(&mut addend);
        if reloc.is_extern() {
            let symbol_id = SymbolId::from_raw(reloc.symbolnum());
            let Some(symbol) = object.symbols.get(symbol_id.index()) else {
                continue;
            };
            // A weak external resolves to the chosen copy, perhaps another
            // object's, which the name lookup below reaches.
            if symbol.is_defined_sect()
                && !(symbol.is_ext() && symbol.is_weak_def())
                && let Some(&section) = object.sym_sect.get(symbol_id.index())
                && section.index() < object.sections.len()
            {
                dependencies.push(AtomId::new(object_index, section));
                if (offset != 0
                    || bald_macho_reloc_target::liveness::has_implicit_addend(
                        arm64,
                        reloc.r_type(),
                    ))
                    && !symbol.is_ext()
                    && let Some(target) = bald_macho_reloc_target::liveness::additional_target(
                        object, source, index, offset,
                    )
                {
                    dependencies.push(AtomId::new(object_index, target));
                }
            }
            if symbol.is_ext() {
                let name = object_names.get(InputSymbolId::new(object_index, symbol_id));
                definitions.take_into(name.index(), dependencies);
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
    object_id: ObjectId,
    definitions: &Taken<'_>,
    object_names: &ObjectNames,
    reloc: &RelocationInfo,
    dependencies: &mut Vec<AtomId>,
) {
    if !reloc.is_extern() {
        if let Some(section) = InputSectionId::from_macho_ordinal(reloc.symbolnum()) {
            dependencies.push(AtomId::new(object_id, section));
        }
        return;
    }
    let symbol_id = SymbolId::from_raw(reloc.symbolnum());
    let Some(symbol) = object.symbols.get(symbol_id.index()) else {
        return;
    };
    if !symbol.is_ext() {
        if symbol.is_defined_sect() {
            dependencies.push(AtomId::new(object_id, object.sym_sect[symbol_id.index()]));
        }
        return;
    }
    let name = object_names.get(InputSymbolId::new(object_id, symbol_id));
    definitions.take_into(name.index(), dependencies);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_keeps_the_definition_resolution_chooses_and_is_taken_once() {
        let mut definitions = Definitions {
            targets: vec![None; 3],
        };
        let a = AtomId::from_indices_unchecked(0, 1);
        let b = AtomId::from_indices_unchecked(1, 0);
        let c = AtomId::from_indices_unchecked(2, 0);
        definitions.push(1, a, false);
        definitions.push(1, b, true);
        assert_eq!(definitions.get(1), Some([a].as_slice()));
        // The first weak copy, until a strong definition replaces it.
        definitions.push(2, b, true);
        definitions.push(2, a, true);
        assert_eq!(definitions.get(2), Some([b].as_slice()));
        definitions.push(2, c, false);
        definitions.push(2, a, true);
        assert_eq!(definitions.get(2), Some([c].as_slice()));
        assert_eq!(definitions.get(0), Some([].as_slice()));
        assert_eq!(definitions.get(3), None);

        let taken: Vec<_> = (0..3)
            .map(|_| std::sync::atomic::AtomicBool::new(false))
            .collect();
        let taker = Taken {
            definitions: &definitions,
            taken: Some(&taken),
        };
        let mut dependencies = vec![b];
        for name in [0, 1, 1, 2, 2, 3] {
            taker.take_into(name, &mut dependencies);
        }
        assert_eq!(dependencies, [b, a, c]);
        assert!(
            taken
                .iter()
                .all(|taken| taken.load(std::sync::atomic::Ordering::Relaxed))
        );
    }
}
