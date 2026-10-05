//! Which of a patch's changed objects' atoms are live, as the full link
//! found them, and the keys that match an atom to its recorded self.

pub mod match_atoms;

use bald_macho::ARM64_RELOC_ADDEND;
use bald_macho_core::Def;
use bald_macho_ids::InputSectionId;
use bald_macho_incr_state::{StateView, key};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use rustc_hash::{FxHashMap, FxHashSet};

/// Each atom's defined symbols, by index, in symbol-table order.
pub fn atom_symbols(object: &MachoObject) -> Vec<Vec<usize>> {
    let mut by_atom = vec![Vec::new(); object.sections.len()];
    for (index, symbol) in object.symbols.iter().enumerate() {
        if !symbol.is_stab()
            && symbol.is_defined_sect()
            && let Some(list) = by_atom.get_mut(object.sym_sect[index].index())
        {
            list.push(index);
        }
    }
    by_atom
}

/// An atom's key: the first of its `symbols` naming its start, else its
/// section and rank among that section's atoms.
pub fn atom_key(object: &MachoObject, atom: usize, rank: usize, symbols: &[usize]) -> u64 {
    let section = &object.sections[atom];
    let named = (symbols.iter())
        .map(|&index| &object.symbols[index])
        .find(|symbol| symbol.n_value == section.addr);
    match named {
        Some(symbol) => key(object.sym_name(symbol)),
        None => key(format!("#{},{}#{rank}", section.segname, section.sectname).as_bytes()),
    }
}

/// Every atom's key, with `symbols_by_atom` from [`atom_symbols`].
pub fn atom_keys(object: &MachoObject, symbols_by_atom: &[Vec<usize>]) -> Vec<u64> {
    let mut ranks: FxHashMap<(&str, &str), usize> = FxHashMap::default();
    (object.sections.iter().enumerate())
        .map(|(atom_index, atom)| {
            let rank = ranks
                .entry((atom.segname.as_str(), atom.sectname.as_str()))
                .or_default();
            *rank += 1;
            atom_key(object, atom_index, *rank - 1, &symbols_by_atom[atom_index])
        })
        .collect()
}

/// Which atoms of the changed objects are live: under dead stripping,
/// those that were live before or define a name the image holds, and what
/// they reach; else all of them.
#[allow(clippy::too_many_arguments)]
pub fn live_atoms(
    objects: &[MachoObject<'static>],
    globals: &FxHashMap<NameId, Def>,
    object_names: &ObjectNames,
    symbols_by_atom: &[Vec<Vec<usize>>],
    keys: &[Vec<u64>],
    holds: &dyn Fn(NameId) -> bool,
    state: &StateView<'_>,
    old: &[usize],
    dead_strip: bool,
) -> Vec<Vec<bool>> {
    let mut live: Vec<Vec<bool>> = (objects.iter())
        .map(|object| vec![!dead_strip; object.sections.len()])
        .collect();
    if !dead_strip {
        return live;
    }
    let mut queue = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        let old_keys: FxHashSet<u64> = state
            .atoms(old[object_index])
            .map(|atom| atom.key)
            .collect();
        for atom_index in 0..object.sections.len() {
            let symbols = &symbols_by_atom[object_index][atom_index];
            // `holds(name)`: the image holds the name, so the atom stays.
            let defines_held_name = (symbols.iter()).any(|&index| {
                object.symbols[index].is_ext()
                    && holds(object_names.get(
                        bald_macho_ids::InputSymbolId::from_indices_unchecked(object_index, index),
                    ))
            });
            if defines_held_name || old_keys.contains(&keys[object_index][atom_index]) {
                live[object_index][atom_index] = true;
                queue.push((object_index, atom_index));
            }
        }
    }
    let lsda = lsda_edges(objects);
    while let Some((object_index, atom_index)) = queue.pop() {
        let object = &objects[object_index];
        let mut reach =
            |object_index: usize, atom_index: usize, queue: &mut Vec<(usize, usize)>| {
                if let Some(flag) = live
                    .get_mut(object_index)
                    .and_then(|atoms| atoms.get_mut(atom_index))
                    && !*flag
                {
                    *flag = true;
                    queue.push((object_index, atom_index));
                }
            };
        for relocation in &object.sections[atom_index].relocs {
            if relocation.r_type() == ARM64_RELOC_ADDEND {
                continue;
            }
            if !relocation.is_extern() {
                if let Some(target) = InputSectionId::from_macho_ordinal(relocation.symbolnum()) {
                    reach(object_index, target.index(), &mut queue);
                }
                continue;
            }
            let symbol_index = relocation.symbolnum() as usize;
            let Some(symbol) = object.symbols.get(symbol_index) else {
                continue;
            };
            if symbol.is_defined_sect() {
                reach(
                    object_index,
                    object.sym_sect[symbol_index].index(),
                    &mut queue,
                );
            } else {
                let name = object_names.get(bald_macho_ids::InputSymbolId::from_indices_unchecked(
                    object_index,
                    symbol_index,
                ));
                if let Some(Def::Section { obj, sect, .. }) = globals.get(&name) {
                    reach(obj.index(), sect.index(), &mut queue);
                }
            }
        }
        for &(lsda_object, lsda_atom) in lsda.get(&(object_index, atom_index)).into_iter().flatten()
        {
            reach(lsda_object, lsda_atom, &mut queue);
        }
    }
    live
}

/// Each function atom's exception table, from its `__compact_unwind` record.
fn lsda_edges(objects: &[MachoObject<'static>]) -> FxHashMap<(usize, usize), Vec<(usize, usize)>> {
    let mut edges: FxHashMap<(usize, usize), Vec<(usize, usize)>> = FxHashMap::default();
    for (object_index, object) in objects.iter().enumerate() {
        for section in &object.sections {
            if section.sectname != "__compact_unwind" {
                continue;
            }
            let target = |field: i32| -> Option<usize> {
                let relocation = section.relocs.iter().find(|r| r.r_address == field)?;
                if relocation.is_extern() {
                    let index = relocation.symbolnum() as usize;
                    object
                        .symbols
                        .get(index)?
                        .is_defined_sect()
                        .then(|| object.sym_sect[index].index())
                } else {
                    InputSectionId::from_macho_ordinal(relocation.symbolnum())
                        .map(InputSectionId::index)
                }
            };
            for record in 0..(section.size / 32) as i32 {
                if let (Some(function), Some(lsda)) =
                    (target(record * 32), target(record * 32 + 24))
                {
                    edges
                        .entry((object_index, function))
                        .or_default()
                        .push((object_index, lsda));
                }
            }
        }
    }
    edges
}
