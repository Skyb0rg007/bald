//! Which of a patch's changed objects' atoms are live, as the full link
//! found them, and the keys that match an atom to its recorded self.

pub mod imports;
pub mod match_atoms;
pub mod placement;
pub mod weak;

use bald_macho_core::Def;
use bald_macho_ids::InputSectionId;
use bald_macho_incr_state::{StateView, key};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_types::ARM64_RELOC_ADDEND;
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
/// section and contents, else (zerofill) its rank among that section's
/// atoms.
pub fn atom_key(object: &MachoObject, atom: usize, rank: usize, symbols: &[usize]) -> u64 {
    let section = &object.sections[atom];
    // The assembler's temporary labels (`ltmp3`, `Lfunc_end2`) are
    // renumbered by any edit before them, so they name nothing.
    let named = (symbols.iter())
        .map(|&index| &object.symbols[index])
        .find(|symbol| {
            symbol.n_value == section.addr
                && !object.sym_name(symbol).starts_with(b"l")
                && !object.sym_name(symbol).starts_with(b"L")
        });
    if let Some(symbol) = named {
        return key(object.sym_name(symbol));
    }
    // Else its contents, which an edit elsewhere leaves alone, as it does
    // not the atom's rank; identical atoms may share one old slot or another.
    let bytes = object.section_bytes(section);
    if bytes.is_empty() {
        return key(format!("#{},{}#{rank}", section.segname, section.sectname).as_bytes());
    }
    let prefix = format!("#{},{}#", section.segname, section.sectname);
    let mut contents = Vec::with_capacity(prefix.len() + bytes.len());
    contents.extend_from_slice(prefix.as_bytes());
    contents.extend_from_slice(bytes);
    key(&contents)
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
#[expect(clippy::too_many_arguments)]
pub fn live_atoms(
    objects: &[MachoObject<'static>],
    globals: &FxHashMap<NameId, Def>,
    object_names: &ObjectNames,
    symbols_by_atom: &[Vec<Vec<usize>>],
    keys: &[Vec<u64>],
    dropped: &FxHashSet<(usize, usize)>,
    holds: &(dyn Fn(NameId) -> bool + Sync),
    state: &StateView<'_>,
    old: &[usize],
    dead_strip: bool,
) -> Vec<Vec<bool>> {
    // Weak copies that lost resolution are never placed.
    let mut live: Vec<Vec<bool>> = (objects.iter().enumerate())
        .map(|(object_index, object)| {
            (0..object.sections.len())
                .map(|atom| !dead_strip && !dropped.contains(&(object_index, atom)))
                .collect()
        })
        .collect();
    if !dead_strip {
        return live;
    }
    use rayon::prelude::*;
    // Roots, per object: atoms that were live before or define a name the
    // image holds.
    let mut queues: Vec<Vec<usize>> = (objects.par_iter().enumerate())
        .zip(live.par_iter_mut())
        .map(|((object_index, object), live)| {
            let old_keys: FxHashSet<u64> = state
                .atoms(old[object_index])
                .map(|atom| atom.key)
                .collect();
            let mut queue = Vec::new();
            for atom_index in 0..object.sections.len() {
                let symbols = &symbols_by_atom[object_index][atom_index];
                // `holds(name)`: the image holds the name, so the atom stays.
                let defines_held_name = (symbols.iter()).any(|&index| {
                    object.symbols[index].is_ext()
                        && holds(object_names.get(
                            bald_macho_ids::InputSymbolId::from_indices_unchecked(
                                object_index,
                                index,
                            ),
                        ))
                });
                if (defines_held_name || old_keys.contains(&keys[object_index][atom_index]))
                    && !dropped.contains(&(object_index, atom_index))
                {
                    live[atom_index] = true;
                    queue.push(atom_index);
                }
            }
            queue
        })
        .collect();
    let lsda: Vec<FxHashMap<usize, Vec<usize>>> = objects.par_iter().map(lsda_edges).collect();
    // Each object's walk runs on its own; what it reaches in other objects
    // seeds their next walk, until nothing new is reached.
    loop {
        let reached: Vec<Vec<(usize, usize)>> = (objects.par_iter().enumerate())
            .zip(live.par_iter_mut().zip(queues.par_iter_mut()))
            .map(|((object_index, object), (live, queue))| {
                let mut elsewhere = Vec::new();
                let reach = |atom_index: usize, live: &mut Vec<bool>, queue: &mut Vec<usize>| {
                    if let Some(flag) = live.get_mut(atom_index)
                        && !*flag
                        && !dropped.contains(&(object_index, atom_index))
                    {
                        *flag = true;
                        queue.push(atom_index);
                    }
                };
                while let Some(atom_index) = queue.pop() {
                    for relocation in &object.sections[atom_index].relocs {
                        if relocation.r_type() == ARM64_RELOC_ADDEND {
                            continue;
                        }
                        if !relocation.is_extern() {
                            if let Some(target) =
                                InputSectionId::from_macho_ordinal(relocation.symbolnum())
                            {
                                reach(target.index(), live, queue);
                            }
                            continue;
                        }
                        let symbol_index = relocation.symbolnum() as usize;
                        let Some(symbol) = object.symbols.get(symbol_index) else {
                            continue;
                        };
                        // A weak copy reaches the copy resolution chose.
                        if symbol.is_defined_sect() && !(symbol.is_weak_def() && symbol.is_ext()) {
                            reach(object.sym_sect[symbol_index].index(), live, queue);
                            continue;
                        }
                        let name = object_names.get(
                            bald_macho_ids::InputSymbolId::from_indices_unchecked(
                                object_index,
                                symbol_index,
                            ),
                        );
                        if let Some(Def::Section { obj, sect, .. }) = globals.get(&name) {
                            if obj.index() == object_index {
                                reach(sect.index(), live, queue);
                            } else {
                                elsewhere.push((obj.index(), sect.index()));
                            }
                        }
                    }
                    for &lsda_atom in lsda[object_index].get(&atom_index).into_iter().flatten() {
                        reach(lsda_atom, live, queue);
                    }
                }
                elsewhere
            })
            .collect();
        let mut more = false;
        for (object_index, atom_index) in reached.into_iter().flatten() {
            if let Some(flag) = live
                .get_mut(object_index)
                .and_then(|atoms| atoms.get_mut(atom_index))
                && !*flag
                && !dropped.contains(&(object_index, atom_index))
            {
                *flag = true;
                queues[object_index].push(atom_index);
                more = true;
            }
        }
        if !more {
            return live;
        }
    }
}

/// Each function atom's exception tables, from its `__compact_unwind`
/// records.
fn lsda_edges(object: &MachoObject<'static>) -> FxHashMap<usize, Vec<usize>> {
    let mut edges: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
    for section in &object.sections {
        if section.sectname != "__compact_unwind" {
            continue;
        }
        let by_field: FxHashMap<i32, &bald_macho_types::RelocationInfo> = (section.relocs.iter())
            .rev()
            .map(|relocation| (relocation.r_address, relocation))
            .collect();
        let target = |field: i32| -> Option<usize> {
            let relocation = by_field.get(&field)?;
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
            if let (Some(function), Some(lsda)) = (target(record * 32), target(record * 32 + 24)) {
                edges.entry(function).or_default().push(lsda);
            }
        }
    }
    edges
}
