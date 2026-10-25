//! Which of a patch's changed objects' atoms are live, as the full link
//! found them, and the keys that match an atom to its recorded self.

use bald_symbol_pattern::bytes::BytePattern;
pub mod imports;
pub mod match_atoms;
pub mod placement;
pub mod weak;

use bald_macho_core::Def;
use bald_macho_ids::AtomId;
use bald_macho_incr_state::{StateView, key};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames};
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

/// Current Mach-O reachability, seeded with the image's retained atoms.
#[expect(clippy::too_many_arguments)]
pub fn live_atoms(
    objects: &[MachoObject<'static>],
    globals: &FxHashMap<NameId, Def>,
    names: &NameTable,
    object_names: &ObjectNames,
    symbols_by_atom: &[Vec<Vec<usize>>],
    keys: &[Vec<u64>],
    dropped: &FxHashSet<(usize, usize)>,
    holds: &(dyn Fn(NameId) -> bool + Sync),
    state: &StateView<'_>,
    old: &[usize],
    dead_strip: bool,
    keep_all_globals: bool,
    (exported, unexported): (Option<&[BytePattern]>, Option<&[BytePattern]>),
    weak: &FxHashSet<NameId>,
) -> Vec<Vec<bool>> {
    if !dead_strip {
        return objects
            .iter()
            .enumerate()
            .map(|(oi, object)| {
                (0..object.sections.len())
                    .map(|ai| !dropped.contains(&(oi, ai)))
                    .collect()
            })
            .collect();
    }
    let mut selected = vec![None; names.len()];
    for (&name, &definition) in globals {
        if let Def::Section { obj, sect, .. } = definition {
            selected[name.index()] = Some((AtomId::new(obj, sect), weak.contains(&name)));
        }
    }
    use rayon::prelude::*;
    let retained: Vec<Vec<AtomId>> = objects
        .par_iter()
        .enumerate()
        .map(|(oi, object)| {
            let mut roots = Vec::new();
            let old_keys: FxHashSet<u64> = state.atoms(old[oi]).map(|atom| atom.key).collect();
            for ai in 0..object.sections.len() {
                let held = symbols_by_atom[oi][ai].iter().any(|&si| {
                    let symbol = &object.symbols[si];
                    symbol.is_ext()
                        && (holds(object_names.get(
                            bald_macho_ids::InputSymbolId::from_indices_unchecked(oi, si),
                        )) || (!symbol.is_private_ext()
                            && (keep_all_globals || exported.is_some())
                            && exported.is_none_or(|p| {
                                bald_macho_core::matches_compiled_pattern(
                                    object.sym_name(symbol),
                                    p,
                                )
                            })
                            && unexported.is_none_or(|p| {
                                !bald_macho_core::matches_compiled_pattern(
                                    object.sym_name(symbol),
                                    p,
                                )
                            })))
                });
                if (held || old_keys.contains(&keys[oi][ai])) && !dropped.contains(&(oi, ai)) {
                    roots.push(AtomId::from_indices_unchecked(oi, ai));
                }
            }
            roots
        })
        .collect();
    let live = bald_macho_live::compute_selected(
        objects,
        names,
        object_names,
        selected,
        retained.into_iter().flatten().collect(),
        keep_all_globals && exported.is_none() && unexported.is_none(),
        |name| {
            matches!(globals.get(&name), Some(Def::Common { addr }) if *addr != 0)
                && std::str::from_utf8(names.get(name))
                    .ok()
                    .and_then(|name| state.global(name))
                    .is_some_and(|g| {
                        g.definer != u32::MAX
                            && g.flags
                                & (bald_macho_incr_state::GlobalState::ABSOLUTE
                                    | bald_macho_incr_state::GlobalState::COMMON)
                                == 0
                    })
        },
    );
    objects
        .iter()
        .enumerate()
        .map(|(oi, object)| {
            (0..object.sections.len())
                .map(|ai| live.sections[oi][ai] && !dropped.contains(&(oi, ai)))
                .collect()
        })
        .collect()
}
