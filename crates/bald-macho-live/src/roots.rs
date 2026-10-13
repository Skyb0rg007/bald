use crate::graph::Definitions;
use bald_macho_ids::{AtomId, InputSymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::{NameTable, ObjectNames};
use bald_macho_types::{N_NO_DEAD_STRIP, S_ATTR_LIVE_SUPPORT, S_ATTR_NO_DEAD_STRIP};

pub fn collect(
    objects: &[MachoObject],
    candidates: &[&[u8]],
    keep_all_globals: bool,
    definitions: &Definitions,
    names: &NameTable,
    object_names: &ObjectNames,
) -> Vec<AtomId> {
    use rayon::prelude::*;
    // Each object's roots depend on it alone; keep object order.
    let per_object: Vec<Vec<AtomId>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            let mut roots: Vec<AtomId> = object
                .sections
                .iter()
                .enumerate()
                .filter(|(_, section)| is_root(section))
                .map(|(section, _)| AtomId::from_indices_unchecked(object_index, section))
                .collect();
            for (symbol_index, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_stab() || !symbol.is_defined_sect() {
                    continue;
                }
                let pinned = symbol.n_desc & N_NO_DEAD_STRIP != 0;
                let exported = keep_all_globals && symbol.is_ext() && !symbol.is_private_ext();
                let section = object.sym_sect[symbol_index];
                if symbol.is_weak_def() && (exported || (pinned && symbol.is_ext())) {
                    // A public losing copy makes the chosen copy public too.
                    // Root that definition, even if it was private in its input.
                    // A keep annotation on a losing copy also keeps the winner.
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
                    // A strong override keeps its own retention policy.
                    let keep = exported || definitions.is_weak(name.index());
                    if keep && let Some(atoms) = definitions.get(name.index()) {
                        roots.extend_from_slice(atoms);
                    }
                }
                if ((pinned && !(symbol.is_ext() && symbol.is_weak_def()))
                    || (exported && !symbol.is_weak_def()))
                    && section.index() < object.sections.len()
                {
                    roots.push(AtomId::from_indices_unchecked(
                        object_index,
                        section.index(),
                    ));
                }
            }
            roots
        })
        .collect();
    let mut roots: Vec<AtomId> = per_object.into_iter().flatten().collect();
    for candidate in candidates {
        if let Some(name) = names.find(candidate)
            && let Some(atoms) = definitions.get(name.index())
        {
            roots.extend_from_slice(atoms);
        }
    }
    roots
}

/// The atoms of `live_support` sections, which no root list names: each
/// lives only if it refers to something live.
pub fn live_support(objects: &[MachoObject]) -> Vec<AtomId> {
    (objects.iter().enumerate())
        .flat_map(|(object_index, object)| {
            (object.sections.iter().enumerate())
                .filter(|(_, section)| {
                    section.flags & S_ATTR_LIVE_SUPPORT != 0 && !is_root(section)
                })
                .map(move |(section, _)| AtomId::from_indices_unchecked(object_index, section))
        })
        .collect()
}

fn is_root(section: &MachoSection) -> bool {
    if section.flags & S_ATTR_NO_DEAD_STRIP != 0 || section.segname == "__LD" {
        return true;
    }
    if section.sectname.starts_with("__objc_") {
        return true;
    }
    matches!(
        section.sectname.as_str(),
        "__mod_init_func"
            | "__mod_term_func"
            | "__init_offsets"
            | "__thread_vars"
            | "__thread_data"
            | "__thread_bss"
            | "__thread_ptrs"
            | "__compact_unwind"
            | "__eh_frame"
    )
}
