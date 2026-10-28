use crate::graph::Definitions;
use bald_macho_ids::{AtomId, InputSymbolId};
use bald_macho_input::{MachoObject, MachoSection};
use bald_macho_names::{NameTable, ObjectNames};
use bald_macho_types::{
    N_NO_DEAD_STRIP, REFERENCED_DYNAMICALLY, S_ATTR_LIVE_SUPPORT, S_ATTR_NO_DEAD_STRIP,
    S_MOD_INIT_FUNC_POINTERS, S_MOD_TERM_FUNC_POINTERS,
};

pub type ExportFilter<'a> = dyn Fn(&[u8]) -> bool + Sync + 'a;

/// Which public definitions root the image, filtered during the symbol scan.
#[derive(Clone, Copy)]
pub struct Globals<'a> {
    pub all: bool,
    pub exported: Option<&'a ExportFilter<'a>>,
}

pub(crate) fn collect(
    objects: &[MachoObject],
    candidates: &[&[u8]],
    globals: Globals<'_>,
    definitions: &Definitions,
    names: &NameTable,
    object_names: &ObjectNames,
) -> (Vec<AtomId>, Vec<bald_macho_names::NameId>, bool) {
    use rayon::prelude::*;
    // Each object's roots depend on it alone; keep object order.
    let per_object: Vec<(Vec<AtomId>, Vec<bald_macho_names::NameId>, bool)> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            let mut roots = Vec::new();
            // 0: unnamed, 1: only losing weak definitions, 2: another definition.
            let mut ownership = vec![0u8; object.sections.len()];
            let mut commons = Vec::new();
            let mut private_common = false;
            for (symbol_index, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_stab() {
                    continue;
                }
                if !symbol.is_defined_sect() {
                    private_common |= symbol.is_common() && symbol.is_private_ext();
                    if symbol.is_common()
                        && (symbol.n_desc & N_NO_DEAD_STRIP != 0
                            || (!symbol.is_private_ext()
                                && (globals.all
                                    || globals.exported.is_some_and(|exported| {
                                        exported(object.sym_name(symbol))
                                    }))))
                    {
                        commons.push(object_names.get(InputSymbolId::from_indices_unchecked(
                            object_index,
                            symbol_index,
                        )));
                    }
                    continue;
                }
                let section = object.sym_sect[symbol_index];
                let atom = AtomId::from_indices_unchecked(object_index, section.index());
                if let Some(owner) = ownership.get_mut(section.index()) {
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
                    let losing = symbol.is_ext()
                        && symbol.is_weak_def()
                        && definitions
                            .get(name.index())
                            .is_some_and(|selected| !selected.contains(&atom));
                    if losing {
                        *owner = (*owner).max(1);
                    } else if symbol.is_ext() || !object.sym_name(symbol).starts_with(b"l") {
                        *owner = 2;
                    }
                }
                // ld64 and ld64.lld keep a global marked referenced
                // dynamically as they keep a no_dead_strip one.
                let pinned = symbol.n_desc & N_NO_DEAD_STRIP != 0
                    || (symbol.is_ext() && symbol.n_desc & REFERENCED_DYNAMICALLY != 0);
                let exported = symbol.is_ext()
                    && !symbol.is_private_ext()
                    && (globals.all
                        || globals.exported.is_some_and(|p| p(object.sym_name(symbol))));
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
            roots.extend(
                object
                    .sections
                    .iter()
                    .enumerate()
                    .filter(|(index, section)| ownership[*index] != 1 && is_root(section))
                    .map(|(section, _)| AtomId::from_indices_unchecked(object_index, section)),
            );
            (roots, commons, private_common)
        })
        .collect();
    let (mut roots, mut commons) = (Vec::new(), Vec::new());
    let mut private_common = false;
    for (atoms, names, private) in per_object {
        private_common |= private;
        roots.extend(atoms);
        commons.extend(names);
    }
    for candidate in candidates {
        if let Some(name) = names.find(candidate)
            && let Some(atoms) = definitions.get(name.index())
        {
            roots.extend_from_slice(atoms);
        }
    }
    (roots, commons, private_common)
}

/// The atoms of `live_support` sections, which no root list names: each
/// lives only if it refers to something live.
pub(crate) fn live_support(objects: &[MachoObject]) -> Vec<AtomId> {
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
    // dyld finds initializer/terminator arrays by type, regardless of name.
    if matches!(
        section.sect_type(),
        S_MOD_INIT_FUNC_POINTERS | S_MOD_TERM_FUNC_POINTERS
    ) {
        return true;
    }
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
            | "__compact_unwind"
            | "__eh_frame"
    )
}
