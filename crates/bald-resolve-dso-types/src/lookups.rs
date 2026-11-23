//! Keep DSO nomination slots in definition/reference order without a temporary
//! name table when one worker performs all the lookups.
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::GlobalId;
use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) fn collect(
    dsos: &[SharedObject<'_>],
    needed: &[SharedObject<'_>],
    // A name, with its cached confirmation hash when it is a definition.
    (keys, lookup): (&bald_input_name::NameHashKeys, impl Fn(&[u8], Option<u64>) -> Option<GlobalId> + Sync),
    native: impl Fn(GlobalId) -> bool + Sync,
    defaults: Option<&rustc_hash::FxHashMap<Vec<u8>, GlobalId>>,
) -> (Vec<Option<GlobalId>>, bool) {
    if rayon::current_num_threads() == 1 {
        let capacity = dsos.iter().chain(needed).map(|library| library.defs.len() + library.refs.len()).sum();
        let mut found = Vec::with_capacity(capacity);
        let mut regular = false;
        for library in dsos.iter().chain(needed) {
            let confirms = library.defs.confirms(keys);
            for (at, &name) in library.defs.keys().enumerate() {
                let confirm = confirms.map(|hashes| hashes[at]);
                let id = defaults
                    .map_or_else(|| lookup(name, confirm), |defaults| definition(library, name, &lookup, defaults));
                regular = regular || id.is_some_and(&native);
                found.push(id);
            }
            for reference in &library.refs {
                if reference.kind != DsoRefKind::Needed {
                    let id = lookup(reference.name, None);
                    regular = regular || id.is_some_and(&native);
                    found.push(id);
                }
            }
        }
        (found, regular)
    } else if let Some(defaults) = defaults {
        let regular = AtomicBool::new(false);
        let found = dsos
            .par_iter()
            .chain(needed.par_iter())
            .flat_map_iter(|library| {
                library.defs.keys().map(|name| definition(library, name, &lookup, defaults)).chain(
                    library
                        .refs
                        .iter()
                        .filter(|reference| reference.kind != DsoRefKind::Needed)
                        .map(|reference| lookup(reference.name, None)),
                )
            })
            .map(|id| {
                if id.is_some_and(&native) {
                    regular.store(true, Ordering::Relaxed);
                }
                id
            })
            .collect();
        (found, regular.into_inner())
    } else {
        let regular = AtomicBool::new(false);
        let found = bald_dynamic::export_candidates((dsos, needed), keys)
            .par_iter()
            .map(|&(name, confirm)| {
                let id = lookup(name, confirm);
                if id.is_some_and(&native) {
                    regular.store(true, Ordering::Relaxed);
                }
                id
            })
            .collect();
        (found, regular.into_inner())
    }
}

// BFD enters a DSO's default as the plain key, while a nondefault uses
// the single-@ key. An executable's default can override either spelling.
fn definition(
    library: &SharedObject<'_>,
    name: &[u8],
    lookup: &impl Fn(&[u8], Option<u64>) -> Option<GlobalId>,
    defaults: &rustc_hash::FxHashMap<Vec<u8>, GlobalId>,
) -> Option<GlobalId> {
    let Some(at) = name.iter().position(|&byte| byte == b'@') else { return lookup(name, None) };
    let symbol = library.defs.get(name)?;
    if library.defs.get(&name[..at]).is_some_and(|default| default.version == symbol.version) {
        return None;
    }
    lookup(name, None).or_else(|| defaults.get(name).copied())
}

#[cfg(test)]
mod tests;
