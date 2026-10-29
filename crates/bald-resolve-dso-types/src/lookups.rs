//! Keep DSO nomination slots in definition/reference order without a temporary
//! name table when one worker performs all the lookups.
use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::GlobalId;
use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, Ordering};

pub(super) fn collect(
    dsos: &[SharedObject<'_>],
    needed: &[SharedObject<'_>],
    lookup: impl Fn(&[u8]) -> Option<GlobalId> + Sync,
    native: impl Fn(GlobalId) -> bool + Sync,
) -> (Vec<Option<GlobalId>>, bool) {
    if rayon::current_num_threads() == 1 {
        let capacity = dsos
            .iter()
            .chain(needed)
            .map(|library| library.defs.len() + library.refs.len())
            .sum();
        let mut found = Vec::with_capacity(capacity);
        let mut regular = false;
        for library in dsos.iter().chain(needed) {
            for &name in library.defs.keys() {
                let id = lookup(name);
                regular = regular || id.is_some_and(&native);
                found.push(id);
            }
            for reference in &library.refs {
                if reference.kind != DsoRefKind::Needed {
                    let id = lookup(reference.name);
                    regular = regular || id.is_some_and(&native);
                    found.push(id);
                }
            }
        }
        (found, regular)
    } else {
        let regular = AtomicBool::new(false);
        let found = bald_dynamic::export_candidate_names(dsos, needed)
            .par_iter()
            .map(|name| {
                let id = lookup(name);
                if id.is_some_and(&native) {
                    regular.store(true, Ordering::Relaxed);
                }
                id
            })
            .collect();
        (found, regular.into_inner())
    }
}

#[cfg(test)]
mod tests;
