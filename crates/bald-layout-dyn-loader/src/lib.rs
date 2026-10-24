//! Which shared libraries a dynamic link keeps and the loader reaches.
use std::collections::VecDeque;

use rustc_hash::FxHashSet;

use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::{DsoId, GlobalId};
use bald_resolve_types::Resolution;

/// The direct DSOs a link keeps, and the naked dynamic imports its loaded
/// DSO closure can see.
pub struct LoaderScope {
    pub retained_dsos: Vec<DsoId>,
    pub participating_naked: Vec<GlobalId>,
}

pub fn loader_scope(
    dsos: &[SharedObject],
    resolution: &Resolution,
    shared: bool,
    naked_dynamic_imports: &[GlobalId],
    used_dsos: &FxHashSet<DsoId>,
    identities: &[DsoId],
) -> LoaderScope {
    let retained_dsos = retained_direct(dsos, used_dsos, identities);
    let participating_naked = if shared {
        naked_dynamic_imports.to_vec()
    } else if naked_dynamic_imports.is_empty() {
        Vec::new()
    } else {
        let loaded_dsos = loaded_closure(dsos, &retained_dsos, identities);
        naked_dynamic_imports
            .iter()
            .copied()
            .filter(|&global_index| {
                let name = resolution.globals[global_index.index()].name;
                loaded_dsos.iter().any(|loaded| {
                    let dso = &dsos[loaded.index()];
                    dso.defs.contains_key(name)
                        || dso.refs.iter().any(|reference| {
                            reference.kind != DsoRefKind::Needed && reference.name == name
                        })
                })
            })
            .collect()
    };
    LoaderScope {
        retained_dsos,
        participating_naked,
    }
}

/// Some DSO in `providers` defines `name`.
pub fn defined_by<'a>(
    dsos: &[SharedObject],
    providers: impl IntoIterator<Item = &'a DsoId>,
    name: &[u8],
) -> bool {
    providers
        .into_iter()
        .any(|provider| dsos[provider.index()].defs.contains_key(name))
}

/// The first DSO of each identity that the link uses.
pub fn retained_direct(
    dsos: &[SharedObject],
    used_dsos: &FxHashSet<DsoId>,
    identities: &[DsoId],
) -> Vec<DsoId> {
    let mut retained: Vec<DsoId> = Vec::new();
    for index in 0..dsos.len() {
        let identity = identities[index];
        let dso = DsoId::from_usize_unchecked(index);
        if used_dsos.contains(&dso)
            && !retained
                .iter()
                .any(|prior| identities[prior.index()] == identity)
        {
            retained.push(dso);
        }
    }
    retained
}

/// The DSOs the loader maps from `retained`, following `DT_NEEDED`.
pub fn loaded_closure(
    dsos: &[SharedObject],
    retained: &[DsoId],
    identities: &[DsoId],
) -> Vec<DsoId> {
    let mut loaded_identities = FxHashSet::default();
    let mut loaded = Vec::new();
    let mut pending = VecDeque::from(retained.to_vec());
    while let Some(index) = pending.pop_front() {
        let identity = identities[index.index()];
        if !loaded_identities.insert(identity) {
            continue;
        }
        loaded.push(index);
        for reference in &dsos[index.index()].refs {
            if reference.kind != DsoRefKind::Needed {
                continue;
            }
            if let Some(provider) = dsos
                .iter()
                .position(|dso| dso.soname.as_slice() == reference.name)
            {
                pending.push_back(DsoId::from_usize_unchecked(provider));
            }
        }
    }
    loaded
}

#[cfg(test)]
mod tests;
