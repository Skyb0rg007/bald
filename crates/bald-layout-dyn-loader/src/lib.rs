//! Which shared libraries a dynamic link keeps and the loader reaches.
use std::collections::VecDeque;

use rustc_hash::{FxHashMap, FxHashSet};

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
        naked_dynamic_imports.iter().copied().filter(|id| {
            let global = &resolution.globals[id.index()];
            global.strong_ref() != Some(bald_resolve_types::StrongReference::Forced)
                || !matches!(global.def, bald_resolve_types::Definition::Dynamic { source, .. } if source.dso().is_some())
                || defined_by(dsos, &retained_dsos, global.name())
        }).collect()
    } else if naked_dynamic_imports.is_empty() {
        Vec::new()
    } else {
        let loaded_dsos = loaded_closure(dsos, &retained_dsos, identities);
        naked_dynamic_imports
            .iter()
            .copied()
            .filter(|&global_index| {
                let name = resolution.globals[global_index.index()].name();
                loaded_dsos.iter().any(|loaded| {
                    let dso = &dsos[loaded.index()];
                    dso.defs.contains_key(name)
                        || dso
                            .refs
                            .iter()
                            .any(|reference| reference.kind != DsoRefKind::Needed && reference.name == name)
                })
            })
            .collect()
    };
    LoaderScope { retained_dsos, participating_naked }
}

/// Some DSO in `providers` defines `name`.
pub fn defined_by<'a>(dsos: &[SharedObject], providers: impl IntoIterator<Item = &'a DsoId>, name: &[u8]) -> bool {
    providers.into_iter().any(|provider| dsos[provider.index()].defs.contains_key(name))
}

/// The first DSO of each identity that the link uses.
pub(crate) fn retained_direct(dsos: &[SharedObject], used_dsos: &FxHashSet<DsoId>, identities: &[DsoId]) -> Vec<DsoId> {
    let mut retained: Vec<DsoId> = Vec::new();
    for index in 0..dsos.len() {
        let identity = identities[index];
        let dso = DsoId::from_usize_unchecked(index);
        if used_dsos.contains(&dso) && !retained.iter().any(|prior| identities[prior.index()] == identity) {
            retained.push(dso);
        }
    }
    retained
}

/// The DSOs the loader maps from `retained`, following `DT_NEEDED`.
pub fn loaded_closure(dsos: &[SharedObject], retained: &[DsoId], identities: &[DsoId]) -> Vec<DsoId> {
    if retained.is_empty() {
        return Vec::new();
    }
    if dsos.len() > 32 {
        indexed_closure(dsos, retained, identities)
    } else {
        closure_impl::<false>(dsos, retained, identities)
    }
}

#[inline(never)]
fn indexed_closure(dsos: &[SharedObject], retained: &[DsoId], identities: &[DsoId]) -> Vec<DsoId> {
    closure_impl::<true>(dsos, retained, identities)
}

// Inline the specialization into its entry point, leaving all indexing state
// out of the small-input traversal.
#[inline(always)]
fn closure_impl<const INDEXED: bool>(dsos: &[SharedObject], retained: &[DsoId], identities: &[DsoId]) -> Vec<DsoId> {
    let mut by_soname = None;
    let mut scanned = 0usize;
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
            let provider = if INDEXED && dsos[0].soname.as_slice() == reference.name {
                // Repeated first-provider hits are already constant time.
                Some(0)
            } else {
                if INDEXED && by_soname.is_none() && scanned >= dsos.len().saturating_mul(2) {
                    by_soname = Some(soname_index(dsos));
                }
                if INDEXED && let Some(names) = &by_soname {
                    names.get(reference.name).copied()
                } else {
                    let from = usize::from(INDEXED);
                    let provider =
                        dsos[from..].iter().position(|dso| dso.soname.as_slice() == reference.name).map(|at| at + from);
                    if INDEXED {
                        scanned = scanned.saturating_add(provider.map_or(dsos.len(), |at| at + 1));
                    }
                    provider
                }
            };
            if let Some(provider) = provider {
                pending.push_back(DsoId::from_usize_unchecked(provider));
            }
        }
    }
    loaded
}

#[inline(never)]
fn soname_index<'a>(dsos: &'a [SharedObject<'_>]) -> FxHashMap<&'a [u8], usize> {
    let mut names = FxHashMap::with_capacity_and_hasher(dsos.len(), Default::default());
    for (index, dso) in dsos.iter().enumerate() {
        // SONAMEs can repeat: the first input is the provider, independently
        // of the identity deduplication applied by the traversal.
        names.entry(dso.soname.as_slice()).or_insert(index);
    }
    names
}

#[cfg(test)]
mod tests;

/// A GNU shared-output -u root is not an import without a retained referrer.
/// Defer this existing regular-input proof until the DSO rollback is known.
pub fn retain_referenced_roots(
    dsos: &[SharedObject],
    resolution: &Resolution,
    identities: &[DsoId],
    retained: &[DsoId],
    imports: &mut Vec<GlobalId>,
) {
    let forced: FxHashSet<_> = imports.iter().copied().filter(|id| {
        let global = &resolution.globals[id.index()];
        global.strong_ref() == Some(bald_resolve_types::StrongReference::Forced)
            && !matches!(global.def, bald_resolve_types::Definition::Dynamic { source, .. } if source.dso().is_some())
    }).collect();
    if forced.is_empty() {
        return;
    }
    let regular: FxHashSet<_> = resolution
        .file_globals
        .iter()
        .flat_map(|globals| globals.iter())
        .copied()
        .filter(|id| forced.contains(id))
        .collect();
    let loaded = loaded_closure(dsos, retained, identities);
    let references: FxHashSet<_> = loaded
        .iter()
        .flat_map(|id| &dsos[id.index()].refs)
        .filter(|reference| reference.kind != DsoRefKind::Needed)
        .map(|reference| reference.name)
        .collect();
    imports.retain(|id| {
        !forced.contains(id) || regular.contains(id) || references.contains(resolution.globals[id.index()].name())
    });
}
