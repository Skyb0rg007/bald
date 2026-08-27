use rustc_hash::FxHashSet;

use bald_input_types::{DsoId, GlobalId};
use bald_resolve_types::Resolution;

use crate::selection::{loaded_closure, retained_direct};

pub(super) struct LoaderScope {
    pub retained_dsos: Vec<DsoId>,
    pub participating_naked: Vec<GlobalId>,
}

pub(super) fn build(
    dsos: &[bald_dynamic::SharedObject],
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
                            reference.kind != bald_dynamic::DsoRefKind::Needed
                                && reference.name == name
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
