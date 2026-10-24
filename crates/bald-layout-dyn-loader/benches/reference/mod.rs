use bald_dynamic::{DsoRefKind, SharedObject};
use bald_input_types::DsoId;
use rustc_hash::FxHashSet;
use std::collections::VecDeque;

#[inline(never)]
pub fn loaded_closure(
    dsos: &[SharedObject],
    retained: &[DsoId],
    identities: &[DsoId],
) -> Vec<DsoId> {
    std::hint::black_box(retained.len());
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
