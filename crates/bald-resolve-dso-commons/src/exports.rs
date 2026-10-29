//! GNU ignores an incompatible shared definition read after a regular one.
use bald_dynamic::SharedObject;
use bald_elf_types::{STT_GNU_IFUNC, STT_NOTYPE, STT_OBJECT};
use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, RANK_UNDEF, Resolution};
use rayon::prelude::*;
use rustc_hash::FxHashMap;
fn incompatible(regular: u8, shared: u8) -> bool {
    (regular == STT_GNU_IFUNC) != (shared == STT_GNU_IFUNC)
        || (regular != STT_NOTYPE && shared != STT_NOTYPE && regular != shared)
}
pub fn prepare(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    needed: &[SharedObject<'_>],
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
    (lld, exports_all): (bool, bool),
    discarded: &[Option<Vec<bool>>],
) {
    if lld || exports_all || dsos.is_empty() {
        return;
    }
    let mut found: Vec<_> = bald_dynamic::export_candidate_names(dsos, needed)
        .par_iter()
        .map(|name| resolution.lookup_idx(name))
        .collect();
    let mut common_owners: Option<FxHashMap<GlobalId, usize>> = None;
    let mut history = super::history::NativeTypes::default();
    let native = super::history::Inputs {
        files,
        discarded,
        positions: file_positions,
        arrivals,
    };
    let mut cursor = 0;
    for (dso_index, dso) in dsos.iter().chain(needed).enumerate() {
        let at = super::replay::position(
            dso_positions.get(dso_index).copied().unwrap_or(usize::MAX),
            arrivals,
        );
        for symbol in dso.defs.values() {
            let slot = &mut found[cursor];
            cursor += 1;
            let Some(id) = *slot else { continue };
            let global = &resolution.globals[id.index()];
            if global.rank == RANK_UNDEF {
                continue;
            }
            let (kind, before) = match global.def {
                Definition::Section(reference) => (
                    files[reference.file.index()].symbols[reference.sym.index()].sym_type(),
                    super::replay::position(
                        file_positions
                            .get(reference.file.index())
                            .copied()
                            .unwrap_or(reference.file.index()),
                        arrivals,
                    ),
                ),
                Definition::Common { .. } if incompatible(STT_OBJECT, symbol.sym_type) => {
                    let owners = common_owners.get_or_insert_with(|| {
                        let mut owners: FxHashMap<GlobalId, usize> = FxHashMap::default();
                        for (index, file) in files.iter().enumerate() {
                            let at = super::replay::position(
                                file_positions.get(index).copied().unwrap_or(index),
                                arrivals,
                            );
                            for (symbol, &id) in file.symbols[file.first_global..]
                                .iter()
                                .zip(resolution.file_globals[index].iter())
                            {
                                if symbol.is_common() {
                                    owners
                                        .entry(id)
                                        .and_modify(|old| *old = (*old).min(at))
                                        .or_insert(at);
                                }
                            }
                        }
                        owners
                    });
                    (STT_OBJECT, owners.get(&id).copied().unwrap_or(usize::MAX))
                }
                Definition::Common { .. } | Definition::Absolute { .. } => {
                    if history
                        .before(resolution, &native, id, at)
                        .is_some_and(|kind| incompatible(kind, symbol.sym_type))
                    {
                        *slot = None;
                    }
                    continue;
                }
                Definition::LinkerDefined
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => continue,
            };
            let prior = if before < at && kind != STT_NOTYPE {
                Some(kind)
            } else {
                history
                    .before(resolution, &native, id, at)
                    .or((before < at).then_some(kind))
            };
            if prior.is_some_and(|kind| incompatible(kind, symbol.sym_type)) {
                *slot = None;
            }
        }
        cursor += dso
            .refs
            .iter()
            .filter(|reference| reference.kind != bald_dynamic::DsoRefKind::Needed)
            .count();
    }
    resolution.dso_name_globals = found;
}
