use crate::EffectiveDynamic;
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_resolve_types::{Definition, DynamicSource, Global, Resolution};
use rustc_hash::FxHashMap;
pub(super) fn effective_dynamic(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
    retained_dsos: &[DsoId],
    options: crate::SelectionOptions<'_>,
) -> FxHashMap<GlobalId, EffectiveDynamic> {
    use rayon::prelude::*;
    // Each import's metadata is its own; judge them in parallel and insert in
    // import order, so the map is built as a walk would build it.
    let mut first = rustc_hash::FxHashSet::default();
    let imports: Vec<GlobalId> =
        import_order.iter().chain(naked_dynamic_imports).copied().filter(|&global| first.insert(global)).collect();
    let judged: Vec<Option<EffectiveDynamic>> = (imports.par_iter())
        .with_min_len(256)
        .map(|&global_index| {
            let global = &resolution.globals[global_index.index()];
            if !matches!(global.def, Definition::Dynamic { .. } | Definition::WeakUndef | Definition::DeferredUndef) {
                return None;
            }
            let original = original_metadata(global);
            // LLD binds a weak reference once: one whose library was dropped
            // stays undefined rather than bind a later library's definition.
            let demoted = options.lld
                && matches!(global.def, Definition::WeakUndef)
                && resolution.discarded_dynamic_sizes.contains_key(&global_index);
            let (source, sym_type, size) = if demoted {
                (DynamicSource::UNRESOLVED, global.unresolved_type(), 0)
            } else {
                bald_dso_selection_policy::selected_metadata(dsos, global, retained_dsos, options.lld)
            };
            let mut selected = EffectiveDynamic { source, sym_type, size };
            if options.lld && selected.source.dso().is_none() {
                selected.sym_type = bald_layout_dyn_common::undefined::lld_type(
                    files,
                    dsos,
                    resolution,
                    global_index,
                    options.order.file_positions,
                    options.order.dso_positions,
                );
            }
            (selected != original).then_some(selected)
        })
        .collect();
    let mut effective = FxHashMap::default();
    for (global_index, selected) in imports.into_iter().zip(judged) {
        if let Some(selected) = selected {
            effective.insert(global_index, selected);
        }
    }
    effective
}
#[expect(clippy::wildcard_enum_match_arm)]
fn original_metadata(global: &Global) -> EffectiveDynamic {
    match global.def {
        Definition::Dynamic { source, sym_type, size, .. } => EffectiveDynamic { source, sym_type, size },
        Definition::WeakUndef | Definition::DeferredUndef => {
            EffectiveDynamic { source: DynamicSource::UNRESOLVED, sym_type: global.unresolved_type(), size: 0 }
        }
        _ => unreachable!(),
    }
}
