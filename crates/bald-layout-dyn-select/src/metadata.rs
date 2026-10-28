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
    let mut effective = FxHashMap::default();
    for &global_index in import_order.iter().chain(naked_dynamic_imports) {
        if effective.contains_key(&global_index) {
            continue;
        }
        let global = &resolution.globals[global_index.index()];
        if !matches!(
            global.def,
            Definition::Dynamic { .. } | Definition::WeakUndef | Definition::DeferredUndef
        ) {
            continue;
        }
        let original = original_metadata(global);
        let (source, sym_type, size) =
            bald_dso_selection_policy::selected_metadata(dsos, global, retained_dsos, options.lld);
        let mut selected = EffectiveDynamic {
            source,
            sym_type,
            size,
        };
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
        if selected != original {
            effective.insert(global_index, selected);
        }
    }
    effective
}
#[expect(clippy::wildcard_enum_match_arm)]
fn original_metadata(global: &Global) -> EffectiveDynamic {
    match global.def {
        Definition::Dynamic {
            source,
            sym_type,
            size,
            ..
        } => EffectiveDynamic {
            source,
            sym_type,
            size,
        },
        Definition::WeakUndef | Definition::DeferredUndef => EffectiveDynamic {
            source: DynamicSource::UNRESOLVED,
            sym_type: global.unresolved_type(),
            size: 0,
        },
        _ => unreachable!(),
    }
}
