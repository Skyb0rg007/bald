use crate::EffectiveDynamic;
use bald_elf_types::STT_NOTYPE;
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
        let mut selected = selected_metadata(dsos, global, retained_dsos, options.lld);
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
fn selected_metadata(
    dsos: &[bald_dynamic::SharedObject],
    global: &Global,
    retained_dsos: &[DsoId],
    lld: bool,
) -> EffectiveDynamic {
    // COMMON displacement already chose an eligible provider; keep it if retained.
    if !lld
        && let Definition::Dynamic { source, .. } = global.def
        && source.dso().is_some_and(|id| retained_dsos.contains(&id))
    {
        return original_metadata(global);
    }
    let definition = retained_dsos.iter().find_map(|&index| {
        dsos[index.index()]
            .defs
            .get(global.name)
            .map(|symbol| (index, *symbol))
    });
    if let Some((dso, symbol)) = definition {
        return EffectiveDynamic {
            source: DynamicSource::provider(dso),
            sym_type: symbol.import_type(),
            size: symbol.size,
        };
    }
    let sym_type = (retained_dsos.iter())
        .filter(|_| !lld)
        .find_map(|&index| {
            dsos[index.index()].refs.iter().find_map(|reference| {
                (reference.kind != bald_dynamic::DsoRefKind::Needed
                    && reference.name == global.name)
                    .then_some(reference.sym_type)
                    .filter(|sym_type| *sym_type != STT_NOTYPE)
            })
        })
        .unwrap_or_else(|| global.unresolved_type());
    EffectiveDynamic {
        source: DynamicSource::UNRESOLVED,
        sym_type,
        size: 0,
    }
}
