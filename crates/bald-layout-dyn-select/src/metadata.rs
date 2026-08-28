use rustc_hash::FxHashMap;

use bald_elf::STT_NOTYPE;
use bald_input_types::{DsoId, GlobalId};
use bald_resolve_types::{Definition, Resolution};

use crate::EffectiveDynamic;

pub(super) fn effective_dynamic(
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
    retained_dsos: &[DsoId],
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
        let selected = selected_metadata(dsos, global, retained_dsos);
        if selected != original {
            effective.insert(global_index, selected);
        }
    }
    effective
}

fn original_metadata(global: &bald_resolve_types::Global) -> EffectiveDynamic {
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
            source: bald_resolve_types::DynamicSource::UNRESOLVED,
            sym_type: global.unresolved_type(),
            size: 0,
        },
        _ => unreachable!(),
    }
}

fn selected_metadata(
    dsos: &[bald_dynamic::SharedObject],
    global: &bald_resolve_types::Global,
    retained_dsos: &[DsoId],
) -> EffectiveDynamic {
    let definition = retained_dsos.iter().find_map(|&index| {
        dsos[index.index()]
            .defs
            .get(global.name)
            .map(|symbol| (index, *symbol))
    });
    if let Some((dso, symbol)) = definition {
        return EffectiveDynamic {
            source: bald_resolve_types::DynamicSource::provider(dso),
            sym_type: symbol.import_type(),
            size: symbol.size,
        };
    }
    let sym_type = retained_dsos
        .iter()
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
        source: bald_resolve_types::DynamicSource::UNRESOLVED,
        sym_type,
        size: 0,
    }
}
