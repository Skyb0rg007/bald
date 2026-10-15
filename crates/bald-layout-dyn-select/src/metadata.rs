use rustc_hash::FxHashMap;

use bald_elf_types::STT_NOTYPE;
use bald_input_types::{DsoId, GlobalId};
use bald_resolve_types::{Definition, DynamicSource, Global, Resolution};

use crate::EffectiveDynamic;

pub(super) fn effective_dynamic(
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    import_order: &[GlobalId],
    naked_dynamic_imports: &[GlobalId],
    (retained_dsos, lld): (&[DsoId], bool),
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
        let selected = selected_metadata(dsos, global, retained_dsos, lld);
        if selected != original {
            effective.insert(global_index, selected);
        }
    }
    effective
}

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
    // Nothing defines it: GNU ld types the import as a kept library's own
    // reference does, LLD as the link's objects do.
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
