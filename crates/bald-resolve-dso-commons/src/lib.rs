//! GNU binding of regular COMMON symbols to initialized shared data.
use bald_dynamic::SharedObject;
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_layout_dyn_select::{ImportFlags, InputOrder, SelectionOptions, UnresolvedPolicy};
use bald_resolve_types::{Definition, DynamicSource, PositionalHistory, RANK_UNDEF, Resolution};

pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    (file_positions, dso_positions): (&[usize], &[usize]),
) -> anyhow::Result<()> {
    let mut candidates = Vec::new();
    for (index, global) in resolution.globals.iter().enumerate() {
        if global.visibility == 0 && matches!(global.def, Definition::Common { .. }) {
            for (provider, dso) in dsos.iter().enumerate() {
                if dso
                    .defs
                    .get(global.name)
                    .is_some_and(|symbol| dso.displaces_common(symbol))
                {
                    candidates.push((index, provider));
                }
            }
        }
    }
    // DSO selection is only needed when an eligible provider is as-needed.
    let selection = if candidates
        .iter()
        .any(|&(_, provider)| dsos[provider].as_needed)
    {
        Some(bald_layout_dyn_select::select_dynamic_inputs(
            files,
            dsos,
            resolution,
            SelectionOptions {
                order: InputOrder {
                    positional: true,
                    file_positions,
                    dso_positions,
                },
                unresolved: UnresolvedPolicy {
                    shared: true,
                    no_undefined: false,
                    unresolved: bald_args_elf::Unresolved::IgnoreAll,
                    allow_shlib_undefined: true,
                },
                lld: false,
            },
            &ImportFlags::default(),
            &[],
            &resolution.strong_dynamic_references,
        )?)
    } else {
        None
    };
    for (index, provider) in candidates {
        let global = &mut resolution.globals[index];
        if !matches!(global.def, Definition::Common { .. })
            || selection.as_ref().is_some_and(|selection| {
                dsos[provider].as_needed
                    && !selection
                        .used_dsos
                        .contains(&DsoId::from_usize_unchecked(provider))
            })
        {
            continue;
        }
        let symbol = &dsos[provider].defs[global.name];
        let index = GlobalId::from_usize_unchecked(index);
        resolution
            .positional_history
            .push(PositionalHistory::CommonDefinition { global: index });
        global.def = Definition::Dynamic {
            source: DynamicSource::provider(DsoId::from_usize_unchecked(provider)),
            sym_type: symbol.import_type(),
            size: symbol.size,
            weak: false,
        };
        global.rank = RANK_UNDEF;
        resolution.strong_dynamic_references.push(index);
    }
    Ok(())
}
