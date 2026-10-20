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
    let selection = bald_layout_dyn_select::select_dynamic_inputs(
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
    )?;
    let mut bound = Vec::new();
    for (index, global) in resolution.globals.iter_mut().enumerate() {
        if global.visibility != 0 || !matches!(global.def, Definition::Common { .. }) {
            continue;
        }
        for (provider, dso) in dsos.iter().enumerate() {
            if dso.as_needed
                && !selection
                    .used_dsos
                    .contains(&DsoId::from_usize_unchecked(provider))
            {
                continue;
            }
            if let Some(symbol) = dso.defs.get(global.name)
                && dso.displaces_common(symbol)
            {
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
                bound.push(index);
                break;
            }
        }
    }
    resolution.strong_dynamic_references.extend(bound);
    Ok(())
}
