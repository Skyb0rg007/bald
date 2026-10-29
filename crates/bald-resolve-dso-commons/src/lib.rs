//! Shared definitions can bind or enlarge regular COMMON storage.
use bald_dso_selection_policy::order::InputOrder;
use bald_dynamic::SharedObject;
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_layout_dyn_select::{ImportFlags, SelectionOptions, UnresolvedPolicy};
use bald_resolve_types::{Definition, DynamicSource, PositionalHistory, RANK_UNDEF, Resolution};

mod replay;

pub struct CommonInputs<'a> {
    pub file_positions: &'a [usize],
    pub dso_positions: &'a [usize],
    pub discarded: &'a [Option<Vec<bool>>],
}

pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    input: CommonInputs<'_>,
    lld: bool,
) -> anyhow::Result<()> {
    if lld {
        // LLD only grows regular COMMON storage, including for dropped DSOs.
        // Stream those updates without allocating the GNU binding candidates.
        for global in &mut resolution.globals {
            if let Definition::Common { size, .. } = &mut global.def {
                for dso in dsos {
                    if let Some(symbol) = dso.defs.get(global.name) {
                        *size = (*size).max(symbol.size);
                    }
                }
            }
        }
        return Ok(());
    }
    let mut candidates = Vec::new();
    for (index, global) in resolution.globals.iter().enumerate() {
        if global.visibility == 0 && matches!(global.def, Definition::Common { .. }) {
            for (provider, dso) in dsos.iter().enumerate() {
                if dso.defs.get(global.name).is_some_and(|symbol| {
                    dso.enlarges_common(symbol)
                        || symbol.weak
                            && !matches!(
                                symbol.sym_type,
                                bald_elf_types::STT_FUNC | bald_elf_types::STT_GNU_IFUNC
                            )
                }) {
                    candidates.push((index, provider));
                }
            }
        }
    }
    // DSO selection is only needed when an eligible provider is as-needed.
    let selection = if !candidates.is_empty() && dsos.iter().any(|dso| dso.as_needed) {
        Some(bald_layout_dyn_select::select_dynamic_inputs(
            files,
            dsos,
            resolution,
            SelectionOptions {
                undefined_glob: &[],
                require_defined: &[],
                gc_sections: false,
                order: InputOrder {
                    positional: true,
                    file_positions: input.file_positions,
                    dso_positions: input.dso_positions,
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
    let mut bound: Vec<(usize, usize, Definition)> = Vec::new();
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
        let dso = &dsos[provider];
        let symbol = &dso.defs[global.name];
        if !dso.displaces_common(symbol) {
            if dso.enlarges_common(symbol)
                && let Definition::Common { size, align } = &mut global.def
            {
                *size = (*size).max(symbol.size);
                *align = (*align).max(dso.copy_alignment(symbol));
            }
            // An early weak/NOBITS provider is still a dynamic definition
            // when COMMON arrives. Let replay distinguish it from a late one.
            if let Some(previous) = bound.last_mut().filter(|entry| entry.0 == index) {
                previous.2 = global.def;
            } else {
                bound.push((index, provider, global.def));
            }
            continue;
        }
        if bound.last().is_none_or(|entry| entry.0 != index) {
            bound.push((index, provider, global.def));
        }
        let index = GlobalId::from_usize_unchecked(index);
        resolution
            .positional_history
            .push(PositionalHistory::CommonDefinition {
                global: index,
                copy_alignment: 0,
            });
        global.def = Definition::Dynamic {
            source: DynamicSource::provider(DsoId::from_usize_unchecked(provider)),
            // A sized NOTYPE provider displaced an OBJECT common. Preserve
            // the consumer's data type so its copy remains a data reference.
            sym_type: if symbol.sym_type == bald_elf_types::STT_NOTYPE {
                bald_elf_types::STT_OBJECT
            } else {
                symbol.import_type()
            },
            size: replay::import_size(global.def, symbol.size, true),
            weak: false,
        };
        global.rank = RANK_UNDEF;
        resolution.strong_dynamic_references.push(index);
    }
    replay::restore(resolution, files, dsos, selection.as_ref(), &input, &bound);
    Ok(())
}
