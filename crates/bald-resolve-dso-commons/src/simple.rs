//! A sole unconditional initialized provider has no competing load history.
use bald_dynamic::SharedObject;
use bald_elf_types::{STB_WEAK, STT_NOTYPE, STT_OBJECT};
use bald_input_types::{DsoId, FileRef, GlobalId};
use bald_resolve_types::{Definition, DynamicSource, PositionalHistory, RANK_UNDEF, Resolution};

/// Bind the history-free case directly, leaving contextual collisions to replay.
pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
) -> bool {
    let [provider] = dsos else { return false };
    if provider.as_needed || !resolution.positional_history.is_empty() {
        return false;
    }
    // A weak definition read after COMMON can lose without entering history.
    // Check the native inputs too before mutating any global.
    if files.iter().any(|file| {
        file.symbols[file.first_global..]
            .iter()
            .any(|symbol| !symbol.is_undef() && symbol.binding() == STB_WEAK)
    }) {
        return false;
    }
    let mut deferred = false;
    for (index, global) in resolution.globals.iter_mut().enumerate() {
        if !matches!(global.def, Definition::Common { .. }) {
            continue;
        }
        let Some(symbol) = provider.definition(global.name) else {
            continue;
        };
        if global.visibility() != 0 || symbol.size == 0 || !provider.displaces_common(symbol) {
            deferred = true;
            continue;
        }
        let id = GlobalId::from_usize_unchecked(index);
        global.def = Definition::Dynamic {
            source: DynamicSource::provider(DsoId::from_usize_unchecked(0)),
            sym_type: if symbol.sym_type == STT_NOTYPE {
                STT_OBJECT
            } else {
                symbol.import_type()
            },
            size: symbol.size,
            weak: false,
        };
        global.rank = RANK_UNDEF;
        resolution
            .positional_history
            .push(PositionalHistory::CommonDefinition {
                global: id,
                copy_alignment: 0,
            });
        resolution.strong_dynamic_references.push(id);
    }
    !deferred
}
