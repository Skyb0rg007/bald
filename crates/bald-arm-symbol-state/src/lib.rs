//! ARM interworking policy shared by branch planning and relocation writing.
use bald_elf_types::{STT_FUNC, STT_GNU_IFUNC};
use bald_input_types::FileRef;
use bald_resolve_types::Resolution;

/// Non-function target policy: preserve the encoded state for section
/// labels, but enter ARM for GNU absolute/script targets. Functions have
/// no override, so their value's Thumb bit decides interworking.
#[inline]
pub fn place_policy(
    files: &[FileRef],
    resolution: Option<&Resolution<'_>>,
    lld: bool,
    file_idx: usize,
    sym: usize,
) -> Option<bool> {
    let obj = &files[file_idx];
    let non_function = |t| !matches!(t, STT_FUNC | STT_GNU_IFUNC);
    let Some(global) = sym.checked_sub(obj.first_global) else {
        return obj
            .symbols
            .get(sym)
            .filter(|s| non_function(s.sym_type()))
            .map(|_| lld || obj.sym_real_section(sym).is_some());
    };
    let resolution = resolution?;
    let global = resolution.file_globals[file_idx][global];
    if let Some(symbol) = resolution.script_symbol(global) {
        return non_function(symbol.sym_type).then_some(lld);
    }
    match resolution.globals[global.index()].def {
        bald_resolve_types::Definition::Section(id) => {
            non_function(files[id.file.index()].symbols[id.sym.index()].sym_type()).then_some(true)
        }
        bald_resolve_types::Definition::Absolute { sym_type, .. }
        | bald_resolve_types::Definition::Dynamic { sym_type, .. } => {
            non_function(sym_type).then_some(lld)
        }
        bald_resolve_types::Definition::LinkerDefined => Some(lld),
        bald_resolve_types::Definition::Common { .. }
        | bald_resolve_types::Definition::WeakUndef
        | bald_resolve_types::Definition::DeferredUndef
        | bald_resolve_types::Definition::DiscardedCommon { .. } => None,
    }
}
