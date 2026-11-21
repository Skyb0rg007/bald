//! GNU keeps native definitions settled before the plugin adds backend objects.
use bald_elf_types::STB_WEAK;
use bald_lto_abi::LDPR_PREEMPTED_REG;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, Resolutions};
use rustc_hash::FxHashSet;

pub fn native_names<'a>(
    claimed: &'a [ClaimedFile<'_>],
    resolutions: &Resolutions,
    native: &NativeSymbols<'_>,
) -> FxHashSet<&'a [u8]> {
    claimed
        .iter()
        .zip(&resolutions.values)
        .flat_map(|(file, (handle, answers))| {
            debug_assert_eq!(file.handle, *handle);
            file.symbols.iter().zip(answers)
        })
        .filter_map(|(symbol, &answer)| {
            (answer == LDPR_PREEMPTED_REG && native.defines(&symbol.name, true)).then_some(symbol.name.as_slice())
        })
        .collect()
}

/// Only generated weak copies can incorrectly override a settled native body
/// by being placed earlier. Keep other symbols and the backend's section order.
pub(crate) fn rewrite(data: &[u8], names: &FxHashSet<&[u8]>) -> Option<Vec<u8>> {
    if names.is_empty() {
        return None;
    }
    bald_lto_wrap::suppress_definitions(data, |name, binding| binding == STB_WEAK && names.contains(name))
}
