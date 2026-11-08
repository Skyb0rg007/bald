//! GNU keeps native definitions settled before the plugin adds backend objects.
use anyhow::Result;
use bald_elf_types::STB_WEAK;
use bald_input_parse::{object_only::preserve_native_payload, parse_object};
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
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
pub fn suppress<'link>(
    storage: &'link LinkStorage,
    generated: &mut [RawInput<'link>],
    names: &FxHashSet<&[u8]>,
) -> Result<()> {
    if names.is_empty() {
        return Ok(());
    }
    for unit in generated {
        let RawInput::Object(original) = unit else { continue };
        let Some(bytes) = bald_lto_wrap::suppress_definitions(original.data, |name, binding| {
            binding == STB_WEAK && names.contains(name)
        }) else {
            continue;
        };
        let object = parse_object(storage, original.name, storage.retain(bytes).as_slice())?;
        preserve_native_payload(object, original);
        object.origin = original.origin;
        *unit = RawInput::Object(object);
    }
    Ok(())
}
