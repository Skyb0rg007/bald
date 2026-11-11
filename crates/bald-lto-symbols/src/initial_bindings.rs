//! Constraints from GNU's original input chronology after plugin code generation.
use bald_input_types::RawInput;
use bald_lto_abi::{LDPK_COMMON, LDPK_DEF, LDPK_WEAKDEF};
use bald_lto_resolution::{ClaimedFile, NativeSymbols};
use rustc_hash::FxHashMap;

pub type InitialOrder<'a, 'link> = (&'a [usize], Option<&'a [usize]>, &'a [ClaimedFile<'link>]);

pub fn preserve(inputs: &mut [RawInput<'_>], references: &[&[u8]]) {
    bald_lto_initial_bindings::preserve(inputs, references);
}

pub fn preserve_at<'link>(
    inputs: &mut [RawInput<'link>],
    references: &[&[u8]],
    order: Option<InitialOrder<'_, 'link>>,
) {
    bald_lto_initial_bindings::preserve_at(inputs, references, order);
}

pub fn preserve_with_history<'link>(
    inputs: &mut [RawInput<'link>],
    references: &[&[u8]],
    order: Option<InitialOrder<'_, 'link>>,
    deferred: &[usize],
) {
    bald_lto_initial_bindings::preserve_with_history(inputs, references, order, deferred);
}

pub fn preserve_with_native_history<'link>(
    inputs: &mut [RawInput<'link>],
    references: &[&[u8]],
    order: Option<InitialOrder<'_, 'link>>,
    deferred: &[usize],
    native: &NativeSymbols<'_>,
) {
    bald_lto_initial_bindings::preserve_with_native_history(inputs, references, order, deferred, native);
}

/// Seed sparse collision history before the existing native-symbol walk.
pub fn prepare_commons(claimed: &[ClaimedFile<'_>], native: &mut NativeSymbols<'_>) {
    bald_lto_common_order::prepare(claimed, native);
}

/// Pending shared definitions retain their original COMMON chronology.
#[cold]
pub fn preserve_definitions<'link: 'names, 'names>(
    inputs: &[RawInput<'link>],
    positions: &[usize],
    claimed: &[ClaimedFile<'_>],
    native: &mut NativeSymbols<'names>,
) {
    preserve_definitions_at(inputs, positions, None, claimed, native);
}

pub fn preserve_definitions_at<'link: 'names, 'names>(
    inputs: &[RawInput<'link>],
    positions: &[usize],
    ranks: Option<&[usize]>,
    claimed: &[ClaimedFile<'_>],
    native: &mut NativeSymbols<'names>,
) {
    bald_lto_common_order::preserve_definitions(inputs, positions, ranks, claimed, native);
}

/// Definitions shared by independent plugins must remain visible to native code.
pub fn cross_plugin<'link: 'names, 'names>(
    storage: &'link bald_input_storage::LinkStorage,
    claimed: &[ClaimedFile<'_>],
    native: &mut NativeSymbols<'names>,
) {
    let definitions: FxHashMap<&[u8], usize> = claimed
        .iter()
        .flat_map(|file| {
            file.symbols
                .iter()
                .filter(|s| [LDPK_DEF, LDPK_WEAKDEF, LDPK_COMMON].contains(&s.kind))
                .map(move |symbol| (symbol.name.as_slice(), file.plugin))
        })
        .collect();
    for file in claimed {
        for symbol in &file.symbols {
            if definitions.get(symbol.name.as_slice()).is_some_and(|&owner| owner != file.plugin) {
                native.references.insert(storage.retain(symbol.name.clone()).as_slice());
            }
        }
    }
}
