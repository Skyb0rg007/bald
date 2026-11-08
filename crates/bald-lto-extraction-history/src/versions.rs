use bald_input_storage::LinkStorage;
use bald_lto_abi::{LDPR_PREVAILING_DEF, LDPR_PREVAILING_DEF_IRONLY, LDPR_PREVAILING_DEF_IRONLY_EXP};
use bald_lto_resolution::{ClaimedFile, Resolutions};
use rustc_hash::FxHashMap;
pub fn version_definitions<'link, 'names>(
    storage: &'link LinkStorage,
    claimed: &[ClaimedFile<'_>],
    resolutions: &Resolutions,
    all: bool,
    provided: impl Iterator<Item = &'names [u8]>,
) -> Vec<&'link [u8]> {
    let provided: rustc_hash::FxHashSet<_> = provided.collect();
    let values: FxHashMap<_, _> =
        resolutions.values.iter().map(|(handle, values)| (*handle, values.as_slice())).collect();
    claimed
        .iter()
        .flat_map(|claim| {
            claim
                .symbols
                .iter()
                .zip(values[&claim.handle])
                .filter(|(symbol, resolution)| {
                    (all || provided.contains(symbol.name.as_slice()))
                        && matches!(
                            **resolution,
                            LDPR_PREVAILING_DEF | LDPR_PREVAILING_DEF_IRONLY | LDPR_PREVAILING_DEF_IRONLY_EXP
                        )
                })
                .map(|(symbol, _)| storage.retain(symbol.name.clone()).as_slice())
        })
        .collect()
}
