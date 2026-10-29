//! Per-link GNU definition visibility before an explicit script's argv position.
use bald_args_elf::LinkArgs;
use bald_elf_driver_state::PreparedLink;
pub(super) fn record(
    storage: &bald_input_storage::LinkStorage,
    args: &LinkArgs<'_, '_>,
    prepared: &mut PreparedLink<'_>,
    definitions: &[(Vec<u8>, usize, bool)],
    provides: &[bald_input_script::PositionalProvide],
) {
    bald_elf_provide_facts::defined::record(args, prepared, definitions);
    bald_elf_provide_facts::record(storage, args, prepared, provides);
}
