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
    if let Some(order) = &args.elf.script.cli_script_order {
        for (name, position) in &order.implicit_externs {
            let mentioned = prepared
                .files
                .iter()
                .zip(&prepared.file_indices)
                .filter(|(_, at)| **at < *position)
                .any(|(file, _)| {
                    file.symbols[file.first_global..]
                        .iter()
                        .any(|symbol| file.sym_name(symbol) == name.as_bytes())
                })
                || prepared
                    .dsos
                    .iter()
                    .zip(&prepared.dso_indices)
                    .filter(|(_, at)| **at < *position)
                    .any(|(dso, _)| {
                        dso.defs.contains_key(name.as_bytes())
                            || dso
                                .refs
                                .iter()
                                .any(|reference| reference.name == name.as_bytes())
                    });
            if !mentioned && !prepared.undefined.contains(name) {
                prepared.undefined.push(name.clone());
            }
        }
    }
    bald_elf_provide_facts::defined::record(args, prepared, definitions);
    bald_elf_provide_facts::record(storage, args, prepared, provides);
}
