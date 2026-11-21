use bald_args_common::InputKind;
use bald_args_values::fnv1a;
use std::path::PathBuf;

/// Resolve GNU's explicit STARTUP before the universal CLI detects formats.
/// Record the selected native pathname, so newly created earlier candidates
/// invalidate reuse without changing ordinary links that have no STARTUP.
pub(crate) fn resolve(state: &mut bald_args_state::ParseState<'_>, file: PathBuf) -> InputKind<'static> {
    let found =
        std::iter::once(file.clone())
            .chain(
                state.input.lib_dirs.iter().map(|dir| {
                    bald_args_values::expand_sysroot_path(dir, state.elf_link.sysroot.as_deref()).join(&file)
                }),
            )
            .find(|path| bald_chroot::resolve(state.common.chroot.as_deref(), path).is_file())
            .unwrap_or(file);
    state.common.aux_hash = state.common.aux_hash.rotate_left(11) ^ fnv1a(found.as_os_str().as_encoded_bytes());
    InputKind::NativeFile(found)
}

/// Declarations remain unique across separately parsed explicit scripts.
pub fn declare(slot: &mut Option<PathBuf>, file: PathBuf) -> anyhow::Result<()> {
    if slot.replace(file).is_some() {
        anyhow::bail!("multiple STARTUP files");
    }
    Ok(())
}

/// Prepend the selected explicit STARTUP input and adjust source-order facts.
pub fn prepend(state: &mut bald_args_state::ParseState<'_>) {
    // STARTUP(file) in a script is an input, and the first one of all.
    if let Some(file) = state.script.startup_file.clone() {
        for (_, position, _, _) in &mut state.elf_dynamic.extraction_definitions {
            *position = position.saturating_add(1);
        }
        if let Some(position) = &mut state.script.script_position {
            *position += 1;
        }
        if let Some((position, _)) = &mut state.script.target_output {
            *position += 1;
        }
        for (position, _) in &mut state.script.input_format_events {
            *position += 1;
        }
        for event in &mut state.script.format_events {
            event.before_input += 1;
        }
        if let Some(order) = &mut state.elf_dynamic.cli_script_order {
            for (position, _) in &mut order.events {
                *position = position.saturating_add(1);
            }
        }
        let kind = resolve(state, file);
        state.input.inputs.insert(
            0,
            bald_args_common::Input {
                kind,
                direct: false,
                script_applied: false,
                as_needed: false,
                copy_needed: false,
                weak: false,
                whole_archive: false,
                link_static: false,
                binary: false,
                lazy: false,
                group: 0,
            },
        );
    }
}
