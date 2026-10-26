use bald_args_common::InputKind;
use bald_args_values::fnv1a;
use std::path::PathBuf;

/// Resolve GNU's explicit STARTUP before the universal CLI detects formats.
/// Record the selected native pathname, so newly created earlier candidates
/// invalidate reuse without changing ordinary links that have no STARTUP.
pub fn resolve(state: &mut bald_args_state::ParseState<'_>, file: PathBuf) -> InputKind<'static> {
    let found = std::iter::once(file.clone())
        .chain(state.input.lib_dirs.iter().map(|dir| {
            bald_args_values::expand_sysroot_path(dir, state.elf_link.sysroot.as_deref())
                .join(&file)
        }))
        .find(|path| bald_chroot::resolve(state.common.chroot.as_deref(), path).is_file())
        .unwrap_or(file);
    state.common.aux_hash =
        state.common.aux_hash.rotate_left(11) ^ fnv1a(found.as_os_str().as_encoded_bytes());
    InputKind::NativeFile(found.into())
}

/// Declarations remain unique across separately parsed explicit scripts.
pub fn declare(slot: &mut Option<PathBuf>, file: PathBuf) -> anyhow::Result<()> {
    if slot.replace(file).is_some() {
        anyhow::bail!("multiple STARTUP files");
    }
    Ok(())
}
