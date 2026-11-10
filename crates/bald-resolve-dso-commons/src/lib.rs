//! Shared definitions can bind or enlarge regular COMMON storage.
mod lld;
mod references;
mod replay;
mod simple;
use bald_dynamic::SharedObject;
use bald_input_types::FileRef;
use bald_resolve_types::Resolution;

/// Input positions are already normalized by load_order::positions.
pub struct CommonInputs<'a> {
    pub common_bindings: &'a [bald_lto_abi::CommonBinding],
    pub file_positions: &'a [usize],
    pub dso_positions: &'a [usize],
    pub discarded: &'a [Option<Vec<bool>>],
}

pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    input: &CommonInputs<'_>,
    lld: bool,
) -> anyhow::Result<()> {
    if lld {
        lld::grow(resolution, dsos, files, (input.file_positions, input.dso_positions, None));
        return Ok(());
    }
    if input.common_bindings.is_empty() && simple::bind(resolution, dsos, files) {
        return Ok(());
    }
    replay::bind(resolution, dsos, files, input)
}

pub fn after_gc(
    resolution: &mut Resolution<'_>,
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    discarded: &[Option<Vec<bool>>],
) -> anyhow::Result<()> {
    references::after_gc(resolution, files, dsos, discarded)
}
