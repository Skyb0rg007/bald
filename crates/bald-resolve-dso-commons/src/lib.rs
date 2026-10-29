//! Shared definitions can bind or enlarge regular COMMON storage.
mod replay;
use bald_dynamic::SharedObject;
use bald_input_types::FileRef;
use bald_resolve_types::Resolution;

pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
    lld: bool,
) -> anyhow::Result<()> {
    replay::bind(
        resolution,
        dsos,
        files,
        (file_positions, dso_positions, arrivals),
        lld,
    )
}
