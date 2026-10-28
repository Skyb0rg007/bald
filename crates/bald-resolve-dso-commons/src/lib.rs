//! Shared definitions can bind or enlarge regular COMMON storage.
mod replay;
use bald_dynamic::SharedObject;
use bald_input_types::FileRef;
use bald_resolve_types::{Definition, Resolution};

pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    (file_positions, dso_positions, arrivals): (&[usize], &[usize], Option<&[u32]>),
    lld: bool,
) -> anyhow::Result<()> {
    if lld {
        // LLD only grows regular COMMON storage, including for dropped DSOs.
        // Stream those updates without allocating the GNU binding candidates.
        for global in &mut resolution.globals {
            if let Definition::Common { size, .. } = &mut global.def {
                for dso in dsos {
                    if let Some(symbol) = dso.defs.get(global.name) {
                        *size = (*size).max(symbol.size);
                    }
                }
            }
        }
        return Ok(());
    }
    replay::bind(
        resolution,
        dsos,
        files,
        (file_positions, dso_positions, arrivals),
    )
}
