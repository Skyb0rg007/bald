//! Read-only unwind and branch inputs collected after section placement.
use anyhow::Result;
use bald_args_diagnostics::Diagnostics;
use bald_elf_types::Arch;
use bald_input_types::{FileRef, SectionRelocationId};
use bald_layout_placement::Placement;
use bald_layout_script_types::EhFrames;
use bald_resolve_types::Resolution;
use rayon::prelude::*;

#[inline]
pub fn collect(
    diagnostics: &Diagnostics,
    files: &[FileRef],
    resolution: &Resolution,
    placements: &[&mut [Placement]],
    policy: bald_eh_frame_policy::Policy,
    (arch, branches, unwind, serial): (Arch, bool, bool, bool),
) -> (Result<EhFrames>, Result<Vec<Vec<SectionRelocationId>>>) {
    bald_join::join(
        serial,
        || {
            if unwind {
                bald_eh_frame::collect_with_policy(
                    diagnostics,
                    files,
                    resolution,
                    placements,
                    policy,
                )
            } else {
                Ok(Default::default())
            }
        },
        || {
            let targets = || {
                files
                    .par_iter()
                    .zip(placements)
                    .map(|(obj, placed)| bald_reloc::has_jump_target(arch, obj, placed))
                    .try_reduce(|| false, |a, b| Ok(a || b))
            };
            if !branches || !targets()? {
                return Ok(Vec::new());
            }
            files
                .par_iter()
                .zip(placements)
                .map(|(obj, placed)| bald_reloc::jump_sites(arch, obj, placed))
                .collect()
        },
    )
}
