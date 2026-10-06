//! `.sframe`: its inputs bin into their output section like any other; a
//! final link then takes them back out and merges them into one table
//! (`bald-sframe`), sized here now that every function's liveness is known.

use anyhow::Result;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_placement::{DROPPED, Placement};
use bald_layout_script_types::OutSecs;
use bald_layout_types::MetadataSection;
use rayon::prelude::*;

/// The merged `.sframe`, or `None` when there is none to merge: no inputs,
/// a target without SFrame (`relocation` is `None`, as for `-r` and
/// scripted links), or inputs that cannot be merged, which stay
/// concatenated with a warning.
pub(crate) fn merge(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    placements: &mut [&mut [Placement]],
    outsecs: &mut OutSecs,
    relocation: Option<u32>,
) -> Result<Option<MetadataSection<bald_sframe::Plan>>> {
    let (Some(relocation), Some(&output)) = (relocation, outsecs.by_name.get(&b".sframe"[..]))
    else {
        return Ok(None);
    };
    let inputs: Vec<InputSectionId> = (placements.par_iter().enumerate())
        .flat_map_iter(|(file, placements)| {
            (placements.iter().enumerate())
                .filter(move |(_, placement)| placement.out_sec.output_section() == Some(output))
                .map(move |(shndx, _)| InputSectionId::from_usize_unchecked(file, shndx))
        })
        .collect();
    if inputs.is_empty() {
        return Ok(None);
    }
    let plan = match bald_sframe::plan(files, placements, &inputs, relocation)? {
        Ok(plan) => plan,
        Err(reason) => {
            diagnostics.warn(format_args!("{reason}: .sframe sections left unmerged"));
            return Ok(None);
        }
    };
    for input in &inputs {
        placements[input.file().index()][input.section().index()].out_sec = DROPPED;
    }
    let osec = &mut outsecs.secs[output.index()];
    osec.align = 8;
    osec.size = plan.size();
    Ok(Some(MetadataSection::new(output, plan)))
}
