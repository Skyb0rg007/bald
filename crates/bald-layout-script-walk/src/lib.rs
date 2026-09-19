//! One fixed-point walk over a linker's `SECTIONS` script.

mod events;
mod replay;
mod segments;
mod walker;

use anyhow::Result;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;
use bald_layout_script_state::{PassInputs, PassResult};

pub fn one_pass(
    outsecs: &mut [OutputSection],
    placements: &mut [&mut [Placement]],
    inputs: &PassInputs<'_>,
) -> Result<PassResult> {
    walker::Walker::new(outsecs, placements, inputs)?.run()
}
