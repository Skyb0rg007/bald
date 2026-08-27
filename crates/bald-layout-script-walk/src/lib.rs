//! One fixed-point walk over a linker's `SECTIONS` script.

mod events;
mod replay;
mod segments;
mod walker;

use anyhow::Result;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::{PassInputs, PassResult};
use bald_layout_types::Placement;

pub fn one_pass<'link>(
    outsecs: &mut [OutputSection],
    placements: &mut [&'link mut [Placement]],
    inputs: &PassInputs<'_>,
) -> Result<PassResult> {
    walker::Walker::new(outsecs, placements, inputs)?.run()
}
