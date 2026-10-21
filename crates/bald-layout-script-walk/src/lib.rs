//! One fixed-point walk over a linker's `SECTIONS` script.
mod walker;
use bald_layout_script_state::{PassInputs, PassResult};
pub fn one_pass(
    outsecs: &mut [bald_layout_merge_types::OutputSection],
    placements: &mut [&mut [bald_layout_placement::Placement]],
    inputs: &PassInputs<'_>,
) -> anyhow::Result<PassResult> {
    walker::Walker::new(outsecs, placements, inputs)?.run()
}
