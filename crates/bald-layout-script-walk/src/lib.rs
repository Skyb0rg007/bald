//! One fixed-point walk over a linker's `SECTIONS` script.

mod events;
mod replay;
mod segments;
mod walker;

use anyhow::Result;
use bald_layout_script_state::{PassInputs, PassResult};
use bald_layout_types::{OutputSection, Placement};

pub fn one_pass(
    outsecs: &mut [OutputSection],
    placements: &mut [&'static mut [Placement]],
    inputs: &PassInputs<'_>,
) -> Result<PassResult> {
    walker::Walker::new(outsecs, placements, inputs)?.run()
}
