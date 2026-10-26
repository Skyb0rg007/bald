mod walker;
use bald_layout_script_state::{PassInputs, PassResult};
pub fn one_pass(
    outsecs: &mut [bald_layout_merge_types::OutputSection],
    placements: &mut [&mut [bald_layout_placement::Placement]],
    inputs: &PassInputs<'_>,
    arch: bald_elf_types::Arch,
) -> anyhow::Result<PassResult> {
    let layout = &inputs.layout;
    let cursor = bald_layout_script_defaults::positional(
        layout.sections,
        outsecs,
        layout.order,
        (arch, layout.page, layout.separate_code),
    );
    walker::Walker::new(outsecs, placements, inputs, cursor)?.run()
}
