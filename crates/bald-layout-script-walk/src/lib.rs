mod walker;
use bald_layout_script_state::{PassInputs, PassResult};
pub fn one_pass(
    outsecs: &mut [bald_layout_merge_types::OutputSection],
    placements: &mut [&mut [bald_layout_placement::Placement]],
    inputs: &PassInputs<'_>,
    arch: bald_elf_types::Arch,
) -> anyhow::Result<(PassResult, bald_script_early::defaults::Queries)> {
    let cursor = bald_layout_script_defaults::for_pass(inputs, outsecs, arch);
    let queries = cursor.as_ref().map_or_else(Default::default, |c| c.queries);
    walker::Walker::new(outsecs, placements, inputs, cursor)?
        .run(
            (arch.is_riscv() || inputs.lld && inputs.layout.sections.classes.is_some())
                && !inputs.relocatable,
            arch,
        )
        .map(|pass| (pass, queries))
}
