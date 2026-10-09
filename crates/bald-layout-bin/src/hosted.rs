//! Input sections named like a section the linker makes (`.got`, `.plt`,
//! `.dynsym`, `.interp`, `.note.gnu.build-id`, ...). Without a script they
//! join the linker's output section of that name, and GNU ld takes them
//! there: its own contents come from an input of the first file, so they
//! come first, and the inputs follow. The linker's writers fill their
//! section from its start, so the inputs are moved past those contents once
//! these are sized; left at the start, both wrote the same bytes at once.

use bald_arithmetic::align_up_pow2 as align_up;
use bald_layout_bin_types::{Bin, HostedInputs};
use bald_layout_merge_types::OutputSectionId;
use bald_layout_script_types::{OutSecs, ScriptItem, ScriptSecPlan};
use rayon::prelude::*;

/// Note which linker-made output sections inputs went into, and empty them
/// for the linker's contents to be sized alone.
pub fn set_aside(outsecs: &mut OutSecs) -> Vec<HostedInputs> {
    let mut hosted = Vec::new();
    for &(name, _) in bald_script_sections::LINKER_MADE {
        let Some(&section) = outsecs.by_name.get(name) else {
            continue;
        };
        let osec = &mut outsecs.secs[section.index()];
        if osec.size == 0 {
            continue;
        }
        hosted.push(HostedInputs {
            section,
            size: osec.size,
            align: osec.align.max(1),
            contents: 0,
        });
        osec.size = 0;
    }
    hosted
}

/// Once the linker's contents are sized: put the inputs after them.
pub fn place_after(bin: &mut Bin<'_>) {
    let mut hosted = std::mem::take(&mut bin.hosted);
    let mut shifts = Vec::new();
    for inputs in &mut hosted {
        let osec = &mut bin.outsecs.secs[inputs.section.index()];
        inputs.contents = osec.size;
        let shift = align_up(osec.size, inputs.align);
        osec.size = shift + inputs.size;
        osec.align = osec.align.max(inputs.align);
        if shift != 0 {
            shifts.push((inputs.section, shift));
        }
    }
    if !shifts.is_empty() {
        bin.placements.par_iter_mut().for_each(|placements| {
            for placement in placements.iter_mut() {
                if let Some(section) = placement.out_sec.output_section()
                    && let Some(&(_, shift)) = shifts.iter().find(|(s, _)| *s == section)
                {
                    placement.offset += shift;
                }
            }
        });
    }
    bin.hosted = hosted;
}

/// Under a script, the output sections a description of their own name
/// holds the linker's contents of. The walk reads a linker-made section's
/// size as its contents' (`linker_made`); for one of these, that is the
/// section's size only while its inputs are not counted in it.
fn own_hosts<'a>(
    outsecs: &'a OutSecs,
    plans: &'a [ScriptSecPlan],
) -> impl Iterator<Item = OutputSectionId> + 'a {
    plans.iter().filter_map(|plan| {
        let name = &outsecs.secs[plan.out_sec.index()].name;
        plan.items
            .iter()
            .any(|item| matches!(item, ScriptItem::Synthetic { name: n } if **n == **name))
            .then_some(plan.out_sec)
    })
}

/// Drop what binning counted of the inputs in those sections, before the
/// linker's own notes take their sizes.
pub fn clear_own(outsecs: &mut OutSecs, plans: &[ScriptSecPlan]) {
    let own: Vec<OutputSectionId> = own_hosts(outsecs, plans).collect();
    for section in own {
        outsecs.secs[section.index()].size = 0;
    }
}

/// The sizes of the linker's contents in those sections so far.
pub fn own_contents(outsecs: &OutSecs, plans: &[ScriptSecPlan]) -> Vec<(OutputSectionId, u64)> {
    own_hosts(outsecs, plans)
        .map(|section| (section, outsecs.secs[section.index()].size))
        .collect()
}

/// Put those sizes back after binning's replay sized the sections whole;
/// the walk sizes them again around the contents.
pub fn restore_own(outsecs: &mut OutSecs, own: Vec<(OutputSectionId, u64)>) {
    for (section, size) in own {
        outsecs.secs[section.index()].size = size;
    }
}
