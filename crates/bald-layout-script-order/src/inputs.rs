//! Input writability before GNU applies the READONLY output type.
use bald_elf_types::SHF_WRITE;
use bald_input_types::FileRef;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_script_sections::Sections;
use rustc_hash::FxHashMap;

/// Only READONLY hosts need this cold scan; ordinary scripts build no side table.
pub fn readonly_writable(
    script: &Sections,
    files: &[FileRef<'_>],
    placements: &[&mut [Placement]],
    outputs: &[OutputSection],
) -> Vec<OutputSectionId> {
    let mut hosts: FxHashMap<_, _> = outputs
        .iter()
        .enumerate()
        .filter_map(|(index, output)| {
            output
                .script_index()
                .and_then(|ci| script.commands()[ci].output())
                .is_some_and(|description| description.readonly)
                .then_some((OutputSectionId::from_usize_unchecked(index), false))
        })
        .collect();
    for (file, placements) in files.iter().zip(placements) {
        for (input, placement) in file.sections.iter().zip(placements.iter()) {
            if input.sh_flags & SHF_WRITE != 0
                && let Some(id) = placement.out_sec.output_section()
                && let Some(writable) = hosts.get_mut(&id)
            {
                *writable = true;
            }
        }
    }
    let mut writable: Vec<_> = hosts.into_iter().filter_map(|(id, writable)| writable.then_some(id)).collect();
    writable.sort_unstable();
    writable
}
