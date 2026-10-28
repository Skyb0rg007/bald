//! GNU default-script groups within .text.
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_order::lay_out;
use bald_layout_placement::{Deletions, Placement};
use bald_layout_script_types::OutSecs;

pub(crate) fn group(name: &[u8]) -> u8 {
    bald_layout_bin_classify::gnu_text::group(name)
}
pub fn sort(
    files: &[FileRef<'_>],
    deletions: &Deletions,
    outsecs: &mut OutSecs,
    placements: &mut [&mut [Placement]],
    incremental: bool,
) {
    // The parser records this during its existing section-class walk.
    if !files.iter().any(|file| file.name_flags.text_groups()) {
        return;
    }
    let Some(output) = outsecs
        .secs
        .iter()
        .position(|section| section.name.as_ref() == b".text")
    else {
        return;
    };
    let output = bald_layout_merge_types::OutputSectionId::from_usize_unchecked(output);
    let mut list = Vec::new();
    for (fi, placed) in placements.iter().enumerate() {
        for (si, place) in placed.iter().enumerate() {
            if place.out_sec.output_section() == Some(output) {
                list.push((place.offset, InputSectionId::from_usize_unchecked(fi, si)));
            }
        }
    }
    list.sort_unstable();
    let name = |section: InputSectionId| {
        let file = files[section.file().index()];
        file.section_name(&file.sections[section.section().index()])
    };
    list.sort_by(|&(_, a), &(_, b)| {
        let (na, nb) = (name(a), name(b));
        let (ga, gb) = (group(na), group(nb));
        ga.cmp(&gb).then_with(|| {
            if ga == 4 {
                na.cmp(nb)
            } else {
                std::cmp::Ordering::Equal
            }
        })
    });
    outsecs.secs[output].size = lay_out(
        files,
        deletions,
        placements,
        list.into_iter().map(|(_, section)| section),
        incremental.then_some(outsecs.secs[output].name.as_ref()),
    );
}
