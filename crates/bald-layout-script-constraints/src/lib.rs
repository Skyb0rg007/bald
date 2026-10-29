//! Whole-description constraints are decided from GNU inputs or LLD live inputs.
use bald_input_types::FileRef;
use bald_script_sections::{Command, Sections};
use rayon::prelude::*;

pub fn decide(
    sections: &Sections,
    files: &[FileRef<'_>],
    discarded: Option<&[Option<Vec<bool>>]>,
    synthetic: bald_layout_bin_names::SyntheticPolicy,
    relocatable: bool,
) {
    if !sections
        .commands()
        .iter()
        .any(|c| matches!(c, Command::Output(os) if os.only_if_write.is_some()))
    {
        return;
    }
    let mut met: Vec<(bool, Vec<u32>)> = files
        .par_iter()
        .enumerate()
        .flat_map_iter(|(fi, file)| {
            file.sections
                .iter()
                .enumerate()
                .filter_map(move |(si, shdr)| {
                    if discarded
                        .and_then(|masks| masks.get(fi))
                        .and_then(Option::as_ref)
                        .and_then(|mask| mask.get(si))
                        == Some(&true)
                    {
                        return None;
                    }
                    sections
                        .constrained_matches(
                            file.origin.source(file.name),
                            file.section_name(shdr),
                            shdr.sh_flags,
                        )
                        .map(|met| (shdr.sh_flags & bald_elf_types::SHF_WRITE != 0, met))
                })
        })
        .collect();
    met.extend(bald_layout_common_storage::constrained_inputs(
        sections, files, None,
    ));
    met.extend(bald_layout_bin_names::synthetic_constraints(
        sections,
        synthetic,
        relocatable,
    ));
    sections.decide_constraints(&met);
}
