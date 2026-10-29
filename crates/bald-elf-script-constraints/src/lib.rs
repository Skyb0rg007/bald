//! Whole-output ONLY_IF decisions over GNU inputs or LLD's retained set.
use bald_input_types::FileRef;
use bald_script_sections::{Command, Sections};
use rayon::prelude::*;

pub fn present(sections: &Sections) -> bool {
    sections
        .commands()
        .iter()
        .any(|c| matches!(c, Command::Output(o) if o.only_if_write.is_some()))
}

pub fn decide(
    sections: &Sections,
    files: &[FileRef<'_>],
    synthetic: bald_layout_bin_names::SyntheticPolicy,
    relocatable: bool,
    live: Option<(&[Option<Vec<bool>>], &bald_resolve_types::Resolution<'_>)>,
) {
    if !present(sections) {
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
                    if live.is_some_and(|(discarded, _)| {
                        discarded[fi].as_ref().is_some_and(|bits| bits[si])
                    }) {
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
        sections,
        files,
        live.map(|(_, resolution)| resolution),
    ));
    met.extend(bald_layout_bin_names::synthetic_constraints(
        sections,
        synthetic,
        relocatable,
    ));
    if live.is_some() {
        sections.decide_live_constraints(&met);
    } else {
        sections.decide_constraints(&met);
    }
}
