//! Processor execute-only flags are intersection properties of contributors.
use bald_elf_types::{EM_AARCH64, EM_ARM};
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_placement::Placement;

pub fn merge(files: &[FileRef], placements: &[&mut [Placement]], output: &mut [OutputSection]) {
    if !files.iter().find(|file| file.e_machine != 0).is_some_and(|file| matches!(file.e_machine, EM_ARM | EM_AARCH64))
    {
        return;
    }
    use rayon::prelude::*;
    // With no execute-only input section, no output can carry the flag and
    // every intersection would clear a clear bit. The parser recorded the
    // fact; synthetic objects without it answer from their few headers.
    let purecode = |file: &FileRef| {
        file.symbol_features
            .purecode_sections()
            .unwrap_or_else(|| file.sections.iter().any(|section| section.sh_flags & 0x2000_0000 != 0))
    };
    if !files.par_iter().any(|file| purecode(file)) {
        return;
    }
    // Millions of input sections: intersect per worker, then combine.
    let pure = (files.par_iter().zip(placements))
        .fold(
            || vec![None; output.len()],
            |mut pure: Vec<Option<bool>>, (file, placements)| {
                for (section, placement) in file.sections.iter().zip(placements.iter()) {
                    let Some(out) = placement.out_sec.output_section() else {
                        continue;
                    };
                    let value = section.sh_flags & 0x2000_0000 != 0;
                    let previous = pure[out.index()].get_or_insert(true);
                    *previous &= value;
                }
                pure
            },
        )
        .reduce(
            || vec![None; output.len()],
            |mut left, right| {
                for (left, right) in left.iter_mut().zip(right) {
                    *left = match (*left, right) {
                        (Some(a), Some(b)) => Some(a && b),
                        (a, b) => a.or(b),
                    };
                }
                left
            },
        );
    for (section, pure) in output.iter_mut().zip(pure) {
        if let Some(pure) = pure {
            section.flags = (section.flags & !0x2000_0000) | (u64::from(pure) * 0x2000_0000);
        }
    }
}
