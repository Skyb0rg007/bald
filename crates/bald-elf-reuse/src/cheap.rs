//! Transformations whose cache proof costs more than their direct application.
use bald_elf_types::{
    Arch, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_PC32, R_X86_64_PC64, SHF_ALLOC,
    SHF_EXECINSTR,
};
use bald_output_apply_types::{Job, RelocationLayout};

pub(super) fn word_data(job: &Job, layout: RelocationLayout<'_, '_>) -> bool {
    if layout.arch != Arch::X86_64
        || job.output.len() <= 4096
        || layout.deletions.section(job.section).is_some()
    {
        return false;
    }
    let file = job.section.file().index();
    let section = job.section.section().index();
    let object = &layout.files[file];
    let header = &object.sections[section];
    let placement = layout.placements[file][section];
    let name: &[u8] = &layout.outsecs[placement.out_sec.output_index()].name;
    if header.sh_flags & SHF_ALLOC == 0
        || header.sh_flags & SHF_EXECINSTR != 0
        || header.sh_size != job.output.len() as u64
        || matches!(name, b".init_array" | b".fini_array")
    {
        return false;
    }
    object.relas_for(section).is_ok_and(|relas| {
        // Rebuild simple data words instead of proving and retaining their
        // results. Keep rejecting a complex dense suffix without a full walk.
        !relas.is_empty()
            && (relas.len() <= 512 || relas.last().is_some_and(|r| word(r.rtype())))
            && {
                // Keep the common absolute-pointer loop as a single comparison.
                let mut relas = relas.iter();
                relas
                    .find(|r| r.rtype() != R_X86_64_64)
                    .is_none_or(|r| other_words(r.rtype(), relas.map(|r| r.rtype())))
            }
    })
}

#[inline(never)]
fn other_words(first: u32, mut rest: impl Iterator<Item = u32>) -> bool {
    word(first) && rest.all(word)
}

fn word(kind: u32) -> bool {
    matches!(
        kind,
        R_X86_64_64 | R_X86_64_PC64 | R_X86_64_32 | R_X86_64_32S | R_X86_64_PC32
    )
}
