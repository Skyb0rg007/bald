//! Writable data cannot participate in ELF identical-code folding. Its
//! shape-preserving payload edits leave candidate bytes and references fixed.
use bald_elf_types::{SHF_ALLOC, SHF_EXECINSTR, SHF_MERGE, SHF_TLS, SHF_WRITE, SHT_PROGBITS};
use bald_fast_relink_plan::FastPatchPlan;

pub fn unchanged(plan: &FastPatchPlan) -> bool {
    plan.output.files.iter().all(|file| {
        // Archive transactions combine members. Without their individual
        // section views they cannot establish this narrower proof.
        let Ok(view) = bald_elf64_view::Elf64View::parse(&file.data) else {
            return false;
        };
        file.symsize_commits.is_empty()
            && file.drifted.iter().all(|index| {
                let Some(header) = view.section(index.index()) else {
                    return false;
                };
                let Some(name) = view.section_name(header) else {
                    return false;
                };
                (name == b".data" || name.starts_with(b".data."))
                    && !name.starts_with(b".data.rel.ro")
                    && header.section_type() == SHT_PROGBITS
                    && header.flags() & (SHF_ALLOC | SHF_WRITE) == SHF_ALLOC | SHF_WRITE
                    && header.flags() & (SHF_EXECINSTR | SHF_MERGE | SHF_TLS) == 0
            })
    })
}
