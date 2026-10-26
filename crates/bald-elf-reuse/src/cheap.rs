//! Transformations whose cache proof costs more than their direct application.
use bald_elf_types::Arch;
use bald_output_apply_types::{Job, RelocationLayout};

/// x86-64 relocations are local arithmetic and occasional instruction
/// rewrites. Proving a retained result reads the same source, relocation and
/// binding state, and a hit then copies as many retained bytes as the source
/// supplies, so the proof never pays for itself. Linking Bald itself after a
/// non-patchable edit spent 3.3x the cold write time on replay despite an 85%
/// hit rate. Instruction-deletion streams keep the retained path.
pub(super) fn direct(job: &Job, layout: RelocationLayout<'_, '_>) -> bool {
    layout.arch == Arch::X86_64 && layout.deletions.section(job.section).is_none()
}
