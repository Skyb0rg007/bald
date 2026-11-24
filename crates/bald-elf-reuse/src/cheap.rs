//! Transformations whose cache proof costs more than their direct application.
use bald_elf_types::Arch;
use bald_output_apply_types::{Job, RelocationLayout};

/// x86-64 relocations are local arithmetic and occasional instruction
/// rewrites. Proving a retained result reads the same source, relocation and
/// binding state, and a hit then copies as many retained bytes as the source
/// supplies, so the proof never pays for itself. Linking Bald itself after a
/// non-patchable edit spent 3.3x the cold write time on replay despite an 85%
/// hit rate. Instruction-deletion streams keep the retained path.
///
/// RISC-V goes direct everywhere, its relaxed sections included: in a riscv64
/// mold debug edit loop (1.4 GB output) every cached full link took 1.5-2.4 s
/// against 1.0-1.2 s uncached, and 0.9-1.2 s without the proofs. Replaying
/// relaxed code still re-reads, hashes and relocates enough to lose.
pub(super) fn direct(job: &Job, layout: RelocationLayout<'_, '_>) -> bool {
    matches!(layout.arch, Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be)
        || layout.arch == Arch::X86_64 && layout.deletions.section(job.section).is_none()
}
