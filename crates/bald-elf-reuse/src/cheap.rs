//! Transformations whose cache proof costs more than their direct application.
use bald_elf_types::Arch;
use bald_output_apply_types::{Job, RelocationLayout};

/// Relocations are local arithmetic and occasional instruction rewrites.
/// Proving a retained result reads the same source, relocation and binding
/// state, and a hit then copies as many retained bytes as the source
/// supplies, so the proof never pays for itself. Linking Bald itself after a
/// non-patchable edit spent 3.3x the cold write time on replay despite an 85%
/// hit rate. A debug build of mold (1.4 GB), cross-compiled and relinked
/// after each of 13 edits, took with the proofs, against without:
/// riscv64 1.5-2.4 s against 1.0-1.2 s, its relaxed sections included;
/// aarch64 0.71-0.97 s against 0.33-0.38 s; ppc64le 1.35-1.66 s against
/// 0.37-0.41 s; s390x 0.62-0.96 s against 0.39-0.48 s. Only x86-64's
/// instruction-deletion streams keep the retained path.
pub(super) fn direct(job: &Job, layout: RelocationLayout<'_, '_>) -> bool {
    layout.arch != Arch::X86_64 || layout.deletions.section(job.section).is_none()
}
