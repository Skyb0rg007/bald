//! Rare per-relocation decisions the applier's hot loop defers to: where a
//! call to an undefined weak symbol goes, and whether an i386 GD/LD sequence
//! was relaxed. Both run only on uncommon paths, so they live apart from the
//! loop they would otherwise crowd.

use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_resolve_types::Resolution;

/// The PLT entry a call to an undefined weak symbol takes in a dynamic
/// executable, when layout gave it one. Only call relocations route through
/// it: an address reference must still read zero.
#[cold]
pub fn weak_call_plt(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    job: &Job,
    sym_idx: usize,
    rtype: u32,
) -> Option<i64> {
    let dynamic = layout.dynamic.as_ref()?;
    let call = match layout.arch {
        bald_elf::Arch::X86_64 => rtype == bald_elf::R_X86_64_PLT32,
        bald_elf::Arch::X86 => rtype == bald_elf::R_386_PLT32,
        bald_elf::Arch::Sh4 | bald_elf::Arch::Sh4Be => bald_output_apply_sh4::is_call(rtype),
        bald_elf::Arch::M68k => bald_output_apply_m68k::is_call(rtype),
        bald_elf::Arch::S390x => rtype == bald_elf_s390x::R_390_PLT32DBL,
        bald_elf::Arch::Aarch64 | bald_elf::Arch::Aarch64Be => {
            rtype == bald_elf::R_AARCH64_CALL26 || rtype == bald_elf::R_AARCH64_JUMP26
        }
        _ => false,
    };
    if dynamic.shared || !call || sym_idx < obj.first_global {
        return None;
    }
    let global = resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global];
    matches!(
        resolution.globals[global.index()].def,
        bald_resolve_types::Definition::WeakUndef
    )
    .then(|| dynamic.plt_addr(layout.outsecs, global))
    .flatten()
    .map(|address| address as i64)
}

/// Whether the scan relaxed this i386 GD/LD sequence to local-exec: in an
/// executable, for LD always and for GD when the variable is this image's
/// own, provided the bytes are the psABI sequence.
#[cold]
pub fn i386_relaxed_tls(
    obj: &ObjectFile<'_>,
    resolution: &Resolution<'_>,
    layout: &RelocationLayout<'_, '_>,
    job: &Job,
    relas: &[bald_elf_abi::Rela],
    index: usize,
    src: &[u8],
) -> Option<bald_i386_tls::Call> {
    let rela = &relas[index];
    if rela.rtype() == bald_elf::R_386_TLS_GD {
        let target = bald_input_types::InputSymbolId::new(
            job.section.file(),
            bald_input_types::SymbolId::from_u32(rela.sym()),
        );
        if layout.dynamic.as_ref().is_some_and(|dynamic| {
            bald_reloc::interposable_gidx(obj, resolution, dynamic.preemptible, target).is_some()
        }) {
            return None;
        }
    }
    bald_i386_tls::relaxable(src, relas, index)
}
