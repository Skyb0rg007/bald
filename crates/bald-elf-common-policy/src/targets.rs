//! Target-dependent symbol and linker-assignment policies.

/// GNU implements these weak-import switches only on x86 and PowerPC.
#[inline]
pub(crate) fn dynamic_undefined_weak_supported(arch: bald_elf_types::Arch) -> bool {
    matches!(arch, bald_elf_types::Arch::X86 | bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::Ppc32)
        || arch.is_ppc64()
}
/// Normalize resolver policy to the switches implemented by the GNU backend.
pub fn symbol_policy(
    mut symbols: bald_args_elf::SymbolPolicy,
    arch: bald_elf_types::Arch,
) -> bald_args_elf::SymbolPolicy {
    if !symbols.ld_lld && !dynamic_undefined_weak_supported(arch) {
        symbols.dynamic_undefined_weak = None;
    }
    symbols
}
/// GNU backend policy for constant linker-assigned GOT addresses.
pub fn moving_got(arch: bald_elf_types::Arch, relr: bool) -> bool {
    !arch.is_loongarch() && arch != bald_elf_types::Arch::Ppc32 && !arch.is_ppc64() && !(arch.is_aarch64() && relr)
}
