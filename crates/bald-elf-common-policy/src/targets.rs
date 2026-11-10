//! Target-dependent symbol and linker-assignment policies.

/// GNU exposes the undefined-weak policy switches only on x86 and PowerPC.
pub(crate) const fn supports_dynamic_undefined_weak(arch: bald_elf_types::Arch) -> bool {
    use bald_elf_types::Arch;
    matches!(arch, Arch::X86 | Arch::X86_64 | Arch::Ppc32) || arch.is_ppc64()
}
pub fn symbol_policy(
    mut symbols: bald_args_elf::SymbolPolicy,
    arch: bald_elf_types::Arch,
) -> bald_args_elf::SymbolPolicy {
    if !symbols.ld_lld && !supports_dynamic_undefined_weak(arch) {
        symbols.dynamic_undefined_weak = None;
    }
    symbols
}
/// GNU backend policy for constant linker-assigned GOT addresses.
pub fn moving_got(arch: bald_elf_types::Arch, relr: bool) -> bool {
    !arch.is_loongarch() && arch != bald_elf_types::Arch::Ppc32 && !arch.is_ppc64() && !(arch.is_aarch64() && relr)
}
