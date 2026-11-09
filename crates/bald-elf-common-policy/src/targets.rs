//! Target-dependent symbol and linker-assignment policies.

/// GNU AArch64 has no switch for settling an undefined weak import locally.
pub fn symbol_policy(
    mut symbols: bald_args_elf::SymbolPolicy,
    arch: bald_elf_types::Arch,
) -> bald_args_elf::SymbolPolicy {
    if !symbols.ld_lld && arch.is_aarch64() {
        symbols.dynamic_undefined_weak = None;
    }
    symbols
}
/// GNU backend policy for constant linker-assigned GOT addresses.
pub fn moving_got(arch: bald_elf_types::Arch, relr: bool) -> bool {
    !arch.is_loongarch() && arch != bald_elf_types::Arch::Ppc32 && !arch.is_ppc64() && !(arch.is_aarch64() && relr)
}

pub fn warn_weak(
    symbols: bald_args_elf::SymbolPolicy,
    arch: bald_elf_types::Arch,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) {
    if !symbols.ld_lld && arch.is_aarch64() && symbols.dynamic_undefined_weak == Some(false) {
        diagnostics.warn(format_args!("-z nodynamic-undefined-weak ignored"));
    }
}
