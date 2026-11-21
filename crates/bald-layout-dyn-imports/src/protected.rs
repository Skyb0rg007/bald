//! GNU backend policy for executable references to protected DSO definitions.
use bald_elf_types::Arch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FunctionAddress {
    Refuse,
    Warn,
    Accept,
}
#[derive(Clone, Copy)]
pub struct Backend {
    /// These upstream GNU backends permit COPY and diagnose its split storage.
    /// Bald rejects protected COPY instead; this records the upstream policy.
    pub(crate) copy_with_warning: bool,
    pub function_address: FunctionAddress,
}

/// ARM and RISC-V use BFD's warning-only protected COPY policy and permit
/// canonical function entries silently. Keep other established target policies.
pub(crate) const fn gnu(arch: Arch) -> Backend {
    match arch {
        Arch::Arm
        | Arch::ArmBe
        | Arch::Riscv32
        | Arch::Riscv32Be
        | Arch::Riscv64
        | Arch::Riscv64Be
        | Arch::Ppc32
        | Arch::S390x
        | Arch::Sparc64 => Backend { copy_with_warning: true, function_address: FunctionAddress::Accept },
        Arch::M68k | Arch::Sh4 | Arch::Sh4Be => {
            Backend { copy_with_warning: false, function_address: FunctionAddress::Warn }
        }
        Arch::X86
        | Arch::X86_64
        | Arch::Aarch64
        | Arch::Aarch64Be
        | Arch::Ppc64
        | Arch::Ppc64Be
        | Arch::Ppc64V1
        | Arch::LoongArch32
        | Arch::LoongArch64 => Backend { copy_with_warning: false, function_address: FunctionAddress::Refuse },
    }
}

#[cfg(test)]
mod tests {
    use super::{FunctionAddress, gnu};
    use bald_elf_types::Arch;
    #[test]
    fn known_gnu_backends_keep_independent_copy_and_canonical_policies() {
        for arch in [
            Arch::Arm,
            Arch::ArmBe,
            Arch::Riscv32,
            Arch::Riscv32Be,
            Arch::Riscv64,
            Arch::Riscv64Be,
            Arch::Ppc32,
            Arch::S390x,
            Arch::Sparc64,
        ] {
            assert!(gnu(arch).copy_with_warning);
            assert_eq!(gnu(arch).function_address, FunctionAddress::Accept);
        }
        for arch in [Arch::M68k, Arch::Sh4, Arch::Sh4Be] {
            assert!(!gnu(arch).copy_with_warning);
            assert_eq!(gnu(arch).function_address, FunctionAddress::Warn);
        }
        for arch in [
            Arch::X86,
            Arch::X86_64,
            Arch::Aarch64,
            Arch::Aarch64Be,
            Arch::Ppc64,
            Arch::Ppc64Be,
            Arch::Ppc64V1,
            Arch::LoongArch32,
            Arch::LoongArch64,
        ] {
            assert!(!gnu(arch).copy_with_warning);
            assert_eq!(gnu(arch).function_address, FunctionAddress::Refuse);
        }
    }
}
