use super::Arch;

/// An ELF emulation constrains class and machine as well as byte order.
/// Floating-ABI suffixes do not override the input e_flags ABI selector.
impl Arch {
    pub fn from_emulation(name: &str) -> Option<Self> {
        Some(match name.strip_suffix("_fbsd").unwrap_or(name) {
            "elf_x86_64" | "elf_amd64" => Arch::X86_64,
            "elf_i386" => Arch::X86,
            "aarch64linux" | "aarch64elf" => Arch::Aarch64,
            "aarch64linuxb" | "aarch64elfb" => Arch::Aarch64Be,
            "elf64lriscv" | "elf64lriscv_lp64f" | "elf64lriscv_lp64" => Arch::Riscv64,
            "elf64briscv" | "elf64briscv_lp64f" | "elf64briscv_lp64" => Arch::Riscv64Be,
            "elf32lriscv" | "elf32lriscv_ilp32f" | "elf32lriscv_ilp32" => Arch::Riscv32,
            "elf32briscv" | "elf32briscv_ilp32f" | "elf32briscv_ilp32" => Arch::Riscv32Be,
            "elf64loongarch" => Arch::LoongArch64,
            "elf32loongarch" => Arch::LoongArch32,
            "armelf_linux_eabi" | "armelf" | "armelf_linux" => Arch::Arm,
            "armelfb_linux_eabi" | "armelfb" => Arch::ArmBe,
            "elf64lppc" => Arch::Ppc64,
            "elf64ppc" => Arch::Ppc64V1,
            "elf32ppc" | "elf32ppclinux" => Arch::Ppc32,
            "elf64_s390" => Arch::S390x,
            "elf64_sparc" => Arch::Sparc64,
            "shlelf_linux" | "shlelf" => Arch::Sh4,
            "shelf_linux" | "shelf" => Arch::Sh4Be,
            "m68kelf" => Arch::M68k,
            _ => return None,
        })
    }
}
