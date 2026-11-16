//! Target-specific ELF header and loader defaults.
#![forbid(clippy::pub_use)]
use bald_args_elf::LinkArgs;
use bald_elf_types::Arch;
/// Compact LLD images use byte-sized pages, including linker-script
/// constants. LLD warns about an `--image-base` off that page size.
pub fn max_page_size(
    args: &LinkArgs<'_, '_>,
    arch: Arch,
    bare: bool,
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> u64 {
    if args.elf.linking.ld_lld && args.elf.layout.magic != bald_args_elf::Magic::Normal {
        return 1;
    }
    let page = args.elf.layout.max_page_size.unwrap_or_else(|| {
        (if bare && arch.is_arm() { 4096 } else { arch.default_max_page_size() })
            .max(args.elf.linking.z_flags.common_page_size.filter(|_| !args.elf.linking.ld_lld).unwrap_or(0))
    });
    if args.elf.linking.ld_lld
        && let Some(base) = args.common.image_base.filter(|base| page != 0 && base % page != 0)
    {
        diagnostics.warn(format_args!("--image-base: address isn't multiple of page size: {base:#x}"));
    }
    page
}
/// PT_INTERP: an explicit path, no path after `--no-dynamic-linker`, or the
/// target's glibc loader inferred as GCC does, rather than GNU ld's defaults.
pub fn dynamic_linker<'a>(args: &'a LinkArgs<'_, '_>, arch: Arch, e_flags: u32) -> &'a str {
    let given = &args.elf.layout.dynamic_linker;
    if args.elf.layout.dynamic_linker_given || given.is_empty() {
        return given;
    }
    if args.elf.linking.ld_lld {
        return "";
    }
    let riscv = e_flags & 0x6;
    let loongarch = e_flags & bald_elf_loongarch::EF_LOONGARCH_ABI_MODIFIER_MASK;
    match arch {
        Arch::X86_64 => "/lib64/ld-linux-x86-64.so.2",
        Arch::X86 => "/lib/ld-linux.so.2",
        Arch::Aarch64 => "/lib/ld-linux-aarch64.so.1",
        Arch::Aarch64Be => "/lib/ld-linux-aarch64_be.so.1",
        Arch::Riscv64 | Arch::Riscv64Be => match riscv {
            0 => "/lib/ld-linux-riscv64-lp64.so.1",
            2 => "/lib/ld-linux-riscv64-lp64f.so.1",
            _ => "/lib/ld-linux-riscv64-lp64d.so.1",
        },
        Arch::Riscv32 | Arch::Riscv32Be => match riscv {
            0 => "/lib/ld-linux-riscv32-ilp32.so.1",
            2 => "/lib/ld-linux-riscv32-ilp32f.so.1",
            _ => "/lib/ld-linux-riscv32-ilp32d.so.1",
        },
        Arch::Arm | Arch::ArmBe => bald_elf_arm::default_interpreter(e_flags),
        Arch::Ppc64 | Arch::Ppc64Be => "/lib64/ld64.so.2",
        Arch::Ppc64V1 => "/lib64/ld64.so.1",
        Arch::S390x => "/lib/ld64.so.1",
        Arch::Ppc32 | Arch::M68k => "/lib/ld.so.1",
        Arch::LoongArch64 => match loongarch {
            1 => "/lib64/ld-linux-loongarch-lp64s.so.1",
            2 => "/lib64/ld-linux-loongarch-lp64f.so.1",
            _ => "/lib64/ld-linux-loongarch-lp64d.so.1",
        },
        Arch::LoongArch32 => match loongarch {
            1 => "/lib32/ld-linux-loongarch-ilp32s.so.1",
            2 => "/lib32/ld-linux-loongarch-ilp32f.so.1",
            _ => "/lib32/ld-linux-loongarch-ilp32d.so.1",
        },
        Arch::Sparc64 => "/lib64/ld-linux.so.2",
        Arch::Sh4 | Arch::Sh4Be => "/lib/ld-linux.so.2",
    }
}

/// LLD inherits the first ELF input's ABI only without explicit emulation.
pub fn osabi(
    args: &LinkArgs<'_, '_>,
    files: &[bald_input_types::FileRef<'_>],
    dsos: &[bald_dynamic::SharedObject<'_>],
    file_indices: &[usize],
    dso_indices: &[usize],
) -> u8 {
    if args.elf.linking.ld_lld && args.elf.script.script_targets.first().is_some_and(|name| name.ends_with("-freebsd"))
    {
        return 9;
    }
    args.elf.optimization.osabi.unwrap_or_else(|| {
        if args.elf.linking.ld_lld
            && (args.elf.optimization.emulation.is_some() || !args.elf.script.script_targets.is_empty())
        {
            0
        } else if args.elf.linking.ld_lld {
            let object = files.iter().zip(file_indices).map(|(f, &i)| (i, f.data[7]));
            let shared = dsos.iter().zip(dso_indices).map(|(d, &i)| (i, d.osabi()));
            object.chain(shared).filter(|&(_, abi)| abi != 0).min_by_key(|&(i, _)| i).map_or(0, |(_, abi)| abi)
        } else {
            0
        }
    })
}
#[cfg(test)]
mod target_tests;
