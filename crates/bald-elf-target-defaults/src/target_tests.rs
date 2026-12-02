use super::dynamic_linker;
use bald_args_elf::LinkArgs;
use bald_elf_types::Arch;

#[test]
fn inferred_abi_loaders_and_explicit_overrides() {
    let std::ops::ControlFlow::Continue(parsed) = bald_args::parse_with_diagnostics_and_program(
        &Default::default(),
        ["input.o"].into_iter(),
        Some(std::ffi::OsStr::new("ld.bfd")),
    )
    .unwrap() else {
        panic!("expected link arguments")
    };
    let common = parsed.common;
    let mut elf = parsed.elf;
    // A nonempty parser default enables target inference.
    elf.layout.dynamic_linker = "default".into();
    let cases = [
        (Arch::X86_64, 0, "/lib64/ld-linux-x86-64.so.2"),
        (Arch::X86, 0, "/lib/ld-linux.so.2"),
        (Arch::Aarch64, 0, "/lib/ld-linux-aarch64.so.1"),
        (Arch::Aarch64Be, 0, "/lib/ld-linux-aarch64_be.so.1"),
        (Arch::Arm, 0, "/lib/ld-linux.so.3"),
        (Arch::ArmBe, 0x400, "/lib/ld-linux-armhf.so.3"),
        (Arch::Riscv64, 0, "/lib/ld-linux-riscv64-lp64.so.1"),
        (Arch::Riscv64Be, 2, "/lib/ld-linux-riscv64-lp64f.so.1"),
        (Arch::Riscv64, 4, "/lib/ld-linux-riscv64-lp64d.so.1"),
        (Arch::Riscv32, 0, "/lib/ld-linux-riscv32-ilp32.so.1"),
        (Arch::Riscv32Be, 2, "/lib/ld-linux-riscv32-ilp32f.so.1"),
        (Arch::Riscv32, 4, "/lib/ld-linux-riscv32-ilp32d.so.1"),
        (Arch::Ppc64V1, 0, "/lib64/ld64.so.1"),
        (Arch::Ppc64, 0, "/lib64/ld64.so.2"),
        (Arch::Ppc64Be, 0, "/lib64/ld64.so.2"),
        (Arch::S390x, 0, "/lib/ld64.so.1"),
        (Arch::Ppc32, 0, "/lib/ld.so.1"),
        (Arch::M68k, 0, "/lib/ld.so.1"),
        (Arch::LoongArch64, 1, "/lib64/ld-linux-loongarch-lp64s.so.1"),
        (Arch::LoongArch64, 2, "/lib64/ld-linux-loongarch-lp64f.so.1"),
        (Arch::LoongArch64, 3, "/lib64/ld-linux-loongarch-lp64d.so.1"),
        (Arch::LoongArch32, 1, "/lib32/ld-linux-loongarch-ilp32s.so.1"),
        (Arch::LoongArch32, 2, "/lib32/ld-linux-loongarch-ilp32f.so.1"),
        (Arch::LoongArch32, 3, "/lib32/ld-linux-loongarch-ilp32d.so.1"),
        (Arch::Sparc64, 0, "/lib64/ld-linux.so.2"),
        (Arch::Sh4, 0, "/lib/ld-linux.so.2"),
        (Arch::Sh4Be, 0, "/lib/ld-linux.so.2"),
    ];
    for (arch, flags, expected) in cases {
        let args = LinkArgs { common: &common, elf: &elf };
        assert_eq!(dynamic_linker(&args, arch, flags), expected);
        let mut explicit = elf.clone();
        explicit.layout.dynamic_linker_given = true;
        for value in ["/custom/loader", ""] {
            explicit.layout.dynamic_linker = value.into();
            let args = LinkArgs { common: &common, elf: &explicit };
            assert_eq!(dynamic_linker(&args, arch, flags), value);
        }
    }
}

#[test]
fn freebsd_output_format_brands_the_image() {
    let std::ops::ControlFlow::Continue(parsed) = bald_args::parse(["input.o"].into_iter()).unwrap() else {
        panic!("expected arguments")
    };
    let mut elf = parsed.elf;
    elf.linking.ld_lld = true;
    elf.script.script_targets.push("elf64-littleaarch64-freebsd".into());
    let args = LinkArgs { common: &parsed.common, elf: &elf };
    assert_eq!(super::osabi(&args, &[], &[], &[], &[]), 9);
}

#[test]
fn compact_lld_pages_override_explicit_sizes_without_changing_gnu() {
    use bald_args_elf::Magic;
    let std::ops::ControlFlow::Continue(mut parsed) = bald_args::parse(["input.o"].into_iter()).unwrap() else {
        panic!("expected arguments")
    };
    parsed.elf.layout.max_page_size = Some(65536);
    parsed.elf.linking.z_flags.common_page_size = Some(16384);
    for lld in [false, true] {
        parsed.elf.linking.ld_lld = lld;
        for magic in [Magic::Normal, Magic::NMagic, Magic::OMagic] {
            parsed.elf.layout.magic = magic;
            let args = LinkArgs { common: &parsed.common, elf: &parsed.elf };
            assert_eq!(
                super::max_page_size(&args, Arch::Arm, false, &Default::default()),
                if lld && magic != Magic::Normal { 1 } else { 65536 }
            );
        }
    }
}
