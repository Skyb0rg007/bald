use super::dynamic_linker;
use bald_args_elf::LinkArgs;
use bald_elf_types::Arch;

#[test]
fn inferred_abi_loaders_and_explicit_overrides() {
    let std::ops::ControlFlow::Continue(parsed) =
        bald_args::parse(["input.o"].into_iter()).unwrap()
    else {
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
        (
            Arch::LoongArch32,
            1,
            "/lib32/ld-linux-loongarch-ilp32s.so.1",
        ),
        (
            Arch::LoongArch32,
            2,
            "/lib32/ld-linux-loongarch-ilp32f.so.1",
        ),
        (
            Arch::LoongArch32,
            3,
            "/lib32/ld-linux-loongarch-ilp32d.so.1",
        ),
        (Arch::Sparc64, 0, "/lib64/ld-linux.so.2"),
        (Arch::Sh4, 0, "/lib/ld-linux.so.2"),
        (Arch::Sh4Be, 0, "/lib/ld-linux.so.2"),
    ];
    for (arch, flags, expected) in cases {
        let args = LinkArgs {
            common: &common,
            elf: &elf,
        };
        assert_eq!(dynamic_linker(&args, arch, flags), expected);
        let mut explicit = elf.clone();
        explicit.layout.dynamic_linker_given = true;
        for value in ["/custom/loader", ""] {
            explicit.layout.dynamic_linker = value.into();
            let args = LinkArgs {
                common: &common,
                elf: &explicit,
            };
            assert_eq!(dynamic_linker(&args, arch, flags), value);
        }
    }
}

#[test]
fn architecture_options_are_validated_after_target_selection() {
    use bald_args_diagnostics::Diagnostics;
    use std::ffi::OsStr;
    use std::ops::ControlFlow;
    for (option, arch) in [
        ("--fix-cortex-a8", Arch::Arm),
        ("--fix-cortex-a53-843419", Arch::Aarch64),
        ("--cmse-implib", Arch::Arm),
        ("--relax-gp", Arch::Riscv64),
        ("--toc-optimize", Arch::Ppc64),
        ("--pcrel-optimize", Arch::Ppc64),
    ] {
        let diagnostics = Diagnostics::default();
        let ControlFlow::Continue(args) = bald_args::parse_with_diagnostics_and_program(
            &diagnostics,
            [option, "input.o"].into_iter(),
            Some(OsStr::new("ld.lld")),
        )
        .unwrap() else {
            panic!("expected arguments");
        };
        let args = LinkArgs {
            common: &args.common,
            elf: &args.elf,
        };
        assert!(
            super::validate_target_options(&args, arch, &diagnostics).is_ok(),
            "{option}"
        );
        assert!(
            super::validate_target_options(&args, Arch::X86_64, &diagnostics).is_err(),
            "{option}"
        );
    }
    for option in [
        "force-bti",
        "pac-plt",
        "pauth-report=warning",
        "bti-report=warning",
        "gcs=always",
        "gcs-report=warning",
    ] {
        for program in ["ld", "ld.lld"] {
            let diagnostics = Diagnostics::default();
            let ControlFlow::Continue(mut args) = bald_args::parse_with_diagnostics_and_program(
                &diagnostics,
                ["-z", option, "input.o"].into_iter(),
                Some(OsStr::new(program)),
            )
            .unwrap() else {
                panic!("expected arguments");
            };
            args.elf.linking.ld_lld = program == "ld.lld";
            let args = LinkArgs {
                common: &args.common,
                elf: &args.elf,
            };
            assert!(super::validate_target_options(&args, Arch::Aarch64, &diagnostics).is_ok());
            let unsupported = super::validate_target_options(&args, Arch::X86_64, &diagnostics);
            assert_eq!(
                unsupported.is_err(),
                program == "ld.lld",
                "{program} {option}"
            );
            assert_eq!(diagnostics.warnings(), u64::from(program == "ld"));
        }
    }
}
