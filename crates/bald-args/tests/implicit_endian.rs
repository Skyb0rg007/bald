use bald_args::parse_with_diagnostics_and_program;
use bald_args_diagnostics::Diagnostics;
use bald_elf_types::Arch;
use std::ffi::OsStr;
use std::ops::ControlFlow;

#[test]
fn implicit_cross_emulations_follow_explicit_byte_order() {
    for (program, option, expected) in [
        ("aarch64-linux-gnu-ld", "-EB", Arch::Aarch64Be),
        ("armeb-linux-gnueabi-ld", "-EL", Arch::Arm),
        ("arm-linux-gnueabihf-ld", "-EB", Arch::ArmBe),
        ("powerpc64-linux-gnu-ld", "-EL", Arch::Ppc64),
        ("riscv64-linux-gnu-ld", "-EB", Arch::Riscv64Be),
    ] {
        let ControlFlow::Continue(args) = parse_with_diagnostics_and_program(
            &Diagnostics::default(),
            [option, "input.o"].into_iter(),
            Some(OsStr::new(program)),
        )
        .unwrap() else {
            panic!("unexpected information request");
        };
        assert_eq!(args.elf.optimization.emulation, Some(expected));
    }
}
