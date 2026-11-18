use bald_args_diagnostics::Diagnostics;
use bald_elf_common_policy::{requested_undefined_weak, targets::symbol_policy};
use bald_elf_types::Arch;

#[test]
fn gnu_warns_and_ignores_weak_switches_outside_x86_and_powerpc() {
    for arch in [
        Arch::Aarch64,
        Arch::Aarch64Be,
        Arch::X86_64,
        Arch::X86,
        Arch::Riscv32,
        Arch::Riscv32Be,
        Arch::Riscv64,
        Arch::Riscv64Be,
        Arch::Arm,
        Arch::ArmBe,
        Arch::S390x,
        Arch::Sparc64,
        Arch::M68k,
        Arch::LoongArch32,
        Arch::LoongArch64,
        Arch::Sh4,
        Arch::Sh4Be,
        Arch::Ppc32,
        Arch::Ppc64,
        Arch::Ppc64Be,
        Arch::Ppc64V1,
    ] {
        for lld in [false, true] {
            for requested in [None, Some(false), Some(true)] {
                let diagnostics = Diagnostics::default();
                diagnostics.retain_warnings();
                let implemented = matches!(
                    arch,
                    Arch::X86 | Arch::X86_64 | Arch::Ppc32 | Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1
                );
                let ignored = !lld && !implemented && requested.is_some();
                assert_eq!(
                    requested_undefined_weak(requested, (arch, lld, false), &diagnostics),
                    if ignored { None } else { requested }
                );
                let normalized = symbol_policy(
                    bald_args_elf::SymbolPolicy {
                        dynamic_undefined_weak: requested,
                        ld_lld: lld,
                        ..Default::default()
                    },
                    arch,
                );
                assert_eq!(normalized.dynamic_undefined_weak, if ignored { None } else { requested });
                let warnings = diagnostics.take_retained_warnings();
                if ignored {
                    let keyword =
                        if requested == Some(true) { "dynamic-undefined-weak" } else { "nodynamic-undefined-weak" };
                    assert_eq!(warnings, [format!("-z {keyword} ignored")]);
                } else {
                    assert!(warnings.is_empty());
                }
            }
        }
    }
}
