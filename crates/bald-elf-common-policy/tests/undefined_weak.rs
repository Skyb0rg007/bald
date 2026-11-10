use bald_args_diagnostics::Diagnostics;
use bald_elf_common_policy::dynamic_undefined_weak;
use bald_elf_types::Arch;

#[test]
fn aarch64_gnu_warns_and_ignores_both_weak_switches_only() {
    for arch in [Arch::Aarch64, Arch::Aarch64Be, Arch::X86_64, Arch::X86, Arch::Riscv32, Arch::Arm] {
        for lld in [false, true] {
            for requested in [None, Some(false), Some(true)] {
                let diagnostics = Diagnostics::default();
                diagnostics.retain_warnings();
                let ignored = !lld && arch.is_aarch64() && requested.is_some();
                assert_eq!(
                    dynamic_undefined_weak(requested, arch, lld, &diagnostics),
                    if ignored { None } else { requested }
                );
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
