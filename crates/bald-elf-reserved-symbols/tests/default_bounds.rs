use bald_elf_reserved_symbols::{Policy, gnu_bound};
use bald_elf_types::Arch;
#[test]
fn gnu_shared_and_executable_bound_sets_follow_target_scripts() {
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
        let policy = Policy {
            arch: Some(arch),
            lld: false,
            standard: true,
            tls: true,
        };
        assert!(policy.defines_image(b"__tdata_start", true, false, true));
        assert!(!policy.defines_image(b"__tdata_start", true, true, true));
        for name in [
            b"__DATA_BEGIN__".as_slice(),
            b"__SDATA_BEGIN__",
            b"__BSS_END__",
        ] {
            assert!(gnu_bound(name).is_some());
            assert_eq!(
                policy.defines_image(name, true, false, true),
                arch == Arch::Riscv64
            );
            assert!(!policy.defines_image(name, true, true, true));
        }
    }
}
