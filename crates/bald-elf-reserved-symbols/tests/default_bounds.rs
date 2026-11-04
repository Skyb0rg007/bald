use bald_elf_reserved_symbols::{Policy, gnu_bound};
use bald_elf_types::Arch;
#[test]
fn gnu_shared_and_executable_bound_sets_follow_target_scripts() {
    for arch in [Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
        let policy = Policy { arch: Some(arch), lld: false, standard: true, tls: true };
        assert!(policy.defines_image(b"__tdata_start", true, false, true));
        assert!(!policy.defines_image(b"__tdata_start", true, true, true));
        for name in [b"__DATA_BEGIN__".as_slice(), b"__SDATA_BEGIN__", b"__BSS_END__"] {
            assert!(gnu_bound(name).is_some());
            assert_eq!(policy.defines_image(name, true, false, true), arch == Arch::Riscv64);
            assert!(!policy.defines_image(name, true, true, true));
        }
    }
}

#[test]
fn replacing_gnu_scripts_must_provide_their_own_array_bounds() {
    for lld in [false, true] {
        for standard in [false, true] {
            let policy = Policy { arch: Some(Arch::X86_64), lld, standard, tls: false };
            for name in [
                b"__preinit_array_start".as_slice(),
                b"__preinit_array_end",
                b"__init_array_start",
                b"__init_array_end",
                b"__fini_array_start",
                b"__fini_array_end",
            ] {
                assert_eq!(policy.defines_image(name, false, false, false), lld || standard);
                assert_eq!(policy.defines_image(name, true, true, true), lld);
            }
            assert!(policy.defines(b"_GLOBAL_OFFSET_TABLE_"));
        }
    }
}
