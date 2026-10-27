use bald_elf_types::Arch;
use bald_output_patch::gnu_stack_align;

/// BFD's `elf_backend_stack_align`: 16 by default (elfxx-target.h), 8 for
/// SH (elf32-sh.c); lld writes 0 everywhere.
#[test]
fn gnu_stack_alignment_is_bfds_per_target_and_zero_for_lld() {
    for arch in [
        Arch::X86_64,
        Arch::X86,
        Arch::Aarch64,
        Arch::Riscv64,
        Arch::Ppc64,
        Arch::S390x,
    ] {
        assert_eq!(gnu_stack_align(arch, false), 16, "{arch:?}");
        assert_eq!(gnu_stack_align(arch, true), 0, "{arch:?}");
    }
    for arch in [Arch::Sh4, Arch::Sh4Be] {
        assert_eq!(gnu_stack_align(arch, false), 8, "{arch:?}");
        assert_eq!(gnu_stack_align(arch, true), 0, "{arch:?}");
    }
}
