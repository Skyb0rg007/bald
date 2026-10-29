use crate::policy::{addressed_alignment, description};
use bald_args_elf::Magic;
use bald_elf_types::Arch;

#[test]
fn shared_backend_empty_alignments_match_gnu_producers() {
    for arch in [Arch::X86, Arch::X86_64, Arch::Aarch64, Arch::Riscv64] {
        for (name, expected) in [
            (b".gnu.version".as_slice(), 2),
            (b".gnu.version_d", arch.word_size()),
            (b".gnu.version_r", arch.word_size()),
            (b".got", arch.word_size()),
            (b".got.plt", arch.word_size()),
            (b".plt", 16),
        ] {
            assert_eq!(
                description(arch, name, true, false, Magic::Normal)
                    .unwrap()
                    .2,
                expected
            );
        }
    }
    for arch in [Arch::X86, Arch::X86_64] {
        assert_eq!(
            description(arch, b".plt.got", true, false, Magic::Normal)
                .unwrap()
                .2,
            8
        );
        assert_eq!(
            description(arch, b".eh_frame", true, false, Magic::Normal)
                .unwrap()
                .2,
            arch.word_size()
        );
    }
    assert_eq!(
        description(Arch::Aarch64, b".plt", false, false, Magic::Normal)
            .unwrap()
            .2,
        0
    );
    assert_eq!(addressed_alignment(Arch::Aarch64, b".plt", false), 16);
    assert_eq!(addressed_alignment(Arch::Aarch64, b".plt", true), 1);
}
