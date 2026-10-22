use super::padding;
use bald_elf_types::Arch;

#[test]
fn bounded_padding_reads_equal_the_actual_complete_fill() {
    for (arch, lld) in [
        Arch::X86_64,
        Arch::X86,
        Arch::Aarch64,
        Arch::Aarch64Be,
        Arch::Riscv64,
        Arch::Riscv32,
        Arch::Riscv64Be,
        Arch::Ppc64,
        Arch::Ppc64Be,
        Arch::Arm,
        Arch::ArmBe,
        Arch::Sh4,
        Arch::Sh4Be,
        Arch::S390x,
        Arch::Sparc64,
        Arch::M68k,
        Arch::LoongArch64,
    ]
    .into_iter()
    .flat_map(|arch| [(arch, false), (arch, true)])
    {
        for start in 0..8 {
            for len in 0..35 {
                let mut expected = vec![0xff; len];
                bald_elf_code_fill::code_fill_for(arch, lld, &mut expected, start as u64);
                for from in 0..=len {
                    for count in 0..=(len - from).min(8) {
                        let mut actual = vec![0xff; count];
                        padding(arch, lld, &mut actual, start + from, start..start + len).unwrap();
                        assert_eq!(
                            actual,
                            expected[from..from + count],
                            "{arch:?}: start={start} len={len} from={from} count={count}"
                        );
                    }
                }
            }
        }
    }
}
