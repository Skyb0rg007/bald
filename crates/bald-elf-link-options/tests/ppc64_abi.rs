mod support;

use bald_elf_types::Arch;

fn options(lld: bool, big_endian: bool, abi: u32) -> anyhow::Result<(Arch, u32)> {
    support::dso_link(
        "abi.so",
        bald_elf_types::EM_PPC64,
        abi,
        big_endian,
        |elf| elf.linking.ld_lld = lld,
        |options| (options.target.arch, options.target.e_flags),
    )
}

#[test]
fn lld_library_flags_do_not_override_the_elfv2_output_abi() {
    for big in [false, true] {
        let expected = if big { Arch::Ppc64Be } else { Arch::Ppc64 };
        for abi in [0, 1, 2] {
            assert_eq!(options(true, big, abi).unwrap(), (expected, 2));
        }
    }
}

#[test]
fn gnu_preserves_neutral_and_explicit_abi_flags() {
    for big in [false, true] {
        for abi in [0, 1, 2] {
            let expected = if !big {
                Arch::Ppc64
            } else if abi == 2 {
                Arch::Ppc64Be
            } else {
                Arch::Ppc64V1
            };
            assert_eq!(options(false, big, abi).unwrap(), (expected, abi));
        }
    }
}
