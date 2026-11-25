mod support;

use bald_elf_types::{Arch, EM_AARCH64, EM_SPARCV9};

fn target(lld: bool, machine: u16, big: bool, emulation: Option<Arch>, order: Option<bool>) -> anyhow::Result<Arch> {
    support::dso_link(
        "input.so",
        machine,
        0,
        big,
        |elf| {
            elf.linking.ld_lld = lld;
            elf.optimization.emulation = emulation;
            elf.optimization.big_endian = order;
        },
        |options| options.target.arch,
    )
}

#[test]
fn fixed_endian_byte_order_policy_applies_to_explicit_emulations_too() {
    for lld in [false, true] {
        for emulation in [None, Some(Arch::Sparc64)] {
            for order in [None, Some(false), Some(true)] {
                assert_eq!(target(lld, EM_SPARCV9, true, emulation, order).unwrap(), Arch::Sparc64);
            }
        }
    }
}

#[test]
fn ignored_byte_order_does_not_override_machine_or_biendian_target_identity() {
    for lld in [false, true] {
        for order in [None, Some(false), Some(true)] {
            assert!(target(lld, EM_SPARCV9, true, Some(Arch::X86_64), order).is_err());
        }
        assert!(target(lld, EM_AARCH64, true, Some(Arch::Aarch64), None).is_err());
    }
    assert!(target(false, EM_AARCH64, true, Some(Arch::Aarch64Be), Some(false)).is_err());
    assert!(target(false, EM_AARCH64, false, Some(Arch::Aarch64), Some(true)).is_err());
}
