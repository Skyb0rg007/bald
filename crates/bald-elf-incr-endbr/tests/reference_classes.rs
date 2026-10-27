use bald_elf_incr_endbr::references::direct;
use bald_elf_types::{Arch, R_AARCH64_CALL26, R_X86_64_PLT32, R_X86_64_PLTOFF64};
#[test]
fn address_arithmetic_in_data_never_proves_a_direct_branch() {
    assert!(direct(
        Arch::X86_64,
        R_X86_64_PLT32,
        true,
        &[0xe8, 0, 0, 0, 0],
        1
    ));
    assert!(!direct(
        Arch::X86_64,
        R_X86_64_PLT32,
        false,
        &[0xe8, 0, 0, 0, 0],
        1
    ));
    assert!(!direct(
        Arch::X86_64,
        R_X86_64_PLTOFF64,
        true,
        &[0xe8, 0, 0, 0, 0],
        1
    ));
    assert!(!direct(
        Arch::X86_64,
        R_X86_64_PLTOFF64,
        false,
        &[0xe8, 0, 0, 0, 0],
        1
    ));
    assert!(direct(
        Arch::Aarch64Be,
        R_AARCH64_CALL26,
        true,
        &[0xe8, 0, 0, 0, 0],
        1
    ));
    assert!(!direct(
        Arch::Aarch64Be,
        R_AARCH64_CALL26,
        false,
        &[0xe8, 0, 0, 0, 0],
        1
    ));
}

#[test]
fn plt32_address_reads_inside_code_keep_indirect_landing_pads() {
    for (bytes, offset) in [
        (&[0x48, 0x8d, 0x05, 0, 0, 0, 0][..], 3),
        (&[0, 0, 0, 0][..], 0),
    ] {
        assert!(!direct(Arch::X86_64, R_X86_64_PLT32, true, bytes, offset));
    }
    for (bytes, offset) in [
        (&[0xe8, 0, 0, 0, 0][..], 1),
        (&[0xe9, 0, 0, 0, 0][..], 1),
        (&[0x0f, 0x84, 0, 0, 0, 0][..], 2),
    ] {
        assert!(direct(Arch::X86_64, R_X86_64_PLT32, true, bytes, offset));
    }
}
