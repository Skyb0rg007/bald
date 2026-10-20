use bald_elf_incr_endbr::references::direct;
use bald_elf_types::{Arch, R_AARCH64_CALL26, R_X86_64_PLT32, R_X86_64_PLTOFF64};
#[test]
fn address_arithmetic_in_data_never_proves_a_direct_branch() {
    assert!(direct(Arch::X86_64, R_X86_64_PLT32, true));
    assert!(!direct(Arch::X86_64, R_X86_64_PLT32, false));
    assert!(!direct(Arch::X86_64, R_X86_64_PLTOFF64, true));
    assert!(!direct(Arch::X86_64, R_X86_64_PLTOFF64, false));
    assert!(direct(Arch::Aarch64Be, R_AARCH64_CALL26, true));
    assert!(!direct(Arch::Aarch64Be, R_AARCH64_CALL26, false));
}
