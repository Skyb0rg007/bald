use bald_elf_types::{
    EM_386, EM_AARCH64, R_386_32, R_386_GOT32, R_386_GOTOFF, R_386_PC32, R_386_PLT32,
    R_AARCH64_ABS64, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_CALL26, R_AARCH64_JUMP26,
};
use bald_reloc_scan::canonical_ifunc_address;

#[test]
fn direct_ifunc_addresses_exclude_aarch64_calls_and_i386_got() {
    for kind in [R_AARCH64_ABS64, R_AARCH64_ADR_PREL_PG_HI21] {
        assert!(canonical_ifunc_address(EM_AARCH64, kind));
    }
    for kind in [R_AARCH64_CALL26, R_AARCH64_JUMP26] {
        assert!(!canonical_ifunc_address(EM_AARCH64, kind));
    }
    for kind in [R_386_32, R_386_PC32, R_386_GOTOFF] {
        assert!(canonical_ifunc_address(EM_386, kind));
    }
    assert!(!canonical_ifunc_address(EM_386, R_386_GOT32));
    assert!(!canonical_ifunc_address(EM_386, R_386_PLT32));
}
