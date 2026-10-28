use bald_elf_hash::{elf_hash, gnu_hash};
use bald_layout_dyn_common::dynamic_symbol_hashes;
#[test]
fn combined_dynamic_hashes_match_independent_hashes() {
    for name in [
        b"".as_slice(),
        b"main".as_slice(),
        b"_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$".as_slice(),
    ] {
        assert_eq!(
            dynamic_symbol_hashes(name, bald_args_elf::HashStyle::Both),
            (elf_hash(name), gnu_hash(name))
        );
        assert_eq!(
            dynamic_symbol_hashes(name, bald_args_elf::HashStyle::Sysv),
            (elf_hash(name), 0)
        );
        assert_eq!(
            dynamic_symbol_hashes(name, bald_args_elf::HashStyle::Gnu),
            (0, gnu_hash(name))
        );
    }
}
