use bald_args_elf::HashStyle;
use bald_elf_hash::{elf_hash, gnu_hash};
use bald_layout_dyn_common::dynamic_symbol_hashes;

#[test]
fn all_hash_styles_match_independent_byte_recurrences() {
    let data: Vec<_> = (0..1024).map(|i| (i * 113 + i / 256) as u8).collect();
    for start in 0..16 {
        let (mut elf, mut gnu) = (0u32, 5381u32);
        for len in 0..=512 {
            let name = &data[start..start + len];
            assert_eq!(dynamic_symbol_hashes(name, HashStyle::Both), (elf, gnu));
            assert_eq!(dynamic_symbol_hashes(name, HashStyle::Sysv), (elf, 0));
            assert_eq!(dynamic_symbol_hashes(name, HashStyle::Gnu), (0, gnu));
            assert_eq!((elf_hash(name), gnu_hash(name)), (elf, gnu));
            let byte = u32::from(data[start + len]);
            elf = (elf << 4).wrapping_add(byte);
            let high = elf & 0xf000_0000;
            elf ^= high >> 24;
            elf &= !high;
            gnu = gnu.wrapping_mul(33).wrapping_add(byte);
        }
    }
}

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
