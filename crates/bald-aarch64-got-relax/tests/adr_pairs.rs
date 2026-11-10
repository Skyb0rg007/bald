use bald_aarch64_got_relax::{adr_pair, relaxed};
use bald_elf_abi::{Rela, Sym};
use bald_elf_types::{
    R_AARCH64_ADD_ABS_LO12_NC, R_AARCH64_ADR_GOT_PAGE, R_AARCH64_ADR_PREL_PG_HI21, R_AARCH64_LD64_GOT_LO12_NC, SHN_ABS,
    STT_OBJECT,
};
use bald_reloc_records::Relocations;

fn rela(offset: u64, rtype: u32) -> Rela {
    Rela { r_offset: offset, r_info: (7 << 32) | u64::from(rtype), r_addend: 0 }
}

#[test]
fn adr_rewrite_requires_matching_relocations_and_registers() {
    let pair = [rela(0, R_AARCH64_ADR_PREL_PG_HI21), rela(4, R_AARCH64_ADD_ABS_LO12_NC)];
    let code: Vec<_> = [0x9000_0003u32, 0x9100_0063].into_iter().flat_map(u32::to_le_bytes).collect();
    for index in 0..2 {
        assert_eq!(adr_pair::<false>(&Relocations::Full(&pair), index, &code), Some((index == 0, 3)));
        for cut in 0..8 {
            assert_eq!(adr_pair::<false>(&Relocations::Full(&pair), index, &code[..cut]), None);
        }
    }
    for broken in [
        [pair[0], Rela { r_info: pair[1].r_info + (1 << 32), ..pair[1] }],
        [pair[0], Rela { r_addend: 1, ..pair[1] }],
        [pair[0], Rela { r_offset: 8, ..pair[1] }],
        [Rela { r_offset: u64::MAX, ..pair[0] }, pair[1]],
    ] {
        assert_eq!(adr_pair::<false>(&Relocations::Full(&broken), 0, &code), None);
        assert_eq!(adr_pair::<false>(&Relocations::Full(&broken), 1, &code), None);
    }
    for second in [0x9100_0062u32, 0x9100_0043, 0xd100_0063, 0x9140_0063] {
        let code: Vec<_> = [0x9000_0003u32, second].into_iter().flat_map(u32::to_le_bytes).collect();
        assert_eq!(adr_pair::<false>(&Relocations::Full(&pair), 0, &code), None);
    }
}

#[test]
fn absolute_got_targets_relax_only_in_position_dependent_outputs() {
    let pair = [rela(0, R_AARCH64_ADR_GOT_PAGE), rela(4, R_AARCH64_LD64_GOT_LO12_NC)];
    let code: Vec<_> = [0x9000_0003u32, 0xf940_0063].into_iter().flat_map(u32::to_le_bytes).collect();
    let absolute =
        Sym { st_name: 0, st_info: STT_OBJECT, st_other: 0, st_shndx: SHN_ABS, st_value: 0x1234, st_size: 0 };
    for index in 0..2 {
        assert!(relaxed(&Relocations::Full(&pair), index, &code, &absolute, None, false));
        assert!(!relaxed(&Relocations::Full(&pair), index, &code, &absolute, None, true));
        assert_eq!(adr_pair::<true>(&Relocations::Full(&pair), index, &code), Some((index == 0, 3)));
    }
}
