//! Exhaustive frozen diagnostic mapping; sparse holes and high bits retain their old meaning.
mod frozen;

#[test]
fn frozen_relocation_mapping_agrees_for_dense_sparse_and_high_values() {
    for number in (0..=65_535_u32).chain([65_536, 0x8000_0000, 0xffff_0000, u32::MAX - 1, u32::MAX])
    {
        assert_eq!(
            bald_elf_x86_64::rtype_name(number),
            frozen::rtype_name(number),
            "number={number}"
        );
    }
}
