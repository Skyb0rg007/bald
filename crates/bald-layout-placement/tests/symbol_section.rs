use bald_elf_types::{SHN_ABS, SHN_LORESERVE, SHN_XINDEX};
use bald_layout_placement::symbol_section;

#[test]
fn omitted_definition_and_extended_indices_remain_distinct() {
    assert_eq!(symbol_section(0), (SHN_ABS, 0));
    assert_eq!(symbol_section(1), (1, 1));
    let last = u32::from(SHN_LORESERVE) - 1;
    assert_eq!(symbol_section(last), (last as u16, last));
    for index in [u32::from(SHN_LORESERVE), u32::from(u16::MAX), u32::MAX] {
        assert_eq!(symbol_section(index), (SHN_XINDEX, index));
    }
}
