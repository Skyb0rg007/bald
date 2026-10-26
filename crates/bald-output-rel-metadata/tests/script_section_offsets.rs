use bald_output_rel_metadata::{SymbolOptions, section_offset};

#[test]
fn elf32_truncates_typed_relative_offsets_after_the_vma_subtraction() {
    for (lld, elf32, expected) in [
        (true, true, 0xffff_f000),
        (true, false, u64::MAX - 0xfff),
        (false, true, 0xffff_f000),
        (false, false, u64::MAX - 0xfff),
    ] {
        let options = SymbolOptions {
            lld,
            elf32,
            ..Default::default()
        };
        assert_eq!(section_offset(0, 0x1000, options), expected);
        assert_eq!(section_offset(0x1004, 0x1000, options), 4);
    }
}
