use bald_layout_script_types::header_align;

#[test]
fn subalign_personalities_cover_lower_equal_and_higher_alignment() {
    for natural in [1, 16, 128] {
        assert_eq!(header_align(natural, None, false), natural);
        assert_eq!(header_align(natural, None, true), natural);
        for requested in [1, 4, 16, 256] {
            assert_eq!(
                header_align(natural, Some(requested), false),
                natural.max(requested)
            );
            assert_eq!(header_align(natural, Some(requested), true), requested);
        }
    }
}
