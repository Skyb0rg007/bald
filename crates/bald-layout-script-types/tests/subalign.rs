use bald_layout_script_types::header_align;

#[test]
fn subalign_personalities_cover_lower_equal_and_higher_alignment() {
    for natural in [1, 16, 128] {
        assert_eq!(header_align(natural, None, false), natural);
        assert_eq!(header_align(natural, None, true), natural);
        for requested in [1, 4, 16, 256] {
            assert_eq!(header_align(natural, Some(requested), false), requested);
            assert_eq!(header_align(natural, Some(requested), true), requested);
        }
    }
}

#[cfg(target_pointer_width = "64")]
#[test]
fn per_input_subalign_policy_preserves_script_item_size() {
    assert_eq!(std::mem::size_of::<bald_layout_script_types::ScriptItem>(), 32);
}
