use bald_layout_symbol_range::{bound_suffix, section_of_value};

#[test]
fn numeric_fallback_keeps_its_existing_adjacent_section_policy() {
    let sections = [(0x800000, 0x800004, 7), (0x800004, 0x800008, 9)];
    assert_eq!(section_of_value(&sections, 0x800004), Some(9));
    assert_eq!(section_of_value(&sections, 0x800008), Some(9));
    assert_eq!(bound_suffix(b"__stop_foo"), Some(b"foo".as_slice()));
    assert_eq!(bound_suffix(b"__start_foo"), Some(b"foo".as_slice()));
    assert_eq!(bound_suffix(b"__load_start_foo"), None);
}

#[test]
fn missing_array_bounds_share_the_section_at_the_cursor_after_a_segment_gap() {
    let sections = [(0x401000, 0x401001, 1), (0x402000, 0x402018, 2)];
    for array in ["preinit", "init", "fini"] {
        for bound in ["start", "end"] {
            let name = format!("__{array}_array_{bound}");
            let at = bald_layout_symbol_range::lookup_address(
                bald_layout_symbol_range::array_lookup_name(name.as_bytes(), &[]),
                0x402000,
                0x402018,
                8,
                true,
                true,
            );
            assert_eq!(section_of_value(&sections, at), Some(2), "{name}");
        }
    }
    // An ordinary end symbol still describes the preceding byte.
    let at = bald_layout_symbol_range::lookup_address(b"_edata", 0x402000, 0x402018, 8, true, true);
    assert_eq!(at, 0x401fff);
}
