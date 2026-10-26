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
