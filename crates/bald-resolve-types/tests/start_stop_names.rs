use bald_resolve_types::start_stop_section_name;

#[test]
fn explicit_rename_selects_canonical_bound_identity() {
    let renamed = [(b"foo".as_slice(), b"actual".as_slice())];
    assert_eq!(start_stop_section_name(&renamed, b"foo"), b"actual");
    assert_eq!(start_stop_section_name(&renamed, b"other"), b"other");
    assert_eq!(start_stop_section_name(&[], b"foo"), b"foo");
}
