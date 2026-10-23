#[test]
#[cfg(target_pointer_width = "64")]
fn dependent_library_flag_uses_existing_metadata_padding() {
    assert_eq!(std::mem::size_of::<bald_input_scan::MemberScan<'_>>(), 40);
    assert_eq!(std::mem::size_of::<bald_input_types::MemberUnit<'_>>(), 80);
}
