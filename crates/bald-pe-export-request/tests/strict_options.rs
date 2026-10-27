use bald_pe_export_request::parse_export;

#[test]
fn noname_must_follow_ordinal_and_def_import_renames_are_not_options() {
    for invalid in [b"foo,NONAME,@3".as_slice(), b"foo,NONAME", b"foo,==bar"] {
        assert!(
            parse_export(invalid, "command line").is_err(),
            "{invalid:?}"
        );
    }
    let request = parse_export(b"foo,@3,NONAME", "command line").unwrap();
    assert_eq!(request.ordinal, Some(3));
    assert!(request.noname);
}
