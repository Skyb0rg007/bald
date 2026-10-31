use bald_pe_implib::gnu_definition_file;

#[test]
fn gnu_module_header_requires_an_input_name_and_includes_base() {
    assert_eq!(
        gnu_definition_file(None, &[], Some(true), 0x400000),
        b"EXPORTS\n"
    );
    assert_eq!(
        gnu_definition_file(Some(b"a b.dll"), &[], Some(false), 0x180000000),
        b"LIBRARY \"a b.dll\" BASE=0x180000000\nEXPORTS\n"
    );
    assert_eq!(
        gnu_definition_file(Some(b"a.dll"), &[], None, 0x400000),
        b"LIBRARY a.dll\nEXPORTS\n"
    );
}
