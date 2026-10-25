use bald_pe_driver_directives::object_bytes;

#[test]
fn forced_import_roots_round_trip_raw_and_quoted_names() {
    let names = [
        b"a\xffb".as_slice(),
        b"a space",
        b"a\"quote",
        b"slash\\\"quote\\",
    ];
    let directives: Vec<_> = names
        .iter()
        .map(|name| [b"/include:__imp_".as_slice(), name].concat())
        .collect();
    let bytes = object_bytes(0x8664, directives.iter().map(Vec::as_slice)).unwrap();
    let parsed = bald_coff::CoffObject::parse("raw.obj", &bytes).unwrap();
    let actual: Vec<_> = parsed.directive_values(b"include").collect();
    let expected: Vec<_> = names
        .iter()
        .map(|name| [b"__imp_".as_slice(), name].concat())
        .collect();
    assert_eq!(actual, expected);
    assert!(object_bytes(0x8664, [b"/include:a\0b".as_slice()]).is_err());
}
