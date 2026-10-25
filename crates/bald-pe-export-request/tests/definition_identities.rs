use bald_pe_export_request::parse_export;

#[test]
fn command_line_and_directive_grammar_stays_separate() {
    assert!(parse_export(b"a,b", "command line").is_err());
    let request = parse_export(b"a=b", "command line").unwrap();
    assert_eq!(
        (request.name.as_slice(), request.target.as_slice()),
        (b"a".as_slice(), b"b".as_slice())
    );
}
