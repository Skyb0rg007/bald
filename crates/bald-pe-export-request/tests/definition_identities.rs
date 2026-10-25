use bald_pe_export_request::{parse_explicit_export, parse_export};

#[test]
fn framed_definition_names_reach_export_requests_losslessly() {
    let request = parse_explicit_export(b"\0a,b\0c=d\0x=x,@7,DATA,PRIVATE\0\0\0", "DEF").unwrap();
    assert_eq!((&*request.name, &*request.target), ("a,b", "c=d"));
    assert_eq!(request.ordinal, Some(7));
    assert!(request.data && request.private);
    assert!(!request.forwarder);
    let request = parse_explicit_export(b"\0a=b\0other.foo\0x=x\x001c,d\x001e,f\0", "DEF").unwrap();
    assert!(request.forwarder);
    assert_eq!(request.import_name(), Some("c,d"));
    assert_eq!(request.export_as(), Some("e,f"));
    let request = parse_explicit_export(b"\0a.b,c\0a.b,c\0x\0\0\0", "DEF").unwrap();
    assert!(!request.forwarder);
}

#[test]
fn command_line_and_directive_grammar_stays_separate() {
    assert!(parse_export(b"a,b", "command line").is_err());
    let request = parse_export(b"a=b", "command line").unwrap();
    assert_eq!((&*request.name, &*request.target), ("a", "b"));
    for malformed in [
        b"\0".as_slice(),
        b"\0a\0b\0x=x\0\0",
        b"\0a\0b\0x=x\0\0\0trailing",
    ] {
        assert!(parse_explicit_export(malformed, "DEF").is_err());
    }
}
