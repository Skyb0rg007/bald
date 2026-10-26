use bald_script_parse::parse_linking_bytes_for;

#[test]
fn embedded_version_keeps_quoted_bytes_and_comment_boundaries() {
    let body = b" V1 { global: \"raw\xff\x80\xc3{}\"; /* }\xff */ local: *; }; ";
    let source = [b"VERSION {".as_slice(), body, b"}"].concat();
    for lld in [false, true] {
        let script = parse_linking_bytes_for(&source, None, false, lld).unwrap();
        assert_eq!(script.version, [body.to_vec()]);
    }
    assert!(
        parse_linking_bytes_for(b"VERSION { V1 { global: \"raw\xff", None, false, false).is_err()
    );
}
