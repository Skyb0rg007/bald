use bald_symbol_pattern::Pattern;
#[test]
fn byte_policies_preserve_literal_escapes_globs_and_expression_identity() {
    let escaped = Pattern::parse_bytes(b"foo\xff\\*", false).unwrap();
    assert_eq!(escaped.exact_name(), Some(b"foo\xff*".as_slice()));
    assert!(!escaped.is_wildcard());
    let glob = Pattern::parse_bytes(b"foo\xff*", false).unwrap();
    assert!(glob.matches(b"foo\xfftail"));
    assert!(!glob.matches(b"foo\xef\xbf\xbdtail"));
    assert_eq!(glob.expression_bytes().as_ref(), b"foo\xff*");
    assert!(Pattern::parse_bytes(b"foo\xff[", true).is_err());
}
