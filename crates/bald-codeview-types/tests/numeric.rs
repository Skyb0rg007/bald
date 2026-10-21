use bald_codeview_types::numeric_end;

#[test]
fn utf8string_leaf_is_nul_terminated() {
    // LF_UTF8STRING "ab\0", then bytes that a length prefix would misread.
    let leaf = [0x1b, 0x80, b'a', b'b', 0, 0xff, 0xff];
    assert_eq!(numeric_end(&leaf, 0).unwrap(), 5);
}

#[test]
fn real16_leaf_is_two_bytes() {
    assert_eq!(numeric_end(&[0x11, 0x80, 0x00, 0x3c], 0).unwrap(), 4);
}
