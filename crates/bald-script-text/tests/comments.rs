use bald_script_text::decode;

#[test]
fn ignored_bytes_do_not_require_an_encoding() {
    for source in [
        b"/*\xff*/ ENTRY(main)".as_slice(),
        b"#\xc3\nENTRY(main)",
        b"/*\xff\"*/ ENTRY(main)",
    ] {
        let decoded = decode(source.to_vec()).unwrap();
        assert_eq!(decoded.len(), source.len());
        assert!(decoded.ends_with("ENTRY(main)"));
    }
}

#[test]
fn tokens_and_quoted_comment_markers_remain_strict() {
    for source in [
        b"INPUT(\"\xff\")".as_slice(),
        b"INPUT(\"/*\xff*/\")",
        b"INPUT(\xff)",
        b"/*ok*/\xff",
    ] {
        assert!(decode(source.to_vec()).is_err());
    }
}

#[test]
fn valid_text_retains_its_allocation_and_bytes() {
    let source = "/*日本語*/ INPUT(\"é.o\")".to_owned();
    let pointer = source.as_ptr();
    let decoded = decode(source.into_bytes()).unwrap();
    assert_eq!(decoded.as_ptr(), pointer);
    assert_eq!(decoded, "/*日本語*/ INPUT(\"é.o\")");
}

#[test]
#[cfg(unix)]
fn sysroot_prefixes_preserve_native_tail_bytes() {
    use std::os::unix::ffi::OsStrExt;
    for bytes in [
        b"=/raw\xff.o".as_slice(),
        b"$SYSROOT/raw\xff.o",
        b"${SYSROOT}/raw\xff.o",
    ] {
        let input = bald_script_text::native_path(bytes).unwrap();
        let tail = bald_script_text::sysroot_tail(&input).unwrap();
        assert_eq!(tail.as_os_str().as_bytes(), b"raw\xff.o");
    }
}
