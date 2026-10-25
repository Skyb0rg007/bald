use bald_symbol_pattern::bytes::BytePattern;

#[test]
fn constructors_cache_exact_and_wildcard_semantics() {
    assert_eq!(size_of::<BytePattern>(), size_of::<Vec<u8>>());
    for pattern in [
        BytePattern::new(br"_f\oo".to_vec()),
        BytePattern::from(r"_f\oo"),
        BytePattern::from(r"_f\oo".to_owned()),
        BytePattern::parse(br"_f\oo".to_vec()).unwrap(),
    ] {
        assert!(pattern.matches(br"_f\oo"));
        assert!(!pattern.matches(b"_foo"));
        assert!(pattern.clone().matches(br"_f\oo"));
    }
    for pattern in [
        BytePattern::new(br"_f\oo*".to_vec()),
        BytePattern::from(r"_f\oo*"),
        BytePattern::from(r"_f\oo*".to_owned()),
        BytePattern::parse(br"_f\oo*".to_vec()).unwrap(),
    ] {
        assert!(pattern.matches(b"_foo_tail"));
        assert!(!pattern.matches(br"_f\oo_tail"));
    }
}

#[test]
fn normalized_classes_and_byte_identities_remain_distinct() {
    let pattern = BytePattern::parse(br"_f[\a]".to_vec()).unwrap();
    assert!(pattern.matches(br"_f\"));
    assert!(pattern.matches(b"_fa"));
    assert!(!pattern.matches(b"_fb"));
    let exact = BytePattern::parse(b"_f\xff".to_vec()).unwrap();
    assert!(exact.matches(b"_f\xff"));
    assert!(!exact.matches(b"_f\xfe"));
    for malformed in [b"_f[".as_slice(), br"_f*\", b"_f[z-a]"] {
        assert!(BytePattern::parse(malformed.to_vec()).is_err());
    }
}

#[test]
fn byte_ownership_roundtrip_does_not_reallocate() {
    let bytes = b"_exact".to_vec();
    let pointer = bytes.as_ptr();
    let pattern = BytePattern::new(bytes);
    assert_eq!(pattern.as_bytes().as_ptr(), pointer);
    let bytes = pattern.into_bytes();
    assert_eq!(bytes.as_ptr(), pointer);
    assert_eq!(bytes, b"_exact");
}
