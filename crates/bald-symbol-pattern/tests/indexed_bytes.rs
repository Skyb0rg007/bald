use bald_symbol_pattern::bytes::{BytePattern, PatternSet};

#[test]
fn indexed_exact_and_glob_lists_keep_byte_identity_and_empty_list_semantics() {
    let mut patterns: Vec<_> = (0..1000)
        .map(|i| BytePattern::from(format!("_symbol_{i}")))
        .collect();
    patterns.extend([
        BytePattern::new(b"_raw\xff".to_vec()),
        BytePattern::from("_prefix*"),
        BytePattern::from("_class[ab]?"),
        BytePattern::from("_symbol_7"),
    ]);
    for size in [0, 1, 8, 9, patterns.len()] {
        let patterns = &patterns[..size];
        let indexed = PatternSet::new(patterns);
        for candidate in [
            b"".as_slice(),
            b"_symbol_0",
            b"_symbol_7",
            b"_symbol_999",
            b"_symbol_1000",
            b"_raw\xff",
            b"_raw\xfe",
            b"_prefix\xff",
            b"_classax",
            b"_classcx",
        ] {
            assert_eq!(
                indexed.matches(candidate),
                patterns.iter().any(|p| p.matches(candidate)),
                "size {size}, {candidate:?}"
            );
        }
    }
}
