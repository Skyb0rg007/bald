use super::*;
fn put(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn fixture() -> (Vec<u8>, Vec<u8>) {
    let mut table = vec![0; 76 + 24 + 5 * 24];
    // Two modules; include a local and a format-specific symbol to skip.
    for (at, value) in [
        (0, 3),
        (4, 0),
        (8, 4),
        (12, 76),
        (16, 2),
        (28, 100),
        (32, 5),
        (44, 4),
        (48, 6),
        (76, 0),
        (80, 2),
        (88, 2),
        (92, 5),
    ] {
        put(&mut table, at, value);
    }
    for (i, flags) in [1024, 0, 1024 | 8 | 16 | 1, 1024 | 32 | 2, 1024 | 2048]
        .into_iter()
        .enumerate()
    {
        put(&mut table, 100 + i * 24, 10 + i as u32);
        put(&mut table, 104 + i * 24, 1);
        put(&mut table, 116 + i * 24, u32::MAX);
        put(&mut table, 120 + i * 24, flags);
    }
    (table, b"LLVMwasm32abcde".to_vec())
}
#[test]
fn preserves_module_order_flags_and_borrowed_names() {
    let (table, strings) = fixture();
    let metadata = read(&table, &strings, b"LLVM", 2).unwrap().unwrap();
    assert_eq!(metadata.triple, b"wasm32");
    assert_eq!(
        metadata.symbols,
        vec![
            (Cow::Borrowed(b"a".as_slice()), 0x1900),
            (Cow::Borrowed(b"c".as_slice()), 0x500),
            (Cow::Borrowed(b"d".as_slice()), 0x2200)
        ]
    );
    assert!(
        metadata
            .symbols
            .iter()
            .all(|(name, _)| matches!(name, Cow::Borrowed(_)))
    );
}
#[test]
fn incompatible_tables_fall_back() {
    let (mut table, strings) = fixture();
    assert!(read(&table, &strings, b"other", 2).unwrap().is_none());
    assert!(read(&table, &strings, b"LLVM", 1).unwrap().is_none());
    put(&mut table, 0, 99);
    assert!(read(&table, &strings, b"LLVM", 2).unwrap().is_none());
    assert!(read(&[], &[], b"LLVM", 0).unwrap().is_none());
}
#[test]
fn version_four_preserves_order_and_requires_the_exact_producer() {
    let (mut table, strings) = fixture();
    let old = read(&table, &strings, b"LLVM", 2).unwrap().unwrap();
    put(&mut table, 0, 4);
    let new = read(&table, &strings, b"LLVM", 2).unwrap().unwrap();
    assert!(new.adapter_symbols_ordered);
    assert_eq!(new.triple, old.triple);
    assert_eq!(new.symbols, old.symbols);
    assert_eq!(
        names(&table, &strings, b"LLVM", 2).unwrap().unwrap(),
        [b"a", b"b", b"c", b"d", b"e"]
    );
    assert!(read(&table, &strings, b"other", 2).unwrap().is_none());
    assert!(names(&table, &strings, b"other", 2).unwrap().is_none());
    assert!(read(&table, &strings, b"LLVM", 1).unwrap().is_none());
    put(&mut table, 28, u32::MAX);
    assert!(read(&table, &strings, b"LLVM", 2).is_err());
}
#[test]
fn malformed_ranges_and_truncation_never_panic() {
    let (table, strings) = fixture();
    for length in 0..table.len() {
        assert!(!matches!(
            read(&table[..length], &strings, b"LLVM", 2),
            Ok(Some(_))
        ));
    }
    for at in [12, 28, 32, 44, 48, 76, 80, 100, 104] {
        let mut corrupt = table.clone();
        put(&mut corrupt, at, u32::MAX);
        assert!(read(&corrupt, &strings, b"LLVM", 2).is_err(), "offset {at}");
    }
}

#[test]
fn keeps_comdat_membership_separate_from_weak_binding() {
    let (mut table, strings) = fixture();
    put(&mut table, 116, 0);
    let metadata = read(&table, &strings, b"LLVM", 2).unwrap().unwrap();
    assert_ne!(metadata.symbols[0].1 & crate::wasm_metadata::COMDAT, 0);
    assert_eq!(metadata.symbols[1].1 & crate::wasm_metadata::COMDAT, 0);
}
