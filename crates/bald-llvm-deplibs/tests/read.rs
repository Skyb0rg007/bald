use bald_llvm_deplibs::dependent_libraries;
use bald_test_support_bitcode::bitcode_with_symtab;

#[test]
fn reads_library_ranges_and_rejects_invalid_ranges() {
    for version in [3u32, 4] {
        let mut table = vec![0u8; 92];
        table[0..4].copy_from_slice(&version.to_le_bytes());
        table[16..20].copy_from_slice(&1u32.to_le_bytes());
        table[68..72].copy_from_slice(&76u32.to_le_bytes());
        table[72..76].copy_from_slice(&2u32.to_le_bytes());
        table[80..84].copy_from_slice(&3u32.to_le_bytes());
        table[84..88].copy_from_slice(&3u32.to_le_bytes());
        table[88..92].copy_from_slice(&5u32.to_le_bytes());
        let data = bitcode_with_symtab(&table, b"fooother");
        assert_eq!(
            dependent_libraries(&data).unwrap(),
            [b"foo".as_slice(), b"other"]
        );
        table[88..92].copy_from_slice(&100u32.to_le_bytes());
        assert!(dependent_libraries(&bitcode_with_symtab(&table, b"fooother")).is_none());
    }
    assert!(dependent_libraries(b"not bitcode").is_none());
}
