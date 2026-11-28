use bald_binary_read::endian::{ByteOrder, Le};
use bald_llvm_deplibs::dependent_libraries;
use bald_test_support_bitcode::bitcode_with_symtab;

#[test]
fn reads_library_ranges_and_rejects_invalid_ranges() {
    for version in [3u32, 4] {
        let mut table = vec![0u8; 92];
        Le::put_at::<u32>(&mut table, 0, version);
        Le::put_at(&mut table, 16, 1u32);
        Le::put_at(&mut table, 68, 76u32);
        Le::put_at(&mut table, 72, 2u32);
        Le::put_at(&mut table, 80, 3u32);
        Le::put_at(&mut table, 84, 3u32);
        Le::put_at(&mut table, 88, 5u32);
        let data = bitcode_with_symtab(&table, b"fooother");
        assert_eq!(dependent_libraries(&data).unwrap(), [b"foo".as_slice(), b"other"]);
        Le::put_at(&mut table, 88, 100u32);
        assert!(dependent_libraries(&bitcode_with_symtab(&table, b"fooother")).is_none());
    }
    assert!(dependent_libraries(b"not bitcode").is_none());
}
