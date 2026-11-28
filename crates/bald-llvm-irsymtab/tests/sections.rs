use bald_binary_read::endian::{ByteOrder, Le};
use bald_llvm_irsymtab::{bitstream, sections};
use bald_test_support_bitcode::bitcode_with_symtab;

fn table(version: u32) -> (Vec<u8>, Vec<u8>) {
    let names = ["entries", "unused_handlers", ".ordinary", "9not_identifier", "name-with-dash"];
    let mut table = vec![0; 76 + names.len() * 24];
    Le::put_at::<u32>(&mut table, 0, version);
    Le::put_at(&mut table, 16, 1u32);
    Le::put_at(&mut table, 36, 76u32);
    Le::put_at(&mut table, 40, names.len() as u32);
    let mut strings = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let at = 76 + index * 24 + 16;
        Le::put_at(&mut table, at, strings.len() as u32);
        Le::put_at(&mut table, at + 4, name.len() as u32);
        strings.extend_from_slice(name.as_bytes());
    }
    (table, strings)
}

#[test]
fn masks_only_unused_identifier_metadata_and_preserves_other_bytes() {
    for version in [3, 4] {
        let (table, strings) = table(version);
        let original = bitcode_with_symtab(&table, &strings);
        for wrapper in [false, true] {
            let mut data = if wrapper {
                [0x0b17c0deu32, 0, 20, original.len() as u32, 0].into_iter().flat_map(u32::to_le_bytes).collect()
            } else {
                Vec::new()
            };
            data.extend_from_slice(&original);
            assert_eq!(sections::has_c_identifier(&table, &strings).unwrap(), Some(true));
            let changed = sections::mask_unreferenced(&data, |section| section == b"entries").unwrap().unwrap();
            let mut expected = data.clone();
            let tables = bitstream::extract(&data).unwrap();
            let offset = tables.symbols.as_ptr() as usize - data.as_ptr() as usize;
            expected[offset + 76 + 24 + 20..offset + 76 + 24 + 24].fill(0);
            assert_eq!(changed, expected);
            assert!(sections::mask_unreferenced(&data, |_| true).unwrap().is_none());
        }
    }
}

#[test]
fn regenerated_tables_replace_hidden_tables_without_adding_modules() {
    let (table, strings) = table(3);
    let original = bitcode_with_symtab(&table, &strings);
    let hidden = bitstream::without_symbol_tables(&original).unwrap().unwrap();
    assert!(bitstream::extract(&hidden).unwrap().symbols.is_empty());
    for data in [&original, &hidden] {
        let replaced = bitstream::with_symbol_tables(data, &table, &strings).unwrap();
        let parsed = bitstream::extract(&replaced).unwrap();
        assert_eq!(parsed.modules, 1);
        assert_eq!(parsed.symbols, table);
        assert_eq!(parsed.strings, strings);
    }
}

#[test]
fn malformed_metadata_is_bounded_and_unknown_layouts_request_reconstruction() {
    let (mut table, strings) = table(3);
    Le::put_at::<u32>(&mut table, 96, u32::MAX);
    assert!(sections::mask_unreferenced(&bitcode_with_symtab(&table, &strings), |_| false).is_err());
    Le::put_at(&mut table, 0, 99u32);
    assert_eq!(sections::has_c_identifier(&table, &strings).unwrap(), None);
}
