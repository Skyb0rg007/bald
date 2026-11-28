use bald_binary_read::endian::{ByteOrder, Le};
use bald_pe_incr_tables::headers::Headers;
use bald_pe_incr_tables::imports::{Added, directory};
#[test]
fn pe32_imports_use_four_byte_name_and_ordinal_entries() {
    let added = [Added { dll: b"a.dll", name: Some(b"F"), hint: 5 }, Added { dll: b"a.dll", name: None, hint: 9 }];
    let table = directory(&[], &added, 0x1000, true).unwrap();
    let read = |at: usize| Le::get_at::<u32>(&table.bytes, at);
    let lookup = read(0) as usize - 0x1000;
    let address = read(16) as usize - 0x1000;
    assert_eq!(read(lookup), read(address));
    assert_eq!(read(lookup + 4), 0x8000_0009);
    assert_eq!(read(address + 4), 0x8000_0009);
    assert_eq!(read(lookup + 8), 0);
    assert_eq!(read(address + 8), 0);
    assert_eq!(table.slots, [0x1000 + address as u64, 0x1004 + address as u64]);
}
#[test]
fn directory_offsets_follow_optional_header_magic() {
    for (magic, size, directory_offset) in [(0x10bu16, 224u16, 96usize), (0x20b, 240, 112)] {
        let mut image = vec![0; 512];
        image[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        image[64..68].copy_from_slice(b"PE\0\0");
        Le::put_at::<u16>(&mut image, 84, size);
        Le::put_at::<u16>(&mut image, 88, magic);
        let at = 88 + directory_offset + 5 * 8;
        Le::put_at::<u32>(&mut image, at, 0x5000u32);
        Le::put_at(&mut image, at + 4, 24u32);
        let headers = Headers::parse(&image).unwrap();
        assert_eq!(headers.pe32, magic == 0x10b);
        assert_eq!(headers.directory_at(5), at);
        assert_eq!(headers.directory(&image, 5), Some((0x5000, 24)));
    }
}
