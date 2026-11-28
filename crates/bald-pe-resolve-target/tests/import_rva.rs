use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_pe_resolve_target::import_rva::local;
use bald_pe_write_plan::NO_RVA;

fn bytes(name: &[u8], count: u16, kind: u16) -> Vec<u8> {
    let table = 68 + usize::from(count) * 10;
    let mut data = vec![0; table + 22];
    Le::put_at::<u16>(&mut data, 0, 0x8664u16);
    Le::put_at(&mut data, 2, 1u16);
    Le::put_at(&mut data, 8, table as u32);
    Le::put_at(&mut data, 12, 1u32);
    data[20..20 + name.len()].copy_from_slice(name);
    Le::put_at(&mut data, 36, 8u32);
    Le::put_at(&mut data, 40, 60u32);
    Le::put_at(&mut data, 44, 68u32);
    Le::put_at::<u16>(&mut data, 52, count);
    Le::put_at::<u32>(&mut data, 56, 0xc0400040u32);
    for index in 0..usize::from(count) {
        Le::put_at::<u16>(&mut data, 68 + index * 10 + 8, kind);
    }
    data[table..table + 8].copy_from_slice(b".idata$6");
    Le::put_at(&mut data, table + 12, 1i16);
    data[table + 16] = 3;
    data[table + 18..].copy_from_slice(&4u32.to_le_bytes());
    data
}

#[test]
fn imported_local_rva_shortcut_rejects_other_routes_without_hiding_errors() {
    let data = bytes(b".idata$5", 1, 3);
    let mut object = CoffObject::parse("local", &data).unwrap();
    assert_eq!(local(&object, 0, 0x8664, &[0x1234]), Some((0, 0x1234)));
    assert!(local(&object, 0, 0xaa64, &[0x1234]).is_none());
    assert!(local(&object, 0, 0x8664, &[]).is_none());
    assert!(local(&object, 0, 0x8664, &[NO_RVA]).is_none());
    for class in [2, 105] {
        object.symbols[0].storage_class = class;
        assert!(local(&object, 0, 0x8664, &[0x1234]).is_none());
    }
    object.symbols[0].storage_class = 3;
    for section in [0, -1] {
        object.symbols[0].section_number = section;
        assert!(local(&object, 0, 0x8664, &[0x1234]).is_none());
    }
    for (name, count, kind) in
        [(b".data".as_slice(), 1, 3), (b".idata$5", 0, 3), (b".idata$5", 2, 3), (b".idata$5", 1, 1)]
    {
        let data = bytes(name, count, kind);
        let object = CoffObject::parse("fallback", &data).unwrap();
        assert!(local(&object, 0, 0x8664, &[0x1234]).is_none());
    }
    let data = bytes(b".idata$5", 1, 7);
    let object = CoffObject::parse("i386", &data).unwrap();
    assert_eq!(local(&object, 0, 0x14c, &[0x1234]), Some((0, 0x1234)));
}
