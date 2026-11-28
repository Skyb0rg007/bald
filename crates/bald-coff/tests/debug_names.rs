use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;

#[test]
fn legacy_debug_is_metadata_even_when_dwarf_is_retained() {
    for (name, ignored) in
        [(b".debug".as_slice(), true), (b".debugme", false), (b".debugX", false), (b".debug$S", true)]
    {
        let mut bytes = vec![0u8; 68];
        Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
        Le::put_at(&mut bytes, 2, 1u16);
        Le::put_at(&mut bytes, 8, 64u32);
        bytes[20..20 + name.len()].copy_from_slice(name);
        Le::put_at(&mut bytes, 36, 4u32);
        Le::put_at(&mut bytes, 40, 60u32);
        Le::put_at::<u32>(&mut bytes, 56, 0x40100040u32);
        Le::put_at(&mut bytes, 60, 4u32);
        Le::put_at(&mut bytes, 64, 4u32);
        let mut object = CoffObject::parse("names.obj", &bytes).unwrap();
        assert_eq!(object.is_droppable_section(0), ignored);
        object.keep_dwarf();
        assert_eq!(object.is_droppable_section(0), ignored);
        assert!(!object.is_kept_dwarf(0));
    }
}
