use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;

fn input(weak: &[u8], fallback: &[u8]) -> Vec<u8> {
    let symbols = 60usize;
    let mut bytes = vec![0u8; symbols + 3 * 18];
    Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
    Le::put_at(&mut bytes, 2, 1u16);
    Le::put_at(&mut bytes, 8, symbols as u32);
    Le::put_at(&mut bytes, 12, 3u32);
    bytes[20..25].copy_from_slice(b".text");
    Le::put_at::<u32>(&mut bytes, 56, 0x60000020u32);
    bytes[symbols..symbols + weak.len()].copy_from_slice(weak);
    bytes[symbols + 16] = 105;
    bytes[symbols + 17] = 1;
    Le::put_at(&mut bytes, symbols + 18, 2u32);
    Le::put_at(&mut bytes, symbols + 22, 3u32);
    Le::put_at(&mut bytes, symbols + 40, 4u32);
    Le::put_at(&mut bytes, symbols + 48, 1i16);
    bytes[symbols + 52] = 2;
    bytes.extend_from_slice(&((fallback.len() + 5) as u32).to_le_bytes());
    bytes.extend_from_slice(fallback);
    bytes.push(0);
    bytes
}

#[test]
fn only_the_matching_private_codegen_fallback_marks_an_ir_weak_definition() {
    for (weak, fallback, definition) in [
        (b"hook".as_slice(), b".weak.hook.default".as_slice(), true),
        (b"hook", b".weak.hook.default.impl", true),
        (b"_hook", b".weak._hook.default._impl", true),
        (b"hook", b"impl", false),
        (b"hook", b".weak.other.default.hook", false),
        (b"hook", b".weak.hook.defaultish", false),
    ] {
        let data = input(weak, fallback);
        let mut object = CoffObject::parse("weak.o", &data).unwrap();
        assert!(object.lto_weak_definition(0).is_none(), "native weak remains excluded");
        object.lto_generated = true;
        assert_eq!(object.lto_weak_definition(0).is_some(), definition, "{fallback:?}");
    }
}
