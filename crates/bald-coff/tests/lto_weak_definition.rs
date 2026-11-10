use bald_coff::CoffObject;

fn input(weak: &[u8], fallback: &[u8]) -> Vec<u8> {
    let symbols = 60usize;
    let mut bytes = vec![0u8; symbols + 3 * 18];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&(symbols as u32).to_le_bytes());
    bytes[12..16].copy_from_slice(&3u32.to_le_bytes());
    bytes[20..25].copy_from_slice(b".text");
    bytes[56..60].copy_from_slice(&0x60000020u32.to_le_bytes());
    bytes[symbols..symbols + weak.len()].copy_from_slice(weak);
    bytes[symbols + 16] = 105;
    bytes[symbols + 17] = 1;
    bytes[symbols + 18..symbols + 22].copy_from_slice(&2u32.to_le_bytes());
    bytes[symbols + 22..symbols + 26].copy_from_slice(&3u32.to_le_bytes());
    bytes[symbols + 40..symbols + 44].copy_from_slice(&4u32.to_le_bytes());
    bytes[symbols + 48..symbols + 50].copy_from_slice(&1i16.to_le_bytes());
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
