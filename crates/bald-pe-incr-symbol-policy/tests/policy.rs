use bald_cache_codec::Cursor;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC};
use bald_pe_incr_symbol_policy::{decode, encode, read_shapes, symbol_shape, write_shapes};
use bald_pe_write_plan::PeOptions;

#[test]
fn retained_names_and_linker_identities_have_separate_bounds() {
    let opts = PeOptions {
        coff_symbols: true,
        retain_symbols: Some(vec![b"first".to_vec(), b"second".to_vec()]),
        ..PeOptions::default()
    };
    let mut bytes = encode(&opts);
    bytes.truncate(bytes.len() - 8);
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&91u128.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    let policy = decode(&bytes).unwrap();
    let (flags, retain, identities) = (policy.flags, policy.retain, policy.linker);
    assert_eq!(flags & 21, 21);
    assert_eq!(retain.len(), 2);
    assert!(retain.contains(b"first".as_slice()));
    assert!(retain.contains(b"second".as_slice()));
    assert_eq!(identities.into_iter().collect::<Vec<_>>(), vec![91]);
    for n in 1..bytes.len() {
        assert!(decode(&bytes[..n]).is_err(), "accepted partial policy {n}");
    }
}

#[test]
fn ordinary_images_omit_symbol_shapes_from_the_cache() {
    let shape = [7; 16];
    let mut out = Vec::new();
    write_shapes(&mut out, &[], &[shape]);
    assert!(out.is_empty());
    let mut cursor = Cursor::new(&[31]);
    assert_eq!(read_shapes(&mut cursor, &[], 1), Some(Vec::new()));
    assert_eq!(cursor.array::<1>(), Some([31]));
    write_shapes(&mut out, &[1], &[shape]);
    out.push(31);
    let mut cursor = Cursor::new(&out);
    assert_eq!(read_shapes(&mut cursor, &[1], 1), Some(vec![shape]));
    assert_eq!(cursor.array::<1>(), Some([31]));
    assert!(read_shapes(&mut Cursor::new(&[0; 15]), &[1], 1).is_none());
}

fn symbol_object(name: &[u8], class: u8, auxiliary: bool) -> Vec<u8> {
    let at = 100;
    let count = 1 + usize::from(auxiliary);
    let mut bytes = vec![0; at + count * 18 + 4];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&2u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&(at as u32).to_le_bytes());
    bytes[12..16].copy_from_slice(&(count as u32).to_le_bytes());
    bytes[20..25].copy_from_slice(b".text");
    bytes[60..65].copy_from_slice(b".data");
    bytes[at..at + name.len()].copy_from_slice(name);
    bytes[at + 12..at + 14].copy_from_slice(&1i16.to_le_bytes());
    bytes[at + 16] = class;
    bytes[at + 17] = u8::from(auxiliary);
    bytes[at + count * 18..].copy_from_slice(&4u32.to_le_bytes());
    bytes
}

#[test]
fn prefixed_symbol_coordinates_names_and_presence_invalidate_shapes() {
    for name in [b".prefix", b"$prefix"] {
        for class in [IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC] {
            let bytes = symbol_object(name, class, false);
            let mut object = CoffObject::parse("prefix.obj", &bytes).unwrap();
            let shape = symbol_shape(&object);
            object.symbols[0].value = 4;
            assert_ne!(symbol_shape(&object), shape, "moved {name:?}, class {class}");
            object.symbols[0].value = 0;
            object.symbols[0].section_number = 2;
            assert_ne!(symbol_shape(&object), shape, "section {name:?}, class {class}");
            object.symbols[0].section_number = 1;
            object.symbols[0].sym_type = 0x20;
            assert_ne!(symbol_shape(&object), shape, "type {name:?}, class {class}");
            object.symbols[0].sym_type = 0;
            object.symbols[0].name_raw[1] = b'r';
            assert_ne!(symbol_shape(&object), shape, "renamed {name:?}, class {class}");
            object.symbols[0].name_raw[1] = name[1];
            assert_eq!(symbol_shape(&object), shape);
            let symbol = object.symbols.pop().unwrap();
            let absent = symbol_shape(&object);
            assert_ne!(absent, shape, "removed or legacy-ignored {name:?}, class {class}");
            object.symbols.push(symbol);
            assert_ne!(symbol_shape(&object), absent, "added {name:?}, class {class}");
        }
    }
}

#[test]
fn section_definition_auxiliaries_stay_out_of_symbol_shapes() {
    let bytes = symbol_object(b".text", IMAGE_SYM_CLASS_STATIC, true);
    let mut object = CoffObject::parse("section.obj", &bytes).unwrap();
    assert!(object.first_aux_record(0).is_some());
    let section_shape = symbol_shape(&object);
    object.symbols[0].value = 4;
    object.symbols[0].name_raw[1] = b'r';
    assert_eq!(symbol_shape(&object), section_shape);
    object.symbols[0].sym_type = 0x20;
    assert_ne!(symbol_shape(&object), section_shape, "static function auxiliaries stay visible");
    object.symbols[0].sym_type = 0;
    object.symbols[0].storage_class = IMAGE_SYM_CLASS_EXTERNAL;
    assert_ne!(symbol_shape(&object), section_shape, "external auxiliaries stay visible");
    object.symbols.clear();
    assert_eq!(symbol_shape(&object), section_shape);
}
