use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC};
use bald_pe_lto_selection::weak::Selection;
use bald_pe_lto_support::symbols::Bindings;

fn weak_object(fallback: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 64 + 5 * 18 + 4];
    Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
    Le::put_at(&mut bytes, 2, 1u16);
    Le::put_at(&mut bytes, 8, 64u32);
    Le::put_at(&mut bytes, 12, 5u32);
    bytes[20..25].copy_from_slice(b".data");
    Le::put_at(&mut bytes, 36, 4u32);
    Le::put_at(&mut bytes, 40, 60u32);
    Le::put_at::<u32>(&mut bytes, 56, 0xc0501040u32);
    bytes[64..69].copy_from_slice(b".data");
    Le::put_at(&mut bytes, 76, 1i16);
    bytes[80..82].copy_from_slice(&[3, 1]);
    Le::put_at(&mut bytes, 82, 4u32);
    Le::put_at(&mut bytes, 94, 1u16);
    bytes[96] = 1;
    bytes[100..104].copy_from_slice(b"hook");
    bytes[116..118].copy_from_slice(&[105, 1]);
    Le::put_at(&mut bytes, 118, 4u32);
    Le::put_at(&mut bytes, 122, 3u32);
    bytes[136..136 + fallback.len()].copy_from_slice(fallback);
    Le::put_at(&mut bytes, 148, 1i16);
    bytes[152] = 2;
    Le::put_at(&mut bytes, 154, 4u32);
    bytes
}

fn bindings(position: usize) -> Bindings {
    Bindings {
        weak: vec![[b"hook".to_vec()].into_iter().collect()],
        weak_winners: [(b"hook".to_vec(), 0)].into_iter().collect(),
        strong: Default::default(),
        strong_positions: Default::default(),
        definition_positions: [(b"hook".to_vec(), position)].into_iter().collect(),
    }
}

#[test]
fn an_original_ir_definition_between_native_weak_defaults_prevents_a_false_duplicate() {
    let bytes = [weak_object(b"first"), weak_object(b"second")];
    let mut first = CoffObject::parse("first.obj", &bytes[0]).unwrap();
    let second = CoffObject::parse("second.obj", &bytes[1]).unwrap();
    let mut selection = Selection::default();
    assert!(selection.select(&[&first, &second], &bindings(3), &[0, 4]).unwrap().is_empty());
    assert!(selection.duplicates.is_empty());
    selection.apply(&mut first);
    assert_eq!(first.symbols[2].storage_class, IMAGE_SYM_CLASS_EXTERNAL);
    assert_eq!(first.symbols[2].section_number, 0);
    assert_eq!(first.symbols[4].storage_class, IMAGE_SYM_CLASS_STATIC);
    assert_eq!(first.selected_comdats, [Some(false)], "the losing fallback body is discarded with its alias");
}

#[test]
fn two_different_native_defaults_before_ir_still_report_the_duplicate() {
    let bytes = [weak_object(b"first"), weak_object(b"second")];
    let objects =
        [CoffObject::parse("first.obj", &bytes[0]).unwrap(), CoffObject::parse("second.obj", &bytes[1]).unwrap()];
    let mut selection = Selection::default();
    selection.select(&[&objects[0], &objects[1]], &bindings(9), &[0, 4]).unwrap();
    assert_eq!(
        selection.duplicates,
        [bald_pe_warning::Warning::DuplicateWeak { symbol: "hook".into(), file: "second.obj".into() }]
    );
    let shared = weak_object(b"first");
    let shared = CoffObject::parse("shared.obj", &shared).unwrap();
    selection.select(&[&objects[0], &shared], &bindings(9), &[0, 4]).unwrap();
    assert!(selection.duplicates.is_empty(), "aliases of the same external fallback are compatible");
}

#[test]
fn real_ir_weak_definition_replaces_native_tentative_storage() {
    let mut bytes = vec![0; 20 + 18 + 4];
    Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
    Le::put_at(&mut bytes, 8, 20u32);
    Le::put_at(&mut bytes, 12, 1u32);
    bytes[20..24].copy_from_slice(b"hook");
    Le::put_at(&mut bytes, 28, 4u32);
    bytes[36] = IMAGE_SYM_CLASS_EXTERNAL;
    Le::put_at(&mut bytes, 38, 4u32);
    for position in [0, 2] {
        let mut object = CoffObject::parse("common.obj", &bytes).unwrap();
        let mut selection = Selection::default();
        selection.select(&[&object], &bindings(1), &[position]).unwrap();
        selection.apply(&mut object);
        assert_eq!(object.symbols[0].common_size(), None);
        assert_eq!((object.symbols[0].section_number, object.symbols[0].value), (0, 0));
        assert_eq!(object.symbol_name(&object.symbols[0]), b"hook");
    }
    let mut object = CoffObject::parse("common.obj", &bytes).unwrap();
    let mut selection = Selection::default();
    let mut absent = bindings(1);
    absent.weak[0].clear();
    absent.weak_winners.clear();
    selection.select(&[&object], &absent, &[0]).unwrap();
    selection.apply(&mut object);
    assert_eq!(object.symbols[0].common_size(), Some(4));
}
