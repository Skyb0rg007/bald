use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC};
use bald_pe_lto_selection::weak::Selection;
use bald_pe_lto_support::symbols::Bindings;

fn weak_object(fallback: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 64 + 5 * 18 + 4];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&64u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&5u32.to_le_bytes());
    bytes[20..25].copy_from_slice(b".data");
    bytes[36..40].copy_from_slice(&4u32.to_le_bytes());
    bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&0xc0501040u32.to_le_bytes());
    bytes[64..69].copy_from_slice(b".data");
    bytes[76..78].copy_from_slice(&1i16.to_le_bytes());
    bytes[80..82].copy_from_slice(&[3, 1]);
    bytes[82..86].copy_from_slice(&4u32.to_le_bytes());
    bytes[94..96].copy_from_slice(&1u16.to_le_bytes());
    bytes[96] = 1;
    bytes[100..104].copy_from_slice(b"hook");
    bytes[116..118].copy_from_slice(&[105, 1]);
    bytes[118..122].copy_from_slice(&4u32.to_le_bytes());
    bytes[122..126].copy_from_slice(&3u32.to_le_bytes());
    bytes[136..136 + fallback.len()].copy_from_slice(fallback);
    bytes[148..150].copy_from_slice(&1i16.to_le_bytes());
    bytes[152] = 2;
    bytes[154..158].copy_from_slice(&4u32.to_le_bytes());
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
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&20u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
    bytes[20..24].copy_from_slice(b"hook");
    bytes[28..32].copy_from_slice(&4u32.to_le_bytes());
    bytes[36] = IMAGE_SYM_CLASS_EXTERNAL;
    bytes[38..42].copy_from_slice(&4u32.to_le_bytes());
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
