use bald_macho_incr_slots_state::objc_slots::ObjcSlot;
use bald_macho_incr_state::{GlobalState, ImportState, IncrState, ObjectState, StateView};

fn object(name: &str, refs: &[&str], weak: &[&str]) -> ObjectState {
    ObjectState {
        name: name.into(),
        commons: 0,
        atoms: Vec::new(),
        refs: refs.iter().map(|s| (*s).into()).collect(),
        selector_refs: Default::default(),
        weak_refs: weak.iter().map(|s| (*s).into()).collect(),
        weak_copies: vec![("_a".into(), true), ("_z".into(), false)],
    }
}
fn import(name: &str) -> ImportState {
    ImportState { name: name.into(), ordinal: 1, weak: true, stub: Some(16), got: Some(32), tlv: None, objc: None }
}
#[test]
fn reference_runs_keep_legacy_bytes_order_duplicates_and_weak_flags() {
    let mut selector = import("_selector");
    selector.objc = Some(ObjcSlot { stub: 16, selref: 32, string: 48, span: 16, users: 1 });
    let state = IncrState {
        optional_dylibs: vec![1],
        uuid: [9; 16],
        strings_used: 7,
        object_bytes: 4096,
        has_weak_dylib_exports: false,
        sections: Vec::new(),
        globals: [("_z", 0), ("_a", 1), ("_é", u32::MAX)]
            .into_iter()
            .map(|(name, definer)| GlobalState {
                name: name.into(),
                addr: 123,
                definer: bald_id::NonMaxU32::new(definer),
                flags: 1,
            })
            .collect(),
        imports: vec![import("_weak"), selector, import("_strong")],
        local_got: Vec::new(),
        local_symbol_slots: Default::default(),
        objects: vec![
            object(
                "mixed.o",
                &["_z", "_weak", "_absent", "_a", "_selector", "_z", "_strong", "_weak", "_é"],
                &["_weak"],
            ),
            object("empty.o", &[], &[]),
            object("imports.o", &["_strong", "_weak", "_strong"], &[]),
            object("globals-é.o", &["_é", "_a"], &[]),
            object("missing.o", &["_absent", "_selector"], &["_selector"]),
        ],
    };
    let encoded = state.encode();
    // Preserve the independent BMOINC22 table oracle. Version 23 invalidates
    // old import-declaration semantics, changing only this tag and checksum.
    let legacy = include_bytes!("legacy-state.bin");
    let end = legacy.len() - 16;
    assert_eq!(&legacy[..8], b"BMOINC22");
    assert_eq!(twox_hash::XxHash3_128::oneshot(&legacy[..end]).to_le_bytes(), legacy[end..]);
    assert!(StateView::parse(legacy).is_none(), "old import-reference state must be rejected");
    let mut expected = legacy.to_vec();
    expected[..8].copy_from_slice(b"BMOINC23");
    let checksum = twox_hash::XxHash3_128::oneshot(&expected[..end]);
    expected[end..].copy_from_slice(&checksum.to_le_bytes());
    assert_eq!(encoded, expected);
    let view = StateView::parse(&encoded).unwrap();
    assert_eq!(view.refs(0).collect::<Vec<_>>(), [1, 0, 1, 2]);
    assert_eq!(view.import_ref_strengths(0).collect::<Vec<_>>(), [(2, true), (1, false), (2, true)]);
    assert_eq!(view.import_ref_strengths(2).collect::<Vec<_>>(), [(1, false), (2, false), (1, false)]);
    assert_eq!(view.refs(3).collect::<Vec<_>>(), [2, 0]);
    for i in [1, 2, 4] {
        assert_eq!(view.refs(i).count(), 0);
    }
    for i in [1, 3, 4] {
        assert_eq!(view.import_refs(i).count(), 0);
    }
    assert!(view.has_weak_import_refs);
    assert_eq!((view.import_users(1), view.strong_import_users(1)), (3, 3));
    assert_eq!((view.import_users(2), view.strong_import_users(2)), (3, 1));
}
