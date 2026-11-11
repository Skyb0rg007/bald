use bald_id::NonMaxU32;
use bald_macho_incr_state::{GlobalState, IncrState, ObjectState, StateView};
#[test]
fn definition_runs_keep_empty_objects_name_order_and_foreign_definers() {
    let state = IncrState {
        optional_dylibs: Vec::new(),
        uuid: [3; 16],
        strings_used: 0,
        object_bytes: 0,
        has_weak_exports: false,
        has_weak_dylib_exports: false,
        sections: Vec::new(),
        imports: Vec::new(),
        local_got: Vec::new(),
        local_symbol_slots: Default::default(),
        globals: [("_z", 3), ("_m", 1), ("_a", 3), ("_x", u32::MAX), ("_b", 1), ("_y", 100)]
            .into_iter()
            .map(|(name, definer)| GlobalState {
                name: name.into(),
                addr: 17,
                definer: NonMaxU32::new(definer),
                flags: 0,
            })
            .collect(),
        objects: (0..5)
            .map(|i| ObjectState {
                name: format!("{i}.o"),
                commons: 0,
                atoms: Vec::new(),
                refs: Vec::new(),
                selector_refs: Default::default(),
                dead_refs: Vec::new(),
                weak_refs: Vec::new(),
                weak_copies: Vec::new(),
            })
            .collect(),
    };
    let bytes = state.encode();
    let view = StateView::parse(&bytes).unwrap();
    let expected: [&[usize]; 5] = [&[], &[1, 2], &[], &[0, 5], &[]];
    for (index, expected) in expected.iter().enumerate() {
        assert_eq!(view.defines(index).collect::<Vec<_>>(), *expected);
    }
    // Name-sorted globals are a,b,m,x,y,z. Linker-made/out-of-range definers stay globals.
    assert_eq!(view.global_count(), 6);
    assert_eq!(view.global_at(3).definer, None);
    assert_eq!(view.global_at(4).definer, NonMaxU32::new(100));
}
