use bald_macho_incr_state::{GlobalState, IncrState, ObjectState, StateView};
fn object(name: &str, copies: &[(&str, bool)]) -> ObjectState {
    ObjectState {
        name: name.into(),
        commons: 0,
        atoms: Vec::new(),
        refs: Vec::new(),
        selector_refs: Default::default(),
        weak_refs: Vec::new(),
        weak_copies: copies
            .iter()
            .map(|&(name, hidden)| (name.into(), hidden))
            .collect(),
    }
}
#[test]
fn empty_missing_and_repeated_copy_runs_preserve_order_visibility_and_counts() {
    let state = IncrState {
        optional_dylibs: Vec::new(),
        uuid: [0; 16],
        strings_used: 0,
        object_bytes: 0,
        has_weak_dylib_exports: false,
        sections: Vec::new(),
        globals: ["_c", "_a", "_b"]
            .into_iter()
            .map(|name| GlobalState {
                name: name.into(),
                addr: 42,
                definer: u32::MAX,
                flags: GlobalState::WEAK,
            })
            .collect(),
        imports: Vec::new(),
        local_got: Vec::new(),
        local_symbol_slots: Default::default(),
        objects: vec![
            object(
                "mixed",
                &[
                    ("_b", false),
                    ("_missing", true),
                    ("_a", true),
                    ("_b", true),
                ],
            ),
            object("empty", &[]),
            object("hidden", &[("_c", true), ("_missing", false)]),
            object("missing", &[("_absent", true)]),
            object("repeat", &[("_a", false), ("_a", false)]),
        ],
    };
    let bytes = state.encode();
    let view = StateView::parse(&bytes).unwrap();
    assert_eq!(
        view.weak_copies(0).collect::<Vec<_>>(),
        [(1, false), (0, true), (1, true)]
    );
    assert_eq!(view.weak_copies(1).count(), 0);
    assert_eq!(view.weak_copies(2).collect::<Vec<_>>(), [(2, true)]);
    assert_eq!(view.weak_copies(3).count(), 0);
    assert_eq!(
        view.weak_copies(4).collect::<Vec<_>>(),
        [(0, false), (0, false)]
    );
    assert_eq!(view.weak_copy_counts(0), (3, 2));
    assert_eq!(view.weak_copy_counts(1), (2, 1));
    assert_eq!(view.weak_copy_counts(2), (1, 0));
}
