use bald_macho_incr_slots_state::{local_slots, objc_slots, selector_refs};
use bald_macho_incr_state::{
    AtomState, GlobalState, ImportState, IncrState, ObjectState, SectionState, StateView, key,
};

#[test]
fn states_round_trip_and_reject_truncation() {
    let mut state = IncrState {
        optional_dylibs: vec![1, 3],
        uuid: [3; 16],
        strings_used: 0,
        object_bytes: 0,
        has_weak_dylib_exports: true,
        sections: vec![SectionState {
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            flags: 0x8000_0400,
            align_pow2: 4,
            addr: 0x1_0000_4000,
            offset: 0x4000,
            size: 0x8000,
            cursor: 0x100,
        }],
        globals: vec![GlobalState {
            name: "_main".into(),
            addr: 0x1_0000_4000,
            definer: bald_id::NonMaxU32::new(0),
            flags: GlobalState::SEEN_OUTSIDE,
        }],
        imports: vec![ImportState {
            name: "_printf".into(),
            ordinal: 1,
            weak: false,
            stub: 0x1_0000_c000,
            got: 0,
            tlv: 0,
            objc_stub: 0,
            objc: None,
        }],
        local_symbol_slots: local_slots::LocalSlots::default(),
        local_got: vec![("_local".into(), 0x1_0001_0000)],
        objects: vec![ObjectState {
            commons: 0x123456789abcdef0,
            name: "main.o".into(),
            weak_refs: Vec::new(),
            selector_refs: Default::default(),
            refs: vec!["_main".into(), "_absent".into(), "_printf".into()],
            weak_copies: vec![("_main".into(), true), ("_absent".into(), false)],
            atoms: vec![AtomState {
                section_attrs: 0x8000_0400,
                key: key(b"_main"),
                addr: 0x1_0000_4000,
                size: 0x40,
                slot: 0x80,
                out_sec: 0,
                pinned: true,
                shared: false,
            }],
        }],
    };
    state.local_symbol_slots.push(local_slots::LocalSlot {
        object: 0,
        slot: 0x1000,
    });
    state.local_symbol_slots.push(local_slots::LocalSlot {
        object: 0,
        slot: 0x2000,
    });
    state.local_symbol_slots.push(local_slots::LocalSlot {
        object: 0,
        slot: 0x2008,
    });
    assert_eq!(
        state.local_symbol_slots.len(),
        2,
        "adjacent same-owner cells share one run"
    );
    let bytes = state.encode();
    let mut old_version = bytes.clone();
    old_version[..8].copy_from_slice(b"BMOINC20");
    let end = old_version.len() - 16;
    let checksum = twox_hash::XxHash3_128::oneshot(&old_version[..end]);
    old_version[end..].copy_from_slice(&checksum.to_le_bytes());
    assert!(StateView::parse(&old_version).is_none());
    let view = StateView::parse(&bytes).unwrap();
    let refreshed = view.encode_with_uuid([9; 16]);
    let next = StateView::parse(&refreshed).unwrap();
    assert_eq!(next.uuid, [9; 16]);
    assert_eq!(&refreshed[..8], &bytes[..8]);
    assert_eq!(
        &refreshed[24..refreshed.len() - 16],
        &bytes[24..bytes.len() - 16]
    );
    assert_eq!(next.encode_with_uuid(view.uuid), bytes);
    assert!(view.has_weak_dylib_exports);
    assert_eq!(view.object_commons(0), 0x123456789abcdef0);
    assert_eq!(view.optional_dylibs().collect::<Vec<_>>(), [1, 3]);
    assert_eq!(view.uuid, [3; 16]);
    assert_eq!(view.section(0).sectname, "__text");
    assert_eq!(view.section(0).cursor, 0x100);
    assert_eq!(view.global("_main").unwrap().addr, 0x1_0000_4000);
    assert!(view.global("_absent").is_none());
    assert_eq!(view.import("_printf").unwrap().stub, 0x1_0000_c000);
    assert_eq!(
        view.local_got().collect::<Vec<_>>(),
        [("_local", 0x1_0001_0000)]
    );
    assert_eq!(view.object_name(0), "main.o");
    let atom = view.atoms(0).next().unwrap();
    assert_eq!(atom.section_attrs, 0x8000_0400);
    assert!(atom.pinned && atom.slot == 0x80 && atom.key == key(b"_main"));
    assert_eq!(
        view.refs(0).collect::<Vec<_>>(),
        [view.global_index("_main").unwrap()]
    );
    assert_eq!(view.import_refs(0).collect::<Vec<_>>(), [0]);
    assert_eq!(view.import_users(0), 1);
    assert_eq!(view.strong_import_users(0), 1);
    assert_eq!(view.section(0).align_pow2, 4);
    assert_eq!(
        view.local_symbol_slots()
            .map(|slot| (slot.object, slot.slot))
            .collect::<Vec<_>>(),
        [(0, 0x1000), (0, 0x2000), (0, 0x2008)]
    );
    assert!(!view.has_weak_import_refs);
    assert_eq!(
        view.import_ref_strengths(0).collect::<Vec<_>>(),
        [(0, false)]
    );
    state.objects[0].weak_refs.push("_printf".into());
    let weak_bytes = state.encode();
    let weak_view = StateView::parse(&weak_bytes).unwrap();
    assert!(weak_view.has_weak_import_refs);
    assert!(weak_view.has_weak_dylib_exports);
    assert_eq!(weak_view.import_users(0), 1);
    assert_eq!(weak_view.strong_import_users(0), 0);
    assert_eq!(
        weak_view.import_ref_strengths(0).collect::<Vec<_>>(),
        [(0, true)]
    );
    assert_eq!(view.weak_copies(0).collect::<Vec<_>>(), [(0, true)]);
    assert_eq!(view.weak_copy_counts(0), (1, 0));
    for cut in 0..bytes.len() {
        assert!(StateView::parse(&bytes[..cut]).is_none());
    }
    state.imports[0].objc_stub = 0x2000;
    state.objects[0].weak_refs.clear();
    state.objects[0].selector_refs =
        selector_refs::SelectorRefs::from_values(std::iter::once(0x2000));
    state.imports[0].objc = Some(objc_slots::ObjcSlot {
        stub: 0x2000,
        selref: 0x3000,
        string: 0x4000,
        span: 16,
        users: 1 + (1u64 << 32),
    });
    let selector_bytes = state.encode();
    let selectors = StateView::parse(&selector_bytes).unwrap();
    let slot = selectors.objc_slots().next().unwrap();
    assert_eq!(
        (slot.stub, slot.selref, slot.string, slot.span, slot.users),
        (0x2000, 0x3000, 0x4000, 16, 1 + (1u64 << 32))
    );
    assert_eq!(selectors.selector_refs(0).collect::<Vec<_>>(), [0x2000]);
    let before = state.encode();
    let held = selectors.import_at(0);
    state.imports[0].objc = held.objc;
    state.objects[0].selector_refs =
        selector_refs::SelectorRefs::copy_from(selectors.encoded_selector_refs(0));
    assert_eq!(
        state.encode(),
        before,
        "retained selector metadata is stable"
    );
    assert_eq!(
        selector_bytes.len(),
        bytes.len() + 8,
        "selector metadata uses the existing import row"
    );
    assert!(
        selectors.encoded_selector_refs(1).is_empty(),
        "new objects have no prior selector dependencies"
    );
    // Any flipped bit is caught, not read as another state.
    for at in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[at] ^= 0x10;
        assert!(StateView::parse(&flipped).is_none(), "byte {at}");
    }
}
