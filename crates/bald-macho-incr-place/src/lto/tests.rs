use super::check;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_macho_incr_changed::Changed;
use bald_macho_incr_state::{GlobalState, IncrState, ObjectState, StateView};

fn recorded(referenced: bool) -> Vec<u8> {
    IncrState {
        optional_dylibs: Vec::new(),
        uuid: [0; 16],
        strings_used: 0,
        object_bytes: 0,
        has_weak_exports: false,
        has_weak_dylib_exports: false,
        sections: Vec::new(),
        globals: vec![GlobalState { name: "_ir".into(), addr: 0, definer: None, flags: GlobalState::LTO }],
        imports: Vec::new(),
        local_got: Vec::new(),
        local_symbol_slots: Default::default(),
        objects: vec![ObjectState {
            name: "native.o".into(),
            commons: 0,
            atoms: Vec::new(),
            refs: if referenced { vec!["_ir".into()] } else { Vec::new() },
            selector_refs: Default::default(),
            weak_refs: Vec::new(),
            dead_refs: Vec::new(),
            weak_copies: Vec::new(),
        }],
    }
    .encode()
}

fn object(name: &[u8], kind: u8) -> Vec<u8> {
    // One external symbol, with no sections or relocations: the resolution
    // proof deliberately depends on source declarations rather than atoms.
    let mut bytes = vec![0; 72];
    for (at, value) in [
        (0, 0xfeedfacfu32),
        (4, 0x01000007),
        (12, 1),
        (16, 1),
        (20, 24),
        (32, 2),
        (36, 24),
        (40, 56),
        (44, 1),
        (48, 72),
        (52, name.len() as u32 + 2),
        (56, 1),
    ] {
        Le::put_at::<u32>(&mut bytes, at, value);
    }
    bytes[60] = kind;
    bytes.push(0);
    bytes.extend_from_slice(name);
    bytes.push(0);
    bytes
}

#[test]
fn native_edits_preserve_ir_resolution_only_when_their_source_facts_agree() {
    let old = recorded(true);
    let state = StateView::parse(&old).unwrap();
    let changed = [Changed { index: 0, name: "native.o".into(), data: &[] }];
    let same = object(b"_ir", 1);
    let same = bald_macho_input::parse_bytes("native.o".into(), &same).unwrap();
    assert!(check(&state, &changed, &[same], &[]).is_ok());
    let unrelated = object(b"_other", 1);
    let unrelated = bald_macho_input::parse_bytes("native.o".into(), &unrelated).unwrap();
    assert!(check(&state, &changed, &[unrelated], &[]).is_err(), "last native IR reference disappeared");
    assert!(check(&state, &[], &[], &[0]).is_err());
    let old = recorded(false);
    let state = StateView::parse(&old).unwrap();
    let unrelated = object(b"_other", 1);
    let unrelated = bald_macho_input::parse_bytes("native.o".into(), &unrelated).unwrap();
    assert!(check(&state, &changed, &[unrelated], &[]).is_ok(), "unrelated names remain incremental");
    let strong = object(b"_ir", 3);
    let strong = bald_macho_input::parse_bytes("native.o".into(), &strong).unwrap();
    assert!(check(&state, &changed, &[strong], &[]).is_err(), "new native strong resolution invalidates IR code");
}
