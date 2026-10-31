use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, LtoUnit, RawInput};
use bald_resolve_extract::select_raw_recorded;
use bald_resolve_extract_types::Roots;
use bald_resolve_types::{name_confirm, name_hash};
use bald_script_name::Name;

#[test]
fn recorded_lld_roots_retain_actual_lazy_ir_load_frontiers() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let a = [LazySym::StrongDef(b"a"), LazySym::StrongUndef(b"b")];
    let b = [LazySym::StrongDef(b"b")];
    let metadata = |names: &[&[u8]]| {
        names
            .iter()
            .map(|name| GsymMeta {
                len: name.len() as u32,
                flags: 0,
                h: name_hash(name),
                c: name_confirm(keys, name),
            })
            .collect::<Vec<_>>()
    };
    let a_meta = metadata(&[b"a", b"b"]);
    let b_meta = metadata(&[b"b"]);
    let archive = LtoUnit {
        grouped: false.into(),
        name: "lib.a(a.o)",
        archive_name_len: 5,
        archive_offset: None,
        rank: 2,
        data: &[],
        syms: Some(&a),
        meta: &a_meta,
        lazy: true,
    };
    let direct = LtoUnit {
        grouped: false.into(),
        name: "b.o",
        archive_name_len: 0,
        archive_offset: None,
        rank: 4,
        data: &[],
        syms: Some(&b),
        meta: &b_meta,
        lazy: false,
    };
    let raw = [RawInput::Lto(&archive), RawInput::Lto(&direct)];
    let roots = [Name::from("a")];
    for early in [false, true] {
        let mut reasons = Vec::new();
        let selected = select_raw_recorded(
            &storage,
            &raw,
            Roots {
                ld_lld: true,
                undefined: &roots,
                forced: if early { &roots } else { &[] },
                ..Default::default()
            },
            Some(&mut reasons),
        )
        .unwrap()
        .unwrap();
        assert_eq!(selected.live, [true, true]);
        assert_eq!(selected.order, [0]);
        assert_eq!(
            selected.load_at,
            if early { vec![] } else { vec![(0, raw.len())] }
        );
    }
}
