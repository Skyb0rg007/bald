use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, LtoUnit, RawInput};
use bald_resolve_extract::select_raw_recorded;
use bald_resolve_extract_types::Roots;
use bald_resolve_types::{name_confirm, name_hash};
use bald_test_support_elf_images::shared_image;

#[test]
fn needed_dso_answers_later_reference_without_backward_archive_member() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let symbols = [
        vec![LazySym::StrongUndef(b"g0")],
        vec![LazySym::StrongDef(b"g0")],
        vec![LazySym::StrongDef(b"f3"), LazySym::StrongDef(b"f1")],
        vec![LazySym::StrongUndef(b"f3")],
        vec![LazySym::StrongUndef(b"f1")],
    ];
    let meta: Vec<Vec<GsymMeta>> = symbols
        .iter()
        .map(|syms| {
            syms.iter()
                .map(|symbol| {
                    let name = match symbol {
                        LazySym::StrongUndef(n) | LazySym::StrongDef(n) => *n,
                        LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::Common(_) => unreachable!(),
                    };
                    GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) }
                })
                .collect()
        })
        .collect();
    let units: Vec<LtoUnit<'_>> = (0..5)
        .map(|i| LtoUnit {
            read_until: 0,
            has_object_only: false,
            grouped: false.into(),
            name: ["a.o", "early.a(m0.o)", "early.a(m1.o)", "main.o", "late.o"][i],
            archive_name_len: if i == 1 || i == 2 { 7 } else { 0 },
            archive_offset: None,
            rank: [0, 1, 1, 2, 4][i],
            data: &[],
            syms: Some(&symbols[i]),
            meta: &meta[i],
            lazy: i == 1 || i == 2,
        })
        .collect();
    let image = shared_image(0x12);
    let mut dso = SharedObject::parse(&storage, "libd.so".into(), "libd.so", &image, true).unwrap();
    dso.rank = 3;
    let raw = [
        RawInput::Lto(&units[0]),
        RawInput::Lto(&units[1]),
        RawInput::Lto(&units[2]),
        RawInput::Lto(&units[3]),
        RawInput::Dso(Box::new(dso)),
        RawInput::Lto(&units[4]),
    ];
    for record in [false, true] {
        let mut why = Vec::new();
        let selection =
            select_raw_recorded(&storage, &raw, Roots::default(), record.then_some(&mut why)).unwrap().unwrap();
        assert!(!selection.live[2], "unexpected member: record={record}, load_at={:?}", selection.load_at);
    }
}
