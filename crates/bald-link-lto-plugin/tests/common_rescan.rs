use bald_dynamic::SharedObject;
use bald_input_load::InputContext;
use bald_input_parse::parse_object;
use bald_input_scan::{retain_plugin_summary, retain_summary};
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, LtoUnit, MemberUnit, RawInput};
use bald_link_lto_plugin::runtime::select;
use bald_resolve_extract_types::Roots;
use bald_test_support_elf_images::{object_bytes, shared_image};

#[test]
fn common_rescan_preserves_a_library_already_needed_before_late_member_references() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let symbols = [
        vec![LazySym::WeakUndef(b"f3")],
        vec![LazySym::StrongDef(b"f3")],
        vec![LazySym::StrongDef(b"f1"), LazySym::StrongUndef(b"f3")],
        vec![LazySym::Common(b"f1")],
        vec![LazySym::StrongUndef(b"f3")],
    ];
    let retained: Vec<_> = symbols
        .into_iter()
        .enumerate()
        .map(|(index, s)| {
            if index == 2 || index == 4 {
                retain_summary(&storage, keys, s.len(), s.into_iter())
            } else {
                retain_plugin_summary(&storage, keys, s.len(), s.into_iter())
            }
        })
        .collect();
    let units: Vec<_> = (0..5)
        .map(|i| LtoUnit {
            read_until: 0,
            has_object_only: i == 4,
            grouped: false.into(),
            name: ["weak.o", "lib.a(ir.o)", "unused", "common.o", "native.o"][i],
            archive_name_len: if i == 1 { 5 } else { 0 },
            archive_offset: None,
            rank: [2, 4, 4, 6, 8][i],
            data: &[],
            syms: Some(retained[i].0),
            meta: retained[i].1,
            lazy: i == 1,
        })
        .collect();
    let member = MemberUnit {
        grouped: false.into(),
        has_deplibs: false,
        name: "lib.a(native.o)",
        archive_name_len: 5,
        rank: 4,
        read_until: Default::default(),
        data: &[],
        syms: retained[2].0,
        meta: retained[2].1,
    };
    let native_image = object_bytes(&[(b"f3", true)]);
    let native = parse_object(&storage, "native.o", &native_image).unwrap();
    let image = shared_image(0x12);
    let mut library = SharedObject::parse(&storage, "libd.so".into(), "libd.so", &image, true).unwrap();
    library.defs.map_mut().remove(b"f1".as_slice());
    library.rank = 10;
    let raw = [
        RawInput::Lto(&units[0]),
        RawInput::Lto(&units[1]),
        RawInput::Member(&member),
        RawInput::Lto(&units[3]),
        RawInput::Object(native),
        RawInput::Dso(Box::new(library)),
    ];
    let context = InputContext::new(&storage, Default::default(), false, false, None);
    let selected = select(&context, &raw, Roots::default(), None, false, None).unwrap().unwrap();
    assert!(selected.selection.live[2], "COMMON must fetch its native strong upgrade");
    assert!(!selected.selection.live[1], "the late native reference must use the already retained DSO");
    assert!(selected.after_plugin.contains(&2));
}
