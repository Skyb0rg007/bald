use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_coff_archive::{IMPORT_TYPE_CODE, IMPORT_TYPE_DATA, ShortImport};
use bald_pe_weak::Selection;

fn weak() -> Vec<u8> {
    let mut bytes = vec![0; 20 + 3 * 18 + 4];
    Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
    Le::put_at(&mut bytes, 8, 20u32);
    Le::put_at(&mut bytes, 12, 3u32);
    bytes[20..24].copy_from_slice(b"hook");
    bytes[36..38].copy_from_slice(&[105, 1]);
    Le::put_at(&mut bytes, 38, 2u32);
    Le::put_at(&mut bytes, 42, 3u32);
    bytes[56..60].copy_from_slice(b"zero");
    Le::put_at(&mut bytes, 68, -1i16);
    bytes[72] = 3;
    Le::put_at(&mut bytes, 74, 4u32);
    bytes
}

#[test]
fn selected_import_thunk_overrides_weak_alias_in_either_input_order() {
    let bytes = weak();
    for (object_rank, import_rank) in [(1, 5), (5, 1)] {
        let mut object = CoffObject::parse("weak.obj", &bytes).unwrap();
        object.origin = object.origin.with_rank(object_rank);
        let objects = [object];
        let mut import = ShortImport {
            machine: 0x8664,
            dll: "hook.dll".into(),
            name: "hook".into(),
            import_name: "hook".into(),
            import_type: IMPORT_TYPE_CODE,
            name_type: 1,
            direct_dll: false,
            ordinal_or_hint: 0,
            library: "hook.lib".into(),
            member: (import_rank, 100),
        };
        let mut selection = Selection::default();
        selection.add_object::<true>(&objects, 0, false, Some(std::slice::from_ref(&import))).unwrap();
        assert!(selection.names.is_empty());
        assert!(selection.local.is_empty(), "the zero fallback cannot define the imported name");
        import.import_type = IMPORT_TYPE_DATA;
        let mut selection = Selection::default();
        selection.add_object::<true>(&objects, 0, false, Some(&[import])).unwrap();
        assert_eq!(selection.names.get(b"hook".as_slice()), Some(&b"zero".as_slice()));
    }
}

#[test]
fn gnu_auto_import_alias_supplants_an_existing_optional_default() {
    let old_bytes = weak();
    let mut imported_bytes = weak();
    imported_bytes[56..64].fill(0);
    Le::put_at(&mut imported_bytes, 60, 4u32);
    imported_bytes[68..70].fill(0);
    imported_bytes[72] = 2;
    Le::put_at(&mut imported_bytes, 74, 15u32);
    imported_bytes.extend_from_slice(b"__imp_hook\0");
    let objects = [
        CoffObject::parse("optional.obj", &old_bytes).unwrap(),
        CoffObject::parse("<auto-import>", &imported_bytes).unwrap(),
    ];
    for gnu in [false, true] {
        let mut selection = Selection::default().gnu_ld(gnu);
        selection.add_object::<true>(&objects, 0, false, None).unwrap();
        selection.add_object::<true>(&objects, 1, false, None).unwrap();
        let expected: &[u8] = if gnu { b"__imp_hook" } else { b"zero" };
        assert_eq!(selection.names.get(b"hook".as_slice()), Some(&expected));
        assert_eq!(selection.ordered, [(b"hook".as_slice(), expected)]);
        assert_eq!(selection.local.is_empty(), gnu);
    }
}
