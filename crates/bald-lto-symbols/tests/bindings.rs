use bald_input_parse::parse_object;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, RawInput};
use bald_lto_symbols::apply_bindings;
use rustc_hash::{FxHashMap, FxHashSet};

fn object_bytes(symbols: &[(&[u8], bool)]) -> Vec<u8> {
    let sections = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
    let mut strings = vec![0];
    let offsets: Vec<_> = symbols
        .iter()
        .map(|(name, _)| {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name);
            strings.push(0);
            offset
        })
        .collect();
    let sym_size = (symbols.len() + 1) * 24;
    let str_at = 392 + sym_size;
    let names_at = str_at + strings.len();
    let mut bytes = vec![0; names_at + sections.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 1u16), (18, 62), (52, 64), (58, 64), (60, 5), (62, 4)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (index, name, kind, offset, size, align) in [
        (1, 1u32, 1u32, 384u64, 4u64, 4u64),
        (2, 7, 2, 392, sym_size as u64, 8),
        (3, 15, 3, str_at as u64, strings.len() as u64, 1),
        (4, 23, 3, names_at as u64, sections.len() as u64, 1),
    ] {
        let at = 64 + index * 64;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 48..at + 56].copy_from_slice(&align.to_le_bytes());
    }
    bytes[136..144].copy_from_slice(&6u64.to_le_bytes());
    bytes[232..236].copy_from_slice(&3u32.to_le_bytes());
    bytes[236..240].copy_from_slice(&1u32.to_le_bytes());
    bytes[248..256].copy_from_slice(&24u64.to_le_bytes());
    for (i, ((_, undefined), offset)) in symbols.iter().zip(offsets).enumerate() {
        let at = 392 + (i + 1) * 24;
        bytes[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 4] = 0x10;
        bytes[at + 6..at + 8].copy_from_slice(&u16::from(!undefined).to_le_bytes());
    }
    bytes[str_at..names_at].copy_from_slice(&strings);
    bytes[names_at..].copy_from_slice(sections);
    bytes
}

#[test]
fn original_strong_ir_binding_strengthens_only_existing_native_weak_uses() {
    for original_strong in [false, true] {
        for native_weak_known in [false, true] {
            let storage = LinkStorage::new();
            let mut bytes = object_bytes(&[(b"optional", true)]);
            bytes[420] = 0x20;
            bytes[421] = 2;
            let object = parse_object(&storage, "archive.a(member.o)", &bytes).unwrap();
            object.origin = object.origin.with_archive_name_len(9).with_rank(19).with_extraction_order(4);
            let original_data = object.data.as_ptr();
            let original_origin = object.origin;
            let mut inputs = [RawInput::Object(object)];
            let strong = if original_strong { vec![b"optional".as_slice()] } else { vec![] };
            let weak: FxHashSet<_> = [b"optional".as_slice()].into_iter().collect();
            apply_bindings(&storage, &mut inputs, &FxHashMap::default(), &strong, native_weak_known.then_some(&weak))
                .unwrap();
            let RawInput::Object(actual) = &inputs[0] else { panic!("object changed kind") };
            let changed = original_strong && native_weak_known;
            assert_eq!(actual.symbols[actual.first_global].binding(), if changed { 1 } else { 2 });
            assert_eq!(actual.symbols[actual.first_global].st_other & 3, 2);
            assert_eq!(actual.data.as_ptr() == original_data, !changed);
            assert_eq!(actual.origin.rank(), original_origin.rank());
            assert_eq!(actual.origin.archive_name_len(), original_origin.archive_name_len());
            assert_eq!(actual.origin.extraction_order(), original_origin.extraction_order());
        }
    }
}

#[test]
fn settled_native_definitions_do_not_reopen_lazy_providers_after_codegen() {
    for binding in [1u8, 2] {
        for common in [false, true] {
            for keep_commons in [false, true] {
                let storage = LinkStorage::new();
                let mut definition = object_bytes(&[(b"target", false)]);
                definition[420] = binding << 4;
                if common {
                    definition[422..424].copy_from_slice(&0xfff2u16.to_le_bytes());
                }
                let object = parse_object(&storage, "first.a(first.o)", &definition).unwrap();
                let mut native = bald_lto_resolution::NativeSymbols::default();
                native.lld = true;
                native
                    .record_object(object, bald_lto_comdat::Place { index: 2, extracted: 1 }, &mut |_| false)
                    .unwrap();
                let payload = object_bytes(&[(b"target", false), (b"other", false)]);
                let summary = bald_input_scan::scan_member_retained(&storage, "later.a(later.o)", &payload).unwrap();
                let member = bald_input_types::MemberUnit {
                    grouped: false.into(),
                    has_deplibs: false,
                    name: "later.a(later.o)",
                    archive_name_len: 7,
                    rank: 4,
                    read_until: u32::MAX.into(),
                    data: &payload,
                    syms: summary.symbols,
                    meta: summary.metadata,
                };
                let mut raw = [RawInput::Member(&member)];
                bald_lto_symbols::lld::preserve(&storage, &mut raw, &[3], None, &[], (keep_commons, &native)).unwrap();
                let RawInput::Member(actual) = &raw[0] else { panic!("lazy provider changed kind") };
                let has = |name: &[u8]| {
                    actual
                        .syms
                        .iter()
                        .any(|symbol| matches!(symbol, bald_input_types::LazySym::StrongDef(found) if *found == name))
                };
                assert_eq!(has(b"target"), common && !keep_commons);
                assert!(has(b"other"), "a new backend reference must still extract this member");
                assert_eq!(actual.data.as_ptr(), payload.as_ptr(), "keep real later-definition diagnostics");
            }
        }
    }
}

#[test]
fn late_member_definition_strength_and_duplicate_policy_survive_codegen() {
    for ir_kind in [bald_lto_abi::LDPK_DEF, bald_lto_abi::LDPK_WEAKDEF, bald_lto_abi::LDPK_COMMON] {
        for binding in [1u8, 2, 10] {
            for late in [false, true] {
                for allow_multiple in [false, true] {
                    let storage = LinkStorage::new();
                    let mut bytes = object_bytes(&[(b"target", false)]);
                    bytes[420] = binding << 4;
                    let object = parse_object(&storage, "member.o", &bytes).unwrap();
                    let summary = bald_input_scan::scan_member_retained(&storage, "a.a(member.o)", &bytes).unwrap();
                    let member = bald_input_types::MemberUnit {
                        grouped: false.into(),
                        has_deplibs: false,
                        name: "a.a(member.o)",
                        archive_name_len: 3,
                        rank: 4,
                        read_until: u32::MAX.into(),
                        data: &bytes,
                        syms: summary.symbols,
                        meta: summary.metadata,
                    };
                    let generated_bytes = object_bytes(&[(b"target", false)]);
                    let generated = parse_object(&storage, "generated.o", &generated_bytes).unwrap();
                    let mut raw = [
                        if late { RawInput::Member(&member) } else { RawInput::Object(object) },
                        RawInput::Object(generated),
                    ];
                    let prevailing = [(b"target".to_vec(), ir_kind)].into_iter().collect();
                    bald_lto_symbols::order::suppress_native(&storage, &mut raw, 1..2, &prevailing, allow_multiple)
                        .unwrap();
                    let rewritten = match &raw[0] {
                        RawInput::Object(object) => object.symbols[object.first_global].is_undef(),
                        RawInput::Member(member) => matches!(
                            member.syms[0],
                            bald_input_types::LazySym::StrongUndef(_) | bald_input_types::LazySym::WeakUndef(_)
                        ),
                        RawInput::Lto(_) | RawInput::Dso(_) => panic!("native input changed kind"),
                    };
                    assert_eq!(
                        rewritten,
                        !late
                            || binding == 2
                            || binding == 10 && ir_kind == bald_lto_abi::LDPK_WEAKDEF
                            || allow_multiple && ir_kind == bald_lto_abi::LDPK_DEF,
                        "IR={ir_kind}/binding={binding}/late={late}/muldefs={allow_multiple}"
                    );
                }
            }
        }
    }
}

#[test]
fn settled_shared_definitions_do_not_reopen_lazy_providers_after_codegen() {
    for dynamic in [false, true] {
        let storage = LinkStorage::new();
        let mut native = bald_lto_resolution::NativeSymbols::default();
        native.lld = true;
        if dynamic {
            native.dynamic.insert(b"api");
        }
        let payload = object_bytes(&[(b"api", false), (b"new_backend_call", false)]);
        let summary = bald_input_scan::scan_member_retained(&storage, "fallback.a(member.o)", &payload).unwrap();
        let member = bald_input_types::MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "fallback.a(member.o)",
            archive_name_len: 10,
            rank: 4,
            read_until: u32::MAX.into(),
            data: &payload,
            syms: summary.symbols,
            meta: summary.metadata,
        };
        let mut raw = [RawInput::Member(&member)];
        bald_lto_symbols::lld::preserve(&storage, &mut raw, &[3], None, &[], (false, &native)).unwrap();
        let RawInput::Member(actual) = &raw[0] else { panic!("lazy provider changed kind") };
        let definitions: Vec<_> = actual
            .syms
            .iter()
            .filter_map(|symbol| match symbol {
                bald_input_types::LazySym::StrongDef(name) => Some(*name),
                LazySym::StrongUndef(_) | LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::Common(_) => None,
            })
            .collect();
        assert_eq!(definitions.contains(&b"api".as_slice()), !dynamic);
        assert!(definitions.contains(&b"new_backend_call".as_slice()));
        assert_eq!(actual.syms.len(), actual.meta.len());
        assert_eq!(actual.data.as_ptr(), payload.as_ptr(), "loading for another name still exposes real definitions");
    }
}

#[test]
fn late_weak_definition_survives_an_internalized_ir_winner() {
    for ir_kind in [bald_lto_abi::LDPK_DEF, bald_lto_abi::LDPK_WEAKDEF, bald_lto_abi::LDPK_COMMON] {
        let storage = LinkStorage::new();
        let mut bytes = object_bytes(&[(b"target", false)]);
        bytes[420] = 2 << 4;
        let summary = bald_input_scan::scan_member_retained(&storage, "a.a(member.o)", &bytes).unwrap();
        let member = bald_input_types::MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "a.a(member.o)",
            archive_name_len: 3,
            rank: 4,
            read_until: u32::MAX.into(),
            data: &bytes,
            syms: summary.symbols,
            meta: summary.metadata,
        };
        let mut raw = [RawInput::Member(&member)];
        let prevailing = [(b"target".to_vec(), ir_kind)].into_iter().collect();
        bald_lto_symbols::order::suppress_native(&storage, &mut raw, 0..0, &prevailing, false).unwrap();
        let RawInput::Member(actual) = &raw[0] else { panic!("lazy provider changed kind") };
        assert!(matches!(actual.syms[0], LazySym::Def(b"target")), "IR={ir_kind}");
        assert_eq!(actual.data.as_ptr(), bytes.as_ptr(), "keep the late member's own weak definition");
    }
}
