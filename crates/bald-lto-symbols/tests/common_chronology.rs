use bald_dynamic::SharedObject;
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, RawInput};
use bald_lto_abi::{CommonProvider, LDPK_COMMON, LDPK_WEAKDEF, PluginSym};
use bald_lto_comdat::Place;
use bald_lto_resolution::{ClaimedFile, NativeSymbols, Winner};
use bald_lto_symbols::initial_bindings::{prepare_commons, preserve_definitions, preserve_definitions_at};

fn image(weak: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 352];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (at, value) in [(16, 3u16), (18, 62), (52, 64), (58, 64), (60, 4)] {
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[40..48].copy_from_slice(&64u64.to_le_bytes());
    for (index, kind, offset, size, link, width) in [(1, 3u32, 320u64, 3u64, 0u32, 0u64), (2, 11, 328, 48, 1, 24)] {
        let at = 64 + index * 64;
        bytes[at + 4..at + 8].copy_from_slice(&kind.to_le_bytes());
        bytes[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
        bytes[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
        bytes[at + 40..at + 44].copy_from_slice(&link.to_le_bytes());
        bytes[at + 56..at + 64].copy_from_slice(&width.to_le_bytes());
    }
    bytes.resize(376, 0);
    bytes[320..323].copy_from_slice(b"\0f\0");
    bytes[352..356].copy_from_slice(&1u32.to_le_bytes());
    bytes[356] = if weak { 0x21 } else { 0x11 };
    bytes[358..360].copy_from_slice(&0xfff1u16.to_le_bytes());
    bytes[368..376].copy_from_slice(&4u64.to_le_bytes());
    bytes
}
fn claim(kind: u8, position: usize) -> ClaimedFile<'static> {
    ClaimedFile {
        handle: 0,
        probed: false,
        plugin: 0,
        name: "ir.o",
        position: Place::at(position),
        excluded: false,
        symbols: vec![PluginSym { name: b"f".to_vec(), kind, visibility: 0, size: 4, has_comdat: false }],
    }
}

#[test]
fn original_ir_and_native_bindings_follow_the_library_transition() {
    let storage = LinkStorage::new();
    let data = image(false);
    for (kind, ir, native_common, regular, library, winner, provider) in [
        (LDPK_WEAKDEF, 0, true, 2, 1, Winner::Native, "common"),
        (LDPK_WEAKDEF, 2, true, 0, 1, Winner::Ir(0, 0), "ir-weak"),
        (LDPK_COMMON, 2, false, 0, 1, Winner::Ir(0, 0), "common"),
        (LDPK_COMMON, 2, false, 1, 0, Winner::Ir(0, 0), "common"),
        (LDPK_COMMON, 1, false, 0, 2, Winner::Dynamic, "dynamic"),
        (LDPK_COMMON, 0, false, 2, 1, Winner::Native, "native-weak"),
    ] {
        let dso = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &data, false).unwrap();
        let inputs = [RawInput::Dso(Box::new(dso))];
        let claimed = [claim(kind, ir)];
        let mut native = NativeSymbols::default();
        native.dynamic.insert(b"f");
        native.dynamic_commons.insert(b"f");
        prepare_commons(&claimed, &mut native);
        native.record(
            if native_common { LazySym::Common(b"f") } else { LazySym::Def(b"f") },
            "native.o",
            Place::at(regular),
            true,
        );
        preserve_definitions(&inputs, &[library], &claimed, &mut native);
        assert_eq!(native.common_winners.get(b"f".as_slice()), Some(&winner), "IR={ir} native={regular} DSO={library}");
        let [binding] = native.common_bindings.as_slice() else { panic!("one collision fact") };
        let actual = match &binding.provider {
            CommonProvider::Common => "common",
            CommonProvider::IrWeak => "ir-weak",
            CommonProvider::NativeWeak { file } => {
                assert_eq!(*file, "native.o".as_ptr() as usize);
                "native-weak"
            }
            CommonProvider::Dynamic { library } => {
                assert_eq!(library, "lib.so");
                "dynamic"
            }
        };
        assert_eq!(actual, provider);
    }
}

#[test]
fn local_and_copy_sensitive_histories_keep_existing_native_policy() {
    let storage = LinkStorage::new();
    for local in [false, true] {
        let data = image(!local);
        let dso = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &data, false).unwrap();
        let inputs = [RawInput::Dso(Box::new(dso))];
        let mut claimed = [claim(LDPK_WEAKDEF, 2)];
        claimed[0].symbols[0].visibility = if local { 2 } else { 0 };
        let mut native = NativeSymbols::default();
        native.dynamic.insert(b"f");
        prepare_commons(&claimed, &mut native);
        native.record(LazySym::Common(b"f"), "common.o", Place::at(1), true);
        preserve_definitions(&inputs, &[0], &claimed, &mut native);
        assert!(native.common_winners.is_empty());
        assert!(native.common_bindings.is_empty());
    }
}

#[test]
fn hidden_ir_weak_replaces_common_inheriting_earlier_shared_bss() {
    let storage = LinkStorage::new();
    let mut data = image(false);
    data[260..264].copy_from_slice(&8u32.to_le_bytes());
    data[288..296].copy_from_slice(&4u64.to_le_bytes());
    data[358..360].copy_from_slice(&3u16.to_le_bytes());
    for visibility in [0, 2] {
        let dso = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &data, false).unwrap();
        let inputs = [RawInput::Dso(Box::new(dso))];
        let mut claimed = [claim(LDPK_WEAKDEF, 2)];
        claimed[0].symbols[0].visibility = visibility;
        let mut native = NativeSymbols::default();
        native.dynamic.insert(b"f");
        prepare_commons(&claimed, &mut native);
        native.record(LazySym::Common(b"f"), "common.o", Place::at(1), true);
        preserve_definitions(&inputs, &[0], &claimed, &mut native);
        assert_eq!(
            native.common_winners.get(b"f".as_slice()),
            if visibility == 0 { None } else { Some(&Winner::Ir(0, 0)) }
        );
    }
}

#[test]
fn group_rescan_common_uses_its_load_rank_after_a_weak_dso() {
    let storage = LinkStorage::new();
    let data = image(true);
    let dso = SharedObject::parse(&storage, "lib.so".into(), "lib.so", &data, false).unwrap();
    let inputs = [RawInput::Dso(Box::new(dso))];
    let mut claimed = [claim(LDPK_COMMON, 0)];
    claimed[0].position.extracted = 1;
    let mut native = NativeSymbols::default();
    native.dynamic.insert(b"f");
    prepare_commons(&claimed, &mut native);
    preserve_definitions_at(&inputs, &[1], Some(&[1, 0]), &claimed, &mut native);
    assert_eq!(native.common_winners.get(b"f".as_slice()), Some(&Winner::Ir(0, 0)));
    assert!(matches!(&native.common_bindings[0].provider, CommonProvider::Dynamic { .. }));
}

#[test]
fn direct_ir_common_preserves_earlier_weak_storage_provenance() {
    let storage = LinkStorage::new();
    for (absolute, referenced) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut data = image(true);
        if !absolute {
            // A real initialized data section, rather than the absolute alias
            // used by the surrounding chronology fixtures.
            data[260..264].copy_from_slice(&1u32.to_le_bytes());
            data[264..272].copy_from_slice(&3u64.to_le_bytes());
            data[280..288].copy_from_slice(&376u64.to_le_bytes());
            data[288..296].copy_from_slice(&4u64.to_le_bytes());
            data[304..312].copy_from_slice(&4u64.to_le_bytes());
            data[358..360].copy_from_slice(&3u16.to_le_bytes());
            data.extend_from_slice(&12u32.to_le_bytes());
        }
        let dso = SharedObject::parse(&storage, "weak.so".into(), "weak.so", &data, false).unwrap();
        let inputs = [RawInput::Dso(Box::new(dso))];
        let claimed = [claim(LDPK_COMMON, 2)];
        let mut native = NativeSymbols::default();
        native.dynamic.insert(b"f");
        if referenced {
            native.references.insert(b"f");
        }
        prepare_commons(&claimed, &mut native);
        preserve_definitions(&inputs, &[1], &claimed, &mut native);
        assert_eq!(native.common_winners.get(b"f".as_slice()), Some(&Winner::Ir(0, 0)));
        let [binding] = native.common_bindings.as_slice() else { panic!("one collision fact") };
        if absolute {
            assert!(matches!(binding.provider, CommonProvider::Common));
        } else {
            assert!(matches!(&binding.provider, CommonProvider::Dynamic { library } if library == "weak.so"));
        }
    }
}

#[test]
fn direct_ir_common_ignores_weak_dso_before_a_later_strong_provider() {
    let storage = LinkStorage::new();
    let weak = image(true);
    let strong = image(false);
    for (ir, weak_at, conditional) in [(0, 1, false), (2, 1, false), (0, 1, true), (2, 1, true)] {
        let weak = SharedObject::parse(&storage, "weak.so".into(), "weak.so", &weak, conditional).unwrap();
        let strong = SharedObject::parse(&storage, "strong.so".into(), "strong.so", &strong, false).unwrap();
        let inputs = [RawInput::Dso(Box::new(weak)), RawInput::Dso(Box::new(strong))];
        let claimed = [claim(LDPK_COMMON, ir)];
        let mut native = NativeSymbols::default();
        native.dynamic.insert(b"f");
        prepare_commons(&claimed, &mut native);
        preserve_definitions(&inputs, &[weak_at, 3], &claimed, &mut native);
        assert_eq!(native.common_winners.get(b"f".as_slice()), Some(&Winner::Dynamic));
        let [binding] = native.common_bindings.as_slice() else { panic!("one collision fact") };
        assert!(matches!(&binding.provider, CommonProvider::Dynamic { library } if library == "strong.so"));
    }
}

#[test]
fn discarded_earlier_dso_does_not_move_a_later_ir_common_to_the_first_ir_position() {
    let storage = LinkStorage::new();
    let data = image(false);
    let dso = SharedObject::parse(&storage, "early.so".into(), "early.so", &data, true).unwrap();
    let inputs = [RawInput::Dso(Box::new(dso))];
    let claimed = [claim(LDPK_COMMON, 2)];
    let mut native = NativeSymbols::default();
    prepare_commons(&claimed, &mut native);
    assert!(native.common_history.is_empty());
    preserve_definitions(&inputs, &[1], &claimed, &mut native);
    assert_eq!(native.common_winners.get(b"f".as_slice()), Some(&Winner::Ir(0, 0)));
    let [binding] = native.common_bindings.as_slice() else { panic!("one original COMMON binding") };
    assert!(matches!(&binding.provider, CommonProvider::Common));
}

#[test]
fn explicit_common_reload_winner_survives_original_weak_common_replay() {
    let storage = LinkStorage::new();
    let data = image(false);
    let dso = SharedObject::parse(&storage, "reload.so".into(), "reload.so", &data, false).unwrap();
    let inputs = [RawInput::Dso(Box::new(dso))];
    let claimed = [claim(LDPK_WEAKDEF, 1), claim(LDPK_COMMON, 2)];
    let mut native = NativeSymbols::default();
    native.dynamic.insert(b"f");
    prepare_commons(&claimed, &mut native);
    native.common_winners.insert(b"f", Winner::Dynamic);
    native.common_bindings.push(bald_lto_abi::CommonBinding {
        name: b"f".to_vec(),
        provider: CommonProvider::Dynamic { library: "reload.so".into() },
    });
    preserve_definitions(&inputs, &[0], &claimed, &mut native);
    assert_eq!(native.common_winners.get(b"f".as_slice()), Some(&Winner::Dynamic));
    let [binding] = native.common_bindings.as_slice() else { panic!("one explicit reload binding") };
    assert!(matches!(&binding.provider, CommonProvider::Dynamic { library } if library == "reload.so"));
}

#[test]
fn a_later_weak_definition_cannot_erase_the_preceding_ir_common() {
    let storage = LinkStorage::new();
    for absolute in [false, true] {
        for weak_ir in [false, true] {
            for common_first in [false, true] {
                let mut data = image(true);
                if !absolute {
                    data[260..264].copy_from_slice(&1u32.to_le_bytes());
                    data[264..272].copy_from_slice(&3u64.to_le_bytes());
                    data[280..288].copy_from_slice(&376u64.to_le_bytes());
                    data[288..296].copy_from_slice(&4u64.to_le_bytes());
                    data[304..312].copy_from_slice(&4u64.to_le_bytes());
                    data[358..360].copy_from_slice(&3u16.to_le_bytes());
                    data.extend_from_slice(&12u32.to_le_bytes());
                }
                let dso = SharedObject::parse(&storage, "weak.so".into(), "weak.so", &data, false).unwrap();
                let inputs = [RawInput::Dso(Box::new(dso))];
                let (common_at, weak_at) = if common_first { (2, 3) } else { (3, 2) };
                let mut claimed = vec![claim(LDPK_COMMON, common_at)];
                if weak_ir {
                    claimed.push(claim(LDPK_WEAKDEF, weak_at));
                }
                let mut native = NativeSymbols::default();
                native.dynamic.insert(b"f");
                prepare_commons(&claimed, &mut native);
                if !weak_ir {
                    native.record(LazySym::Def(b"f"), "weak.o", Place::at(weak_at), true);
                }
                preserve_definitions(&inputs, &[1], &claimed, &mut native);
                assert_eq!(native.common_winners.get(b"f".as_slice()), Some(&Winner::Ir(0, 0)));
                let [binding] = native.common_bindings.as_slice() else { panic!("one collision fact") };
                if common_first && weak_ir && !absolute {
                    assert!(matches!(&binding.provider, CommonProvider::Dynamic { library } if library == "weak.so"));
                } else {
                    assert!(matches!(binding.provider, CommonProvider::Common));
                }
            }
        }
    }
}
